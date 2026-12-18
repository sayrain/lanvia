// Minimal on-demand LaunchDaemon. No path, argument vector, network address,
// route, executable, URL, file name or DNS value is accepted from the client.
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Authorization.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <xpc/xpc.h>
#include <dispatch/dispatch.h>
#include <arpa/inet.h>
#include <net/if_utun.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <spawn.h>
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
#include "Contract.h"

#ifndef LV_SERVICE
#error "The service namespace must be supplied by the bundle builder."
#endif
#ifndef LV_CLIENT_REQ
#error "The core signature must be pinned at build time."
#endif

#define LV_DNS_KEY CFSTR("State:/Network/Service/" LV_SERVICE "/DNS")
#define LV_IPV4_KEY CFSTR("State:/Network/Global/IPv4")
#define LV_IPV6_KEY CFSTR("State:/Network/Global/IPv6")
#define LV_SERVERS_KEY CFSTR("State:/Network/Global/DNS")

// All mutations are on the main dispatch queue. Invalidating the peer releases
// the temporary store session and the socket. No route deletion by prefix.
static struct {
    enum lv_state state;
    xpc_connection_t peer;
    int fd;
    char name[IFNAMSIZ];
    unsigned v4,v6;
    SCDynamicStoreRef store;
    CFDictionaryRef dns;
    CFArrayRef servers;
    uint64_t generation;
} lease={.fd=-1};

static bool console_user(xpc_connection_t peer) {
    uid_t uid=0;
    CFStringRef name=SCDynamicStoreCopyConsoleUser(NULL,&uid,NULL);
    if (!name) return false;
    CFRelease(name);
    return uid>0 && uid==xpc_connection_get_euid(peer);
}

static bool right(xpc_object_t request) {
    size_t size=0;
    const void *bytes=xpc_dictionary_get_data(request,"authorization",&size);
    AuthorizationExternalForm form;
    _Static_assert(sizeof(form)==LV_AUTH_BYTES,"unexpected authorization ABI");
    if (!bytes || size!=sizeof(form)) return false;
    memcpy(&form,bytes,size);
    AuthorizationRef ref=NULL;
    OSStatus result=AuthorizationCreateFromExternalForm(&form,&ref);
    memset_s(&form,sizeof(form),0,sizeof(form));
    if (result!=errAuthorizationSuccess || !ref) return false;
    AuthorizationItem item={.name="system.preferences.network"};
    AuthorizationRights rights={1,&item};
    // Never show UI, request a new grant, or accept a password in the daemon.
    result=AuthorizationCopyRights(ref,&rights,NULL,kAuthorizationFlagDefaults,NULL);
    AuthorizationFree(ref,kAuthorizationFlagDefaults);
    return result==errAuthorizationSuccess;
}

static void idle_timeout(void) {
    uint64_t generation=lease.generation;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,30*NSEC_PER_SEC),dispatch_get_main_queue(),^{
        if (generation==lease.generation && lease.state==LV_IDLE) exit(0);
    });
}

static void release_lease(void) {
    lease.generation++;
    lease.state=LV_IDLE;
    lease.peer=NULL;
    if (lease.store) {
        SCDynamicStoreSetDispatchQueue(lease.store,NULL);
        CFRelease(lease.store);
        lease.store=NULL;
    }
    if (lease.dns) {CFRelease(lease.dns);lease.dns=NULL;}
    if (lease.servers) {CFRelease(lease.servers);lease.servers=NULL;}
    if (lease.fd>=0) {close(lease.fd);lease.fd=-1;}
    idle_timeout();
}

static void lv_revoke(void) {
    if (lease.peer) xpc_connection_cancel(lease.peer);
    release_lease();
}

static bool primary(CFStringRef key,unsigned *index) {
    *index=0;
    CFDictionaryRef values=SCDynamicStoreCopyValue(NULL,key);
    if (!values) return true; // A physical uplink may be single-stack.
    CFStringRef name=CFGetTypeID(values)==CFDictionaryGetTypeID()
        ? CFDictionaryGetValue(values,CFSTR("PrimaryInterface")) : NULL;
    char text[IFNAMSIZ]={0};
    if (name && CFGetTypeID(name)==CFStringGetTypeID() &&
        CFStringGetCString(name,text,sizeof(text),kCFStringEncodingUTF8) &&
        lv_interface(text,"en")) *index=if_nametoindex(text);
    CFRelease(values);
    return *index!=0;
}

static CFArrayRef copy_servers(void) {
    CFDictionaryRef dns=SCDynamicStoreCopyValue(NULL,LV_SERVERS_KEY);
    if (!dns) return NULL;
    CFArrayRef values=CFGetTypeID(dns)==CFDictionaryGetTypeID()
        ? CFDictionaryGetValue(dns,CFSTR("ServerAddresses")) : NULL;
    if (values && CFGetTypeID(values)==CFArrayGetTypeID() &&
        CFArrayGetCount(values)>0 && CFArrayGetCount(values)<=LV_DNS_MAX) CFRetain(values);
    else values=NULL;
    CFRelease(dns);
    return values;
}

static bool same_path(void) {
    unsigned v4,v6;
    if (!lease.peer || !console_user(lease.peer) || !primary(LV_IPV4_KEY,&v4) ||
        !primary(LV_IPV6_KEY,&v6) || lease.v4!=v4 || lease.v6!=v6) return false;
    CFArrayRef servers=copy_servers();
    if (!servers) return false;
    bool same=CFEqual(lease.servers,servers);
    if (!same && lease.dns) same=CFEqual(servers,CFDictionaryGetValue(lease.dns,CFSTR("ServerAddresses")));
    CFRelease(servers);
    return same;
}

static void changed(SCDynamicStoreRef store,CFArrayRef keys,void *context) {
    (void)keys;(void)context;
    if (lease.store!=store || lease.state!=LV_ACTIVE) return;
    CFPropertyListRef now=SCDynamicStoreCopyValue(store,LV_DNS_KEY);
    bool match=now && CFEqual(now,lease.dns) && same_path();
    if (now) CFRelease(now);
    if (!match) lv_revoke();
}

static bool temporary_dns(void) {
    lease.store=SCDynamicStoreCreate(NULL,CFSTR(LV_SERVICE),changed,NULL);
    if (!lease.store) return false;
    CFStringRef console=SCDynamicStoreKeyCreateConsoleUser(NULL);
    if (!console) return false;
    const void *keys[]={LV_IPV4_KEY,LV_IPV6_KEY,LV_SERVERS_KEY,LV_DNS_KEY,console};
    CFArrayRef watch=CFArrayCreate(NULL,keys,5,&kCFTypeArrayCallBacks);
    CFRelease(console);
    if (!watch) return false;
    bool ok=SCDynamicStoreSetNotificationKeys(lease.store,watch,NULL) &&
            SCDynamicStoreSetDispatchQueue(lease.store,dispatch_get_main_queue());
    CFRelease(watch);
    if (!ok) return false;
    const void *servers[]={CFSTR("198.18.0.1"),CFSTR("fd7a:6c61:6e76:6961::1")};
    const void *match[]={CFSTR("")};
    int rank=1;
    CFNumberRef order=CFNumberCreate(NULL,kCFNumberIntType,&rank);
    CFArrayRef addresses=CFArrayCreate(NULL,servers,2,&kCFTypeArrayCallBacks);
    CFArrayRef domains=CFArrayCreate(NULL,match,1,&kCFTypeArrayCallBacks);
    const void *number[]={order};
    CFArrayRef orders=CFArrayCreate(NULL,number,1,&kCFTypeArrayCallBacks);
    const void *fields[]={CFSTR("ServerAddresses"),CFSTR("SupplementalMatchDomains"),
        CFSTR("SupplementalMatchOrders"),CFSTR("SearchOrder")};
    const void *values[]={addresses,domains,orders,order};
    lease.dns=CFDictionaryCreate(NULL,fields,values,4,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    CFRelease(orders);CFRelease(domains);CFRelease(addresses);CFRelease(order);
    return lease.dns && SCDynamicStoreAddTemporaryValue(lease.store,LV_DNS_KEY,lease.dns);
}

static bool open_tun(void) {
    int fd=socket(PF_SYSTEM,SOCK_DGRAM,SYSPROTO_CONTROL);
    if (fd<0) return false;
    lease.fd=fd;
    struct ctl_info ctl={0};
    strlcpy(ctl.ctl_name,UTUN_CONTROL_NAME,sizeof(ctl.ctl_name));
    if (fcntl(fd,F_SETFD,FD_CLOEXEC)<0 || ioctl(fd,CTLIOCGINFO,&ctl)<0) return false;
    struct sockaddr_ctl addr={.sc_len=sizeof(addr),.sc_family=AF_SYSTEM,
        .ss_sysaddr=AF_SYS_CONTROL,.sc_id=ctl.ctl_id,.sc_unit=0};
    if (connect(fd,(struct sockaddr *)&addr,sizeof(addr))) return false;
    socklen_t length=sizeof(lease.name);
    memset(lease.name,0,length);
    return getsockopt(fd,SYSPROTO_CONTROL,UTUN_OPT_IFNAME,lease.name,&length)==0 &&
        lv_interface(lease.name,"utun");
}

// Fixed Apple tools, fixed arguments and sanitized environment. Never use a
// shell or inherit descriptors. The interface name is obtained from the FD.
static bool configure(char *const args[]) {
    char *const env[]={"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LANG=C",NULL};
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr)) return false;
    pid_t pid=0;
    int result=posix_spawnattr_setflags(&attr,POSIX_SPAWN_CLOEXEC_DEFAULT);
    if (!result) result=posix_spawn(&pid,args[0],NULL,&attr,args,env);
    posix_spawnattr_destroy(&attr);
    if (result || pid<1) return false;
    int status=0;
    pid_t child;
    do {child=waitpid(pid,&status,0);} while(child<0 && errno==EINTR);
    return child==pid && WIFEXITED(status) && WEXITSTATUS(status)==0;
}

static enum lv_status commit(void) {
    if (!same_path() || !lv_interface(lease.name,"utun")) return LV_CONFLICT;
    char *name=lease.name;
    char *v4[]={"/sbin/ifconfig",name,"inet","198.18.0.2","198.18.0.1","netmask","255.255.255.255","mtu","1400","up",NULL};
    char *v6[]={"/sbin/ifconfig",name,"inet6","fd7a:6c61:6e76:6961::2","prefixlen","96","alias",NULL};
    if (!configure(v4) || !configure(v6)) return LV_CONFLICT;
    char *prefixes[]={"0.0.0.0/1","128.0.0.0/1","::/1","8000::/1"};
    for (unsigned i=0;i<4;i++) {
        char *route[]={"/sbin/route","-n","add",i<2?"-inet":"-inet6",prefixes[i],"-interface",name,NULL};
        if (!configure(route)) return LV_CONFLICT;
    }
    if (!temporary_dns()) return LV_DNS;
    lease.state=LV_ACTIVE;
    return LV_OK;
}

static enum lv_status prepare(xpc_connection_t peer,xpc_object_t reply) {
    if (!primary(LV_IPV4_KEY,&lease.v4) || !primary(LV_IPV6_KEY,&lease.v6) ||
        !(lease.v4 || lease.v6)) return LV_CONFLICT;
    lease.servers=copy_servers();
    if (!lease.servers) return LV_DNS;
    xpc_object_t servers=xpc_array_create_empty();
    for (CFIndex i=0;i<CFArrayGetCount(lease.servers);i++) {
        CFStringRef item=CFArrayGetValueAtIndex(lease.servers,i);
        char text[INET6_ADDRSTRLEN];
        struct in6_addr address;
        if (CFGetTypeID(item)!=CFStringGetTypeID() ||
            !CFStringGetCString(item,text,sizeof(text),kCFStringEncodingUTF8) ||
            !(inet_pton(AF_INET,text,&address)==1 || inet_pton(AF_INET6,text,&address)==1)) {
            xpc_release(servers);return LV_DNS;
        }
        xpc_array_set_string(servers,XPC_ARRAY_APPEND,text);
    }
    if (!open_tun()) {xpc_release(servers);return LV_UNSUPPORTED;}
    xpc_dictionary_set_value(reply,"dns",servers);
    xpc_release(servers);
    xpc_dictionary_set_fd(reply,"device",lease.fd);
    xpc_dictionary_set_string(reply,"name",lease.name);
    xpc_dictionary_set_uint64(reply,"v4",lease.v4);
    xpc_dictionary_set_uint64(reply,"v6",lease.v6);
    lease.peer=peer;
    lease.state=LV_READY;
    uint64_t generation=++lease.generation;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,12*NSEC_PER_SEC),dispatch_get_main_queue(),^{
        if (generation==lease.generation && lease.state==LV_READY) lv_revoke();
    });
    return LV_OK;
}

static void serve(xpc_connection_t peer,xpc_object_t request) {
    if (xpc_get_type(request)!=XPC_TYPE_DICTIONARY) {
        if (lease.peer==peer) release_lease();
        return;
    }
    xpc_object_t reply=xpc_dictionary_create_reply(request);
    if (!reply) return;
    uint64_t api=xpc_dictionary_get_uint64(request,"api");
    uint64_t op=xpc_dictionary_get_uint64(request,"op");
    bool console=console_user(peer);
    bool grant=op==LV_PREPARE && api==LV_API && lease.state==LV_IDLE && console && right(request);
    enum lv_status status=lv_allowed(api,op,lease.state,lease.peer==peer,console,grant);
    if (status==LV_OK) {
        if (op==LV_PREPARE) status=prepare(peer,reply);
        if (op==LV_COMMIT) status=commit();
        if (op==LV_RELEASE || status!=LV_OK) release_lease();
    }
    xpc_dictionary_set_uint64(reply,"api",LV_API);
    xpc_dictionary_set_uint64(reply,"status",status);
    xpc_connection_send_message(peer,reply);
    xpc_release(reply);
}

int main(int argc,char **argv) {
    (void)argv;
    if (argc!=1 || geteuid()!=0 || getppid()!=1) return 2;
    xpc_connection_t listener=xpc_connection_create_mach_service(LV_SERVICE,
        dispatch_get_main_queue(),XPC_CONNECTION_MACH_SERVICE_LISTENER);
    if (!listener || xpc_connection_set_peer_code_signing_requirement(listener,LV_CLIENT_REQ)!=0) return 3;
    xpc_connection_set_event_handler(listener,^(xpc_object_t obj){
        if (xpc_get_type(obj)!=XPC_TYPE_CONNECTION) {lv_revoke();exit(1);}
        xpc_connection_t peer=(xpc_connection_t)obj;
        xpc_connection_set_target_queue(peer,dispatch_get_main_queue());
        xpc_connection_set_event_handler(peer,^(xpc_object_t message){serve(peer,message);});
        xpc_connection_activate(peer);
    });
    xpc_connection_activate(listener);
    idle_timeout();
    dispatch_main();
}
