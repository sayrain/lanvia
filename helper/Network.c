// 最小权限按需 LaunchDaemon（通过 SMAppService 一次性批准）。
// 仅接受固定动作白名单，不接收客户端传入的命令、路径、路由、脚本或任意地址。
// XPC 连接由内核层强签名校验（LV_CLIENT_REQ）与当前活跃桌面用户双重守门。
#include <CoreFoundation/CoreFoundation.h>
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
#include <signal.h>
#include <spawn.h>
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <os/log.h>
#include "Contract.h"
#include "Resolver.h"
#include "PhysicalPath.h"
#include "../internal/capture/routes_darwin.h"

// 仅输出固定摘要与状态码，不向共享临时路径写入诊断数据。
#define LV_LOG(fmt, ...) os_log(OS_LOG_DEFAULT, "lanvia-network: " fmt, ##__VA_ARGS__)

#ifndef LV_SERVICE
#error "The service namespace must be supplied by the bundle builder."
#endif
#ifndef LV_CLIENT_REQ
#error "The core signature must be pinned at build time."
#endif

#define LV_DNS_KEY CFSTR("State:/Network/Service/" LV_SERVICE "/DNS")
#define LV_MAX_PROXY_SERVICES 4

// TUN 租约与系统代理租约相互独立，全部状态变更均在主队列串行执行。
static struct {
    enum lv_state state;
    xpc_connection_t peer;
    int fd;
    char name[IFNAMSIZ];
    lv_path path;
    SCDynamicStoreRef store;
    CFDictionaryRef dns;
    uint64_t generation;
    uint64_t pathTicket;
    bool refreshing;
} lease={.fd=-1};

typedef struct {
    CFStringRef service;
    CFDictionaryRef original;
    bool emptyConfig;
    bool addedExceptions;
} lv_proxy_record;

static struct {
    bool active;
    xpc_connection_t peer;
    uint16_t port;
    SCDynamicStoreRef store;
    lv_proxy_record records[LV_MAX_PROXY_SERVICES];
    unsigned count;
    uint64_t generation;
} proxy_lease={0};

static bool console_user(xpc_connection_t peer) {
    uid_t uid=0;
    CFStringRef name=SCDynamicStoreCopyConsoleUser(NULL,&uid,NULL);
    if (!name) return false;
    CFRelease(name);
    return uid>0 && uid==xpc_connection_get_euid(peer);
}

static void idle_timeout(void) {
    uint64_t tgen=lease.generation;
    uint64_t pgen=proxy_lease.generation;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,30*NSEC_PER_SEC),dispatch_get_main_queue(),^{
        if (tgen==lease.generation && lease.state==LV_IDLE &&
            pgen==proxy_lease.generation && !proxy_lease.active) {
            exit(0);
        }
    });
}

// ---------- TUN 租约管理 ----------

static void release_lease(void) {
    lease.generation++;
    lease.refreshing=false;
    lease.state=LV_IDLE;
    lease.peer=NULL;
    if (lease.store) {
        SCDynamicStoreSetDispatchQueue(lease.store,NULL);
        CFRelease(lease.store);
        lease.store=NULL;
    }
    if (lease.dns) {CFRelease(lease.dns);lease.dns=NULL;}
    if (lease.path.values) CFRelease(lease.path.values);
    lease.path=(lv_path){0};
    if (lease.fd>=0) {close(lease.fd);lease.fd=-1;}
    idle_timeout();
}

static void lv_revoke(void) {
    if (lease.peer) xpc_connection_cancel(lease.peer);
    release_lease();
}

static enum lv_status snapshot(lv_path *out) {
    const void *keys[]={LV_IPV4_KEY,LV_IPV6_KEY,LV_SERVERS_KEY};
    const void *patterns[]={LV_STATE_PATTERN,LV_SETUP_PATTERN};
    CFArrayRef globals=CFArrayCreate(NULL,keys,3,&kCFTypeArrayCallBacks);
    CFArrayRef services=CFArrayCreate(NULL,patterns,2,&kCFTypeArrayCallBacks);
    CFDictionaryRef all=SCDynamicStoreCopyMultiple(lease.store,globals,services);
    CFRelease(globals);
    CFRelease(services);
    if (!all) return LV_PATH;
    enum lv_status status=lv_copy_path(all,lv_addresses(lease.dns),if_nametoindex,out);
    CFRelease(all);
    return status;
}

static bool same_path(void) {
    lv_path current={0};
    if (!lease.peer || !console_user(lease.peer) || snapshot(&current)!=LV_OK) return false;
    bool same=lv_same_path(lease.path,current);
    CFRelease(current.values);
    return same;
}

static void changed(SCDynamicStoreRef store,CFArrayRef keys,void *context) {
    (void)keys;(void)context;
    if (lease.store!=store || lease.state!=LV_ACTIVE) return;
    CFPropertyListRef now=SCDynamicStoreCopyValue(store,LV_DNS_KEY);
    bool dnsok=now && CFEqual(now,lease.dns);
    bool pathok=same_path();
    if (now) CFRelease(now);
    if (!dnsok || !lease.peer || !console_user(lease.peer)) {
        LV_LOG("revoke: dns_ok=%d path_ok=%d", dnsok, pathok);
        lv_revoke();
        return;
    }
    if (pathok || lease.refreshing) return;
    // 网络切换时系统配置可能分步发布；立即通知内核复核路径，超时回收陈旧路由。
    lease.refreshing=true;
    uint64_t ticket=++lease.pathTicket;
    xpc_object_t note=xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(note,"api",LV_API);
    xpc_dictionary_set_bool(note,"pathChanged",true);
    xpc_connection_send_message(lease.peer,note);
    xpc_release(note);
    LV_LOG("path: refreshing");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,8*NSEC_PER_SEC),dispatch_get_main_queue(),^{
        if (lease.refreshing && ticket==lease.pathTicket) lv_revoke();
    });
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
    const void *patterns[]={LV_STATE_PATTERN,LV_SETUP_PATTERN};
    CFArrayRef services=CFArrayCreate(NULL,patterns,2,&kCFTypeArrayCallBacks);
    bool ok=services && SCDynamicStoreSetNotificationKeys(lease.store,watch,services) &&
            SCDynamicStoreSetDispatchQueue(lease.store,dispatch_get_main_queue());
    if (services) CFRelease(services);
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

// 固定系统工具与参数数组，严禁经 shell 执行或继承无关文件描述符。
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
    if (!same_path() || !lv_interface(lease.name,"utun")) { LV_LOG("commit: path or interface changed"); return LV_PATH; }
    char *name=lease.name;
    char *v4[]={"/sbin/ifconfig",name,"inet","198.18.0.2","198.18.0.1","netmask","255.255.255.255","mtu","1400","up",NULL};
    char *v6[]={"/sbin/ifconfig",name,"inet6","fd7a:6c61:6e76:6961::2","prefixlen","96","alias",NULL};
    if (!configure(v4) || !configure(v6)) { LV_LOG("commit: ifconfig failed"); return LV_INTERFACE; }
    for (unsigned i=0;i<LV_ROUTE_COUNT;i++) {
        const char *cidr=lv_route_prefix(i);
        char *route[]={"/sbin/route","-n","add",strchr(cidr,':')?"-inet6":"-inet",(char *)cidr,"-interface",name,NULL};
        if (!configure(route)) { LV_LOG("commit: route add failed (%u)", i); return LV_INSTALL_ROUTE; }
    }
    if (!temporary_dns()) { LV_LOG("commit: temporary dns failed"); return LV_INSTALL_DNS; }
    lease.state=LV_ACTIVE;
    LV_LOG("commit: active");
    return LV_OK;
}

static enum lv_status read_path(xpc_object_t reply) {
    lv_path path={0};
    enum lv_status status=snapshot(&path);
    if (status!=LV_OK) return status;
    CFArrayRef current=CFDictionaryGetValue(path.values,LV_SERVERS_KEY);
    unsigned index=path.v6 ? path.v6 : path.v4;
    char iface[IFNAMSIZ]={0};
    if (!if_indextoname(index,iface) || !lv_interface(iface,"en")) {
        CFRelease(path.values);
        return LV_PATH;
    }
    xpc_object_t servers=xpc_array_create_empty();
    for (CFIndex i=0;i<CFArrayGetCount(current);i++) {
        CFStringRef item=CFArrayGetValueAtIndex(current,i);
        char text[INET6_ADDRSTRLEN+IFNAMSIZ+1];
        if (CFGetTypeID(item)!=CFStringGetTypeID() ||
            !CFStringGetCString(item,text,sizeof(text),kCFStringEncodingUTF8) ||
            !lv_dns_literal(text,index,iface)) continue;
        xpc_array_set_string(servers,XPC_ARRAY_APPEND,text);
    }
    if (!xpc_array_get_count(servers)) {
        xpc_release(servers);
        CFRelease(path.values);
        return LV_DNS;
    }
    if (lease.path.values) CFRelease(lease.path.values);
    lease.path=path;
    xpc_dictionary_set_value(reply,"dns",servers);
    xpc_release(servers);
    xpc_dictionary_set_uint64(reply,"v4",path.v4);
    xpc_dictionary_set_uint64(reply,"v6",path.v6);
    return LV_OK;
}

static enum lv_status prepare(xpc_connection_t peer,xpc_object_t reply) {
    enum lv_status result=read_path(reply);
    if (result!=LV_OK) return result;
    if (!open_tun()) return LV_INTERFACE;
    xpc_dictionary_set_fd(reply,"device",lease.fd);
    xpc_dictionary_set_string(reply,"name",lease.name);
    lease.peer=peer;
    lease.state=LV_READY;
    uint64_t generation=++lease.generation;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,12*NSEC_PER_SEC),dispatch_get_main_queue(),^{
        if (generation==lease.generation && lease.state==LV_READY) { LV_LOG("prepare: commit timeout"); lv_revoke(); }
    });
    LV_LOG("prepare: ready");
    return LV_OK;
}

// ---------- Root 系统代理托管（零弹窗、双网卡支持、切网自动迁移、崩溃自动还原） ----------

typedef struct {
    CFStringRef enable;
    CFStringRef proxy;
    CFStringRef port;
    CFStringRef user;
} lv_proxy_keys;

static const lv_proxy_keys kProxyModes[3] = {
    { CFSTR("HTTPEnable"),  CFSTR("HTTPProxy"),  CFSTR("HTTPPort"),  CFSTR("HTTPUser")  },
    { CFSTR("HTTPSEnable"), CFSTR("HTTPSProxy"), CFSTR("HTTPSPort"), CFSTR("HTTPSUser") },
    { CFSTR("SOCKSEnable"), CFSTR("SOCKSProxy"), CFSTR("SOCKSPort"), CFSTR("SOCKSUser") }
};

static bool cf_int_nonzero(CFDictionaryRef dict, CFStringRef key) {
    if (!dict) return false;
    CFTypeRef v = CFDictionaryGetValue(dict, key);
    if (!v || CFGetTypeID(v) != CFNumberGetTypeID()) return false;
    int n = 0;
    return CFNumberGetValue((CFNumberRef)v, kCFNumberIntType, &n) && n != 0;
}

static bool cf_str_nonempty(CFDictionaryRef dict, CFStringRef key) {
    if (!dict) return false;
    CFTypeRef v = CFDictionaryGetValue(dict, key);
    return v && CFGetTypeID(v) == CFStringGetTypeID() && CFStringGetLength((CFStringRef)v) > 0;
}

static bool proxy_owns_mode(CFDictionaryRef now, unsigned m, uint16_t port) {
    if (!now || !cf_int_nonzero(now, kProxyModes[m].enable)) return false;
    if (cf_str_nonempty(now, kProxyModes[m].user)) return false;
    CFTypeRef host = CFDictionaryGetValue(now, kProxyModes[m].proxy);
    if (!host || CFGetTypeID(host) != CFStringGetTypeID() || !CFEqual(host, CFSTR("127.0.0.1"))) return false;
    CFTypeRef p = CFDictionaryGetValue(now, kProxyModes[m].port);
    if (!p || CFGetTypeID(p) != CFNumberGetTypeID()) return false;
    int actual = 0;
    return CFNumberGetValue((CFNumberRef)p, kCFNumberIntType, &actual) && actual == (int)port;
}

static bool proxy_intact(CFDictionaryRef now, uint16_t port) {
    if (!now) return false;
    if (cf_int_nonzero(now, CFSTR("ProxyAutoConfigEnable")) ||
        cf_int_nonzero(now, CFSTR("ProxyAutoDiscoveryEnable"))) return false;
    for (unsigned m = 0; m < 3; m++) {
        if (!proxy_owns_mode(now, m, port)) return false;
    }
    return true;
}

static unsigned collect_primary_services(SCDynamicStoreRef store, CFStringRef out[LV_MAX_PROXY_SERVICES]) {
    unsigned n = 0;
    const CFStringRef keys[2] = { LV_IPV4_KEY, LV_IPV6_KEY };
    for (unsigned i = 0; i < 2; i++) {
        CFDictionaryRef route = (CFDictionaryRef)SCDynamicStoreCopyValue(store, keys[i]);
        if (!route || CFGetTypeID(route) != CFDictionaryGetTypeID()) {
            if (route) CFRelease(route);
            continue;
        }
        CFStringRef iface = lv_field(route, CFSTR("PrimaryInterface"), CFStringGetTypeID());
        CFStringRef svc = lv_field(route, CFSTR("PrimaryService"), CFStringGetTypeID());
        char ifname[IFNAMSIZ] = {0};
        if (iface && svc && CFStringGetLength(svc) > 0 && CFStringGetLength(svc) <= 128 &&
            CFStringGetCString(iface, ifname, sizeof(ifname), kCFStringEncodingUTF8) &&
            lv_interface(ifname, "en")) {
            bool dup = false;
            for (unsigned j = 0; j < n; j++) {
                if (CFEqual(out[j], svc)) { dup = true; break; }
            }
            if (!dup && n < LV_MAX_PROXY_SERVICES) {
                out[n++] = (CFStringRef)CFRetain(svc);
            }
        }
        CFRelease(route);
    }
    return n;
}

static CFArrayRef proxy_default_exceptions(void) {
    const void *items[] = { CFSTR("127.0.0.1"), CFSTR("localhost"), CFSTR("*.local"), CFSTR("169.254/16") };
    return CFArrayCreate(NULL, items, 4, &kCFTypeArrayCallBacks);
}

static bool proxy_restore_record(SCPreferencesRef prefs, const lv_proxy_record *rec, uint16_t port, bool *foreignChanged) {
    SCNetworkServiceRef svc = SCNetworkServiceCopy(prefs, rec->service);
    if (!svc) return false;
    SCNetworkProtocolRef proto = SCNetworkServiceCopyProtocol(svc, kSCNetworkProtocolTypeProxies);
    CFRelease(svc);
    if (!proto) return false;
    CFDictionaryRef cur = SCNetworkProtocolGetConfiguration(proto);
    CFMutableDictionaryRef next = cur
        ? CFDictionaryCreateMutableCopy(NULL, 0, cur)
        : CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    unsigned owned = 0;
    for (unsigned m = 0; m < 3; m++) {
        if (!proxy_owns_mode(cur, m, port)) continue;
        owned++;
        const CFStringRef ks[3] = { kProxyModes[m].enable, kProxyModes[m].proxy, kProxyModes[m].port };
        for (unsigned k = 0; k < 3; k++) {
            CFTypeRef prev = rec->original ? CFDictionaryGetValue(rec->original, ks[k]) : NULL;
            if (prev) CFDictionarySetValue(next, ks[k], prev);
            else CFDictionaryRemoveValue(next, ks[k]);
        }
    }
    if (owned > 0 && rec->addedExceptions) {
        CFTypeRef ex = CFDictionaryGetValue(next, CFSTR("ExceptionsList"));
        CFArrayRef defaults = proxy_default_exceptions();
        if (ex && defaults && CFEqual(ex, defaults)) {
            CFDictionaryRemoveValue(next, CFSTR("ExceptionsList"));
        }
        if (defaults) CFRelease(defaults);
    }
    if (owned != 3 && foreignChanged) *foreignChanged = true;
    bool updated = false;
    if (owned > 0) {
        CFDictionaryRef toSet = (rec->emptyConfig && CFDictionaryGetCount(next) == 0) ? NULL : next;
        updated = SCNetworkProtocolSetConfiguration(proto, toSet);
    }
    CFRelease(next);
    CFRelease(proto);
    return updated;
}

static enum lv_status proxy_apply_service(SCPreferencesRef prefs, CFStringRef serviceID, uint16_t port, lv_proxy_record *outRec) {
    SCNetworkServiceRef svc = SCNetworkServiceCopy(prefs, serviceID);
    if (!svc) return LV_PATH;
    if (!SCNetworkServiceGetEnabled(svc)) { CFRelease(svc); return LV_PATH; }
    SCNetworkProtocolRef proto = SCNetworkServiceCopyProtocol(svc, kSCNetworkProtocolTypeProxies);
    CFRelease(svc);
    if (!proto || !SCNetworkProtocolGetEnabled(proto)) {
        if (proto) CFRelease(proto);
        return LV_PATH;
    }
    CFDictionaryRef cur = SCNetworkProtocolGetConfiguration(proto);
    if (cf_int_nonzero(cur, CFSTR("ProxyAutoConfigEnable")) ||
        cf_int_nonzero(cur, CFSTR("ProxyAutoDiscoveryEnable"))) {
        CFRelease(proto);
        return LV_CONFLICT;
    }
    for (unsigned m = 0; m < 3; m++) {
        if (cf_int_nonzero(cur, kProxyModes[m].enable) || cf_str_nonempty(cur, kProxyModes[m].user)) {
            CFRelease(proto);
            return LV_CONFLICT;
        }
    }
    CFMutableDictionaryRef saved = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFMutableDictionaryRef next = cur
        ? CFDictionaryCreateMutableCopy(NULL, 0, cur)
        : CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int one = 1, pval = (int)port;
    CFNumberRef cfOne = CFNumberCreate(NULL, kCFNumberIntType, &one);
    CFNumberRef cfPort = CFNumberCreate(NULL, kCFNumberIntType, &pval);
    for (unsigned m = 0; m < 3; m++) {
        const CFStringRef ks[3] = { kProxyModes[m].enable, kProxyModes[m].proxy, kProxyModes[m].port };
        for (unsigned k = 0; k < 3; k++) {
            CFTypeRef prev = cur ? CFDictionaryGetValue(cur, ks[k]) : NULL;
            if (prev) CFDictionarySetValue(saved, ks[k], prev);
        }
        CFDictionarySetValue(next, kProxyModes[m].enable, cfOne);
        CFDictionarySetValue(next, kProxyModes[m].proxy, CFSTR("127.0.0.1"));
        CFDictionarySetValue(next, kProxyModes[m].port, cfPort);
    }
    CFRelease(cfOne);
    CFRelease(cfPort);
    bool addedEx = false;
    CFTypeRef curEx = cur ? CFDictionaryGetValue(cur, CFSTR("ExceptionsList")) : NULL;
    if (!curEx || CFGetTypeID(curEx) != CFArrayGetTypeID() || CFArrayGetCount((CFArrayRef)curEx) == 0) {
        CFArrayRef defaults = proxy_default_exceptions();
        if (defaults) {
            CFDictionarySetValue(next, CFSTR("ExceptionsList"), defaults);
            CFRelease(defaults);
            addedEx = true;
        }
    }
    bool ok = SCNetworkProtocolSetConfiguration(proto, next);
    CFRelease(next);
    CFRelease(proto);
    if (!ok) {
        CFRelease(saved);
        return LV_INTERFACE;
    }
    outRec->service = (CFStringRef)CFRetain(serviceID);
    outRec->original = saved;
    outRec->emptyConfig = (cur == NULL);
    outRec->addedExceptions = addedEx;
    return LV_OK;
}

static void proxy_clear_records(void) {
    for (unsigned i = 0; i < proxy_lease.count; i++) {
        if (proxy_lease.records[i].service) CFRelease(proxy_lease.records[i].service);
        if (proxy_lease.records[i].original) CFRelease(proxy_lease.records[i].original);
        proxy_lease.records[i] = (lv_proxy_record){0};
    }
    proxy_lease.count = 0;
}

static void proxy_release_lease(bool notifyForeign) {
    if (!proxy_lease.active && proxy_lease.count == 0) return;
    proxy_lease.generation++;
    xpc_connection_t peer = proxy_lease.peer;
    uint16_t port = proxy_lease.port;
    if (proxy_lease.store) {
        SCDynamicStoreSetDispatchQueue(proxy_lease.store, NULL);
        CFRelease(proxy_lease.store);
        proxy_lease.store = NULL;
    }
    bool foreignChanged = false;
    if (proxy_lease.count > 0) {
        SCPreferencesRef prefs = SCPreferencesCreate(NULL, CFSTR(LV_SERVICE), NULL);
        if (prefs) {
            if (SCPreferencesLock(prefs, true)) {
                bool dirty = false;
                for (unsigned i = 0; i < proxy_lease.count; i++) {
                    if (proxy_restore_record(prefs, &proxy_lease.records[i], port, &foreignChanged)) {
                        dirty = true;
                    }
                }
                if (dirty) {
                    SCPreferencesCommitChanges(prefs);
                    SCPreferencesApplyChanges(prefs);
                }
                SCPreferencesUnlock(prefs);
            }
            CFRelease(prefs);
        }
    }
    proxy_clear_records();
    proxy_lease.active = false;
    proxy_lease.port = 0;
    proxy_lease.peer = NULL;
    if (notifyForeign && peer) {
        xpc_object_t note = xpc_dictionary_create_empty();
        xpc_dictionary_set_uint64(note, "api", LV_API);
        xpc_dictionary_set_bool(note, "proxyChanged", true);
        xpc_connection_send_message(peer, note);
        xpc_release(note);
        xpc_connection_cancel(peer);
    }
    LV_LOG("proxy: released (foreign=%d)", foreignChanged);
    idle_timeout();
}

static bool service_in_list(CFStringRef svc, CFStringRef list[], unsigned count) {
    for (unsigned i = 0; i < count; i++) {
        if (CFEqual(svc, list[i])) return true;
    }
    return false;
}

static void proxy_changed(SCDynamicStoreRef store, CFArrayRef keys, void *context) {
    (void)keys; (void)context;
    if (!proxy_lease.active || proxy_lease.store != store) return;
    if (!proxy_lease.peer || !console_user(proxy_lease.peer)) {
        proxy_release_lease(true);
        return;
    }
    SCPreferencesRef prefs = SCPreferencesCreate(NULL, CFSTR(LV_SERVICE), NULL);
    if (!prefs) return;
    if (!SCPreferencesLock(prefs, true)) { CFRelease(prefs); return; }

    // 检查当前租约记录是否被第三方手动修改。
    for (unsigned i = 0; i < proxy_lease.count; i++) {
        SCNetworkServiceRef svc = SCNetworkServiceCopy(prefs, proxy_lease.records[i].service);
        if (!svc) continue;
        SCNetworkProtocolRef proto = SCNetworkServiceCopyProtocol(svc, kSCNetworkProtocolTypeProxies);
        CFRelease(svc);
        if (!proto) continue;
        CFDictionaryRef cur = SCNetworkProtocolGetConfiguration(proto);
        bool ok = proxy_intact(cur, proxy_lease.port);
        CFRelease(proto);
        if (!ok) {
            // 用户或第三方修改了代理配置：尊重外部更改，停止接管并归还剩余字段。
            SCPreferencesUnlock(prefs);
            CFRelease(prefs);
            LV_LOG("proxy: third-party change detected");
            proxy_release_lease(true);
            return;
        }
    }

    // 检查主物理网卡是否发生切换（如 Wi-Fi <-> 有线扩展坞），无缝迁移系统代理。
    CFStringRef active[LV_MAX_PROXY_SERVICES] = {0};
    unsigned activeCount = collect_primary_services(store, active);
    bool same = (activeCount == proxy_lease.count);
    for (unsigned i = 0; same && i < activeCount; i++) {
        bool found = false;
        for (unsigned j = 0; j < proxy_lease.count; j++) {
            if (CFEqual(active[i], proxy_lease.records[j].service)) { found = true; break; }
        }
        if (!found) same = false;
    }
    if (!same && activeCount > 0) {
        bool dirty = false;
        // 归还不再是主服务的旧网卡代理设置
        lv_proxy_record kept[LV_MAX_PROXY_SERVICES] = {0};
        unsigned keptCount = 0;
        for (unsigned i = 0; i < proxy_lease.count; i++) {
            if (service_in_list(proxy_lease.records[i].service, active, activeCount)) {
                kept[keptCount++] = proxy_lease.records[i];
                proxy_lease.records[i] = (lv_proxy_record){0};
            } else {
                if (proxy_restore_record(prefs, &proxy_lease.records[i], proxy_lease.port, NULL)) {
                    dirty = true;
                }
                CFRelease(proxy_lease.records[i].service);
                CFRelease(proxy_lease.records[i].original);
                proxy_lease.records[i] = (lv_proxy_record){0};
            }
        }
        // 为新主服务应用相同端口的本地代理
        for (unsigned i = 0; i < activeCount && keptCount < LV_MAX_PROXY_SERVICES; i++) {
            bool already = false;
            for (unsigned j = 0; j < keptCount; j++) {
                if (CFEqual(active[i], kept[j].service)) { already = true; break; }
            }
            if (already) continue;
            lv_proxy_record rec = {0};
            if (proxy_apply_service(prefs, active[i], proxy_lease.port, &rec) == LV_OK) {
                kept[keptCount++] = rec;
                dirty = true;
            }
        }
        for (unsigned i = 0; i < keptCount; i++) proxy_lease.records[i] = kept[i];
        proxy_lease.count = keptCount;
        if (dirty) {
            SCPreferencesCommitChanges(prefs);
            SCPreferencesApplyChanges(prefs);
            LV_LOG("proxy: migrated to %u active service(s)", keptCount);
        }
    }
    for (unsigned i = 0; i < activeCount; i++) CFRelease(active[i]);
    SCPreferencesUnlock(prefs);
    CFRelease(prefs);
}

static enum lv_status proxy_enable(xpc_connection_t peer, uint16_t port) {
    SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR(LV_SERVICE ".proxy"), proxy_changed, NULL);
    if (!store) return LV_INTERFACE;
    CFStringRef active[LV_MAX_PROXY_SERVICES] = {0};
    unsigned n = collect_primary_services(store, active);
    if (n == 0) {
        CFRelease(store);
        return LV_PATH;
    }
    SCPreferencesRef prefs = SCPreferencesCreate(NULL, CFSTR(LV_SERVICE), NULL);
    if (!prefs) {
        for (unsigned i = 0; i < n; i++) CFRelease(active[i]);
        CFRelease(store);
        return LV_INTERFACE;
    }
    if (!SCPreferencesLock(prefs, true)) {
        CFRelease(prefs);
        for (unsigned i = 0; i < n; i++) CFRelease(active[i]);
        CFRelease(store);
        return LV_PERMISSION;
    }
    enum lv_status st = LV_OK;
    for (unsigned i = 0; i < n; i++) {
        lv_proxy_record rec = {0};
        st = proxy_apply_service(prefs, active[i], port, &rec);
        if (st != LV_OK) break;
        proxy_lease.records[proxy_lease.count++] = rec;
    }
    if (st == LV_OK) {
        if (!SCPreferencesCommitChanges(prefs) || !SCPreferencesApplyChanges(prefs)) {
            st = LV_INTERFACE;
        }
    }
    if (st != LV_OK) {
        // 原子回滚已修改的部分服务
        bool dirty = false;
        for (unsigned i = 0; i < proxy_lease.count; i++) {
            if (proxy_restore_record(prefs, &proxy_lease.records[i], port, NULL)) dirty = true;
        }
        if (dirty) {
            SCPreferencesCommitChanges(prefs);
            SCPreferencesApplyChanges(prefs);
        }
        proxy_clear_records();
    }
    SCPreferencesUnlock(prefs);
    CFRelease(prefs);
    for (unsigned i = 0; i < n; i++) CFRelease(active[i]);
    if (st != LV_OK) {
        CFRelease(store);
        return st;
    }

    CFStringRef console = SCDynamicStoreKeyCreateConsoleUser(NULL);
    const void *watchKeys[] = { LV_IPV4_KEY, LV_IPV6_KEY, console };
    CFArrayRef wkeys = console ? CFArrayCreate(NULL, watchKeys, 3, &kCFTypeArrayCallBacks) : NULL;
    if (console) CFRelease(console);
    const void *watchPats[] = { CFSTR("Setup:/Network/Service/[^/]+/Proxies") };
    CFArrayRef wpats = CFArrayCreate(NULL, watchPats, 1, &kCFTypeArrayCallBacks);
    bool watchOK = wkeys && wpats &&
        SCDynamicStoreSetNotificationKeys(store, wkeys, wpats) &&
        SCDynamicStoreSetDispatchQueue(store, dispatch_get_main_queue());
    if (wkeys) CFRelease(wkeys);
    if (wpats) CFRelease(wpats);
    if (!watchOK) {
        CFRelease(store);
        proxy_lease.port = port;
        proxy_lease.active = true;
        proxy_release_lease(false);
        return LV_INTERFACE;
    }
    proxy_lease.active = true;
    proxy_lease.peer = peer;
    proxy_lease.port = port;
    proxy_lease.store = store;
    proxy_lease.generation++;
    LV_LOG("proxy: active on port %u (%u service(s))", port, proxy_lease.count);
    return LV_OK;
}

// ---------- XPC 分发 ----------

static void serve(xpc_connection_t peer,xpc_object_t request) {
    if (xpc_get_type(request)!=XPC_TYPE_DICTIONARY) {
        if (lease.peer==peer) release_lease();
        if (proxy_lease.peer==peer) proxy_release_lease(false);
        return;
    }
    xpc_object_t reply=xpc_dictionary_create_reply(request);
    if (!reply) return;
    uint64_t api=xpc_dictionary_get_uint64(request,"api");
    uint64_t op=xpc_dictionary_get_uint64(request,"op");
    bool console=console_user(peer);
    enum lv_status status;
    if (op==LV_PROXY_ENABLE || op==LV_PROXY_RESTORE) {
        uint64_t port=xpc_dictionary_get_uint64(request,"port");
        status=lv_proxy_allowed(api,op,proxy_lease.active,proxy_lease.peer==peer,console,port);
        if (status==LV_OK) {
            if (op==LV_PROXY_ENABLE) status=proxy_enable(peer,(uint16_t)port);
            else proxy_release_lease(false);
        }
    } else {
        // 对端已通过 XPC 内核级代码签名校验与当前控制台用户检查，免除重复密码弹窗。
        bool grant=(op==LV_PREPARE && api==LV_API && lease.state==LV_IDLE && console);
        status=lv_allowed(api,op,lease.state,lease.peer==peer,console,grant);
        if (status==LV_OK) {
            if (op==LV_PREPARE) status=prepare(peer,reply);
            if (op==LV_COMMIT) status=commit();
            if (op==LV_REFRESH) {
                status=read_path(reply);
                if (status==LV_OK) lease.refreshing=false;
            } else if (op==LV_RELEASE || status!=LV_OK) release_lease();
        }
    }
    LV_LOG("serve: op=%llu status=%d", op, status);
    xpc_dictionary_set_uint64(reply,"api",LV_API);
    xpc_dictionary_set_uint64(reply,"status",status);
    xpc_connection_send_message(peer,reply);
    xpc_release(reply);
}

int main(int argc,char **argv) {
    (void)argv;
    if (argc!=1 || geteuid()!=0 || getppid()!=1) return 2;
    // 收到系统终止信号时先归还全部系统代理与 TUN 租约再退出。
    signal(SIGTERM, SIG_IGN);
    dispatch_source_t term = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, dispatch_get_main_queue());
    dispatch_source_set_event_handler(term, ^{
        proxy_release_lease(false);
        lv_revoke();
        exit(0);
    });
    dispatch_resume(term);

    xpc_connection_t listener=xpc_connection_create_mach_service(LV_SERVICE,
        dispatch_get_main_queue(),XPC_CONNECTION_MACH_SERVICE_LISTENER);
    if (!listener || xpc_connection_set_peer_code_signing_requirement(listener,LV_CLIENT_REQ)!=0) return 3;
    xpc_connection_set_event_handler(listener,^(xpc_object_t obj){
        if (xpc_get_type(obj)!=XPC_TYPE_CONNECTION) {proxy_release_lease(false);lv_revoke();exit(1);}
        xpc_connection_t peer=(xpc_connection_t)obj;
        xpc_connection_set_target_queue(peer,dispatch_get_main_queue());
        xpc_connection_set_event_handler(peer,^(xpc_object_t message){serve(peer,message);});
        xpc_connection_activate(peer);
    });
    xpc_connection_activate(listener);
    idle_timeout();
    dispatch_main();
}
