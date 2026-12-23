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
#include <libproc.h>
#include <os/log.h>
#include "Contract.h"
#include "Resolver.h"
#include "PhysicalPath.h"
#include "ProxyTransaction.h"
#include "ProxyXPC.h"
#include "Upgrade.h"
#include "../internal/capture/routes_darwin.h"

// 仅输出固定摘要与状态码，不向共享临时路径写入诊断数据。
#define LV_LOG(fmt, ...) os_log(OS_LOG_DEFAULT, "lanvia-network: " fmt, ##__VA_ARGS__)

#ifndef LV_SERVICE
#error "The service namespace must be supplied by the bundle builder."
#endif
#ifndef LV_CLIENT_REQ
#error "The core signature must be pinned at build time."
#endif
#ifndef LV_SELF_REQ
#define LV_SELF_REQ ""
#endif
#ifndef LV_CORE_NAME
#define LV_CORE_NAME "lanvia-core"
#endif
#ifndef LV_HELPER_NAME
#define LV_HELPER_NAME "lanvia-network"
#endif
#ifndef LV_HELPER_BUILD
#define LV_HELPER_BUILD 0
#endif

#define LV_DNS_KEY CFSTR("State:/Network/Service/" LV_SERVICE "/DNS")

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

static lv_proxy_service proxy_lease={0};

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
            pgen==proxy_lease.generation && lv_proxy_svc_is_idle(&proxy_lease)) {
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

// ---------- Root 系统代理托管（零弹窗、双网卡支持、切网自动迁移、事务安全还原） ----------

static void *sc_prefs_create(void *ctx) {
    (void)ctx;
    return (void *)SCPreferencesCreate(NULL, CFSTR(LV_SERVICE), NULL);
}
static bool sc_prefs_lock(void *ctx, void *prefs) {
    (void)ctx;
    return SCPreferencesLock((SCPreferencesRef)prefs, true);
}
static void sc_prefs_unlock(void *ctx, void *prefs) {
    (void)ctx;
    SCPreferencesUnlock((SCPreferencesRef)prefs);
}
static void sc_prefs_sync(void *ctx, void *prefs) {
    (void)ctx;
    SCPreferencesSynchronize((SCPreferencesRef)prefs);
}
static bool sc_prefs_commit(void *ctx, void *prefs) {
    (void)ctx;
    return SCPreferencesCommitChanges((SCPreferencesRef)prefs);
}
static bool sc_prefs_apply(void *ctx, void *prefs) {
    (void)ctx;
    return SCPreferencesApplyChanges((SCPreferencesRef)prefs);
}
static void sc_prefs_release(void *ctx, void *prefs) {
    (void)ctx;
    if (prefs) CFRelease((SCPreferencesRef)prefs);
}
static enum lv_proto_status sc_proto_open(void *ctx, void *prefs, CFStringRef serviceID, void **protoOut, bool *enabledOut) {
    (void)ctx;
    if (protoOut) *protoOut = NULL;
    if (enabledOut) *enabledOut = false;
    SCNetworkServiceRef svc = SCNetworkServiceCopy((SCPreferencesRef)prefs, serviceID);
    if (!svc) {
        int err = SCError();
        return (err == kSCStatusNoKey) ? LV_PROTO_ABSENT : LV_PROTO_ERROR;
    }
    bool svcOn = SCNetworkServiceGetEnabled(svc);
    SCNetworkProtocolRef proto = SCNetworkServiceCopyProtocol(svc, kSCNetworkProtocolTypeProxies);
    CFRelease(svc);
    if (!proto) {
        int err = SCError();
        return (err == kSCStatusNoKey) ? LV_PROTO_ABSENT : LV_PROTO_ERROR;
    }
    if (enabledOut) *enabledOut = svcOn && SCNetworkProtocolGetEnabled(proto);
    if (protoOut) *protoOut = (void *)proto;
    else CFRelease(proto);
    return LV_PROTO_OK;
}
static void sc_proto_close(void *ctx, void *proto) {
    (void)ctx;
    if (proto) CFRelease((SCNetworkProtocolRef)proto);
}
static enum lv_proto_status sc_proto_get(void *ctx, void *proto, CFDictionaryRef *cfgOut) {
    (void)ctx;
    CFDictionaryRef cfg = SCNetworkProtocolGetConfiguration((SCNetworkProtocolRef)proto);
    if (!cfg) {
        int err = SCError();
        if (err != kSCStatusOK && err != kSCStatusNoKey) {
            if (cfgOut) *cfgOut = NULL;
            return LV_PROTO_ERROR;
        }
    }
    if (cfgOut) *cfgOut = cfg;
    return LV_PROTO_OK;
}
static bool sc_proto_set(void *ctx, void *proto, CFDictionaryRef cfg) {
    (void)ctx;
    return SCNetworkProtocolSetConfiguration((SCNetworkProtocolRef)proto, cfg);
}
static enum lv_proto_status sc_live_proxies_get(void *ctx, CFDictionaryRef *cfgOut) {
    (void)ctx;
    if (cfgOut) *cfgOut = NULL;
    CFDictionaryRef live = SCDynamicStoreCopyProxies(NULL);
    if (!live) {
        int err = SCError();
        if (err != kSCStatusOK && err != kSCStatusNoKey) {
            return LV_PROTO_ERROR;
        }
        return LV_PROTO_OK;
    }
    if (cfgOut) *cfgOut = live;
    else CFRelease(live);
    return LV_PROTO_OK;
}
static unsigned sc_list_services(void *ctx, void *prefs, CFStringRef out[], unsigned maxCount) {
    (void)ctx;
    if (!prefs || !out || maxCount == 0) return 0;
    CFArrayRef all = SCNetworkServiceCopyAll((SCPreferencesRef)prefs);
    if (!all) return 0;
    unsigned count = 0;
    CFIndex total = CFArrayGetCount(all);
    for (CFIndex i = 0; i < total && count < maxCount; i++) {
        SCNetworkServiceRef svc = (SCNetworkServiceRef)CFArrayGetValueAtIndex(all, i);
        if (!svc || !SCNetworkServiceGetEnabled(svc)) continue;
        CFStringRef sid = SCNetworkServiceGetServiceID(svc);
        if (!sid || CFStringGetLength(sid) == 0 || CFStringGetLength(sid) > 128) continue;
        out[count++] = (CFStringRef)CFRetain(sid);
    }
    CFRelease(all);
    return count;
}

static const lv_sc_ops kLiveSC = {
    .ctx = NULL,
    .prefs_create = sc_prefs_create,
    .prefs_lock = sc_prefs_lock,
    .prefs_unlock = sc_prefs_unlock,
    .prefs_sync = sc_prefs_sync,
    .prefs_commit = sc_prefs_commit,
    .prefs_apply = sc_prefs_apply,
    .prefs_release = sc_prefs_release,
    .proto_open = sc_proto_open,
    .proto_close = sc_proto_close,
    .proto_get = sc_proto_get,
    .proto_set = sc_proto_set,
    .live_proxies_get = sc_live_proxies_get,
    .list_services = sc_list_services,
};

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
            (lv_interface(ifname, "en") || lv_interface(ifname, "bridge"))) {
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

static void proxy_changed(SCDynamicStoreRef store, CFArrayRef keys, void *context);

static void *live_watcher_open(void *ctx) {
    (void)ctx;
    return (void *)SCDynamicStoreCreate(NULL, CFSTR(LV_SERVICE ".proxy"), proxy_changed, NULL);
}
static bool live_watcher_start(void *ctx, void *watcher) {
    (void)ctx;
    SCDynamicStoreRef store = (SCDynamicStoreRef)watcher;
    CFStringRef console = SCDynamicStoreKeyCreateConsoleUser(NULL);
    const void *watchKeys[] = { LV_IPV4_KEY, LV_IPV6_KEY, console };
    CFArrayRef wkeys = console ? CFArrayCreate(NULL, watchKeys, 3, &kCFTypeArrayCallBacks) : NULL;
    if (console) CFRelease(console);
    const void *watchPats[] = { CFSTR("Setup:/Network/Service/[^/]+/Proxies") };
    CFArrayRef wpats = CFArrayCreate(NULL, watchPats, 1, &kCFTypeArrayCallBacks);
    bool ok = wkeys && wpats &&
        SCDynamicStoreSetNotificationKeys(store, wkeys, wpats) &&
        SCDynamicStoreSetDispatchQueue(store, dispatch_get_main_queue());
    if (wkeys) CFRelease(wkeys);
    if (wpats) CFRelease(wpats);
    return ok;
}
static void live_watcher_close(void *ctx, void *watcher) {
    (void)ctx;
    if (!watcher) return;
    SCDynamicStoreRef store = (SCDynamicStoreRef)watcher;
    SCDynamicStoreSetDispatchQueue(store, NULL);
    CFRelease(store);
}
static unsigned live_collect_services(void *ctx, void *watcher, CFStringRef out[LV_MAX_PROXY_SERVICES]) {
    (void)ctx;
    return collect_primary_services((SCDynamicStoreRef)watcher, out);
}
static bool live_is_console(void *ctx, void *peer) {
    (void)ctx;
    return peer && console_user((xpc_connection_t)peer);
}
static void live_notify_peer(void *ctx, void *peer, enum lv_proxy_notice notice) {
    (void)ctx;
    if (!peer) return;
    xpc_object_t note = lv_proxy_make_notice(notice);
    if (!note) return;
    xpc_connection_send_message((xpc_connection_t)peer, note);
    xpc_release(note);
}
static void live_cancel_peer(void *ctx, void *peer) {
    (void)ctx;
    if (peer) xpc_connection_cancel((xpc_connection_t)peer);
}
static void live_schedule_retry(void *ctx);
static void live_on_idle(void *ctx) {
    (void)ctx;
    idle_timeout();
}

static const lv_proxy_host_ops kLiveHost = {
    .ctx = NULL,
    .sc = &kLiveSC,
    .watcher_open = live_watcher_open,
    .watcher_start = live_watcher_start,
    .watcher_close = live_watcher_close,
    .collect_services = live_collect_services,
    .is_console = live_is_console,
    .notify_peer = live_notify_peer,
    .cancel_peer = live_cancel_peer,
    .schedule_retry = live_schedule_retry,
    .on_idle = live_on_idle,
};

static void live_schedule_retry(void *ctx) {
    (void)ctx;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        enum lv_status st = lv_proxy_svc_retry_tick(&proxy_lease, &kLiveHost);
        LV_LOG("proxy: retry tick status=%d remaining=%u", st, proxy_lease.txn.count);
    });
}

static void proxy_changed(SCDynamicStoreRef store, CFArrayRef keys, void *context) {
    (void)keys; (void)context;
    bool thirdParty = false;
    enum lv_migrate_outcome outcome = lv_proxy_svc_network_changed(&proxy_lease, &kLiveHost, (void *)store, &thirdParty);
    if (outcome == LV_MIGRATE_APPLIED) {
        LV_LOG("proxy: migrated to %u active service(s)", proxy_lease.txn.count);
    } else if (outcome == LV_MIGRATE_NO_SERVICE) {
        LV_LOG("proxy: no eligible active service after network switch, lease released");
    } else if (outcome == LV_MIGRATE_FAILED) {
        LV_LOG("proxy: %s", thirdParty ? "third-party change detected" : "migration failed, lease released");
    }
}

// ---------- XPC 分发 ----------

static void serve(xpc_connection_t peer,xpc_object_t request) {
    if (xpc_get_type(request)!=XPC_TYPE_DICTIONARY) {
        if (lease.peer==peer) release_lease();
        lv_proxy_svc_peer_disconnected(&proxy_lease, &kLiveHost, (void *)peer);
        return;
    }
    xpc_object_t reply=xpc_dictionary_create_reply(request);
    if (!reply) return;
    uint64_t api=xpc_dictionary_get_uint64(request,"api");
    uint64_t op=xpc_dictionary_get_uint64(request,"op");
    bool console=console_user(peer);
    enum lv_status status;
    bool exitAfterUpgrade = false;
    if (op==LV_PROXY_ENABLE || op==LV_PROXY_RESTORE || op==LV_PROXY_RECOVER) {
        uint64_t port=xpc_dictionary_get_uint64(request,"port");
        enum lv_recover_outcome outcome = LV_RECOVER_UNCONFIRMED;
        uint16_t residualPort = 0;
        status=lv_proxy_svc_handle_request_detail(&proxy_lease, &kLiveHost, api, op, (void *)peer, console, port, &outcome, &residualPort);
        if (status==LV_OK && (op==LV_PROXY_RESTORE || op==LV_PROXY_RECOVER)) {
            lv_proxy_fill_recover_reply(reply, outcome, residualPort);
        }
    } else if (op==LV_UPGRADE) {
        status=lv_allowed(api,op,lease.state,lease.peer==peer,console,false);
        if (status==LV_OK && !lv_proxy_svc_is_idle(&proxy_lease)) {
            status=LV_BUSY;
        }
        if (status==LV_OK) {
            char callerPath[PROC_PIDPATHINFO_MAXSIZE] = {0};
            pid_t pid = xpc_connection_get_pid(peer);
            if (pid <= 1 || proc_pidpath(pid, callerPath, sizeof(callerPath)) <= 0) {
                status = LV_PERMISSION;
            } else {
                status = lv_upgrade_execute(
                    callerPath, LV_CORE_NAME, LV_HELPER_NAME,
                    "/Library/PrivilegedHelperTools/" LV_SERVICE,
                    LV_SELF_REQ, (uint64_t)LV_HELPER_BUILD, (uint64_t)LV_PROTO_REV
                );
                if (status == LV_OK) {
                    exitAfterUpgrade = true;
                }
            }
        }
    } else {
        // 对端已通过 XPC 内核级代码签名校验与当前控制台用户检查，免除重复密码弹窗。
        bool grant=(op==LV_PREPARE && api==LV_API && lease.state==LV_IDLE && console);
        status=lv_allowed(api,op,lease.state,lease.peer==peer,console,grant);
        if (op==LV_IDENTIFY && (status==LV_OK || status==LV_BUSY)) {
            xpc_dictionary_set_uint64(reply,"proto",LV_PROTO_REV);
            xpc_dictionary_set_uint64(reply,"build",(uint64_t)LV_HELPER_BUILD);
        }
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
    if (exitAfterUpgrade) {
        // 等回复送达后优雅退场，交由 launchd 按需拉起已原子替换的新版后台服务。
        xpc_connection_send_barrier(peer, ^{
            dispatch_async(dispatch_get_main_queue(), ^{
                if (lease.state == LV_IDLE && lv_proxy_svc_is_idle(&proxy_lease)) {
                    exit(0);
                }
            });
        });
    }
}

int main(int argc,char **argv) {
    (void)argv;
    if (argc!=1 || geteuid()!=0 || getppid()!=1) return 2;
    // 收到系统终止信号时先归还全部系统代理与 TUN 租约再退出。
    signal(SIGTERM, SIG_IGN);
    dispatch_source_t term = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, dispatch_get_main_queue());
    dispatch_source_set_event_handler(term, ^{
        (void)lv_proxy_svc_release(&proxy_lease, &kLiveHost, LV_RELEASE_EXPLICIT, NULL);
        lv_revoke();
        exit(0);
    });
    dispatch_resume(term);

    xpc_connection_t listener=xpc_connection_create_mach_service(LV_SERVICE,
        dispatch_get_main_queue(),XPC_CONNECTION_MACH_SERVICE_LISTENER);
    if (!listener || xpc_connection_set_peer_code_signing_requirement(listener,LV_CLIENT_REQ)!=0) return 3;
    xpc_connection_set_event_handler(listener,^(xpc_object_t obj){
        if (xpc_get_type(obj)!=XPC_TYPE_CONNECTION) {
            (void)lv_proxy_svc_release(&proxy_lease, &kLiveHost, LV_RELEASE_EXPLICIT, NULL);
            lv_revoke();
            exit(1);
        }
        xpc_connection_t peer=(xpc_connection_t)obj;
        xpc_connection_set_target_queue(peer,dispatch_get_main_queue());
        xpc_connection_set_event_handler(peer,^(xpc_object_t message){serve(peer,message);});
        xpc_connection_activate(peer);
    });
    xpc_connection_activate(listener);
    idle_timeout();
    dispatch_main();
}
