#ifndef LANVIA_PHYSICAL_PATH_H
#define LANVIA_PHYSICAL_PATH_H

#include <CoreFoundation/CoreFoundation.h>
#include "Contract.h"

// Read and compare a single Dynamic Store snapshot. The primary interface
// can stay en0 across Wi-Fi networks with the same DNS servers.
#define LV_IPV4_KEY CFSTR("State:/Network/Global/IPv4")
#define LV_IPV6_KEY CFSTR("State:/Network/Global/IPv6")
#define LV_SERVERS_KEY CFSTR("State:/Network/Global/DNS")
#define LV_STATE_PATTERN CFSTR("State:/Network/Service/[^/]+/(IPv4|IPv6|DNS)")
#define LV_SETUP_PATTERN CFSTR("Setup:/Network/Service/[^/]+/DNS")

typedef struct {
    unsigned v4,v6;
    CFDictionaryRef values;
} lv_path;

// 8 秒只限制内核响应通知的时间。断网时内核会继续重试，路径恢复（即便与原来
// 一致）也要发出新通知。ticket 跨租约递增，避免旧定时器撤销新会话。
typedef struct {
    enum { LV_PATH_CURRENT, LV_PATH_WAITING, LV_PATH_OFFLINE } state;
    uint64_t ticket;
} lv_path_watch;

static inline bool lv_path_notify(lv_path_watch *watch,bool available,bool same) {
    if(watch->state==LV_PATH_WAITING)return false;
    if(watch->state==LV_PATH_OFFLINE ? !available : same)return false;
    watch->state=LV_PATH_WAITING;
    watch->ticket++;
    return true;
}

static inline void lv_path_reply(lv_path_watch *watch,enum lv_status status) {
    if(status==LV_OK)watch->state=LV_PATH_CURRENT;
    else if(status==LV_PATH || status==LV_DNS)watch->state=LV_PATH_OFFLINE;
}

static inline bool lv_path_expired(lv_path_watch watch,uint64_t ticket) {
    return watch.state==LV_PATH_WAITING && watch.ticket==ticket;
}

static inline CFTypeRef lv_field(CFTypeRef object,CFStringRef key,CFTypeID type) {
    if(!object || CFGetTypeID(object)!=CFDictionaryGetTypeID()) return NULL;
    CFTypeRef value=CFDictionaryGetValue(object,key);
    return value && CFGetTypeID(value)==type ? value : NULL;
}

static inline CFArrayRef lv_addresses(CFDictionaryRef dns) {
    CFArrayRef v=lv_field(dns,CFSTR("ServerAddresses"),CFArrayGetTypeID());
    return v && CFArrayGetCount(v)>0 ? v : NULL;
}

// The only upstream source is the system configuration. If our own temporary
// DNS is mirrored globally, recover the primary service's configured DNS
// (manual before DHCP). Never replace a third-party resolver or add a probe.
static inline CFArrayRef lv_service_servers(CFDictionaryRef all,CFStringRef service) {
    const CFStringRef roots[]={CFSTR("Setup"),CFSTR("State")};
    for(unsigned i=0;i<2;i++) {
        CFStringRef key=CFStringCreateWithFormat(NULL,NULL,CFSTR("%@:/Network/Service/%@/DNS"),roots[i],service);
        if(!key)return NULL;
        CFArrayRef v=lv_addresses(CFDictionaryGetValue(all,key));
        CFRelease(key);
        if(v)return v;
    }
    return NULL;
}

static inline enum lv_status lv_copy_path(CFDictionaryRef all,CFArrayRef owned,
        unsigned (*lookup)(const char *),lv_path *out) {
    if(!all)return LV_PATH;
    const CFStringRef global[]={LV_IPV4_KEY,LV_IPV6_KEY};
    const CFStringRef families[]={CFSTR("IPv4"),CFSTR("IPv6")};
    CFMutableDictionaryRef selected=CFDictionaryCreateMutable(NULL,0,
        &kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    if(!selected)return LV_PATH;
    enum lv_status failure=LV_PATH;
    unsigned indices[2]={0};
    CFArrayRef servers=lv_addresses(CFDictionaryGetValue(all,LV_SERVERS_KEY));
    bool mirrored=servers && owned && CFEqual(servers,owned);
    if(mirrored)servers=NULL;
    for(unsigned i=0;i<2;i++){
        CFDictionaryRef route=CFDictionaryGetValue(all,global[i]);
        if(!route)continue;
        if(CFGetTypeID(route)!=CFDictionaryGetTypeID())goto fail;
        if(!CFDictionaryGetCount(route))continue;
        CFStringRef name=lv_field(route,CFSTR("PrimaryInterface"),CFStringGetTypeID());
        char text[IFNAMSIZ];
        if(!name || !CFStringGetCString(name,text,sizeof(text),kCFStringEncodingUTF8))goto fail;
        // A tunnel owning the primary route is a conflict, not pending DHCP.
        if(lv_interface(text,"utun") || lv_interface(text,"tun")) {
            failure=LV_CONFLICT;
            goto fail;
        }
        if(!lv_interface(text,"en") || !(indices[i]=lookup(text)))goto fail;
        CFDictionarySetValue(selected,global[i],route);
        CFStringRef service=lv_field(route,CFSTR("PrimaryService"),CFStringGetTypeID());
        if(!service)continue;
        if(CFStringGetLength(service)>128 || CFStringFind(service,CFSTR("/"),0).location!=kCFNotFound)goto fail;
        CFStringRef key=CFStringCreateWithFormat(NULL,NULL,CFSTR("State:/Network/Service/%@/%@"),service,families[i]);
        if(!key)goto fail;
        CFDictionaryRef data=CFDictionaryGetValue(all,key);
        CFArrayRef addresses=lv_field(data,CFSTR("Addresses"),CFArrayGetTypeID());
        if(addresses && CFArrayGetCount(addresses)>0) {
            // Secondary privacy addresses may rotate without a path change.
            CFDictionarySetValue(selected,key,CFArrayGetValueAtIndex(addresses,0));
        }
        CFRelease(key);
        if(!servers && mirrored)servers=lv_service_servers(all,service);
    }
    if(!indices[0] && !indices[1])goto fail;
    failure=LV_DNS;
    if(!servers || CFArrayGetCount(servers)>LV_DNS_MAX || (owned && CFEqual(servers,owned)))goto fail;
    CFDictionarySetValue(selected,LV_SERVERS_KEY,servers);
    *out=(lv_path){.v4=indices[0],.v6=indices[1],.values=selected};
    return LV_OK;
fail:
    CFRelease(selected);
    return failure;
}

static inline bool lv_same_path(lv_path a,lv_path b) {
    return a.v4==b.v4 && a.v6==b.v6 && a.values && b.values && CFEqual(a.values,b.values);
}
#endif
