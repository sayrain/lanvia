// Pure Dynamic Store fixtures. No interfaces, DNS queries or route changes.
#include "../helper/PhysicalPath.h"
#include <assert.h>
#include <stdio.h>
static unsigned index_for(const char *name) {
    return !strcmp(name,"en0")?4:!strcmp(name,"en1")?5:0;
}
static CFDictionaryRef single(CFStringRef key,CFTypeRef value) {
    return CFDictionaryCreate(NULL,(const void **)&key,&value,1,
        &kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
}
static void set_route(CFMutableDictionaryRef store,CFStringRef iface,CFStringRef router) {
    const void *keys[]={CFSTR("PrimaryService"),CFSTR("PrimaryInterface"),CFSTR("Router")};
    const void *values[]={CFSTR("test"),iface,router};
    CFDictionaryRef route=CFDictionaryCreate(NULL,keys,values,3,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(store,LV_IPV4_KEY,route);
    CFRelease(route);
}
static void set_list(CFMutableDictionaryRef store,CFStringRef key,CFStringRef field,CFStringRef address) {
    CFArrayRef values=CFArrayCreate(NULL,(const void **)&address,1,&kCFTypeArrayCallBacks);
    CFDictionaryRef list=single(field,values);
    CFDictionarySetValue(store,key,list);
    CFRelease(list);
    CFRelease(values);
}
static void test_path_watch(void) {
    lv_path_watch watch={0};
    assert(!lv_path_notify(&watch,true,true));
    assert(lv_path_notify(&watch,false,false));
    uint64_t first=watch.ticket;
    assert(!lv_path_notify(&watch,false,false));
    assert(lv_path_expired(watch,first)); // 未应答时仍须回收。
    lv_path_reply(&watch,LV_PERMISSION);
    assert(lv_path_expired(watch,first));
    lv_path_reply(&watch,LV_PATH);
    assert(!lv_path_expired(watch,first));
    assert(!lv_path_notify(&watch,false,false));
    // 断网后回到同一网卡及 DNS，也应唤醒退避中的内核。
    assert(lv_path_notify(&watch,true,true));
    uint64_t second=watch.ticket;
    assert(!lv_path_expired(watch,first) && lv_path_expired(watch,second));
    lv_path_reply(&watch,LV_DNS);
    assert(!lv_path_expired(watch,second));
    assert(!lv_path_notify(&watch,false,false));
    assert(lv_path_notify(&watch,true,false));
    lv_path_reply(&watch,LV_OK);
    assert(!lv_path_expired(watch,watch.ticket));
    assert(!lv_path_notify(&watch,true,true));
    assert(lv_path_notify(&watch,true,false));
    assert(lv_path_expired(watch,watch.ticket));
}
int main(void) {
    test_path_watch();
    CFMutableDictionaryRef store=CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    const CFStringRef addresses=CFSTR("State:/Network/Service/test/IPv4");
    const CFStringRef manual=CFSTR("Setup:/Network/Service/test/DNS");
    const CFStringRef dhcp=CFSTR("State:/Network/Service/test/DNS");
    const CFStringRef servers=CFSTR("ServerAddresses");
    const CFStringRef original=CFSTR("192.0.2.53");
    const CFStringRef own=CFSTR("198.18.0.1");
    CFArrayRef owned=CFArrayCreate(NULL,(const void **)&own,1,&kCFTypeArrayCallBacks);
    lv_path a={0},b={0};
    assert(lv_copy_path(store,NULL,index_for,&a)==LV_PATH);
    set_route(store,CFSTR("en0"),CFSTR("192.0.2.1"));
    assert(lv_copy_path(store,NULL,index_for,&a)==LV_DNS);
    set_list(store,LV_SERVERS_KEY,servers,original);
    set_list(store,addresses,CFSTR("Addresses"),CFSTR("192.0.2.11"));
    assert(lv_copy_path(store,NULL,index_for,&a)==LV_OK && a.v4==4 && a.v6==0);
    set_list(store,dhcp,servers,CFSTR("fe80::1%en0"));
    set_list(store,manual,servers,original);
    set_list(store,LV_SERVERS_KEY,servers,own);
    assert(lv_copy_path(store,owned,index_for,&b)==LV_OK && lv_same_path(a,b));
    CFRelease(b.values);
    CFDictionaryRemoveValue(store,manual);
    assert(lv_copy_path(store,owned,index_for,&b)==LV_OK && !lv_same_path(a,b));
    CFRelease(b.values);
    CFDictionaryRemoveValue(store,dhcp);
    assert(lv_copy_path(store,owned,index_for,&b)==LV_DNS);
    set_list(store,LV_SERVERS_KEY,servers,original);
    set_list(store,addresses,CFSTR("Addresses"),CFSTR("192.0.2.99"));
    assert(lv_copy_path(store,owned,index_for,&b)==LV_OK && !lv_same_path(a,b));
    CFRelease(b.values);
    set_list(store,addresses,CFSTR("Addresses"),CFSTR("192.0.2.11"));
    set_route(store,CFSTR("en0"),CFSTR("192.0.2.254"));
    assert(lv_copy_path(store,owned,index_for,&b)==LV_OK && !lv_same_path(a,b));
    CFRelease(b.values);
    set_route(store,CFSTR("en1"),CFSTR("192.0.2.1"));
    assert(lv_copy_path(store,owned,index_for,&b)==LV_OK && b.v4==5 && !lv_same_path(a,b));
    CFRelease(b.values);
    set_route(store,CFSTR("en2"),CFSTR("192.0.2.1"));
    assert(lv_copy_path(store,owned,index_for,&b)==LV_PATH);
    set_route(store,CFSTR("utun7"),CFSTR("192.0.2.1"));
    assert(lv_copy_path(store,owned,index_for,&b)==LV_CONFLICT);
    set_route(store,CFSTR("tun0"),CFSTR("192.0.2.1"));
    assert(lv_copy_path(store,owned,index_for,&b)==LV_CONFLICT);
    CFDictionaryRemoveValue(store,LV_IPV4_KEY);
    CFDictionaryRef v6=single(CFSTR("PrimaryInterface"),CFSTR("en0"));
    CFDictionarySetValue(store,LV_IPV6_KEY,v6);
    CFRelease(v6);
    assert(lv_copy_path(store,NULL,index_for,&b)==LV_OK && b.v6==4 && b.v4==0);
    CFRelease(b.values);
    CFRelease(a.values);CFRelease(owned);CFRelease(store);
    puts("Physical path fixtures · service DNS, same-interface transitions and dual-stack selection passed");
    return 0;
}
