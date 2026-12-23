#include <assert.h>
#include <stdio.h>
#include "../helper/Contract.h"
#include "../helper/Resolver.h"

int main(void) {
    char dns[][64]={"fe80::1%en0","fe80::1%15","fe80::1","192.0.2.53","2001:db8::53",
        "fe80::1%en1","fe80::1%150","fe80::1%","127.0.0.1%en0","2001:db8::53%en0",
        "fe80::1%en0%en1","host.example.test"};
    for (size_t i=0;i<sizeof(dns)/sizeof(dns[0]);i++) {
        assert(lv_dns_literal(dns[i],15,"en0")==(i<5));
        if(i<3) assert(!strcmp(dns[i],"fe80::1"));
    }
    assert(lv_interface("utun15","utun") && lv_interface("en0","en"));
    const char *invalid[]={"", "utun", "eth0", "utun-1", "utun0/foo", "utun55 -a", "utun1\n", "utun333333333333"};
    for(size_t i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++) assert(!lv_interface(invalid[i],"utun"));
    unsigned count=0;
    for (unsigned v=0; v<3; v++) for(unsigned op=0; op<=LV_UPGRADE+1; op++)
    for (unsigned state=0;state<3;state++)for (unsigned mask=0;mask<8;mask++) {
        bool owner=mask&1, console=mask&2, granted=mask&4;
        bool want= v==1 && ((op==LV_PREPARE && state==LV_IDLE && console && granted)
            || (op==LV_COMMIT && state==LV_READY && console && owner)
            || (op==LV_RELEASE && state!=LV_IDLE && owner)
            || (op==LV_IDENTIFY && state==LV_IDLE && console)
            || (op==LV_UPGRADE && state==LV_IDLE && console)
            || (op==LV_REFRESH && state==LV_ACTIVE && console && owner));
        assert((lv_allowed(v,op,state,owner,console,granted)==LV_OK)==want);
        count++;
    }
    const uint64_t ports[]={0,80,1023,1024,7890,65535,65536};
    for (unsigned v=0; v<3; v++) for(unsigned op=5; op<10; op++)
    for (unsigned active=0; active<2; active++) for(unsigned mask=0; mask<4; mask++)
    for (size_t pi=0; pi<sizeof(ports)/sizeof(ports[0]); pi++) {
        bool owner=mask&1, console=mask&2;
        uint64_t port=ports[pi];
        bool want = v==1 && ((op==LV_PROXY_ENABLE && !active && console && port>=1024 && port<=65535)
            || (op==LV_PROXY_RESTORE && active && owner)
            || (op==LV_PROXY_RECOVER && !active && console));
        assert((lv_proxy_allowed(v,op,active,owner,console,port)==LV_OK)==want);
        count++;
    }
    printf("Network service · %u authorization/state/proxy cases, fixed interface syntax passed\n",count);
}
