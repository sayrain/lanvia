#include <assert.h>
#include <stdio.h>
#include "../helper/Contract.h"

int main(void) {
    assert(lv_interface("utun15","utun") && lv_interface("en0","en"));
    const char *invalid[]={"", "utun", "eth0", "utun-1", "utun0/foo", "utun55 -a", "utun1\n", "utun333333333333"};
    for(size_t i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++) assert(!lv_interface(invalid[i],"utun"));
    unsigned count=0;
    for (unsigned v=0; v<3; v++) for(unsigned op=0; op<6; op++)
    for (unsigned state=0;state<3;state++)for (unsigned mask=0;mask<8;mask++) {
        bool owner=mask&1, console=mask&2, granted=mask&4;
        bool want= v==1 && ((op==1 && state==0 && console && granted)
            || (op==2 && state==1 && console && owner) || (op==3 && state!=0 && owner) || (op==4 && state==0 && console));
        assert((lv_allowed(v,op,state,owner,console,granted)==LV_OK)==want);
        count++;
    }
    printf("Network service · %u authorization/state cases, fixed interface syntax passed\n",count);
}
