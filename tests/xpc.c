// Anonymous XPC endpoints inside a test process. No launchd registration,
// privileges, persistent services, user files or network configuration.
#include <xpc/xpc.h>
#include <dispatch/dispatch.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/socket.h>
#include "../internal/capture/wake_darwin.h"

static _Atomic int delivered;
static const char *wrong="identifier \"local.lanvia.qa.xpc\" and cdhash H\"0000000000000000000000000000000000000000\"";

static int attempt(const char *server_requirement,const char *client_requirement,int expect) {
    atomic_store(&delivered,0);
    xpc_connection_t listener=xpc_connection_create(NULL,NULL);
    if(!listener || xpc_connection_set_peer_code_signing_requirement(listener,server_requirement))return 4;
    xpc_connection_set_event_handler(listener,^(xpc_object_t event){
        if(xpc_get_type(event)!=XPC_TYPE_CONNECTION)return;
        xpc_connection_t peer=(xpc_connection_t)event;
        xpc_connection_set_event_handler(peer,^(xpc_object_t request){
            if(xpc_get_type(request)!=XPC_TYPE_DICTIONARY)return;
            if(xpc_connection_get_euid(peer)!=geteuid())return;
            atomic_fetch_add(&delivered,1);
            xpc_object_t response=xpc_dictionary_create_reply(request);
            if(!response)return;
            int data[2];
            if(pipe(data))exit(12);
            xpc_dictionary_set_fd(response,"device",data[0]);
            if(write(data[1],"x",1)!=1)exit(13);
            close(data[1]);close(data[0]);
            if(expect==1) {
                xpc_object_t note=xpc_dictionary_create_empty();
                xpc_dictionary_set_uint64(note,"api",LV_API);
                xpc_dictionary_set_bool(note,"pathChanged",true);
                xpc_connection_send_message(peer,note);
                xpc_release(note);
            }
            xpc_connection_send_message(peer,response);
            xpc_release(response);
        });
        xpc_connection_activate(peer);
    });
    xpc_connection_activate(listener);
    xpc_endpoint_t endpoint=xpc_endpoint_create(listener);
    xpc_connection_t client=xpc_connection_create_from_endpoint(endpoint);
    xpc_release(endpoint);
    if(!client || xpc_connection_set_peer_code_signing_requirement(client,client_requirement))return 5;
    int events[2];
    if(!lv_event_pipe(events))return 9;
    int writer=events[1];
    dispatch_semaphore_t notified=dispatch_semaphore_create(0);
    xpc_connection_set_event_handler(client,^(xpc_object_t event){
        if(event==XPC_ERROR_CONNECTION_INVALID)close(writer);
        else if(lv_notify(writer,event))dispatch_semaphore_signal(notified);
    });
    xpc_connection_activate(client);
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    __block int ok=0;
    xpc_object_t req=xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(req,"api",1);
    xpc_connection_send_message_with_reply(client,req,dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^(xpc_object_t response){
        if(xpc_get_type(response)==XPC_TYPE_DICTIONARY){
            int fd=xpc_dictionary_dup_fd(response,"device");
            char byte=0;
            if(fd>=0 && read(fd,&byte,1)==1 && byte=='x')ok=1;
            if(fd>=0)close(fd);
        }else if(response==XPC_ERROR_PEER_CODE_SIGNING_REQUIREMENT){ok=2;}
        dispatch_semaphore_signal(done);
    });
    xpc_release(req);
    long timeout=dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC*2));
    if(expect==1) {
        char byte=0;
        if(dispatch_semaphore_wait(notified,dispatch_time(DISPATCH_TIME_NOW,NSEC_PER_SEC)) ||
           read(events[0],&byte,1)!=1 || byte!=1)return 10;
    }
    close(events[0]);
    xpc_connection_cancel(client);xpc_release(client);
    if(expect==1)dispatch_release(notified);
    if(!timeout)dispatch_release(done);
    xpc_connection_cancel(listener);xpc_release(listener);
    printf("XPC scenario %d: delivered=%d result=%d timeout=%ld\n",expect,delivered,ok,timeout);
    if(expect==1 && (delivered!=1 || ok!=1 || timeout))return 6;
    if(expect==2 && (delivered!=0 || ok==1))return 7;
    if(expect==3 && (delivered!=1 || ok!=2 || timeout))return 8;
    return 0;
}
int main(int argc,char **argv){
    if(argc!=2 || strlen(argv[1])!=40 || geteuid()==0)return 1;
    char valid[128];
    snprintf(valid,sizeof(valid),"identifier \"local.lanvia.qa.xpc\" and cdhash H\"%s\"",argv[1]);
    // Stale writes must not terminate the core after the session is closed.
    int p[2];
    if(!lv_event_pipe(p))return 14;
    xpc_object_t note=xpc_dictionary_create_empty();
    xpc_dictionary_set_bool(note,"pathChanged",true);
    if(lv_notify(p[1],note))return 15;
    xpc_dictionary_set_uint64(note,"api",LV_API);
    close(p[0]);
    if(lv_notify(p[1],note))return 16;
    close(p[1]);xpc_release(note);
    int code=attempt(valid,valid,1);
    if(!code)code=attempt(wrong,valid,2);
    if(!code)code=attempt(valid,wrong,3);
    return code;
}
