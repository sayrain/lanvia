//go:build darwin && cgo

#include <xpc/xpc.h>
#include <dispatch/dispatch.h>
#include <stdatomic.h>
#include <unistd.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <stdlib.h>
#include "peer_darwin.h"
#include "wake_darwin.h"

// 超时请求仍可能收到 XPC 回调；采用原子引用计数由调用方与回调方共同管理生命周期。
struct pending {
    _Atomic unsigned owners;
    dispatch_semaphore_t signal;
    xpc_object_t answer;
};

static void drop(struct pending *p) {
    if(atomic_fetch_sub(&p->owners,1)==1){
        if(p->answer) xpc_release(p->answer);
        dispatch_release(p->signal);
        free(p);
    }
}

static int exchange_ext(xpc_connection_t c,unsigned op,const void *ticket,uint64_t port,xpc_object_t *answer) {
    struct pending *p=calloc(1,sizeof(*p));
    if (!p) return LV_LOST;
    p->owners=2;
    p->signal=dispatch_semaphore_create(0);
    xpc_object_t request=xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(request,"api",LV_API);
    xpc_dictionary_set_uint64(request,"op",op);
    if(ticket) xpc_dictionary_set_data(request,"authorization",ticket,LV_AUTH_BYTES);
    if(port>0) xpc_dictionary_set_uint64(request,"port",port);
    xpc_connection_send_message_with_reply(c,request,dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^(xpc_object_t response){
        p->answer=xpc_retain(response);
        dispatch_semaphore_signal(p->signal);
        drop(p);
    });
    xpc_release(request);
    int status=LV_LOST;
    int timeout=(op==LV_RELEASE || op==LV_PROXY_RESTORE || op==LV_PROXY_RECOVER) ? 3 : (op==LV_REFRESH || op==LV_IDENTIFY ? 2 : 7);
    if (!dispatch_semaphore_wait(p->signal,dispatch_time(DISPATCH_TIME_NOW,timeout*NSEC_PER_SEC))) {
        xpc_object_t r=p->answer;
        if (r==XPC_ERROR_PEER_CODE_SIGNING_REQUIREMENT) status=LV_IDENTITY;
        else if (xpc_get_type(r)==XPC_TYPE_DICTIONARY && xpc_connection_get_euid(c)==0 &&
                xpc_dictionary_get_uint64(r,"api")==LV_API &&
                xpc_dictionary_get_value(r,"status") &&
                xpc_get_type(xpc_dictionary_get_value(r,"status"))==XPC_TYPE_UINT64) {
            uint64_t value=xpc_dictionary_get_uint64(r,"status");
            if (value<=LV_LAST_STATUS) status=(int)value;
            if (status==LV_OK && answer) *answer=xpc_retain(r);
        }
    }
    drop(p);
    return status;
}

static int exchange(xpc_connection_t c,unsigned op,const void *ticket,xpc_object_t *answer) {
    return exchange_ext(c,op,ticket,0,answer);
}

static int decode_path(lv_link *link,xpc_object_t r) {
    uint64_t v4=xpc_dictionary_get_uint64(r,"v4"),v6=xpc_dictionary_get_uint64(r,"v6");
    if (v4>INT32_MAX || v6>INT32_MAX || (!v4 && !v6)) return LV_CONFLICT;
    link->v4=(unsigned)v4;link->v6=(unsigned)v6;
    xpc_object_t servers=xpc_dictionary_get_value(r,"dns");
    if(!servers || xpc_get_type(servers)!=XPC_TYPE_ARRAY || !xpc_array_get_count(servers)
        || xpc_array_get_count(servers)>LV_DNS_MAX) return LV_DNS;
    link->count=(unsigned)xpc_array_get_count(servers);
    for(unsigned i=0;i<link->count;i++){
        const char *text=xpc_array_get_string(servers,i);
        if(!text || strlcpy(link->dns[i],text,INET6_ADDRSTRLEN)>=INET6_ADDRSTRLEN) return LV_DNS;
    }
    return LV_OK;
}

static int decode_link(lv_link *link,xpc_object_t r) {
    const char *name=xpc_dictionary_get_string(r,"name");
    if (!name || !lv_interface(name,"utun")) return LV_INTERFACE;
    strlcpy(link->name,name,sizeof(link->name));
    int status=decode_path(link,r);
    if(status!=LV_OK)return status;
    int fd=xpc_dictionary_dup_fd(r,"device");
    if(fd<0)return LV_LOST;
    int flags=fcntl(fd,F_GETFL);
    if(flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0 || fcntl(fd,F_SETFD,FD_CLOEXEC)<0){
        close(fd);
        return LV_LOST;
    }
    link->device=fd;
    return LV_OK;
}

int lv_open(lv_link *link,const char *service,const char *requirement,const void *ticket) {
    int events[2];
    if (!lv_event_pipe(events))return LV_LOST;
    int writer=events[1];
    xpc_connection_t c=xpc_connection_create_mach_service(service,NULL,XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
    if(!c) {close(events[0]);close(writer);return LV_UNSUPPORTED;}
    xpc_connection_set_event_handler(c,^(xpc_object_t event){
        if(event==XPC_ERROR_CONNECTION_INVALID)close(writer);
        else if(xpc_get_type(event)!=XPC_TYPE_DICTIONARY || xpc_connection_get_euid(c)!=0 ||
                !lv_notify(writer,event)) xpc_connection_cancel(c);
    });
    int bad=xpc_connection_set_peer_code_signing_requirement(c,requirement);
    xpc_connection_activate(c);
    xpc_object_t answer=NULL;
    // 先用空请求验证特权服务端代码签名身份。
    int status=bad ? LV_IDENTITY : exchange(c,LV_IDENTIFY,NULL,NULL);
    if(status==LV_OK) status=exchange(c,LV_PREPARE,ticket,&answer);
    if(status==LV_OK){
        status=decode_link(link,answer);
        xpc_release(answer);
    }
    if(status!=LV_OK){
        close(events[0]);
        xpc_connection_cancel(c);
        xpc_release(c);
        return status;
    }
    link->client=c;
    link->wake=events[0];
    return LV_OK;
}

int lv_commit(void *client) { return exchange(client,LV_COMMIT,NULL,NULL); }
int lv_refresh(void *client,lv_link *link) {
    xpc_object_t answer=NULL;
    int status=exchange(client,LV_REFRESH,NULL,&answer);
    if(status==LV_OK) {
        status=decode_path(link,answer);
        xpc_release(answer);
    }
    return status;
}
void lv_close(void *client) {
    if(!client)return;
    xpc_connection_t c=client;
    (void)exchange(c,LV_RELEASE,NULL,NULL);
    xpc_connection_cancel(c);
    xpc_release(c);
}

int lv_proxy_open(lv_proxy_link *link,const char *service,const char *requirement,unsigned port) {
    int events[2];
    if (!lv_event_pipe(events)) return LV_LOST;
    int writer=events[1];
    xpc_connection_t c=xpc_connection_create_mach_service(service,NULL,XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
    if(!c) {close(events[0]);close(writer);return LV_UNSUPPORTED;}
    xpc_connection_set_event_handler(c,^(xpc_object_t event){
        if(event==XPC_ERROR_CONNECTION_INVALID) {
            close(writer);
        } else if(xpc_get_type(event)==XPC_TYPE_DICTIONARY && xpc_connection_get_euid(c)==0 &&
                  lv_proxy_notify(writer,event)) {
            // 通知字节已通过共用解析逻辑写入事件管道。
        } else {
            xpc_connection_cancel(c);
        }
    });
    int bad=xpc_connection_set_peer_code_signing_requirement(c,requirement);
    xpc_connection_activate(c);
    int status=bad ? LV_IDENTITY : exchange_ext(c,LV_PROXY_ENABLE,NULL,port,NULL);
    if(status!=LV_OK) {
        close(events[0]);
        xpc_connection_cancel(c);
        xpc_release(c);
        return status;
    }
    link->client=c;
    link->wake=events[0];
    return LV_OK;
}

int lv_proxy_restore(void *client,unsigned *outcomeOut) {
    if(outcomeOut) *outcomeOut=LV_RECOVER_UNCONFIRMED;
    if(!client) return LV_OK;
    xpc_connection_t c=client;
    xpc_object_t answer=NULL;
    int status=exchange_ext(c,LV_PROXY_RESTORE,NULL,0,&answer);
    if(status==LV_OK && answer) {
        lv_proxy_decode_recover_reply(answer,outcomeOut,NULL);
        xpc_release(answer);
    }
    return status;
}

// 仅在无活跃租约时向特权服务权威探查或触发待恢复记录的清理，绝不干扰正在活跃的租约。
int lv_proxy_recover(const char *service,const char *requirement,unsigned expectedPort,unsigned *outcomeOut,unsigned *residualPortOut) {
    if(outcomeOut) *outcomeOut=LV_RECOVER_UNCONFIRMED;
    if(residualPortOut) *residualPortOut=0;
    xpc_connection_t c=xpc_connection_create_mach_service(service,NULL,XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
    if(!c) return LV_UNSUPPORTED;
    xpc_connection_set_event_handler(c,^(xpc_object_t event){
        if(event!=XPC_ERROR_CONNECTION_INVALID && xpc_get_type(event)!=XPC_TYPE_DICTIONARY) {
            xpc_connection_cancel(c);
        }
    });
    int bad=xpc_connection_set_peer_code_signing_requirement(c,requirement);
    xpc_connection_activate(c);
    xpc_object_t answer=NULL;
    int status=bad ? LV_IDENTITY : exchange_ext(c,LV_PROXY_RECOVER,NULL,expectedPort,&answer);
    if(status==LV_OK && answer) {
        lv_proxy_decode_recover_reply(answer,outcomeOut,residualPortOut);
        xpc_release(answer);
    }
    xpc_connection_cancel(c);
    xpc_release(c);
    return status;
}

void lv_proxy_drop(void *client) {
    if(!client) return;
    xpc_connection_t c=client;
    xpc_connection_cancel(c);
    xpc_release(c);
}

int lv_proxy_close(void *client) {
    if(!client) return LV_OK;
    int status=lv_proxy_restore(client,NULL);
    lv_proxy_drop(client);
    return status;
}

// 只读校验已注册的后台网络服务是否在线且签名与当前应用匹配，不修改任何网络或代理配置。
int lv_identify(const char *service,const char *requirement) {
    xpc_connection_t c=xpc_connection_create_mach_service(service,NULL,XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
    if(!c) return LV_UNSUPPORTED;
    xpc_connection_set_event_handler(c,^(xpc_object_t event){
        if(event!=XPC_ERROR_CONNECTION_INVALID && xpc_get_type(event)!=XPC_TYPE_DICTIONARY) {
            xpc_connection_cancel(c);
        }
    });
    int bad=xpc_connection_set_peer_code_signing_requirement(c,requirement);
    xpc_connection_activate(c);
    int status=bad ? LV_IDENTITY : exchange(c,LV_IDENTIFY,NULL,NULL);
    xpc_connection_cancel(c);
    xpc_release(c);
    return status;
}
