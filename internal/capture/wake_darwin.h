#ifndef LANVIA_WAKE_H
#define LANVIA_WAKE_H
#include <fcntl.h>
#include <unistd.h>
#include <xpc/xpc.h>
#include "../../helper/Contract.h"

// Only an edge crosses this pipe. A new route or resolver can only come
// from an authenticated refresh reply. A lost writer results in EOF.
static inline bool lv_event_pipe(int fds[2]) {
    if(pipe(fds))return false;
    if(fcntl(fds[0],F_SETFD,FD_CLOEXEC)<0 || fcntl(fds[1],F_SETFD,FD_CLOEXEC)<0 ||
       fcntl(fds[0],F_SETFL,O_NONBLOCK)<0 || fcntl(fds[1],F_SETFL,O_NONBLOCK)<0 ||
       fcntl(fds[1],F_SETNOSIGPIPE,1)<0) {
        close(fds[0]);close(fds[1]);return false;
    }
    return true;
}

static inline bool lv_notify(int writer,xpc_object_t event) {
    if(xpc_get_type(event)!=XPC_TYPE_DICTIONARY ||
       xpc_dictionary_get_uint64(event,"api")!=LV_API ||
       !xpc_dictionary_get_bool(event,"pathChanged"))return false;
    const char byte=1;
    return write(writer,&byte,1)==1;
}

// 将特权网络服务的系统代理 XPC 异步通知转换为固定单字节管道事件，供 peer_darwin.c 与跨语言集成测试共用。
static inline bool lv_proxy_notify(int writer,xpc_object_t event) {
    if(xpc_get_type(event)!=XPC_TYPE_DICTIONARY ||
       xpc_dictionary_get_uint64(event,"api")!=LV_API)return false;
    char byte=0;
    if(xpc_dictionary_get_bool(event,"proxyChanged")) byte=2;
    else if(xpc_dictionary_get_bool(event,"proxyRecovery")) byte=3;
    else if(xpc_dictionary_get_bool(event,"proxyRestored")) byte=4;
    else return false;
    return write(writer,&byte,1)==1;
}

// 解析 LV_PROXY_RESTORE / LV_PROXY_RECOVER 回复中的真实恢复结果枚举与可选残留端口。
static inline void lv_proxy_decode_recover_reply(xpc_object_t reply,unsigned *outcomeOut,unsigned *portOut) {
    if(outcomeOut) *outcomeOut=LV_RECOVER_UNCONFIRMED;
    if(portOut) *portOut=0;
    if(!reply || xpc_get_type(reply)!=XPC_TYPE_DICTIONARY) return;
    xpc_object_t ov=xpc_dictionary_get_value(reply,"outcome");
    if(ov && xpc_get_type(ov)==XPC_TYPE_UINT64) {
        uint64_t v=xpc_dictionary_get_uint64(reply,"outcome");
        if(v<=LV_RECOVER_EXTERNAL_CHANGED && outcomeOut) *outcomeOut=(unsigned)v;
    }
    xpc_object_t pv=xpc_dictionary_get_value(reply,"port");
    if(pv && xpc_get_type(pv)==XPC_TYPE_UINT64) {
        uint64_t p=xpc_dictionary_get_uint64(reply,"port");
        if(p>=1024 && p<=65535 && portOut) *portOut=(unsigned)p;
    }
}
#endif
