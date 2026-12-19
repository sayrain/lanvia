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
#endif
