#ifndef LANVIA_CONTRACT_H
#define LANVIA_CONTRACT_H
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <net/if.h>

enum { LV_API = 1, LV_PROTO_REV = 2, LV_DNS_MAX = 8, LV_AUTH_BYTES = 32 };
enum lv_status {
    LV_OK = 0, LV_PERMISSION, LV_CONFLICT, LV_DNS, LV_LOST, LV_UNSUPPORTED,
    LV_IDENTITY, LV_PATH, LV_INTERFACE, LV_INSTALL_ROUTE, LV_INSTALL_DNS, LV_BUSY,
    LV_RECOVERY,
    LV_LAST_STATUS = LV_RECOVERY
};
enum lv_op {
    LV_PREPARE = 1, LV_COMMIT, LV_RELEASE, LV_IDENTIFY, LV_REFRESH,
    LV_PROXY_ENABLE, LV_PROXY_RESTORE, LV_PROXY_RECOVER, LV_UPGRADE
};
enum lv_recover_outcome {
    LV_RECOVER_UNCONFIRMED = 0,
    LV_RECOVER_RESTORED = 1,
    LV_RECOVER_NO_RECORD_CLEAN = 2,
    LV_RECOVER_NO_RECORD_RESIDUAL = 3,
    LV_RECOVER_EXTERNAL_CHANGED = 4
};
enum lv_state { LV_IDLE = 0, LV_READY, LV_ACTIVE };

static inline bool lv_interface(const char *value, const char *prefix) {
    size_t n=strlen(prefix), len=strnlen(value,IFNAMSIZ);
    if (len<=n || len>=IFNAMSIZ || memcmp(value,prefix,n)) return false;
    for (size_t i=n; i<len; i++) if(value[i]<'0' || value[i]>'9') return false;
    return true;
}

static inline enum lv_status lv_allowed(uint64_t version, uint64_t op, enum lv_state state,
                                       bool samePeer, bool console, bool authorized) {
    if (version!=LV_API) return LV_UNSUPPORTED;
    if (op==LV_RELEASE) return state!=LV_IDLE && samePeer ? LV_OK : LV_PERMISSION;
    if (!console) return LV_PERMISSION;
    if (op==LV_IDENTIFY) return state==LV_IDLE ? LV_OK : LV_BUSY;
    if (op==LV_UPGRADE) return state==LV_IDLE ? LV_OK : LV_BUSY;
    // 在已建立的租约内重新读取当前物理路径，不新建网卡、路由或临时 DNS。
    if (op==LV_REFRESH) return state==LV_ACTIVE && samePeer ? LV_OK : LV_PERMISSION;
    if (op==LV_PREPARE) {
        if (state!=LV_IDLE) return LV_CONFLICT;
        return authorized ? LV_OK : LV_PERMISSION;
    }
    if (op==LV_COMMIT) return state==LV_READY && samePeer ? LV_OK : LV_PERMISSION;
    return LV_UNSUPPORTED;
}

static inline enum lv_status lv_proxy_allowed(uint64_t version, uint64_t op, bool active,
                                             bool samePeer, bool console, uint64_t port) {
    if (version!=LV_API) return LV_UNSUPPORTED;
    if (op==LV_PROXY_RESTORE) return active && samePeer ? LV_OK : LV_PERMISSION;
    if (!console) return LV_PERMISSION;
    if (op==LV_PROXY_RECOVER) return active ? LV_BUSY : LV_OK;
    if (op==LV_PROXY_ENABLE) {
        if (active) return LV_CONFLICT;
        if (port<1024 || port>65535) return LV_UNSUPPORTED;
        return LV_OK;
    }
    return LV_UNSUPPORTED;
}
#endif
