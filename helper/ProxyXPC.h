#ifndef LANVIA_PROXY_XPC_H
#define LANVIA_PROXY_XPC_H

#include <xpc/xpc.h>
#include "ProxyTransaction.h"

// 后台网络服务与跨语言集成测试共用的 XPC 通知与恢复结果编码，确保协议键名与语义单一来源。
static inline xpc_object_t lv_proxy_make_notice(enum lv_proxy_notice notice) {
    xpc_object_t note = xpc_dictionary_create_empty();
    if (!note) return NULL;
    xpc_dictionary_set_uint64(note, "api", LV_API);
    if (notice == LV_NOTICE_CHANGED) {
        xpc_dictionary_set_bool(note, "proxyChanged", true);
    } else if (notice == LV_NOTICE_RECOVERY) {
        xpc_dictionary_set_bool(note, "proxyRecovery", true);
    } else if (notice == LV_NOTICE_RESTORED) {
        xpc_dictionary_set_bool(note, "proxyRestored", true);
    }
    return note;
}

static inline void lv_proxy_fill_recover_reply(xpc_object_t reply, enum lv_recover_outcome outcome, uint16_t residualPort) {
    if (!reply) return;
    xpc_dictionary_set_uint64(reply, "outcome", (uint64_t)outcome);
    if (residualPort > 0) {
        xpc_dictionary_set_uint64(reply, "port", (uint64_t)residualPort);
    }
}

#endif
