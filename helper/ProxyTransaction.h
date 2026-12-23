#ifndef LANVIA_PROXY_TRANSACTION_H
#define LANVIA_PROXY_TRANSACTION_H

#include <CoreFoundation/CoreFoundation.h>
#include <stdbool.h>
#include <stdint.h>
#include "Contract.h"

#define LV_MAX_PROXY_SERVICES 4
#define LV_MAX_INSPECT_SERVICES 32

typedef struct {
    CFStringRef service;
    CFDictionaryRef original;
    bool emptyConfig;
    bool addedExceptions;
} lv_proxy_record;

typedef struct {
    bool active;
    bool pendingRestore;
    bool applyPending;
    uint16_t port;
    lv_proxy_record records[LV_MAX_PROXY_SERVICES];
    unsigned count;
} lv_proxy_state;

typedef struct {
    CFStringRef enable;
    CFStringRef proxy;
    CFStringRef port;
    CFStringRef user;
} lv_proxy_keys;

static const lv_proxy_keys lv_kProxyModes[3] = {
    { CFSTR("HTTPEnable"),  CFSTR("HTTPProxy"),  CFSTR("HTTPPort"),  CFSTR("HTTPUser")  },
    { CFSTR("HTTPSEnable"), CFSTR("HTTPSProxy"), CFSTR("HTTPSPort"), CFSTR("HTTPSUser") },
    { CFSTR("SOCKSEnable"), CFSTR("SOCKSProxy"), CFSTR("SOCKSPort"), CFSTR("SOCKSUser") }
};

// 严格区分“配置/服务正常可读”、“已确认不存在（已删除）”与“读取失败/状态未知”三类语义，
// 防止暂时无法读取配置时被误判为代理不存在而丢失恢复记录。
enum lv_proto_status {
    LV_PROTO_OK = 0,
    LV_PROTO_ABSENT,
    LV_PROTO_ERROR
};

// 可替换的 SystemConfiguration 配置事务后端接口：
// 生产环境绑定真实的 SCPreferences / SCNetworkService / SCNetworkProtocol，
// 故障注入测试绑定内存事务桩以真实覆盖每一条提交/应用/回滚/恢复/读取失败分支。
typedef struct {
    void *ctx;
    void *(*prefs_create)(void *ctx);
    bool (*prefs_lock)(void *ctx, void *prefs);
    void (*prefs_unlock)(void *ctx, void *prefs);
    void (*prefs_sync)(void *ctx, void *prefs);
    bool (*prefs_commit)(void *ctx, void *prefs);
    bool (*prefs_apply)(void *ctx, void *prefs);
    void (*prefs_release)(void *ctx, void *prefs);
    enum lv_proto_status (*proto_open)(void *ctx, void *prefs, CFStringRef serviceID, void **protoOut, bool *enabledOut);
    void (*proto_close)(void *ctx, void *proto);
    enum lv_proto_status (*proto_get)(void *ctx, void *proto, CFDictionaryRef *cfgOut);
    bool (*proto_set)(void *ctx, void *proto, CFDictionaryRef cfg);
    // 只读读取当前系统运行态生效的代理配置（生产环境对应 SCDynamicStoreCopyProxies），
    // 用于区分持久化落盘（SCPreferencesCommitChanges）与已应用生效（SCPreferencesApplyChanges）。
    // 返回非空 *cfgOut 时遵循 Copy 语义，由调用方 CFRelease。
    enum lv_proto_status (*live_proxies_get)(void *ctx, CFDictionaryRef *cfgOut);
    // 可选：只读枚举 SCPreferences 中所有已启用的网络服务 ID（返回的每项遵循 Retain/Copy 语义，由调用方 CFRelease），
    // 用于无内存记录核查时覆盖切换网卡后的非主网卡与断网态残留检查。
    unsigned (*list_services)(void *ctx, void *prefs, CFStringRef out[], unsigned maxCount);
} lv_sc_ops;

enum lv_restore_one_result {
    LV_RESTORE_NOOP = 0,
    LV_RESTORE_UPDATED,
    LV_RESTORE_FAILED
};

enum lv_migrate_outcome {
    LV_MIGRATE_UNCHANGED = 0,
    LV_MIGRATE_APPLIED,
    LV_MIGRATE_NO_SERVICE,
    LV_MIGRATE_FAILED
};

static inline bool lv_cf_int_nonzero(CFDictionaryRef dict, CFStringRef key) {
    if (!dict) return false;
    CFTypeRef v = CFDictionaryGetValue(dict, key);
    if (!v || CFGetTypeID(v) != CFNumberGetTypeID()) return false;
    int n = 0;
    return CFNumberGetValue((CFNumberRef)v, kCFNumberIntType, &n) && n != 0;
}

static inline bool lv_cf_str_nonempty(CFDictionaryRef dict, CFStringRef key) {
    if (!dict) return false;
    CFTypeRef v = CFDictionaryGetValue(dict, key);
    return v && CFGetTypeID(v) == CFStringGetTypeID() && CFStringGetLength((CFStringRef)v) > 0;
}

static inline bool lv_proxy_owns_mode(CFDictionaryRef now, unsigned m, uint16_t port) {
    if (!now || !lv_cf_int_nonzero(now, lv_kProxyModes[m].enable)) return false;
    if (lv_cf_str_nonempty(now, lv_kProxyModes[m].user)) return false;
    CFTypeRef host = CFDictionaryGetValue(now, lv_kProxyModes[m].proxy);
    if (!host || CFGetTypeID(host) != CFStringGetTypeID() || !CFEqual(host, CFSTR("127.0.0.1"))) return false;
    CFTypeRef p = CFDictionaryGetValue(now, lv_kProxyModes[m].port);
    if (!p || CFGetTypeID(p) != CFNumberGetTypeID()) return false;
    int actual = 0;
    return CFNumberGetValue((CFNumberRef)p, kCFNumberIntType, &actual) && actual == (int)port;
}

static inline bool lv_proxy_intact(CFDictionaryRef now, uint16_t port) {
    if (!now) return false;
    if (lv_cf_int_nonzero(now, CFSTR("ProxyAutoConfigEnable")) ||
        lv_cf_int_nonzero(now, CFSTR("ProxyAutoDiscoveryEnable"))) return false;
    for (unsigned m = 0; m < 3; m++) {
        if (!lv_proxy_owns_mode(now, m, port)) return false;
    }
    return true;
}

static inline CFArrayRef lv_proxy_default_exceptions(void) {
    const void *items[] = { CFSTR("127.0.0.1"), CFSTR("localhost"), CFSTR("*.local"), CFSTR("169.254/16") };
    return CFArrayCreate(NULL, items, 4, &kCFTypeArrayCallBacks);
}

static inline void lv_proxy_record_release(lv_proxy_record *rec) {
    if (!rec) return;
    if (rec->service) CFRelease(rec->service);
    if (rec->original) CFRelease(rec->original);
    *rec = (lv_proxy_record){0};
}

static inline void lv_proxy_state_clear(lv_proxy_state *st) {
    for (unsigned i = 0; i < st->count; i++) {
        lv_proxy_record_release(&st->records[i]);
    }
    st->count = 0;
    st->active = false;
    st->pendingRestore = false;
    st->applyPending = false;
    st->port = 0;
}

static inline bool lv_service_in_list(CFStringRef svc, const CFStringRef list[], unsigned count) {
    for (unsigned i = 0; i < count; i++) {
        if (CFEqual(svc, list[i])) return true;
    }
    return false;
}

static inline enum lv_restore_one_result lv_proxy_restore_one(
    const lv_sc_ops *ops, void *prefs, const lv_proxy_record *rec, uint16_t port, bool *foreignChanged
) {
    void *proto = NULL;
    enum lv_proto_status pst = ops->proto_open(ops->ctx, prefs, rec->service, &proto, NULL);
    if (pst == LV_PROTO_ERROR) {
        // 无法读取服务或协议时绝不视作“已不存在”而丢弃恢复记录。
        return LV_RESTORE_FAILED;
    }
    if (pst == LV_PROTO_ABSENT || !proto) {
        if (foreignChanged) *foreignChanged = true;
        return LV_RESTORE_NOOP;
    }
    CFDictionaryRef cur = NULL;
    enum lv_proto_status gst = ops->proto_get(ops->ctx, proto, &cur);
    if (gst != LV_PROTO_OK) {
        ops->proto_close(ops->ctx, proto);
        return LV_RESTORE_FAILED;
    }
    CFMutableDictionaryRef next = cur
        ? CFDictionaryCreateMutableCopy(NULL, 0, cur)
        : CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    unsigned owned = 0;
    for (unsigned m = 0; m < 3; m++) {
        if (!lv_proxy_owns_mode(cur, m, port)) continue;
        owned++;
        const CFStringRef ks[3] = { lv_kProxyModes[m].enable, lv_kProxyModes[m].proxy, lv_kProxyModes[m].port };
        for (unsigned k = 0; k < 3; k++) {
            CFTypeRef prev = rec->original ? CFDictionaryGetValue(rec->original, ks[k]) : NULL;
            if (prev) CFDictionarySetValue(next, ks[k], prev);
            else CFDictionaryRemoveValue(next, ks[k]);
        }
    }
    if (owned > 0 && rec->addedExceptions) {
        CFTypeRef ex = CFDictionaryGetValue(next, CFSTR("ExceptionsList"));
        CFArrayRef defaults = lv_proxy_default_exceptions();
        if (ex && defaults && CFEqual(ex, defaults)) {
            CFDictionaryRemoveValue(next, CFSTR("ExceptionsList"));
        }
        if (defaults) CFRelease(defaults);
    }
    if (owned != 3 && foreignChanged) *foreignChanged = true;
    enum lv_restore_one_result res = LV_RESTORE_NOOP;
    if (owned > 0) {
        CFDictionaryRef toSet = (rec->emptyConfig && CFDictionaryGetCount(next) == 0) ? NULL : next;
        res = ops->proto_set(ops->ctx, proto, toSet) ? LV_RESTORE_UPDATED : LV_RESTORE_FAILED;
    }
    CFRelease(next);
    ops->proto_close(ops->ctx, proto);
    return res;
}

static inline enum lv_status lv_proxy_apply_one(
    const lv_sc_ops *ops, void *prefs, CFStringRef serviceID, uint16_t port, lv_proxy_record *outRec
) {
    bool enabled = false;
    void *proto = NULL;
    enum lv_proto_status pst = ops->proto_open(ops->ctx, prefs, serviceID, &proto, &enabled);
    if (pst == LV_PROTO_ERROR) {
        return LV_INTERFACE;
    }
    if (pst == LV_PROTO_ABSENT || !proto || !enabled) {
        if (proto) ops->proto_close(ops->ctx, proto);
        return LV_PATH;
    }
    CFDictionaryRef cur = NULL;
    if (ops->proto_get(ops->ctx, proto, &cur) != LV_PROTO_OK) {
        ops->proto_close(ops->ctx, proto);
        return LV_INTERFACE;
    }
    if (lv_cf_int_nonzero(cur, CFSTR("ProxyAutoConfigEnable")) ||
        lv_cf_int_nonzero(cur, CFSTR("ProxyAutoDiscoveryEnable"))) {
        ops->proto_close(ops->ctx, proto);
        return LV_CONFLICT;
    }
    for (unsigned m = 0; m < 3; m++) {
        if (lv_cf_int_nonzero(cur, lv_kProxyModes[m].enable) || lv_cf_str_nonempty(cur, lv_kProxyModes[m].user)) {
            ops->proto_close(ops->ctx, proto);
            return LV_CONFLICT;
        }
    }
    CFMutableDictionaryRef saved = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFMutableDictionaryRef next = cur
        ? CFDictionaryCreateMutableCopy(NULL, 0, cur)
        : CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int one = 1, pval = (int)port;
    CFNumberRef cfOne = CFNumberCreate(NULL, kCFNumberIntType, &one);
    CFNumberRef cfPort = CFNumberCreate(NULL, kCFNumberIntType, &pval);
    for (unsigned m = 0; m < 3; m++) {
        const CFStringRef ks[3] = { lv_kProxyModes[m].enable, lv_kProxyModes[m].proxy, lv_kProxyModes[m].port };
        for (unsigned k = 0; k < 3; k++) {
            CFTypeRef prev = cur ? CFDictionaryGetValue(cur, ks[k]) : NULL;
            if (prev) CFDictionarySetValue(saved, ks[k], prev);
        }
        CFDictionarySetValue(next, lv_kProxyModes[m].enable, cfOne);
        CFDictionarySetValue(next, lv_kProxyModes[m].proxy, CFSTR("127.0.0.1"));
        CFDictionarySetValue(next, lv_kProxyModes[m].port, cfPort);
    }
    CFRelease(cfOne);
    CFRelease(cfPort);
    bool addedEx = false;
    CFTypeRef curEx = cur ? CFDictionaryGetValue(cur, CFSTR("ExceptionsList")) : NULL;
    if (!curEx || CFGetTypeID(curEx) != CFArrayGetTypeID() || CFArrayGetCount((CFArrayRef)curEx) == 0) {
        CFArrayRef defaults = lv_proxy_default_exceptions();
        if (defaults) {
            CFDictionarySetValue(next, CFSTR("ExceptionsList"), defaults);
            CFRelease(defaults);
            addedEx = true;
        }
    }
    bool ok = ops->proto_set(ops->ctx, proto, next);
    CFRelease(next);
    ops->proto_close(ops->ctx, proto);
    if (!ok) {
        CFRelease(saved);
        return LV_INTERFACE;
    }
    outRec->service = (CFStringRef)CFRetain(serviceID);
    outRec->original = saved;
    outRec->emptyConfig = (cur == NULL);
    outRec->addedExceptions = addedEx;
    return LV_OK;
}

// 恢复全部已记录的系统代理配置。
// 仅清理已确认恢复并应用生效、或已确认失去配置归属的记录；
// 若 Create/Lock/Read/SetConfig/Commit/Apply 任一步失败，绝不清空仍有效的恢复记录，并返回 LV_RECOVERY。
static inline enum lv_status lv_proxy_txn_release_detail(
    const lv_sc_ops *ops, lv_proxy_state *st, bool *foreignChangedOut, bool *restoredAnyOut
) {
    bool foreignChanged = false;
    bool restoredAny = false;
    if (st->count == 0) {
        if (st->applyPending) {
            void *prefs = ops->prefs_create(ops->ctx);
            if (!prefs || !ops->prefs_lock(ops->ctx, prefs)) {
                if (prefs) ops->prefs_release(ops->ctx, prefs);
                st->active = false;
                st->pendingRestore = true;
                if (foreignChangedOut) *foreignChangedOut = false;
                if (restoredAnyOut) *restoredAnyOut = false;
                return LV_RECOVERY;
            }
            bool applied = ops->prefs_apply(ops->ctx, prefs);
            ops->prefs_unlock(ops->ctx, prefs);
            ops->prefs_release(ops->ctx, prefs);
            if (!applied) {
                st->active = false;
                st->pendingRestore = true;
                if (foreignChangedOut) *foreignChangedOut = false;
                if (restoredAnyOut) *restoredAnyOut = false;
                return LV_RECOVERY;
            }
            restoredAny = true;
        }
        st->active = false;
        st->pendingRestore = false;
        st->applyPending = false;
        st->port = 0;
        if (foreignChangedOut) *foreignChangedOut = false;
        if (restoredAnyOut) *restoredAnyOut = restoredAny;
        return LV_OK;
    }
    void *prefs = ops->prefs_create(ops->ctx);
    if (!prefs) {
        st->active = false;
        st->pendingRestore = true;
        if (foreignChangedOut) *foreignChangedOut = false;
        if (restoredAnyOut) *restoredAnyOut = false;
        return LV_RECOVERY;
    }
    if (!ops->prefs_lock(ops->ctx, prefs)) {
        ops->prefs_release(ops->ctx, prefs);
        st->active = false;
        st->pendingRestore = true;
        if (foreignChangedOut) *foreignChangedOut = false;
        if (restoredAnyOut) *restoredAnyOut = false;
        return LV_RECOVERY;
    }

    lv_proxy_record noop[LV_MAX_PROXY_SERVICES] = {0};
    unsigned noopCount = 0;
    lv_proxy_record updated[LV_MAX_PROXY_SERVICES] = {0};
    unsigned updatedCount = 0;
    lv_proxy_record failed[LV_MAX_PROXY_SERVICES] = {0};
    unsigned failedCount = 0;

    for (unsigned i = 0; i < st->count; i++) {
        enum lv_restore_one_result r = lv_proxy_restore_one(ops, prefs, &st->records[i], st->port, &foreignChanged);
        if (r == LV_RESTORE_UPDATED) {
            updated[updatedCount++] = st->records[i];
        } else if (r == LV_RESTORE_FAILED) {
            failed[failedCount++] = st->records[i];
        } else {
            noop[noopCount++] = st->records[i];
        }
    }

    enum lv_status status = LV_OK;
    if (updatedCount == 0 && failedCount == 0) {
        if (st->applyPending) {
            if (!ops->prefs_apply(ops->ctx, prefs)) {
                // 上次 Commit 已落盘但 Apply 仍未生效：保留记录以便继续重试 Apply。
                st->active = false;
                st->pendingRestore = true;
                status = LV_RECOVERY;
            } else {
                for (unsigned i = 0; i < noopCount; i++) lv_proxy_record_release(&noop[i]);
                for (unsigned i = 0; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
                st->count = 0;
                st->active = false;
                st->pendingRestore = false;
                st->applyPending = false;
                st->port = 0;
                restoredAny = true;
                status = LV_OK;
            }
        } else {
            for (unsigned i = 0; i < noopCount; i++) lv_proxy_record_release(&noop[i]);
            for (unsigned i = 0; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
            st->count = 0;
            st->active = false;
            st->pendingRestore = false;
            st->applyPending = false;
            st->port = 0;
            status = LV_OK;
        }
    } else if (updatedCount > 0) {
        bool committed = ops->prefs_commit(ops->ctx, prefs);
        if (!committed) {
            // 未提交落盘：丢弃草稿，清理明确已失权的 noop 项，完整保留 updated + failed 记录供重试。
            ops->prefs_sync(ops->ctx, prefs);
            for (unsigned i = 0; i < noopCount; i++) lv_proxy_record_release(&noop[i]);
            unsigned kept = 0;
            for (unsigned i = 0; i < updatedCount; i++) st->records[kept++] = updated[i];
            for (unsigned i = 0; i < failedCount; i++) st->records[kept++] = failed[i];
            for (unsigned i = kept; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
            st->count = kept;
            st->active = false;
            st->pendingRestore = true;
            status = LV_RECOVERY;
        } else {
            bool applied = ops->prefs_apply(ops->ctx, prefs);
            if (!applied) {
                // Commit 已落盘但 Apply 失败：释放 noop 项，保留 updated + failed 并标记 applyPending，直到 Apply 成功。
                for (unsigned i = 0; i < noopCount; i++) lv_proxy_record_release(&noop[i]);
                unsigned kept = 0;
                for (unsigned i = 0; i < updatedCount; i++) st->records[kept++] = updated[i];
                for (unsigned i = 0; i < failedCount; i++) st->records[kept++] = failed[i];
                for (unsigned i = kept; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
                st->count = kept;
                st->active = false;
                st->pendingRestore = true;
                st->applyPending = true;
                status = LV_RECOVERY;
            } else {
                for (unsigned i = 0; i < noopCount; i++) lv_proxy_record_release(&noop[i]);
                for (unsigned i = 0; i < updatedCount; i++) lv_proxy_record_release(&updated[i]);
                for (unsigned i = 0; i < failedCount; i++) st->records[i] = failed[i];
                for (unsigned i = failedCount; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
                st->count = failedCount;
                st->active = false;
                st->applyPending = false;
                if (failedCount == 0) {
                    st->pendingRestore = false;
                    st->port = 0;
                    restoredAny = true;
                    status = LV_OK;
                } else {
                    st->pendingRestore = true;
                    status = LV_RECOVERY;
                }
            }
        }
    } else {
        // updatedCount == 0 && failedCount > 0
        if (st->applyPending && ops->prefs_apply(ops->ctx, prefs)) {
            st->applyPending = false;
        }
        for (unsigned i = 0; i < noopCount; i++) lv_proxy_record_release(&noop[i]);
        for (unsigned i = 0; i < failedCount; i++) st->records[i] = failed[i];
        for (unsigned i = failedCount; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
        st->count = failedCount;
        st->active = false;
        st->pendingRestore = true;
        status = LV_RECOVERY;
    }

    ops->prefs_unlock(ops->ctx, prefs);
    ops->prefs_release(ops->ctx, prefs);
    if (foreignChangedOut) *foreignChangedOut = foreignChanged;
    if (restoredAnyOut) *restoredAnyOut = restoredAny;
    return status;
}

static inline enum lv_status lv_proxy_txn_release(const lv_sc_ops *ops, lv_proxy_state *st, bool *foreignChangedOut) {
    return lv_proxy_txn_release_detail(ops, st, foreignChangedOut, NULL);
}

static inline void lv_proxy_inspect_dict(
    CFDictionaryRef cur, uint16_t expectedPort, bool *sawResidual, uint16_t *residualPort, bool *sawExternal
) {
    if (!cur || CFGetTypeID(cur) != CFDictionaryGetTypeID()) return;
    if (lv_cf_int_nonzero(cur, CFSTR("ProxyAutoConfigEnable")) ||
        lv_cf_int_nonzero(cur, CFSTR("ProxyAutoDiscoveryEnable"))) {
        *sawExternal = true;
    }
    for (unsigned m = 0; m < 3; m++) {
        if (!lv_cf_int_nonzero(cur, lv_kProxyModes[m].enable)) continue;
        bool noUser = !lv_cf_str_nonempty(cur, lv_kProxyModes[m].user);
        CFTypeRef host = CFDictionaryGetValue(cur, lv_kProxyModes[m].proxy);
        bool isLoopback = host && CFGetTypeID(host) == CFStringGetTypeID() && CFEqual(host, CFSTR("127.0.0.1"));
        CFTypeRef p = CFDictionaryGetValue(cur, lv_kProxyModes[m].port);
        int actual = 0;
        bool hasPort = p && CFGetTypeID(p) == CFNumberGetTypeID() && CFNumberGetValue((CFNumberRef)p, kCFNumberIntType, &actual);
        if (noUser && isLoopback && hasPort && actual >= 1024 && actual <= 65535) {
            if (expectedPort == 0 || actual == (int)expectedPort) {
                *sawResidual = true;
                if (*residualPort == 0) *residualPort = (uint16_t)actual;
            } else {
                *sawExternal = true;
            }
        } else {
            *sawExternal = true;
        }
    }
}

typedef struct {
    uint16_t expectedPort;
    bool *sawResidual;
    uint16_t *residualPort;
    bool *sawExternal;
} lv_scoped_inspect_ctx;

static inline void lv_proxy_inspect_scoped_entry(const void *key, const void *value, void *context) {
    (void)key;
    lv_scoped_inspect_ctx *c = (lv_scoped_inspect_ctx *)context;
    if (value && CFGetTypeID(value) == CFDictionaryGetTypeID()) {
        lv_proxy_inspect_dict((CFDictionaryRef)value, c->expectedPort, c->sawResidual, c->residualPort, c->sawExternal);
    }
}

// 当后台内存无待恢复记录（如服务重启后）时，同时只读核查持久化配置（SCPreferences）
// 与当前运行态生效配置（SCDynamicStoreCopyProxies），绝不修改任何配置：
// - 避免仅因 Commit 已落盘而 Apply 未生效就误报已清理；
// - 若运行态无法读取或未提供运行态来源，绝不宣称 clean，返回 LV_RECOVER_UNCONFIRMED。
static inline enum lv_recover_outcome lv_proxy_txn_inspect_without_record(
    const lv_sc_ops *ops, const CFStringRef services[], unsigned serviceCount, uint16_t expectedPort, uint16_t *residualPortOut
) {
    if (residualPortOut) *residualPortOut = 0;
    if (!ops || (serviceCount == 0 && !ops->list_services)) return LV_RECOVER_UNCONFIRMED;
    if (serviceCount > LV_MAX_PROXY_SERVICES) serviceCount = LV_MAX_PROXY_SERVICES;

    void *prefs = ops->prefs_create(ops->ctx);
    if (!prefs) return LV_RECOVER_UNCONFIRMED;
    if (!ops->prefs_lock(ops->ctx, prefs)) {
        ops->prefs_release(ops->ctx, prefs);
        return LV_RECOVER_UNCONFIRMED;
    }

    // 合并传入主服务与持久化配置中全部已启用服务，避免切网后漏检非主网卡残留或断网时误报 unconfirmed。
    CFStringRef targets[LV_MAX_INSPECT_SERVICES] = {0};
    bool owned[LV_MAX_INSPECT_SERVICES] = {0};
    unsigned targetCount = 0;
    for (unsigned i = 0; i < serviceCount && targetCount < LV_MAX_INSPECT_SERVICES; i++) {
        if (!services[i] || lv_service_in_list(services[i], targets, targetCount)) continue;
        targets[targetCount] = services[i];
        owned[targetCount] = false;
        targetCount++;
    }
    if (ops->list_services) {
        CFStringRef enumerated[LV_MAX_INSPECT_SERVICES] = {0};
        unsigned listed = ops->list_services(ops->ctx, prefs, enumerated, LV_MAX_INSPECT_SERVICES);
        if (listed > LV_MAX_INSPECT_SERVICES) listed = LV_MAX_INSPECT_SERVICES;
        for (unsigned i = 0; i < listed; i++) {
            if (!enumerated[i]) continue;
            if (targetCount < LV_MAX_INSPECT_SERVICES && !lv_service_in_list(enumerated[i], targets, targetCount)) {
                targets[targetCount] = enumerated[i];
                owned[targetCount] = true;
                targetCount++;
            } else {
                CFRelease(enumerated[i]);
            }
        }
    }

    bool sawResidual = false;
    bool sawExternal = false;
    bool sawError = false;
    uint16_t residualPort = 0;

    for (unsigned i = 0; i < targetCount; i++) {
        void *proto = NULL;
        enum lv_proto_status pst = ops->proto_open(ops->ctx, prefs, targets[i], &proto, NULL);
        if (pst == LV_PROTO_ERROR) {
            sawError = true;
            continue;
        }
        if (pst == LV_PROTO_ABSENT || !proto) {
            continue;
        }
        CFDictionaryRef cur = NULL;
        enum lv_proto_status gst = ops->proto_get(ops->ctx, proto, &cur);
        if (gst != LV_PROTO_OK) {
            sawError = true;
            ops->proto_close(ops->ctx, proto);
            continue;
        }
        if (cur) {
            lv_proxy_inspect_dict(cur, expectedPort, &sawResidual, &residualPort, &sawExternal);
        }
        ops->proto_close(ops->ctx, proto);
    }

    for (unsigned i = 0; i < targetCount; i++) {
        if (owned[i] && targets[i]) CFRelease(targets[i]);
    }

    ops->prefs_unlock(ops->ctx, prefs);
    ops->prefs_release(ops->ctx, prefs);

    // 同步只读核查当前系统运行态代理，捕获“Commit 已落盘但 Apply 未生效”导致的持久/运行态不一致。
    if (!ops->live_proxies_get) {
        sawError = true;
    } else {
        CFDictionaryRef live = NULL;
        enum lv_proto_status lst = ops->live_proxies_get(ops->ctx, &live);
        if (lst != LV_PROTO_OK) {
            sawError = true;
        } else if (live) {
            lv_proxy_inspect_dict(live, expectedPort, &sawResidual, &residualPort, &sawExternal);
            CFTypeRef scoped = CFDictionaryGetValue(live, CFSTR("__SCOPED__"));
            if (scoped && CFGetTypeID(scoped) == CFDictionaryGetTypeID()) {
                lv_scoped_inspect_ctx sctx = { expectedPort, &sawResidual, &residualPort, &sawExternal };
                CFDictionaryApplyFunction((CFDictionaryRef)scoped, lv_proxy_inspect_scoped_entry, &sctx);
            }
            CFRelease(live);
        }
    }

    if (sawResidual) {
        if (residualPortOut) *residualPortOut = residualPort;
        return LV_RECOVER_NO_RECORD_RESIDUAL;
    }
    if (sawError) {
        return LV_RECOVER_UNCONFIRMED;
    }
    if (sawExternal) {
        return LV_RECOVER_EXTERNAL_CHANGED;
    }
    return LV_RECOVER_NO_RECORD_CLEAN;
}

// 首次开启系统代理：区分未提交、已提交未应用、回滚成功与回滚失败，绝不在回滚失败时丢失记录。
static inline enum lv_status lv_proxy_txn_enable(
    const lv_sc_ops *ops, lv_proxy_state *st, const CFStringRef services[], unsigned serviceCount, uint16_t port
) {
    if (st->pendingRestore || st->count > 0) {
        if (lv_proxy_txn_release(ops, st, NULL) != LV_OK) {
            return LV_RECOVERY;
        }
    }
    if (serviceCount == 0) return LV_PATH;
    if (serviceCount > LV_MAX_PROXY_SERVICES) serviceCount = LV_MAX_PROXY_SERVICES;

    void *prefs = ops->prefs_create(ops->ctx);
    if (!prefs) return LV_INTERFACE;
    if (!ops->prefs_lock(ops->ctx, prefs)) {
        ops->prefs_release(ops->ctx, prefs);
        return LV_PERMISSION;
    }

    lv_proxy_record staged[LV_MAX_PROXY_SERVICES] = {0};
    unsigned stagedCount = 0;
    bool sawConflict = false;
    bool sawWriteErr = false;

    for (unsigned i = 0; i < serviceCount; i++) {
        lv_proxy_record rec = {0};
        enum lv_status r = lv_proxy_apply_one(ops, prefs, services[i], port, &rec);
        if (r == LV_OK) {
            staged[stagedCount++] = rec;
        } else if (r == LV_CONFLICT) {
            sawConflict = true;
        } else if (r == LV_INTERFACE) {
            sawWriteErr = true;
            break;
        }
    }

    if (sawWriteErr || stagedCount == 0) {
        // 尚未 Commit：直接放弃内存草稿并释放临时记录，绝不覆盖冲突网卡。
        ops->prefs_sync(ops->ctx, prefs);
        for (unsigned i = 0; i < stagedCount; i++) lv_proxy_record_release(&staged[i]);
        ops->prefs_unlock(ops->ctx, prefs);
        ops->prefs_release(ops->ctx, prefs);
        if (sawWriteErr) return LV_INTERFACE;
        return sawConflict ? LV_CONFLICT : LV_PATH;
    }

    bool committed = ops->prefs_commit(ops->ctx, prefs);
    if (!committed) {
        // Commit 失败：配置未落盘，同步回原状态并清理临时记录。
        ops->prefs_sync(ops->ctx, prefs);
        for (unsigned i = 0; i < stagedCount; i++) lv_proxy_record_release(&staged[i]);
        ops->prefs_unlock(ops->ctx, prefs);
        ops->prefs_release(ops->ctx, prefs);
        return LV_INTERFACE;
    }

    bool applied = ops->prefs_apply(ops->ctx, prefs);
    if (applied) {
        for (unsigned i = 0; i < stagedCount; i++) st->records[i] = staged[i];
        for (unsigned i = stagedCount; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
        st->count = stagedCount;
        st->active = true;
        st->pendingRestore = false;
        st->applyPending = false;
        st->port = port;
        ops->prefs_unlock(ops->ctx, prefs);
        ops->prefs_release(ops->ctx, prefs);
        return LV_OK;
    }

    // Commit 已落盘但 Apply 失败：在锁内执行回滚；若回滚任一步再次失败，保留恢复记录并进入 pendingRestore。
    lv_proxy_record rbNoop[LV_MAX_PROXY_SERVICES] = {0};
    unsigned rbNoopCount = 0;
    lv_proxy_record rbUpdated[LV_MAX_PROXY_SERVICES] = {0};
    unsigned rbUpdatedCount = 0;
    lv_proxy_record rbFailed[LV_MAX_PROXY_SERVICES] = {0};
    unsigned rbFailedCount = 0;

    for (unsigned i = 0; i < stagedCount; i++) {
        enum lv_restore_one_result r = lv_proxy_restore_one(ops, prefs, &staged[i], port, NULL);
        if (r == LV_RESTORE_UPDATED) rbUpdated[rbUpdatedCount++] = staged[i];
        else if (r == LV_RESTORE_FAILED) rbFailed[rbFailedCount++] = staged[i];
        else rbNoop[rbNoopCount++] = staged[i];
    }

    enum lv_status outStatus = LV_INTERFACE;
    if (rbUpdatedCount == 0 && rbFailedCount == 0) {
        for (unsigned i = 0; i < rbNoopCount; i++) lv_proxy_record_release(&rbNoop[i]);
    } else if (rbUpdatedCount > 0) {
        bool rbCommit = ops->prefs_commit(ops->ctx, prefs);
        bool rbApply = rbCommit && ops->prefs_apply(ops->ctx, prefs);
        for (unsigned i = 0; i < rbNoopCount; i++) lv_proxy_record_release(&rbNoop[i]);
        if (rbCommit && rbApply && rbFailedCount == 0) {
            // 回滚提交且应用成功：安全释放记录。
            for (unsigned i = 0; i < rbUpdatedCount; i++) lv_proxy_record_release(&rbUpdated[i]);
            outStatus = LV_INTERFACE;
        } else {
            if (!rbCommit) {
                ops->prefs_sync(ops->ctx, prefs);
            }
            unsigned kept = 0;
            if (!rbCommit || !rbApply) {
                for (unsigned i = 0; i < rbUpdatedCount; i++) st->records[kept++] = rbUpdated[i];
            } else {
                for (unsigned i = 0; i < rbUpdatedCount; i++) lv_proxy_record_release(&rbUpdated[i]);
            }
            for (unsigned i = 0; i < rbFailedCount; i++) st->records[kept++] = rbFailed[i];
            for (unsigned i = kept; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
            st->count = kept;
            st->active = false;
            st->pendingRestore = (kept > 0);
            st->applyPending = (rbCommit && !rbApply);
            st->port = (kept > 0) ? port : 0;
            outStatus = (kept > 0) ? LV_RECOVERY : LV_INTERFACE;
        }
    } else {
        // rbUpdatedCount == 0 && rbFailedCount > 0
        for (unsigned i = 0; i < rbNoopCount; i++) lv_proxy_record_release(&rbNoop[i]);
        for (unsigned i = 0; i < rbFailedCount; i++) st->records[i] = rbFailed[i];
        for (unsigned i = rbFailedCount; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
        st->count = rbFailedCount;
        st->active = false;
        st->pendingRestore = true;
        st->applyPending = false;
        st->port = port;
        outStatus = LV_RECOVERY;
    }

    ops->prefs_unlock(ops->ctx, prefs);
    ops->prefs_release(ops->ctx, prefs);
    return outStatus;
}

// 检查已接管记录是否被第三方修改；若无修改且主服务集合变化，则执行原子切网迁移。
// 关键不变量：一旦 Commit 成功落盘，无论 Apply 成功与否，st->records 立即反映已落盘的真实集合（包含新网卡与任何归还失败的旧网卡），绝不丢弃新网卡恢复记录。
static inline enum lv_migrate_outcome lv_proxy_txn_check_and_migrate(
    const lv_sc_ops *ops, lv_proxy_state *st, const CFStringRef activeServices[], unsigned activeCount, bool *thirdPartyChangedOut
) {
    if (thirdPartyChangedOut) *thirdPartyChangedOut = false;
    if (!st->active) return LV_MIGRATE_UNCHANGED;
    if (activeCount > LV_MAX_PROXY_SERVICES) activeCount = LV_MAX_PROXY_SERVICES;

    void *prefs = ops->prefs_create(ops->ctx);
    if (!prefs) return LV_MIGRATE_UNCHANGED;
    if (!ops->prefs_lock(ops->ctx, prefs)) {
        ops->prefs_release(ops->ctx, prefs);
        return LV_MIGRATE_UNCHANGED;
    }

    // 1. 核对当前持有的记录是否被第三方改动；读取临时失败不误判为第三方修改，保持现状等待下次事件。
    for (unsigned i = 0; i < st->count; i++) {
        void *proto = NULL;
        enum lv_proto_status pst = ops->proto_open(ops->ctx, prefs, st->records[i].service, &proto, NULL);
        if (pst == LV_PROTO_ERROR) {
            ops->prefs_unlock(ops->ctx, prefs);
            ops->prefs_release(ops->ctx, prefs);
            return LV_MIGRATE_UNCHANGED;
        }
        if (pst == LV_PROTO_ABSENT || !proto) continue;
        CFDictionaryRef cur = NULL;
        enum lv_proto_status gst = ops->proto_get(ops->ctx, proto, &cur);
        if (gst != LV_PROTO_OK) {
            ops->proto_close(ops->ctx, proto);
            ops->prefs_unlock(ops->ctx, prefs);
            ops->prefs_release(ops->ctx, prefs);
            return LV_MIGRATE_UNCHANGED;
        }
        bool ok = lv_proxy_intact(cur, st->port);
        ops->proto_close(ops->ctx, proto);
        if (!ok) {
            ops->prefs_unlock(ops->ctx, prefs);
            ops->prefs_release(ops->ctx, prefs);
            if (thirdPartyChangedOut) *thirdPartyChangedOut = true;
            return LV_MIGRATE_FAILED;
        }
    }

    // 2. 对比当前主物理服务集合是否与已接管服务一致。
    bool same = (activeCount == st->count);
    for (unsigned i = 0; same && i < activeCount; i++) {
        bool found = false;
        for (unsigned j = 0; j < st->count; j++) {
            if (CFEqual(activeServices[i], st->records[j].service)) { found = true; break; }
        }
        if (!found) same = false;
    }
    if (same || activeCount == 0) {
        ops->prefs_unlock(ops->ctx, prefs);
        ops->prefs_release(ops->ctx, prefs);
        return LV_MIGRATE_UNCHANGED;
    }

    // 3. 构造迁移计划：保留仍活跃的旧服务、归还离开的旧服务、接管无冲突的新主服务。
    lv_proxy_record kept[LV_MAX_PROXY_SERVICES] = {0};
    unsigned keptCount = 0;
    lv_proxy_record removedNoop[LV_MAX_PROXY_SERVICES] = {0};
    unsigned removedNoopCount = 0;
    lv_proxy_record removedUpdated[LV_MAX_PROXY_SERVICES] = {0};
    unsigned removedUpdatedCount = 0;
    lv_proxy_record removedFailed[LV_MAX_PROXY_SERVICES] = {0};
    unsigned removedFailedCount = 0;
    lv_proxy_record added[LV_MAX_PROXY_SERVICES] = {0};
    unsigned addedCount = 0;
    bool dirty = false;

    for (unsigned i = 0; i < st->count; i++) {
        if (lv_service_in_list(st->records[i].service, activeServices, activeCount)) {
            kept[keptCount++] = st->records[i];
        } else {
            enum lv_restore_one_result r = lv_proxy_restore_one(ops, prefs, &st->records[i], st->port, NULL);
            if (r == LV_RESTORE_UPDATED) {
                removedUpdated[removedUpdatedCount++] = st->records[i];
                dirty = true;
            } else if (r == LV_RESTORE_FAILED) {
                removedFailed[removedFailedCount++] = st->records[i];
            } else {
                removedNoop[removedNoopCount++] = st->records[i];
            }
        }
    }

    // 为无冲突的新主服务写入代理；为可能恢复失败的旧记录留足槽位，不挤占恢复空间。
    unsigned maxNew = (LV_MAX_PROXY_SERVICES > removedFailedCount) ? (LV_MAX_PROXY_SERVICES - removedFailedCount) : 0;
    for (unsigned i = 0; i < activeCount && keptCount < maxNew; i++) {
        bool already = false;
        for (unsigned j = 0; j < keptCount; j++) {
            if (CFEqual(activeServices[i], kept[j].service)) { already = true; break; }
        }
        if (already) continue;
        lv_proxy_record rec = {0};
        if (lv_proxy_apply_one(ops, prefs, activeServices[i], st->port, &rec) == LV_OK) {
            kept[keptCount++] = rec;
            added[addedCount++] = rec;
            dirty = true;
        }
    }

    // 所有新主服务均不可接管（如均有 PAC/第三方代理冲突）：归还旧网卡并结束租约。
    if (keptCount == 0) {
        if (!dirty) {
            for (unsigned i = 0; i < removedNoopCount; i++) lv_proxy_record_release(&removedNoop[i]);
            for (unsigned i = 0; i < removedFailedCount; i++) st->records[i] = removedFailed[i];
            for (unsigned i = removedFailedCount; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
            st->count = removedFailedCount;
            st->active = false;
            st->pendingRestore = (removedFailedCount > 0);
            if (removedFailedCount == 0) st->port = 0;
            ops->prefs_unlock(ops->ctx, prefs);
            ops->prefs_release(ops->ctx, prefs);
            return LV_MIGRATE_NO_SERVICE;
        }
        bool committed = ops->prefs_commit(ops->ctx, prefs);
        if (!committed) {
            // 未提交：保留所有未失权的旧记录，由外层 release 重试并回报状态。
            ops->prefs_sync(ops->ctx, prefs);
            for (unsigned i = 0; i < removedNoopCount; i++) lv_proxy_record_release(&removedNoop[i]);
            unsigned n = 0;
            for (unsigned i = 0; i < removedUpdatedCount; i++) st->records[n++] = removedUpdated[i];
            for (unsigned i = 0; i < removedFailedCount; i++) st->records[n++] = removedFailed[i];
            for (unsigned i = n; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
            st->count = n;
            ops->prefs_unlock(ops->ctx, prefs);
            ops->prefs_release(ops->ctx, prefs);
            return LV_MIGRATE_NO_SERVICE;
        }
        bool applied = ops->prefs_apply(ops->ctx, prefs);
        for (unsigned i = 0; i < removedNoopCount; i++) lv_proxy_record_release(&removedNoop[i]);
        if (applied) {
            for (unsigned i = 0; i < removedUpdatedCount; i++) lv_proxy_record_release(&removedUpdated[i]);
            for (unsigned i = 0; i < removedFailedCount; i++) st->records[i] = removedFailed[i];
            for (unsigned i = removedFailedCount; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
            st->count = removedFailedCount;
            st->active = false;
            st->applyPending = false;
            st->pendingRestore = (removedFailedCount > 0);
            if (removedFailedCount == 0) st->port = 0;
        } else {
            // Commit 成功但 Apply 失败：保留记录并标 applyPending，由外层 release 继续处理。
            unsigned n = 0;
            for (unsigned i = 0; i < removedUpdatedCount; i++) st->records[n++] = removedUpdated[i];
            for (unsigned i = 0; i < removedFailedCount; i++) st->records[n++] = removedFailed[i];
            for (unsigned i = n; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
            st->count = n;
            st->applyPending = true;
            st->pendingRestore = (n > 0);
        }
        ops->prefs_unlock(ops->ctx, prefs);
        ops->prefs_release(ops->ctx, prefs);
        return LV_MIGRATE_NO_SERVICE;
    }

    if (!dirty) {
        // 仅有 removedNoop/removedFailed，未改动系统配置。
        for (unsigned i = 0; i < removedNoopCount; i++) lv_proxy_record_release(&removedNoop[i]);
        unsigned n = 0;
        for (unsigned i = 0; i < keptCount; i++) st->records[n++] = kept[i];
        for (unsigned i = 0; i < removedFailedCount; i++) st->records[n++] = removedFailed[i];
        for (unsigned i = n; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
        st->count = n;
        ops->prefs_unlock(ops->ctx, prefs);
        ops->prefs_release(ops->ctx, prefs);
        return LV_MIGRATE_UNCHANGED;
    }

    bool committed = ops->prefs_commit(ops->ctx, prefs);
    if (!committed) {
        // Commit 失败：新网卡未落盘，丢弃草稿与 added[]，保留原旧记录供外层 release 恢复。
        ops->prefs_sync(ops->ctx, prefs);
        for (unsigned i = 0; i < addedCount; i++) lv_proxy_record_release(&added[i]);
        ops->prefs_unlock(ops->ctx, prefs);
        ops->prefs_release(ops->ctx, prefs);
        return LV_MIGRATE_FAILED;
    }

    // Commit 已成功落盘：立刻把 st->records 切换为磁盘真实状态（kept 含新网卡 + removedFailed），
    // 释放确定已落盘归还的旧记录。即使紧接着 Apply 失败，新网卡记录也绝不会丢失！
    for (unsigned i = 0; i < removedNoopCount; i++) lv_proxy_record_release(&removedNoop[i]);
    for (unsigned i = 0; i < removedUpdatedCount; i++) lv_proxy_record_release(&removedUpdated[i]);
    unsigned n = 0;
    for (unsigned i = 0; i < keptCount; i++) st->records[n++] = kept[i];
    for (unsigned i = 0; i < removedFailedCount; i++) st->records[n++] = removedFailed[i];
    for (unsigned i = n; i < LV_MAX_PROXY_SERVICES; i++) st->records[i] = (lv_proxy_record){0};
    st->count = n;

    bool applied = ops->prefs_apply(ops->ctx, prefs);
    if (!applied) {
        // Commit 成功但 Apply 失败：标记 applyPending，交由外层 release 恢复全部已落盘记录（含新网卡）。
        st->applyPending = true;
        ops->prefs_unlock(ops->ctx, prefs);
        ops->prefs_release(ops->ctx, prefs);
        return LV_MIGRATE_FAILED;
    }

    st->applyPending = false;
    ops->prefs_unlock(ops->ctx, prefs);
    ops->prefs_release(ops->ctx, prefs);
    return LV_MIGRATE_APPLIED;
}

// ---------- 特权网络服务系统代理会话编排（Network.c 与集成测试共用同一份生产逻辑） ----------

enum lv_proxy_notice {
    LV_NOTICE_CHANGED = 1,
    LV_NOTICE_RECOVERY = 2,
    LV_NOTICE_RESTORED = 3
};

enum lv_release_mode {
    LV_RELEASE_EXPLICIT = 0,   // 客户端同步调用 LV_PROXY_RESTORE 或对端已断链
    LV_RELEASE_FOREIGN = 1,    // 切网全冲突、第三方篡改或失去控制台用户触发被动释放
    LV_RELEASE_BACKGROUND = 2  // 后台定时自动重试或 LV_PROXY_RECOVER / 重开前自动恢复
};

typedef struct {
    lv_proxy_state txn;
    void *peer;
    void *watcher;
    uint64_t generation;
    bool retryScheduled;
} lv_proxy_service;

typedef struct {
    void *ctx;
    const lv_sc_ops *sc;
    void *(*watcher_open)(void *ctx);
    bool (*watcher_start)(void *ctx, void *watcher);
    void (*watcher_close)(void *ctx, void *watcher);
    unsigned (*collect_services)(void *ctx, void *watcher, CFStringRef out[LV_MAX_PROXY_SERVICES]);
    bool (*is_console)(void *ctx, void *peer);
    void (*notify_peer)(void *ctx, void *peer, enum lv_proxy_notice notice);
    void (*cancel_peer)(void *ctx, void *peer);
    void (*schedule_retry)(void *ctx);
    void (*on_idle)(void *ctx);
} lv_proxy_host_ops;

static inline bool lv_proxy_svc_is_idle(const lv_proxy_service *svc) {
    return !svc->txn.active && !svc->txn.pendingRestore && svc->txn.count == 0 &&
           !svc->txn.applyPending && svc->peer == NULL && svc->watcher == NULL && !svc->retryScheduled;
}

static inline void lv_proxy_svc_schedule_retry(lv_proxy_service *svc, const lv_proxy_host_ops *host) {
    if (svc->retryScheduled || (!svc->txn.pendingRestore && svc->txn.count == 0 && !svc->txn.applyPending)) {
        return;
    }
    svc->retryScheduled = true;
    if (host->schedule_retry) host->schedule_retry(host->ctx);
}

// 统一释放代理事务与会话资源：
// 严格区分“配置事务已清空”与“watcher / peer / 客户端通知仍须释放”，
// 确保切网到全冲突网卡后必定清理 watcher/peer 并通知客户端，后台自动恢复成功后必定发送 proxyRestored。
static inline enum lv_status lv_proxy_svc_release_detail(
    lv_proxy_service *svc, const lv_proxy_host_ops *host, enum lv_release_mode mode,
    bool *foreignChangedOut, bool *restoredAnyOut
) {
    if (foreignChangedOut) *foreignChangedOut = false;
    if (restoredAnyOut) *restoredAnyOut = false;
    if (lv_proxy_svc_is_idle(svc)) {
        return LV_OK;
    }
    svc->generation++;
    void *peer = svc->peer;
    if (svc->watcher) {
        if (host->watcher_close) host->watcher_close(host->ctx, svc->watcher);
        svc->watcher = NULL;
    }
    bool foreignChanged = false;
    bool restoredAny = false;
    enum lv_status st = lv_proxy_txn_release_detail(host->sc, &svc->txn, &foreignChanged, &restoredAny);
    if (foreignChangedOut) *foreignChangedOut = foreignChanged;
    if (restoredAnyOut) *restoredAnyOut = restoredAny;

    if (st == LV_OK) {
        svc->peer = NULL;
        svc->retryScheduled = false;
        if (peer) {
            if (mode == LV_RELEASE_FOREIGN) {
                if (host->notify_peer) host->notify_peer(host->ctx, peer, LV_NOTICE_CHANGED);
                if (host->cancel_peer) host->cancel_peer(host->ctx, peer);
            } else if (mode == LV_RELEASE_BACKGROUND) {
                if (host->notify_peer) host->notify_peer(host->ctx, peer, LV_NOTICE_RESTORED);
                if (host->cancel_peer) host->cancel_peer(host->ctx, peer);
            }
        }
    } else {
        // 恢复尚未完成：保留待恢复记录与 peer，排队后台重试；被动释放路径通知客户端进入恢复等待态。
        if (mode == LV_RELEASE_FOREIGN && peer && host->notify_peer) {
            host->notify_peer(host->ctx, peer, LV_NOTICE_RECOVERY);
        }
        lv_proxy_svc_schedule_retry(svc, host);
    }
    if (host->on_idle) host->on_idle(host->ctx);
    return st;
}

static inline enum lv_status lv_proxy_svc_release(
    lv_proxy_service *svc, const lv_proxy_host_ops *host, enum lv_release_mode mode, bool *foreignChangedOut
) {
    return lv_proxy_svc_release_detail(svc, host, mode, foreignChangedOut, NULL);
}

static inline enum lv_status lv_proxy_svc_retry_tick(lv_proxy_service *svc, const lv_proxy_host_ops *host) {
    svc->retryScheduled = false;
    if (!svc->txn.active && (svc->txn.pendingRestore || svc->txn.count > 0 || svc->txn.applyPending)) {
        return lv_proxy_svc_release(svc, host, LV_RELEASE_BACKGROUND, NULL);
    }
    return LV_OK;
}

static inline enum lv_migrate_outcome lv_proxy_svc_network_changed(
    lv_proxy_service *svc, const lv_proxy_host_ops *host, void *watcher, bool *thirdPartyOut
) {
    if (thirdPartyOut) *thirdPartyOut = false;
    if (!svc->txn.active || svc->watcher != watcher) return LV_MIGRATE_UNCHANGED;
    if (!svc->peer || (host->is_console && !host->is_console(host->ctx, svc->peer))) {
        (void)lv_proxy_svc_release(svc, host, LV_RELEASE_FOREIGN, NULL);
        return LV_MIGRATE_FAILED;
    }
    CFStringRef active[LV_MAX_PROXY_SERVICES] = {0};
    unsigned activeCount = host->collect_services ? host->collect_services(host->ctx, watcher, active) : 0;
    bool thirdParty = false;
    enum lv_migrate_outcome outcome = lv_proxy_txn_check_and_migrate(host->sc, &svc->txn, active, activeCount, &thirdParty);
    for (unsigned i = 0; i < activeCount; i++) CFRelease(active[i]);
    if (thirdPartyOut) *thirdPartyOut = thirdParty;

    switch (outcome) {
    case LV_MIGRATE_UNCHANGED:
    case LV_MIGRATE_APPLIED:
        break;
    case LV_MIGRATE_NO_SERVICE:
    case LV_MIGRATE_FAILED:
        // 无论事务内部是否已还原全部旧网卡（count==0），外层必须清理 watcher/peer 并通知客户端。
        (void)lv_proxy_svc_release(svc, host, LV_RELEASE_FOREIGN, NULL);
        break;
    }
    return outcome;
}

static inline enum lv_status lv_proxy_svc_enable(
    lv_proxy_service *svc, const lv_proxy_host_ops *host, void *peer, uint16_t port
) {
    if (!svc->txn.active && (svc->txn.pendingRestore || svc->txn.count > 0 || svc->txn.applyPending)) {
        enum lv_status cleaned = lv_proxy_svc_release(svc, host, LV_RELEASE_BACKGROUND, NULL);
        if (cleaned != LV_OK) {
            return LV_RECOVERY;
        }
    }
    void *watcher = host->watcher_open ? host->watcher_open(host->ctx) : NULL;
    if (!watcher) return LV_INTERFACE;

    CFStringRef active[LV_MAX_PROXY_SERVICES] = {0};
    unsigned n = host->collect_services ? host->collect_services(host->ctx, watcher, active) : 0;
    if (n == 0) {
        if (host->watcher_close) host->watcher_close(host->ctx, watcher);
        return LV_PATH;
    }
    enum lv_status st = lv_proxy_txn_enable(host->sc, &svc->txn, active, n, port);
    for (unsigned i = 0; i < n; i++) CFRelease(active[i]);
    if (st != LV_OK) {
        if (host->watcher_close) host->watcher_close(host->ctx, watcher);
        if (st == LV_RECOVERY) {
            lv_proxy_svc_schedule_retry(svc, host);
        }
        return st;
    }
    bool started = host->watcher_start ? host->watcher_start(host->ctx, watcher) : true;
    if (!started) {
        if (host->watcher_close) host->watcher_close(host->ctx, watcher);
        enum lv_status rel = lv_proxy_svc_release(svc, host, LV_RELEASE_EXPLICIT, NULL);
        return (rel == LV_RECOVERY) ? LV_RECOVERY : LV_INTERFACE;
    }
    svc->peer = peer;
    svc->watcher = watcher;
    svc->generation++;
    return LV_OK;
}

static inline enum lv_status lv_proxy_svc_handle_request_detail(
    lv_proxy_service *svc, const lv_proxy_host_ops *host,
    uint64_t api, uint64_t op, void *peer, bool console, uint64_t port,
    enum lv_recover_outcome *outcomeOut, uint16_t *residualPortOut
) {
    if (outcomeOut) *outcomeOut = LV_RECOVER_UNCONFIRMED;
    if (residualPortOut) *residualPortOut = 0;
    if (op == LV_PROXY_RECOVER) {
        enum lv_status allow = lv_proxy_allowed(api, op, svc->txn.active, svc->peer == peer, console, 0);
        if (allow != LV_OK) return allow;
        if (svc->txn.pendingRestore || svc->txn.count > 0 || svc->txn.applyPending) {
            bool foreignChanged = false;
            bool restoredAny = false;
            enum lv_status st = lv_proxy_svc_release_detail(svc, host, LV_RELEASE_BACKGROUND, &foreignChanged, &restoredAny);
            if (st == LV_OK && outcomeOut) {
                if (restoredAny) *outcomeOut = LV_RECOVER_RESTORED;
                else if (foreignChanged) *outcomeOut = LV_RECOVER_EXTERNAL_CHANGED;
                else *outcomeOut = LV_RECOVER_NO_RECORD_CLEAN;
            }
            return st;
        }
        // 内存无恢复记录（如服务重启或已恢复过）：绝不能盲目回报恢复成功，只读核查当前主服务代理状态。
        void *watcher = host->watcher_open ? host->watcher_open(host->ctx) : NULL;
        if (!watcher || !host->collect_services) {
            if (watcher && host->watcher_close) host->watcher_close(host->ctx, watcher);
            if (outcomeOut) *outcomeOut = LV_RECOVER_UNCONFIRMED;
            return LV_OK;
        }
        CFStringRef active[LV_MAX_PROXY_SERVICES] = {0};
        unsigned n = host->collect_services(host->ctx, watcher, active);
        if (host->watcher_close) host->watcher_close(host->ctx, watcher);
        uint16_t expectedPort = (port >= 1024 && port <= 65535) ? (uint16_t)port : 0;
        uint16_t residualPort = 0;
        enum lv_recover_outcome outcome = lv_proxy_txn_inspect_without_record(host->sc, active, n, expectedPort, &residualPort);
        for (unsigned i = 0; i < n; i++) CFRelease(active[i]);
        if (outcomeOut) *outcomeOut = outcome;
        if (residualPortOut) *residualPortOut = residualPort;
        return LV_OK;
    }
    bool hasState = svc->txn.active || svc->txn.pendingRestore || svc->txn.count > 0 || svc->txn.applyPending;
    bool sameOwner = (svc->peer == peer) || (!svc->txn.active && hasState && console);
    enum lv_status status = lv_proxy_allowed(api, op, hasState, sameOwner, console, port);
    if (op == LV_PROXY_ENABLE && status == LV_CONFLICT && !svc->txn.active && hasState && console && port >= 1024 && port <= 65535) {
        return lv_proxy_svc_enable(svc, host, peer, (uint16_t)port);
    }
    if (status == LV_OK) {
        if (op == LV_PROXY_ENABLE) {
            return lv_proxy_svc_enable(svc, host, peer, (uint16_t)port);
        }
        if (op == LV_PROXY_RESTORE) {
            // 若该请求来自原持有人之外的控制台恢复（例如重启后），通过 BACKGROUND 模式通知旧对端（若仍连着）。
            enum lv_release_mode mode = (svc->peer == peer) ? LV_RELEASE_EXPLICIT : LV_RELEASE_BACKGROUND;
            bool foreignChanged = false;
            bool restoredAny = false;
            enum lv_status st = lv_proxy_svc_release_detail(svc, host, mode, &foreignChanged, &restoredAny);
            if (st == LV_OK && outcomeOut) {
                if (restoredAny) *outcomeOut = LV_RECOVER_RESTORED;
                else if (foreignChanged) *outcomeOut = LV_RECOVER_EXTERNAL_CHANGED;
                else *outcomeOut = LV_RECOVER_NO_RECORD_CLEAN;
            }
            return st;
        }
    }
    return status;
}

static inline enum lv_status lv_proxy_svc_handle_request(
    lv_proxy_service *svc, const lv_proxy_host_ops *host,
    uint64_t api, uint64_t op, void *peer, bool console, uint64_t port
) {
    return lv_proxy_svc_handle_request_detail(svc, host, api, op, peer, console, port, NULL, NULL);
}

static inline void lv_proxy_svc_peer_disconnected(
    lv_proxy_service *svc, const lv_proxy_host_ops *host, void *peer
) {
    if (svc->peer != peer) return;
    svc->peer = NULL;
    (void)lv_proxy_svc_release(svc, host, LV_RELEASE_EXPLICIT, NULL);
}

#endif
