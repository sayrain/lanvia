// 生产代理配置事务与会话编排（helper/ProxyTransaction.h）全分支故障注入与集成测试。
// 直接驱动与 Network.c 完全相同的生产事务函数及 lv_proxy_service 会话状态机，不触碰真实 SystemConfiguration。
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../helper/ProxyTransaction.h"

#define MAX_MOCK_SVCS (LV_MAX_INSPECT_SERVICES + 1)

typedef struct {
    CFStringRef id;
    bool exists;
    bool enabled;
    bool protoAbsent;
    CFDictionaryRef committed;
    CFDictionaryRef draft;
    CFDictionaryRef applied;
} mock_svc;

typedef struct {
    mock_svc svcs[MAX_MOCK_SVCS];
    unsigned svcCount;
    bool failCreate;
    bool failLock;
    bool failOpenError;
    bool failGetError;
    bool failSet;
    int failSetAfter;
    bool failCommit;
    bool failApply;
    int failApplyCount;
    bool failLiveRead;
    bool failListServices;
    bool liveScopedOnly;
    CFStringRef failSetService;
    CFStringRef failOpenService;
    CFStringRef failGetService;
    int openPrefs;
    int lockedPrefs;

    // 会话宿主集成观测计数（覆盖 Network.c 外层逻辑）
    CFStringRef primary[LV_MAX_PROXY_SERVICES];
    unsigned primaryCount;
    bool failWatcherOpen;
    bool failWatcherStart;
    bool consoleOK;
    int watcherOpened;
    int watcherClosed;
    int notifyChanged;
    int notifyRecovery;
    int notifyRestored;
    int peerCanceled;
    int retryScheduledCount;
    int idleChecks;
    void *lastNotifiedPeer;
    void *lastCanceledPeer;
    int watcherToken;
} mock_store;

static CFDictionaryRef make_dict_int(CFStringRef k1, int v1, CFStringRef k2, CFTypeRef v2) {
    CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (k1) {
        CFNumberRef n = CFNumberCreate(NULL, kCFNumberIntType, &v1);
        CFDictionarySetValue(d, k1, n);
        CFRelease(n);
    }
    if (k2 && v2) {
        CFDictionarySetValue(d, k2, v2);
    }
    return d;
}

static void mock_add_svc(mock_store *m, CFStringRef id, bool enabled, CFDictionaryRef initial) {
    assert(m->svcCount < MAX_MOCK_SVCS);
    mock_svc *s = &m->svcs[m->svcCount++];
    s->id = (CFStringRef)CFRetain(id);
    s->exists = true;
    s->enabled = enabled;
    s->protoAbsent = false;
    s->committed = initial ? (CFDictionaryRef)CFRetain(initial) : NULL;
    s->draft = initial ? (CFDictionaryRef)CFRetain(initial) : NULL;
    s->applied = initial ? (CFDictionaryRef)CFRetain(initial) : NULL;
}

static mock_svc *mock_find(mock_store *m, CFStringRef id) {
    for (unsigned i = 0; i < m->svcCount; i++) {
        if (CFEqual(m->svcs[i].id, id)) return &m->svcs[i];
    }
    return NULL;
}

static void mock_set_primary(mock_store *m, const CFStringRef list[], unsigned count) {
    for (unsigned i = 0; i < m->primaryCount; i++) CFRelease(m->primary[i]);
    m->primaryCount = count;
    for (unsigned i = 0; i < count; i++) m->primary[i] = (CFStringRef)CFRetain(list[i]);
}

static void mock_free(mock_store *m) {
    for (unsigned i = 0; i < m->svcCount; i++) {
        if (m->svcs[i].id) CFRelease(m->svcs[i].id);
        if (m->svcs[i].committed) CFRelease(m->svcs[i].committed);
        if (m->svcs[i].draft) CFRelease(m->svcs[i].draft);
        if (m->svcs[i].applied) CFRelease(m->svcs[i].applied);
    }
    for (unsigned i = 0; i < m->primaryCount; i++) CFRelease(m->primary[i]);
    *m = (mock_store){0};
}

static void *ops_prefs_create(void *ctx) {
    mock_store *m = (mock_store *)ctx;
    if (m->failCreate) return NULL;
    m->openPrefs++;
    return m;
}
static bool ops_prefs_lock(void *ctx, void *prefs) {
    (void)prefs;
    mock_store *m = (mock_store *)ctx;
    if (m->failLock) return false;
    for (unsigned i = 0; i < m->svcCount; i++) {
        if (m->svcs[i].draft) CFRelease(m->svcs[i].draft);
        m->svcs[i].draft = m->svcs[i].committed ? (CFDictionaryRef)CFRetain(m->svcs[i].committed) : NULL;
    }
    m->lockedPrefs++;
    return true;
}
static void ops_prefs_unlock(void *ctx, void *prefs) {
    (void)prefs;
    mock_store *m = (mock_store *)ctx;
    assert(m->lockedPrefs > 0);
    m->lockedPrefs--;
}
static void ops_prefs_sync(void *ctx, void *prefs) {
    (void)prefs;
    mock_store *m = (mock_store *)ctx;
    for (unsigned i = 0; i < m->svcCount; i++) {
        if (m->svcs[i].draft) CFRelease(m->svcs[i].draft);
        m->svcs[i].draft = m->svcs[i].committed ? (CFDictionaryRef)CFRetain(m->svcs[i].committed) : NULL;
    }
}
static bool ops_prefs_commit(void *ctx, void *prefs) {
    (void)prefs;
    mock_store *m = (mock_store *)ctx;
    if (m->failCommit) return false;
    for (unsigned i = 0; i < m->svcCount; i++) {
        if (m->svcs[i].committed) CFRelease(m->svcs[i].committed);
        m->svcs[i].committed = m->svcs[i].draft ? (CFDictionaryRef)CFRetain(m->svcs[i].draft) : NULL;
    }
    return true;
}
static bool ops_prefs_apply(void *ctx, void *prefs) {
    (void)prefs;
    mock_store *m = (mock_store *)ctx;
    if (m->failApply) return false;
    if (m->failApplyCount > 0) {
        m->failApplyCount--;
        return false;
    }
    for (unsigned i = 0; i < m->svcCount; i++) {
        if (m->svcs[i].applied) CFRelease(m->svcs[i].applied);
        m->svcs[i].applied = m->svcs[i].committed ? (CFDictionaryRef)CFRetain(m->svcs[i].committed) : NULL;
    }
    return true;
}
static void ops_prefs_release(void *ctx, void *prefs) {
    (void)prefs;
    mock_store *m = (mock_store *)ctx;
    assert(m->openPrefs > 0);
    m->openPrefs--;
}
static enum lv_proto_status ops_proto_open(void *ctx, void *prefs, CFStringRef serviceID, void **protoOut, bool *enabledOut) {
    (void)prefs;
    mock_store *m = (mock_store *)ctx;
    if (protoOut) *protoOut = NULL;
    if (enabledOut) *enabledOut = false;
    if (m->failOpenError || (m->failOpenService && CFEqual(m->failOpenService, serviceID))) {
        return LV_PROTO_ERROR;
    }
    mock_svc *s = mock_find(m, serviceID);
    if (!s || !s->exists || s->protoAbsent) {
        return LV_PROTO_ABSENT;
    }
    if (enabledOut) *enabledOut = s->enabled;
    if (protoOut) *protoOut = s;
    return LV_PROTO_OK;
}
static void ops_proto_close(void *ctx, void *proto) {
    (void)ctx; (void)proto;
}
static enum lv_proto_status ops_proto_get(void *ctx, void *proto, CFDictionaryRef *cfgOut) {
    mock_store *m = (mock_store *)ctx;
    mock_svc *s = (mock_svc *)proto;
    if (m->failGetError || (m->failGetService && CFEqual(m->failGetService, s->id))) {
        if (cfgOut) *cfgOut = NULL;
        return LV_PROTO_ERROR;
    }
    if (cfgOut) *cfgOut = s->draft;
    return LV_PROTO_OK;
}
static bool ops_proto_set(void *ctx, void *proto, CFDictionaryRef cfg) {
    mock_store *m = (mock_store *)ctx;
    mock_svc *s = (mock_svc *)proto;
    if (m->failSet) return false;
    if (m->failSetService && CFEqual(m->failSetService, s->id)) return false;
    if (m->failSetAfter > 0) {
        m->failSetAfter--;
        if (m->failSetAfter == 0) return false;
    }
    if (s->draft) CFRelease(s->draft);
    s->draft = cfg ? CFDictionaryCreateCopy(NULL, cfg) : NULL;
    return true;
}

static enum lv_proto_status ops_live_proxies_get(void *ctx, CFDictionaryRef *cfgOut) {
    mock_store *m = (mock_store *)ctx;
    if (cfgOut) *cfgOut = NULL;
    if (m->failLiveRead) return LV_PROTO_ERROR;
    CFMutableDictionaryRef live = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFMutableDictionaryRef scoped = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    // 模拟 macOS SCDynamicStoreCopyProxies：顶层为主服务生效配置，__SCOPED__ 包含全部已启用主服务的运行态配置。
    for (unsigned i = 0; i < m->primaryCount; i++) {
        mock_svc *s = mock_find(m, m->primary[i]);
        if (!s || !s->exists || !s->enabled || !s->applied) continue;
        CFDictionarySetValue(scoped, s->id, s->applied);
        if (!m->liveScopedOnly && i == 0) {
            CFIndex cnt = CFDictionaryGetCount(s->applied);
            if (cnt > 0) {
                const void **keys = (const void **)calloc((size_t)cnt, sizeof(void *));
                const void **vals = (const void **)calloc((size_t)cnt, sizeof(void *));
                CFDictionaryGetKeysAndValues(s->applied, keys, vals);
                for (CFIndex k = 0; k < cnt; k++) {
                    CFDictionarySetValue(live, keys[k], vals[k]);
                }
                free(keys);
                free(vals);
            }
        }
    }
    if (CFDictionaryGetCount(scoped) > 0) {
        CFDictionarySetValue(live, CFSTR("__SCOPED__"), scoped);
    }
    CFRelease(scoped);
    if (cfgOut) *cfgOut = live;
    else CFRelease(live);
    return LV_PROTO_OK;
}

static bool ops_list_services(void *ctx, void *prefs, lv_inspect_services *list) {
    (void)prefs;
    mock_store *m = (mock_store *)ctx;
    if (m->failListServices) return false;
    for (unsigned i = 0; i < m->svcCount; i++) {
        if (!m->svcs[i].exists || !m->svcs[i].enabled) continue;
        lv_inspect_add(list, m->svcs[i].id);
    }
    return true;
}

static lv_sc_ops make_ops(mock_store *m) {
    return (lv_sc_ops){
        .ctx = m,
        .prefs_create = ops_prefs_create,
        .prefs_lock = ops_prefs_lock,
        .prefs_unlock = ops_prefs_unlock,
        .prefs_sync = ops_prefs_sync,
        .prefs_commit = ops_prefs_commit,
        .prefs_apply = ops_prefs_apply,
        .prefs_release = ops_prefs_release,
        .proto_open = ops_proto_open,
        .proto_close = ops_proto_close,
        .proto_get = ops_proto_get,
        .proto_set = ops_proto_set,
        .live_proxies_get = ops_live_proxies_get,
        .list_services = ops_list_services,
    };
}

static void *host_watcher_open(void *ctx) {
    mock_store *m = (mock_store *)ctx;
    if (m->failWatcherOpen) return NULL;
    m->watcherOpened++;
    m->watcherToken++;
    return (void *)(intptr_t)(0x1000 + m->watcherToken);
}
static bool host_watcher_start(void *ctx, void *watcher) {
    (void)watcher;
    mock_store *m = (mock_store *)ctx;
    return !m->failWatcherStart;
}
static void host_watcher_close(void *ctx, void *watcher) {
    (void)watcher;
    mock_store *m = (mock_store *)ctx;
    m->watcherClosed++;
}
static unsigned host_collect_services(void *ctx, void *watcher, CFStringRef out[LV_MAX_PROXY_SERVICES]) {
    (void)watcher;
    mock_store *m = (mock_store *)ctx;
    for (unsigned i = 0; i < m->primaryCount && i < LV_MAX_PROXY_SERVICES; i++) {
        out[i] = (CFStringRef)CFRetain(m->primary[i]);
    }
    return m->primaryCount;
}
static bool host_is_console(void *ctx, void *peer) {
    (void)peer;
    mock_store *m = (mock_store *)ctx;
    return m->consoleOK;
}
static void host_notify_peer(void *ctx, void *peer, enum lv_proxy_notice notice) {
    mock_store *m = (mock_store *)ctx;
    m->lastNotifiedPeer = peer;
    if (notice == LV_NOTICE_CHANGED) m->notifyChanged++;
    else if (notice == LV_NOTICE_RECOVERY) m->notifyRecovery++;
    else if (notice == LV_NOTICE_RESTORED) m->notifyRestored++;
}
static void host_cancel_peer(void *ctx, void *peer) {
    mock_store *m = (mock_store *)ctx;
    m->lastCanceledPeer = peer;
    m->peerCanceled++;
}
static void host_schedule_retry(void *ctx) {
    mock_store *m = (mock_store *)ctx;
    m->retryScheduledCount++;
}
static void host_on_idle(void *ctx) {
    mock_store *m = (mock_store *)ctx;
    m->idleChecks++;
}

static lv_proxy_host_ops make_host(mock_store *m, const lv_sc_ops *sc) {
    m->consoleOK = true;
    return (lv_proxy_host_ops){
        .ctx = m,
        .sc = sc,
        .watcher_open = host_watcher_open,
        .watcher_start = host_watcher_start,
        .watcher_close = host_watcher_close,
        .collect_services = host_collect_services,
        .is_console = host_is_console,
        .notify_peer = host_notify_peer,
        .cancel_peer = host_cancel_peer,
        .schedule_retry = host_schedule_retry,
        .on_idle = host_on_idle,
    };
}

// 1. 恢复阶段遇到 Create / Lock / SetConfig / Commit / Apply 失败均不得丢弃恢复记录，直到重试彻底成功。
static void test_release_faults_preserve_records(void) {
    mock_store m = {0};
    CFDictionaryRef orig = make_dict_int(CFSTR("HTTPEnable"), 0, CFSTR("HTTPProxy"), CFSTR("old.example"));
    mock_add_svc(&m, CFSTR("wifi"), true, orig);
    CFRelease(orig);

    lv_sc_ops ops = make_ops(&m);
    lv_proxy_state st = {0};
    const CFStringRef svcs[] = { CFSTR("wifi") };
    assert(lv_proxy_txn_enable(&ops, &st, svcs, 1, 17890) == LV_OK);
    assert(st.active && st.count == 1 && lv_proxy_intact(m.svcs[0].applied, 17890));

    // Create 失败
    m.failCreate = true;
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_RECOVERY);
    assert(!st.active && st.pendingRestore && st.count == 1);
    m.failCreate = false;

    // Lock 失败
    m.failLock = true;
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_RECOVERY);
    assert(st.pendingRestore && st.count == 1);
    m.failLock = false;

    // SetConfiguration 失败
    m.failSet = true;
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_RECOVERY);
    assert(st.pendingRestore && st.count == 1);
    m.failSet = false;

    // Commit 失败
    m.failCommit = true;
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_RECOVERY);
    assert(st.pendingRestore && st.count == 1 && lv_proxy_intact(m.svcs[0].committed, 17890));
    m.failCommit = false;

    // Commit 成功但 Apply 失败（连续两次失败后第三次成功）
    m.failApplyCount = 2;
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_RECOVERY);
    assert(st.pendingRestore && st.applyPending && st.count == 1);
    assert(!lv_proxy_intact(m.svcs[0].committed, 17890));
    assert(lv_proxy_intact(m.svcs[0].applied, 17890));
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_RECOVERY);
    assert(st.pendingRestore && st.applyPending && st.count == 1);

    // 最终 Apply 恢复正常
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_OK);
    assert(!st.active && !st.pendingRestore && !st.applyPending && st.count == 0);
    assert(!lv_proxy_intact(m.svcs[0].applied, 17890));
    assert(!lv_cf_int_nonzero(m.svcs[0].applied, CFSTR("HTTPEnable")));
    assert(m.openPrefs == 0 && m.lockedPrefs == 0);
    mock_free(&m);
}

// 2. 回归验证 P1-03-A：读取配置失败（proto_open / proto_get 返回 LV_PROTO_ERROR）绝不能当服务已删除而丢失恢复记录。
static void test_read_failure_preserves_records_vs_deleted_service(void) {
    mock_store m = {0};
    mock_add_svc(&m, CFSTR("wifi"), true, NULL);
    lv_sc_ops ops = make_ops(&m);
    lv_proxy_state st = {0};
    const CFStringRef svcs[] = { CFSTR("wifi") };
    assert(lv_proxy_txn_enable(&ops, &st, svcs, 1, 17898) == LV_OK);

    // 2a. proto_open 暂时读取异常 -> 必须返回 LV_RECOVERY 且保留记录，绝不清空。
    m.failOpenService = CFSTR("wifi");
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_RECOVERY);
    assert(st.pendingRestore && st.count == 1);
    assert(lv_proxy_intact(m.svcs[0].applied, 17898));
    m.failOpenService = NULL;

    // 2b. proto_get 暂时读取异常 -> 同样必须返回 LV_RECOVERY 且保留记录。
    m.failGetService = CFSTR("wifi");
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_RECOVERY);
    assert(st.pendingRestore && st.count == 1);
    assert(lv_proxy_intact(m.svcs[0].applied, 17898));
    m.failGetService = NULL;

    // 2c. 恢复读取后，成功清理代理。
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_OK);
    assert(st.count == 0 && !st.pendingRestore && m.svcs[0].applied == NULL);

    // 2d. 对比：真正被系统删除的服务（LV_PROTO_ABSENT）正确视作失权，返回 LV_OK 且 foreignChanged=true。
    assert(lv_proxy_txn_enable(&ops, &st, svcs, 1, 17898) == LV_OK);
    m.svcs[0].exists = false;
    bool foreign = false;
    assert(lv_proxy_txn_release(&ops, &st, &foreign) == LV_OK);
    assert(foreign && st.count == 0 && !st.pendingRestore);
    assert(m.openPrefs == 0 && m.lockedPrefs == 0);
    mock_free(&m);
}

// 3. 首次开启 Commit 成功 Apply 失败，且回滚再次失败时必须保留恢复记录进入 LV_RECOVERY。
static void test_enable_apply_fail_and_rollback_fail_keeps_records(void) {
    mock_store m = {0};
    mock_add_svc(&m, CFSTR("wifi"), true, NULL);
    lv_sc_ops ops = make_ops(&m);
    lv_proxy_state st = {0};
    const CFStringRef svcs[] = { CFSTR("wifi") };

    m.failApplyCount = 2;
    assert(lv_proxy_txn_enable(&ops, &st, svcs, 1, 17891) == LV_RECOVERY);
    assert(!st.active && st.pendingRestore && st.applyPending && st.count == 1);
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_OK);
    assert(st.count == 0 && !st.pendingRestore && !st.applyPending && m.svcs[0].applied == NULL);

    // 首次开启 Commit 失败：未落盘，不留脏记录。
    m.failCommit = true;
    assert(lv_proxy_txn_enable(&ops, &st, svcs, 1, 17891) == LV_INTERFACE);
    assert(st.count == 0 && !st.pendingRestore && m.svcs[0].committed == NULL);
    m.failCommit = false;
    assert(m.openPrefs == 0 && m.lockedPrefs == 0);
    mock_free(&m);
}

// 4. 切网迁移 Commit 成功但 Apply 失败：绝不丢弃已落盘的新网卡记录！
static void test_migrate_commit_ok_apply_fail_keeps_new_service_record(void) {
    mock_store m = {0};
    mock_add_svc(&m, CFSTR("wifi"), true, NULL);
    mock_add_svc(&m, CFSTR("dock"), true, NULL);
    lv_sc_ops ops = make_ops(&m);
    lv_proxy_state st = {0};

    const CFStringRef wifiOnly[] = { CFSTR("wifi") };
    assert(lv_proxy_txn_enable(&ops, &st, wifiOnly, 1, 17892) == LV_OK);

    const CFStringRef dockOnly[] = { CFSTR("dock") };
    m.failApply = true;
    bool thirdParty = false;
    assert(lv_proxy_txn_check_and_migrate(&ops, &st, dockOnly, 1, &thirdParty) == LV_MIGRATE_FAILED);
    assert(!thirdParty && st.applyPending);
    assert(st.count == 1 && CFEqual(st.records[0].service, CFSTR("dock")));
    assert(lv_proxy_intact(m.svcs[1].committed, 17892));
    assert(m.svcs[0].committed == NULL);

    m.failApply = false;
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_OK);
    assert(st.count == 0 && !st.pendingRestore && m.svcs[0].applied == NULL && m.svcs[1].applied == NULL);
    assert(m.openPrefs == 0 && m.lockedPrefs == 0);
    mock_free(&m);
}

// 5. 回归验证 P1-01 & TEST-03：通过共享生产 lv_proxy_service 完整演练“切网至全部 PAC 冲突网卡”，
// 验证旧 Wi-Fi 已恢复、新网卡 PAC 完好、watcher 释放、peer 清空、且向客户端发送了 LV_NOTICE_CHANGED 并 cancel peer！
static void test_service_switch_all_conflict_notifies_and_cleans_resources(void) {
    mock_store m = {0};
    mock_add_svc(&m, CFSTR("wifi"), true, NULL);
    CFDictionaryRef pac = make_dict_int(CFSTR("ProxyAutoConfigEnable"), 1, CFSTR("ProxyAutoConfigURLString"), CFSTR("http://pac.corp.test/p.pac"));
    mock_add_svc(&m, CFSTR("hotspot"), true, pac);
    CFRelease(pac);

    lv_sc_ops sc = make_ops(&m);
    lv_proxy_host_ops host = make_host(&m, &sc);
    lv_proxy_service svc = {0};
    void *peerA = (void *)0xA1;

    const CFStringRef wifiOnly[] = { CFSTR("wifi") };
    mock_set_primary(&m, wifiOnly, 1);
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_ENABLE, peerA, true, 17895) == LV_OK);
    assert(svc.txn.active && svc.peer == peerA && svc.watcher != NULL && m.watcherOpened == 1);

    // 切网到带 PAC 冲突的热点网卡：
    const CFStringRef hotspotOnly[] = { CFSTR("hotspot") };
    mock_set_primary(&m, hotspotOnly, 1);
    bool thirdParty = false;
    enum lv_migrate_outcome out = lv_proxy_svc_network_changed(&svc, &host, svc.watcher, &thirdParty);
    assert(out == LV_MIGRATE_NO_SERVICE && !thirdParty);

    // 严格断言：旧网卡已恢复，新网卡 PAC 原样保留，实际接管 0，watcher 已关，peer 已清，客户端已收到通知并取消连接！
    assert(m.svcs[0].applied == NULL);
    assert(lv_cf_int_nonzero(m.svcs[1].applied, CFSTR("ProxyAutoConfigEnable")));
    assert(svc.txn.count == 0 && !svc.txn.active && !svc.txn.pendingRestore);
    assert(svc.watcher == NULL && m.watcherClosed == 1);
    assert(svc.peer == NULL);
    assert(m.notifyChanged == 1 && m.lastNotifiedPeer == peerA);
    assert(m.peerCanceled == 1 && m.lastCanceledPeer == peerA);
    assert(lv_proxy_svc_is_idle(&svc));

    // 重复释放必须幂等安全，不重复发通知。
    assert(lv_proxy_svc_release(&svc, &host, LV_RELEASE_FOREIGN, NULL) == LV_OK);
    assert(m.notifyChanged == 1 && m.peerCanceled == 1);
    assert(m.openPrefs == 0 && m.lockedPrefs == 0);
    mock_free(&m);
}

// 6. 回归验证 P1-02 & TEST-03：首次主动关闭恢复失败 -> 后台连续失败后重试成功 -> 向原 peer 发 LV_NOTICE_RESTORED ->
// 重复关闭/LV_PROXY_RECOVER/重新开启/新旧租约隔离/第三方变更后自动恢复 全状态转换矩阵。
static void test_service_background_recovery_and_full_lifecycle(void) {
    mock_store m = {0};
    mock_add_svc(&m, CFSTR("wifi"), true, NULL);
    lv_sc_ops sc = make_ops(&m);
    lv_proxy_host_ops host = make_host(&m, &sc);
    lv_proxy_service svc = {0};
    void *peerA = (void *)0xB1;
    void *peerB = (void *)0xB2;

    const CFStringRef wifiOnly[] = { CFSTR("wifi") };
    mock_set_primary(&m, wifiOnly, 1);
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_ENABLE, peerA, true, 17896) == LV_OK);

    // (a) 首次主动关闭遭遇 Commit 失败 -> 返回 LV_RECOVERY，保留 peer 与记录并调度后台重试。
    m.failCommit = true;
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_RESTORE, peerA, true, 0) == LV_RECOVERY);
    assert(svc.txn.pendingRestore && svc.txn.count == 1 && svc.peer == peerA && svc.retryScheduled && m.retryScheduledCount == 1);

    // (b) 后台第 1 次自动重试依然失败 -> 继续调度下一轮，不发 restored 通知。
    assert(lv_proxy_svc_retry_tick(&svc, &host) == LV_RECOVERY);
    assert(svc.txn.pendingRestore && svc.retryScheduled && m.retryScheduledCount == 2 && m.notifyRestored == 0);

    // (c) 解除故障，后台第 2 次自动重试成功 -> 必须向原 peerA 发 LV_NOTICE_RESTORED 并 cancel peerA！
    m.failCommit = false;
    assert(lv_proxy_svc_retry_tick(&svc, &host) == LV_OK);
    assert(lv_proxy_svc_is_idle(&svc) && m.svcs[0].applied == NULL);
    assert(m.notifyRestored == 1 && m.lastNotifiedPeer == peerA);
    assert(m.peerCanceled == 1 && m.lastCanceledPeer == peerA);

    // (d) 恢复完成后，权威探查 LV_PROXY_RECOVER 返回 LV_OK；而原 LV_PROXY_RESTORE 仍维持严格归属拒绝 LV_PERMISSION！
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_RECOVER, peerA, true, 0) == LV_OK);
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_RESTORE, peerA, true, 0) == LV_PERMISSION);

    // (e) 自动恢复期间重新开启系统代理：自动清理旧待恢复记录、通知旧 peerA restored、并成功为 peerB 开启新租约！
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_ENABLE, peerA, true, 17896) == LV_OK);
    m.failApply = true;
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_RESTORE, peerA, true, 0) == LV_RECOVERY);
    assert(svc.txn.pendingRestore && svc.peer == peerA);
    m.failApply = false;
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_ENABLE, peerB, true, 17897) == LV_OK);
    assert(svc.txn.active && svc.peer == peerB && svc.txn.port == 17897);
    assert(m.notifyRestored == 2 && m.lastNotifiedPeer == peerA);

    // (f) peerB 活跃期间：旧 peerA 断链或发起 LV_PROXY_RECOVER 绝不能干扰或误释放 peerB！
    lv_proxy_svc_peer_disconnected(&svc, &host, peerA);
    assert(svc.txn.active && svc.peer == peerB);
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_RECOVER, peerA, true, 0) == LV_BUSY);
    assert(svc.txn.active && svc.peer == peerB);

    // (g) 第三方修改配置触发被动释放失败 -> 先发 LV_NOTICE_RECOVERY 且不 cancel -> 后台重试成功再发 LV_NOTICE_RESTORED 并 cancel！
    CFDictionaryRef foreign = make_dict_int(CFSTR("HTTPEnable"), 1, CFSTR("HTTPProxy"), CFSTR("10.0.0.8"));
    CFRelease(m.svcs[0].committed);
    m.svcs[0].committed = (CFDictionaryRef)CFRetain(foreign);
    CFRelease(m.svcs[0].draft);
    m.svcs[0].draft = (CFDictionaryRef)CFRetain(foreign);
    CFRelease(foreign);
    // 让 HTTP 被第三方改了但 HTTPS/SOCKS 仍属 Lanvia，需要恢复；模拟 Commit 失败触发被动恢复失败。
    // 先把 HTTPS/SOCKS 保留在 committed 中以便触发写盘恢复：
    CFMutableDictionaryRef partial = CFDictionaryCreateMutableCopy(NULL, 0, m.svcs[0].applied);
    CFDictionarySetValue(partial, CFSTR("HTTPProxy"), CFSTR("10.0.0.8"));
    CFRelease(m.svcs[0].committed); m.svcs[0].committed = partial;
    CFRelease(m.svcs[0].draft); m.svcs[0].draft = CFDictionaryCreateCopy(NULL, partial);
    m.failCommit = true;
    int prevCancel = m.peerCanceled;
    bool tp = false;
    assert(lv_proxy_svc_network_changed(&svc, &host, svc.watcher, &tp) == LV_MIGRATE_FAILED && tp);
    assert(m.notifyRecovery == 1 && m.peerCanceled == prevCancel && svc.peer == peerB && svc.txn.pendingRestore);
    m.failCommit = false;
    assert(lv_proxy_svc_retry_tick(&svc, &host) == LV_OK);
    assert(m.notifyRestored == 3 && m.lastNotifiedPeer == peerB && m.peerCanceled == prevCancel + 1 && lv_proxy_svc_is_idle(&svc));
    // 确认第三方 HTTPProxy=10.0.0.8 未被覆盖！
    CFTypeRef tpHost = m.svcs[0].applied ? CFDictionaryGetValue(m.svcs[0].applied, CFSTR("HTTPProxy")) : NULL;
    assert(tpHost != NULL && CFEqual(tpHost, CFSTR("10.0.0.8")));
    assert(m.openPrefs == 0 && m.lockedPrefs == 0);
    mock_free(&m);
}

// 7. 多主服务部分冲突 + 旧网卡恢复失败但新网卡接管成功，保留两类记录不互相挤占。
static void test_partial_conflict_and_old_restore_failure(void) {
    mock_store m = {0};
    mock_add_svc(&m, CFSTR("wifi"), true, NULL);
    CFDictionaryRef third = make_dict_int(CFSTR("HTTPEnable"), 1, CFSTR("HTTPProxy"), CFSTR("corp.proxy.test"));
    mock_add_svc(&m, CFSTR("vpn-nic"), true, third);
    CFRelease(third);
    mock_add_svc(&m, CFSTR("dock"), true, NULL);

    lv_sc_ops ops = make_ops(&m);
    lv_proxy_state st = {0};
    const CFStringRef init[] = { CFSTR("wifi"), CFSTR("vpn-nic") };
    assert(lv_proxy_txn_enable(&ops, &st, init, 2, 17893) == LV_OK);
    assert(st.count == 1 && CFEqual(st.records[0].service, CFSTR("wifi")));
    CFTypeRef corpHost = m.svcs[1].applied ? CFDictionaryGetValue(m.svcs[1].applied, CFSTR("HTTPProxy")) : NULL;
    assert(corpHost != NULL && CFEqual(corpHost, CFSTR("corp.proxy.test")));

    const CFStringRef next[] = { CFSTR("dock") };
    m.failSetService = CFSTR("wifi");
    assert(lv_proxy_txn_check_and_migrate(&ops, &st, next, 1, NULL) == LV_MIGRATE_APPLIED);
    assert(st.count == 2);
    assert(lv_proxy_intact(m.svcs[2].applied, 17893));
    m.failSetService = NULL;
    assert(lv_proxy_txn_release(&ops, &st, NULL) == LV_OK);
    assert(st.count == 0 && m.svcs[0].applied == NULL && m.svcs[2].applied == NULL);
    assert(m.openPrefs == 0 && m.lockedPrefs == 0);
    mock_free(&m);
}

// 8. 回归验证 FIX-02：后台服务重启导致内存恢复记录丢失时的全部真实恢复结果核查与幂等性。
// 覆盖：正常恢复成功、恢复失败后重试成功、无记录但代理残留、无记录且代理已清理、第三方代理/PAC 保留、读取异常无法确认、重复恢复幂等。
static void test_recover_outcome_matrix_and_restart_residual(void) {
    mock_store m = {0};
    CFDictionaryRef orig = make_dict_int(CFSTR("HTTPEnable"), 0, CFSTR("HTTPProxy"), CFSTR("orig.example"));
    mock_add_svc(&m, CFSTR("wifi"), true, orig);
    CFRelease(orig);

    lv_sc_ops sc = make_ops(&m);
    lv_proxy_host_ops host = make_host(&m, &sc);
    const CFStringRef wifiOnly[] = { CFSTR("wifi") };
    mock_set_primary(&m, wifiOnly, 1);

    // (a) 正常开启 -> 正常恢复成功 -> 返回 LV_RECOVER_RESTORED；随后幂等重复 LV_PROXY_RECOVER -> LV_RECOVER_NO_RECORD_CLEAN。
    lv_proxy_service svc = {0};
    void *peerA = (void *)0xC1;
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_ENABLE, peerA, true, 17901) == LV_OK);
    enum lv_recover_outcome outcome = LV_RECOVER_UNCONFIRMED;
    uint16_t residualPort = 0;
    assert(lv_proxy_svc_handle_request_detail(&svc, &host, LV_API, LV_PROXY_RESTORE, peerA, true, 0, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_RESTORED && residualPort == 0 && !lv_proxy_intact(m.svcs[0].applied, 17901));
    assert(lv_proxy_svc_handle_request_detail(&svc, &host, LV_API, LV_PROXY_RECOVER, peerA, true, 17901, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_NO_RECORD_CLEAN && residualPort == 0);

    // (b) 恢复失败后重试成功：先 LV_RECOVERY，再经 LV_PROXY_RECOVER 成功并返回 LV_RECOVER_RESTORED。
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_ENABLE, peerA, true, 17902) == LV_OK);
    m.failCommit = true;
    assert(lv_proxy_svc_handle_request_detail(&svc, &host, LV_API, LV_PROXY_RESTORE, peerA, true, 0, &outcome, &residualPort) == LV_RECOVERY);
    m.failCommit = false;
    assert(lv_proxy_svc_handle_request_detail(&svc, &host, LV_API, LV_PROXY_RECOVER, (void *)0xC2, true, 17902, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_RESTORED && residualPort == 0 && !lv_proxy_intact(m.svcs[0].applied, 17902));

    // (c) 关键场景：开启后模拟后台服务异常重启（内存 lv_proxy_service 丢失），但系统代理配置仍指向 127.0.0.1:17903！
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_ENABLE, peerA, true, 17903) == LV_OK);
    assert(lv_proxy_intact(m.svcs[0].applied, 17903));
    lv_proxy_service restarted = {0};
    assert(lv_proxy_svc_handle_request_detail(&restarted, &host, LV_API, LV_PROXY_RECOVER, (void *)0xC3, true, 17903, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_NO_RECORD_RESIDUAL && residualPort == 17903);
    // 无记录时绝不盲目覆盖系统代理，配置应保持原样等待用户确认清理。
    assert(lv_proxy_intact(m.svcs[0].applied, 17903));
    // 即使不传预期端口（expectedPort=0），也必须检出本机残留端口，绝不误报干净或已恢复。
    assert(lv_proxy_svc_handle_request_detail(&restarted, &host, LV_API, LV_PROXY_RECOVER, (void *)0xC3, true, 0, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_NO_RECORD_RESIDUAL && residualPort == 17903);
    // 清理原内存记录释放测试引用。
    lv_proxy_state_clear(&svc.txn);

    // (d) 无记录且用户/第三方把代理改为了其他客户端或 PAC：返回 LV_RECOVER_EXTERNAL_CHANGED，绝不覆盖第三方设置！
    CFDictionaryRef pac = make_dict_int(CFSTR("ProxyAutoConfigEnable"), 1, CFSTR("ProxyAutoConfigURLString"), CFSTR("http://corp.test/auto.pac"));
    CFRelease(m.svcs[0].committed); m.svcs[0].committed = (CFDictionaryRef)CFRetain(pac);
    CFRelease(m.svcs[0].draft); m.svcs[0].draft = (CFDictionaryRef)CFRetain(pac);
    CFRelease(m.svcs[0].applied); m.svcs[0].applied = (CFDictionaryRef)CFRetain(pac);
    CFRelease(pac);
    assert(lv_proxy_svc_handle_request_detail(&restarted, &host, LV_API, LV_PROXY_RECOVER, (void *)0xC4, true, 17903, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_EXTERNAL_CHANGED && residualPort == 0);
    assert(lv_cf_int_nonzero(m.svcs[0].applied, CFSTR("ProxyAutoConfigEnable")));

    // 指向其他本机端口（如另一个代理工具 127.0.0.1:9999）且 expectedPort=17903：绝不误判为 Lanvia 残留，识别为外部代理！
    CFMutableDictionaryRef otherLocal = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int one = 1, otherPort = 9999;
    CFNumberRef cfOne = CFNumberCreate(NULL, kCFNumberIntType, &one);
    CFNumberRef cfOther = CFNumberCreate(NULL, kCFNumberIntType, &otherPort);
    CFDictionarySetValue(otherLocal, CFSTR("HTTPEnable"), cfOne);
    CFDictionarySetValue(otherLocal, CFSTR("HTTPProxy"), CFSTR("127.0.0.1"));
    CFDictionarySetValue(otherLocal, CFSTR("HTTPPort"), cfOther);
    CFRelease(cfOne); CFRelease(cfOther);
    CFRelease(m.svcs[0].committed); m.svcs[0].committed = (CFDictionaryRef)CFRetain(otherLocal);
    CFRelease(m.svcs[0].draft); m.svcs[0].draft = (CFDictionaryRef)CFRetain(otherLocal);
    CFRelease(m.svcs[0].applied); m.svcs[0].applied = otherLocal;
    assert(lv_proxy_svc_handle_request_detail(&restarted, &host, LV_API, LV_PROXY_RECOVER, (void *)0xC4, true, 17903, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_EXTERNAL_CHANGED && residualPort == 0);

    // (e) 无记录且读取系统配置失败（如 Lock 失败或 proto_get 失败）-> 返回 LV_RECOVER_UNCONFIRMED，绝不误报已清理或已恢复！
    m.failLock = true;
    assert(lv_proxy_svc_handle_request_detail(&restarted, &host, LV_API, LV_PROXY_RECOVER, (void *)0xC5, true, 17903, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_UNCONFIRMED && residualPort == 0);
    m.failLock = false;
    m.failGetService = CFSTR("wifi");
    assert(lv_proxy_svc_handle_request_detail(&restarted, &host, LV_API, LV_PROXY_RECOVER, (void *)0xC5, true, 17903, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_UNCONFIRMED && residualPort == 0);
    m.failGetService = NULL;

    // (f) 有记录但所有字段已被第三方覆盖后恢复 -> 返回 LV_RECOVER_EXTERNAL_CHANGED，保留第三方设置。
    CFRelease(m.svcs[0].committed); m.svcs[0].committed = NULL;
    CFRelease(m.svcs[0].draft); m.svcs[0].draft = NULL;
    CFRelease(m.svcs[0].applied); m.svcs[0].applied = NULL;
    lv_proxy_service svc2 = {0};
    assert(lv_proxy_svc_handle_request(&svc2, &host, LV_API, LV_PROXY_ENABLE, peerA, true, 17904) == LV_OK);
    CFDictionaryRef third = make_dict_int(CFSTR("HTTPEnable"), 1, CFSTR("HTTPProxy"), CFSTR("proxy.corp.test"));
    CFRelease(m.svcs[0].committed); m.svcs[0].committed = (CFDictionaryRef)CFRetain(third);
    CFRelease(m.svcs[0].draft); m.svcs[0].draft = (CFDictionaryRef)CFRetain(third);
    CFRelease(m.svcs[0].applied); m.svcs[0].applied = (CFDictionaryRef)CFRetain(third);
    CFRelease(third);
    assert(lv_proxy_svc_handle_request_detail(&svc2, &host, LV_API, LV_PROXY_RESTORE, peerA, true, 0, &outcome, &residualPort) == LV_OK);
    CFTypeRef thirdHost = m.svcs[0].applied ? CFDictionaryGetValue(m.svcs[0].applied, CFSTR("HTTPProxy")) : NULL;
    assert(outcome == LV_RECOVER_EXTERNAL_CHANGED && thirdHost != NULL && CFEqual(thirdHost, CFSTR("proxy.corp.test")));

    // (g) 回归验证 B07（Commit 成功、Apply 失败、服务重启导致持久化已清理但运行态仍指旧端口）：
    // 仅凭持久化配置已空绝不能误报 LV_RECOVER_NO_RECORD_CLEAN，必须依据运行态检测到 LV_RECOVER_NO_RECORD_RESIDUAL！
    CFRelease(m.svcs[0].committed); m.svcs[0].committed = NULL;
    CFRelease(m.svcs[0].draft); m.svcs[0].draft = NULL;
    CFRelease(m.svcs[0].applied); m.svcs[0].applied = NULL;
    lv_proxy_service svc3 = {0};
    assert(lv_proxy_svc_handle_request(&svc3, &host, LV_API, LV_PROXY_ENABLE, peerA, true, 17905) == LV_OK);
    m.failApply = true;
    assert(lv_proxy_svc_handle_request_detail(&svc3, &host, LV_API, LV_PROXY_RESTORE, peerA, true, 0, &outcome, &residualPort) == LV_RECOVERY);
    assert(!lv_proxy_intact(m.svcs[0].committed, 17905) && lv_proxy_intact(m.svcs[0].applied, 17905));
    lv_proxy_state_clear(&svc3.txn);
    m.failApply = false;
    lv_proxy_service restartedApply = {0};
    assert(lv_proxy_svc_handle_request_detail(&restartedApply, &host, LV_API, LV_PROXY_RECOVER, (void *)0xC6, true, 17905, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_NO_RECORD_RESIDUAL && residualPort == 17905);
    assert(lv_proxy_intact(m.svcs[0].applied, 17905));

    // (h) 持久化已清空但运行态无法读取（failLiveRead 或未提供 live_proxies_get）-> 必须返回 LV_RECOVER_UNCONFIRMED，绝不误报 clean！
    CFRelease(m.svcs[0].applied); m.svcs[0].applied = NULL;
    m.failLiveRead = true;
    assert(lv_proxy_svc_handle_request_detail(&restartedApply, &host, LV_API, LV_PROXY_RECOVER, (void *)0xC6, true, 17905, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_UNCONFIRMED && residualPort == 0);
    m.failLiveRead = false;
    lv_sc_ops scNoLive = sc;
    scNoLive.live_proxies_get = NULL;
    lv_proxy_host_ops hostNoLive = host;
    hostNoLive.sc = &scNoLive;
    assert(lv_proxy_svc_handle_request_detail(&restartedApply, &hostNoLive, LV_API, LV_PROXY_RECOVER, (void *)0xC6, true, 17905, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_UNCONFIRMED && residualPort == 0);

    // 持久化与运行态均已确认清理 -> 才返回 LV_RECOVER_NO_RECORD_CLEAN。
    assert(lv_proxy_svc_handle_request_detail(&restartedApply, &host, LV_API, LV_PROXY_RECOVER, (void *)0xC6, true, 17905, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_NO_RECORD_CLEAN && residualPort == 0);

    // (i) 回归验证 T04：仅 __SCOPED__ 中存在运行态代理残留（顶层 SCDynamicStoreCopyProxies 字典无代理键，且持久化已清空）：
    // 必须准确检出 LV_RECOVER_NO_RECORD_RESIDUAL 与正确残留端口，绝不能误报 clean 或 restored，且不修改原始配置。
    CFMutableDictionaryRef scopedOnly = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int scopedOne = 1, scopedPort = 17906;
    CFNumberRef cfScopedOne = CFNumberCreate(NULL, kCFNumberIntType, &scopedOne);
    CFNumberRef cfScopedPort = CFNumberCreate(NULL, kCFNumberIntType, &scopedPort);
    CFDictionarySetValue(scopedOnly, CFSTR("HTTPEnable"), cfScopedOne);
    CFDictionarySetValue(scopedOnly, CFSTR("HTTPProxy"), CFSTR("127.0.0.1"));
    CFDictionarySetValue(scopedOnly, CFSTR("HTTPPort"), cfScopedPort);
    CFDictionarySetValue(scopedOnly, CFSTR("HTTPSEnable"), cfScopedOne);
    CFDictionarySetValue(scopedOnly, CFSTR("HTTPSProxy"), CFSTR("127.0.0.1"));
    CFDictionarySetValue(scopedOnly, CFSTR("HTTPSPort"), cfScopedPort);
    CFDictionarySetValue(scopedOnly, CFSTR("SOCKSEnable"), cfScopedOne);
    CFDictionarySetValue(scopedOnly, CFSTR("SOCKSProxy"), CFSTR("127.0.0.1"));
    CFDictionarySetValue(scopedOnly, CFSTR("SOCKSPort"), cfScopedPort);
    CFRelease(cfScopedOne);
    CFRelease(cfScopedPort);
    if (m.svcs[0].committed) { CFRelease(m.svcs[0].committed); m.svcs[0].committed = NULL; }
    if (m.svcs[0].draft) { CFRelease(m.svcs[0].draft); m.svcs[0].draft = NULL; }
    if (m.svcs[0].applied) CFRelease(m.svcs[0].applied);
    m.svcs[0].applied = scopedOnly;
    m.liveScopedOnly = true;
    // 自检测试构造：顶层 live 字典确无 HTTPProxy，仅 __SCOPED__["wifi"] 存在 127.0.0.1:17906。
    CFDictionaryRef liveCheck = NULL;
    assert(ops_live_proxies_get(&m, &liveCheck) == LV_PROTO_OK && liveCheck != NULL);
    assert(CFDictionaryGetValue(liveCheck, CFSTR("HTTPProxy")) == NULL);
    assert(CFDictionaryGetValue(liveCheck, CFSTR("__SCOPED__")) != NULL);
    CFRelease(liveCheck);

    lv_proxy_service restartedScoped = {0};
    outcome = LV_RECOVER_UNCONFIRMED;
    residualPort = 0;
    assert(lv_proxy_svc_handle_request_detail(&restartedScoped, &host, LV_API, LV_PROXY_RECOVER, (void *)0xC7, true, 17906, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_NO_RECORD_RESIDUAL && residualPort == 17906);
    assert(m.svcs[0].committed == NULL && lv_proxy_intact(m.svcs[0].applied, 17906));
    // expectedPort=0（不带预期端口）同样必须从 __SCOPED__ 准确检出残留端口。
    outcome = LV_RECOVER_UNCONFIRMED;
    residualPort = 0;
    assert(lv_proxy_svc_handle_request_detail(&restartedScoped, &host, LV_API, LV_PROXY_RECOVER, (void *)0xC7, true, 0, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_NO_RECORD_RESIDUAL && residualPort == 17906);
    assert(m.svcs[0].committed == NULL && lv_proxy_intact(m.svcs[0].applied, 17906));
    m.liveScopedOnly = false;

    assert(m.openPrefs == 0 && m.lockedPrefs == 0);
    mock_free(&m);
}

// MED-02：切网后非主网卡持久化残留不能漏检；断网（无主服务）且全部持久化与运行态均干净时不误报 unconfirmed。
static void test_non_primary_service_residual_and_offline_clean(void) {
    mock_store m = {0};
    m.consoleOK = true;
    mock_add_svc(&m, CFSTR("SVC-WIFI"), true, NULL);
    mock_add_svc(&m, CFSTR("SVC-ETH"), true, NULL);
    lv_sc_ops ops = make_ops(&m);
    lv_proxy_host_ops host = make_host(&m, &ops);

    // 1. 先在 SVC-ETH 上开启系统代理，再切主网卡为 SVC-WIFI（干净），模拟后台服务重启丢内存记录。
    const CFStringRef ethOnly[1] = { CFSTR("SVC-ETH") };
    mock_set_primary(&m, ethOnly, 1);
    lv_proxy_service svc = {0};
    assert(lv_proxy_svc_handle_request(&svc, &host, LV_API, LV_PROXY_ENABLE, (void *)0xD1, true, 17910) == LV_OK);
    assert(lv_proxy_intact(m.svcs[1].committed, 17910));

    // 主网卡切换为干净的 SVC-WIFI，SVC-ETH 仍留有 17910 持久化代理，且服务重启后内存记录清空。
    const CFStringRef wifiOnly[1] = { CFSTR("SVC-WIFI") };
    mock_set_primary(&m, wifiOnly, 1);
    lv_proxy_service restarted = {0};
    enum lv_recover_outcome outcome = LV_RECOVER_UNCONFIRMED;
    uint16_t residualPort = 0;
    assert(lv_proxy_svc_handle_request_detail(&restarted, &host, LV_API, LV_PROXY_RECOVER, (void *)0xD2, true, 17910, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_NO_RECORD_RESIDUAL && residualPort == 17910);

    // 2. 清理 SVC-ETH 配置并模拟彻底断网（primaryCount == 0）：必须确认 clean 而非误报 unconfirmed。
    CFRelease(m.svcs[1].committed); m.svcs[1].committed = NULL;
    CFRelease(m.svcs[1].draft); m.svcs[1].draft = NULL;
    CFRelease(m.svcs[1].applied); m.svcs[1].applied = NULL;
    mock_set_primary(&m, NULL, 0);
    outcome = LV_RECOVER_UNCONFIRMED;
    residualPort = 0;
    assert(lv_proxy_svc_handle_request_detail(&restarted, &host, LV_API, LV_PROXY_RECOVER, (void *)0xD3, true, 17910, &outcome, &residualPort) == LV_OK);
    assert(outcome == LV_RECOVER_NO_RECORD_CLEAN && residualPort == 0);

    lv_proxy_state_clear(&svc.txn);
    assert(m.openPrefs == 0 && m.lockedPrefs == 0);
    mock_free(&m);
}

static void expect_inspection(mock_store *m, const lv_sc_ops *ops, enum lv_recover_outcome expected) {
    lv_proxy_host_ops host = make_host(m, ops);
    lv_proxy_service restarted = {0};
    enum lv_recover_outcome outcome = LV_RECOVER_RESTORED;
    uint16_t port = 1;
    assert(lv_proxy_svc_handle_request_detail(&restarted, &host, LV_API, LV_PROXY_RECOVER,
        (void *)0xD4, true, 17911, &outcome, &port) == LV_OK);
    assert(outcome == expected);
    assert(port == (expected == LV_RECOVER_NO_RECORD_RESIDUAL ? 17911 : 0));
    assert(m->openPrefs == 0 && m->lockedPrefs == 0 && m->watcherOpened == m->watcherClosed);
}

static void test_incomplete_service_inspection(void) {
    mock_store m = {0};
    lv_sc_ops ops = make_ops(&m);
    // 枚举成功、无启用服务时可确认干净。读取失败时，即使运行态为空也不能确认。
    expect_inspection(&m, &ops, LV_RECOVER_NO_RECORD_CLEAN);
    m.failListServices = true;
    expect_inspection(&m, &ops, LV_RECOVER_UNCONFIRMED);
    m.failListServices = false;
    mock_add_svc(&m, CFSTR(""), true, NULL);
    expect_inspection(&m, &ops, LV_RECOVER_UNCONFIRMED);
    mock_free(&m);

    for (unsigned i = 0; i < LV_MAX_INSPECT_SERVICES; i++) {
        CFStringRef id = CFStringCreateWithFormat(NULL, NULL, CFSTR("svc-%u"), i);
        mock_add_svc(&m, id, true, NULL);
        CFRelease(id);
    }
    // 主服务与枚举结果重复，且重复项排在末尾，恰好到达上限不算截断。
    mock_set_primary(&m, &m.svcs[LV_MAX_INSPECT_SERVICES - 1].id, 1);
    expect_inspection(&m, &ops, LV_RECOVER_NO_RECORD_CLEAN);
    m.failListServices = true;
    expect_inspection(&m, &ops, LV_RECOVER_UNCONFIRMED);
    m.failListServices = false;
    lv_sc_ops noList = ops;
    noList.list_services = NULL;
    expect_inspection(&m, &noList, LV_RECOVER_UNCONFIRMED);

    // 枚举自身未超限，合并主服务时才超限。停用项不能影响计数。
    mock_add_svc(&m, CFSTR("extra"), false, NULL);
    expect_inspection(&m, &ops, LV_RECOVER_NO_RECORD_CLEAN);
    const CFStringRef extra[] = { CFSTR("extra") };
    mock_set_primary(&m, extra, 1);
    expect_inspection(&m, &ops, LV_RECOVER_UNCONFIRMED);
    mock_set_primary(&m, NULL, 0);
    m.svcs[LV_MAX_INSPECT_SERVICES].enabled = true;
    lv_proxy_state lease = {0};
    assert(lv_proxy_txn_enable(&ops, &lease, extra, 1, 17911) == LV_OK);
    lv_proxy_state_clear(&lease);
    expect_inspection(&m, &ops, LV_RECOVER_UNCONFIRMED);
    // 末尾的残留因容量无法核实，待恢复到可完整枚举后必须能检出。
    m.svcs[0].enabled = false;
    expect_inspection(&m, &ops, LV_RECOVER_NO_RECORD_RESIDUAL);
    m.svcs[0].enabled = true;

    // 枚举不完整时，发现第三方设置不能推断安全；已确认残留则必须带回端口。
    m.svcs[0].committed = make_dict_int(CFSTR("ProxyAutoConfigEnable"), 1, NULL, NULL);
    expect_inspection(&m, &ops, LV_RECOVER_UNCONFIRMED);
    const CFStringRef selected[] = { m.svcs[1].id };
    assert(lv_proxy_txn_enable(&ops, &lease, selected, 1, 17911) == LV_OK);
    lv_proxy_state_clear(&lease);
    expect_inspection(&m, &ops, LV_RECOVER_NO_RECORD_RESIDUAL);
    mock_set_primary(&m, selected, 1);
    m.failListServices = true;
    CFRelease(m.svcs[1].committed);
    m.svcs[1].committed = NULL;
    expect_inspection(&m, &ops, LV_RECOVER_NO_RECORD_RESIDUAL);
    assert(lv_proxy_intact(m.svcs[1].applied, 17911));
    mock_free(&m);
}

int main(void) {
    test_release_faults_preserve_records();
    test_read_failure_preserves_records_vs_deleted_service();
    test_enable_apply_fail_and_rollback_fail_keeps_records();
    test_migrate_commit_ok_apply_fail_keeps_new_service_record();
    test_service_switch_all_conflict_notifies_and_cleans_resources();
    test_service_background_recovery_and_full_lifecycle();
    test_partial_conflict_and_old_restore_failure();
    test_recover_outcome_matrix_and_restart_residual();
    test_non_primary_service_residual_and_offline_clean();
    test_incomplete_service_inspection();
    printf("Proxy transaction & service integration fault-injection · create/lock/read/set/commit/apply/rollback/migrate/conflict/recovery/notify/outcome passed\n");
    return 0;
}
