//go:build darwin && cgo

#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <xpc/xpc.h>

#include "../../helper/ProxyTransaction.h"
#include "../../helper/ProxyXPC.h"
#include "../../internal/capture/wake_darwin.h"

// 跨语言测试桥接层：在进程内运行真实匿名 XPC 服务与客户端，
// 直接驱动生产 ProxyTransaction.h、ProxyXPC.h 与 wake_darwin.h，不触碰真实系统网络配置。

typedef struct {
    CFDictionaryRef committed;
    CFDictionaryRef staged;
    CFDictionaryRef applied;
    bool locked;
    bool failLock;
    bool failCommit;
    bool failApply;
    bool failRead;
    bool failLiveRead;
} lv_mock_store;

typedef struct {
    dispatch_queue_t queue;
    xpc_connection_t listener;
    xpc_endpoint_t endpoint;
    lv_proxy_service svc;
    lv_proxy_host_ops host;
    lv_sc_ops sc;
    lv_mock_store store;
    int watcherMarker;
    unsigned retryScheduledCount;
    bool hasActiveService;
    bool legacyMissingOutcome;
    int lastRestoreStatus;
} lv_bridge;

typedef struct {
    xpc_connection_t conn;
    dispatch_queue_t queue;
    pthread_mutex_t mu;
    int writer;
    bool handlerReleased;
    _Atomic int refs;
} lv_bridge_client;

static CFStringRef kBridgeServiceID = CFSTR("BRIDGE-SVC-EN0");

static CFDictionaryRef dict_copy_or_null(CFDictionaryRef src) {
    if (!src) return NULL;
    return CFDictionaryCreateCopy(NULL, src);
}

// ---------- 模拟 SystemConfiguration 事务后端（实现 lv_sc_ops） ----------

static void *mock_prefs_create(void *ctx) {
    return ctx;
}
static bool mock_prefs_lock(void *ctx, void *prefs) {
    (void)prefs;
    lv_bridge *b = (lv_bridge *)ctx;
    if (b->store.failLock || b->store.locked) return false;
    b->store.locked = true;
    if (b->store.staged) CFRelease(b->store.staged);
    b->store.staged = dict_copy_or_null(b->store.committed);
    return true;
}
static void mock_prefs_unlock(void *ctx, void *prefs) {
    (void)prefs;
    lv_bridge *b = (lv_bridge *)ctx;
    b->store.locked = false;
    if (b->store.staged) {
        CFRelease(b->store.staged);
        b->store.staged = NULL;
    }
}
static void mock_prefs_sync(void *ctx, void *prefs) {
    (void)prefs;
    lv_bridge *b = (lv_bridge *)ctx;
    if (b->store.staged) CFRelease(b->store.staged);
    b->store.staged = dict_copy_or_null(b->store.committed);
}
static bool mock_prefs_commit(void *ctx, void *prefs) {
    (void)prefs;
    lv_bridge *b = (lv_bridge *)ctx;
    if (b->store.failCommit) return false;
    if (b->store.committed) CFRelease(b->store.committed);
    b->store.committed = dict_copy_or_null(b->store.staged);
    return true;
}
static bool mock_prefs_apply(void *ctx, void *prefs) {
    (void)prefs;
    lv_bridge *b = (lv_bridge *)ctx;
    if (b->store.failApply) return false;
    if (b->store.applied) CFRelease(b->store.applied);
    b->store.applied = dict_copy_or_null(b->store.committed);
    return true;
}
static void mock_prefs_release(void *ctx, void *prefs) {
    (void)ctx;
    (void)prefs;
}
static bool mock_list_services(void *ctx, void *prefs, lv_inspect_services *list) {
    (void)ctx;
    (void)prefs;
    lv_inspect_add(list, kBridgeServiceID);
    return true;
}
static enum lv_proto_status mock_live_proxies_get(void *ctx, CFDictionaryRef *cfgOut) {
    lv_bridge *b = (lv_bridge *)ctx;
    if (cfgOut) *cfgOut = NULL;
    if (b->store.failLiveRead) return LV_PROTO_ERROR;
    if (cfgOut) *cfgOut = dict_copy_or_null(b->store.applied);
    return LV_PROTO_OK;
}
static enum lv_proto_status mock_proto_open(
    void *ctx, void *prefs, CFStringRef serviceID, void **protoOut, bool *enabledOut
) {
    (void)prefs;
    lv_bridge *b = (lv_bridge *)ctx;
    if (protoOut) *protoOut = NULL;
    if (enabledOut) *enabledOut = false;
    if (b->store.failRead) return LV_PROTO_ERROR;
    if (!CFEqual(serviceID, kBridgeServiceID)) return LV_PROTO_ABSENT;
    if (enabledOut) *enabledOut = true;
    if (protoOut) *protoOut = (void *)&b->store;
    return LV_PROTO_OK;
}
static void mock_proto_close(void *ctx, void *proto) {
    (void)ctx;
    (void)proto;
}
static enum lv_proto_status mock_proto_get(void *ctx, void *proto, CFDictionaryRef *cfgOut) {
    (void)proto;
    lv_bridge *b = (lv_bridge *)ctx;
    if (b->store.failRead) {
        if (cfgOut) *cfgOut = NULL;
        return LV_PROTO_ERROR;
    }
    if (cfgOut) *cfgOut = b->store.staged;
    return LV_PROTO_OK;
}
static bool mock_proto_set(void *ctx, void *proto, CFDictionaryRef cfg) {
    (void)proto;
    lv_bridge *b = (lv_bridge *)ctx;
    if (b->store.staged) CFRelease(b->store.staged);
    b->store.staged = dict_copy_or_null(cfg);
    return true;
}

// ---------- 服务端宿主回调（与 helper/Network.c 保持完全一致的 XPC 编码与通知） ----------

static void *bridge_watcher_open(void *ctx) {
    lv_bridge *b = (lv_bridge *)ctx;
    return (void *)&b->watcherMarker;
}
static bool bridge_watcher_start(void *ctx, void *watcher) {
    (void)ctx;
    (void)watcher;
    return true;
}
static void bridge_watcher_close(void *ctx, void *watcher) {
    (void)ctx;
    (void)watcher;
}
static unsigned bridge_collect_services(void *ctx, void *watcher, CFStringRef out[LV_MAX_PROXY_SERVICES]) {
    (void)watcher;
    lv_bridge *b = (lv_bridge *)ctx;
    if (!b->hasActiveService) return 0;
    out[0] = (CFStringRef)CFRetain(kBridgeServiceID);
    return 1;
}
static bool bridge_is_console(void *ctx, void *peer) {
    (void)ctx;
    return peer != NULL;
}
static void bridge_notify_peer(void *ctx, void *peer, enum lv_proxy_notice notice) {
    (void)ctx;
    if (!peer) return;
    xpc_object_t note = lv_proxy_make_notice(notice);
    if (!note) return;
    xpc_connection_send_message((xpc_connection_t)peer, note);
    xpc_release(note);
}
static void bridge_cancel_peer(void *ctx, void *peer) {
    (void)ctx;
    if (peer) xpc_connection_cancel((xpc_connection_t)peer);
}
static void bridge_schedule_retry(void *ctx) {
    lv_bridge *b = (lv_bridge *)ctx;
    b->retryScheduledCount++;
}
static void bridge_on_idle(void *ctx) {
    (void)ctx;
}

static void bridge_serve(lv_bridge *b, xpc_connection_t peer, xpc_object_t request) {
    if (xpc_get_type(request) != XPC_TYPE_DICTIONARY) {
        lv_proxy_svc_peer_disconnected(&b->svc, &b->host, (void *)peer);
        if (request == XPC_ERROR_CONNECTION_INVALID) {
            xpc_release(peer);
        }
        return;
    }
    xpc_object_t reply = xpc_dictionary_create_reply(request);
    if (!reply) return;
    uint64_t api = xpc_dictionary_get_uint64(request, "api");
    uint64_t op = xpc_dictionary_get_uint64(request, "op");
    uint64_t port = xpc_dictionary_get_uint64(request, "port");
    enum lv_recover_outcome outcome = LV_RECOVER_UNCONFIRMED;
    uint16_t residualPort = 0;
    enum lv_status status = lv_proxy_svc_handle_request_detail(
        &b->svc, &b->host, api, op, (void *)peer, true, port, &outcome, &residualPort
    );
    if (status == LV_OK && (op == LV_PROXY_RESTORE || op == LV_PROXY_RECOVER)) {
        if (!b->legacyMissingOutcome) {
            lv_proxy_fill_recover_reply(reply, outcome, residualPort);
        }
    }
    if (op == LV_PROXY_RESTORE) {
        b->lastRestoreStatus = (int)status;
    }
    xpc_dictionary_set_uint64(reply, "api", LV_API);
    xpc_dictionary_set_uint64(reply, "status", status);
    xpc_connection_send_message(peer, reply);
    xpc_release(reply);
}

// ---------- 客户端连接生命周期与生产事件管道解码 ----------

static void client_close_writer(lv_bridge_client *c) {
    pthread_mutex_lock(&c->mu);
    if (c->writer >= 0) {
        close(c->writer);
        c->writer = -1;
    }
    pthread_mutex_unlock(&c->mu);
}

static void client_release(lv_bridge_client *c) {
    if (!c) return;
    if (atomic_fetch_sub(&c->refs, 1) == 1) {
        client_close_writer(c);
        pthread_mutex_destroy(&c->mu);
        if (c->queue) dispatch_release(c->queue);
        free(c);
    }
}

// ---------- 供 Go 侧调用的 C 接口 ----------

void *lv_bridge_new(void) {
    lv_bridge *b = (lv_bridge *)calloc(1, sizeof(*b));
    if (!b) return NULL;
    b->queue = dispatch_queue_create("lanvia.proxybridge.server", DISPATCH_QUEUE_SERIAL);
    if (!b->queue) {
        free(b);
        return NULL;
    }
    b->hasActiveService = true;
    b->sc = (lv_sc_ops){
        .ctx = b,
        .prefs_create = mock_prefs_create,
        .prefs_lock = mock_prefs_lock,
        .prefs_unlock = mock_prefs_unlock,
        .prefs_sync = mock_prefs_sync,
        .prefs_commit = mock_prefs_commit,
        .prefs_apply = mock_prefs_apply,
        .prefs_release = mock_prefs_release,
        .proto_open = mock_proto_open,
        .proto_close = mock_proto_close,
        .proto_get = mock_proto_get,
        .proto_set = mock_proto_set,
        .live_proxies_get = mock_live_proxies_get,
        .list_services = mock_list_services,
    };
    b->host = (lv_proxy_host_ops){
        .ctx = b,
        .sc = &b->sc,
        .watcher_open = bridge_watcher_open,
        .watcher_start = bridge_watcher_start,
        .watcher_close = bridge_watcher_close,
        .collect_services = bridge_collect_services,
        .is_console = bridge_is_console,
        .notify_peer = bridge_notify_peer,
        .cancel_peer = bridge_cancel_peer,
        .schedule_retry = bridge_schedule_retry,
        .on_idle = bridge_on_idle,
    };
    b->listener = xpc_connection_create(NULL, b->queue);
    if (!b->listener) {
        dispatch_release(b->queue);
        free(b);
        return NULL;
    }
    xpc_connection_set_event_handler(b->listener, ^(xpc_object_t obj) {
        if (xpc_get_type(obj) != XPC_TYPE_CONNECTION) return;
        xpc_connection_t peer = (xpc_connection_t)obj;
        xpc_retain(peer);
        xpc_connection_set_target_queue(peer, b->queue);
        xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
            bridge_serve(b, peer, msg);
        });
        xpc_connection_activate(peer);
    });
    xpc_connection_activate(b->listener);
    b->endpoint = xpc_endpoint_create(b->listener);
    if (!b->endpoint) {
        xpc_connection_cancel(b->listener);
        xpc_release(b->listener);
        dispatch_release(b->queue);
        free(b);
        return NULL;
    }
    return b;
}

void lv_bridge_free(void *ptr) {
    if (!ptr) return;
    lv_bridge *b = (lv_bridge *)ptr;
    dispatch_sync(b->queue, ^{
        if (b->svc.peer) {
            xpc_connection_t peer = (xpc_connection_t)b->svc.peer;
            b->svc.peer = NULL;
            xpc_connection_cancel(peer);
        }
        lv_proxy_state_clear(&b->svc.txn);
        b->svc.watcher = NULL;
        b->svc.retryScheduled = false;
        if (b->listener) {
            xpc_connection_cancel(b->listener);
            xpc_release(b->listener);
            b->listener = NULL;
        }
        if (b->endpoint) {
            xpc_release(b->endpoint);
            b->endpoint = NULL;
        }
        if (b->store.staged) {
            CFRelease(b->store.staged);
            b->store.staged = NULL;
        }
        if (b->store.committed) {
            CFRelease(b->store.committed);
            b->store.committed = NULL;
        }
        if (b->store.applied) {
            CFRelease(b->store.applied);
            b->store.applied = NULL;
        }
    });
    dispatch_release(b->queue);
    free(b);
}

int lv_bridge_open_lease(void *ptr, uint16_t port, int *readFdOut, void **clientOut) {
    lv_bridge *b = (lv_bridge *)ptr;
    if (readFdOut) *readFdOut = -1;
    if (clientOut) *clientOut = NULL;
    int fds[2] = {-1, -1};
    if (!lv_event_pipe(fds)) return LV_INTERFACE;

    lv_bridge_client *c = (lv_bridge_client *)calloc(1, sizeof(*c));
    if (!c) {
        close(fds[0]);
        close(fds[1]);
        return LV_INTERFACE;
    }
    c->queue = dispatch_queue_create("lanvia.proxybridge.client", DISPATCH_QUEUE_SERIAL);
    if (!c->queue) {
        close(fds[0]);
        close(fds[1]);
        free(c);
        return LV_INTERFACE;
    }
    pthread_mutex_init(&c->mu, NULL);
    c->writer = fds[1];
    atomic_store(&c->refs, 2);

    c->conn = xpc_connection_create_from_endpoint(b->endpoint);
    if (!c->conn) {
        close(fds[0]);
        atomic_store(&c->refs, 1);
        client_release(c);
        return LV_LOST;
    }
    xpc_connection_set_target_queue(c->conn, c->queue);
    // 与生产 internal/capture/peer_darwin.c:154-163 保持一致：
    // 仅在 XPC_ERROR_CONNECTION_INVALID 时关闭事件管道，收到非字典或 INTERRUPTED 等异常事件时立即取消连接。
    xpc_connection_set_event_handler(c->conn, ^(xpc_object_t event) {
        if (event == XPC_ERROR_CONNECTION_INVALID) {
            client_close_writer(c);
            if (!c->handlerReleased) {
                c->handlerReleased = true;
                client_release(c);
            }
            return;
        }
        if (xpc_get_type(event) == XPC_TYPE_DICTIONARY) {
            pthread_mutex_lock(&c->mu);
            int w = c->writer;
            bool ok = (w >= 0) && lv_proxy_notify(w, event);
            pthread_mutex_unlock(&c->mu);
            if (ok) return;
        }
        if (c->conn) {
            xpc_connection_cancel(c->conn);
        }
    });
    xpc_connection_activate(c->conn);

    xpc_object_t req = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(req, "api", LV_API);
    xpc_dictionary_set_uint64(req, "op", LV_PROXY_ENABLE);
    xpc_dictionary_set_uint64(req, "port", port);
    xpc_object_t reply = xpc_connection_send_message_with_reply_sync(c->conn, req);
    xpc_release(req);

    int st = LV_LOST;
    if (reply && xpc_get_type(reply) == XPC_TYPE_DICTIONARY &&
        xpc_dictionary_get_uint64(reply, "api") == LV_API) {
        st = (int)xpc_dictionary_get_uint64(reply, "status");
    }
    if (reply) xpc_release(reply);

    if (st != LV_OK) {
        close(fds[0]);
        xpc_connection_cancel(c->conn);
        xpc_release(c->conn);
        c->conn = NULL;
        client_release(c);
        return st;
    }
    if (readFdOut) *readFdOut = fds[0];
    if (clientOut) *clientOut = c;
    return LV_OK;
}

int lv_bridge_restore_lease(void *clientPtr, unsigned *outcomeOut) {
    if (outcomeOut) *outcomeOut = LV_RECOVER_UNCONFIRMED;
    lv_bridge_client *c = (lv_bridge_client *)clientPtr;
    if (!c || !c->conn) return LV_LOST;
    xpc_object_t req = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(req, "api", LV_API);
    xpc_dictionary_set_uint64(req, "op", LV_PROXY_RESTORE);
    xpc_object_t reply = xpc_connection_send_message_with_reply_sync(c->conn, req);
    xpc_release(req);
    int st = LV_LOST;
    if (reply && xpc_get_type(reply) == XPC_TYPE_DICTIONARY &&
        xpc_dictionary_get_uint64(reply, "api") == LV_API) {
        st = (int)xpc_dictionary_get_uint64(reply, "status");
        if (st == LV_OK) {
            lv_proxy_decode_recover_reply(reply, outcomeOut, NULL);
        }
    }
    if (reply) xpc_release(reply);
    return st;
}

void lv_bridge_drop_lease(void *clientPtr) {
    lv_bridge_client *c = (lv_bridge_client *)clientPtr;
    if (!c) return;
    if (c->conn) {
        xpc_connection_cancel(c->conn);
        xpc_release(c->conn);
        c->conn = NULL;
    }
    client_release(c);
}

int lv_bridge_recover(void *ptr, uint16_t expectedPort, unsigned *outcomeOut, unsigned *residualPortOut) {
    lv_bridge *b = (lv_bridge *)ptr;
    if (outcomeOut) *outcomeOut = LV_RECOVER_UNCONFIRMED;
    if (residualPortOut) *residualPortOut = 0;
    xpc_connection_t c = xpc_connection_create_from_endpoint(b->endpoint);
    if (!c) return LV_LOST;
    xpc_connection_set_event_handler(c, ^(xpc_object_t event) {
        (void)event;
    });
    xpc_connection_activate(c);

    xpc_object_t req = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(req, "api", LV_API);
    xpc_dictionary_set_uint64(req, "op", LV_PROXY_RECOVER);
    if (expectedPort >= 1024) {
        xpc_dictionary_set_uint64(req, "port", expectedPort);
    }
    xpc_object_t reply = xpc_connection_send_message_with_reply_sync(c, req);
    xpc_release(req);

    int st = LV_LOST;
    if (reply && xpc_get_type(reply) == XPC_TYPE_DICTIONARY &&
        xpc_dictionary_get_uint64(reply, "api") == LV_API) {
        st = (int)xpc_dictionary_get_uint64(reply, "status");
        if (st == LV_OK) {
            lv_proxy_decode_recover_reply(reply, outcomeOut, residualPortOut);
        }
    }
    if (reply) xpc_release(reply);
    xpc_connection_cancel(c);
    xpc_release(c);
    return st;
}

void lv_bridge_set_faults(void *ptr, bool failLock, bool failCommit, bool failApply, bool failRead) {
    lv_bridge *b = (lv_bridge *)ptr;
    dispatch_sync(b->queue, ^{
        b->store.failLock = failLock;
        b->store.failCommit = failCommit;
        b->store.failApply = failApply;
        b->store.failRead = failRead;
    });
}

void lv_bridge_set_live_read_fail(void *ptr, bool failLiveRead) {
    lv_bridge *b = (lv_bridge *)ptr;
    dispatch_sync(b->queue, ^{
        b->store.failLiveRead = failLiveRead;
    });
}

void lv_bridge_set_legacy_missing_outcome(void *ptr, bool missing) {
    lv_bridge *b = (lv_bridge *)ptr;
    dispatch_sync(b->queue, ^{
        b->legacyMissingOutcome = missing;
    });
}

int lv_bridge_last_restore_status(void *ptr) {
    lv_bridge *b = (lv_bridge *)ptr;
    __block int st = -1;
    dispatch_sync(b->queue, ^{
        st = b->lastRestoreStatus;
    });
    return st;
}

void lv_bridge_tamper_http_disable(void *ptr) {
    lv_bridge *b = (lv_bridge *)ptr;
    dispatch_sync(b->queue, ^{
        CFMutableDictionaryRef m = b->store.committed
            ? CFDictionaryCreateMutableCopy(NULL, 0, b->store.committed)
            : CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        int zero = 0;
        CFNumberRef cfZero = CFNumberCreate(NULL, kCFNumberIntType, &zero);
        CFDictionarySetValue(m, CFSTR("HTTPEnable"), cfZero);
        CFRelease(cfZero);
        if (b->store.committed) CFRelease(b->store.committed);
        b->store.committed = m;
        if (b->store.applied) CFRelease(b->store.applied);
        b->store.applied = dict_copy_or_null(m);
    });
}

void lv_bridge_set_pac(void *ptr) {
    lv_bridge *b = (lv_bridge *)ptr;
    dispatch_sync(b->queue, ^{
        CFMutableDictionaryRef m = CFDictionaryCreateMutable(
            NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks
        );
        int one = 1;
        CFNumberRef cfOne = CFNumberCreate(NULL, kCFNumberIntType, &one);
        CFDictionarySetValue(m, CFSTR("ProxyAutoConfigEnable"), cfOne);
        CFDictionarySetValue(m, CFSTR("ProxyAutoConfigURLString"), CFSTR("http://pac.example/proxy.pac"));
        CFRelease(cfOne);
        if (b->store.committed) CFRelease(b->store.committed);
        b->store.committed = m;
        if (b->store.applied) CFRelease(b->store.applied);
        b->store.applied = dict_copy_or_null(m);
    });
}

void lv_bridge_clear_system_proxy(void *ptr) {
    lv_bridge *b = (lv_bridge *)ptr;
    dispatch_sync(b->queue, ^{
        if (b->store.committed) {
            CFRelease(b->store.committed);
            b->store.committed = NULL;
        }
        if (b->store.applied) {
            CFRelease(b->store.applied);
            b->store.applied = NULL;
        }
    });
}

void lv_bridge_trigger_network_changed(void *ptr) {
    lv_bridge *b = (lv_bridge *)ptr;
    dispatch_sync(b->queue, ^{
        if (b->svc.watcher) {
            (void)lv_proxy_svc_network_changed(&b->svc, &b->host, b->svc.watcher, NULL);
        }
    });
}

int lv_bridge_trigger_retry_tick(void *ptr) {
    lv_bridge *b = (lv_bridge *)ptr;
    __block int st = LV_OK;
    dispatch_sync(b->queue, ^{
        st = (int)lv_proxy_svc_retry_tick(&b->svc, &b->host);
    });
    return st;
}

void lv_bridge_simulate_abrupt_disconnect(void *ptr) {
    lv_bridge *b = (lv_bridge *)ptr;
    dispatch_sync(b->queue, ^{
        if (b->svc.peer) {
            xpc_connection_t peer = (xpc_connection_t)b->svc.peer;
            // 不经 lv_proxy_svc_release，直接取消对端连接且不发 proxyRestored 通知。
            b->svc.peer = NULL;
            xpc_connection_cancel(peer);
        }
    });
}

void lv_bridge_simulate_service_restart(void *ptr) {
    lv_bridge *b = (lv_bridge *)ptr;
    dispatch_sync(b->queue, ^{
        b->lastRestoreStatus = -1;
        if (b->svc.peer) {
            xpc_connection_t peer = (xpc_connection_t)b->svc.peer;
            b->svc.peer = NULL;
            xpc_connection_cancel(peer);
        }
        // 清空内存恢复记录但保留持久化与运行态模拟系统配置，复现后台服务异常重启且对端断链（LV_LOST）。
        lv_proxy_state_clear(&b->svc.txn);
        b->svc.watcher = NULL;
        b->svc.retryScheduled = false;
    });
}

void lv_bridge_simulate_service_restart_keep_peer(void *ptr) {
    lv_bridge *b = (lv_bridge *)ptr;
    dispatch_sync(b->queue, ^{
        b->lastRestoreStatus = -1;
        // 清空内存恢复记录但保留通道（模拟客户端抢先发 LV_PROXY_RESTORE 到重启后的无记录服务，触发 LV_PERMISSION）。
        b->svc.peer = NULL;
        lv_proxy_state_clear(&b->svc.txn);
        b->svc.watcher = NULL;
        b->svc.retryScheduled = false;
    });
}

bool lv_bridge_system_points_to(void *ptr, uint16_t port) {
    lv_bridge *b = (lv_bridge *)ptr;
    __block bool found = false;
    dispatch_sync(b->queue, ^{
        CFDictionaryRef d = b->store.applied ? b->store.applied : b->store.committed;
        if (!d) return;
        for (unsigned m = 0; m < 3; m++) {
            if (lv_proxy_owns_mode(d, m, port)) {
                found = true;
                return;
            }
        }
    });
    return found;
}

bool lv_bridge_system_committed_points_to(void *ptr, uint16_t port) {
    lv_bridge *b = (lv_bridge *)ptr;
    __block bool found = false;
    dispatch_sync(b->queue, ^{
        if (!b->store.committed) return;
        for (unsigned m = 0; m < 3; m++) {
            if (lv_proxy_owns_mode(b->store.committed, m, port)) {
                found = true;
                return;
            }
        }
    });
    return found;
}

bool lv_bridge_system_live_points_to(void *ptr, uint16_t port) {
    lv_bridge *b = (lv_bridge *)ptr;
    __block bool found = false;
    dispatch_sync(b->queue, ^{
        if (!b->store.applied) return;
        for (unsigned m = 0; m < 3; m++) {
            if (lv_proxy_owns_mode(b->store.applied, m, port)) {
                found = true;
                return;
            }
        }
    });
    return found;
}

bool lv_bridge_system_has_pac(void *ptr) {
    lv_bridge *b = (lv_bridge *)ptr;
    __block bool ok = false;
    dispatch_sync(b->queue, ^{
        ok = b->store.committed && lv_cf_int_nonzero(b->store.committed, CFSTR("ProxyAutoConfigEnable")) &&
             b->store.applied && lv_cf_int_nonzero(b->store.applied, CFSTR("ProxyAutoConfigEnable"));
    });
    return ok;
}
