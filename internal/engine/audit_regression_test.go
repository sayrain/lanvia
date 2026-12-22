package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lanvia/internal/capture"
	"lanvia/internal/catalog"
	"lanvia/internal/vpn"
)

// 验证系统代理通过后台服务启动失败时：内核关闭监听后先广播空 proxy 的 state 帧，
// 再发送错误 response 帧，杜绝前端在降级路径里把已关闭的过期端口写入系统代理导致断网。
func TestSysProxyFailureEmitsEmptyStateBeforeErrorReply(t *testing.T) {
	var sequence []event
	e := newEngine(t.TempDir(), func(ev event) {
		sequence = append(sequence, ev)
	})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	e.requestSysProxy = func(string, uint16) (capture.SystemProxyLease, error) {
		return nil, errors.New("tun_identity")
	}
	if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: "t1", Digest: strings.Repeat("a", 40)}); err != deferred {
		t.Fatalf("expected deferred, got %v", err)
	}
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(3 * time.Second):
		t.Fatal("sysProxy failure job timed out")
	}
	if e.proxy != nil || e.sysProxy != nil {
		t.Fatal("listener and lease must both be nil after failure")
	}
	stateIdx, replyIdx := -1, -1
	for i, ev := range sequence {
		if ev["event"] == "state" && ev["proxy"] == "" {
			stateIdx = i
		}
		if ev["event"] == "response" && ev["ticket"] == "t1" {
			replyIdx = i
		}
	}
	if stateIdx < 0 || replyIdx < 0 || stateIdx > replyIdx {
		t.Fatalf("期望先收到空 proxy 的 state 帧再收到 error response，实际序列 stateIdx=%d replyIdx=%d", stateIdx, replyIdx)
	}
}

type stubSysProxyLease struct {
	done           chan struct{}
	recoveryCh     chan struct{}
	changed        bool
	recoveryFailed bool
	restored       bool
	outcome        capture.ProxyRecoverOutcome
	closeErr       func() error
	closeCount     int
}

func (l *stubSysProxyLease) Done() <-chan struct{}     { return l.done }
func (l *stubSysProxyLease) Recovery() <-chan struct{} { return l.recoveryCh }
func (l *stubSysProxyLease) Changed() bool             { return l.changed }
func (l *stubSysProxyLease) RecoveryFailed() bool      { return l.recoveryFailed }
func (l *stubSysProxyLease) Restored() bool            { return l.restored }
func (l *stubSysProxyLease) Outcome() capture.ProxyRecoverOutcome {
	if l.outcome != "" {
		return l.outcome
	}
	if l.changed {
		return capture.ProxyRecoverExternalChanged
	}
	return capture.ProxyRecoverRestored
}
func (l *stubSysProxyLease) Close() error {
	l.closeCount++
	if l.closeErr != nil {
		return l.closeErr()
	}
	return nil
}

// 回归验证 P1-04：异步开启系统代理阻塞期间收到关闭请求，
// 随后迟到的开启成功回调绝不能将 sysProxy 置为 true（此时监听已关闭），且必须立即主动释放迟到租约。
func TestSysProxyAsyncEnableCloseRaceReleasesStaleLease(t *testing.T) {
	var replies []event
	e := newEngine(t.TempDir(), func(ev event) {
		if ev["event"] == "response" {
			replies = append(replies, ev)
		}
	})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	started := make(chan struct{})
	release := make(chan struct{})
	lateLease := &stubSysProxyLease{done: make(chan struct{})}
	e.requestSysProxy = func(string, uint16) (capture.SystemProxyLease, error) {
		close(started)
		<-release
		return lateLease, nil
	}

	// 1. 发起开启系统代理（异步阻塞在 requestSysProxy）
	if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: "open-1", Digest: strings.Repeat("b", 40)}); err != deferred {
		t.Fatalf("expected deferred, got %v", err)
	}
	<-started
	if e.proxy == nil || !e.sysProxyChanging {
		t.Fatal("开启在途时应存在监听并标记 sysProxyChanging=true")
	}

	// 2. 开启尚未返回时立即发送关闭请求 -> 关闭成功，本地监听已停。
	if _, err := e.handle(command{Op: "sysProxy", On: false, Ticket: "close-1"}); err != nil {
		t.Fatalf("close during pending enable failed: %v", err)
	}
	if e.proxy != nil || e.sysProxy != nil || e.sysProxyChanging {
		t.Fatalf("关闭后监听与租约均应清空: proxy=%v lease=%v changing=%v", e.proxy != nil, e.sysProxy != nil, e.sysProxyChanging)
	}

	// 3. 放行之前阻塞的开启请求：迟到回调必须识别代次过期，主动释放 lateLease，且绝不复活 sysProxy！
	close(release)
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(3 * time.Second):
		t.Fatal("stale sysProxy job timed out")
	}
	if e.sysProxy != nil || e.proxy != nil || e.sysProxyChanging {
		t.Fatalf("迟到开启回调破坏状态一致性: sysProxy=%v proxy=%v changing=%v", e.sysProxy != nil, e.proxy != nil, e.sysProxyChanging)
	}
	if lateLease.closeCount != 1 {
		t.Fatalf("迟到租约必须主动释放 1 次，实际 closeCount=%d", lateLease.closeCount)
	}
	if len(replies) == 0 || replies[len(replies)-1]["ticket"] != "open-1" || replies[len(replies)-1]["error"] != "proxy_cancelled" {
		t.Fatalf("迟到开启请求应收到 proxy_cancelled 响应，实际 replies=%v", replies)
	}

	// 4. 再测试：先启 req1（阻塞）-> 关 -> 再启 req2（成功）-> 放行 req1，req1 绝不能覆盖 req2！
	started1 := make(chan struct{})
	release1 := make(chan struct{})
	lease1 := &stubSysProxyLease{done: make(chan struct{})}
	lease2 := &stubSysProxyLease{done: make(chan struct{})}
	call := 0
	e.requestSysProxy = func(string, uint16) (capture.SystemProxyLease, error) {
		call++
		if call == 1 {
			close(started1)
			<-release1
			return lease1, nil
		}
		return lease2, nil
	}
	if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: "open-2", Digest: strings.Repeat("b", 40)}); err != deferred {
		t.Fatal(err)
	}
	<-started1
	if _, err := e.handle(command{Op: "sysProxy", On: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: "open-3", Digest: strings.Repeat("b", 40)}); err != deferred {
		t.Fatal(err)
	}
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(3 * time.Second):
		t.Fatal("second enable timed out")
	}
	if e.sysProxy != lease2 || e.proxy == nil {
		t.Fatal("第二次开启应绑定 lease2 与有效监听")
	}
	close(release1)
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(3 * time.Second):
		t.Fatal("late first enable timed out")
	}
	if e.sysProxy != lease2 || e.proxy == nil || lease1.closeCount != 1 || lease2.closeCount != 0 {
		t.Fatalf("旧代次迟到结果污染了新代次租约: sysProxy==lease2(%v) l1=%d l2=%d", e.sysProxy == lease2, lease1.closeCount, lease2.closeCount)
	}
}

// 回归验证 P1-01（引擎层）：恢复系统代理返回 ProxyRecovery 失败时，
// 绝不能丢弃租约或关闭本地监听端口（防止系统配置指向死端口断网）；重试关闭恢复成功后才关闭监听。
func TestSysProxyRecoveryFailureKeepsListenerUntilRetrySucceeds(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	failOnce := true
	lease := &stubSysProxyLease{
		done: make(chan struct{}),
		closeErr: func() error {
			if failOnce {
				failOnce = false
				return capture.ProxyRecovery
			}
			return nil
		},
	}
	e.requestSysProxy = func(string, uint16) (capture.SystemProxyLease, error) {
		return lease, nil
	}
	if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: "open", Digest: strings.Repeat("c", 40)}); err != deferred {
		t.Fatal(err)
	}
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(3 * time.Second):
		t.Fatal("enable timed out")
	}
	addr := e.proxy.Addr()
	// 首次关闭遇到 ProxyRecovery：必须保留租约与本地监听，拒绝单独关 proxy！
	if _, err := e.handle(command{Op: "sysProxy", On: false}); !errors.Is(err, capture.ProxyRecovery) {
		t.Fatalf("期望返回 ProxyRecovery，实际 %v", err)
	}
	if e.proxy == nil || e.sysProxy == nil || !e.sysProxyRecovery || e.sysProxyFailure != "proxy_recovery" {
		t.Fatalf("恢复失败后必须保留监听和租约: proxy=%v lease=%v recovery=%v failure=%q", e.proxy != nil, e.sysProxy != nil, e.sysProxyRecovery, e.sysProxyFailure)
	}
	// 验证本地监听端口依然真实可连（未断网）
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("恢复失败期间本地代理监听被错误关闭: %v", err)
	}
	conn.Close()
	// 期间单独发送 proxy(on:false) 必须被 Busy 阻止，避免绕过系统代理释放关闭监听。
	if _, err := e.handle(command{Op: "proxy", On: false}); err != vpn.Busy {
		t.Fatalf("待恢复期间直接停监听应返回 vpn.Busy，实际 %v", err)
	}

	// 第二次重试关闭恢复成功 -> 释放租约并关闭监听。
	if _, err := e.handle(command{Op: "sysProxy", On: false}); err != nil {
		t.Fatalf("重试关闭应成功，实际 %v", err)
	}
	if e.proxy != nil || e.sysProxy != nil || e.sysProxyRecovery || lease.closeCount != 2 {
		t.Fatalf("重试恢复成功后应清空全部状态: proxy=%v lease=%v recovery=%v closes=%d", e.proxy != nil, e.sysProxy != nil, e.sysProxyRecovery, lease.closeCount)
	}
}

// makeFeedTLSServer 为远程订阅测试签发隔离测试 CA 与带指定域名 SAN 的 TLS 1.2+ 服务器证书，
// 保持生产级证书链与主机名校验完全开启，不修改系统信任库。
func makeFeedTLSServer(t *testing.T, dnsName string, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Lanvia Test Feed CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvDER, caDER},
			PrivateKey:  srvKey,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return srv, pool
}

// 验证 TEST-01：订阅 A 正在刷新期间选择「仅用订阅 B」（exclusive）：
// 使用完整 TLS 证书链校验与符合远程约束的公网测试域名/节点，分别验证刷新成功、失败、超时与取消场景，
// 断言模拟服务器真实收到请求、成功时新节点与 ok 历史生效，且互斥停用状态绝不被复活。
func TestExclusiveFeedDisablesRefreshingFeedAndRefreshDoesNotRevive(t *testing.T) {
	setupEngine := func(t *testing.T, srv *httptest.Server, pool *x509.CertPool) (*Engine, *[]event) {
		t.Helper()
		var events []event
		e := newEngine(t.TempDir(), func(ev event) { events = append(events, ev) })
		if err := e.start(""); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(e.close)

		feedA := catalog.Feed{
			ID: "feedA", Name: "订阅A", URL: "https://feed-a.example.test/sub", Remote: true, Enabled: true, Interval: 6,
			Text: "proxies:\n  - {name: A-Old, type: http, server: edge-a.example, port: 4200}\nrules:\n  - MATCH,DIRECT\n",
		}
		feedB := catalog.Feed{
			ID: "feedB", Name: "订阅B", Enabled: false,
			Text: "proxies:\n  - {name: B-Node, type: http, server: 127.0.0.1, port: 4202}\nrules:\n  - MATCH,DIRECT\n",
		}
		if err := feedA.Validate(); err != nil {
			t.Fatal(err)
		}
		if err := feedB.Validate(); err != nil {
			t.Fatal(err)
		}
		doc := e.doc.Clone()
		doc.Feeds = []catalog.Feed{feedA, feedB}
		if err := e.apply(doc, false, true); err != nil {
			t.Fatal(err)
		}

		installTestNetwork := func(e *Engine, srv *httptest.Server, pool *x509.CertPool) {
			plan := *e.router.Plan()
			plan.Network.RootCAs = pool
			plan.Network.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
				if host != "feed-a.example.test" {
					return nil, catalog.Unsafe
				}
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			plan.Network.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != "93.184.216.34:443" {
					return nil, catalog.Unsafe
				}
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			}
			e.router.Update(&plan)
		}
		installTestNetwork(e, srv, pool)
		return e, &events
	}

	t.Run("refresh-success-keeps-exclusive-disabled", func(t *testing.T) {
		var hits atomic.Int32
		arrived := make(chan struct{})
		gate := make(chan struct{})
		srv, pool := makeFeedTLSServer(t, "feed-a.example.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				close(arrived)
			}
			<-gate
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("proxies:\n  - {name: A-New, type: http, server: edge-a-new.example, port: 4201}\nrules:\n  - MATCH,DIRECT\n"))
		}))
		e, events := setupEngine(t, srv, pool)

		if _, err := e.handle(command{Op: "refresh", ID: "feedA", Ticket: "ref-ok"}); err != deferred {
			t.Fatalf("expected deferred refresh, got %v", err)
		}
		select {
		case <-arrived:
		case <-time.After(3 * time.Second):
			t.Fatal("模拟 TLS 订阅服务器未收到请求")
		}
		// 刷新在途期间互斥启用订阅 B
		if _, err := e.handle(command{Op: "enableFeed", ID: "feedB", On: true, Exclusive: true}); err != nil {
			t.Fatalf("exclusive enableFeed B while A refreshing failed: %v", err)
		}
		if e.doc.Feeds[0].Enabled || !e.doc.Feeds[1].Enabled {
			t.Fatalf("互斥切换后 A 应停用、B 应启用，实际 A=%v B=%v", e.doc.Feeds[0].Enabled, e.doc.Feeds[1].Enabled)
		}
		close(gate)
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(5 * time.Second):
			t.Fatal("refresh job timed out")
		}

		if hits.Load() != 1 {
			t.Fatalf("期望服务器收到 1 次请求，实际 %d", hits.Load())
		}
		gotA := e.doc.Feeds[0]
		if len(gotA.Parsed.Nodes) != 1 || gotA.Parsed.Nodes[0].Name != "A-New" || gotA.Parsed.Nodes[0].Server != "edge-a-new.example" {
			t.Fatalf("订阅 A 未真正更新为新节点 A-New: %+v", gotA.Parsed.Nodes)
		}
		if len(gotA.History) == 0 || gotA.History[0].Result != "ok" || gotA.History[0].Count != 1 {
			t.Fatalf("订阅 A 更新历史必须记录成功 ok，实际 %+v", gotA.History)
		}
		if gotA.Enabled || gotA.Next != 0 || !e.doc.Feeds[1].Enabled {
			t.Fatalf("刷新成功后不得复活已互斥停用的 A: A.Enabled=%v A.Next=%d B.Enabled=%v", gotA.Enabled, gotA.Next, e.doc.Feeds[1].Enabled)
		}
		var repliedOK bool
		for _, ev := range *events {
			if ev["event"] == "response" && ev["ticket"] == "ref-ok" && ev["error"] == nil {
				repliedOK = true
			}
		}
		if !repliedOK {
			t.Fatalf("期望收到成功响应帧，实际事件: %v", *events)
		}
	})

	t.Run("refresh-http-failure-keeps-old-and-disabled", func(t *testing.T) {
		var hits atomic.Int32
		arrived := make(chan struct{})
		gate := make(chan struct{})
		srv, pool := makeFeedTLSServer(t, "feed-a.example.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				close(arrived)
			}
			<-gate
			w.WriteHeader(http.StatusInternalServerError)
		}))
		e, _ := setupEngine(t, srv, pool)
		if _, err := e.handle(command{Op: "refresh", ID: "feedA", Ticket: "ref-fail"}); err != deferred {
			t.Fatal(err)
		}
		select {
		case <-arrived:
		case <-time.After(3 * time.Second):
			t.Fatal("失败场景模拟 TLS 服务器未收到请求")
		}
		if _, err := e.handle(command{Op: "enableFeed", ID: "feedB", On: true, Exclusive: true}); err != nil {
			t.Fatal(err)
		}
		close(gate)
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(5 * time.Second):
			t.Fatal("refresh fail job timed out")
		}
		gotA := e.doc.Feeds[0]
		if hits.Load() != 1 || len(gotA.History) == 0 || gotA.History[0].Result != "fetch_failed" {
			t.Fatalf("期望失败历史 fetch_failed，实际 hits=%d history=%+v", hits.Load(), gotA.History)
		}
		if gotA.Parsed.Nodes[0].Name != "A-Old" || gotA.Enabled || gotA.Next != 0 || !e.doc.Feeds[1].Enabled {
			t.Fatalf("刷新失败不应覆盖旧节点或复活 A: node=%q enabled=%v next=%d", gotA.Parsed.Nodes[0].Name, gotA.Enabled, gotA.Next)
		}
	})

	t.Run("refresh-request-timeout-runs-callback-and-recovers", func(t *testing.T) {
		// TEST-01 核心修正：使用订阅请求自身短超时（保持引擎 e.ctx 存活），
		// 严格等待并执行真实 <-e.jobs 完成回调，断言 fetching==0、running 已清理、
		// 失败历史已落库、原节点保留、互斥停用保持、错误响应送达，且随后再次刷新依然可用！
		var hits atomic.Int32
		var canceled atomic.Bool
		arrived := make(chan struct{})
		srv, pool := makeFeedTLSServer(t, "feed-a.example.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := hits.Add(1)
			if n == 1 {
				close(arrived)
				<-r.Context().Done()
				canceled.Store(true)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("proxies:\n  - {name: A-Old, type: http, server: edge-a.example, port: 4201}\n  - {name: A-Recovered, type: http, server: edge-a-rec.example, port: 4209}\nrules:\n  - MATCH,DIRECT\n"))
		}))
		e, events := setupEngine(t, srv, pool)
		e.fetchTimeout = 180 * time.Millisecond

		if _, err := e.handle(command{Op: "refresh", ID: "feedA", Ticket: "ref-timeout"}); err != deferred {
			t.Fatal(err)
		}
		select {
		case <-arrived:
		case <-time.After(3 * time.Second):
			t.Fatal("超时场景模拟服务器未收到请求")
		}
		if _, err := e.handle(command{Op: "enableFeed", ID: "feedB", On: true, Exclusive: true}); err != nil {
			t.Fatal(err)
		}
		// 必须等到真实异步超时回调投递进 e.jobs 并完成清理（绝不靠 sleep 猜结果）
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(3 * time.Second):
			t.Fatal("订阅请求超时后未执行完成回调")
		}
		deadline := time.Now().Add(time.Second)
		for !canceled.Load() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !canceled.Load() || hits.Load() != 1 {
			t.Fatalf("请求未按预期到达并超时取消: hits=%d canceled=%v", hits.Load(), canceled.Load())
		}
		if e.fetching != 0 || e.running["feedA"] {
			t.Fatalf("超时回调未清理运行状态: fetching=%d running=%v", e.fetching, e.running["feedA"])
		}
		gotA := e.doc.Feeds[0]
		if len(gotA.History) != 1 || gotA.History[0].Result != "fetch_failed" {
			t.Fatalf("超时后应写入 fetch_failed 历史，实际 %+v", gotA.History)
		}
		if gotA.Parsed.Nodes[0].Name != "A-Old" || gotA.Enabled || gotA.Next != 0 || !e.doc.Feeds[1].Enabled {
			t.Fatalf("超时后状态异常: node=%q A.Enabled=%v A.Next=%d B.Enabled=%v", gotA.Parsed.Nodes[0].Name, gotA.Enabled, gotA.Next, e.doc.Feeds[1].Enabled)
		}
		var sawTimeoutReply bool
		for _, ev := range *events {
			if ev["event"] == "response" && ev["ticket"] == "ref-timeout" && ev["error"] == "fetch_failed" {
				sawTimeoutReply = true
			}
		}
		if !sawTimeoutReply {
			t.Fatalf("未收到超时错误响应帧: %v", *events)
		}
		// 恢复正常超时并重挂隔离回环测试网络（enableFeed 的 e.apply 会重建 Plan），再次手动刷新 feedA 必须成功更新节点且仍保持互斥停用。
		e.fetchTimeout = 5 * time.Second
		plan := *e.router.Plan()
		plan.Network.RootCAs = pool
		plan.Network.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
			if host != "feed-a.example.test" {
				return nil, catalog.Unsafe
			}
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		plan.Network.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "93.184.216.34:443" {
				return nil, catalog.Unsafe
			}
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}
		e.router.Update(&plan)
		if _, err := e.handle(command{Op: "refresh", ID: "feedA", Ticket: "ref-retry-ok"}); err != deferred {
			t.Fatalf("超时后再次刷新被阻塞或失败: %v", err)
		}
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(3 * time.Second):
			t.Fatal("二次刷新超时")
		}
		if e.fetching != 0 || e.running["feedA"] || len(e.doc.Feeds[0].Parsed.Nodes) != 2 ||
			e.doc.Feeds[0].Parsed.Nodes[1].Name != "A-Recovered" || e.doc.Feeds[0].Enabled ||
			len(e.doc.Feeds[0].History) < 2 || e.doc.Feeds[0].History[0].Result != "ok" {
			t.Fatalf("二次刷新后状态异常: fetching=%d running=%v nodes=%d hist=%+v enabled=%v",
				e.fetching, e.running["feedA"], len(e.doc.Feeds[0].Parsed.Nodes), e.doc.Feeds[0].History, e.doc.Feeds[0].Enabled)
		}
	})

	t.Run("refresh-tls-untrusted-fails-and-cleans-state", func(t *testing.T) {
		var hits atomic.Int32
		srv, _ := makeFeedTLSServer(t, "feed-a.example.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		// 故意传入空 CertPool（不信任该自签 CA），验证生产 TLS 校验绝不放宽且回调正确清理。
		e, _ := setupEngine(t, srv, x509.NewCertPool())
		if _, err := e.handle(command{Op: "refresh", ID: "feedA", Ticket: "ref-tls-bad"}); err != deferred {
			t.Fatal(err)
		}
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(3 * time.Second):
			t.Fatal("TLS 失败回调未触发")
		}
		if hits.Load() != 0 || e.fetching != 0 || e.running["feedA"] {
			t.Fatalf("不受信 TLS 必须被拦截并清理状态: hits=%d fetching=%d running=%v", hits.Load(), e.fetching, e.running["feedA"])
		}
		if len(e.doc.Feeds[0].History) == 0 || e.doc.Feeds[0].History[0].Result != "fetch_failed" {
			t.Fatalf("TLS 失败应记录 fetch_failed: %+v", e.doc.Feeds[0].History)
		}
	})

	t.Run("refresh-engine-shutdown-cancels-inflight", func(t *testing.T) {
		var canceled atomic.Bool
		arrived := make(chan struct{})
		srv, pool := makeFeedTLSServer(t, "feed-a.example.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(arrived)
			<-r.Context().Done()
			canceled.Store(true)
		}))
		e, _ := setupEngine(t, srv, pool)
		if _, err := e.handle(command{Op: "refresh", ID: "feedA", Ticket: "ref-close"}); err != deferred {
			t.Fatal(err)
		}
		select {
		case <-arrived:
		case <-time.After(3 * time.Second):
			t.Fatal("引擎关闭场景未到达服务器")
		}
		e.close()
		deadline := time.Now().Add(2 * time.Second)
		for !canceled.Load() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !canceled.Load() {
			t.Fatal("引擎退出未取消在途订阅刷新请求")
		}
	})

	// TEST-02 核心修正：使用真实阻塞 HTTPS 服务器发起真实在途刷新，期间执行互斥 applyPreview 导入订阅 C，
	// 再放行真实响应并等待异步完成回调，分别验证成功、HTTP 失败与请求超时三条路径！
	for _, mode := range []string{"success", "http-fail", "timeout"} {
		t.Run("exclusive-applyPreview-during-real-inflight-refresh-"+mode, func(t *testing.T) {
			var hits atomic.Int32
			arrived := make(chan struct{})
			gate := make(chan struct{})
			srv, pool := makeFeedTLSServer(t, "feed-a.example.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if hits.Add(1) == 1 {
					close(arrived)
				}
				if mode == "timeout" {
					<-r.Context().Done()
					return
				}
				<-gate
				if mode == "http-fail" {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("proxies:\n  - {name: A-After-ExclusiveImport, type: http, server: edge-a-imp.example, port: 4208}\nrules:\n  - MATCH,DIRECT\n"))
			}))
			e, _ := setupEngine(t, srv, pool)
			if mode == "timeout" {
				e.fetchTimeout = 200 * time.Millisecond
			}
			if _, err := e.handle(command{Op: "refresh", ID: "feedA", Ticket: "ref-imp-" + mode}); err != deferred {
				t.Fatal(err)
			}
			select {
			case <-arrived:
			case <-time.After(3 * time.Second):
				t.Fatal("互斥导入测试中真实刷新未到达模拟 HTTPS 服务器")
			}
			prev, err := e.handle(command{Op: "previewFile", Name: "订阅C", Text: "proxies:\n  - {name: C-Node, type: http, server: 127.0.0.1, port: 4203}\nrules:\n  - MATCH,DIRECT\n"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.handle(command{Op: "applyPreview", ID: prev.(event)["token"].(string), Name: "订阅C", Exclusive: true}); err != nil {
				t.Fatalf("互斥 applyPreview 失败: %v", err)
			}
			if e.doc.Feeds[0].Enabled || e.doc.Feeds[1].Enabled || !e.doc.Feeds[2].Enabled {
				t.Fatalf("互斥导入后启用状态错误: A=%v B=%v C=%v", e.doc.Feeds[0].Enabled, e.doc.Feeds[1].Enabled, e.doc.Feeds[2].Enabled)
			}
			if mode != "timeout" {
				close(gate)
			}
			select {
			case job := <-e.jobs:
				job(e)
			case <-time.After(5 * time.Second):
				t.Fatalf("互斥导入后的在途刷新回调（%s）超时未执行", mode)
			}
			if hits.Load() != 1 || e.fetching != 0 || e.running["feedA"] {
				t.Fatalf("任务收尾异常: hits=%d fetching=%d running=%v", hits.Load(), e.fetching, e.running["feedA"])
			}
			gotA := e.doc.Feeds[0]
			if gotA.Enabled || gotA.Next != 0 || !e.doc.Feeds[2].Enabled {
				t.Fatalf("旧订阅刷新完成（%s）不得复活已停用的 A: A.Enabled=%v A.Next=%d C.Enabled=%v",
					mode, gotA.Enabled, gotA.Next, e.doc.Feeds[2].Enabled)
			}
			if mode == "success" {
				if gotA.Parsed.Nodes[0].Name != "A-After-ExclusiveImport" || len(gotA.History) == 0 || gotA.History[0].Result != "ok" {
					t.Fatalf("成功场景应保留新节点与 ok 历史: node=%q history=%+v", gotA.Parsed.Nodes[0].Name, gotA.History)
				}
			} else {
				if gotA.Parsed.Nodes[0].Name != "A-Old" || len(gotA.History) == 0 || gotA.History[0].Result != "fetch_failed" {
					t.Fatalf("失败/超时场景应保留旧节点与 fetch_failed 历史: node=%q history=%+v", gotA.Parsed.Nodes[0].Name, gotA.History)
				}
			}
		})
	}
}

// 验证修改收藏或模式后发生订阅刷新，再执行 undo 时仅撤销本地修改，
// 绝不连带回滚最新订阅节点、规则和更新历史。
func TestUndoAfterSubscriptionRefreshPreservesFreshFeed(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	initial := "proxies:\n  - {name: OldNode, type: http, server: 127.0.0.1, port: 4300}\nrules:\n  - DOMAIN,old.example,DIRECT\n  - MATCH,DIRECT\n"
	prev, err := e.handle(command{Op: "previewFile", Name: "主订阅", Text: initial})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.handle(command{Op: "applyPreview", ID: prev.(event)["token"].(string), Name: "主订阅"}); err != nil {
		t.Fatal(err)
	}
	nodeID := e.doc.Feeds[0].Parsed.Nodes[0].ID

	// 1. 用户收藏节点（记录 undoKind="star"）
	if _, err := e.handle(command{Op: "star", ID: nodeID, On: true}); err != nil {
		t.Fatal(err)
	}
	// 2. 后台刷新订阅产生新节点、新规则与更新历史（remember=false，不消费 undo）
	refreshed := e.doc.Clone()
	refreshed.Feeds[0].Text = "proxies:\n  - {name: FreshNode, type: http, server: 127.0.0.1, port: 4301}\nrules:\n  - DOMAIN,fresh.example,DIRECT\n  - MATCH,DIRECT\n"
	if err := refreshed.Feeds[0].Validate(); err != nil {
		t.Fatal(err)
	}
	refreshed.Feeds[0].Record("ok", time.Now())
	if err := e.apply(refreshed, false, true); err != nil {
		t.Fatal(err)
	}
	historyLen := len(e.doc.Feeds[0].History)

	// 3. 用户执行撤销：应只撤回收藏，保留 FreshNode、新规则与最新历史。
	if _, err := e.handle(command{Op: "undo"}); err != nil {
		t.Fatalf("undo failed: %v", err)
	}
	if e.doc.Stars[nodeID] {
		t.Fatal("收藏未被撤销")
	}
	if e.doc.Feeds[0].Parsed.Nodes[0].Name != "FreshNode" || len(e.doc.Feeds[0].History) != historyLen {
		t.Fatalf("撤销连带回滚了最新订阅: node=%q history=%d", e.doc.Feeds[0].Parsed.Nodes[0].Name, len(e.doc.Feeds[0].History))
	}

	// 4. 同样验证 mode 撤销不回滚最新订阅。
	if _, err := e.handle(command{Op: "mode", Mode: "direct"}); err != nil {
		t.Fatal(err)
	}
	refreshed2 := e.doc.Clone()
	refreshed2.Feeds[0].Text = "proxies:\n  - {name: NewerNode, type: http, server: 127.0.0.1, port: 4302}\nrules:\n  - MATCH,DIRECT\n"
	if err := refreshed2.Feeds[0].Validate(); err != nil {
		t.Fatal(err)
	}
	if err := e.apply(refreshed2, false, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.handle(command{Op: "undo"}); err != nil {
		t.Fatal(err)
	}
	if e.doc.Policy.Mode != "rule" || e.doc.Feeds[0].Parsed.Nodes[0].Name != "NewerNode" {
		t.Fatalf("mode 撤销异常: mode=%q node=%q", e.doc.Policy.Mode, e.doc.Feeds[0].Parsed.Nodes[0].Name)
	}
}

// 回归验证 P2-01：copyFeed / deleteFeed / applyPreview 后其他订阅发生后台刷新，
// 执行撤销（及对称重做）绝不连带回滚无关订阅的最新节点、规则、更新时间、流量或历史。
func TestUndoCopyDeleteApplyFeedPreservesOtherRefreshedFeed(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	addFeed := func(name, yamlText string) string {
		prev, err := e.handle(command{Op: "previewFile", Name: name, Text: yamlText})
		if err != nil {
			t.Fatal(err)
		}
		id, err := e.handle(command{Op: "applyPreview", ID: prev.(event)["token"].(string), Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return id.(string)
	}
	refreshFeedA := func(feedAID, nodeName, server string, total int64) {
		next := e.doc.Clone()
		idx := next.Feed(feedAID)
		if idx < 0 {
			t.Fatal("feedA missing")
		}
		next.Feeds[idx].Text = "proxies:\n  - {name: " + nodeName + ", type: http, server: " + server + ", port: 4401}\nrules:\n  - MATCH,DIRECT\n"
		next.Feeds[idx].Usage.Total = &total
		if err := next.Feeds[idx].Validate(); err != nil {
			t.Fatal(err)
		}
		next.Feeds[idx].Record("ok", time.Now())
		if err := e.apply(next, false, true); err != nil {
			t.Fatal(err)
		}
	}

	idA := addFeed("订阅A", "proxies:\n  - {name: A-v1, type: http, server: 127.0.0.1, port: 4401}\nrules:\n  - MATCH,DIRECT\n")
	idB := addFeed("订阅B", "proxies:\n  - {name: B-v1, type: http, server: 127.0.0.1, port: 4402}\nrules:\n  - MATCH,DIRECT\n")

	// 1. copyFeed B -> 刷新 A 至 A-v2 -> undo 撤销复制 -> B 副本被删，A 保留 A-v2！
	copyID, err := e.handle(command{Op: "copyFeed", ID: idB})
	if err != nil {
		t.Fatal(err)
	}
	refreshFeedA(idA, "A-v2", "127.0.0.2", 1024)
	histLenA := len(e.doc.Feeds[e.doc.Feed(idA)].History)
	if _, err := e.handle(command{Op: "undo"}); err != nil {
		t.Fatalf("undo copyFeed failed: %v", err)
	}
	if e.doc.Feed(copyID.(string)) >= 0 {
		t.Fatal("copyFeed 副本未被撤销删除")
	}
	gotA := e.doc.Feeds[e.doc.Feed(idA)]
	if gotA.Parsed.Nodes[0].Name != "A-v2" || gotA.Parsed.Nodes[0].Server != "127.0.0.2" || len(gotA.History) != histLenA || *gotA.Usage.Total != 1024 {
		t.Fatalf("undo copyFeed 回滚了订阅 A 最新数据: %+v", gotA.Parsed.Nodes[0])
	}

	// 2. deleteFeed B -> 刷新 A 至 A-v3 -> undo 撤销删除 -> B 恢复，A 保留 A-v3！
	nodeBID := e.doc.Feeds[e.doc.Feed(idB)].Parsed.Nodes[0].ID
	if _, err := e.handle(command{Op: "star", ID: nodeBID, On: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.handle(command{Op: "deleteFeed", ID: idB}); err != nil {
		t.Fatal(err)
	}
	refreshFeedA(idA, "A-v3", "127.0.0.3", 2048)
	if _, err := e.handle(command{Op: "undo"}); err != nil {
		t.Fatalf("undo deleteFeed failed: %v", err)
	}
	if e.doc.Feed(idB) < 0 || !e.doc.Stars[nodeBID] {
		t.Fatal("undo deleteFeed 未完整恢复订阅 B 及其收藏")
	}
	gotA = e.doc.Feeds[e.doc.Feed(idA)]
	if gotA.Parsed.Nodes[0].Name != "A-v3" || gotA.Parsed.Nodes[0].Server != "127.0.0.3" || *gotA.Usage.Total != 2048 {
		t.Fatalf("undo deleteFeed 回滚了订阅 A 最新数据: %+v", gotA.Parsed.Nodes[0])
	}

	// 3. applyPreview(exclusive: true) 新增 C -> 刷新 A 至 A-v4 -> undo 撤销导入 -> C 删除，A 恢复启用且保留 A-v4！
	prevC, err := e.handle(command{Op: "previewFile", Name: "订阅C", Text: "proxies:\n  - {name: C-v1, type: http, server: 127.0.0.1, port: 4403}\nrules:\n  - MATCH,DIRECT\n"})
	if err != nil {
		t.Fatal(err)
	}
	idC, err := e.handle(command{Op: "applyPreview", ID: prevC.(event)["token"].(string), Name: "订阅C", Exclusive: true})
	if err != nil {
		t.Fatal(err)
	}
	refreshFeedA(idA, "A-v4", "127.0.0.4", 4096)
	if _, err := e.handle(command{Op: "undo"}); err != nil {
		t.Fatalf("undo applyPreview failed: %v", err)
	}
	if e.doc.Feed(idC.(string)) >= 0 {
		t.Fatal("undo applyPreview 未删除新导入的订阅 C")
	}
	gotA = e.doc.Feeds[e.doc.Feed(idA)]
	if !gotA.Enabled || gotA.Parsed.Nodes[0].Name != "A-v4" || gotA.Parsed.Nodes[0].Server != "127.0.0.4" || *gotA.Usage.Total != 4096 {
		t.Fatalf("undo applyPreview 未保留订阅 A 最新数据或启用状态: enabled=%v node=%+v", gotA.Enabled, gotA.Parsed.Nodes[0])
	}
}

type stubVPNLink struct {
	done chan struct{}
}

func (l *stubVPNLink) Info() vpn.Info                                         { return vpn.Info{Address: "10.99.0.2"} }
func (l *stubVPNLink) Dial(context.Context, string, netip.AddrPort) (net.Conn, error) { return nil, errors.New("unused") }
func (l *stubVPNLink) Lookup(context.Context, string) ([]netip.Addr, error)   { return nil, errors.New("unused") }
func (l *stubVPNLink) Done() <-chan struct{}                                  { return l.done }
func (l *stubVPNLink) Err() error                                             { return nil }
func (l *stubVPNLink) Close()                                                 { select { case <-l.done: default: close(l.done) } }

// 验证 connected 状态下允许保存当前会话登录的新用户名，同时拒绝改动网关或冒充他人用户名；
// 以及测试登录/失败后切换至配置 B 会清空旧配置残留状态。
func TestConnectedSaveProfileAndProfileSwitchResetsIdleVPN(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	e.vpn = vpn.New(func(_ context.Context, _ vpn.Profile, _ vpn.Credentials, _ vpn.Prompt) (vpn.Link, error) {
		return &stubVPNLink{done: make(chan struct{})}, nil
	})

	// 配置 A（初始用户名为空）与配置 B
	pA := vpn.Profile{Name: "公司 A", Type: "easyconnect", Gateway: "https://a.example.test:443"}
	idA, err := e.handle(command{Op: "saveProfile", Profile: pA})
	if err != nil {
		t.Fatal(err)
	}
	pA.ID = idA.(string)

	pB := vpn.Profile{Name: "公司 B", Type: "easyconnect", Gateway: "https://b.example.test:443", Username: "bob"}
	idB, err := e.handle(command{Op: "saveProfile", Profile: pB})
	if err != nil {
		t.Fatal(err)
	}
	pB.ID = idB.(string)

	// 先切回 A 并连接（登录时临时输入用户名 alice）
	if _, err := e.handle(command{Op: "current", ID: pA.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.handle(command{Op: "connect", ID: pA.ID, Profile: pA, Name: "alice", Password: "secret"}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st, _ := e.vpn.Snapshot(); st.Phase == "connected" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st, _ := e.vpn.Snapshot(); st.Phase != "connected" {
		t.Fatalf("expected connected, got %+v", st)
	}

	// connected 态仅保存当前活跃会话用户名 alice 应成功。
	pAWithUser := pA
	pAWithUser.Username = "alice"
	if _, err := e.handle(command{Op: "saveProfile", Profile: pAWithUser}); err != nil {
		t.Fatalf("connected 态保存当前登录用户名失败: %v", err)
	}
	if e.doc.Profiles[e.doc.Profile(pA.ID)].Username != "alice" {
		t.Fatal("新用户名未落盘保存")
	}

	// connected 态若篡改网关或改为其他用户名，必须继续返回 vpn.Busy。
	tampered := pAWithUser
	tampered.Gateway = "https://evil.example.test:443"
	if _, err := e.handle(command{Op: "saveProfile", Profile: tampered}); err != vpn.Busy {
		t.Fatalf("connected 态篡改网关应被拒绝，实际 %v", err)
	}
	wrongUser := pAWithUser
	wrongUser.Username = "mallory"
	if _, err := e.handle(command{Op: "saveProfile", Profile: wrongUser}); err != vpn.Busy {
		t.Fatalf("connected 态修改为非当前会话用户名应被拒绝，实际 %v", err)
	}

	// 断开后先对 A（清空用户名）做测试登录并传入新用户名 charlie -> Verified=true，
	// 随后 saveProfile 仅保存本次认证成功的用户名 charlie 时，必须保留 Verified=true（P2-04 回归验证）！
	e.vpn.Disconnect()
	pAEmpty := pA
	pAEmpty.Username = ""
	if _, err := e.handle(command{Op: "saveProfile", Profile: pAEmpty}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.handle(command{Op: "test", ID: pA.ID, Profile: pAEmpty, Name: "charlie", Password: "secret"}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st, _ := e.vpn.Snapshot(); st.Phase == "off" && st.Verified {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st, _ := e.vpn.Snapshot(); !st.Verified || st.Profile != pA.ID {
		t.Fatalf("预期 A 测试登录通过，实际 %+v", st)
	}
	pACharlie := pAEmpty
	pACharlie.Username = "charlie"
	if _, err := e.handle(command{Op: "saveProfile", Profile: pACharlie}); err != nil {
		t.Fatalf("测试通过后保存本次认证用户名失败: %v", err)
	}
	if st, _ := e.vpn.Snapshot(); !st.Verified || st.Profile != pA.ID {
		t.Fatalf("仅保存测试登录刚认证的用户名不应清空 Verified 状态: %+v", st)
	}
	// 但手动改为其他用户名或修改网关，必须立即清空 Verified！
	pADifferentUser := pACharlie
	pADifferentUser.Username = "dave"
	if _, err := e.handle(command{Op: "saveProfile", Profile: pADifferentUser}); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.vpn.Snapshot(); st.Verified || st.Profile != "" {
		t.Fatalf("手动改为其他用户名应清空 Verified 状态: %+v", st)
	}

	// 重新测试通过 A 后切至配置 B，验证残留被清空。
	if _, err := e.handle(command{Op: "test", ID: pA.ID, Profile: pADifferentUser, Name: "dave", Password: "secret"}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st, _ := e.vpn.Snapshot(); st.Phase == "off" && st.Verified {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := e.handle(command{Op: "current", ID: pB.ID}); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.vpn.Snapshot(); st.Verified || st.Profile != "" || st.Failure != "" {
		t.Fatalf("切换至 B 后仍残留 A 的验证状态: %+v", st)
	}
}

// 验证单订阅加密导出（backupFeed）正常返回加密备份且绝不污染 e.restore。
func TestBackupFeedExportsSingleFeedWithoutCorruptingRestore(t *testing.T) {
	var last event
	e := newEngine(t.TempDir(), func(v event) { last = v })
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	feedText := "proxies:\n  - {name: Single, type: http, server: 127.0.0.1, port: 4400}\nrules:\n  - MATCH,DIRECT\n"
	prev, err := e.handle(command{Op: "previewFile", Name: "导出目标", Text: feedText})
	if err != nil {
		t.Fatal(err)
	}
	feedID, err := e.handle(command{Op: "applyPreview", ID: prev.(event)["token"].(string), Name: "导出目标"})
	if err != nil {
		t.Fatal(err)
	}
	pass := "single-feed-backup-secret-123"
	if _, err := e.handle(command{Op: "backupFeed", ID: feedID.(string), On: true, Password: pass}); err != deferred {
		t.Fatalf("backupFeed expected deferred, got %v", err)
	}
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(15 * time.Second):
		t.Fatal("backupFeed timed out")
	}
	if last["error"] != nil {
		t.Fatalf("backupFeed 返回错误: %v", last["error"])
	}
	blob, ok := last["data"].(string)
	if !ok || blob == "" {
		t.Fatalf("backupFeed 未返回有效密文: %#v", last["data"])
	}
	if e.restore != nil {
		t.Fatal("backupFeed 不得污染 e.restore")
	}
}

// 回归验证 P1-02（Go 引擎层）：后台自动重试恢复成功后经 Restored() 通知清除 recoveryFailed 与无用监听；
// 若未收到 Restored() 仅遭遇通道断链/权限错，绝不盲目当成功，而是通过 recoverSysProxy(LV_PROXY_RECOVER) 权威核查。
func TestSysProxyBackgroundRecoveryRestoresAndClearsState(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	// (a) 首次关闭失败 -> 后台自动恢复推送 Restored() 关闭 Done() -> 自动清理租约、错误和监听。
	lease := &stubSysProxyLease{
		done:       make(chan struct{}),
		recoveryCh: make(chan struct{}, 1),
		closeErr: func() error {
			return capture.ProxyRecovery
		},
	}
	e.requestSysProxy = func(string, uint16) (capture.SystemProxyLease, error) { return lease, nil }
	if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: "open", Digest: strings.Repeat("d", 40)}); err != deferred {
		t.Fatal(err)
	}
	(<-e.jobs)(e)
	if _, err := e.handle(command{Op: "sysProxy", On: false}); !errors.Is(err, capture.ProxyRecovery) {
		t.Fatalf("首次关闭期望 ProxyRecovery，实际 %v", err)
	}
	if !e.sysProxyRecovery || e.sysProxy == nil || e.proxy == nil {
		t.Fatal("首次恢复失败后应保留租约、恢复标记与本地监听")
	}
	// 模拟后台 3 秒重试成功：发送 proxyRestored 通知并关闭通道。
	lease.restored = true
	lease.closeErr = nil
	close(lease.done)
	e.onSysProxyDone()
	if e.sysProxy != nil || e.sysProxyRecovery || e.sysProxyFailure != "" || e.proxy != nil {
		t.Fatalf("后台自动恢复完成后应彻底清除状态并停监听: lease=%v rec=%v fail=%q proxy=%v",
			e.sysProxy != nil, e.sysProxyRecovery, e.sysProxyFailure, e.proxy != nil)
	}

	// (b) 通道异常断开/返回 LV_PERMISSION 时绝不把错误伪造为成功，必须经 recoverSysProxy 权威核查。
	broken := &stubSysProxyLease{
		done:           make(chan struct{}),
		recoveryCh:     make(chan struct{}, 1),
		recoveryFailed: true,
		closeErr:       func() error { return capture.Permission },
	}
	e.requestSysProxy = func(string, uint16) (capture.SystemProxyLease, error) { return broken, nil }
	recoverCalls := 0
	backendStillPending := true
	e.recoverSysProxy = func(string, uint16) (capture.ProxyRecoverResult, error) {
		recoverCalls++
		if backendStillPending {
			return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}, capture.ProxyRecovery
		}
		return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverRestored}, nil
	}
	if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: "open2", Digest: strings.Repeat("d", 40)}); err != deferred {
		t.Fatal(err)
	}
	(<-e.jobs)(e)
	// 先模拟被动收到 proxyRecovery 事件（Recovery() 通道），不关闭 Done()。
	broken.recoveryCh <- struct{}{}
	e.onSysProxyRecovery()
	if !e.sysProxyRecovery || e.proxy == nil {
		t.Fatal("被动 proxyRecovery 必须保留监听并标记恢复失败")
	}
	// 用户手动关闭时旧通道返回 Permission，但后台仍待恢复 -> 必须仍返回 ProxyRecovery 且不关监听！
	if _, err := e.handle(command{Op: "sysProxy", On: false}); !errors.Is(err, capture.ProxyRecovery) {
		t.Fatalf("后台未确认恢复时绝不能把 Permission 当成功，实际 %v", err)
	}
	if !e.hasPendingSysProxyRecovery() || e.proxy == nil || recoverCalls != 1 {
		t.Fatalf("期望保留待恢复状态并调用权威核查: rec=%v proxy=%v calls=%d", e.hasPendingSysProxyRecovery(), e.proxy != nil, recoverCalls)
	}
	// 后台确认恢复干净后，再次关闭成功清状态停监听。
	backendStillPending = false
	if _, err := e.handle(command{Op: "sysProxy", On: false}); err != nil {
		t.Fatalf("后台确认恢复后再次关闭应成功，实际 %v", err)
	}
	if e.hasPendingSysProxyRecovery() || e.proxy != nil || recoverCalls != 2 {
		t.Fatalf("权威确认恢复后应清空状态并停监听: rec=%v proxy=%v calls=%d", e.hasPendingSysProxyRecovery(), e.proxy != nil, recoverCalls)
	}
}

// 回归验证 P1-03-C：异步开启迟到且关闭迟到租约返回 ProxyRecovery 时：
// 1. 无新租约时必须保留该迟到旧租约到 staleSysProxies，第二次关闭真实重试该旧租约绝不误报成功；
// 2. 已建立新一代活跃租约时，迟到旧租约释放失败绝不污染新一代活跃租约状态！
func TestSysProxyLateLeaseCloseFailurePreservesRecoveryAndIsolatesNewLease(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	// 场景 1：启 -> 关（停监听）-> 迟到开启返回 late1 -> late1.Close() 失败 -> 必须保留 late1 供二次关闭重试！
	started := make(chan struct{})
	release := make(chan struct{})
	lateFail := true
	late1 := &stubSysProxyLease{
		done: make(chan struct{}),
		closeErr: func() error {
			if lateFail {
				return capture.ProxyRecovery
			}
			return nil
		},
	}
	e.requestSysProxy = func(string, uint16) (capture.SystemProxyLease, error) {
		close(started)
		<-release
		return late1, nil
	}
	if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: "late-1", Digest: strings.Repeat("e", 40)}); err != deferred {
		t.Fatal(err)
	}
	<-started
	if _, err := e.handle(command{Op: "sysProxy", On: false}); err != nil {
		t.Fatal(err)
	}
	close(release)
	(<-e.jobs)(e)
	if len(e.staleSysProxies) != 1 || !e.hasPendingSysProxyRecovery() || e.sysProxy != nil {
		t.Fatalf("迟到租约关闭失败后必须保留于 staleSysProxies: stale=%d rec=%v active=%v", len(e.staleSysProxies), e.hasPendingSysProxyRecovery(), e.sysProxy != nil)
	}
	// 再次关闭时 late1 仍然失败 -> 必须真实再次调用 late1.Close() 并返回 ProxyRecovery！
	if _, err := e.handle(command{Op: "sysProxy", On: false}); !errors.Is(err, capture.ProxyRecovery) {
		t.Fatalf("旧租约仍未恢复时二次关闭绝不能误报成功，实际 %v", err)
	}
	if late1.closeCount != 2 || len(e.staleSysProxies) != 1 {
		t.Fatalf("二次关闭必须真实重试旧租约: closeCount=%d stale=%d", late1.closeCount, len(e.staleSysProxies))
	}
	// 解除故障后第三次关闭彻底清理旧租约。
	lateFail = false
	if _, err := e.handle(command{Op: "sysProxy", On: false}); err != nil {
		t.Fatalf("旧租约恢复后关闭应成功，实际 %v", err)
	}
	if late1.closeCount != 3 || len(e.staleSysProxies) != 0 || e.hasPendingSysProxyRecovery() {
		t.Fatalf("清理完成后状态未归零: closes=%d stale=%d rec=%v", late1.closeCount, len(e.staleSysProxies), e.hasPendingSysProxyRecovery())
	}

	// 场景 2：启 req1（阻塞）-> 关 -> 启 req2（成功绑定 lease2）-> req1 迟到且关闭失败 -> 绝不能污染活跃的 lease2！
	s1, r1 := make(chan struct{}), make(chan struct{})
	oldFailLease := &stubSysProxyLease{done: make(chan struct{}), closeErr: func() error { return capture.ProxyRecovery }}
	newLiveLease := &stubSysProxyLease{done: make(chan struct{})}
	call := 0
	e.requestSysProxy = func(string, uint16) (capture.SystemProxyLease, error) {
		call++
		if call == 1 {
			close(s1)
			<-r1
			return oldFailLease, nil
		}
		return newLiveLease, nil
	}
	if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: "race-1", Digest: strings.Repeat("e", 40)}); err != deferred {
		t.Fatal(err)
	}
	<-s1
	if _, err := e.handle(command{Op: "sysProxy", On: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: "race-2", Digest: strings.Repeat("e", 40)}); err != deferred {
		t.Fatal(err)
	}
	(<-e.jobs)(e)
	if e.sysProxy != newLiveLease || e.sysProxyRecovery {
		t.Fatal("新一代租约 lease2 应正常激活")
	}
	close(r1)
	(<-e.jobs)(e)
	if e.sysProxy != newLiveLease || e.sysProxyRecovery || e.sysProxyFailure != "" {
		t.Fatalf("迟到旧租约释放失败污染了新一代活跃租约: active=%v rec=%v fail=%q", e.sysProxy == newLiveLease, e.sysProxyRecovery, e.sysProxyFailure)
	}
	if len(e.staleSysProxies) != 1 {
		t.Fatalf("迟到旧租约应保存在 staleSysProxies 待清理，实际 %d", len(e.staleSysProxies))
	}
	// 当旧租约在后台自动恢复完成（Restored=true），应自动从 staleSysProxies 移除且不影响 lease2。
	oldFailLease.restored = true
	oldFailLease.closeErr = nil
	close(oldFailLease.done)
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(2 * time.Second):
		t.Fatal("staleSysProxy 自动清理回调未触发")
	}
	if len(e.staleSysProxies) != 0 || e.sysProxy != newLiveLease || e.proxy == nil {
		t.Fatalf("旧租约自动清理后新租约应完好无损: stale=%d active=%v proxy=%v", len(e.staleSysProxies), e.sysProxy == newLiveLease, e.proxy != nil)
	}
}

// 回归验证 P1-03-D：首次开启失败并返回 (nil, ProxyRecovery)（无租约对象但后台留有待恢复记录）时，
// 再次关闭绝不能因 e.sysProxy == nil 直接清除恢复状态与关闭监听，必须经 recoverSysProxy 权威确认！
func TestSysProxyInitialEnableRecoveryRequiresBackendConfirmation(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	e.requestSysProxy = func(string, uint16) (capture.SystemProxyLease, error) {
		return nil, capture.ProxyRecovery
	}
	backendPending := true
	recoverHits := 0
	e.recoverSysProxy = func(string, uint16) (capture.ProxyRecoverResult, error) {
		recoverHits++
		if backendPending {
			return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}, capture.ProxyRecovery
		}
		return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverRestored}, nil
	}
	if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: "init-rec", Digest: strings.Repeat("f", 40)}); err != deferred {
		t.Fatal(err)
	}
	(<-e.jobs)(e)
	if e.sysProxy != nil || !e.sysProxyPendingRecover || !e.hasPendingSysProxyRecovery() || e.proxy == nil {
		t.Fatalf("首次开启回滚失败后应保留监听与待恢复标记: lease=%v pending=%v proxy=%v", e.sysProxy != nil, e.sysProxyPendingRecover, e.proxy != nil)
	}
	// 首次关闭时后台仍未恢复 -> 绝不能误报成功或关闭本地监听！
	if _, err := e.handle(command{Op: "sysProxy", On: false}); !errors.Is(err, capture.ProxyRecovery) {
		t.Fatalf("后台尚未恢复时关闭必须返回 ProxyRecovery，实际 %v", err)
	}
	if !e.hasPendingSysProxyRecovery() || e.proxy == nil || recoverHits != 1 {
		t.Fatalf("后台尚未恢复时绝不能清除恢复状态或停监听: rec=%v proxy=%v hits=%d", e.hasPendingSysProxyRecovery(), e.proxy != nil, recoverHits)
	}
	// 后台恢复完成后，再次关闭通过 LV_PROXY_RECOVER 确认干净，随即清除状态并关闭监听。
	backendPending = false
	if _, err := e.handle(command{Op: "sysProxy", On: false}); err != nil {
		t.Fatalf("后台已确认恢复时关闭应成功，实际 %v", err)
	}
	if e.hasPendingSysProxyRecovery() || e.proxy != nil || recoverHits != 2 {
		t.Fatalf("确认恢复后应清空标记与监听: rec=%v proxy=%v hits=%d", e.hasPendingSysProxyRecovery(), e.proxy != nil, recoverHits)
	}
}

// 回归验证 P2-03、P2-04 & TEST-05：表驱动验证全部订阅撤销路径使用带真实远程 URL、周期与非零 Next 的远程订阅 A，
// 确保撤销 editFeed / enableFeed / copyFeed / deleteFeed / applyPreview / strictFeedTLS 绝不回滚无关订阅 A 的最新 Next 与内容，
// 且首次导入订阅携带 mode/port 后连续执行 3 次撤销完全对称可逆！
func TestFeedUndoPreservesOtherRemoteFeedNextAndSymmetry(t *testing.T) {
	oldNext := time.Now().Add(-30 * time.Minute).Unix() // 模拟已过期的旧刷新时间
	freshNext := time.Now().Add(6 * time.Hour).Unix()    // 模拟后台刷新后的 6 小时后新刷新时间
	freshUpdated := time.Now().Unix()

	makeRemoteA := func(nodeName string, nextAt, updatedAt int64, hist string) catalog.Feed {
		up, dl, tot := int64(100), int64(200), int64(1000)
		text := "proxies:\n  - {name: " + nodeName + ", type: http, server: edge-a.example, port: 4401}\nrules:\n  - MATCH,DIRECT\n"
		parsed, err := catalog.Parse("remoteA", text, true)
		if err != nil {
			t.Fatal(err)
		}
		f := catalog.Feed{
			ID: "remoteA", Name: "远程订阅A", URL: "https://remote-a.example.test/sub",
			Remote: true, Enabled: true, Interval: 6, Next: nextAt, Updated: updatedAt,
			ViaSystem: true, StrictTLS: false,
			Usage:   catalog.Usage{Upload: &up, Download: &dl, Total: &tot},
			Text:    text,
			Parsed:  parsed,
			Nodes:   len(parsed.Nodes),
			History: []catalog.Update{{At: updatedAt, Result: hist, Count: len(parsed.Nodes)}},
		}
		return f
	}
	makeRemoteB := func(enabled bool) catalog.Feed {
		f := catalog.Feed{
			ID: "remoteB", Name: "远程订阅B", URL: "https://remote-b.example.test/sub",
			Remote: true, Enabled: enabled, Interval: 12, Next: time.Now().Add(12 * time.Hour).Unix(),
			Text: "proxies:\n  - {name: B-Node, type: http, server: edge-b.example, port: 4402, tls: true, skip-cert-verify: true}\nrules:\n  - MATCH,DIRECT\n",
		}
		if err := f.Validate(); err != nil {
			t.Fatal(err)
		}
		return f
	}

	simulateBackgroundRefreshA := func(e *Engine) {
		refreshed := e.doc.Clone()
		idx := refreshed.Feed("remoteA")
		if idx < 0 {
			t.Fatal("missing remoteA")
		}
		fresh := makeRemoteA("A-Fresh", freshNext, freshUpdated, "ok")
		fresh.Enabled = refreshed.Feeds[idx].Enabled
		if !fresh.Enabled {
			fresh.Next = 0
		}
		freshDL := int64(999)
		fresh.Usage.Download = &freshDL
		refreshed.Feeds[idx] = fresh
		if err := e.apply(refreshed, false, true); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		name      string
		exclusive bool
		action    func(t *testing.T, e *Engine)
	}{
		{
			name: "editFeed-B",
			action: func(t *testing.T, e *Engine) {
				if _, err := e.handle(command{Op: "editFeed", ID: "remoteB", Name: "远程订阅B-改名", Interval: 24}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "enableFeed-B-non-exclusive",
			action: func(t *testing.T, e *Engine) {
				if _, err := e.handle(command{Op: "enableFeed", ID: "remoteB", On: true, Exclusive: false}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "copyFeed-B",
			action: func(t *testing.T, e *Engine) {
				if _, err := e.handle(command{Op: "copyFeed", ID: "remoteB"}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "deleteFeed-B",
			action: func(t *testing.T, e *Engine) {
				if _, err := e.handle(command{Op: "deleteFeed", ID: "remoteB"}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "applyPreview-non-exclusive-new-C",
			action: func(t *testing.T, e *Engine) {
				prev, err := e.handle(command{Op: "previewFile", Name: "订阅C", Text: "proxies:\n  - {name: C-Node, type: http, server: 127.0.0.1, port: 4403}\nrules:\n  - MATCH,DIRECT\n"})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := e.handle(command{Op: "applyPreview", ID: prev.(event)["token"].(string), Name: "订阅C", Exclusive: false}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "applyPreview-replace-B",
			action: func(t *testing.T, e *Engine) {
				prev, err := e.handle(command{Op: "previewFile", ID: "remoteB", Name: "远程订阅B", Text: "proxies:\n  - {name: B-Replaced, type: http, server: 127.0.0.1, port: 4404}\nrules:\n  - MATCH,DIRECT\n"})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := e.handle(command{Op: "applyPreview", ID: prev.(event)["token"].(string), Name: "远程订阅B"}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "strictFeedTLS-B",
			action: func(t *testing.T, e *Engine) {
				if _, err := e.handle(command{Op: "strictFeedTLS", ID: "remoteB", On: true, Generation: e.generation}); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEngine(t.TempDir(), func(event) {})
			if err := e.start(""); err != nil {
				t.Fatal(err)
			}
			defer e.close()
			initDoc := e.doc.Clone()
			initDoc.Feeds = []catalog.Feed{makeRemoteA("A-Old", oldNext, oldNext, "ok"), makeRemoteB(false)}
			if err := e.apply(initDoc, false, true); err != nil {
				t.Fatal(err)
			}
			tc.action(t, e)
			simulateBackgroundRefreshA(e)

			undoCmd := command{Op: "undo"}
			if id := e.undoStrictFeed(); id != "" {
				undoCmd.ID = id
				undoCmd.On = true
				undoCmd.Generation = e.generation
			}
			if _, err := e.handle(undoCmd); err != nil {
				t.Fatalf("%s 撤销失败: %v", tc.name, err)
			}
			idxA := e.doc.Feed("remoteA")
			if idxA != 0 {
				t.Fatalf("%s 撤销后订阅 A 顺序错位: idx=%d", tc.name, idxA)
			}
			gotA := e.doc.Feeds[idxA]
			var gotDL int64
			if gotA.Usage.Download != nil {
				gotDL = *gotA.Usage.Download
			}
			if gotA.Parsed.Nodes[0].Name != "A-Fresh" || gotA.Next != freshNext || gotA.Updated != freshUpdated ||
				gotDL != 999 || !gotA.ViaSystem || !gotA.Enabled || gotA.Interval != 6 {
				t.Fatalf("%s 撤销回滚了无关订阅 A 的最新刷新数据或计划: node=%q next=%d(want %d) updated=%d dl=%d via=%v enabled=%v",
					tc.name, gotA.Parsed.Nodes[0].Name, gotA.Next, freshNext, gotA.Updated, gotDL, gotA.ViaSystem, gotA.Enabled)
			}
			// 验证调度器 nextWork() 不会因过期旧 Next 立即把 A 重新排进刷新队列。
			if nextRun := e.nextWork(); !nextRun.IsZero() && nextRun.Before(time.Now().Add(time.Hour)) {
				t.Fatalf("%s 撤销后订阅 A 被旧 Next 误排入立即刷新: nextWork=%v", tc.name, nextRun)
			}
		})
	}

	// P2-04 核心对称性测试：首次导入带 mode=global, port=40123，连续执行 3 次撤销必须完整对称还原！
	t.Run("first-import-triple-undo-symmetry-mode-and-port", func(t *testing.T) {
		e := newEngine(t.TempDir(), func(event) {})
		if err := e.start(""); err != nil {
			t.Fatal(err)
		}
		defer e.close()
		if e.doc.Policy.Mode != "rule" || e.doc.Preferences.Port != 0 || len(e.doc.Feeds) != 0 {
			t.Fatalf("初始状态异常: mode=%q port=%d feeds=%d", e.doc.Policy.Mode, e.doc.Preferences.Port, len(e.doc.Feeds))
		}
		yaml := "mode: global\nmixed-port: 40123\nproxies:\n  - {name: FirstNode, type: http, server: 127.0.0.1, port: 4410}\nrules:\n  - MATCH,DIRECT\n"
		prev, err := e.handle(command{Op: "previewFile", Name: "首个订阅", Text: yaml})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.handle(command{Op: "applyPreview", ID: prev.(event)["token"].(string), Name: "首个订阅"}); err != nil {
			t.Fatal(err)
		}
		if len(e.doc.Feeds) != 1 || e.doc.Policy.Mode != "global" || e.doc.Preferences.Port != 40123 {
			t.Fatalf("首次导入未采纳订阅模式和端口: feeds=%d mode=%q port=%d", len(e.doc.Feeds), e.doc.Policy.Mode, e.doc.Preferences.Port)
		}
		// 第 1 次撤销 -> 回到 0 订阅、rule、0
		if _, err := e.handle(command{Op: "undo"}); err != nil {
			t.Fatal(err)
		}
		if len(e.doc.Feeds) != 0 || e.doc.Policy.Mode != "rule" || e.doc.Preferences.Port != 0 {
			t.Fatalf("第一次撤销未恢复初始模式和端口: feeds=%d mode=%q port=%d", len(e.doc.Feeds), e.doc.Policy.Mode, e.doc.Preferences.Port)
		}
		// 第 2 次撤销（重做）-> 回到 1 订阅、global、40123
		if _, err := e.handle(command{Op: "undo"}); err != nil {
			t.Fatal(err)
		}
		if len(e.doc.Feeds) != 1 || e.doc.Policy.Mode != "global" || e.doc.Preferences.Port != 40123 {
			t.Fatalf("第二次撤销（重做）未对称恢复导入模式和端口: feeds=%d mode=%q port=%d", len(e.doc.Feeds), e.doc.Policy.Mode, e.doc.Preferences.Port)
		}
		// 第 3 次撤销 -> 再次回到 0 订阅、rule、0
		if _, err := e.handle(command{Op: "undo"}); err != nil {
			t.Fatal(err)
		}
		if len(e.doc.Feeds) != 0 || e.doc.Policy.Mode != "rule" || e.doc.Preferences.Port != 0 {
			t.Fatalf("第三次撤销未恢复初始状态: feeds=%d mode=%q port=%d", len(e.doc.Feeds), e.doc.Policy.Mode, e.doc.Preferences.Port)
		}
	})
}

// 回归验证 FIX-02：引擎关闭/恢复系统代理时如实向上透传后台真实核查结果，
// 严格区分已恢复、无记录已清理、无记录仍残留（附端口）、外部已修改、无法确认，以及重复关闭的幂等性。
func TestSysProxyRecoverOutcomeReportingAndIdempotency(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	digest := strings.Repeat("a", 40)

	// 1. 正常租约关闭 -> 返回 restored，且重复关闭幂等返回 clean 不报错。
	okLease := &stubSysProxyLease{done: make(chan struct{})}
	e.requestSysProxy = func(string, uint16) (capture.SystemProxyLease, error) { return okLease, nil }
	if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: "ok-open", Digest: digest}); err != deferred {
		t.Fatal(err)
	}
	(<-e.jobs)(e)
	val, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
	if err != nil {
		t.Fatalf("正常关闭系统代理失败: %v", err)
	}
	res, ok := val.(capture.ProxyRecoverResult)
	if !ok || res.Outcome != capture.ProxyRecoverRestored {
		t.Fatalf("正常关闭应返回 restored，实际 %#v", val)
	}
	val2, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
	if err != nil {
		t.Fatalf("重复关闭系统代理应幂等成功，实际 %v", err)
	}
	res2, ok := val2.(capture.ProxyRecoverResult)
	if !ok || res2.Outcome != capture.ProxyRecoverNoRecordClean {
		t.Fatalf("无租约重复关闭应返回 clean，实际 %#v", val2)
	}

	// 2. 后台服务重启丢失记录场景：依据 recoverSysProxy 真实结果透传；
	// residual / unconfirmed 必须保留待恢复标记、端口与本地监听防止断网，clean / external 才安全释放状态。
	cases := []struct {
		name       string
		ret        capture.ProxyRecoverResult
		keepActive bool
		wantFail   string
	}{
		{name: "residual", ret: capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverResidual, ResidualPort: 17890}, keepActive: true, wantFail: "proxy_residual"},
		{name: "clean", ret: capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverNoRecordClean}, keepActive: false, wantFail: ""},
		{name: "external", ret: capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverExternalChanged}, keepActive: false, wantFail: ""},
		{name: "unconfirmed", ret: capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}, keepActive: true, wantFail: "proxy_unconfirmed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e.sysProxyPendingRecover = true
			e.sysProxyRecovery = true
			e.sysProxyFailure = "proxy_recovery"
			e.sysProxyDigest = digest
			e.sysProxyPort = 17890
			var seenPort uint16
			e.recoverSysProxy = func(_ string, expected uint16) (capture.ProxyRecoverResult, error) {
				seenPort = expected
				return tc.ret, nil
			}
			got, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
			if err != nil {
				t.Fatalf("%s 场景关闭返回意外错误: %v", tc.name, err)
			}
			out, ok := got.(capture.ProxyRecoverResult)
			if !ok || out != tc.ret || seenPort != 17890 {
				t.Fatalf("%s 场景未如实透传核查结果: got=%#v want=%#v seenPort=%d", tc.name, got, tc.ret, seenPort)
			}
			if e.hasPendingSysProxyRecovery() != tc.keepActive || e.sysProxyFailure != tc.wantFail {
				t.Fatalf("%s 状态不符合预期: pending=%v(want %v) fail=%q(want %q)", tc.name, e.hasPendingSysProxyRecovery(), tc.keepActive, e.sysProxyFailure, tc.wantFail)
			}
			if tc.keepActive && e.sysProxyPort != 17890 {
				t.Fatalf("%s 必须保留 sysProxyPort=17890，实际 %d", tc.name, e.sysProxyPort)
			}
			if !tc.keepActive && e.sysProxyPort != 0 {
				t.Fatalf("%s 确认结束后应清零 sysProxyPort，实际 %d", tc.name, e.sysProxyPort)
			}
		})
	}
}
