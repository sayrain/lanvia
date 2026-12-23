package engine

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lanvia/internal/capture"
	"lanvia/internal/vpn"
)

func TestServiceOutdatedCheckAndUpgradeGuard(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	// 1. serviceCheck 返回协议过旧错误时，透传 tun_outdated 给前端，绝不误报就绪。
	outdatedErr := errors.New("tun_outdated")
	e.identifyService = func(string) error { return outdatedErr }
	var replies []event
	e.emit = func(ev event) {
		if ev["event"] == "response" {
			replies = append(replies, ev)
		}
	}
	if _, err := e.handle(command{Op: "serviceCheck", Digest: strings.Repeat("a", 40), Ticket: "chk1"}); err != deferred {
		t.Fatalf("serviceCheck should defer, got %v", err)
	}
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(2 * time.Second):
		t.Fatal("serviceCheck timeout")
	}
	if len(replies) != 1 || replies[0]["error"] != "tun_outdated" {
		t.Fatalf("expected tun_outdated reply, got %+v", replies)
	}

	// 2. 空闲时 serviceUpgrade 调用后端受控自更新并透传成功；活跃或待恢复期间拒绝返回 vpn.Busy。
	var upgradeCalls atomic.Int32
	e.upgradeService = func(string) error {
		upgradeCalls.Add(1)
		return nil
	}
	replies = nil
	if _, err := e.handle(command{Op: "serviceUpgrade", Digest: strings.Repeat("a", 40), Ticket: "up1"}); err != deferred {
		t.Fatalf("idle serviceUpgrade should defer, got %v", err)
	}
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(2 * time.Second):
		t.Fatal("serviceUpgrade timeout")
	}
	if upgradeCalls.Load() != 1 || len(replies) != 1 || replies[0]["error"] != nil {
		t.Fatalf("serviceUpgrade failed: calls=%d replies=%+v", upgradeCalls.Load(), replies)
	}

	e.sysProxyPendingRecover = true
	if _, err := e.handle(command{Op: "serviceUpgrade", Digest: strings.Repeat("a", 40), Ticket: "up2"}); err != vpn.Busy {
		t.Fatalf("expected vpn.Busy when pending proxy recovery, got %v", err)
	}
	e.sysProxyPendingRecover = false

	// 3. 系统代理启动遇到 tun_outdated 应安全允许客户端降级至 ProxyGuard，不写入持久错误状态污染 UI。
	e.requestSysProxy = func(string, uint16) (capture.SystemProxyLease, error) {
		return nil, outdatedErr
	}
	replies = nil
	if _, err := e.handle(command{Op: "sysProxy", On: true, Digest: strings.Repeat("a", 40), Ticket: "sp1"}); err != deferred {
		t.Fatalf("sysProxy enable should defer, got %v", err)
	}
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(2 * time.Second):
		t.Fatal("sysProxy timeout")
	}
	if e.sysProxyFailure != "" {
		t.Fatalf("startup tun_outdated must not leave persistent sysProxyFailure, got %q", e.sysProxyFailure)
	}
	if e.proxy != nil {
		t.Fatal("failed startup must close newly opened listener")
	}
}

func TestStopSysProxyLegacyServiceFallsBackToLiveInspect(t *testing.T) {
	t.Run("legacy-unsupported-clean-unlocks-recovery", func(t *testing.T) {
		e := newEngine(t.TempDir(), func(event) {})
		if err := e.start(""); err != nil {
			t.Fatal(err)
		}
		defer e.close()

		e.sysProxyPendingRecover = true
		e.sysProxyRecovery = true
		e.sysProxyFailure = "proxy_unconfirmed"
		e.sysProxyDigest = strings.Repeat("c", 40)
		e.sysProxyPort = 7891
		e.recoverSysProxy = func(string, uint16) (capture.ProxyRecoverResult, error) {
			return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}, capture.Unsupported
		}
		e.inspectLiveProxy = func(port uint16) capture.ProxyRecoverResult {
			if port != 7891 {
				t.Errorf("expected live inspect port 7891, got %d", port)
			}
			return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverNoRecordClean}
		}

		res, err := e.stopSysProxy("")
		if err != nil {
			t.Fatalf("expected clean fallback without error, got %v", err)
		}
		if res.Outcome != capture.ProxyRecoverNoRecordClean {
			t.Fatalf("expected clean outcome, got %+v", res)
		}
		if e.hasPendingSysProxyRecovery() || e.sysProxyFailure != "" {
			t.Fatalf("expected recovery cleared, pending=%v failure=%q", e.hasPendingSysProxyRecovery(), e.sysProxyFailure)
		}
	})

	t.Run("legacy-unsupported-residual-exposes-cleanup", func(t *testing.T) {
		e := newEngine(t.TempDir(), func(event) {})
		if err := e.start(""); err != nil {
			t.Fatal(err)
		}
		defer e.close()

		e.sysProxyPendingRecover = true
		e.sysProxyRecovery = true
		e.sysProxyFailure = "proxy_unconfirmed"
		e.sysProxyDigest = strings.Repeat("c", 40)
		e.sysProxyPort = 7891
		e.recoverSysProxy = func(string, uint16) (capture.ProxyRecoverResult, error) {
			return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}, capture.Unsupported
		}
		e.inspectLiveProxy = func(uint16) capture.ProxyRecoverResult {
			return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverResidual, ResidualPort: 7891}
		}

		res, err := e.stopSysProxy("")
		if err != nil {
			t.Fatalf("expected residual fallback without transport error, got %v", err)
		}
		if res.Outcome != capture.ProxyRecoverResidual || res.ResidualPort != 7891 {
			t.Fatalf("expected residual:7891, got %+v", res)
		}
		if e.sysProxyFailure != "proxy_residual" || !e.hasPendingSysProxyRecovery() {
			t.Fatalf("expected proxy_residual with recovery kept, got failure=%q pending=%v", e.sysProxyFailure, e.hasPendingSysProxyRecovery())
		}
	})
}

func TestTrafficRefreshedWhenClosingTransportsOffline(t *testing.T) {
	var mu sync.Mutex
	trafficEvents := 0
	e := newEngine(t.TempDir(), func(ev event) {
		if ev["event"] == "traffic" {
			mu.Lock()
			trafficEvents++
			mu.Unlock()
		}
	})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	// 模拟关窗后台模式（e.live == false）：关闭本地监听或 TUN 仍须主动推送最新 traffic 快照。
	e.live = false
	if _, err := e.handle(command{Op: "proxy", On: true}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	before := trafficEvents
	mu.Unlock()
	if _, err := e.handle(command{Op: "proxy", On: false}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	after := trafficEvents
	mu.Unlock()
	if after <= before {
		t.Fatalf("expected traffic event on proxy close while window closed: before=%d after=%d", before, after)
	}
}

func TestWiFiCheckDeduplicatesConcurrentRequests(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	e.wifiChecking = true
	val, err := e.handle(command{Op: "wifiCheck"})
	if err != nil || val != "unknown" {
		t.Fatalf("concurrent wifiCheck should return unknown immediately, got val=%v err=%v", val, err)
	}
}
