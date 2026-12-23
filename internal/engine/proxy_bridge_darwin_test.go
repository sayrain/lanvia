//go:build darwin && cgo

package engine

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lanvia/internal/capture"
	"lanvia/internal/forward"
	"lanvia/internal/store"
	"lanvia/internal/vpn"
	"lanvia/tests/proxybridge"
)

// 回归验证 TEST-02 与 FIX-02 跨语言端到端链路：
// 真实驱动 C 侧 ProxyTransaction.h + ProxyXPC.h -> 真实 macOS 匿名 XPC -> C 侧 wake_darwin.h
// -> 真实 OS Pipe -> Go 侧 capture.nativeProxyLease -> Engine 状态机与状态广播，全程零模拟结果伪造。
func TestSysProxyCrossLanguageRecoveryNotificationAndEngineSync(t *testing.T) {
	bridge := proxybridge.New()
	defer bridge.Close()

	var mu sync.Mutex
	var lastState event
	e := newEngine(t.TempDir(), func(v event) {
		if v["event"] == "state" {
			mu.Lock()
			lastState = v
			mu.Unlock()
		}
	})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	e.requestSysProxy = bridge.OpenLease
	e.recoverSysProxy = bridge.Recover
	digest := strings.Repeat("b", 40)

	readState := func() event {
		e.status()
		mu.Lock()
		defer mu.Unlock()
		return lastState
	}

	openSysProxy := func(t *testing.T, ticket string) uint16 {
		t.Helper()
		if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: ticket, Digest: digest}); err != deferred {
			t.Fatalf("开启系统代理期望异步 deferred，实际 %v", err)
		}
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(3 * time.Second):
			t.Fatal("等待开启系统代理回调超时")
		}
		if e.sysProxy == nil || e.proxy == nil || e.sysProxyPort < 1024 {
			t.Fatalf("系统代理开启后状态异常: lease=%v proxy=%v port=%d fail=%q", e.sysProxy != nil, e.proxy != nil, e.sysProxyPort, e.sysProxyFailure)
		}
		if !bridge.SystemPointsTo(e.sysProxyPort) {
			t.Fatalf("模拟网卡配置未指向监听端口 %d", e.sysProxyPort)
		}
		return e.sysProxyPort
	}

	// 场景 1：被动恢复失败通知（proxyRecovery）经真实 XPC + Pipe 送达 Go 引擎，
	// 随后后台重试推送 proxyRestored（字节 4）清除失败标记并关闭本地监听。
	t.Run("passive-recovery-failure-then-background-restored", func(t *testing.T) {
		port := openSysProxy(t, "xlang-1")
		bridge.SetFaults(false, true, false, false) // 注入 Commit 失败
		bridge.TamperHTTPDisable()                  // 触发第三方部分修改，留下 HTTPS/SOCKS 需恢复
		bridge.TriggerNetworkChanged()

		select {
		case <-e.sysProxy.Recovery():
			e.onSysProxyRecovery()
		case <-time.After(3 * time.Second):
			t.Fatal("未收到经 XPC 与管道传递的 proxyRecovery 通知")
		}
		stFail := readState()
		if !e.sysProxyRecovery || e.sysProxyFailure != "proxy_recovery" || e.proxy == nil {
			t.Fatalf("收到恢复失败通知后应保留监听与失败标记: rec=%v fail=%q proxy=%v", e.sysProxyRecovery, e.sysProxyFailure, e.proxy != nil)
		}
		if stFail["sysProxyRecovery"] != true || stFail["sysProxyFailure"] != "proxy_recovery" {
			t.Fatalf("状态广播未同步恢复失败标记: %#v", stFail)
		}

		// 解除 Commit 故障并触发后台重试：服务端应推送 proxyRestored，客户端应彻底恢复干净。
		bridge.SetFaults(false, false, false, false)
		if err := bridge.TriggerRetryTick(); err != nil {
			t.Fatalf("后台重试恢复应成功，实际 %v", err)
		}
		lease := e.sysProxy
		select {
		case <-lease.Done():
			e.onSysProxyDone()
		case <-time.After(3 * time.Second):
			t.Fatal("未收到经 XPC 与管道传递的 proxyRestored 终结通知")
		}
		if !lease.Restored() || lease.RecoveryFailed() {
			t.Fatalf("收到 proxyRestored 后租约状态错误: restored=%v recoveryFailed=%v", lease.Restored(), lease.RecoveryFailed())
		}
		stDone := readState()
		if e.sysProxy != nil || e.sysProxyRecovery || e.sysProxyPendingRecover || e.sysProxyFailure != "" || e.proxy != nil {
			t.Fatalf("收到 proxyRestored 后引擎未彻底清理状态与监听: lease=%v rec=%v pending=%v fail=%q proxy=%v",
				e.sysProxy != nil, e.sysProxyRecovery, e.sysProxyPendingRecover, e.sysProxyFailure, e.proxy != nil)
		}
		if stDone["sysProxy"] != false || stDone["sysProxyRecovery"] != false || stDone["sysProxyFailure"] != "" || stDone["proxy"] != "" {
			t.Fatalf("恢复完成后状态广播未归零: %#v", stDone)
		}
		if bridge.SystemPointsTo(port) {
			t.Fatalf("恢复完成后模拟网卡仍残留指向端口 %d", port)
		}
	})

	// 场景 2：主动关闭失败进入待恢复后，后台重试推送 proxyRestored 同样正确同步引擎并清除警告。
	t.Run("explicit-close-failure-then-background-restored", func(t *testing.T) {
		port := openSysProxy(t, "xlang-2")
		bridge.SetFaults(false, false, true, false) // 注入 Apply 失败
		if _, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest}); !errors.Is(err, capture.ProxyRecovery) {
			t.Fatalf("Apply 失败时主动关闭必须返回 ProxyRecovery，实际 %v", err)
		}
		if e.sysProxy == nil || !e.sysProxyRecovery || e.proxy == nil {
			t.Fatalf("主动关闭失败后应保留租约与监听: lease=%v rec=%v proxy=%v", e.sysProxy != nil, e.sysProxyRecovery, e.proxy != nil)
		}

		bridge.SetFaults(false, false, false, false)
		if err := bridge.TriggerRetryTick(); err != nil {
			t.Fatalf("后台重试 Apply 应成功，实际 %v", err)
		}
		lease := e.sysProxy
		select {
		case <-lease.Done():
			e.onSysProxyDone()
		case <-time.After(3 * time.Second):
			t.Fatal("未收到主动关闭失败后的后台 proxyRestored 通知")
		}
		if !lease.Restored() || lease.RecoveryFailed() || e.sysProxy != nil || e.sysProxyRecovery || e.sysProxyFailure != "" || e.proxy != nil {
			t.Fatalf("后台恢复后状态未归零: restored=%v leaseRecFail=%v lease=%v rec=%v fail=%q proxy=%v",
				lease.Restored(), lease.RecoveryFailed(), e.sysProxy != nil, e.sysProxyRecovery, e.sysProxyFailure, e.proxy != nil)
		}
		if bridge.SystemPointsTo(port) {
			t.Fatalf("后台重试完成后模拟网卡仍指向端口 %d", port)
		}
	})

	// 场景 3：普通 XPC 通信中断（未收到 proxyRestored 通知）绝不能被误判为恢复成功。
	t.Run("abrupt-disconnect-without-restored-never-marks-restored", func(t *testing.T) {
		port := openSysProxy(t, "xlang-3")
		bridge.SetFaults(false, true, false, false)
		if _, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest}); !errors.Is(err, capture.ProxyRecovery) {
			t.Fatalf("期望返回 ProxyRecovery，实际 %v", err)
		}
		lease := e.sysProxy
		bridge.SimulateAbruptDisconnect()
		select {
		case <-lease.Done():
			e.onSysProxyDone()
		case <-time.After(3 * time.Second):
			t.Fatal("等待异常断链 EOF 超时")
		}
		if lease.Restored() {
			t.Fatal("普通通信中断被错误识别为 proxyRestored")
		}
		if !e.sysProxyRecovery || !e.sysProxyPendingRecover || e.sysProxyFailure != "proxy_recovery" || e.proxy == nil {
			t.Fatalf("未收到恢复成功通知时断链必须保留恢复失败状态与监听: rec=%v pending=%v fail=%q proxy=%v",
				e.sysProxyRecovery, e.sysProxyPendingRecover, e.sysProxyFailure, e.proxy != nil)
		}
		// 解除故障后通过真实 LV_PROXY_RECOVER 恢复并确认返回 restored。
		bridge.SetFaults(false, false, false, false)
		val, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatalf("解除故障后经 LV_PROXY_RECOVER 恢复失败: %v", err)
		}
		res, ok := val.(capture.ProxyRecoverResult)
		if !ok || res.Outcome != capture.ProxyRecoverRestored {
			t.Fatalf("权威恢复后应返回 restored，实际 %#v", val)
		}
		if e.hasPendingSysProxyRecovery() || e.proxy != nil || bridge.SystemPointsTo(port) {
			t.Fatalf("权威恢复后未彻底清理: pending=%v proxy=%v stillPoints=%v",
				e.hasPendingSysProxyRecovery(), e.proxy != nil, bridge.SystemPointsTo(port))
		}
	})

	// 场景 4：后台服务异常重启丢失内存恢复记录后，经真实 XPC LV_PROXY_RECOVER 准确区分残留/外部变更/无法确认/已清理/幂等。
	t.Run("service-restart-lost-record-distinguishes-actual-system-state", func(t *testing.T) {
		port := openSysProxy(t, "xlang-4")
		bridge.SetFaults(false, true, false, false)
		if _, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest}); !errors.Is(err, capture.ProxyRecovery) {
			t.Fatalf("期望进入待恢复状态，实际 %v", err)
		}
		lease := e.sysProxy
		// 模拟后台服务崩溃重启：清空内存记录，但模拟网卡仍残留指向 port。
		bridge.SetFaults(false, false, false, false)
		bridge.SimulateServiceRestart()
		select {
		case <-lease.Done():
			e.onSysProxyDone()
		case <-time.After(3 * time.Second):
			t.Fatal("等待服务重启断链超时")
		}
		if !e.sysProxyPendingRecover || !bridge.SystemPointsTo(port) {
			t.Fatalf("重启后前置条件不符合: pending=%v stillPoints=%v", e.sysProxyPendingRecover, bridge.SystemPointsTo(port))
		}

		// 4a: 代理仍残留 -> 绝不误报 restored，必须返回 residual + 端口，保留监听与恢复责任，且不擅自改写网卡配置。
		val, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatalf("无记录只读核查不应返回错误: %v", err)
		}
		res, ok := val.(capture.ProxyRecoverResult)
		if !ok || res.Outcome != capture.ProxyRecoverResidual || res.ResidualPort != port {
			t.Fatalf("重启丢记录但代理仍残留时必须返回 residual(%d)，绝不能误报 restored；实际 %#v", port, val)
		}
		if !bridge.SystemPointsTo(port) || e.proxy == nil || e.sysProxyPort != port || !e.sysProxyPendingRecover || !e.sysProxyRecovery || e.sysProxyFailure != "proxy_residual" {
			t.Fatalf("residual 后必须保留监听、端口与恢复责任: stillPoints=%v proxy=%v port=%d pending=%v rec=%v fail=%q",
				bridge.SystemPointsTo(port), e.proxy != nil, e.sysProxyPort, e.sysProxyPendingRecover, e.sysProxyRecovery, e.sysProxyFailure)
		}

		// 4b: 第三方改写为 PAC -> 返回 external，释放监听与状态且 PAC 配置完整保留。
		bridge.SetPAC()
		val, err = e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatalf("第三方 PAC 场景核查失败: %v", err)
		}
		res, ok = val.(capture.ProxyRecoverResult)
		if !ok || res.Outcome != capture.ProxyRecoverExternalChanged || !bridge.SystemHasPAC() || e.proxy != nil || e.sysProxyPort != 0 || e.hasPendingSysProxyRecovery() {
			t.Fatalf("第三方 PAC 应返回 external、保留 PAC 并释放监听与状态: got=%#v hasPAC=%v proxy=%v port=%d pending=%v",
				val, bridge.SystemHasPAC(), e.proxy != nil, e.sysProxyPort, e.hasPendingSysProxyRecovery())
		}

		// 4c: 无法读取系统配置 -> 返回 unconfirmed，必须保留恢复责任待进一步核查。
		bridge.SetFaults(false, false, false, true)
		e.sysProxyPendingRecover = true
		e.sysProxyRecovery = true
		e.sysProxyPort = port
		val, err = e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatalf("配置读取失败核查不应抛错: %v", err)
		}
		res, ok = val.(capture.ProxyRecoverResult)
		if !ok || res.Outcome != capture.ProxyRecoverUnconfirmed || !e.sysProxyPendingRecover || !e.sysProxyRecovery || e.sysProxyFailure != "proxy_unconfirmed" || e.sysProxyPort != port {
			t.Fatalf("无法读取配置时应返回 unconfirmed 并保留恢复责任与端口: got=%#v pending=%v rec=%v fail=%q port=%d",
				val, e.sysProxyPendingRecover, e.sysProxyRecovery, e.sysProxyFailure, e.sysProxyPort)
		}

		// 4d: 系统代理已清理干净 -> 返回 clean 并归零状态；再次重复执行幂等返回 clean。
		bridge.SetFaults(false, false, false, false)
		bridge.ClearSystemProxy()
		val, err = e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatalf("无记录已清理场景失败: %v", err)
		}
		res, ok = val.(capture.ProxyRecoverResult)
		if !ok || res.Outcome != capture.ProxyRecoverNoRecordClean || e.hasPendingSysProxyRecovery() || e.sysProxyPort != 0 {
			t.Fatalf("已清理场景应返回 clean 并清空状态: got=%#v pending=%v port=%d", val, e.hasPendingSysProxyRecovery(), e.sysProxyPort)
		}
		valRepeat, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatalf("重复恢复幂等检查失败: %v", err)
		}
		resRepeat, ok := valRepeat.(capture.ProxyRecoverResult)
		if !ok || resRepeat.Outcome != capture.ProxyRecoverNoRecordClean {
			t.Fatalf("重复关闭应幂等返回 clean，实际 %#v", valRepeat)
		}
	})

	// 场景 5（B01, B02, B03, B04, B05, B08, B09）：
	// 系统代理正常运行期间（此前无任何恢复失败），后台网络服务直接异常重启：
	// - 自动断链路径 onSysProxyDone() 绝不能丢弃 ProxyRecoverResult；
	// - 返回 residual / unconfirmed 时必须保留本地监听防断网、保留 sysProxyPort 与恢复责任，再次关闭绝不虚假返回 clean；
	// - 同时覆盖 LV_LOST 与 LV_PERMISSION 两种真实可达断链路径，以及 clean / external / restored 正常收尾与幂等性。
	t.Run("direct-restart-without-prior-failure-preserves-outcome-and-listener", func(t *testing.T) {
		bridge.SetFaults(false, false, false, false)
		bridge.SetLiveReadFail(false)
		bridge.SetLegacyMissingOutcome(false)
		bridge.ClearSystemProxy()

		// (5a) B01 + B02 + B04(LV_LOST) + B08：正常开启后无前置失败直接重启 -> LV_LOST -> LV_PROXY_RECOVER 返回 residual。
		port := openSysProxy(t, "direct-restart-residual")
		lease := e.sysProxy
		bridge.SimulateServiceRestart()
		select {
		case <-lease.Done():
			e.onSysProxyDone()
		case <-time.After(3 * time.Second):
			t.Fatal("等待后台直接重启断链 Done() 超时")
		}
		stRes := readState()
		if !bridge.SystemLivePointsTo(port) || !bridge.SystemCommittedPointsTo(port) {
			t.Fatalf("模拟网卡应仍指向残留端口 %d", port)
		}
		if e.proxy == nil || e.sysProxyPort != port || !e.sysProxyRecovery || !e.sysProxyPendingRecover || e.sysProxyFailure != "proxy_residual" {
			t.Fatalf("直接重启检出 residual 后必须保留监听、端口与恢复责任: proxy=%v port=%d(want %d) rec=%v pending=%v fail=%q",
				e.proxy != nil, e.sysProxyPort, port, e.sysProxyRecovery, e.sysProxyPendingRecover, e.sysProxyFailure)
		}
		if stRes["sysProxyRecovery"] != true || stRes["sysProxyFailure"] != "proxy_residual" || stRes["sysProxyResidualPort"] != int(port) || stRes["proxy"] == "" {
			t.Fatalf("状态广播未把 residual 与保留监听传递到界面: %#v", stRes)
		}
		// 网卡仍残留时再次关闭 -> 绝不能虚假返回 clean，必须继续返回 residual(port) 并保留监听！
		valAgain, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatalf("residual 状态下再次关闭核查不应返回错误: %v", err)
		}
		resAgain, ok := valAgain.(capture.ProxyRecoverResult)
		if !ok || resAgain.Outcome != capture.ProxyRecoverResidual || resAgain.ResidualPort != port || e.proxy == nil || e.sysProxyPort != port {
			t.Fatalf("代理仍残留时再次关闭绝不能返回 clean 或关监听: got=%#v proxy=%v port=%d", valAgain, e.proxy != nil, e.sysProxyPort)
		}
		// 模拟用户已手动清理系统代理后再次关闭 -> 返回 clean、清零状态并释放监听，再关一次真正幂等！
		bridge.ClearSystemProxy()
		valClean, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatalf("清理完成后再次关闭失败: %v", err)
		}
		resClean, ok := valClean.(capture.ProxyRecoverResult)
		if !ok || resClean.Outcome != capture.ProxyRecoverNoRecordClean || e.proxy != nil || e.sysProxyPort != 0 || e.hasPendingSysProxyRecovery() || e.sysProxyFailure != "" {
			t.Fatalf("清理完成后应返回 clean 并释放监听和状态: got=%#v proxy=%v port=%d pending=%v fail=%q",
				valClean, e.proxy != nil, e.sysProxyPort, e.hasPendingSysProxyRecovery(), e.sysProxyFailure)
		}
		valIdem, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatalf("幂等重复关闭失败: %v", err)
		}
		if resIdem, ok := valIdem.(capture.ProxyRecoverResult); !ok || resIdem.Outcome != capture.ProxyRecoverNoRecordClean {
			t.Fatalf("幂等重复关闭应返回 clean，实际 %#v", valIdem)
		}

		// (5b) B04(LV_PERMISSION)：后台重启清空内存，客户端在断链事件前抢先发 LV_PROXY_RESTORE 触发 LV_PERMISSION ->
		// 绝不能丢弃恢复责任或关闭监听，必须经 LV_PROXY_RECOVER 权威核查检出 residual！
		portPerm := openSysProxy(t, "direct-restart-perm")
		bridge.SimulateServiceRestartKeepPeer()
		valPerm, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatalf("LV_PERMISSION 路径经权威核查不应返回错误: %v", err)
		}
		if bridge.LastRestoreStatus() != 1 /* LV_PERMISSION */ {
			t.Fatalf("期望底层 LV_PROXY_RESTORE 真实触发 LV_PERMISSION(1)，实际 %d", bridge.LastRestoreStatus())
		}
		resPerm, ok := valPerm.(capture.ProxyRecoverResult)
		if !ok || resPerm.Outcome != capture.ProxyRecoverResidual || resPerm.ResidualPort != portPerm || e.proxy == nil || !e.sysProxyPendingRecover {
			t.Fatalf("LV_PERMISSION 路径必须保留恢复责任与监听并返回 residual(%d): got=%#v proxy=%v pending=%v",
				portPerm, valPerm, e.proxy != nil, e.sysProxyPendingRecover)
		}
		bridge.ClearSystemProxy()
		if _, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest}); err != nil {
			t.Fatal(err)
		}

		// (5c) B03：直接重启且无法读取配置（持久化与运行态均不可读）-> 返回 unconfirmed，保留本地监听防断网、保留端口与恢复责任！
		portUnc := openSysProxy(t, "direct-restart-unconfirmed")
		leaseUnc := e.sysProxy
		bridge.SetFaults(false, false, false, true)
		bridge.SetLiveReadFail(true)
		bridge.SimulateServiceRestart()
		select {
		case <-leaseUnc.Done():
			e.onSysProxyDone()
		case <-time.After(3 * time.Second):
			t.Fatal("等待 unconfirmed 断链超时")
		}
		if e.proxy == nil || e.sysProxyPort != portUnc || !e.sysProxyRecovery || !e.sysProxyPendingRecover || e.sysProxyFailure != "proxy_unconfirmed" {
			t.Fatalf("unconfirmed 必须保留监听、端口与恢复责任: proxy=%v port=%d(want %d) rec=%v pending=%v fail=%q",
				e.proxy != nil, e.sysProxyPort, portUnc, e.sysProxyRecovery, e.sysProxyPendingRecover, e.sysProxyFailure)
		}
		valUncAgain, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatal(err)
		}
		if resUnc, ok := valUncAgain.(capture.ProxyRecoverResult); !ok || resUnc.Outcome != capture.ProxyRecoverUnconfirmed || e.proxy == nil {
			t.Fatalf("仍无法读取配置时再次关闭绝不能误报 clean/restored 或关监听: got=%#v proxy=%v", valUncAgain, e.proxy != nil)
		}
		// 恢复可读并已清理 -> 最终确认 clean 并停监听。
		bridge.SetFaults(false, false, false, false)
		bridge.SetLiveReadFail(false)
		bridge.ClearSystemProxy()
		valUncClean, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatal(err)
		}
		if res, ok := valUncClean.(capture.ProxyRecoverResult); !ok || res.Outcome != capture.ProxyRecoverNoRecordClean || e.proxy != nil || e.sysProxyPort != 0 {
			t.Fatalf("配置恢复可读并已清理后应返回 clean 并关监听: got=%#v proxy=%v port=%d", valUncClean, e.proxy != nil, e.sysProxyPort)
		}

		// (5d) B05 + B09：直接重启后用户/第三方已设置 PAC -> 返回 external，PAC 完好保留，监听与状态释放；
		// 直接重启且系统代理确实已清理 -> 直接返回 clean 并释放监听；正常无重启关闭 -> 返回 restored 并释放监听。
		_ = openSysProxy(t, "direct-restart-pac")
		leasePAC := e.sysProxy
		bridge.SetPAC()
		bridge.SimulateServiceRestart()
		select {
		case <-leasePAC.Done():
			e.onSysProxyDone()
		case <-time.After(3 * time.Second):
			t.Fatal("等待 PAC 场景断链超时")
		}
		if e.sysProxyFailure != "proxy_changed" {
			t.Fatalf("已确认第三方接管，应说明设置变化而非组件故障: %q", e.sysProxyFailure)
		}
		if !bridge.SystemHasPAC() || e.proxy != nil || e.sysProxyPort != 0 || e.hasPendingSysProxyRecovery() {
			t.Fatalf("第三方 PAC 场景应保留 PAC 并释放监听与待恢复态: hasPAC=%v proxy=%v port=%d pending=%v",
				bridge.SystemHasPAC(), e.proxy != nil, e.sysProxyPort, e.hasPendingSysProxyRecovery())
		}
		bridge.ClearSystemProxy()

		_ = openSysProxy(t, "direct-restart-clean")
		leaseClean := e.sysProxy
		bridge.ClearSystemProxy()
		bridge.SimulateServiceRestart()
		select {
		case <-leaseClean.Done():
			e.onSysProxyDone()
		case <-time.After(3 * time.Second):
			t.Fatal("等待 clean 场景断链超时")
		}
		if e.sysProxyFailure != "proxy_interrupted" {
			t.Fatalf("已确认无残留的意外断链应可重试: %q", e.sysProxyFailure)
		}
		if e.proxy != nil || e.sysProxyPort != 0 || e.hasPendingSysProxyRecovery() {
			t.Fatalf("重启后已清理场景应释放监听与状态: proxy=%v port=%d pending=%v", e.proxy != nil, e.sysProxyPort, e.hasPendingSysProxyRecovery())
		}

		portNormal := openSysProxy(t, "normal-restore")
		if e.sysProxyFailure != "" {
			t.Fatalf("重新连接成功仍保留旧错误: %q", e.sysProxyFailure)
		}
		valNorm, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatal(err)
		}
		if res, ok := valNorm.(capture.ProxyRecoverResult); !ok || res.Outcome != capture.ProxyRecoverRestored || e.proxy != nil || e.sysProxyPort != 0 || bridge.SystemPointsTo(portNormal) {
			t.Fatalf("正常关闭应返回 restored 并彻底释放: got=%#v proxy=%v port=%d stillPoints=%v",
				valNorm, e.proxy != nil, e.sysProxyPort, bridge.SystemPointsTo(portNormal))
		}
	})

	// 场景 6（B06）：旧版服务回复 LV_OK 但缺少 outcome 字段 -> 绝不误报 restored，保留待恢复责任与监听。
	t.Run("legacy-ok-without-outcome-never-reports-restored", func(t *testing.T) {
		bridge.SetFaults(false, false, false, false)
		bridge.SetLiveReadFail(false)
		bridge.ClearSystemProxy()
		port := openSysProxy(t, "legacy-no-outcome")
		lease := e.sysProxy
		bridge.SetLegacyMissingOutcome(true)
		defer bridge.SetLegacyMissingOutcome(false)

		val, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatalf("旧版回复缺少 outcome 不应返回传输错误: %v", err)
		}
		if lease.Restored() || lease.Outcome() != capture.ProxyRecoverUnconfirmed {
			t.Fatalf("缺少 outcome 的 LV_OK 绝不能标记 restored: restored=%v outcome=%q", lease.Restored(), lease.Outcome())
		}
		res, ok := val.(capture.ProxyRecoverResult)
		if !ok || res.Outcome != capture.ProxyRecoverUnconfirmed {
			t.Fatalf("旧版缺 outcome 必须返回 unconfirmed，绝不能返回 restored；实际 %#v", val)
		}
		if e.proxy == nil || e.sysProxyPort != port || !e.sysProxyPendingRecover || !e.sysProxyRecovery || e.sysProxyFailure != "proxy_unconfirmed" {
			t.Fatalf("旧版缺 outcome 返回 unconfirmed 后必须保留监听与待恢复态: proxy=%v port=%d pending=%v rec=%v fail=%q",
				e.proxy != nil, e.sysProxyPort, e.sysProxyPendingRecover, e.sysProxyRecovery, e.sysProxyFailure)
		}
		// 恢复新版服务完整 outcome 后再次核查 -> 确认已清理干净并释放监听。
		bridge.SetLegacyMissingOutcome(false)
		valClean, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatal(err)
		}
		if res, ok := valClean.(capture.ProxyRecoverResult); !ok || res.Outcome != capture.ProxyRecoverNoRecordClean || e.proxy != nil || e.sysProxyPort != 0 {
			t.Fatalf("后续核查干净后应释放监听: got=%#v proxy=%v port=%d", valClean, e.proxy != nil, e.sysProxyPort)
		}
	})

	// 场景 7（B07）：恢复时 Commit 成功但 Apply 失败，紧接着后台服务重启丢失内存记录 ->
	// 持久化配置虽已清空但运行态（applied/SCDynamicStoreCopyProxies）仍指向旧端口 ->
	// 绝不能仅依据持久化配置返回 clean，必须检出 residual(port) 并保留监听！
	t.Run("commit-ok-apply-fail-then-restart-detects-live-residual", func(t *testing.T) {
		bridge.SetFaults(false, false, false, false)
		bridge.SetLiveReadFail(false)
		bridge.SetLegacyMissingOutcome(false)
		bridge.ClearSystemProxy()

		port := openSysProxy(t, "commit-ok-apply-fail")
		bridge.SetFaults(false, false, true, false) // 仅 Apply 失败
		if _, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest}); !errors.Is(err, capture.ProxyRecovery) {
			t.Fatalf("Apply 失败必须返回 ProxyRecovery，实际 %v", err)
		}
		// 确认此时持久化配置已清空，但运行态仍指着 port！
		if bridge.SystemCommittedPointsTo(port) || !bridge.SystemLivePointsTo(port) {
			t.Fatalf("前置条件不符：committed=%v(want false) live=%v(want true)",
				bridge.SystemCommittedPointsTo(port), bridge.SystemLivePointsTo(port))
		}
		// 服务重启丢失内存 applyPending 记录。
		lease := e.sysProxy
		bridge.SetFaults(false, false, false, false)
		bridge.SimulateServiceRestart()
		select {
		case <-lease.Done():
			e.onSysProxyDone()
		case <-time.After(3 * time.Second):
			t.Fatal("等待 Apply 失败后重启断链超时")
		}
		// 再次关闭触发真实跨语言 LV_PROXY_RECOVER：必须检出运行态 residual(port) 并保留本地监听！
		val, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatalf("Apply 失败重启后核查返回意外错误: %v", err)
		}
		res, ok := val.(capture.ProxyRecoverResult)
		if !ok || res.Outcome != capture.ProxyRecoverResidual || res.ResidualPort != port {
			t.Fatalf("持久化已空但运行态仍生效时绝不能报 clean，必须返回 residual(%d)；实际 %#v", port, val)
		}
		if e.proxy == nil || e.sysProxyPort != port || !e.sysProxyPendingRecover || e.sysProxyFailure != "proxy_residual" {
			t.Fatalf("运行态仍生效时必须保留本地监听与端口: proxy=%v port=%d pending=%v fail=%q",
				e.proxy != nil, e.sysProxyPort, e.sysProxyPendingRecover, e.sysProxyFailure)
		}
		// 若运行态也不可读（failLiveRead）且持久化为空 -> 返回 unconfirmed，绝不误报 clean。
		bridge.ClearSystemProxy()
		bridge.SetLiveReadFail(true)
		valLiveErr, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatal(err)
		}
		if res, ok := valLiveErr.(capture.ProxyRecoverResult); !ok || res.Outcome != capture.ProxyRecoverUnconfirmed || e.proxy == nil {
			t.Fatalf("运行态不可读时绝不能仅凭持久化为空返回 clean: got=%#v proxy=%v", valLiveErr, e.proxy != nil)
		}
		// 恢复运行态可读且持久化与运行态均空 -> 最终返回 clean 并释放监听。
		bridge.SetLiveReadFail(false)
		valFinal, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatal(err)
		}
		if res, ok := valFinal.(capture.ProxyRecoverResult); !ok || res.Outcome != capture.ProxyRecoverNoRecordClean || e.proxy != nil || e.sysProxyPort != 0 {
			t.Fatalf("持久化与运行态均确认清理后应返回 clean 并释放监听: got=%#v proxy=%v port=%d", valFinal, e.proxy != nil, e.sysProxyPort)
		}
	})
}

func allocateFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("分配临时空闲端口失败: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return port
}

func canDialLoopbackPort(port uint16) bool {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))), 250*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// 回归验证 T01（Go 引擎 + 真实匿名 XPC + 真实本地 TCP 监听层）：
// 当用户处于 proxy_residual 触发手动清理流程（先停保活监听以配合 ProxyGuard 死端口校验），
// 若清理未消除运行态残留、清理失败或复核返回 unconfirmed，引擎必须支持精确按原端口恢复本地监听，
// 绝不换绑随机新端口，且在原端口被其他进程占用时严格报错 forward.Unavailable。
func TestSysProxyManualCleanKeepaliveRecoveryMatrix(t *testing.T) {
	bridge := proxybridge.New()
	defer bridge.Close()

	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()

	e.requestSysProxy = bridge.OpenLease
	e.recoverSysProxy = bridge.Recover
	digest := strings.Repeat("c", 40)

	openOnDynamicPort := func(t *testing.T, ticket string) uint16 {
		t.Helper()
		e.doc.Preferences.Port = allocateFreeLoopbackPort(t)
		if _, err := e.handle(command{Op: "sysProxy", On: true, Ticket: ticket, Digest: digest}); err != deferred {
			t.Fatalf("开启系统代理期望 deferred，实际 %v", err)
		}
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(3 * time.Second):
			t.Fatal("等待开启系统代理回调超时")
		}
		if e.sysProxy == nil || e.proxy == nil || e.sysProxyPort < 1024 {
			t.Fatalf("系统代理开启异常: lease=%v proxy=%v port=%d", e.sysProxy != nil, e.proxy != nil, e.sysProxyPort)
		}
		if !canDialLoopbackPort(e.sysProxyPort) {
			t.Fatalf("开启后原监听端口 %d 不可建立 TCP 连接", e.sysProxyPort)
		}
		return e.sysProxyPort
	}

	// 场景 B（纯运行态残留）+ 精确原端口恢复 + 原端口被占拒绝换绑随机端口 + 清理后恢复干净。
	t.Run("live-only-residual-reopens-exact-port-and-never-switches-random-port", func(t *testing.T) {
		bridge.SetFaults(false, false, false, false)
		bridge.SetLiveReadFail(false)
		bridge.ClearSystemProxy()

		port := openOnDynamicPort(t, "t01-live-only")
		// 制造 Commit 成功、Apply 失败后后台服务重启丢失记录：持久化已空，仅运行态指向 port。
		bridge.SetFaults(false, false, true, false)
		if _, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest}); !errors.Is(err, capture.ProxyRecovery) {
			t.Fatalf("Apply 失败应返回 ProxyRecovery，实际 %v", err)
		}
		if bridge.SystemCommittedPointsTo(port) || !bridge.SystemLivePointsTo(port) {
			t.Fatalf("前置条件异常: committed=%v live=%v", bridge.SystemCommittedPointsTo(port), bridge.SystemLivePointsTo(port))
		}
		lease := e.sysProxy
		bridge.SetFaults(false, false, false, false)
		bridge.SimulateServiceRestart()
		select {
		case <-lease.Done():
			e.onSysProxyDone()
		case <-time.After(3 * time.Second):
			t.Fatal("等待重启断链超时")
		}
		// 通过 LV_PROXY_RECOVER 进入 proxy_residual，保留本地监听。
		val, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatal(err)
		}
		if res, ok := val.(capture.ProxyRecoverResult); !ok || res.Outcome != capture.ProxyRecoverResidual || res.ResidualPort != port {
			t.Fatalf("重启后应检出运行态 residual(%d)，实际 %#v", port, val)
		}
		if e.proxy == nil || !canDialLoopbackPort(port) {
			t.Fatalf("清理前应保留原端口 %d 监听", port)
		}

		// 模拟偏好端口已被改为其他端口（验证恢复监听时不会误用偏好端口或随机端口）。
		e.doc.Preferences.Port = allocateFreeLoopbackPort(t)

		// 1. 客户端在 proxy_residual 下先暂停原监听（配合 ProxyGuard 死端口校验）。
		if _, err := e.handle(command{Op: "proxy", On: false}); err != nil {
			t.Fatalf("proxy_residual 下暂停监听失败: %v", err)
		}
		if e.proxy != nil || canDialLoopbackPort(port) {
			t.Fatalf("暂停监听后原端口 %d 应处于拒绝连接状态", port)
		}

		// 2. 清理器在纯运行态残留场景下无持久化可改返回 off，随后权威复核仍检出 residual(port)。
		valRecheck, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatal(err)
		}
		if res, ok := valRecheck.(capture.ProxyRecoverResult); !ok || res.Outcome != capture.ProxyRecoverResidual || res.ResidualPort != port {
			t.Fatalf("复核仍应返回 residual(%d)，实际 %#v", port, valRecheck)
		}

		// 3. 错误指定与残留端口不符的端口必须被拒绝。
		wrongPort := allocateFreeLoopbackPort(t)
		if wrongPort == int(port) {
			wrongPort++
		}
		if _, err := e.handle(command{Op: "proxy", On: true, Port: wrongPort}); !errors.Is(err, store.Invalid) {
			t.Fatalf("待恢复期绑定非残留端口应返回 store.Invalid，实际 %v", err)
		}

		// 4. 若原端口恰好被第三方进程占用，必须如实返回 forward.Unavailable，绝不换绑随机端口！
		occupant, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
		if err != nil {
			t.Fatalf("模拟占用原端口 %d 失败: %v", port, err)
		}
		if _, err := e.handle(command{Op: "proxy", On: true, Port: int(port)}); !errors.Is(err, forward.Unavailable) || e.proxy != nil {
			_ = occupant.Close()
			t.Fatalf("原端口被占时必须返回 forward.Unavailable 且不得开启其他端口监听: err=%v proxy=%v", err, e.proxy != nil)
		}
		_ = occupant.Close()

		// 5. 释放占用后精确按原端口恢复监听，TCP 真实可连通且待恢复状态保持一致。
		gotPort, err := e.handle(command{Op: "proxy", On: true, Port: int(port)})
		if err != nil || gotPort != port || e.proxy == nil || !canDialLoopbackPort(port) {
			t.Fatalf("精确恢复原端口 %d 失败: got=%v err=%v proxy=%v dial=%v", port, gotPort, err, e.proxy != nil, canDialLoopbackPort(port))
		}
		if !e.sysProxyPendingRecover || !e.sysProxyRecovery || e.sysProxyPort != port || e.sysProxyFailure != "proxy_residual" {
			t.Fatalf("恢复监听后待恢复状态被破坏: pending=%v rec=%v port=%d fail=%q",
				e.sysProxyPendingRecover, e.sysProxyRecovery, e.sysProxyPort, e.sysProxyFailure)
		}

		// 6. 最终运行态清理完成后复核返回 clean，安全关闭监听并释放全部状态。
		bridge.ClearSystemProxy()
		valClean, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatal(err)
		}
		if res, ok := valClean.(capture.ProxyRecoverResult); !ok || res.Outcome != capture.ProxyRecoverNoRecordClean ||
			e.proxy != nil || e.sysProxyPort != 0 || e.hasPendingSysProxyRecovery() || canDialLoopbackPort(port) {
			t.Fatalf("清理完成后应返回 clean 并释放监听与状态: got=%#v proxy=%v port=%d pending=%v",
				valClean, e.proxy != nil, e.sysProxyPort, e.hasPendingSysProxyRecovery())
		}
	})

	// 场景 E：清理后复核返回 unconfirmed -> 允许精确恢复原端口监听保护不断网，并禁止再无条件停监听。
	t.Run("recheck-unconfirmed-restores-exact-port-and-guards-stop", func(t *testing.T) {
		bridge.SetFaults(false, false, false, false)
		bridge.SetLiveReadFail(false)
		bridge.ClearSystemProxy()

		port := openOnDynamicPort(t, "t01-unconfirmed")
		lease := e.sysProxy
		bridge.SimulateServiceRestart()
		select {
		case <-lease.Done():
			e.onSysProxyDone()
		case <-time.After(3 * time.Second):
			t.Fatal("等待重启断链超时")
		}
		if e.sysProxyFailure != "proxy_residual" || e.sysProxyPort != port || e.proxy == nil {
			t.Fatalf("直接重启后应处于 proxy_residual 且保留监听: fail=%q port=%d proxy=%v", e.sysProxyFailure, e.sysProxyPort, e.proxy != nil)
		}

		// 暂停保活监听以配合清理。
		if _, err := e.handle(command{Op: "proxy", On: false}); err != nil {
			t.Fatalf("暂停监听失败: %v", err)
		}
		// 复核阶段读取配置失败 -> 返回 unconfirmed。
		bridge.SetFaults(true, false, false, false)
		valUnc, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatal(err)
		}
		if res, ok := valUnc.(capture.ProxyRecoverResult); !ok || res.Outcome != capture.ProxyRecoverUnconfirmed {
			t.Fatalf("复核不可读时应返回 unconfirmed，实际 %#v", valUnc)
		}
		if e.sysProxyFailure != "proxy_unconfirmed" || e.sysProxyPort != port || !e.sysProxyPendingRecover {
			t.Fatalf("unconfirmed 应保留原端口与待恢复责任: fail=%q port=%d pending=%v", e.sysProxyFailure, e.sysProxyPort, e.sysProxyPendingRecover)
		}

		// 客户端精确恢复原端口监听防断网。
		gotPort, err := e.handle(command{Op: "proxy", On: true, Port: int(port)})
		if err != nil || gotPort != port || !canDialLoopbackPort(port) {
			t.Fatalf("unconfirmed 后精确恢复原端口 %d 失败: got=%v err=%v", port, gotPort, err)
		}
		// 处于 proxy_unconfirmed 时绝不允许直接关监听。
		if _, err := e.handle(command{Op: "proxy", On: false}); !errors.Is(err, vpn.Busy) {
			t.Fatalf("proxy_unconfirmed 时禁止绕过恢复直接停监听，期望 vpn.Busy 实际 %v", err)
		}

		// 恢复可读并清理干净 -> 最终返回 clean 并关闭监听。
		bridge.SetFaults(false, false, false, false)
		bridge.ClearSystemProxy()
		valDone, err := e.handle(command{Op: "sysProxy", On: false, Digest: digest})
		if err != nil {
			t.Fatal(err)
		}
		if res, ok := valDone.(capture.ProxyRecoverResult); !ok || res.Outcome != capture.ProxyRecoverNoRecordClean || e.proxy != nil || e.sysProxyPort != 0 {
			t.Fatalf("恢复干净后应释放监听与端口: got=%#v proxy=%v port=%d", valDone, e.proxy != nil, e.sysProxyPort)
		}
	})
}
