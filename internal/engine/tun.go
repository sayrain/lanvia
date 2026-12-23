package engine

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"time"

	"lanvia/internal/capture"
	"lanvia/internal/forward"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
)

// Opening a device requires an explicit user gesture and a verified helper service.
// Only return a state name after commit verification.
func (e *Engine) tunName() string {
	if e.session == nil || e.tunChanging && !e.tunRefreshing {
		return ""
	}
	select {
	case <-e.session.Done():
		return ""
	default:
		return e.session.Name()
	}
}
func (e *Engine) switchTUN(c command) error {
	if !c.On {
		e.stopTUN(nil)
		return nil
	}
	if e.session != nil {
		return nil
	}
	digest, digestErr := hex.DecodeString(c.Digest)
	if digestErr != nil || len(digest) != 20 {
		return capture.Permission
	}
	e.tunChanging = true
	e.tunFailure = ""
	if e.names == nil {
		e.names = capture.NewNames()
	}
	tag := command{Op: c.Op, Ticket: c.Ticket}
	request, hash := e.requestDevice, c.Digest
	go func() {
		d, err := request(hash)
		if err != nil {
			e.publish(func(e *Engine) { e.finishTUN(tag, err) })
			return
		}
		// No interface can outlive a cancelled parent, even if there is an
		// unprocessed completion in the queue when the IPC stream closes.
		taken := make(chan struct{})
		e.publish(func(e *Engine) {
			close(taken)
			s, err := capture.Prepare(d, e.router, e.names, processIdentity)
			if err != nil {
				e.finishTUN(tag, err)
				return
			}
			e.session = s
			next, err := e.compile(e.doc)
			if err != nil {
				e.finishTUN(tag, err)
				return
			}
			// 启用 TUN 时将新直连/代理连接绑定至物理接口；保留已通过物理接口建立的企业 VPN 活跃会话，实现 VPN 在线热切 TUN。
			e.router.ReplaceNetwork(next)
			e.book.DropIf(func(entry observe.Entry) bool { return entry.Exit != policy.Enterprise })
			go func() {
				err := s.Commit()
				e.publish(func(e *Engine) { e.finishTUN(tag, err) })
			}()
		})
		select {
		case <-taken:
		case <-e.ctx.Done():
			select {
			case <-taken:
			default:
				d.Close()
			}
		}
	}()
	return deferred
}
func (e *Engine) finishTUN(tag command, err error) {
	e.tunChanging = false
	if err == nil && e.tunName() == "" {
		err = capture.Lost
	}
	if err == nil {
		select {
		case <-e.session.UplinkLost():
			err = capture.Uplink
		default:
		}
	}
	if err != nil {
		e.stopTUN(err)
	} else {
		e.book.Log("system", "info", "tun_on")
	}
	e.reply(tag, err, nil)
}
func (e *Engine) stopTUN(reason error) {
	e.tunChanging = false
	e.tunRefreshing = false
	e.tunFailure = ""
	if reason != nil {
		e.tunFailure = safeError(reason)
		e.book.Log("system", "error", e.tunFailure)
		if e.session != nil {
			e.vpn.Disconnect()
		}
	}
	if e.session == nil {
		return
	}
	old := e.session
	e.session = nil
	old.Close()
	e.book.DropIf(func(entry observe.Entry) bool { return entry.Ingress == "tun" })
	plan := *e.router.Plan()
	plan.Network.Dial = e.network.Dial
	plan.Network.Lookup = e.network.Lookup
	plan.Network.ExchangeDNS = e.network.ExchangeDNS
	plan.Network.RootCAs = e.network.RootCAs
	plan.Expand = nil
	e.router.ReplaceNetwork(&plan)
	if reason == nil {
		e.book.Log("system", "info", "tun_off")
	}
	// 关窗后台停采时补发一次流量快照，确保前端 active 连接数即时归零、不阻塞后续自动更新。
	e.traffic()
}

func proxyErrorCode(err error) string {
	switch capture.FailureCode(err) {
	case "tun_identity":
		return "tun_identity"
	case "tun_service_down":
		return "tun_service_down"
	case "tun_outdated":
		return "tun_outdated"
	case "tun_no_path":
		return "proxy_inactive"
	case "proxy_recovery":
		return "proxy_recovery"
	}
	switch {
	case errors.Is(err, capture.ProxyRecovery):
		return "proxy_recovery"
	case errors.Is(err, capture.Conflict):
		return "proxy_conflict"
	case errors.Is(err, capture.Permission):
		return "proxy_permission"
	default:
		return "proxy_failed"
	}
}

func (e *Engine) hasPendingSysProxyRecovery() bool {
	return e.sysProxyRecovery || e.sysProxyPendingRecover || (e.sysProxy == nil && len(e.staleSysProxies) > 0)
}

func (e *Engine) watchStaleSysProxy(stale capture.SystemProxyLease) {
	if stale == nil {
		return
	}
	go func() {
		select {
		case <-stale.Done():
			e.publish(func(e *Engine) {
				if !stale.Restored() {
					return
				}
				_ = stale.Close()
				e.staleSysProxies = slices.DeleteFunc(e.staleSysProxies, func(item capture.SystemProxyLease) bool {
					return item == stale
				})
				if e.sysProxy == nil && !e.sysProxyPendingRecover && len(e.staleSysProxies) == 0 {
					e.sysProxyRecovery = false
					if e.sysProxyFailure == "proxy_recovery" {
						e.sysProxyFailure = ""
					}
					if e.proxy != nil && !e.sysProxyChanging {
						e.proxy.Close()
						e.proxy = nil
						e.book.Log("core", "info", "stopped")
					}
					e.book.Log("system", "info", "proxy_off")
				}
			})
		case <-e.ctx.Done():
		}
	}()
}

// onSysProxyRecovery 处理后台服务被动释放失败推送的 proxyRecovery 事件：
// 保留本地监听与 XPC 连接，持续等待后台自动重试推送的 proxyRestored 或用户手动关闭重试。
func (e *Engine) onSysProxyRecovery() {
	if e.sysProxy == nil {
		return
	}
	e.sysProxyRecovery = true
	e.sysProxyFailure = "proxy_recovery"
	e.book.Log("system", "error", "proxy_recovery")
}

func keepListenerForOutcome(outcome capture.ProxyRecoverOutcome) bool {
	return outcome == capture.ProxyRecoverResidual || outcome == capture.ProxyRecoverUnconfirmed
}

// onSysProxyDone 处理活跃系统代理租约的终结信号（含后台自动恢复完成 proxyRestored、全冲突切网/第三方变更 proxyChanged 或通道中断）。
func (e *Engine) onSysProxyDone() {
	lease := e.sysProxy
	if lease == nil {
		return
	}
	if lease.Restored() {
		// 后台自动重试已确认将系统代理恢复干净：安全回收租约、清除恢复失败标记并停用无用本地监听。
		_ = lease.Close()
		e.sysProxy = nil
		e.sysProxyPendingRecover = false
		e.sysProxyRecovery = len(e.staleSysProxies) > 0
		if !e.sysProxyRecovery {
			e.sysProxyFailure = ""
			e.sysProxyPort = 0
			if e.proxy != nil && !e.sysProxyChanging {
				e.proxy.Close()
				e.proxy = nil
				e.book.Log("core", "info", "stopped")
				e.traffic()
			}
			e.book.Log("system", "info", "proxy_off")
		}
		return
	}
	if lease.RecoveryFailed() {
		// 未收到明确恢复完成通知而通道断开：保留待恢复状态、服务哈希与本地监听，供后续通过 LV_PROXY_RECOVER 权威确认。
		_ = lease.Close()
		e.sysProxy = nil
		e.sysProxyPendingRecover = true
		e.sysProxyRecovery = true
		e.sysProxyFailure = "proxy_recovery"
		e.book.Log("system", "error", "proxy_recovery")
		return
	}
	reason := "proxy_interrupted"
	if lease.Changed() {
		reason = "proxy_changed"
	}
	// 被动断链也必须完整消费 ProxyRecoverResult：当后台核查返回 residual 或 unconfirmed 时，
	// 绝不能丢弃恢复责任、清零端口或关闭仍被系统使用的本地监听。
	if res, err := e.stopSysProxy(reason); err == nil && !keepListenerForOutcome(res.Outcome) {
		e.sysProxyPort = 0
		if e.proxy != nil {
			e.proxy.Close()
			e.proxy = nil
			e.book.Log("core", "info", "stopped")
			e.traffic()
		}
	}
}

// switchSysProxy 经已批准的 lanvia-network 服务免密接管系统代理，支持双网卡与切网自动迁移。
// 使用单调递增代次 sysProxyEpoch 严格消除异步启停竞态，并在恢复失败时保留恢复责任与本地监听防止断网。
func (e *Engine) switchSysProxy(c command) (any, error) {
	if !c.On {
		if c.Digest != "" {
			if decoded, derr := hex.DecodeString(c.Digest); derr == nil && len(decoded) == 20 {
				e.sysProxyDigest = c.Digest
			}
		}
		e.sysProxyEpoch++
		e.sysProxyChanging = false
		res, err := e.stopSysProxy("")
		if err != nil {
			// 恢复系统代理失败或未能确认恢复完成时绝不关闭本地监听端口，避免系统配置指向无人监听的死端口。
			return nil, err
		}
		if !keepListenerForOutcome(res.Outcome) {
			e.sysProxyPort = 0
			if e.proxy != nil {
				e.proxy.Close()
				e.proxy = nil
				e.book.Log("core", "info", "stopped")
				e.traffic()
			}
		}
		return res, nil
	}
	if e.sysProxy != nil {
		if e.sysProxyRecovery {
			return nil, capture.ProxyRecovery
		}
		return nil, nil
	}
	if e.sysProxyChanging {
		return nil, forward.Unavailable
	}
	digest, digestErr := hex.DecodeString(c.Digest)
	if digestErr != nil || len(digest) != 20 {
		return nil, capture.Permission
	}
	e.sysProxyDigest = c.Digest
	// 若存在未清完的过期旧租约或未确认恢复责任，开启前阻止叠写返回 ProxyRecovery。
	if len(e.staleSysProxies) > 0 {
		if err := e.drainStaleSysProxies(); err != nil {
			e.sysProxyRecovery = true
			e.sysProxyFailure = "proxy_recovery"
			return nil, err
		}
	}
	if e.sysProxyPendingRecover {
		return nil, capture.ProxyRecovery
	}
	openedListener := false
	if e.proxy == nil {
		s, err := forward.Listen(e.router, e.doc.Preferences.Port, processIdentity)
		if err != nil {
			e.book.Log("system", "error", "port")
			return nil, forward.Unavailable
		}
		e.proxy = s
		openedListener = true
		e.book.Log("core", "info", "listening")
	}
	ap, err := netip.ParseAddrPort(e.proxy.Addr())
	if err != nil || ap.Port() < 1024 {
		if openedListener {
			e.proxy.Close()
			e.proxy = nil
		}
		return nil, forward.Unavailable
	}
	e.sysProxyEpoch++
	epoch := e.sysProxyEpoch
	listener := e.proxy
	e.sysProxyPort = ap.Port()
	e.sysProxyChanging = true
	e.sysProxyFailure = ""
	tag := command{Op: c.Op, Ticket: c.Ticket}
	req, hash, port := e.requestSysProxy, c.Digest, ap.Port()
	go func() {
		lease, err := req(hash, port)
		taken := make(chan struct{})
		e.publish(func(e *Engine) {
			close(taken)
			// 代次已过期或监听已被停止/替换：绝不覆盖当前状态，并立即主动释放迟到租约；
			// 若释放迟到租约失败，必须保留旧租约在 staleSysProxies 供后续重试或后台自动恢复，且绝不污染新一代活跃租约。
			if epoch != e.sysProxyEpoch || e.proxy != listener || e.proxy == nil {
				if lease != nil {
					if cerr := lease.Close(); cerr != nil {
						e.staleSysProxies = append(e.staleSysProxies, lease)
						e.watchStaleSysProxy(lease)
						if e.sysProxy == nil {
							e.sysProxyRecovery = true
							e.sysProxyFailure = "proxy_recovery"
							e.book.Log("system", "error", "proxy_recovery")
						}
					}
				} else if errors.Is(err, capture.ProxyRecovery) {
					e.sysProxyPendingRecover = true
					if e.sysProxy == nil {
						e.sysProxyRecovery = true
						e.sysProxyFailure = "proxy_recovery"
						e.book.Log("system", "error", "proxy_recovery")
					}
				}
				e.reply(tag, errors.New("proxy_cancelled"), nil)
				return
			}
			e.sysProxyChanging = false
			if err != nil {
				code := proxyErrorCode(err)
				if code == "proxy_recovery" {
					// 后台服务首次开启/回滚系统代理失败：无租约对象但后台留有待恢复记录，
					// 保留本地监听、服务哈希与 sysProxyPendingRecover，下次关闭须经 LV_PROXY_RECOVER 权威确认。
					e.sysProxyPendingRecover = true
					e.sysProxyRecovery = true
					e.sysProxyFailure = code
					e.book.Log("system", "error", code)
					e.status()
					e.reply(tag, errors.New(code), nil)
					return
				}
				// 启动阶段服务身份/离线/旧版本失败由客户端自动降级到独立 ProxyGuard，不写入持久错误状态污染 UI。
				if code != "tun_identity" && code != "tun_service_down" && code != "tun_outdated" && code != "proxy_failed" {
					e.sysProxyFailure = code
				}
				e.book.Log("system", "error", code)
				if openedListener && e.proxy != nil {
					e.proxy.Close()
					e.proxy = nil
					e.book.Log("core", "info", "stopped")
				}
				e.sysProxyPort = 0
				// 先广播最新空端口状态再发送错误响应，避免前端在降级路径里读取到已关闭的过期监听地址。
				e.status()
				e.reply(tag, errors.New(code), nil)
				return
			}
			e.sysProxy = lease
			e.sysProxyPendingRecover = false
			e.sysProxyRecovery = false
			e.book.Log("system", "info", "proxy_on")
			e.reply(tag, nil, int(port))
		})
		select {
		case <-taken:
		case <-e.ctx.Done():
			select {
			case <-taken:
			default:
				if lease != nil {
					_ = lease.Close()
				}
			}
		}
	}()
	return nil, deferred
}

func (e *Engine) drainStaleSysProxies() error {
	if len(e.staleSysProxies) == 0 {
		return nil
	}
	var remaining []capture.SystemProxyLease
	var firstErr error
	for _, stale := range e.staleSysProxies {
		if stale.Restored() {
			_ = stale.Close()
			continue
		}
		if err := stale.Close(); err != nil {
			if errors.Is(err, capture.ProxyRecovery) {
				remaining = append(remaining, stale)
			} else if e.recoverSysProxy != nil && e.sysProxyDigest != "" {
				// 通道断链时权威查询后台状态，仅确认干净才丢弃，否则保留待恢复责任。
				res, rerr := e.recoverSysProxy(e.sysProxyDigest, e.sysProxyPort)
				if rerr != nil {
					e.sysProxyPendingRecover = true
					if firstErr == nil {
						firstErr = rerr
					}
					continue
				}
				if res.Outcome == capture.ProxyRecoverResidual || res.Outcome == capture.ProxyRecoverUnconfirmed {
					e.sysProxyPendingRecover = true
					if firstErr == nil {
						firstErr = capture.ProxyRecovery
					}
				}
				continue
			} else {
				remaining = append(remaining, stale)
			}
			if firstErr == nil {
				firstErr = err
			}
		} else if keepListenerForOutcome(stale.Outcome()) {
			e.sysProxyPendingRecover = true
			if firstErr == nil {
				firstErr = capture.ProxyRecovery
			}
		}
	}
	e.staleSysProxies = remaining
	if len(remaining) > 0 && firstErr == nil {
		return capture.ProxyRecovery
	}
	return firstErr
}

func (e *Engine) stopSysProxy(reason string) (capture.ProxyRecoverResult, error) {
	e.sysProxyChanging = false
	hadLease := e.sysProxy != nil || len(e.staleSysProxies) > 0
	anyRestored := false
	anyExternal := false
	anyClean := false
	var unresolved capture.ProxyRecoverResult
	// 1. 先处理当前活跃租约。
	if e.sysProxy != nil {
		lease := e.sysProxy
		if err := lease.Close(); err != nil {
			if errors.Is(err, capture.ProxyRecovery) {
				// 保留 e.sysProxy 供后续安全重试与接收后台 proxyRestored，绝不清除租约或关闭本地监听。
				e.sysProxyRecovery = true
				e.sysProxyFailure = "proxy_recovery"
				e.book.Log("system", "error", "proxy_recovery")
				return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}, capture.ProxyRecovery
			}
			// 无论断链表现为 LV_LOST 还是服务重启后重连触发的 LV_PERMISSION，都绝不能直接放弃恢复责任，
			// 必须标记 sysProxyPendingRecover 并进入下方 LV_PROXY_RECOVER 权威核查。
			e.sysProxy = nil
			e.sysProxyPendingRecover = true
			e.sysProxyRecovery = true
		} else {
			out := lease.Outcome()
			e.sysProxy = nil
			switch out {
			case capture.ProxyRecoverRestored:
				anyRestored = true
			case capture.ProxyRecoverExternalChanged:
				anyExternal = true
			case capture.ProxyRecoverNoRecordClean:
				anyClean = true
			case capture.ProxyRecoverResidual:
				unresolved = capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverResidual, ResidualPort: e.sysProxyPort}
			default:
				unresolved = capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}
			}
		}
	}

	// 2. 清理所有迟到/遗留的待恢复旧租约。
	if err := e.drainStaleSysProxies(); err != nil {
		e.sysProxyRecovery = true
		code := proxyErrorCode(err)
		e.sysProxyFailure = code
		e.book.Log("system", "error", code)
		if errors.Is(err, capture.ProxyRecovery) {
			return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}, capture.ProxyRecovery
		}
		return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}, errors.New(code)
	}

	// 3. 若不存在可关闭的租约对象但仍有待恢复记录（如首次开启回滚失败、或旧通道断开/重启后核查），
	// 必须调用 LV_PROXY_RECOVER 向后台权威确认恢复结果，并区分恢复成功/无记录已清理/无记录仍残留/外部已修改/无法确认。
	result := capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverNoRecordClean}
	if e.sysProxyPendingRecover || (!hadLease && e.sysProxyRecovery) {
		if e.recoverSysProxy == nil || e.sysProxyDigest == "" {
			e.sysProxyPendingRecover = true
			e.sysProxyRecovery = true
			e.sysProxyFailure = "proxy_recovery"
			return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}, capture.ProxyRecovery
		}
		res, err := e.recoverSysProxy(e.sysProxyDigest, e.sysProxyPort)
		if err != nil {
			// 若旧版后台服务不支持 LV_PROXY_RECOVER 或签名不匹配，改为只读检查当前系统运行态代理以安全脱困，避免永久锁死恢复态与自动升级。
			if (errors.Is(err, capture.Unsupported) || capture.FailureCode(err) == "tun_outdated" || capture.FailureCode(err) == "tun_identity") && e.inspectLiveProxy != nil {
				res = e.inspectLiveProxy(e.sysProxyPort)
				err = nil
			}
		}
		if err != nil {
			e.sysProxyPendingRecover = true
			e.sysProxyRecovery = true
			code := proxyErrorCode(err)
			e.sysProxyFailure = code
			e.book.Log("system", "error", code)
			if errors.Is(err, capture.ProxyRecovery) {
				return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}, capture.ProxyRecovery
			}
			return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}, errors.New(code)
		}
		if res.Outcome == capture.ProxyRecoverResidual {
			if res.ResidualPort >= 1024 {
				e.sysProxyPort = res.ResidualPort
			} else if e.sysProxyPort >= 1024 {
				res.ResidualPort = e.sysProxyPort
			}
			e.sysProxyPendingRecover = true
			e.sysProxyRecovery = true
			e.sysProxyFailure = "proxy_residual"
			e.book.Log("system", "error", "proxy_residual")
			return res, nil
		}
		if res.Outcome == capture.ProxyRecoverUnconfirmed {
			e.sysProxyPendingRecover = true
			e.sysProxyRecovery = true
			e.sysProxyFailure = "proxy_unconfirmed"
			e.book.Log("system", "error", "proxy_unconfirmed")
			return res, nil
		}
		e.sysProxyPendingRecover = false
		e.sysProxyRecovery = false
		result = res
	} else if unresolved.Outcome != "" {
		// 租约恢复返回了 LV_OK 但结果是 residual 或 unconfirmed（含旧版服务缺少 outcome 字段）：
		// 绝不伪造为 restored，保留待恢复状态、端口与本地监听待进一步核查或清理。
		e.sysProxyPendingRecover = true
		e.sysProxyRecovery = true
		if unresolved.Outcome == capture.ProxyRecoverResidual {
			e.sysProxyFailure = "proxy_residual"
		} else {
			e.sysProxyFailure = "proxy_unconfirmed"
		}
		e.book.Log("system", "error", e.sysProxyFailure)
		return unresolved, nil
	} else if hadLease {
		// 全部活跃及遗留租约均已返回明确的终结结果（restored / external / clean）。
		e.sysProxyPendingRecover = false
		e.sysProxyRecovery = false
		if anyRestored {
			result = capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverRestored}
		} else if anyExternal {
			result = capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverExternalChanged}
		} else if anyClean {
			result = capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverNoRecordClean}
		}
	}

	// 只有确认不再占用系统代理后，才报告中断。恢复失败和残留有各自的处理入口。
	if reason != "" && result.Outcome == capture.ProxyRecoverExternalChanged {
		reason = "proxy_changed"
	}
	e.sysProxyFailure = reason
	if reason == "" {
		e.book.Log("system", "info", "proxy_off")
	} else {
		e.book.Log("system", "error", reason)
	}
	return result, nil
}

type refreshCause uint8

const (
	networkChange refreshCause = iota
	afterWake
	unreachable
)

// Route errors can reach the Go socket before the corresponding path
// notification. Read the authenticated snapshot once, without probing any
// address. If no new path was found the existing fail-closed behavior applies.
func (e *Engine) uplinkLost() {
	if e.session == nil || e.session.Changes() == nil {
		e.stopTUN(capture.Uplink)
		return
	}
	e.refreshTUN(unreachable)
}

// A network change never registers or authorizes a service. The existing
// privileged connection can only report its current physical path. Recheck
// the actual routes and the current VPN grants before publishing the path.
func (e *Engine) refreshTUN(cause refreshCause) {
	s := e.session
	if s == nil || e.tunChanging {
		return
	}
	e.tunChanging = true
	e.tunRefreshing = true
	if cause != afterWake {
		e.book.Drop("")
	}
	e.book.Log("system", "info", "tun_rechecking")
	go func() {
		ctx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
		defer cancel()
		p, err := s.ReadPath(ctx)
		e.publish(func(e *Engine) {
			if s != e.session || !e.tunRefreshing {
				return
			}
			e.tunChanging = false
			e.tunRefreshing = false
			same := err == nil && s.SamePath(p)
			if cause == unreachable && same {
				err = capture.Uplink
			}
			preserve := cause == afterWake && same
			if cause == afterWake && !preserve {
				e.book.Drop("")
			}
			if err == nil {
				state, link := e.vpn.Snapshot()
				enforce := link != nil || state.Phase == "connecting" || state.Phase == "otp"
				grants := state.Grants
				if link == nil && state.Phase == "connecting" && len(e.gateway.Grants) > 0 {
					grants = e.gateway.Grants
				}
				err = s.ApplyPath(p, e.router.Plan().Table.CaptureRanges(enforce, grants))
			}
			if err != nil {
				e.stopTUN(err)
				return
			}
			plan := *e.router.Plan()
			plan.Network = s.Network()
			plan.Network.Restricted = e.router.Plan().Network.Restricted
			if preserve {
				e.router.Update(&plan)
			} else {
				e.router.ReplaceNetwork(&plan)
			}
			e.book.Log("system", "info", "tun_refreshed")
		})
	}()
}
