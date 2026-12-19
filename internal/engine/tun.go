package engine

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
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
	var ticket []byte
	if c.Authorization != "" {
		var err error
		ticket, err = base64.StdEncoding.DecodeString(c.Authorization)
		if err != nil || len(ticket) != 32 {
			clear(ticket)
			return capture.Permission
		}
	}
	digest, digestErr := hex.DecodeString(c.Digest)
	if digestErr != nil || len(digest) != 20 {
		clear(ticket)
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
		d, err := request(hash, ticket)
		clear(ticket)
		if err != nil {
			e.publish(func(e *Engine) { e.finishTUN(tag, err) })
			return
		}
		// No interface can outlive a cancelled parent, even if there is an
		// unprocessed completion in the queue when the IPC stream closes.
		taken := make(chan struct{})
		e.publish(func(e *Engine) {
			close(taken)
			s, err := capture.Prepare(d, e.router, e.names, processName)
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
	plan.Expand = nil
	e.router.ReplaceNetwork(&plan)
	if reason == nil {
		e.book.Log("system", "info", "tun_off")
	}
}

func proxyErrorCode(err error) string {
	switch capture.FailureCode(err) {
	case "tun_identity":
		return "tun_identity"
	case "tun_service_down":
		return "tun_service_down"
	case "tun_no_path":
		return "proxy_inactive"
	}
	switch {
	case errors.Is(err, capture.Conflict):
		return "proxy_conflict"
	case errors.Is(err, capture.Permission):
		return "proxy_permission"
	default:
		return "proxy_failed"
	}
}

// switchSysProxy 经已批准的 lanvia-network 服务免密接管系统代理，支持双网卡与切网自动迁移。
func (e *Engine) switchSysProxy(c command) error {
	if !c.On {
		e.stopSysProxy("")
		if e.proxy != nil {
			e.proxy.Close()
			e.proxy = nil
			e.book.Log("core", "info", "stopped")
		}
		return nil
	}
	if e.sysProxy != nil {
		return nil
	}
	if e.sysProxyChanging {
		return forward.Unavailable
	}
	digest, digestErr := hex.DecodeString(c.Digest)
	if digestErr != nil || len(digest) != 20 {
		return capture.Permission
	}
	openedListener := false
	if e.proxy == nil {
		s, err := forward.Listen(e.router, e.doc.Preferences.Port, processName)
		if err != nil {
			e.book.Log("system", "error", "port")
			return forward.Unavailable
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
		return forward.Unavailable
	}
	e.sysProxyChanging = true
	e.sysProxyFailure = ""
	tag := command{Op: c.Op, Ticket: c.Ticket}
	req, hash, port := e.requestSysProxy, c.Digest, ap.Port()
	go func() {
		lease, err := req(hash, port)
		taken := make(chan struct{})
		e.publish(func(e *Engine) {
			close(taken)
			e.sysProxyChanging = false
			if err != nil {
				code := proxyErrorCode(err)
				// 启动阶段服务身份/离线失败由客户端自动降级到独立 ProxyGuard，不写入持久错误状态污染 UI。
				if code != "tun_identity" && code != "tun_service_down" && code != "proxy_failed" {
					e.sysProxyFailure = code
				}
				e.book.Log("system", "error", code)
				if openedListener && e.proxy != nil {
					e.proxy.Close()
					e.proxy = nil
					e.book.Log("core", "info", "stopped")
				}
				e.reply(tag, errors.New(code), nil)
				return
			}
			e.sysProxy = lease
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
					lease.Close()
				}
			}
		}
	}()
	return deferred
}

func (e *Engine) stopSysProxy(reason string) {
	e.sysProxyChanging = false
	e.sysProxyFailure = reason
	if reason != "" {
		e.book.Log("system", "error", reason)
	}
	if e.sysProxy == nil {
		return
	}
	old := e.sysProxy
	e.sysProxy = nil
	old.Close()
	if reason == "" {
		e.book.Log("system", "info", "proxy_off")
	}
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
				err = s.ApplyPath(p, e.router.Plan().Table.CaptureRanges(enforce, state.Grants))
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
