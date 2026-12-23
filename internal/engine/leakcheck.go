package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"lanvia/internal/catalog"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

type traceEndpoint struct {
	addr       string // host:port 或 [ipv6]:port
	serverName string // TLS SNI / 证书校验主机名
	hostHeader string // HTTP Host 头
	path       string // 例如 /cdn-cgi/trace
}

type leakCheckConfig struct {
	traceEndpoints   []traceEndpoint
	traceV6Endpoints []traceEndpoint
	dnsProxyTCP      []dnsQueryTarget
	dnsProxyDoH      []dohQueryTarget
	dnsDirectServer  string // 非空时覆盖物理网卡 DNS（供离线测试注入）
	dnsDirectTarget  dnsQueryTarget
	stunEndpoints    []string
	insecureTLS      bool // 仅测试回环自签证书使用，生产强制为 false
	timeout          time.Duration
}

type dnsQueryTarget struct {
	server string
	name   string
	class  dnsmessage.Class
}

type dohQueryTarget struct {
	addr       string
	serverName string
	hostHeader string
	path       string
	name       string
	class      dnsmessage.Class
}

func defaultLeakCheckConfig() leakCheckConfig {
	return leakCheckConfig{
		traceEndpoints: []traceEndpoint{
			{addr: "1.1.1.1:443", serverName: "1.1.1.1", hostHeader: "1.1.1.1", path: "/cdn-cgi/trace"},
			{addr: "cloudflare.com:443", serverName: "cloudflare.com", hostHeader: "cloudflare.com", path: "/cdn-cgi/trace"},
		},
		traceV6Endpoints: []traceEndpoint{
			{addr: "[2606:4700:4700::1111]:443", serverName: "1.1.1.1", hostHeader: "1.1.1.1", path: "/cdn-cgi/trace"},
		},
		dnsProxyTCP: []dnsQueryTarget{
			{server: "8.8.8.8:53", name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET},
			{server: "1.1.1.1:53", name: "whoami.cloudflare.", class: dnsmessage.ClassCHAOS},
		},
		dnsProxyDoH: []dohQueryTarget{
			{addr: "8.8.8.8:443", serverName: "dns.google", hostHeader: "dns.google", path: "/dns-query", name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET},
			{addr: "1.1.1.1:443", serverName: "1.1.1.1", hostHeader: "1.1.1.1", path: "/dns-query", name: "whoami.cloudflare.", class: dnsmessage.ClassCHAOS},
		},
		dnsDirectTarget: dnsQueryTarget{
			name:  "o-o.myaddr.l.google.com.",
			class: dnsmessage.ClassINET,
		},
		stunEndpoints: []string{
			"stun.cloudflare.com:3478",
			"stun.l.google.com:19302",
		},
		timeout: 6 * time.Second,
	}
}

type traceResult struct {
	ip        string
	loc       string
	colo      string
	latencyMS int
	err       error
}

type leakSnapshot struct {
	mode         string
	routeOutcome string // "proxy" / "direct" / "reject" / "vpn" / "unavailable"
	nodeID       string
	nodeName     string
	node         catalog.Node
	hasNode      bool
	remote       bool
	tun          bool
	systemProxy  bool
	proxyIPv6    bool
	localDNS     []string
	netw         catalog.Network
	cfg          leakCheckConfig
}

// Use the same example and installed routing decision as the overview, including
// enterprise overrides in direct mode. A separate connection can fail over.
func (e *Engine) preferredExit() string {
	d := policy.Destination{Host: internationalExample, Port: 443, Network: "tcp"}
	candidates, _ := e.router.Plan().Index.Inspect(e.router.Decide(d).Target, d.Network)
	if len(candidates) == 0 {
		return ""
	}
	return candidates[0]
}

// runLeakCheck 仅在用户主动触发时执行一次真实协议级节点出口 IP、DNS、IPv6 与 WebRTC STUN 检测，
// 零后台定时轮询、不附带任何账号或订阅信息，并严格按照真实转发候选首位决定检测路径，绝不跳过 DIRECT 或 REJECT。
func (e *Engine) runLeakCheck(c command) error {
	if e.leakChecking {
		return vpn.Busy
	}
	plan := e.router.Plan()
	netw := plan.Network
	if e.session != nil {
		netw = e.session.ProbeNetwork()
		netw.Restricted = plan.Network.Restricted
	}
	netw.Self = e.router.IsListener
	snap := leakSnapshot{
		mode:        e.doc.Policy.Mode,
		tun:         e.session != nil,
		systemProxy: e.sysProxy != nil || (c.On && e.proxy != nil),
		proxyIPv6:   e.doc.Preferences.ProxyIPv6,
		localDNS:    append([]string(nil), e.localDNS.Servers...),
		netw:        netw,
		cfg:         defaultLeakCheckConfig(),
	}
	if e.leakConfig != nil {
		snap.cfg = *e.leakConfig
	}
	if snap.cfg.timeout <= 0 {
		snap.cfg.timeout = 6 * time.Second
	}
	switch first := e.preferredExit(); first {
	case policy.Direct:
		snap.routeOutcome = "direct"
	case policy.Block:
		snap.routeOutcome = "reject"
	case policy.Enterprise:
		snap.routeOutcome = "vpn"
	default:
		if n, ok := plan.Index.Nodes[first]; ok {
			snap.routeOutcome = "proxy"
			snap.nodeID = first
			snap.nodeName = n.Name
			snap.node = n
			snap.hasNode = true
			snap.remote = plan.Remote[n.Feed]
		} else {
			snap.routeOutcome = "unavailable"
		}
	}

	e.leakChecking = true
	tag := command{Op: c.Op, Ticket: c.Ticket}
	go func() {
		ctx, cancel := context.WithTimeout(e.ctx, snap.cfg.timeout)
		defer cancel()
		report := executeLeakCheck(ctx, snap)
		e.publish(func(e *Engine) {
			e.leakChecking = false
			e.reply(tag, nil, report)
		})
	}()
	return deferred
}

func resolveRouteOutcome(s leakSnapshot) string {
	if s.routeOutcome != "" {
		return s.routeOutcome
	}
	if s.mode == "direct" {
		return "direct"
	}
	if s.hasNode {
		return "proxy"
	}
	return "direct"
}

func executeLeakCheck(ctx context.Context, s leakSnapshot) event {
	start := time.Now()
	route := resolveRouteOutcome(s)
	s.routeOutcome = route
	directOnly := route == "direct"
	useProxy := route == "proxy" && s.hasNode

	var (
		proxyTrace  traceResult
		directTrace traceResult
		proxyV6     traceResult
		directV6    traceResult
		proxyDNSIP  string
		proxyDNSMtd string
		directDNSIP string
		proxyStun   string
		proxyStunOk bool
		directStun  string
	)

	// 策略阻断（REJECT）、企业 VPN 或无可用出口时，不通过代理发起探测，直接如实回报实际策略状态。
	if useProxy || directOnly {
		var wg sync.WaitGroup

		// 1. 代理侧 IPv4 出口 trace
		if useProxy {
			wg.Add(1)
			go func() {
				defer wg.Done()
				proxyTrace = probeTraceProxy(ctx, s.node, s.netw, s.remote, s.cfg.traceEndpoints, s.cfg.insecureTLS)
			}()
		}

		// 2. 本机物理网卡直连 IPv4 trace（直连出口或作为代理隔离对照基准，超时收敛至 3.5s 避免拖慢）
		wg.Add(1)
		go func() {
			defer wg.Done()
			dctx, cancel := context.WithTimeout(ctx, minDuration(3500*time.Millisecond, s.cfg.timeout))
			defer cancel()
			directTrace = probeTraceDirect(dctx, s.netw, s.cfg.traceEndpoints, s.cfg.insecureTLS)
		}()

		// 3. IPv6 探测：关闭代理 IPv6 时探测物理网卡直连 IPv6；开启代理 IPv6 时同时探测经代理 IPv6
		if len(s.cfg.traceV6Endpoints) > 0 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v6ctx, cancel := context.WithTimeout(ctx, minDuration(2500*time.Millisecond, s.cfg.timeout))
				defer cancel()
				directV6 = probeTraceDirect(v6ctx, s.netw, s.cfg.traceV6Endpoints, s.cfg.insecureTLS)
			}()
			if useProxy && s.proxyIPv6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					v6ctx, cancel := context.WithTimeout(ctx, minDuration(3500*time.Millisecond, s.cfg.timeout))
					defer cancel()
					proxyV6 = probeTraceProxy(v6ctx, s.node, s.netw, s.remote, s.cfg.traceV6Endpoints, s.cfg.insecureTLS)
				}()
			}
		}

		// 4. DNS 出口反射探测（代理侧 TCP53 -> DoH443 回退；直连侧物理 DNS 对照）
		if useProxy {
			wg.Add(1)
			go func() {
				defer wg.Done()
				proxyDNSIP, proxyDNSMtd = probeProxyDNS(ctx, s.node, s.netw, s.remote, s.cfg)
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			dctx, cancel := context.WithTimeout(ctx, minDuration(2500*time.Millisecond, s.cfg.timeout))
			defer cancel()
			directDNSIP = probeDirectDNS(dctx, s.netw, s.localDNS, s.cfg)
		}()

		// 5. WebRTC RFC 5389 STUN UDP 探测（代理侧 UDP + 物理直连 UDP）
		if useProxy && s.node.UDP {
			wg.Add(1)
			go func() {
				defer wg.Done()
				uctx, cancel := context.WithTimeout(ctx, minDuration(3500*time.Millisecond, s.cfg.timeout))
				defer cancel()
				ip, err := probeSTUNProxy(uctx, s.node, s.netw, s.remote, s.cfg.stunEndpoints)
				if err == nil && ip != "" {
					proxyStun = ip
					proxyStunOk = true
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			uctx, cancel := context.WithTimeout(ctx, minDuration(2500*time.Millisecond, s.cfg.timeout))
			defer cancel()
			if ip, err := probeSTUNDirect(uctx, s.netw, s.cfg.stunEndpoints); err == nil {
				directStun = ip
			}
		}()

		wg.Wait()
	}

	// 汇总四项判定结果
	ipSection := evaluateExitIP(s, route, proxyTrace, directTrace)
	dnsSection := evaluateDNS(s, route, proxyTrace, directTrace, proxyDNSIP, proxyDNSMtd, directDNSIP)
	ipv6Section := evaluateIPv6(s, route, proxyV6, directV6)
	webrtcSection := evaluateWebRTC(s, route, proxyTrace, directTrace, proxyStun, proxyStunOk, directStun)

	return event{
		"checkedAt":    time.Now().Unix(),
		"elapsedMs":    max(1, int(time.Since(start).Milliseconds())),
		"mode":         s.mode,
		"routeOutcome": route,
		"nodeID":       s.nodeID,
		"nodeName":     s.nodeName,
		"nodeUDP":      s.node.UDP,
		"tun":          s.tun,
		"systemProxy":  s.systemProxy,
		"proxyIPv6":    s.proxyIPv6,
		"directOnly":   directOnly,
		"exitIP":       ipSection,
		"dns":          dnsSection,
		"ipv6":         ipv6Section,
		"webrtc":       webrtcSection,
	}
}

// Enterprise routes are reported from the route decision only. No probe is
// sent, so none of the four metrics can infer a particular DNS or UDP path.
func companyProbeSkipped(out event) event {
	out["status"] = "configured"
	out["label"] = "企业 VPN"
	out["summary"] = "测试目标首选企业 VPN，未向公共诊断服务发送探测。"
	return out
}

func evaluateExitIP(s leakSnapshot, route string, proxy, direct traceResult) event {
	takeover := s.tun || s.systemProxy
	out := event{
		"proxyIP":   proxy.ip,
		"proxyLoc":  proxy.loc,
		"proxyColo": proxy.colo,
		"latencyMs": proxy.latencyMS,
		"directIP":  direct.ip,
		"directLoc": direct.loc,
	}
	switch route {
	case "reject":
		out["status"] = "blocked"
		out["label"] = "规则阻断"
		out["summary"] = "当前转发策略首选项为 REJECT，测试目标会被直接拒绝，不会经代理节点转发。"
		return out
	case "unavailable":
		out["status"] = "error"
		out["label"] = "无可用出口"
		out["summary"] = "当前模式或策略下没有可用代理出口，请检查订阅与全局出口选择。"
		return out
	case "vpn":
		return companyProbeSkipped(out)
	case "direct":
		if direct.ip != "" {
			out["status"] = "direct"
			out["label"] = "直连出口"
			out["summary"] = "测试目标首选直连，本次测得本机直连出口。连接失败时可能切换备用出口，实际连接请查看「网络活动」。"
		} else {
			out["status"] = "error"
			out["label"] = "检测失败"
			out["summary"] = "无法连接到出口探测服务，请检查当前物理网络连接。"
		}
		return out
	}

	switch {
	case proxy.ip == "":
		out["status"] = "error"
		out["label"] = "代理不可达"
		if direct.ip != "" {
			out["summary"] = "当前选中代理节点连接失败或超时，未获取到代理出口 IP（本机直连对照仅供对比，不代表代理出口）。"
		} else {
			out["summary"] = "当前选中代理节点连接失败或超时，建议切换节点或检查网络后重试。"
		}
	case direct.ip != "" && proxy.ip == direct.ip:
		out["status"] = "warning"
		out["label"] = "与直连相同"
		out["summary"] = "节点返回公网 IP 与本机直连 IP 一致，未能确认出口隔离，请核对节点与路由。"
	case takeover && direct.ip != "":
		out["status"] = "safe"
		out["label"] = "与直连不同"
		out["summary"] = "本次首选节点的出口 IP 与本机直连不同。其他连接可能使用不同出口，详情请查看「网络活动」。"
	case takeover && direct.ip == "":
		out["status"] = "unverified"
		out["label"] = "无直连对照"
		out["summary"] = "已获取节点出口 IP，但本机物理直连对照超时或不可达，暂无法比对确认与本机 IP 是否不同。"
	default:
		out["status"] = "ready"
		out["label"] = "节点可达 · 未接管"
		out["summary"] = "已实测选中节点出口 IP；开启系统代理或 TUN 后本机应用流量才会经此出口。"
	}
	return out
}

func evaluateDNS(s leakSnapshot, route string, proxy, direct traceResult, proxyDNSIP, method, directDNSIP string) event {
	out := event{
		"proxyDNS":  proxyDNSIP,
		"method":    method,
		"directDNS": directDNSIP,
		"localDNS":  s.localDNS,
	}
	switch route {
	case "reject":
		out["status"] = "blocked"
		out["label"] = "规则阻断"
		out["summary"] = "测试目标已被 REJECT 规则阻断，未发起代理出口 DNS 检测。"
		return out
	case "unavailable":
		out["status"] = "error"
		out["label"] = "无可用出口"
		out["summary"] = "当前没有可用代理出口，无法执行代理出口 DNS 检测。"
		return out
	case "vpn":
		return companyProbeSkipped(out)
	case "direct":
		out["status"] = "direct"
		out["label"] = "本地解析"
		out["summary"] = "测试目标首选直连，本次仅探测本机网络的 DNS。"
		return out
	}

	switch {
	case proxy.ip == "" && proxyDNSIP == "":
		out["status"] = "error"
		out["label"] = "检测失败"
		out["summary"] = "代理通道未连通，无法完成节点出口 DNS 检测。"
	case proxyDNSIP == "":
		out["status"] = "unverified"
		out["label"] = "DNS 未验证"
		if s.tun {
			out["summary"] = "已配置 TUN Fake-IP 隔离，但节点出口 DNS 反射超时或无响应，本次未能完成实测验证。"
		} else {
			out["summary"] = "节点出口 DNS 反射（TCP 53 / DoH）均无响应，本次未能验证出口解析器。"
		}
	case proxyDNSIP == directDNSIP:
		reportMatchingReflection(out, "DNS", proxy, direct)
	case s.tun && directDNSIP != "":
		out["status"] = "safe"
		out["label"] = "与直连不同"
		out["summary"] = "本次节点 DNS 与本机直连的反射地址不同。浏览器内置的加密 DNS 可能使用其他解析器。"
	case s.tun:
		out["status"] = "configured"
		out["label"] = "已配置 · 无对照"
		out["summary"] = "TUN Fake-IP 与节点出口 DNS 隧道均可用，但本地物理 DNS 反射未响应，未能完成双端对照。"
	case s.systemProxy:
		out["status"] = "partial"
		out["label"] = "仅代理应用"
		out["summary"] = "遵循系统代理的应用交由节点解析；绕过系统代理的应用或浏览器自带 DoH 仍可能直连本地 DNS，建议开启 TUN。"
	default:
		out["status"] = "ready"
		out["label"] = "未接管本机"
		out["summary"] = "所选节点出口 DNS 隧道可达；开启 TUN 后才能接管本机公网域名解析。"
	}
	return out
}

// Identical reflection addresses cannot prove isolation. They are suspicious
// only when independent HTTP observations actually distinguish the two exits.
func reportMatchingReflection(out event, kind string, proxy, direct traceResult) {
	if proxy.ip != "" && direct.ip != "" && proxy.ip != direct.ip {
		out["status"] = "leak"
		out["label"] = "疑似 " + kind + " 泄漏"
		out["summary"] = "节点与直连的公网 IP 有差异，但 " + kind + " 反射地址相同。请检查节点或路由设置。"
		return
	}
	out["status"] = "unverified"
	out["label"] = "无法确认"
	out["summary"] = "节点与直连的 " + kind + " 反射地址相同，本次无法确认出口是否隔离。"
}

func evaluateIPv6(s leakSnapshot, route string, proxyV6, directV6 traceResult) event {
	out := event{
		"proxyIPv6":  proxyV6.ip,
		"proxyLoc":   proxyV6.loc,
		"directIPv6": directV6.ip,
		"enabled":    s.proxyIPv6,
	}
	switch route {
	case "reject":
		out["status"] = "blocked"
		out["label"] = "规则阻断"
		out["summary"] = "测试目标已被 REJECT 规则阻断，未执行代理 IPv6 检测。"
		return out
	case "unavailable":
		out["status"] = "error"
		out["label"] = "无可用出口"
		out["summary"] = "当前没有可用代理出口，无法检测代理 IPv6 状态。"
		return out
	case "vpn":
		return companyProbeSkipped(out)
	case "direct":
		out["status"] = "direct"
		if directV6.ip != "" {
			out["label"] = "直连双栈"
			out["summary"] = "测试目标首选直连，本机可以直连公网 IPv6 测试端点。"
		} else {
			out["label"] = "IPv6 不可达"
			out["summary"] = "测试目标首选直连，本次未能直连公网 IPv6 测试端点。"
		}
		return out
	}

	switch {
	case s.proxyIPv6:
		if proxyV6.ip != "" {
			out["status"] = "enabled"
			out["label"] = "已启用双栈"
			out["summary"] = "设置已开启代理 IPv6，实测经节点可访问 IPv6（出口地址可能随节点 IPv6 池变化）。"
		} else {
			out["status"] = "unverified"
			out["label"] = "IPv6 未验证"
			out["summary"] = "已开启代理 IPv6，但经节点连接 IPv6 测试端点超时或失败，无法确认节点 IPv6 出口状态。"
		}
	case s.tun:
		out["status"] = "configured"
		out["label"] = "已配置锁 IPv4"
		if directV6.ip != "" {
			out["summary"] = "已配置 TUN 接管且默认关闭代理 IPv6（本机物理网卡存在公网 IPv6，代理公网规则已限制为 IPv4 出口）。"
		} else {
			out["summary"] = "已配置 TUN 接管并默认关闭代理 IPv6（物理直连 IPv6 未连通或网络无公网 IPv6）。"
		}
	case s.systemProxy && directV6.ip != "":
		out["status"] = "warning"
		out["label"] = "存在直连 IPv6"
		out["summary"] = "代理策略已锁定 IPv4，但本机物理网络实测存在公网 IPv6，绕过系统代理的 IPv6 流量可能直连，建议开启 TUN。"
	case s.systemProxy:
		out["status"] = "unverified"
		out["label"] = "直连 IPv6 未通"
		out["summary"] = "代理已配置锁定 IPv4；物理直连 IPv6 探测无响应或本机无公网 IPv6（未走系统代理的 IPv6 能力需开启 TUN 才可接管）。"
	default:
		out["status"] = "ready"
		out["label"] = "策略锁定 IPv4"
		if directV6.ip != "" {
			out["summary"] = "代理默认锁定 IPv4；本机存在公网 IPv6，建议开启 TUN 以接管全局 IPv6 路由。"
		} else {
			out["summary"] = "代理默认锁定 IPv4；当前尚未开启本机接管，物理直连 IPv6 未连通。"
		}
	}
	return out
}

func evaluateWebRTC(s leakSnapshot, route string, proxy, direct traceResult, proxyStun string, proxyStunOK bool, directStun string) event {
	out := event{
		"proxyStunIP":  proxyStun,
		"directStunIP": directStun,
		"nodeUDP":      s.node.UDP,
		"proxyUDPOK":   proxyStunOK,
	}
	switch route {
	case "reject":
		out["status"] = "blocked"
		out["label"] = "规则阻断"
		out["summary"] = "测试目标已被 REJECT 规则阻断，未执行代理 UDP STUN 检测。"
		return out
	case "unavailable":
		out["status"] = "error"
		out["label"] = "无可用出口"
		out["summary"] = "当前没有可用代理出口，无法检测节点 UDP STUN 能力。"
		return out
	case "vpn":
		return companyProbeSkipped(out)
	case "direct":
		out["status"] = "direct"
		out["label"] = "直连 UDP"
		out["summary"] = "测试目标首选直连，本次仅探测本机网络的 UDP STUN。"
		return out
	}

	switch {
	case s.tun:
		if proxyStunOK && proxyStun != "" {
			if proxyStun == directStun {
				reportMatchingReflection(out, "STUN", proxy, direct)
			} else if directStun != "" {
				out["status"] = "safe"
				out["label"] = "与直连不同"
				out["summary"] = "本次节点 STUN 与本机直连的反射地址不同。浏览器的 WebRTC 行为还取决于浏览器设置。"
			} else {
				out["status"] = "configured"
				out["label"] = "UDP 可达 · 无对照"
				out["summary"] = "TUN 已接管 UDP 且节点 STUN 返回代理 IP，但物理直连 STUN 无响应，未能完成双端对照。"
			}
		} else if !s.node.UDP {
			out["status"] = "configured"
			out["label"] = "已配置阻断回退"
			out["summary"] = "当前节点未开启 UDP；TUN 策略禁止 UDP 静默回退直连（仅为策略生效，未经过 STUN 实测；语音/视频需换支持 UDP 节点）。"
		} else {
			out["status"] = "unverified"
			out["label"] = "STUN 未验证"
			out["summary"] = "节点声明支持 UDP 但 STUN 探测无响应或超时，本次未能实测验证（TUN 策略不会将失败 UDP 回退直连）。"
		}
	case s.systemProxy:
		if directStun != "" {
			out["status"] = "warning"
			out["label"] = "存在泄漏风险"
			out["summary"] = "系统代理仅接管 HTTP/SOCKS，实测物理网卡可直接连通 STUN 暴露本机公网 IP；建议开启 TUN 接管或在浏览器中限制 WebRTC。"
		} else {
			out["status"] = "unverified"
			out["label"] = "不管 UDP · 未通"
			out["summary"] = "系统代理不接管浏览器 WebRTC UDP；当前物理直连 STUN 未响应，仍建议开启 TUN 从系统层防护。"
		}
	default:
		out["status"] = "ready"
		if proxyStunOK {
			out["label"] = "节点支持 UDP"
			out["summary"] = "实测所选节点 UDP/STUN 转发正常；开启 TUN 接管后才可在系统层防护浏览器 WebRTC 公网泄漏。"
		} else if !s.node.UDP {
			out["label"] = "节点未开 UDP"
			out["summary"] = "所选节点未启用 UDP；开启 TUN 后策略会阻止 UDP 滑落直连，但尚未开启本机接管。"
		} else {
			out["label"] = "UDP 未响应"
			out["summary"] = "所选节点声明支持 UDP 但 STUN 未响应；当前尚未开启本机接管。"
		}
	}
	return out
}

func probeTraceProxy(ctx context.Context, n catalog.Node, netw catalog.Network, remote bool, endpoints []traceEndpoint, insecure bool) traceResult {
	var lastErr error
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			return traceResult{err: ctx.Err()}
		}
		start := time.Now()
		c, err := n.Open(ctx, netw, remote, ep.addr)
		if err != nil {
			lastErr = err
			continue
		}
		res := fetchTraceOverConn(ctx, c, ep, start, insecure)
		c.Close()
		if res.err == nil && res.ip != "" {
			return res
		}
		lastErr = res.err
	}
	return traceResult{err: lastErr}
}

func probeTraceDirect(ctx context.Context, netw catalog.Network, endpoints []traceEndpoint, insecure bool) traceResult {
	var lastErr error
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			return traceResult{err: ctx.Err()}
		}
		start := time.Now()
		addr := resolveDirectAddr(ctx, netw, ep.addr)
		if addr == "" {
			lastErr = errors.New("resolve failed")
			continue
		}
		c, err := netw.Direct(ctx, "tcp", addr)
		if err != nil {
			lastErr = err
			continue
		}
		res := fetchTraceOverConn(ctx, c, ep, start, insecure)
		c.Close()
		if res.err == nil && res.ip != "" {
			return res
		}
		lastErr = res.err
	}
	return traceResult{err: lastErr}
}

func resolveDirectAddr(ctx context.Context, netw catalog.Network, endpoint string) string {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(ip.Unmap().String(), port)
	}
	ips, err := netw.Resolve(ctx, host)
	if err != nil || len(ips) == 0 {
		return ""
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() {
			return net.JoinHostPort(ip.String(), port)
		}
	}
	return net.JoinHostPort(ips[0].Unmap().String(), port)
}

func fetchTraceOverConn(ctx context.Context, raw net.Conn, ep traceEndpoint, start time.Time, insecure bool) traceResult {
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	} else {
		_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
	}
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName:         ep.serverName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return traceResult{err: err}
	}
	path := ep.path
	if path == "" {
		path = "/cdn-cgi/trace"
	}
	req := &http.Request{
		Method:     http.MethodGet,
		URL:        &url.URL{Path: path},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Host:       ep.hostHeader,
		Header: http.Header{
			"Connection": {"close"},
			"User-Agent": {"Lanvia"},
		},
	}
	if err := req.Write(tlsConn); err != nil {
		return traceResult{err: err}
	}
	br := bufio.NewReader(io.LimitReader(tlsConn, 16<<10))
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return traceResult{err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return traceResult{err: errors.New("trace status")}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	if err != nil {
		return traceResult{err: err}
	}
	ip, loc, colo := parseCloudflareTrace(string(body))
	if ip == "" {
		return traceResult{err: errors.New("empty ip")}
	}
	return traceResult{
		ip:        ip,
		loc:       loc,
		colo:      colo,
		latencyMS: max(1, int(time.Since(start).Milliseconds())),
	}
}

func parseCloudflareTrace(body string) (ip, loc, colo string) {
	for _, line := range strings.Split(body, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "ip":
			if parsed, err := netip.ParseAddr(v); err == nil {
				ip = parsed.Unmap().String()
			}
		case "loc":
			if len(v) == 2 {
				loc = strings.ToUpper(v)
			}
		case "colo":
			if len(v) <= 8 {
				colo = strings.ToUpper(v)
			}
		}
	}
	return ip, loc, colo
}

// probeProxyDNS 先尝试经代理 TCP 53 查 TXT 反射，受阻自动回退经代理 DoH 443。
func probeProxyDNS(ctx context.Context, n catalog.Node, netw catalog.Network, remote bool, cfg leakCheckConfig) (string, string) {
	for _, target := range cfg.dnsProxyTCP {
		if ctx.Err() != nil {
			return "", ""
		}
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ip, err := queryTXTViaProxyTCP(qctx, n, netw, remote, target)
		cancel()
		if err == nil && ip != "" {
			return ip, "tcp"
		}
	}
	for _, target := range cfg.dnsProxyDoH {
		if ctx.Err() != nil {
			return "", ""
		}
		qctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		ip, err := queryTXTViaProxyDoH(qctx, n, netw, remote, target, cfg.insecureTLS)
		cancel()
		if err == nil && ip != "" {
			return ip, "doh"
		}
	}
	return "", ""
}

func probeDirectDNS(ctx context.Context, netw catalog.Network, localDNS []string, cfg leakCheckConfig) string {
	wire, id, err := buildTXTQuery(cfg.dnsDirectTarget.name, cfg.dnsDirectTarget.class)
	if err != nil {
		return ""
	}
	// TUN 模式下优先走物理网络专用 ExchangeDNS（支持链路本地 IPv6 DNS 等非全局单播地址）。
	if cfg.dnsDirectServer == "" && netw.ExchangeDNS != nil {
		if resp, err := netw.ExchangeDNS(ctx, wire); err == nil && len(resp) > 0 {
			if ip := parseTXTIP(resp, id); ip != "" {
				return ip
			}
		}
	}
	servers := make([]string, 0, 2)
	if cfg.dnsDirectServer != "" {
		servers = append(servers, cfg.dnsDirectServer)
	} else {
		for _, raw := range localDNS {
			if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && !policy.Synthetic(ip) {
				servers = append(servers, net.JoinHostPort(ip.Unmap().String(), "53"))
				if len(servers) >= 2 {
					break
				}
			}
		}
	}
	if len(servers) == 0 {
		return ""
	}
	for _, srv := range servers {
		if ctx.Err() != nil {
			return ""
		}
		c, err := netw.Direct(ctx, "udp", srv)
		if err != nil {
			continue
		}
		stop := context.AfterFunc(ctx, func() { c.Close() })
		if dl, ok := ctx.Deadline(); ok {
			_ = c.SetDeadline(dl)
		}
		_, err = c.Write(wire)
		var buf [1500]byte
		var n int
		if err == nil {
			n, err = c.Read(buf[:])
		}
		stop()
		c.Close()
		if err == nil && n > 0 {
			if ip := parseTXTIP(buf[:n], id); ip != "" {
				return ip
			}
		}
	}
	return ""
}

func queryTXTViaProxyTCP(ctx context.Context, n catalog.Node, netw catalog.Network, remote bool, target dnsQueryTarget) (string, error) {
	wire, id, err := buildTXTQuery(target.name, target.class)
	if err != nil {
		return "", err
	}
	c, err := n.Open(ctx, netw, remote, target.server)
	if err != nil {
		return "", err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err := c.Write(frame); err != nil {
		return "", err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return "", err
	}
	size := int(binary.BigEndian.Uint16(hdr[:]))
	if size == 0 || size > 4096 {
		return "", errors.New("invalid dns response")
	}
	reply := make([]byte, size)
	if _, err := io.ReadFull(c, reply); err != nil {
		return "", err
	}
	ip := parseTXTIP(reply, id)
	if ip == "" {
		return "", errors.New("no txt ip")
	}
	return ip, nil
}

func queryTXTViaProxyDoH(ctx context.Context, n catalog.Node, netw catalog.Network, remote bool, target dohQueryTarget, insecure bool) (string, error) {
	wire, id, err := buildTXTQuery(target.name, target.class)
	if err != nil {
		return "", err
	}
	raw, err := n.Open(ctx, netw, remote, target.addr)
	if err != nil {
		return "", err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	tlsConn := tls.Client(raw, &tls.Config{
		ServerName:         target.serverName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return "", err
	}
	req := &http.Request{
		Method:        http.MethodPost,
		URL:           &url.URL{Path: target.path},
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Host:          target.hostHeader,
		ContentLength: int64(len(wire)),
		Body:          io.NopCloser(bytes.NewReader(wire)),
		Header: http.Header{
			"Content-Type": {"application/dns-message"},
			"Accept":       {"application/dns-message"},
			"Connection":   {"close"},
			"User-Agent":   {"Lanvia"},
		},
	}
	if err := req.Write(tlsConn); err != nil {
		return "", err
	}
	br := bufio.NewReader(io.LimitReader(tlsConn, 16<<10))
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("doh status")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	ip := parseTXTIP(body, id)
	if ip == "" {
		return "", errors.New("no txt ip")
	}
	return ip, nil
}

func buildTXTQuery(name string, class dnsmessage.Class) ([]byte, uint16, error) {
	qname, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, 0, err
	}
	var rawID [2]byte
	_, _ = rand.Read(rawID[:])
	id := binary.BigEndian.Uint16(rawID[:])
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  qname,
			Type:  dnsmessage.TypeTXT,
			Class: class,
		}},
	}
	wire, err := msg.Pack()
	return wire, id, err
}

func parseTXTIP(wire []byte, expectedID uint16) string {
	var p dnsmessage.Parser
	hdr, err := p.Start(wire)
	if err != nil || hdr.ID != expectedID || hdr.RCode != dnsmessage.RCodeSuccess {
		return ""
	}
	if err := p.SkipAllQuestions(); err != nil {
		return ""
	}
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return ""
		}
		if ah.Type != dnsmessage.TypeTXT {
			if err := p.SkipAnswer(); err != nil {
				return ""
			}
			continue
		}
		txt, err := p.TXTResource()
		if err != nil {
			return ""
		}
		joined := strings.TrimSpace(strings.Join(txt.TXT, ""))
		if ip, err := netip.ParseAddr(joined); err == nil {
			return ip.Unmap().String()
		}
	}
	return ""
}

// RFC 5389 STUN Binding Request 常量
const (
	stunBindingRequest  uint16 = 0x0001
	stunBindingResponse uint16 = 0x0101
	stunMagicCookie     uint32 = 0x2112A442
	stunAttrMapped      uint16 = 0x0001
	stunAttrXorMapped   uint16 = 0x0020
)

func buildSTUNBindingRequest() ([]byte, [12]byte) {
	var txID [12]byte
	_, _ = rand.Read(txID[:])
	pkt := make([]byte, 20)
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingRequest)
	binary.BigEndian.PutUint16(pkt[2:4], 0)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	return pkt, txID
}

func parseSTUNBindingResponse(pkt []byte, expectedTx [12]byte) (string, error) {
	if len(pkt) < 20 {
		return "", errors.New("short stun")
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	cookie := binary.BigEndian.Uint32(pkt[4:8])
	if msgType != stunBindingResponse || cookie != stunMagicCookie || !bytes.Equal(pkt[8:20], expectedTx[:]) {
		return "", errors.New("invalid stun header")
	}
	end := 20 + msgLen
	if end > len(pkt) {
		return "", errors.New("truncated stun")
	}
	var fallback string
	for pos := 20; pos+4 <= end; {
		attrType := binary.BigEndian.Uint16(pkt[pos : pos+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[pos+2 : pos+4]))
		pos += 4
		if pos+attrLen > end {
			break
		}
		val := pkt[pos : pos+attrLen]
		if attrType == stunAttrXorMapped {
			if ip := decodeSTUNAddr(val, true, expectedTx); ip != "" {
				return ip, nil
			}
		} else if attrType == stunAttrMapped && fallback == "" {
			fallback = decodeSTUNAddr(val, false, expectedTx)
		}
		// STUN 属性按 4 字节对齐填充
		padded := (attrLen + 3) &^ 3
		pos += padded
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", errors.New("no mapped address")
}

func decodeSTUNAddr(val []byte, xored bool, txID [12]byte) string {
	if len(val) < 4 {
		return ""
	}
	family := val[1]
	switch family {
	case 0x01: // IPv4
		if len(val) < 8 {
			return ""
		}
		var raw [4]byte
		copy(raw[:], val[4:8])
		if xored {
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
			for i := range 4 {
				raw[i] ^= cookie[i]
			}
		}
		return netip.AddrFrom4(raw).String()
	case 0x02: // IPv6
		if len(val) < 20 {
			return ""
		}
		var raw [16]byte
		copy(raw[:], val[4:20])
		if xored {
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
			copy(mask[4:16], txID[:])
			for i := range 16 {
				raw[i] ^= mask[i]
			}
		}
		return netip.AddrFrom16(raw).Unmap().String()
	}
	return ""
}

func exchangeSTUN(ctx context.Context, conn net.Conn) (string, error) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	}
	req, txID := buildSTUNBindingRequest()
	if _, err := conn.Write(req); err != nil {
		return "", err
	}
	var buf [512]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		return "", err
	}
	return parseSTUNBindingResponse(buf[:n], txID)
}

func probeSTUNProxy(ctx context.Context, n catalog.Node, netw catalog.Network, remote bool, endpoints []string) (string, error) {
	var lastErr error
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		c, err := n.OpenDatagram(ctx, netw, remote, ep)
		if err != nil {
			lastErr = err
			continue
		}
		ip, err := exchangeSTUN(ctx, c)
		if err == nil && ip != "" {
			return ip, nil
		}
		lastErr = err
	}
	return "", lastErr
}

func probeSTUNDirect(ctx context.Context, netw catalog.Network, endpoints []string) (string, error) {
	var lastErr error
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		addr := resolveDirectAddr(ctx, netw, ep)
		if addr == "" {
			lastErr = errors.New("resolve stun failed")
			continue
		}
		c, err := netw.Direct(ctx, "udp", addr)
		if err != nil {
			lastErr = err
			continue
		}
		ip, err := exchangeSTUN(ctx, c)
		if err == nil && ip != "" {
			return ip, nil
		}
		lastErr = err
	}
	return "", lastErr
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
