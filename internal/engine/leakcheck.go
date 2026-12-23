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
	mode        string
	nodeID      string
	nodeName    string
	node        catalog.Node
	hasNode     bool
	remote      bool
	tun         bool
	systemProxy bool
	proxyIPv6   bool
	localDNS    []string
	netw        catalog.Network
	cfg         leakCheckConfig
}

// runLeakCheck 仅在用户主动触发时执行一次真实协议级出口 IP、DNS、IPv6 与 WebRTC STUN 防泄漏检测，
// 零后台定时轮询、不附带任何账号或订阅信息，且与测试回环环境完全兼容。
func (e *Engine) runLeakCheck(c command) error {
	if e.leakChecking {
		return vpn.Busy
	}
	plan := e.router.Plan()
	snap := leakSnapshot{
		mode:        e.doc.Policy.Mode,
		tun:         e.session != nil,
		systemProxy: e.sysProxy != nil,
		proxyIPv6:   e.doc.Preferences.ProxyIPv6,
		localDNS:    append([]string(nil), e.localDNS.Servers...),
		netw:        plan.Network,
		cfg:         defaultLeakCheckConfig(),
	}
	if e.leakConfig != nil {
		snap.cfg = *e.leakConfig
	}
	if snap.cfg.timeout <= 0 {
		snap.cfg.timeout = 6 * time.Second
	}
	// 与总览「国外网站」路由预览一致，定位当前生效的首选代理节点
	if snap.mode != "direct" {
		dec := e.router.Decide(policy.Destination{Host: "www.google.com", Port: 443, Network: "tcp"})
		candidates, _ := plan.Index.Inspect(dec.Target, "tcp")
		for _, id := range candidates {
			if n, ok := plan.Index.Nodes[id]; ok {
				snap.nodeID = id
				snap.nodeName = n.Name
				snap.node = n
				snap.hasNode = true
				snap.remote = plan.Remote[n.Feed]
				break
			}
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

func executeLeakCheck(ctx context.Context, s leakSnapshot) event {
	start := time.Now()
	directOnly := !s.hasNode || s.mode == "direct"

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

	var wg sync.WaitGroup

	// 1. 代理侧 IPv4 出口 trace
	if !directOnly {
		wg.Add(1)
		go func() {
			defer wg.Done()
			proxyTrace = probeTraceProxy(ctx, s.node, s.netw, s.remote, s.cfg.traceEndpoints, s.cfg.insecureTLS)
		}()
	}

	// 2. 本机物理网卡直连 IPv4 trace（对比确认隔离，超时收敛至 3s 避免拖慢）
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
		if !directOnly && s.proxyIPv6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v6ctx, cancel := context.WithTimeout(ctx, minDuration(3500*time.Millisecond, s.cfg.timeout))
				defer cancel()
				proxyV6 = probeTraceProxy(v6ctx, s.node, s.netw, s.remote, s.cfg.traceV6Endpoints, s.cfg.insecureTLS)
			}()
		}
	}

	// 4. DNS 出口反射探测（代理侧 TCP53 -> DoH443 回退；直连侧物理 DNS 对比）
	if !directOnly {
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
	if !directOnly && s.node.UDP {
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

	// 汇总四项判定结果
	ipSection := evaluateExitIP(s, directOnly, proxyTrace, directTrace)
	dnsSection := evaluateDNS(s, directOnly, proxyTrace, directTrace, proxyDNSIP, proxyDNSMtd, directDNSIP)
	ipv6Section := evaluateIPv6(s, directOnly, proxyV6, directV6)
	webrtcSection := evaluateWebRTC(s, directOnly, proxyTrace, directTrace, proxyStun, proxyStunOk, directStun)

	return event{
		"checkedAt":   time.Now().Unix(),
		"elapsedMs":   max(1, int(time.Since(start).Milliseconds())),
		"mode":        s.mode,
		"nodeID":      s.nodeID,
		"nodeName":    s.nodeName,
		"nodeUDP":     s.node.UDP,
		"tun":         s.tun,
		"systemProxy": s.systemProxy,
		"proxyIPv6":   s.proxyIPv6,
		"directOnly":  directOnly,
		"exitIP":      ipSection,
		"dns":         dnsSection,
		"ipv6":        ipv6Section,
		"webrtc":      webrtcSection,
	}
}

func evaluateExitIP(s leakSnapshot, directOnly bool, proxy, direct traceResult) event {
	takeover := s.tun || s.systemProxy
	out := event{
		"proxyIP":   proxy.ip,
		"proxyLoc":  proxy.loc,
		"proxyColo": proxy.colo,
		"latencyMs": proxy.latencyMS,
		"directIP":  direct.ip,
		"directLoc": direct.loc,
	}
	switch {
	case directOnly:
		if direct.ip != "" {
			out["status"] = "direct"
			out["label"] = "直连出口"
			out["summary"] = "当前未走代理节点，流量直接从本机网络发出。"
		} else {
			out["status"] = "error"
			out["label"] = "检测失败"
			out["summary"] = "无法连接到出口探测服务，请检查当前网络连接。"
		}
	case proxy.ip == "":
		out["status"] = "error"
		out["label"] = "节点不可达"
		out["summary"] = "当前选中节点连接失败或超时，建议切换节点后重试。"
	case direct.ip != "" && proxy.ip == direct.ip:
		out["status"] = "warning"
		out["label"] = "出口与本机相同"
		out["summary"] = "节点返回公网 IP 与本机直连 IP 一致，请核对节点与路由设置。"
	case takeover:
		out["status"] = "safe"
		out["label"] = "代理已隔离"
		if direct.ip != "" {
			out["summary"] = "公网出口已切换为代理节点，与本机直连 IP 完全隔离。"
		} else {
			out["summary"] = "代理节点公网出口可达并已接管本机流量。"
		}
	default:
		out["status"] = "ready"
		out["label"] = "节点可用 · 未接管"
		out["summary"] = "已实测选中节点出口 IP；开启系统代理或 TUN 后本机流量才会经此出口。"
	}
	return out
}

func evaluateDNS(s leakSnapshot, directOnly bool, proxy, direct traceResult, proxyDNSIP, method, directDNSIP string) event {
	out := event{
		"proxyDNS":  proxyDNSIP,
		"method":    method,
		"directDNS": directDNSIP,
		"localDNS":  s.localDNS,
	}
	switch {
	case directOnly:
		out["status"] = "direct"
		out["label"] = "本地解析"
		out["summary"] = "当前为直连模式，域名通过当前物理网络 DNS 解析。"
	case proxy.ip == "" && proxyDNSIP == "":
		out["status"] = "error"
		out["label"] = "无法验证"
		out["summary"] = "代理通道未连通，无法完成出口 DNS 防泄漏检测。"
	case proxyDNSIP != "" && directDNSIP != "" && proxyDNSIP == directDNSIP && proxy.ip != "" && direct.ip != "" && proxy.ip != direct.ip:
		out["status"] = "leak"
		out["label"] = "疑似 DNS 泄漏"
		out["summary"] = "代理出口解析器与本机直连 DNS 出口一致，请检查上游网络或节点 DNS 配置。"
	case s.tun:
		out["status"] = "safe"
		out["label"] = "无泄漏"
		if proxyDNSIP != "" {
			out["summary"] = "TUN Fake-IP 已接管公网解析，经代理隧道查询无本地 DNS 泄漏。"
		} else {
			out["summary"] = "TUN Fake-IP 已接管公网域名并交由节点侧解析（出口反射暂不可达）。"
		}
	case s.systemProxy:
		out["status"] = "partial"
		out["label"] = "仅代理应用隔离"
		out["summary"] = "遵循系统代理的应用由节点解析；绕过系统代理的程序或浏览器自带 DoH 仍可能直连本地 DNS，建议开启 TUN。"
	default:
		out["status"] = "ready"
		out["label"] = "未接管本机"
		if proxyDNSIP != "" {
			out["summary"] = "所选节点出口 DNS 隧道可用；开启 TUN 后即可接管全局域名防止 DNS 泄漏。"
		} else {
			out["summary"] = "当前尚未开启本机接管；开启 TUN 后公网解析将由节点隧道隔离。"
		}
	}
	return out
}

func evaluateIPv6(s leakSnapshot, directOnly bool, proxyV6, directV6 traceResult) event {
	out := event{
		"proxyIPv6":  proxyV6.ip,
		"proxyLoc":   proxyV6.loc,
		"directIPv6": directV6.ip,
		"enabled":    s.proxyIPv6,
	}
	switch {
	case directOnly:
		out["status"] = "direct"
		if directV6.ip != "" {
			out["label"] = "直连双栈"
			out["summary"] = "当前为直连模式，本机具备公网 IPv6 连接。"
		} else {
			out["label"] = "仅 IPv4"
			out["summary"] = "当前物理网络未检测到公网 IPv6 连接。"
		}
	case s.proxyIPv6:
		if proxyV6.ip != "" {
			out["status"] = "enabled"
			out["label"] = "已启用双栈"
			out["summary"] = "设置已开启代理 IPv6，经节点可访问 IPv6（注意 IPv6 出口地址可能随节点池变化）。"
		} else {
			out["status"] = "safe"
			out["label"] = "节点仅 IPv4"
			out["summary"] = "虽然已开启代理 IPv6，但当前节点仅提供 IPv4 出口，无 IPv6 泄漏。"
		}
	case s.tun:
		out["status"] = "safe"
		out["label"] = "已锁定 IPv4"
		out["summary"] = "TUN 已接管且默认关闭代理 IPv6，公网流量锁定固定 IPv4 出口，无 IPv6 泄漏与漂移。"
	case s.systemProxy && directV6.ip != "":
		out["status"] = "warning"
		out["label"] = "存在直连 IPv6"
		out["summary"] = "代理已锁定 IPv4，但本机物理网络具备公网 IPv6，绕过系统代理的 IPv6 流量可能直连，建议开启 TUN。"
	case s.systemProxy:
		out["status"] = "safe"
		out["label"] = "无泄漏"
		out["summary"] = "代理已锁定 IPv4 且本机未检测到公网 IPv6 直连暴露。"
	default:
		out["status"] = "ready"
		out["label"] = "策略锁定 IPv4"
		if directV6.ip != "" {
			out["summary"] = "代理默认锁定 IPv4；本机存在公网 IPv6，建议开启 TUN 以获得完整 IPv6 防泄漏保护。"
		} else {
			out["summary"] = "代理默认锁定 IPv4，且本机当前未检测到公网 IPv6。"
		}
	}
	return out
}

func evaluateWebRTC(s leakSnapshot, directOnly bool, proxy, direct traceResult, proxyStun string, proxyStunOK bool, directStun string) event {
	out := event{
		"proxyStunIP":  proxyStun,
		"directStunIP": directStun,
		"nodeUDP":      s.node.UDP,
		"proxyUDPOK":   proxyStunOK,
	}
	switch {
	case directOnly:
		out["status"] = "direct"
		out["label"] = "直连 UDP"
		out["summary"] = "当前为直连模式，WebRTC STUN 通过本机物理网络收发。"
	case s.tun:
		if proxyStunOK {
			if directStun != "" && proxyStun == directStun && proxy.ip != direct.ip {
				out["status"] = "leak"
				out["label"] = "UDP 出口一致"
				out["summary"] = "STUN 反射地址与本机直连一致，请检查节点转发或路由配置。"
			} else {
				out["status"] = "safe"
				out["label"] = "TUN 已防护"
				out["summary"] = "TUN 已接管系统 UDP，实测 STUN 经节点返回代理出口 IP（浏览器本地 mDNS 候选仍受浏览器策略控制）。"
			}
		} else {
			out["status"] = "safe"
			out["label"] = "已防公网泄漏"
			if !s.node.UDP {
				out["summary"] = "当前节点未开启 UDP；Lanvia 严禁 UDP 静默回退直连，不会暴露本机公网 IP（语音/视频需换支持 UDP 节点）。"
			} else {
				out["summary"] = "TUN 已接管 UDP 且不回退直连，实测当前节点 STUN 未响应，不会泄露本机公网 IP。"
			}
		}
	case s.systemProxy:
		if directStun != "" {
			out["status"] = "warning"
			out["label"] = "存在泄漏风险"
			out["summary"] = "系统代理仅接管 HTTP/SOCKS，实测物理网卡可直接连通 STUN 暴露本机公网 IP；建议开启 TUN 接管或在浏览器中限制 WebRTC。"
		} else {
			out["status"] = "partial"
			out["label"] = "系统代理不管 UDP"
			out["summary"] = "系统代理无法接管浏览器 WebRTC UDP（当前网络直连 STUN 未响应），建议开启 TUN 从系统层防护。"
		}
	default:
		out["status"] = "ready"
		if proxyStunOK {
			out["label"] = "节点支持 UDP"
			out["summary"] = "实测所选节点 UDP/STUN 转发正常；开启 TUN 接管后即可在系统层防护浏览器 WebRTC 公网泄漏。"
		} else if !s.node.UDP {
			out["label"] = "节点未开 UDP"
			out["summary"] = "所选节点未启用 UDP；开启 TUN 后 Lanvia 会阻止 UDP 滑落直连，避免 WebRTC 暴露真实公网 IP。"
		} else {
			out["label"] = "节点 UDP 未通"
			out["summary"] = "所选节点声明支持 UDP 但 STUN 未响应；开启 TUN 后仍会阻止 UDP 回退直连以防公网泄漏。"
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
	wire, id, err := buildTXTQuery(cfg.dnsDirectTarget.name, cfg.dnsDirectTarget.class)
	if err != nil {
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
