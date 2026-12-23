package engine

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"lanvia/internal/catalog"
	"lanvia/internal/forward"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

func TestLeakCheckSTUNCodec(t *testing.T) {
	req, txID := buildSTUNBindingRequest()
	if len(req) != 20 {
		t.Fatalf("unexpected STUN request length: %d", len(req))
	}
	if binary.BigEndian.Uint16(req[0:2]) != stunBindingRequest || binary.BigEndian.Uint32(req[4:8]) != stunMagicCookie {
		t.Fatalf("invalid STUN request header")
	}

	// IPv4 XOR-MAPPED-ADDRESS 正常解析
	v4 := netip.MustParseAddr("198.51.100.42")
	respV4 := buildSTUNSuccessResponse(txID, v4, 54321, true)
	got, err := parseSTUNBindingResponse(respV4, txID)
	if err != nil || got != v4.String() {
		t.Fatalf("expected %s, got %q err=%v", v4, got, err)
	}

	// IPv6 XOR-MAPPED-ADDRESS 正常解析
	v6 := netip.MustParseAddr("2001:db8::42")
	respV6 := buildSTUNSuccessResponse(txID, v6, 54321, true)
	got, err = parseSTUNBindingResponse(respV6, txID)
	if err != nil || got != v6.String() {
		t.Fatalf("expected %s, got %q err=%v", v6, got, err)
	}

	// MAPPED-ADDRESS 兼容回退
	respPlain := buildSTUNSuccessResponse(txID, v4, 54321, false)
	got, err = parseSTUNBindingResponse(respPlain, txID)
	if err != nil || got != v4.String() {
		t.Fatalf("expected mapped fallback %s, got %q err=%v", v4, got, err)
	}

	// 篡改 Transaction ID 必须拒绝
	badTx := txID
	badTx[0] ^= 0xFF
	if _, err := parseSTUNBindingResponse(respV4, badTx); err == nil {
		t.Fatalf("expected error on mismatched STUN transaction ID")
	}
}

func TestLeakCheckCloudflareTraceParser(t *testing.T) {
	body := "fl=123f4\nh=1.1.1.1\nip=198.51.100.88\nts=1734912000\nloc=jp\ncolo=nrt\n"
	ip, loc, colo := parseCloudflareTrace(body)
	if ip != "198.51.100.88" || loc != "JP" || colo != "NRT" {
		t.Fatalf("unexpected trace parse result: ip=%q loc=%q colo=%q", ip, loc, colo)
	}
	// 非法 IP 应过滤
	ip, _, _ = parseCloudflareTrace("ip=not-an-ip\nloc=US\n")
	if ip != "" {
		t.Fatalf("expected empty IP for invalid trace, got %q", ip)
	}
}

func TestLeakCheckMetricCountries(t *testing.T) {
	s := leakSnapshot{tun: true, hasNode: true}
	s.node.UDP = true
	proxy := traceResult{ip: "8.8.8.8", loc: "JP"}
	direct := traceResult{ip: "1.1.1.1", loc: "KR"}
	traces := []traceResult{proxy, direct, {ip: "2606:4700:4700::1111", loc: "GB"}}
	dns := evaluateDNS(s, "proxy", proxy, direct, dnsProbeResult{ip: "1.0.0.255", method: "tcp", sameQuestion: true}, "1.0.1.0")
	addProbeCountries(dns, "DNS", traces)
	if dns["proxyLoc"] != "AU" || dns["directLoc"] != "CN" {
		t.Errorf("DNS locations must follow each reflected address, including adjacent ranges: %v", dns)
	}
	stun := evaluateWebRTC(s, "proxy", proxy, direct, "2404:6800:4003::1", true, "240e::1")
	addProbeCountries(stun, "StunIP", traces)
	if stun["proxyLoc"] != "SG" || stun["directLoc"] != "CN" {
		t.Errorf("IPv6 STUN must not inherit the node or HTTP location: %v", stun)
	}
	stun = evaluateWebRTC(s, "proxy", proxy, direct, proxy.ip, true, direct.ip)
	addProbeCountries(stun, "StunIP", traces)
	if stun["proxyLoc"] != "JP" || stun["directLoc"] != "KR" {
		t.Errorf("an exact trace match should reuse the measured location: %v", stun)
	}
	stun = evaluateWebRTC(s, "proxy", proxy, direct, traces[2].ip, true, traces[2].ip)
	addProbeCountries(stun, "StunIP", traces)
	if stun["proxyLoc"] != "GB" || stun["directLoc"] != "GB" {
		t.Errorf("same IPv6 address must have the same location on both sides: %v", stun)
	}
	for _, ip := range []string{"", "bad", "127.0.0.1", "10.1.1.1", "100.64.1.1", "198.18.0.5", "fd00::1", "fe80::1%en0", "2001:db8::1"} {
		if got := probeCountry(ip, traceResult{ip: ip, loc: "JP"}); got != "" {
			t.Errorf("no location for missing or nonpublic addresses %q: %s", ip, got)
		}
	}
}

func TestLeakCheckIPv6Evidence(t *testing.T) {
	proxy := traceResult{ip: "2404:6800:4003::1", loc: "SG"}
	direct := traceResult{ip: "240e::1", loc: "CN"}
	for _, tc := range []struct {
		name string
		s    leakSnapshot
		p, d traceResult
		want string
	}{
		{"distinct", leakSnapshot{tun: true, proxyIPv6: true}, proxy, direct, "safe"},
		{"same", leakSnapshot{tun: true, proxyIPv6: true}, direct, direct, "warning"},
		{"no baseline", leakSnapshot{tun: true, proxyIPv6: true}, proxy, traceResult{}, "unverified"},
		{"no node response", leakSnapshot{tun: true, proxyIPv6: true}, traceResult{}, direct, "unverified"},
		{"IPv4 only", leakSnapshot{tun: true}, traceResult{}, direct, "configured"},
		{"system proxy", leakSnapshot{systemProxy: true, proxyIPv6: true}, proxy, direct, "partial"},
		{"inactive", leakSnapshot{proxyIPv6: true}, proxy, direct, "ready"},
		{"IPv4 response", leakSnapshot{tun: true, proxyIPv6: true}, traceResult{ip: "192.0.2.1", loc: "US"}, direct, "unverified"},
		{"IPv4-mapped response", leakSnapshot{tun: true, proxyIPv6: true}, traceResult{ip: "::ffff:8.8.8.8"}, direct, "unverified"},
		{"private response", leakSnapshot{tun: true, proxyIPv6: true}, traceResult{ip: "fd00::1"}, direct, "unverified"},
		{"reserved response", leakSnapshot{tun: true, proxyIPv6: true}, traceResult{ip: "2001:db8::1"}, direct, "unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateIPv6(tc.s, "proxy", tc.p, tc.d)
			addProbeCountries(got, "IPv6", []traceResult{tc.p, tc.d})
			if got["status"] != tc.want || got["directLoc"] != tc.d.loc {
				t.Errorf("got %+v, want %s with baseline %q", got, tc.want, tc.d.loc)
			}
			if strings.HasSuffix(tc.name, "response") && (got["proxyIPv6"] != "" || got["proxyLoc"] != "") {
				t.Errorf("invalid IPv6 result: %v", got)
			}
		})
	}
}

func TestLeakCheckEndToEndModesAndFallbacks(t *testing.T) {
	tlsCert := makeSelfSignedLoopbackCert(t)

	// 所有服务只监听回环地址。公网地址仅用作模拟响应，以覆盖保留地址过滤。
	proxyTraceAddr := startLoopbackTraceServer(t, tlsCert, "8.8.8.8", "JP", "NRT")
	directTraceAddr := startLoopbackTraceServer(t, tlsCert, "1.1.1.1", "CN", "SHA")
	proxyTrace6 := startLoopbackTraceServer(t, tlsCert, "2404:6800:4003::1", "SG", "SIN")
	directTrace6 := startLoopbackTraceServer(t, tlsCert, "240e::1", "CN", "SHA")

	// 2. 代理侧 DNS TCP 53 + DoH 443 + 直连侧 UDP 53 服务器
	proxyDNSTCPAddr := startLoopbackDNSTCP(t, "1.0.0.255")
	proxyDNSDoHAddr := startLoopbackDoH(t, tlsCert, "1.0.0.254")
	directDNSUDPAddr := startLoopbackDNSUDP(t, "1.0.1.0")

	// 3. 代理侧与直连侧 STUN UDP 服务器
	proxySTUNAddr := startLoopbackSTUN(t, netip.MustParseAddr("8.8.8.8"))
	directSTUNAddr := startLoopbackSTUN(t, netip.MustParseAddr("1.1.1.1"))

	// 4. 启动本地真实 SOCKS5（支持 TCP + UDP）代理节点，把目标映射到代理侧回环端点
	socksAddr := startLoopbackSOCKS5(t, map[string]string{
		directTraceAddr:      proxyTraceAddr,
		directTrace6:         proxyTrace6,
		directSTUNAddr:       proxySTUNAddr,
		"www.google.com:443": proxyTraceAddr,
	})
	socksHost, socksPortStr, _ := net.SplitHostPort(socksAddr)
	var socksPort int
	_, _ = fmt.Sscanf(socksPortStr, "%d", &socksPort)

	makeNode := func(udp bool) catalog.Node {
		return catalog.Node{
			ID:     "node-jp-1",
			Name:   "东京测试",
			Kind:   "socks5",
			Server: socksHost,
			Port:   uint16(socksPort),
			UDP:    udp,
		}
	}

	baseCfg := leakCheckConfig{
		traceEndpoints: []traceEndpoint{
			{addr: directTraceAddr, serverName: "127.0.0.1", hostHeader: "127.0.0.1", path: "/cdn-cgi/trace"},
		},
		dnsProxyTCP: []dnsQueryTarget{
			{server: proxyDNSTCPAddr, name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET, provider: "Google DNS"},
		},
		dnsProxyDoH: []dohQueryTarget{
			{addr: proxyDNSDoHAddr, serverName: "127.0.0.1", hostHeader: "127.0.0.1", path: "/dns-query", name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET, provider: "Backup DNS"},
		},
		dnsDirectServer: directDNSUDPAddr,
		dnsDirectTarget: dnsQueryTarget{name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET},
		stunEndpoints:   []string{directSTUNAddr},
		insecureTLS:     true,
		timeout:         4 * time.Second,
	}

	t.Run("四项各取本次响应的地区和服务", func(t *testing.T) {
		cfg := baseCfg
		cfg.traceV6Endpoints = []traceEndpoint{{addr: directTrace6, serverName: "127.0.0.1", hostHeader: "127.0.0.1", path: "/cdn-cgi/trace"}}
		report := executeLeakCheck(t.Context(), leakSnapshot{hasNode: true, node: makeNode(true), tun: true, proxyIPv6: true, cfg: cfg})
		for key, code := range map[string]string{"exitIP": "JP", "dns": "AU", "ipv6": "SG", "webrtc": "JP"} {
			part := report[key].(event)
			if part["proxyLoc"] != code || part["directLoc"] != "CN" || part["status"] != "safe" ||
				(key != "exitIP" && part["label"] != "未检测到泄漏") {
				t.Errorf("%s: %v", key, part)
			}
		}
	})

	t.Run("仅系统代理时检测到 WebRTC 泄漏风险与仅代理应用 DNS 隔离", func(t *testing.T) {
		snap := leakSnapshot{
			mode:        "rule",
			nodeID:      "node-jp-1",
			nodeName:    "东京测试",
			node:        makeNode(true),
			hasNode:     true,
			remote:      false,
			tun:         false,
			systemProxy: true,
			proxyIPv6:   false,
			netw:        catalog.Network{},
			cfg:         baseCfg,
		}
		report := executeLeakCheck(context.Background(), snap)
		exitIP := report["exitIP"].(event)
		dns := report["dns"].(event)
		ipv6 := report["ipv6"].(event)
		webrtc := report["webrtc"].(event)

		if exitIP["status"] != "safe" || exitIP["proxyIP"] != "8.8.8.8" || exitIP["proxyLoc"] != "JP" || exitIP["directIP"] != "1.1.1.1" {
			t.Fatalf("unexpected exitIP: %#v", exitIP)
		}
		if dns["status"] != "partial" || dns["label"] != "部分接管" || dns["proxyDNS"] != "1.0.0.255" || dns["method"] != "tcp" || dns["directDNS"] != "1.0.1.0" || dns["provider"] != "Google DNS" {
			t.Fatalf("unexpected dns: %#v", dns)
		}
		if ipv6["status"] == "safe" {
			t.Fatalf("system proxy with unreachable direct IPv6 must not claim safe: %#v", ipv6)
		}
		if webrtc["status"] != "warning" || webrtc["directStunIP"] != "1.1.1.1" || webrtc["proxyStunIP"] != "8.8.8.8" {
			t.Fatalf("expected WebRTC warning under system proxy only, got %#v", webrtc)
		}
	})

	t.Run("开启 TUN 且节点支持 UDP 时实测项隔离且 IPv6 诚实标注已配置", func(t *testing.T) {
		snap := leakSnapshot{
			mode:        "rule",
			nodeID:      "node-jp-1",
			nodeName:    "东京测试",
			node:        makeNode(true),
			hasNode:     true,
			remote:      false,
			tun:         true,
			systemProxy: false,
			proxyIPv6:   false,
			netw:        catalog.Network{},
			cfg:         baseCfg,
		}
		report := executeLeakCheck(context.Background(), snap)
		if report["exitIP"].(event)["status"] != "safe" {
			t.Fatalf("unexpected exitIP: %#v", report["exitIP"])
		}
		if report["dns"].(event)["status"] != "safe" {
			t.Fatalf("unexpected dns: %#v", report["dns"])
		}
		if report["ipv6"].(event)["status"] != "configured" {
			t.Fatalf("TUN IPv4 lock without IPv6 leak probe proof should be configured, not safe: %#v", report["ipv6"])
		}
		webrtc := report["webrtc"].(event)
		if webrtc["status"] != "safe" || webrtc["proxyStunIP"] != "8.8.8.8" {
			t.Fatalf("expected TUN WebRTC safe with proxy STUN IP, got %#v", webrtc)
		}
	})

	t.Run("TCP 53 受阻时自动回退经代理 DoH 443", func(t *testing.T) {
		cfg := baseCfg
		cfg.dnsProxyTCP = []dnsQueryTarget{
			{server: "127.0.0.1:1", name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET},
		}
		snap := leakSnapshot{
			mode:     "rule",
			nodeID:   "node-jp-1",
			nodeName: "东京测试",
			node:     makeNode(true),
			hasNode:  true,
			tun:      true,
			netw:     catalog.Network{},
			cfg:      cfg,
		}
		report := executeLeakCheck(context.Background(), snap)
		dns := report["dns"].(event)
		if dns["status"] != "safe" || dns["proxyDNS"] != "1.0.0.254" || dns["method"] != "doh" || dns["provider"] != "Backup DNS" {
			t.Fatalf("wrong DoH fallback: %#v", dns)
		}
	})

	t.Run("Cloudflare 备用查询与直连查询的反射含义不同", func(t *testing.T) {
		cfg := baseCfg
		target := defaultLeakCheckConfig().dnsProxyTCP[1]
		target.server = proxyDNSTCPAddr
		cfg.dnsProxyTCP = []dnsQueryTarget{target}
		report := executeLeakCheck(t.Context(), leakSnapshot{hasNode: true, node: makeNode(true), tun: true, cfg: cfg})
		dns := report["dns"].(event)
		if dns["provider"] != "Cloudflare" || dns["proxyDNS"] != "1.0.0.255" || dns["status"] != "unverified" {
			t.Fatalf("different questions are not comparable: %v", dns)
		}
	})

	t.Run("代理出口 DNS 与本地直连 DNS 一致时提示可能泄漏", func(t *testing.T) {
		leakedDNS := startLoopbackDNSTCP(t, "1.0.1.0")
		cfg := baseCfg
		cfg.dnsProxyTCP = []dnsQueryTarget{
			{server: leakedDNS, name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET},
		}
		snap := leakSnapshot{
			mode:     "rule",
			nodeID:   "node-jp-1",
			nodeName: "东京测试",
			node:     makeNode(true),
			hasNode:  true,
			tun:      true,
			netw:     catalog.Network{},
			cfg:      cfg,
		}
		report := executeLeakCheck(context.Background(), snap)
		dns := report["dns"].(event)
		if dns["status"] != "leak" {
			t.Fatalf("expected DNS leak status, got %#v", dns)
		}
	})

	t.Run("开启 TUN 但节点未开启 UDP 时仅标注已配置阻断回退而非绿色实测安全", func(t *testing.T) {
		snap := leakSnapshot{
			mode:     "rule",
			nodeID:   "node-jp-1",
			nodeName: "东京测试",
			node:     makeNode(false),
			hasNode:  true,
			tun:      true,
			netw:     catalog.Network{},
			cfg:      baseCfg,
		}
		report := executeLeakCheck(context.Background(), snap)
		webrtc := report["webrtc"].(event)
		if webrtc["status"] != "configured" || webrtc["proxyStunIP"] != "" || webrtc["nodeUDP"] != false {
			t.Fatalf("expected configured (not safe) when node UDP disabled under TUN, got %#v", webrtc)
		}
	})

	t.Run("无响应或缺少直连基准时不得给出绿色安全结论", func(t *testing.T) {
		// 1. 代理成功但直连对照不可用（traceEndpoints 仅对代理有效，直连用不同不可达端口）
		unreachable := "127.0.0.1:1"
		unreachableV6 := "127.0.0.1:2"
		proxyOnlySocks := startLoopbackSOCKS5(t, map[string]string{
			unreachable: proxyTraceAddr,
		})
		pHost, pPortStr, _ := net.SplitHostPort(proxyOnlySocks)
		var pPort int
		_, _ = fmt.Sscanf(pPortStr, "%d", &pPort)
		proxyOnlyNode := catalog.Node{ID: "n-only", Name: "仅代理可达", Kind: "socks5", Server: pHost, Port: uint16(pPort), UDP: true}
		cfgNoDirect := leakCheckConfig{
			traceEndpoints:   []traceEndpoint{{addr: unreachable, serverName: "127.0.0.1", hostHeader: "127.0.0.1", path: "/cdn-cgi/trace"}},
			traceV6Endpoints: []traceEndpoint{{addr: unreachableV6, serverName: "127.0.0.1", hostHeader: "127.0.0.1", path: "/cdn-cgi/trace"}},
			dnsProxyTCP:      []dnsQueryTarget{{server: unreachableV6, name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET}},
			dnsProxyDoH:      nil,
			dnsDirectServer:  unreachableV6,
			dnsDirectTarget:  dnsQueryTarget{name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET},
			stunEndpoints:    []string{unreachableV6},
			insecureTLS:      true,
			timeout:          1500 * time.Millisecond,
		}
		report := executeLeakCheck(context.Background(), leakSnapshot{
			mode:        "rule",
			nodeID:      proxyOnlyNode.ID,
			nodeName:    proxyOnlyNode.Name,
			node:        proxyOnlyNode,
			hasNode:     true,
			tun:         true,
			systemProxy: false,
			proxyIPv6:   true,
			netw:        catalog.Network{},
			cfg:         cfgNoDirect,
		})
		if st := report["exitIP"].(event)["status"]; st == "safe" {
			t.Fatalf("missing direct baseline must not report exitIP safe: %#v", report["exitIP"])
		}
		if dns := report["dns"].(event); dns["status"] != "unverified" || dns["provider"] != "" {
			t.Fatalf("DNS timeout/no response must report unverified, got %#v", report["dns"])
		}
		if st := report["ipv6"].(event)["status"]; st != "unverified" {
			t.Fatalf("IPv6 unreachable/timeout with proxyIPv6 enabled must report unverified, got %#v", report["ipv6"])
		}
		if st := report["webrtc"].(event)["status"]; st != "unverified" {
			t.Fatalf("STUN no response under TUN must report unverified, got %#v", report["webrtc"])
		}
	})

	t.Run("代理失败但直连成功时出口 IP 必须报错且不伪造代理 IP", func(t *testing.T) {
		deadNode := catalog.Node{ID: "dead", Name: "失效节点", Kind: "socks5", Server: "127.0.0.1", Port: 1, UDP: true}
		report := executeLeakCheck(context.Background(), leakSnapshot{
			mode:        "rule",
			nodeID:      deadNode.ID,
			nodeName:    deadNode.Name,
			node:        deadNode,
			hasNode:     true,
			systemProxy: true,
			netw:        catalog.Network{},
			cfg:         baseCfg,
		})
		exitIP := report["exitIP"].(event)
		if exitIP["status"] != "error" || exitIP["proxyIP"] != "" || exitIP["directIP"] != "1.1.1.1" {
			t.Fatalf("proxy failure with working direct must report error with empty proxyIP: %#v", exitIP)
		}
	})

	t.Run("代理与直连出口 IP 相同时必须告警而非安全", func(t *testing.T) {
		sameSocks := startLoopbackSOCKS5(t, map[string]string{
			directTraceAddr: directTraceAddr,
			directSTUNAddr:  directSTUNAddr,
		})
		sHost, sPortStr, _ := net.SplitHostPort(sameSocks)
		var sPort int
		_, _ = fmt.Sscanf(sPortStr, "%d", &sPort)
		sameNode := catalog.Node{ID: "same", Name: "同出口节点", Kind: "socks5", Server: sHost, Port: uint16(sPort), UDP: true}
		report := executeLeakCheck(context.Background(), leakSnapshot{
			mode:     "rule",
			nodeID:   sameNode.ID,
			nodeName: sameNode.Name,
			node:     sameNode,
			hasNode:  true,
			tun:      true,
			netw:     catalog.Network{},
			cfg:      baseCfg,
		})
		if report["exitIP"].(event)["status"] != "warning" {
			t.Fatalf("same proxy and direct exit IP must warn: %#v", report["exitIP"])
		}
	})

	t.Run("直连模式四项均如实标注直连", func(t *testing.T) {
		snap := leakSnapshot{
			mode: "direct",
			netw: catalog.Network{},
			cfg:  baseCfg,
		}
		report := executeLeakCheck(context.Background(), snap)
		if report["directOnly"] != true ||
			report["exitIP"].(event)["status"] != "direct" ||
			report["dns"].(event)["status"] != "direct" || report["dns"].(event)["provider"] != "" ||
			report["ipv6"].(event)["status"] != "direct" ||
			report["webrtc"].(event)["status"] != "direct" {
			t.Fatalf("expected direct statuses, got %#v", report)
		}
	})
}

func TestLeakCheckReflectionEvidence(t *testing.T) {
	const public, other = "8.8.8.8", "1.1.1.1"
	s := leakSnapshot{tun: true, hasNode: true}
	s.node.UDP = true
	for _, tc := range []struct{ name, proxy, direct, reflected, want string }{
		{"same public exit", public, public, public, "unverified"},
		{"neither HTTP trace", "", "", public, "unverified"},
		{"no direct trace", public, "", public, "unverified"},
		{"no proxy trace", "", public, public, "unverified"},
		{"same reflection with distinct exits", other, public, public, "leak"},
		{"distinct reflections", other, public, other, "safe"},
		{"different families", other, public, "240e::1", "unverified"},
		{"private", other, public, "10.0.0.2", "unverified"},
		{"carrier NAT", other, public, "100.64.0.1", "unverified"},
		{"fake IP", other, public, "198.18.0.1", "unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := traceResult{ip: tc.proxy}, traceResult{ip: tc.direct}
			dns := evaluateDNS(s, "proxy", a, b, dnsProbeResult{ip: tc.reflected, method: "tcp", sameQuestion: true}, public)
			stun := evaluateWebRTC(s, "proxy", a, b, tc.reflected, true, public)
			for kind, report := range map[string]event{"DNS": dns, "STUN": stun} {
				if report["status"] != tc.want || tc.reflected == public && strings.Contains(report["summary"].(string), "不同") {
					t.Errorf("%s got %v, want %s", kind, report, tc.want)
				}
			}
		})
	}
}

func TestLeakCheckUnusableBaseline(t *testing.T) {
	s := leakSnapshot{systemProxy: true, hasNode: true}
	proxy := traceResult{ip: "8.8.8.8"}
	for _, ip := range []string{"100.64.0.1", "198.18.0.7", "10.0.0.9", "fd00::1", "240e::1"} {
		direct := traceResult{ip: ip}
		if got := evaluateExitIP(s, "proxy", proxy, direct); got["status"] != "unverified" {
			t.Errorf("no public same-family comparison: %v", got)
		}
		if ip != "240e::1" {
			got := evaluateWebRTC(s, "proxy", proxy, direct, "", false, ip)
			if got["status"] != "unverified" {
				t.Errorf("no public STUN address: %v", got)
			}
		}
	}
}

func TestLeakCheckDirectModeHonorsCompany(t *testing.T) {
	var reply event
	e := newEngine(t.TempDir(), func(v event) {
		if v["event"] == "response" {
			reply = v
		}
	})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()
	if _, err := e.handle(command{Op: "mode", Mode: "direct"}); err != nil {
		t.Fatal(err)
	}
	setupRouteVPN(e, []vpn.Resource{{Host: "www.google.com", Protocol: "tcp", From: 443, To: 443}})
	startRouteVPN(t, e, "connected")
	plan := *e.router.Plan()
	plan.Network.Dial = func(_ context.Context, network, addr string) (net.Conn, error) {
		t.Errorf("unexpected probe on an enterprise route: %s %s", network, addr)
		return nil, catalog.Unsafe
	}
	e.router.Update(&plan)
	e.leakConfig = &leakCheckConfig{
		traceEndpoints:   []traceEndpoint{{addr: "127.0.0.1:443"}},
		traceV6Endpoints: []traceEndpoint{{addr: "[::1]:443"}},
		dnsDirectServer:  "127.0.0.1:53",
		dnsDirectTarget:  dnsQueryTarget{name: "example.test.", class: dnsmessage.ClassINET},
		stunEndpoints:    []string{"127.0.0.1:3478"},
		timeout:          time.Second,
	}
	if got := e.router.Decide(policy.Destination{Host: "www.google.com", Port: 443, Network: "tcp"}); got.Target != policy.Enterprise {
		t.Fatal("fixture must match the corporate tunnel", got)
	}
	if _, err := e.handle(command{Op: "leakCheck", Ticket: "vpn"}); err != deferred {
		t.Fatal(err)
	}
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(3 * time.Second):
		t.Fatal("leak check hung")
	}
	report, _ := reply["data"].(event)
	if report["routeOutcome"] != "vpn" || report["directOnly"] != false {
		t.Fatalf("company route mislabeled in direct mode: %v", report)
	}
	for _, metric := range []string{"exitIP", "dns", "ipv6", "webrtc"} {
		section := report[metric].(event)
		if section["status"] != "configured" || !strings.Contains(section["summary"].(string), "未向公共诊断服务发送探测") {
			t.Errorf("expected a skipped probe for %s: %v", metric, section)
		}
	}
}

// Probe the first candidate even when a real connection needs a fallback.
func TestLeakCheckMatchesActualForwardingOrder(t *testing.T) {
	tlsCert := makeSelfSignedLoopbackCert(t)
	proxyTraceAddr := startLoopbackTraceServer(t, tlsCert, "8.8.8.8", "JP", "NRT")
	directTraceAddr := startLoopbackTraceServer(t, tlsCert, "1.1.1.1", "CN", "SHA")
	proxyDNSTCPAddr := startLoopbackDNSTCP(t, "198.51.100.53")
	directDNSUDPAddr := startLoopbackDNSUDP(t, "203.0.113.53")
	proxySTUNAddr := startLoopbackSTUN(t, netip.MustParseAddr("8.8.8.8"))
	directSTUNAddr := startLoopbackSTUN(t, netip.MustParseAddr("1.1.1.1"))

	socksAddr := startLoopbackSOCKS5(t, map[string]string{
		directTraceAddr:      proxyTraceAddr,
		directSTUNAddr:       proxySTUNAddr,
		"www.google.com:443": proxyTraceAddr,
	})
	socksHost, socksPortStr, _ := net.SplitHostPort(socksAddr)

	cases := []struct {
		name           string
		mode           string
		members        string
		wantFirstCand  string
		wantRoute      string
		wantExitStatus string
		wantProxyIP    string
		failDirect     bool
	}{
		{
			name: "直连失败后走备用代理，检测仅报告首选",
			mode: "rule", members: "[DIRECT, 测试代理]", failDirect: true,
			wantFirstCand: "DIRECT", wantRoute: "direct", wantExitStatus: "direct",
		},
		{
			name:           "DIRECT 优先于代理节点",
			mode:           "rule",
			members:        "[DIRECT, 测试代理]",
			wantFirstCand:  "DIRECT",
			wantRoute:      "direct",
			wantExitStatus: "direct",
			wantProxyIP:    "",
		},
		{
			name:           "REJECT 优先于代理节点",
			mode:           "rule",
			members:        "[REJECT, 测试代理]",
			wantFirstCand:  "REJECT",
			wantRoute:      "reject",
			wantExitStatus: "blocked",
			wantProxyIP:    "",
		},
		{
			name:           "代理节点优先于 DIRECT",
			mode:           "rule",
			members:        "[测试代理, DIRECT]",
			wantFirstCand:  "node",
			wantRoute:      "proxy",
			wantExitStatus: "safe",
			wantProxyIP:    "8.8.8.8",
		},
		{
			name:           "全局模式 DIRECT 优先于代理节点",
			mode:           "global",
			members:        "[DIRECT, 测试代理]",
			wantFirstCand:  "DIRECT",
			wantRoute:      "direct",
			wantExitStatus: "direct",
			wantProxyIP:    "",
		},
		{
			name:           "全局模式 REJECT 优先于代理节点",
			mode:           "global",
			members:        "[REJECT, 测试代理]",
			wantFirstCand:  "REJECT",
			wantRoute:      "reject",
			wantExitStatus: "blocked",
			wantProxyIP:    "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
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

			yamlText := fmt.Sprintf(`
proxies:
  - {name: 测试代理, type: socks5, server: %s, port: %s, udp: true}
proxy-groups:
  - {name: 出口组, type: fallback, proxies: %s}
rules:
  - MATCH,出口组
`, socksHost, socksPortStr, tc.members)

			prev, err := e.handle(command{Op: "previewFile", Name: "对照组", Text: yamlText})
			if err != nil {
				t.Fatal(err)
			}
			token := prev.(event)["token"].(string)
			if _, err := e.handle(command{Op: "applyPreview", ID: token, Name: "对照组"}); err != nil {
				t.Fatal(err)
			}
			if _, err := e.handle(command{Op: "mode", Mode: tc.mode}); err != nil {
				t.Fatal(err)
			}
			// 模拟系统代理已开启，确保不因未接管掩盖错误隔离判断
			e.sysProxy = &stubSysProxyLease{done: make(chan struct{}), recoveryCh: make(chan struct{})}
			e.leakConfig = &leakCheckConfig{
				traceEndpoints:  []traceEndpoint{{addr: directTraceAddr, serverName: "127.0.0.1", hostHeader: "127.0.0.1", path: "/cdn-cgi/trace"}},
				dnsProxyTCP:     []dnsQueryTarget{{server: proxyDNSTCPAddr, name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET}},
				dnsDirectServer: directDNSUDPAddr,
				dnsDirectTarget: dnsQueryTarget{name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET},
				stunEndpoints:   []string{directSTUNAddr},
				insecureTLS:     true,
				timeout:         3 * time.Second,
			}

			// 注入离线受控转发网络，用真实 e.router.Dial 实测实际转发流向（零外网连接）
			pCopy := *e.router.Plan()
			pCopy.BlockProxyIPv6 = false
			pCopy.Network.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
				if host == "www.google.com" {
					return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
				}
				return nil, catalog.Unsafe
			}
			pCopy.Network.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr == "93.184.216.34:443" {
					if tc.failDirect {
						return nil, errors.New("direct fixture offline")
					}
					return (&net.Dialer{}).DialContext(ctx, network, directTraceAddr)
				}
				if addr == socksAddr || addr == directTraceAddr || addr == directDNSUDPAddr || addr == directSTUNAddr {
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				}
				return nil, catalog.Unsafe
			}
			e.router.Update(&pCopy)

			// 真实调用 Router.Dial 验证实际转发结果并与检测报告逐项一致
			dialConn, dialErr := e.router.Dial(t.Context(), policy.Destination{Host: "www.google.com", Port: 443, Network: "tcp"})
			switch tc.wantRoute {
			case "reject":
				if dialConn != nil {
					dialConn.Close()
				}
				if !errors.Is(dialErr, forward.Blocked) {
					t.Fatalf("expected actual router.Dial to return forward.Blocked, got err=%v", dialErr)
				}
			case "direct":
				if dialErr != nil {
					t.Fatalf("actual direct router.Dial failed: %v", dialErr)
				}
				res := fetchTraceOverConn(t.Context(), dialConn, traceEndpoint{serverName: "127.0.0.1", hostHeader: "127.0.0.1", path: "/cdn-cgi/trace"}, time.Now(), true)
				dialConn.Close()
				want := "1.1.1.1"
				if tc.failDirect {
					want = "8.8.8.8"
				}
				if res.ip != want {
					t.Fatalf("expected actual forwarding to hit %s, got %q err=%v", want, res.ip, res.err)
				}
			case "proxy":
				if dialErr != nil {
					t.Fatalf("actual proxy router.Dial failed: %v", dialErr)
				}
				res := fetchTraceOverConn(t.Context(), dialConn, traceEndpoint{serverName: "127.0.0.1", hostHeader: "127.0.0.1", path: "/cdn-cgi/trace"}, time.Now(), true)
				dialConn.Close()
				if res.ip != "8.8.8.8" {
					t.Fatalf("expected actual proxy forwarding to hit 8.8.8.8, got %q err=%v", res.ip, res.err)
				}
			}

			// 对照真实转发器决策的候选首位
			plan := e.router.Plan()
			dec := e.router.Decide(policy.Destination{Host: "www.google.com", Port: 443, Network: "tcp"})
			cands, _ := plan.Index.Inspect(dec.Target, "tcp")
			if len(cands) == 0 {
				t.Fatalf("expected non-empty forwarding candidates")
			}
			if tc.wantFirstCand == "node" {
				if _, ok := plan.Index.Nodes[cands[0]]; !ok {
					t.Fatalf("expected first candidate to be node, got %v", cands)
				}
			} else if cands[0] != tc.wantFirstCand {
				t.Fatalf("expected first candidate %s, got %v", tc.wantFirstCand, cands)
			}

			if _, err := e.handle(command{Op: "leakCheck", Ticket: "lc"}); err != deferred {
				t.Fatalf("expected deferred leakCheck, got %v", err)
			}
			select {
			case job := <-e.jobs:
				job(e)
			case <-time.After(5 * time.Second):
				t.Fatalf("leakCheck timed out")
			}
			if len(replies) == 0 {
				t.Fatalf("missing leakCheck reply")
			}
			report := replies[len(replies)-1]["data"].(event)
			if gotRoute := report["routeOutcome"]; gotRoute != tc.wantRoute {
				t.Fatalf("routeOutcome=%v, want %s (report=%#v)", gotRoute, tc.wantRoute, report)
			}
			exitIP := report["exitIP"].(event)
			if tc.failDirect {
				detail := exitIP["summary"].(string)
				if exitIP["directIP"] != "1.1.1.1" || !strings.Contains(detail, "首选") || strings.Contains(detail, "不走后续") {
					t.Fatalf("misleading fallback description: %s", detail)
				}
			}
			if exitIP["status"] != tc.wantExitStatus {
				t.Fatalf("exitIP.status=%v, want %s (exitIP=%#v)", exitIP["status"], tc.wantExitStatus, exitIP)
			}
			if exitIP["proxyIP"] != tc.wantProxyIP {
				t.Fatalf("exitIP.proxyIP=%v, want %q (exitIP=%#v)", exitIP["proxyIP"], tc.wantProxyIP, exitIP)
			}
		})
	}
}

func TestLeakCheckCommandRejectsConcurrentRuns(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()
	e.leakConfig = &leakCheckConfig{
		traceEndpoints: []traceEndpoint{{addr: "127.0.0.1:1", serverName: "127.0.0.1", hostHeader: "127.0.0.1"}},
		timeout:        200 * time.Millisecond,
	}
	// 首次调用返回 deferred 并置位 leakChecking
	res, err := e.handle(command{Op: "leakCheck", Ticket: "t1"})
	if err != deferred || res != nil {
		t.Fatalf("expected deferred first leakCheck, got res=%v err=%v", res, err)
	}
	// 并发二次调用立即返回 busy
	if _, err := e.handle(command{Op: "leakCheck", Ticket: "t2"}); err == nil {
		t.Fatalf("expected busy on concurrent leakCheck")
	}
	// 回收后台任务
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for leakCheck completion")
	}
	if e.leakChecking {
		t.Fatalf("expected leakChecking reset after completion")
	}
}

func TestLeakCheckStandaloneProxyGuardAndExchangeDNS(t *testing.T) {
	cert := makeSelfSignedLoopbackCert(t)
	proxyTrace := startLoopbackTraceServer(t, cert, "198.51.100.42", "JP", "NRT")
	directTrace := startLoopbackTraceServer(t, cert, "1.1.1.1", "CN", "SJC")
	proxyDNS := startLoopbackDNSTCP(t, "198.51.100.53")
	directSTUN := startLoopbackSTUN(t, netip.MustParseAddr("1.1.1.1"))

	socksAddr := startLoopbackSOCKS5(t, map[string]string{
		directTrace: proxyTrace,
		proxyDNS:    proxyDNS,
	})
	host, portStr, _ := net.SplitHostPort(socksAddr)
	var port uint16
	fmt.Sscanf(portStr, "%d", &port)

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

	proxyNode := catalog.Node{
		ID:     "proxy-standalone-id",
		Name:   "独立代理测试节点",
		Kind:   "socks5",
		Server: host,
		Port:   port,
		UDP:    true,
		Feed:   "f1",
	}

	e.doc.Policy.Mode = "rule"
	e.doc.Policy.Selected = proxyNode.ID
	e.doc.Feeds = []catalog.Feed{{
		ID:      "f1",
		Name:    "test",
		Enabled: true,
		Parsed: catalog.Parsed{
			Nodes: []catalog.Node{proxyNode},
			Rules: []policy.Rule{{Kind: "MATCH", Target: proxyNode.ID, Source: "f1"}},
		},
	}}
	p, err := e.compile(e.doc)
	if err != nil {
		t.Fatal(err)
	}
	p.Network.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == socksAddr || addr == directTrace || addr == directSTUN {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		return nil, catalog.Unsafe
	}
	e.router.Update(p)

	// 场景 A：免安装独立 ProxyGuard 模式（e.sysProxy == nil，但本地监听 e.proxy != nil）
	e.leakConfig = &leakCheckConfig{
		traceEndpoints:  []traceEndpoint{{addr: directTrace, serverName: "127.0.0.1", hostHeader: "127.0.0.1", path: "/cdn-cgi/trace"}},
		dnsProxyTCP:     []dnsQueryTarget{{server: proxyDNS, name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET}},
		dnsDirectTarget: dnsQueryTarget{name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET},
		stunEndpoints:   []string{directSTUN},
		timeout:         3 * time.Second,
		insecureTLS:     true,
	}

	// 未启动本地监听时，即使传入 On=true 也绝不伪报 systemProxy=true
	if _, err := e.handle(command{Op: "leakCheck", Ticket: "no-listener", On: true}); err != deferred {
		t.Fatalf("expected deferred, got %v", err)
	}
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for no-listener leakCheck")
	}
	if len(replies) == 0 {
		t.Fatal("missing leakCheck response")
	}
	if got := replies[len(replies)-1]["data"].(event)["systemProxy"].(bool); got {
		t.Fatalf("must not report systemProxy=true without active local listener")
	}

	// 启动真实本地监听（模拟 ProxyGuard 独立系统代理），传入 On=true 后必须识别为 systemProxy=true 并正确报告 WebRTC 泄漏风险
	if _, err := e.handle(command{Op: "proxy", On: true}); err != nil {
		t.Fatalf("start local proxy listener: %v", err)
	}
	defer func() { _, _ = e.handle(command{Op: "proxy", On: false}) }()

	// 同时注入自定义 ExchangeDNS 验证 TUN/链路本地 IPv6 DNS 走 ExchangeDNS 对照
	exchangeCalled := false
	plan := *e.router.Plan()
	plan.Network.ExchangeDNS = func(ctx context.Context, req []byte) ([]byte, error) {
		exchangeCalled = true
		return buildTXTReply(req, "203.0.113.53"), nil
	}
	e.router.ReplaceNetwork(&plan)

	if _, err := e.handle(command{Op: "leakCheck", Ticket: "guard-active", On: true}); err != deferred {
		t.Fatalf("expected deferred, got %v", err)
	}
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for guard-active leakCheck")
	}
	data := replies[len(replies)-1]["data"].(event)
	if !data["systemProxy"].(bool) {
		t.Fatalf("standalone ProxyGuard mode must report systemProxy=true, got %#v", data)
	}
	if !exchangeCalled {
		t.Fatalf("probeDirectDNS must prefer Network.ExchangeDNS when dnsDirectServer is empty")
	}
	if dnsRes := data["dns"].(event); dnsRes["directDNS"] != "203.0.113.53" {
		t.Fatalf("expected directDNS from ExchangeDNS, got %#v", dnsRes)
	}
	if webrtc := data["webrtc"].(event); webrtc["status"] != "warning" || webrtc["directStunIP"] != "1.1.1.1" {
		t.Fatalf("standalone ProxyGuard must report WebRTC warning with directStunIP, got %#v", webrtc)
	}
}

// MARK: - 离线回环测试辅助服务器

func makeSelfSignedLoopbackCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startLoopbackTraceServer(t *testing.T, cert tls.Certificate, ip, loc, colo string) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "h=127.0.0.1\nip=%s\nloc=%s\ncolo=%s\n", ip, loc, colo)
		}),
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); ln.Close() })
	return ln.Addr().String()
}

func startLoopbackDoH(t *testing.T, cert tls.Certificate, answerIP string) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			reply := buildTXTReply(body, answerIP)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(reply)
		}),
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); ln.Close() })
	return ln.Addr().String()
}

func startLoopbackDNSTCP(t *testing.T, answerIP string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				req := make([]byte, binary.BigEndian.Uint16(hdr[:]))
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				rep := buildTXTReply(req, answerIP)
				frame := make([]byte, 2+len(rep))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(rep)))
				copy(frame[2:], rep)
				_, _ = conn.Write(frame)
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func startLoopbackDNSUDP(t *testing.T, answerIP string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		var buf [1500]byte
		for {
			n, addr, err := pc.ReadFrom(buf[:])
			if err != nil {
				return
			}
			rep := buildTXTReply(buf[:n], answerIP)
			_, _ = pc.WriteTo(rep, addr)
		}
	}()
	t.Cleanup(func() { pc.Close() })
	return pc.LocalAddr().String()
}

func buildTXTReply(req []byte, txtVal string) []byte {
	var msg dnsmessage.Message
	_ = msg.Unpack(req)
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 msg.ID,
			Response:           true,
			RecursionDesired:   msg.RecursionDesired,
			RecursionAvailable: true,
			RCode:              dnsmessage.RCodeSuccess,
		},
		Questions: msg.Questions,
	}
	if len(msg.Questions) > 0 {
		q := msg.Questions[0]
		resp.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name:  q.Name,
				Type:  dnsmessage.TypeTXT,
				Class: q.Class,
				TTL:   60,
			},
			Body: &dnsmessage.TXTResource{TXT: []string{txtVal}},
		}}
	}
	wire, _ := resp.Pack()
	return wire
}

func startLoopbackSTUN(t *testing.T, mapped netip.Addr) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		var buf [512]byte
		for {
			n, addr, err := pc.ReadFrom(buf[:])
			if err != nil {
				return
			}
			if n < 20 || binary.BigEndian.Uint16(buf[0:2]) != stunBindingRequest || binary.BigEndian.Uint32(buf[4:8]) != stunMagicCookie {
				continue
			}
			var txID [12]byte
			copy(txID[:], buf[8:20])
			resp := buildSTUNSuccessResponse(txID, mapped, 40000, true)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	t.Cleanup(func() { pc.Close() })
	return pc.LocalAddr().String()
}

func buildSTUNSuccessResponse(txID [12]byte, ip netip.Addr, port uint16, xored bool) []byte {
	var attr []byte
	if ip.Is4() {
		a4 := ip.As4()
		p := port
		if xored {
			p ^= uint16(stunMagicCookie >> 16)
			var c [4]byte
			binary.BigEndian.PutUint32(c[:], stunMagicCookie)
			for i := range 4 {
				a4[i] ^= c[i]
			}
		}
		attr = make([]byte, 12)
		if xored {
			binary.BigEndian.PutUint16(attr[0:2], stunAttrXorMapped)
		} else {
			binary.BigEndian.PutUint16(attr[0:2], stunAttrMapped)
		}
		binary.BigEndian.PutUint16(attr[2:4], 8)
		attr[5] = 0x01
		binary.BigEndian.PutUint16(attr[6:8], p)
		copy(attr[8:12], a4[:])
	} else {
		a16 := ip.As16()
		p := port
		if xored {
			p ^= uint16(stunMagicCookie >> 16)
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
			copy(mask[4:16], txID[:])
			for i := range 16 {
				a16[i] ^= mask[i]
			}
		}
		attr = make([]byte, 24)
		if xored {
			binary.BigEndian.PutUint16(attr[0:2], stunAttrXorMapped)
		} else {
			binary.BigEndian.PutUint16(attr[0:2], stunAttrMapped)
		}
		binary.BigEndian.PutUint16(attr[2:4], 20)
		attr[5] = 0x02
		binary.BigEndian.PutUint16(attr[6:8], p)
		copy(attr[8:24], a16[:])
	}
	pkt := make([]byte, 20+len(attr))
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingResponse)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(attr)))
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	copy(pkt[20:], attr)
	return pkt
}

// startLoopbackSOCKS5 启动最小 SOCKS5 (TCP CONNECT + UDP ASSOCIATE) 回环代理，用于真实测试经节点协议转发。
func startLoopbackSOCKS5(t *testing.T, rewrite map[string]string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				handleTestSOCKS5(conn, rewrite)
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	return ln.Addr().String()
}

func handleTestSOCKS5(c net.Conn, rewrite map[string]string) {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	_, _ = c.Write([]byte{5, 0})

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 {
		return
	}
	dstAddr := readSOCKS5Addr(c, req[3])
	if dstAddr == "" {
		return
	}
	switch req[1] {
	case 1: // CONNECT（严格限定仅允许本机回环或白名单映射目标，禁止任何外部出网连接）
		target := dstAddr
		if mapped, ok := rewrite[dstAddr]; ok {
			target = mapped
		} else if host, _, err := net.SplitHostPort(dstAddr); err != nil || host != "127.0.0.1" {
			_, _ = c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		up, err := net.DialTimeout("tcp", target, 2*time.Second)
		if err != nil {
			_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
		<-done
	case 3: // UDP ASSOCIATE
		udpLn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer udpLn.Close()
		uAddr := udpLn.LocalAddr().(*net.UDPAddr)
		reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(uAddr.Port >> 8), byte(uAddr.Port)}
		_, _ = c.Write(reply)
		go func() {
			var b [1]byte
			_, _ = c.Read(b[:])
			udpLn.Close()
		}()
		var buf [2048]byte
		for {
			n, from, err := udpLn.ReadFrom(buf[:])
			if err != nil {
				return
			}
			if n < 10 || buf[2] != 0 {
				continue
			}
			atyp := buf[3]
			var target string
			var payload []byte
			switch atyp {
			case 1: // IPv4
				if n < 10 {
					continue
				}
				ip := net.IP(buf[4:8]).String()
				port := binary.BigEndian.Uint16(buf[8:10])
				target = fmt.Sprintf("%s:%d", ip, port)
				payload = buf[10:n]
			default:
				continue
			}
			dialTarget := target
			if mapped, ok := rewrite[target]; ok {
				dialTarget = mapped
			} else if host, _, err := net.SplitHostPort(target); err != nil || host != "127.0.0.1" {
				continue
			}
			up, err := net.DialTimeout("udp", dialTarget, 2*time.Second)
			if err != nil {
				continue
			}
			_ = up.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = up.Write(payload)
			var rbuf [1500]byte
			rn, err := up.Read(rbuf[:])
			up.Close()
			if err != nil {
				continue
			}
			// 回包按客户端请求的原始目标地址回写 SOCKS5 UDP 头
			var resp bytes.Buffer
			resp.Write(buf[:10])
			resp.Write(rbuf[:rn])
			_, _ = udpLn.WriteTo(resp.Bytes(), from)
		}
	}
}

func readSOCKS5Addr(r io.Reader, atyp byte) string {
	switch atyp {
	case 1:
		var b [6]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return ""
		}
		return fmt.Sprintf("%s:%d", net.IP(b[:4]).String(), binary.BigEndian.Uint16(b[4:6]))
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return ""
		}
		b := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(r, b); err != nil {
			return ""
		}
		return fmt.Sprintf("%s:%d", string(b[:l[0]]), binary.BigEndian.Uint16(b[l[0]:]))
	case 4:
		var b [18]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return ""
		}
		return fmt.Sprintf("[%s]:%d", net.IP(b[:16]).String(), binary.BigEndian.Uint16(b[16:18]))
	}
	return ""
}
