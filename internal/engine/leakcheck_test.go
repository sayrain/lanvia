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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"lanvia/internal/catalog"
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

func TestLeakCheckEndToEndModesAndFallbacks(t *testing.T) {
	tlsCert := makeSelfSignedLoopbackCert(t)

	// 1. 代理侧与直连侧 HTTPS trace 服务器
	proxyTraceAddr := startLoopbackTraceServer(t, tlsCert, "198.51.100.42", "JP", "NRT")
	directTraceAddr := startLoopbackTraceServer(t, tlsCert, "203.0.113.9", "CN", "SHA")

	// 2. 代理侧 DNS TCP 53 + DoH 443 + 直连侧 UDP 53 服务器
	proxyDNSTCPAddr := startLoopbackDNSTCP(t, "198.51.100.53")
	proxyDNSDoHAddr := startLoopbackDoH(t, tlsCert, "198.51.100.54")
	directDNSUDPAddr := startLoopbackDNSUDP(t, "203.0.113.53")

	// 3. 代理侧与直连侧 STUN UDP 服务器
	proxySTUNAddr := startLoopbackSTUN(t, netip.MustParseAddr("198.51.100.42"))
	directSTUNAddr := startLoopbackSTUN(t, netip.MustParseAddr("203.0.113.9"))

	// 4. 启动本地真实 SOCKS5（支持 TCP + UDP）代理节点，把目标映射到代理侧回环端点
	socksAddr := startLoopbackSOCKS5(t, map[string]string{
		directTraceAddr: proxyTraceAddr,
		directSTUNAddr:  proxySTUNAddr,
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
			{server: proxyDNSTCPAddr, name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET},
		},
		dnsProxyDoH: []dohQueryTarget{
			{addr: proxyDNSDoHAddr, serverName: "127.0.0.1", hostHeader: "127.0.0.1", path: "/dns-query", name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET},
		},
		dnsDirectServer: directDNSUDPAddr,
		dnsDirectTarget: dnsQueryTarget{name: "o-o.myaddr.l.google.com.", class: dnsmessage.ClassINET},
		stunEndpoints:   []string{directSTUNAddr},
		insecureTLS:     true,
		timeout:         4 * time.Second,
	}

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

		if exitIP["status"] != "safe" || exitIP["proxyIP"] != "198.51.100.42" || exitIP["proxyLoc"] != "JP" || exitIP["directIP"] != "203.0.113.9" {
			t.Fatalf("unexpected exitIP: %#v", exitIP)
		}
		if dns["status"] != "partial" || dns["proxyDNS"] != "198.51.100.53" || dns["method"] != "tcp" || dns["directDNS"] != "203.0.113.53" {
			t.Fatalf("unexpected dns: %#v", dns)
		}
		if ipv6["status"] != "safe" {
			t.Fatalf("unexpected ipv6: %#v", ipv6)
		}
		if webrtc["status"] != "warning" || webrtc["directStunIP"] != "203.0.113.9" || webrtc["proxyStunIP"] != "198.51.100.42" {
			t.Fatalf("expected WebRTC warning under system proxy only, got %#v", webrtc)
		}
	})

	t.Run("开启 TUN 且节点支持 UDP 时四项全部安全无泄漏", func(t *testing.T) {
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
		if report["ipv6"].(event)["status"] != "safe" {
			t.Fatalf("unexpected ipv6: %#v", report["ipv6"])
		}
		webrtc := report["webrtc"].(event)
		if webrtc["status"] != "safe" || webrtc["proxyStunIP"] != "198.51.100.42" {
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
		if dns["status"] != "safe" || dns["proxyDNS"] != "198.51.100.54" || dns["method"] != "doh" {
			t.Fatalf("expected DoH fallback 198.51.100.54, got %#v", dns)
		}
	})

	t.Run("代理出口 DNS 与本地直连 DNS 一致时准确报告 DNS 泄漏", func(t *testing.T) {
		leakedDNS := startLoopbackDNSTCP(t, "203.0.113.53")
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

	t.Run("开启 TUN 但节点未开启 UDP 时判定无公网泄漏且不回退直连", func(t *testing.T) {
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
		if webrtc["status"] != "safe" || webrtc["proxyStunIP"] != "" || webrtc["nodeUDP"] != false {
			t.Fatalf("expected blocked UDP safe status under TUN, got %#v", webrtc)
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
			report["dns"].(event)["status"] != "direct" ||
			report["webrtc"].(event)["status"] != "direct" {
			t.Fatalf("expected direct statuses, got %#v", report)
		}
	})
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
	case 1: // CONNECT
		target := dstAddr
		if mapped, ok := rewrite[dstAddr]; ok {
			target = mapped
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
