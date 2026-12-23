package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mipstack"
	"golang.org/x/net/dns/dnsmessage"
	"lanvia/internal/catalog"
	"lanvia/internal/forward"
	"lanvia/internal/lab"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

func virtualHost(t *testing.T, r *forward.Router) (*mipstack.Stack, *Stack) {
	t.Helper()
	host, err := mipstack.New(mipstack.Config{MTU: MTU, LocalAddresses: []netip.Prefix{netip.MustParsePrefix("198.18.0.2/32"), netip.MustParsePrefix("fd7a:6c61:6e76:6961::2/128")}})
	if err != nil {
		t.Fatal(err)
	}
	if err = host.Start(); err != nil {
		t.Fatal(err)
	}
	server, err := New(r, nil, func(source, dest netip.AddrPort, network string) (string, string) {
		return "fixture", "/Applications/Fixture.app/Contents/MacOS/fixture"
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan bool, 2)
	go func() {
		defer func() { done <- true }()
		buf := make([]byte, 65535)
		for {
			n, err := server.Packet(buf)
			if err != nil {
				return
			}
			if _, err = host.Write([][]byte{buf[:n]}, 0); err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- true }()
		buf := make([]byte, 65535)
		sizes := []int{0}
		for {
			n, err := host.Read([][]byte{buf}, sizes, 0)
			if err != nil {
				return
			}
			if n > 0 && server.Inject(buf[:sizes[0]]) != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		server.Close()
		host.Close()
		for range 2 {
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Error("packet loop stuck")
			}
		}
	})
	return host, server
}
func question(t *testing.T, host *mipstack.Stack, protocol, name string, v6, denied bool) netip.Addr {
	t.Helper()
	qtype := dnsmessage.TypeA
	dns := netip.MustParseAddrPort("198.18.0.1:53")
	if v6 {
		qtype = dnsmessage.TypeAAAA
		dns = netip.MustParseAddrPort("[fd7a:6c61:6e76:6961::1]:53")
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 3344, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: qtype, Class: dnsmessage.ClassINET}}}
	data, e := q.Pack()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	var c net.Conn
	if protocol == "tcp" {
		c, e = host.DialTCP(ctx, "tcp", netip.AddrPort{}, dns)
		data = append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)
	} else {
		c, e = host.DialUDP(ctx, "udp", netip.AddrPort{}, dns)
	}
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, e = c.Write(data); e != nil {
		t.Fatal(e)
	}
	answer := make([]byte, 4096)
	n := 0
	if protocol == "tcp" {
		var header [2]byte
		if _, e = io.ReadFull(c, header[:]); e != nil {
			t.Fatal(e)
		}
		n, e = io.ReadFull(c, answer[:binary.BigEndian.Uint16(header[:])])
	} else {
		n, e = c.Read(answer)
	}
	if e != nil {
		t.Fatal(e)
	}
	var m dnsmessage.Message
	if m.Unpack(answer[:n]) != nil || !m.Response || m.ID != q.ID || len(m.Questions) != 1 || len(m.Additionals) != 0 {
		t.Fatal("invalid DNS reply")
	}
	if denied {
		if m.RCode != dnsmessage.RCodeRefused || len(m.Answers) != 0 {
			t.Fatal("DNS must fail closed")
		}
		return netip.Addr{}
	}
	if len(m.Answers) != 1 || m.Answers[0].Header.TTL > 30 {
		t.Fatal("invalid answer")
	}
	if v6 {
		return netip.AddrFrom16(m.Answers[0].Body.(*dnsmessage.AAAAResource).AAAA)
	}
	return netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A)
}
func exercise(t *testing.T, host *mipstack.Stack, network string, ip netip.Addr, port uint16, deny bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	target := netip.AddrPortFrom(ip, port)
	var c net.Conn
	var e error
	if network == "tcp" {
		c, e = host.DialTCP(ctx, "tcp", netip.AddrPort{}, target)
	} else {
		c, e = host.DialUDP(ctx, "udp", netip.AddrPort{}, target)
	}
	if deny {
		if e == nil || errors.Is(e, context.DeadlineExceeded) {
			t.Fatal("connection not actively rejected")
		}
		return
	}
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	for i := 1; i <= 3; i++ {
		body := bytes.Repeat([]byte("payload"), 41*i)
		if _, e = c.Write(body); e != nil {
			t.Fatal(e)
		}
		buf := make([]byte, len(body))
		if _, e = io.ReadFull(c, buf); e != nil || !bytes.Equal(body, buf) {
			t.Fatalf("bad %s reply %v", network, e)
		}
	}
}
func TestVirtualIngressTCPUDPAndIPv6(t *testing.T) {
	table, _ := policy.Compile(policy.Config{Scene: policy.Away, Mode: "rule", Domains: []string{"office.test"}, Networks: []string{"192.168.1.0/24", "fd23::/48"}}, nil)
	var lookups, dials atomic.Int32
	r := forward.New(&forward.Plan{Table: table, Network: catalog.Network{
		Lookup: func(_ context.Context, n string) ([]netip.Addr, error) {
			if n != "www.example.test" {
				t.Errorf("DNS disclosure %s", n)
				return nil, forward.Blocked
			}
			lookups.Add(1)
			return []netip.Addr{netip.MustParseAddr("203.0.113.4")}, nil
		},
		Dial: func(_ context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		},
	}}, vpn.New(nil), observe.New(observe.Archive{}))
	host, s := virtualHost(t, r)
	for _, v6 := range []bool{true, false} {
		question(t, host, "udp", "git.office.test", v6, true)
		question(t, host, "tcp", "git.office.test", v6, true)
		ip := question(t, host, "udp", "www.example.test", v6, false)
		if !Synthetic(ip) || s.names.lookup(ip) != "www.example.test" || question(t, host, "tcp", "www.example.test", v6, false) != ip {
			t.Fatal("unstable Fake-IP")
		}
		exercise(t, host, "tcp", ip, 443, false)
		exercise(t, host, "udp", ip, 4242, false)
	}
	for _, target := range []string{"192.168.1.5", "fd23::84", "198.18.0.1", "fd7a:6c61:6e76:6961::1"} {
		exercise(t, host, "tcp", netip.MustParseAddr(target), 5432, true)
	}
	if lookups.Load() != 4 || dials.Load() != 4 {
		t.Fatal("wrong DNS or exit", lookups.Load(), dials.Load())
	}
	if r.Ledger.Snapshot(true).Totals["app:fixture"].Down == 0 {
		t.Fatal("missing process attribution")
	}
}
func connectedSimulation(t *testing.T) (*lab.Gateway, *vpn.Manager) {
	t.Helper()
	g, err := lab.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Shutdown)
	m := vpn.New(vpn.Open(nil))
	t.Cleanup(m.Disconnect)
	p := vpn.Profile{Type: "easyconnect", ID: "corp", Name: "Test", Gateway: g.URL, CA: g.CA, Username: lab.User}
	if err = m.Start(p, vpn.Credentials{Password: lab.Password}, false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	for {
		a, _ := m.Snapshot()
		if a.Phase == "connected" {
			break
		}
		if a.Phase == "otp" {
			if err = m.Submit(a.Challenge, lab.OTP); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case <-m.Changes():
		case <-ctx.Done():
			t.Fatal("missing tunnel")
		}
	}
	return g, m
}

func TestCachedFakeIPAfterDisconnect(t *testing.T) {
	g, m := connectedSimulation(t)
	table, _ := policy.Compile(policy.Config{Scene: policy.Away, Mode: "global", Selected: "DIRECT", Domains: []string{"corp.test"}}, nil)
	r := forward.New(&forward.Plan{Table: table, Network: catalog.Network{Lookup: func(context.Context, string) ([]netip.Addr, error) {
		t.Error("public DNS fallback")
		return nil, forward.Blocked
	}}}, m, observe.New(observe.Archive{}))
	host, _ := virtualHost(t, r)
	fake := question(t, host, "udp", "git.corp.test", true, false)
	exercise(t, host, "tcp", fake, 22, false)
	if g.Queries.Load() != 1 {
		t.Fatal("not using company resolver", g.Queries.Load())
	}
	m.Disconnect()
	question(t, host, "udp", "git.corp.test", true, true)
	exercise(t, host, "tcp", fake, 22, true)
}

// The same cached v4 or v6 fake address must follow the current rule after
// disconnect. A direct rule uses local resolution, a rejection uses no DNS.
func TestCachedFakeIPReturnsToOrdinaryRules(t *testing.T) {
	g, m := connectedSimulation(t)
	table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule", Domains: []string{"corp.test"},
		Local: []policy.Rule{{ID: "restricted", Kind: "DOMAIN", Value: "private.corp.test", Target: policy.Block}}},
		[]policy.Rule{{Kind: "DOMAIN", Value: "git.corp.test", Target: policy.Direct}, {Kind: "MATCH", Target: policy.Block}})
	if err != nil {
		t.Fatal(err)
	}
	var lookups, dials atomic.Int32
	router := forward.New(&forward.Plan{Table: table, Network: catalog.Network{
		Lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
			lookups.Add(1)
			if name != "git.corp.test" {
				return nil, forward.Blocked
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.31")}, nil
		},
		Dial: func(_ context.Context, network, addr string) (net.Conn, error) {
			dials.Add(1)
			if network != "tcp" || addr != "192.0.2.31:22" {
				return nil, forward.Blocked
			}
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(b, b) }()
			return a, nil
		},
	}}, m, observe.New(observe.Archive{}))
	host, _ := virtualHost(t, router)
	var cached [][2]netip.Addr
	for _, v6 := range []bool{false, true} {
		git := question(t, host, "udp", "git.corp.test", v6, false)
		private := question(t, host, "tcp", "private.corp.test", v6, false)
		cached = append(cached, [2]netip.Addr{git, private})
		exercise(t, host, "tcp", git, 22, false)
		exercise(t, host, "tcp", private, 22, false)
	}
	if g.Queries.Load() != 4 || lookups.Load() != 0 || dials.Load() != 0 {
		t.Fatal("wrong resolver while online", g.Queries.Load(), lookups.Load(), dials.Load())
	}
	m.Disconnect()
	for _, pair := range cached {
		exercise(t, host, "tcp", pair[0], 22, false)
		exercise(t, host, "tcp", pair[1], 22, true)
		question(t, host, "udp", "private.corp.test", pair[1].Is6(), true)
	}
	if g.Queries.Load() != 4 || lookups.Load() != 2 || dials.Load() != 2 {
		t.Fatal("stale VPN or unauthorized query", g.Queries.Load(), lookups.Load(), dials.Load())
	}
}

func TestEnterpriseDNSOverridesLANResolver(t *testing.T) {
	_, m := connectedSimulation(t)
	lan := policy.DefaultLAN()
	lan.Resolvers = []policy.DomainResolver{
		{Domain: "office.test", Servers: []string{"192.168.1.53"}},
		{Domain: "other.test", Servers: []string{"10.23.0.53"}},
	}
	table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule", LAN: lan,
		Domains: []string{"corp.office.test"}, Networks: []string{"10.23.0.0/16"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var attempts int
	r := forward.New(&forward.Plan{Table: table, Network: catalog.Network{
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			attempts++
			if addr != "192.168.1.53:53" {
				t.Errorf("unexpected physical resolver %s", addr)
			}
			return nil, forward.Unavailable
		},
		ExchangeDNS: func(context.Context, []byte) ([]byte, error) {
			t.Error("unexpected fallback to physical DNS")
			return nil, forward.Unavailable
		},
	}}, m, observe.New(observe.Archive{}))
	names := NewNames()
	check := func(host string, want int) {
		t.Helper()
		for _, typ := range []uint16{64, 65, 16} {
			attempts = 0
			q := buildDNSQuery(1, host, typ)
			if host == "git.corp.office.test" && needsAsyncDNS(r, q) != (want != 0) {
				t.Errorf("%s type %d: wrong async resolver choice", host, typ)
			}
			var answer dnsmessage.Message
			if answer.Unpack(names.answerCtx(t.Context(), r, q, "")) != nil ||
				answer.RCode != dnsmessage.RCodeSuccess || len(answer.Answers) != 0 || attempts != want {
				t.Errorf("%s type %d: physical attempts=%d, want %d, answer=%+v", host, typ, attempts, want, answer)
			}
		}
	}
	check("git.corp.office.test", 0)
	if _, err := r.ForwardDNS(t.Context(), "git.corp.office.test", buildDNSQuery(1, "git.corp.office.test", 65)); err == nil || attempts != 0 {
		t.Error("raw DNS forwarding did not enforce the enterprise route")
	}
	check("printer.office.test", 1)
	check("printer.other.test", 0) // the resolver itself is inside the VPN
	m.Disconnect()
	check("git.corp.office.test", 1)
}

func TestDedicatedDNSRespectsSelectedRoute(t *testing.T) {
	const host = "printer.office.test"
	lan := policy.DefaultLAN()
	lan.Resolvers = []policy.DomainResolver{{Domain: "office.test", Servers: []string{"192.168.1.53"}}}
	table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule", LAN: lan, Local: []policy.Rule{
		{Kind: "DOMAIN", Value: host, Target: "name"},
		{Kind: "IP-CIDR", Value: "192.168.1.53/32", Target: "server"},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, server string
		async        bool
		attempts     int
	}{
		{policy.Direct, policy.Direct, true, 1},
		{"fallback", policy.Direct, false, 0},
		{policy.Direct, "fallback", true, 0},
	} {
		t.Run(tc.name+"-"+tc.server, func(t *testing.T) {
			index := catalog.Index{
				Nodes: map[string]catalog.Node{"edge": {ID: "edge", UDP: false}},
				Groups: map[string]catalog.Group{
					"name":     {Kind: "select", Members: []string{"fallback", policy.Direct}},
					"server":   {Kind: "select", Members: []string{"fallback", policy.Direct}},
					"fallback": {Kind: "fallback", Members: []string{"edge", policy.Direct}},
				},
				Choices: map[string]string{"name": tc.name, "server": tc.server},
			}
			attempts := 0
			r := forward.New(&forward.Plan{Table: table, Index: index, Network: catalog.Network{
				Dial: func(context.Context, string, string) (net.Conn, error) {
					attempts++
					return nil, forward.Unavailable
				},
			}}, vpn.New(nil), observe.New(observe.Archive{}))
			q := buildDNSQuery(1, host, 65)
			async := needsAsyncDNS(r, q)
			NewNames().answerCtx(t.Context(), r, q, "")
			if async != tc.async || attempts != tc.attempts {
				t.Fatalf("async=%t, physical attempts=%d", async, attempts)
			}
		})
	}
}

func TestFakeIPBypassAndNonAddressForwarding(t *testing.T) {
	table, err := policy.Compile(policy.Config{
		Scene: policy.Follow,
		Mode:  "rule",
		LAN:   &policy.LANConfig{Enabled: true, Target: policy.Direct, Bypass: []string{"*.lan"}},
	}, []policy.Rule{{Kind: "MATCH", Target: policy.Direct}})
	if err != nil {
		t.Fatal(err)
	}
	var forwarded atomic.Int32
	realIP := netip.MustParseAddr("192.0.2.77")
	router := forward.New(&forward.Plan{
		Table: table,
		Network: catalog.Network{
			Lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
				if name == "captive.apple.com" || name == "nas.lan" {
					return []netip.Addr{realIP}, nil
				}
				return nil, forward.Unavailable
			},
			ExchangeDNS: func(_ context.Context, req []byte) ([]byte, error) {
				forwarded.Add(1)
				reply := append([]byte(nil), req...)
				if len(reply) >= 4 {
					reply[2] |= 0x80
				}
				return reply, nil
			},
		},
	}, vpn.New(nil), observe.New(observe.Archive{}))
	d := NewNames()
	// 1. 旁路域名返回真实 IP 而非 Fake-IP
	q := buildDNSQuery(0x1122, "captive.apple.com", 1)
	resp := d.answerCtx(t.Context(), router, q, "")
	if len(resp) < 16 {
		t.Fatalf("bypass answer failed: len=%d", len(resp))
	}
	gotIP, valid := netip.AddrFromSlice(resp[len(resp)-4:])
	if !valid || gotIP != realIP {
		t.Fatalf("expected real IP %v, got %v", realIP, gotIP)
	}
	// 2. 非 A/AAAA（如 TXT=16）查询直接转发上游
	txt := buildDNSQuery(0x3344, "example.com", 16)
	resp2 := d.answerCtx(t.Context(), router, txt, "")
	if len(resp2) < 12 || forwarded.Load() != 1 {
		t.Fatalf("TXT forward failed: len=%d forwarded=%d", len(resp2), forwarded.Load())
	}
	// 3. 普通域名仍分配 Fake-IP，且超 1 小时未活跃的最旧槽位可安全淘汰
	a1, ok1 := d.assign("one.example", false)
	a2, ok2 := d.assign("two.example", false)
	if !ok1 || !ok2 || !a1.IsValid() || !a2.IsValid() {
		t.Fatalf("assign failed: %v %v", a1, a2)
	}
	d.mu.Lock()
	oldID := d.forward["one.example"]
	d.usedAt[oldID] = time.Now().Unix() - 7200
	evicted, ok := d.evictOldestLocked(time.Now().Unix())
	d.mu.Unlock()
	if !ok || evicted != oldID || d.lookup(a1) != "" || d.lookup(a2) != "two.example" {
		t.Fatalf("LRU eviction unexpected state: ok=%v evicted=%d a1=%q a2=%q", ok, evicted, d.lookup(a1), d.lookup(a2))
	}
}

// WebRTC STUN 域名必须始终分配 Fake-IP，且走代理/待判定的公网域名的 HTTPS/SVCB/TXT 等非 A/AAAA 查询绝不能泄漏给物理 DNS。
func TestWebRTCAndProxiedNonAddressDNSNeverLeak(t *testing.T) {
	table, err := policy.Compile(policy.Config{
		Scene: policy.Follow,
		Mode:  "rule",
	}, []policy.Rule{
		{Kind: "DOMAIN-SUFFIX", Value: "direct.cn", Target: policy.Direct},
		{Kind: "GEOIP", Value: "CN", Target: policy.Direct},
		{Kind: "MATCH", Target: "proxy"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var physicalLookups, physicalExchanges atomic.Int32
	router := forward.New(&forward.Plan{
		Table: table,
		Network: catalog.Network{
			Lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
				physicalLookups.Add(1)
				return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil
			},
			ExchangeDNS: func(_ context.Context, req []byte) ([]byte, error) {
				physicalExchanges.Add(1)
				reply := append([]byte(nil), req...)
				if len(reply) >= 4 {
					reply[2] |= 0x80
				}
				return reply, nil
			},
		},
	}, vpn.New(nil), observe.New(observe.Archive{}))
	d := NewNames()
	for _, host := range []string{"stun.l.google.com", "stun1.l.google.com", "stun.cloudflare.com"} {
		if table.BypassFakeIP(host) {
			t.Fatalf("STUN host %s must not bypass Fake-IP", host)
		}
		q := buildDNSQuery(0x2211, host, 1)
		if needsAsyncDNS(router, q) {
			t.Fatalf("STUN A query %s must stay synchronous Fake-IP", host)
		}
		resp := d.answerCtx(t.Context(), router, q, "")
		if len(resp) < 16 {
			t.Fatalf("missing Fake-IP answer for %s", host)
		}
		gotIP, valid := netip.AddrFromSlice(resp[len(resp)-4:])
		if !valid || !Synthetic(gotIP) {
			t.Fatalf("expected synthetic Fake-IP for %s, got %v", host, gotIP)
		}
	}
	// 浏览器访问境外/未知站点发出的 Type 65 (HTTPS) / Type 16 (TXT) 严禁透传物理 DNS。
	for _, qtype := range []uint16{65, 64, 16} {
		q := buildDNSQuery(0x5566, "browserleaks.com", qtype)
		if needsAsyncDNS(router, q) {
			t.Fatalf("proxied non-address query type %d must not trigger physical DNS", qtype)
		}
		resp := d.answerCtx(t.Context(), router, q, "")
		if len(resp) < 12 {
			t.Fatalf("expected empty NOERROR reply for qtype %d", qtype)
		}
	}
	if physicalLookups.Load() != 0 || physicalExchanges.Load() != 0 {
		t.Fatalf("DNS leak detected: lookups=%d exchanges=%d", physicalLookups.Load(), physicalExchanges.Load())
	}
	// 明确命中 DIRECT 的域名仍允许透传非 A/AAAA 查询。
	directTXT := buildDNSQuery(0x7788, "mail.direct.cn", 16)
	if !needsAsyncDNS(router, directTXT) {
		t.Fatal("explicit direct non-address query should still forward")
	}
	_ = d.answerCtx(t.Context(), router, directTXT, "")
	if physicalExchanges.Load() != 1 {
		t.Fatalf("expected direct TXT exchange=1, got %d", physicalExchanges.Load())
	}
}

func buildDNSQuery(id uint16, name string, qtype uint16) []byte {
	out := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	return out
}

// 关闭代理 IPv6（默认）时，TUN DNS 对走代理或待判定域名的 AAAA 查询必须返回空 NOERROR，
// 仅对明确直连或企业 VPN 域名保留双栈 Fake-IPv6，防止浏览器经随机 IPv6 池访问境外站点。
func TestTUNBlocksProxyAAAAWhenIPv6Disabled(t *testing.T) {
	feed, err := catalog.Parse("daily", `proxies:
  - {name: SG, type: http, server: 127.0.0.1, port: 8080}
proxy-groups:
  - {name: Proxy, type: select, proxies: [SG]}
rules:
  - DOMAIN-SUFFIX,direct.cn,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
`, false)
	if err != nil {
		t.Fatal(err)
	}
	table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule"}, feed.Rules)
	if err != nil {
		t.Fatal(err)
	}
	group, member := feed.Groups[0], feed.Nodes[0]
	router := forward.New(&forward.Plan{
		Table:          table,
		BlockProxyIPv6: true,
		Index: catalog.Index{
			Groups: map[string]catalog.Group{group.ID: group},
			Nodes:  map[string]catalog.Node{member.ID: member},
		},
	}, vpn.New(nil), observe.New(observe.Archive{}))

	names := NewNames()
	// 代理/待判定公网域名：A 返回 Fake-IPv4，AAAA 返回空 NOERROR（0 条答案）。
	var msg dnsmessage.Message
	respA := names.answerCtx(t.Context(), router, buildDNSQuery(0x1001, "claude.ai", uint16(dnsmessage.TypeA)), "")
	if err := msg.Unpack(respA); err != nil || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 1 {
		t.Fatalf("expected 1 Fake-IPv4 answer for proxied A query, err=%v answers=%d", err, len(msg.Answers))
	}
	var msgAAAA dnsmessage.Message
	respAAAA := names.answerCtx(t.Context(), router, buildDNSQuery(0x1002, "claude.ai", uint16(dnsmessage.TypeAAAA)), "")
	if err := msgAAAA.Unpack(respAAAA); err != nil || msgAAAA.RCode != dnsmessage.RCodeSuccess || len(msgAAAA.Answers) != 0 {
		t.Fatalf("expected empty NOERROR for proxied AAAA query, err=%v rcode=%v answers=%d", err, msgAAAA.RCode, len(msgAAAA.Answers))
	}
	// 明确直连域名：AAAA 仍正常返回 Fake-IPv6，不受影响。
	var directAAAA dnsmessage.Message
	respDirect := names.answerCtx(t.Context(), router, buildDNSQuery(0x1003, "www.direct.cn", uint16(dnsmessage.TypeAAAA)), "")
	if err := directAAAA.Unpack(respDirect); err != nil || directAAAA.RCode != dnsmessage.RCodeSuccess || len(directAAAA.Answers) != 1 {
		t.Fatalf("expected direct domain AAAA to still get Fake-IPv6, err=%v answers=%d", err, len(directAAAA.Answers))
	}
}
