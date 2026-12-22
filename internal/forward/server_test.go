package forward

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"
	"lanvia/internal/catalog"
	"lanvia/internal/lab"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

func echo(t *testing.T) net.Listener {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return l
}
func start(t *testing.T, p *Plan, m *vpn.Manager) *Server {
	r := New(p, m, observe.New(observe.Archive{}))
	s, e := Listen(r, 0, func(netip.AddrPort, netip.AddrPort, string) (string, string) {
		return "demo-app", "/Applications/Demo.app/Contents/MacOS/demo-app"
	})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	return s
}
func tunnel(t *testing.T, addr, target string) net.Conn {
	t.Helper()
	c, e := net.DialTimeout("tcp", addr, 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	c.SetDeadline(time.Now().Add(6 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	resp, e := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if e != nil {
		c.Close()
		t.Fatal("HTTP handshake failed", e)
	}
	if resp.StatusCode != 200 {
		c.Close()
		return nil
	}
	return c
}
func roundtrip(t *testing.T, c net.Conn) {
	t.Helper()
	if c == nil {
		t.Fatal("connection refused")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	const message = "sample stream from a client"
	if _, e := io.WriteString(c, message); e != nil {
		t.Fatal(e)
	}
	data := make([]byte, len(message))
	if _, e := io.ReadFull(c, data); e != nil || string(data) != message {
		t.Fatal("echo", e)
	}
}
func wait(t *testing.T, m *vpn.Manager, phase string) vpn.State {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		s, _ := m.Snapshot()
		if s.Phase == phase {
			return s
		}
		select {
		case <-m.Changes():
		case <-ctx.Done():
			t.Fatalf("wanted %s got %+v", phase, s)
		}
	}
}
func TestThreeScenesOverMixedProxy(t *testing.T) {
	gateway, err := lab.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.Shutdown)
	m := vpn.New(vpn.Open(nil))
	t.Cleanup(m.Disconnect)
	local := echo(t)
	var lookups, blockedFallback, office, external atomic.Int32
	network := catalog.Network{Lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
		lookups.Add(1)
		if host != "git.corp.test" {
			t.Errorf("unexpected DNS %s", host)
		}
		return []netip.Addr{netip.MustParseAddr(lab.Server)}, nil
	}, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, lab.Server+":") {
			office.Add(1)
		} else if !strings.HasPrefix(addr, "192.168.1.13:") {
			blockedFallback.Add(1)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", local.Addr().String())
	}}
	// A second, independent HTTP CONNECT node makes the proxy exit observable.
	upstreamRules, _ := policy.Compile(policy.Config{Scene: "personal", Mode: "rule"}, nil)
	upstream := start(t, &Plan{Table: upstreamRules, Network: catalog.Network{
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.55")}, nil
		},
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			external.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp", local.Addr().String())
		},
	}}, m)
	_, port, _ := net.SplitHostPort(upstream.Addr())
	parsed, err := catalog.Parse("feed", fmt.Sprintf(`proxies:
 - {name: One, server: 127.0.0.1, type: http, port: %s}
proxy-groups:
 - {name: Abroad, type: select, proxies: [One]}
rules:
 - MATCH,Abroad
`, port), false)
	if err != nil {
		t.Fatal(err)
	}
	group, node := parsed.Groups[0], parsed.Nodes[0]
	plan := func(scene string) *Plan {
		table, err := policy.Compile(policy.Config{Scene: scene, Mode: "rule", Domains: []string{"corp.test"}, Networks: []string{"10.68.0.0/16"}}, parsed.Rules)
		if err != nil {
			t.Fatal(err)
		}
		n := network
		n.Dial = func(ctx context.Context, proto, addr string) (net.Conn, error) {
			if addr == upstream.Addr() {
				return (&net.Dialer{}).DialContext(ctx, proto, addr)
			}
			return network.Dial(ctx, proto, addr)
		}
		return &Plan{Table: table, Network: n, Index: catalog.Index{Nodes: map[string]catalog.Node{node.ID: node}, Groups: map[string]catalog.Group{group.ID: group}}}
	}
	s := start(t, plan(policy.Personal), m)
	ordinary := func() {
		roundtrip(t, tunnel(t, s.Addr(), "site.example:443"))
		roundtrip(t, tunnel(t, s.Addr(), "192.168.1.13:9100"))
	}
	blocked := func() {
		for _, target := range []string{"git.corp.test:22", "10.68.0.1:3306"} {
			if c := tunnel(t, s.Addr(), target); c != nil {
				c.Close()
				t.Fatal("unprotected intranet", target)
			}
		}
	}
	blocked()
	ordinary()
	s.router.Install(plan(policy.Office))
	roundtrip(t, tunnel(t, s.Addr(), "git.corp.test:22"))
	if lookups.Load() != 1 || office.Load() != 1 {
		t.Fatal("wrong local DNS or exit")
	}
	s.router.Install(plan(policy.Away))
	blocked()
	ordinary()
	p := vpn.Profile{ID: "intranet", Type: "easyconnect", Name: "work", Gateway: gateway.URL, Username: lab.User, CA: gateway.CA}
	if err = m.Start(p, vpn.Credentials{Password: lab.Password}, false); err != nil {
		t.Fatal(err)
	}
	state := wait(t, m, "otp")
	blocked()
	if err = m.Submit(state.Challenge, lab.OTP); err != nil {
		t.Fatal(err)
	}
	wait(t, m, "connected")
	roundtrip(t, tunnel(t, s.Addr(), "git.corp.test:22"))
	socks, e := proxy.SOCKS5("tcp", s.Addr(), nil, proxy.Direct)
	if e != nil {
		t.Fatal(e)
	}
	conn, e := socks.Dial("tcp", "db.corp.test:3306")
	if e != nil {
		t.Fatal(e)
	}
	roundtrip(t, conn)
	gateway.Drop()
	wait(t, m, "error")
	blocked()
	ordinary()
	if lookups.Load() != 1 || office.Load() != 1 || blockedFallback.Load() != 0 || external.Load() != 3 || gateway.Queries.Load() < 2 {
		t.Fatalf("exits: %d %d %d %d dns=%d", lookups.Load(), office.Load(), blockedFallback.Load(), external.Load(), gateway.Queries.Load())
	}
	usage := s.router.Ledger.Snapshot(true)
	if usage.Totals["exit:VPN"].Up == 0 || usage.Totals["node:"+node.ID].Down == 0 || usage.Totals["app:demo-app"].Down == 0 {
		t.Fatal("missing traffic attribution")
	}
}
func TestProxyHeaderIsolationAndLoop(t *testing.T) {
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy secret leaked")
		}
		io.WriteString(w, "local")
	}))
	defer dest.Close()
	table, _ := policy.Compile(policy.Config{Scene: "personal", Mode: "direct"}, nil)
	s := start(t, &Plan{Table: table}, vpn.New(nil))
	u, _ := url.Parse("http://" + s.Addr())
	u.User = url.UserPassword("test", "secret")
	client := http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}, Timeout: 3 * time.Second}
	res, e := client.Get(dest.URL)
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(body) != "local" {
		t.Fatal("plain HTTP", res.Status)
	}
	if c := tunnel(t, s.Addr(), s.Addr()); c != nil {
		c.Close()
		t.Fatal("proxy recursed")
	}
}

func TestLocalNodeResolvingToProxyIsRefused(t *testing.T) {
	table, _ := policy.Compile(policy.Config{Scene: policy.Personal, Mode: "global", Selected: "loop"}, nil)
	var dialed atomic.Bool
	network := catalog.Network{Lookup: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	},
		Dial: func(context.Context, string, string) (net.Conn, error) { dialed.Store(true); return nil, Unavailable }}
	r := New(&Plan{Table: table, Network: network, Index: catalog.Index{Nodes: map[string]catalog.Node{"loop": {ID: "loop", Server: "alias.test", Port: 14392, Kind: "http"}}}}, vpn.New(nil), observe.New(observe.Archive{}))
	r.setAddress("127.0.0.1:14392")
	_, err := r.Dial(t.Context(), policy.Destination{Host: "example.test", Port: 443})
	if err == nil || dialed.Load() {
		t.Fatal("resolved proxy loop reached OS dial")
	}
}
func TestLearningOfficeResourcesKeepsUnrelatedConnections(t *testing.T) {
	book := observe.New(observe.Archive{})
	table, _ := policy.Compile(policy.Config{Scene: policy.Away, Mode: "rule"}, nil)
	r := New(&Plan{Table: table}, vpn.New(nil), book)
	var publicClosed, privateClosed atomic.Bool
	pub := book.Begin(observe.Entry{Host: "public.test", Port: 443, Network: "tcp", Group: "DIRECT", Exit: "DIRECT"}, func() { publicClosed.Store(true) })
	priv := book.Begin(observe.Entry{Host: "git.office.test", Port: 443, Network: "tcp", Group: "DIRECT", Exit: "DIRECT"}, func() { privateClosed.Store(true) })
	defer pub.Finish()
	defer priv.Finish()
	table, _ = policy.Compile(policy.Config{Scene: policy.Away, Mode: "rule", Domains: []string{"office.test"}}, nil)
	r.Install(&Plan{Table: table})
	if !privateClosed.Load() || publicClosed.Load() {
		t.Fatal("protection change reset the wrong connections")
	}
}
