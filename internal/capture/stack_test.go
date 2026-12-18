package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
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
	server, err := New(r, nil, func(source, dest netip.AddrPort, network string) string { return "fixture" })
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
