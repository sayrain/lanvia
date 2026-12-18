package forward

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"lanvia/internal/catalog"
	"lanvia/internal/lab"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

// Exercise the current application's single rule set without the old scene
// switch. The direct and proxy exits have separate resolver and dial counters.
// All outbound sockets terminate on loopback or inside the simulated tunnel.
func TestOneRuleSetAcrossVPNConnection(t *testing.T) {
	gateway, err := lab.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.Shutdown)
	manager := vpn.New(vpn.Open(nil))
	t.Cleanup(manager.Disconnect)
	local := echo(t)
	var directDNS, directDial, nodeDNS, nodeDial atomic.Int32
	target := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", local.Addr().String())
	}

	plain, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "direct"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	node := start(t, &Plan{Table: plain, Network: catalog.Network{
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			nodeDNS.Add(1)
			if host != "docs.corp.test" && host != "site.example" {
				return nil, fmt.Errorf("unexpected proxy name %s", host)
			}
			return []netip.Addr{netip.MustParseAddr("203.0.113.55")}, nil
		},
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			nodeDial.Add(1)
			if addr != "203.0.113.55:443" {
				return nil, fmt.Errorf("unexpected node target %s", addr)
			}
			return target(ctx)
		},
	}}, vpn.New(nil))
	_, port, _ := net.SplitHostPort(node.Addr())
	feed, err := catalog.Parse("daily", fmt.Sprintf(`proxies:
  - {name: Local, type: http, server: 127.0.0.1, port: %s}
proxy-groups:
  - {name: Normal, type: select, proxies: [Local]}
rules:
  - DOMAIN,git.corp.test,DIRECT
  - DOMAIN-SUFFIX,example.cn,DIRECT
  - IP-CIDR,10.68.0.0/16,DIRECT,no-resolve
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - MATCH,Normal
`, port), false)
	if err != nil {
		t.Fatal(err)
	}
	table, err := policy.Compile(policy.Config{
		Scene: policy.Follow, Mode: "rule", Domains: []string{"corp.test"}, Networks: []string{"10.68.0.0/16"},
		Local: []policy.Rule{{ID: "restricted", Kind: "DOMAIN", Value: "private.corp.test", Target: policy.Block}},
	}, feed.Rules)
	if err != nil {
		t.Fatal(err)
	}
	group, member := feed.Groups[0], feed.Nodes[0]
	server := start(t, &Plan{Table: table, Index: catalog.Index{
		Groups: map[string]catalog.Group{group.ID: group}, Nodes: map[string]catalog.Node{member.ID: member},
	}, Network: catalog.Network{
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			directDNS.Add(1)
			switch host {
			case "git.corp.test":
				return []netip.Addr{netip.MustParseAddr(lab.Server)}, nil
			case "news.example.cn":
				return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
			}
			return nil, fmt.Errorf("unexpected local DNS name %s", host)
		},
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr == node.Addr() {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
			}
			directDial.Add(1)
			switch addr {
			case lab.Server + ":22", lab.Server + ":5432", "192.168.1.13:9100", "192.0.2.10:443":
				return target(ctx)
			}
			return nil, fmt.Errorf("unexpected direct target %s", addr)
		},
	}}, manager)

	counts := func() [5]int32 {
		return [5]int32{directDNS.Load(), directDial.Load(), nodeDNS.Load(), nodeDial.Load(), gateway.Queries.Load()}
	}
	check := func(stage string, online bool) {
		t.Helper()
		before := counts()
		for _, addr := range []string{"git.corp.test:22", "docs.corp.test:443", lab.Server + ":5432", "news.example.cn:443", "site.example:443", "192.168.1.13:9100"} {
			roundtrip(t, tunnel(t, server.Addr(), addr))
		}
		private := tunnel(t, server.Addr(), "private.corp.test:443")
		want := [5]int32{2, 4, 2, 2, 0}
		if online {
			roundtrip(t, private)
			want = [5]int32{1, 2, 1, 1, 3}
		} else if private != nil {
			private.Close()
			t.Fatalf("%s: explicit local rejection ignored", stage)
		}
		delta := counts()
		for i := range delta {
			delta[i] -= before[i]
		}
		if delta != want {
			t.Fatalf("%s: DNS and exit counts %v, want %v", stage, delta, want)
		}
	}
	check("office", false)
	profile := vpn.Profile{ID: "demo", Type: "easyconnect", Name: "sample", Gateway: gateway.URL, Username: lab.User, CA: gateway.CA}
	if err := manager.Start(profile, vpn.Credentials{Password: lab.Password}, false); err != nil {
		t.Fatal(err)
	}
	challenge := wait(t, manager, "otp")
	check("waiting", false)
	if err := manager.Submit(challenge.Challenge, lab.OTP); err != nil {
		t.Fatal(err)
	}
	wait(t, manager, "connected")
	check("connected", true)
	manager.Disconnect()
	check("disconnected", false)
}
