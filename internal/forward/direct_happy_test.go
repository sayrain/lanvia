package forward

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"lanvia/internal/catalog"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

// MED-05 回归：NeedsIP 命中 DIRECT 时必须保留解析得到的完整多 IP 列表交由 dialDirectHappy，
// 当首个 IP 拨号失败时能顺利回退到第二个 IP，而不是只剩 ips[0] 直接失败。
func TestDirectNeedsIPPreservesAllResolvedAddressesForHappyEyeballs(t *testing.T) {
	cfg := policy.Config{
		Scene: policy.Follow,
		Mode:  "rule",
		Local: []policy.Rule{
			{ID: "r1", Kind: "IP-CIDR", Value: "203.0.113.0/24", Target: policy.Direct, Source: "local"},
		},
	}
	table, err := policy.Compile(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	firstIP := netip.MustParseAddr("203.0.113.10")
	secondIP := netip.MustParseAddr("203.0.113.20")
	var tried atomic.Uint32
	plan := &Plan{
		Table: table,
		Index: catalog.Index{},
		Network: catalog.Network{
			Lookup: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{firstIP, secondIP}, nil
			},
			Dial: func(_ context.Context, _, address string) (net.Conn, error) {
				if address == "203.0.113.10:443" {
					tried.Or(1)
					return nil, errors.New("first ip unreachable")
				}
				if address == "203.0.113.20:443" {
					tried.Or(2)
				}
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			},
		},
	}
	r := New(plan, vpn.New(nil), observe.New(observe.Archive{}))
	conn, err := r.Dial(context.Background(), policy.Destination{Host: "dual.example.test", Port: 443, Network: "tcp"})
	if err != nil {
		t.Fatalf("expected Happy Eyeballs fallback to second IP, got err=%v tried=%b", err, tried.Load())
	}
	_ = conn.Close()
	if tried.Load() != 3 {
		t.Fatalf("expected both resolved IPs tried, got %b", tried.Load())
	}
}

func TestDirectNeedsIPFiltersEachAddress(t *testing.T) {
	const host = "mixed.example.test"
	table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule", Local: []policy.Rule{
		{Kind: "IP-CIDR", Value: "203.0.113.1/32", Target: policy.Direct},
		{Kind: "IP-CIDR", Value: "192.0.2.0/24", Target: policy.Block},
		{Kind: "IP-CIDR", Value: "2001:db8::/32", Target: "edge"},
		{Kind: "DOMAIN", Value: host, Target: policy.Direct},
		{Kind: "MATCH", Target: policy.Block},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			ips := []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("192.0.2.2"),
				netip.MustParseAddr("2001:db8::3"), netip.MustParseAddr("198.51.100.4")}
			plan := &Plan{Table: table, Network: catalog.Network{
				Lookup: func(context.Context, string) ([]netip.Addr, error) { return ips, nil },
				Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
					switch addr {
					case "203.0.113.1:443":
						return nil, Unavailable
					case "198.51.100.4:443":
						a, b := net.Pipe()
						b.Close()
						return a, nil
					default:
						t.Errorf("non-direct address entered the race: %s", addr)
						return nil, Unavailable
					}
				},
			}}
			r := New(plan, vpn.New(nil), observe.New(observe.Archive{}))
			dest := policy.Destination{Host: host, Network: network, Port: 443}
			if !r.Decide(dest).NeedsIP {
				t.Fatal("fixture must trigger IP lookup")
			}
			trace, err := r.Probe(t.Context(), dest)
			if err != nil || trace.Exit != policy.Direct || trace.Decision.Rule != "DOMAIN "+host {
				t.Fatalf("wrong fallback or attribution: %+v, %v", trace, err)
			}
			ips = ips[:3]
			if _, err := r.Probe(t.Context(), dest); err == nil {
				t.Fatal("all eligible addresses failed")
			}
		})
	}
}

type racingConn struct {
	net.Conn
	closed atomic.Int32
}

func (c *racingConn) Close() error { c.closed.Add(1); return nil }

func TestDirectRaceClosesUnclaimedConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::2")}
		for range 20 {
			// Hold the first dial until both have succeeded. Only the winner
			// belongs to the caller, even if the losing dial ignores cancellation.
			var attempts atomic.Int32
			var pair [2]racingConn
			ready := make(chan struct{})
			winner, _, err := dialDirectHappy(t.Context(), ips, "tcp", 443, func(context.Context, string, string) (net.Conn, error) {
				i := attempts.Add(1) - 1
				if i == 1 {
					close(ready)
				}
				<-ready
				return &pair[i], nil
			})
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			for i := range pair {
				if got := pair[i].closed.Load(); (winner == &pair[i] && got != 0) || (winner != &pair[i] && got != 1) {
					t.Fatalf("winner=%t close count=%d", winner == &pair[i], got)
				}
			}
			winner.Close()
		}
	})
}
