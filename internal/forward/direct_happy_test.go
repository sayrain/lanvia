package forward

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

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
	tried := map[string]bool{}
	plan := &Plan{
		Table: table,
		Index: catalog.Index{},
		Network: catalog.Network{
			Lookup: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{firstIP, secondIP}, nil
			},
			Dial: func(_ context.Context, _, address string) (net.Conn, error) {
				tried[address] = true
				if address == "203.0.113.10:443" {
					return nil, errors.New("first ip unreachable")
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
		t.Fatalf("expected Happy Eyeballs fallback to second IP, got err=%v tried=%v", err, tried)
	}
	_ = conn.Close()
	if !tried["203.0.113.10:443"] || !tried["203.0.113.20:443"] {
		t.Fatalf("expected both resolved IPs tried, got %v", tried)
	}
}
