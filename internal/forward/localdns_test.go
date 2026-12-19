package forward

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

func TestLANResolverUsesOnlyRequiredLookups(t *testing.T) {
	for _, tc := range []struct {
		name, input, lookup string
		tun, needsIP, fail  bool
	}{
		{"system short", "printer", "printer", false, false, false},
		{"tunnel short", "printer", "printer.lab.example.test", true, false, false},
		{"fake address", "198.18.12.4", "printer.lab.example.test", true, false, false},
		{"exact suffix", "storage.lab.example.test", "storage.lab.example.test", true, false, false},
		{"private answer", "internal.example.test", "internal.example.test", true, true, false},
		{"DNS failure stays local", "printer", "printer.lab.example.test", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := []policy.Rule{{Kind: "IP-CIDR", Value: "192.168.0.0/16", Target: policy.Direct, NoResolve: true}, {Kind: "MATCH", Target: "proxy"}}
			if tc.needsIP {
				rules = append([]policy.Rule{{Kind: "GEOIP", Value: "CN", Target: "node"}}, rules...)
			}
			table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule", Selected: "proxy"}, rules)
			if err != nil {
				t.Fatal(err)
			}
			plan := &Plan{Table: table.WithLocalDNS(policy.LocalDNS{Search: []string{"lab.example.test", "other.test"}})}
			if tc.tun {
				plan.Expand = func(netip.Addr) string { return "printer" }
			}
			lookups, dials := 0, 0
			plan.Network.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
				lookups++
				if host != tc.lookup {
					t.Errorf("lookup %q want %q", host, tc.lookup)
				}
				if tc.fail {
					return nil, errors.New("no DNS reply")
				}
				return []netip.Addr{netip.MustParseAddr("10.0.2.3")}, nil
			}
			plan.Network.Dial = func(_ context.Context, network, address string) (net.Conn, error) {
				dials++
				if address != "10.0.2.3:443" || network != "tcp" {
					t.Fatal(network, address)
				}
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}
			r := New(plan, vpn.New(nil), observe.New(observe.Archive{}))
			dest := policy.Destination{Host: tc.input, Port: 443}
			if d := r.Decide(dest); d.NeedsIP != tc.needsIP || lookups != 0 || dials != 0 {
				t.Fatal("preview caused side effects", d)
			}
			conn, err := r.Dial(t.Context(), dest)
			if conn != nil {
				conn.Close()
			}
			if lookups != 1 || tc.fail && (err == nil || dials != 0) || !tc.fail && (err != nil || dials != 1) {
				t.Fatal(lookups, dials, err)
			}
		})
	}
}
