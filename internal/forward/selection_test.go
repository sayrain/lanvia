package forward

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"lanvia/internal/catalog"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

// Lookups for a direct first choice must not leak to an unused fallback node.
func TestDirectFirstDoesNotResolveViaLaterMember(t *testing.T) {
	origin := echo(t)
	table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule", Selected: "other"}, []policy.Rule{
		{Kind: "IP-CIDR", Value: "203.0.113.0/24", Target: policy.Block},
		{Kind: "MATCH", Target: "final", Source: "feed"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var lookups, extra atomic.Int32
	server := start(t, &Plan{Table: table, Index: catalog.Index{
		Groups: map[string]catalog.Group{"final": {ID: "final", Kind: "fallback", Members: []string{policy.Direct, "other"}}},
		Nodes:  map[string]catalog.Node{"other": {ID: "other", Kind: "http", Server: "127.0.0.1", Port: 9911}},
	}, Network: catalog.Network{
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			lookups.Add(1)
			if host != "ordinary.test" {
				return nil, fmt.Errorf("unexpected lookup")
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
		},
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr != "192.0.2.10:443" {
				extra.Add(1)
				return nil, fmt.Errorf("unexpected dial")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp4", origin.Addr().String())
		},
	}}, vpn.New(nil))
	roundtrip(t, tunnel(t, server.Addr(), "ordinary.test:443"))
	if lookups.Load() != 1 || extra.Load() != 0 {
		t.Fatal("ignored DIRECT", lookups.Load(), extra.Load())
	}
}

func TestUDPCannotEscapeManualTCPOnlySelection(t *testing.T) {
	table, err := policy.Compile(policy.Config{Mode: "rule", Scene: policy.Follow}, []policy.Rule{
		{Kind: "DOMAIN-SUFFIX", Value: "relay.example", Target: "manual", Source: "fixture"},
		{Kind: "MATCH", Target: policy.Direct, Source: "fixture"},
	})
	if err != nil {
		t.Fatal(err)
	}
	idx := catalog.Index{Groups: map[string]catalog.Group{"manual": {ID: "manual", Kind: "select", Members: []string{"tcp-only", policy.Direct}}},
		Nodes: map[string]catalog.Node{"tcp-only": {ID: "tcp-only", Kind: "http", Server: "127.0.0.1", Port: 1}}}
	router := New(&Plan{Table: table, Index: idx, Network: catalog.Network{
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			t.Fatal("unexpected resolver call")
			return nil, Unavailable
		},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("unexpected network call")
			return nil, Unavailable
		},
	}}, vpn.New(nil), observe.New(observe.Archive{}))
	dst := policy.Destination{Host: "stun.relay.example", Network: "udp", Port: 3478}
	if hit := router.Decide(dst); hit.Target != "manual" || len(idx.CandidatesFor(hit.Target, "udp")) != 0 {
		t.Fatal("UDP must see an unavailable group", hit)
	}
	if c, err := router.Dial(t.Context(), dst); err != Unavailable || c != nil {
		t.Fatal("silently fell back to direct", err)
	}
	if paths := idx.CandidatesFor("manual", "tcp"); len(paths) != 1 || paths[0] != "tcp-only" {
		t.Fatal("TCP selection changed")
	}
}
