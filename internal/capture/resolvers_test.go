package capture

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
)

// An IPv6 router often advertises its link-local address next to an IPv4 DNS
// server. The resolver must stay on the original interface, never the tunnel.
func TestBoundNetworkResolvers(t *testing.T) {
	for _, tc := range []struct {
		name      string
		addresses []string
		v6        int
		want      string
	}{
		{"dual stack router", []string{"192.0.2.53", "fe80::1"}, 6, "192.0.2.53"},
		{"IPv4 only", []string{"2001:db8::53", "192.0.2.53"}, 0, "192.0.2.53"},
		{"only scoped v6", []string{"fe80::1"}, 6, "fe80::1%6"},
		{"local on v4 service", []string{"fe80::53"}, 0, "fe80::53%4"},
		{"mixed invalid and physical", []string{"198.18.0.1", "127.0.0.1", "0.0.0.0", "::", "192.0.2.53"}, 6, "192.0.2.53"},
		{"explicit scope", []string{"fe80::53%6"}, 6, "fe80::53%6"},
		{"wrong scope ignored", []string{"fe80::53%12", "192.0.2.53"}, 6, "192.0.2.53"},
		{"no usable server", []string{"fe80::1%7", "198.18.0.1", "::1", "ff02::1"}, 6, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := fakeDevice(t)
			d.physical.DNS = nil
			d.physical.V6 = tc.v6
			for _, s := range tc.addresses {
				d.physical.DNS = append(d.physical.DNS, netip.MustParseAddr(s))
			}
			pipe := d.physical.Bind
			var calls, bad atomic.Int32
			d.physical.Bind = func(ctx context.Context, index int, network string, a netip.AddrPort) (net.Conn, error) {
				calls.Add(1)
				wantIndex := 4
				if a.Addr().Is6() && tc.v6 != 0 {
					wantIndex = tc.v6
				}
				if a.Addr().String() != tc.want || a.Port() != 53 || index != wantIndex {
					bad.Add(1)
					return nil, syscall.ENETUNREACH
				}
				if a.Addr().Is6() {
					index = 6
				}
				return pipe(ctx, index, network, a)
			}
			s, err := Prepare(d, newRouter(t), nil, nil)
			if s != nil {
				defer s.Close()
			}
			if tc.want == "" {
				if !errors.Is(err, Resolver) || d.closed.Load() != 1 || d.applied.Load() != 0 || calls.Load() != 0 {
					t.Fatal("missing DNS must fail before commit", err)
				}
				return
			}
			if err != nil {
				t.Fatal("valid physical DNS rejected", err)
			}
			if err = s.Commit(); err != nil || calls.Load() != 0 {
				t.Fatal("commit must not probe", err)
			}
			n := s.Network()
			ips, err := n.Resolve(t.Context(), "host.example.test")
			if err != nil || len(ips) != 1 || ips[0].String() != "203.0.113.23" || bad.Load() != 0 || calls.Load() == 0 {
				t.Fatal(err, ips, calls.Load(), bad.Load())
			}
			count := calls.Load()
			for _, endpoint := range []string{"[fe80::1%6]:443", "[fe80::1]:53", "[fe80::1%6]:53", "[fe80::1%7]:53"} {
				if conn, err := n.Direct(t.Context(), "udp", endpoint); err == nil {
					conn.Close()
					t.Fatal("link-local scope escaped DNS transport")
				}
			}
			if calls.Load() != count {
				t.Fatal("unexpected upstream call")
			}
		})
	}
}
