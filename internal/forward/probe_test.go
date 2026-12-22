package forward

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"lanvia/internal/catalog"
	"lanvia/internal/observe"
	"lanvia/internal/vpn"
)

func TestProbeUsesOnlyOriginalLookup(t *testing.T) {
	public := netip.MustParseAddr("8.8.8.8")
	fake := netip.MustParseAddr("198.19.1.2")
	for _, tt := range []struct {
		name               string
		ips                []netip.Addr
		lookupErr, dialErr error
		want               string
	}{
		{"fake", []netip.Addr{fake}, nil, nil, "probe_fake_ip"},
		{"mixed", []netip.Addr{public, fake}, nil, nil, "probe_fake_ip"},
		{"private", []netip.Addr{public, netip.MustParseAddr("10.1.1.1")}, nil, nil, "probe_blocked"},
		{"empty", nil, nil, nil, "probe_dns"},
		{"resolver", nil, errors.New("sensitive local DNS details"), nil, "probe_dns"},
		{"timeout", []netip.Addr{public}, nil, context.DeadlineExceeded, "probe_timeout"},
		{"refused", []netip.Addr{public}, nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "probe_refused"},
		{"connect", []netip.Addr{public}, nil, errors.New("sensitive local error"), "probe_connect"},
		{"tls", []netip.Addr{public}, nil, nil, "probe_tls"},
		{"ok", []netip.Addr{public}, nil, nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := catalog.Node{ID: "n", Feed: "f", Server: "edge.example", Port: 443, TLS: tt.name == "tls"}
			calls, dials := 0, 0
			p := &Plan{Index: catalog.Index{Nodes: map[string]catalog.Node{n.ID: n}}, Remote: map[string]bool{n.Feed: true}}
			p.Network.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
				calls++
				if host != n.Server {
					t.Fatal("unexpected lookup")
				}
				return tt.ips, tt.lookupErr
			}
			p.Network.Dial = func(_ context.Context, network, endpoint string) (net.Conn, error) {
				dials++
				if network != "tcp" || endpoint != net.JoinHostPort(public.String(), "443") {
					t.Fatal("unverified dial")
				}
				if tt.dialErr != nil {
					return nil, tt.dialErr
				}
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}
			r := New(p, vpn.New(nil), observe.New(observe.Archive{}))
			h := r.Check(t.Context(), n, false)
			wantDials := 0
			if len(tt.ips) == 1 && tt.ips[0] == public {
				wantDials = 1
			}
			if h.Error != tt.want || h.Checked <= 0 || (h.Latency > 0) != (tt.want == "") || calls != 1 || dials != wantDials {
				t.Errorf("got %+v, lookups=%d, dials=%d, want %q and %d dials", h, calls, dials, tt.want, wantDials)
			}
		})
	}
}

func TestProbeURL204RoundTrip(t *testing.T) {
	public := netip.MustParseAddr("8.8.8.8")
	n := catalog.Node{ID: "n1", Feed: "f", Kind: "http", Server: "edge.example", Port: 8080}
	p := &Plan{Index: catalog.Index{Nodes: map[string]catalog.Node{n.ID: n}}, Remote: map[string]bool{n.Feed: true}}
	p.Network.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{public}, nil
	}
	p.Network.Dial = func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			buf := make([]byte, 1024)
			_, _ = b.Read(buf)
			_, _ = b.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			_, _ = b.Read(buf)
			_, _ = b.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"))
		}()
		return a, nil
	}
	r := New(p, vpn.New(nil), observe.New(observe.Archive{}))
	h := r.Check(t.Context(), n, true)
	if h.Error != "" || h.Latency <= 0 {
		t.Fatalf("url-test probe failed: %+v", h)
	}
}

func TestProbeURLRejectsNon204Status(t *testing.T) {
	public := netip.MustParseAddr("8.8.8.8")
	for _, tc := range []struct {
		name string
		resp string
	}{
		{"200-portal", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"},
		{"301-redirect", "HTTP/1.1 301 Moved Permanently\r\nLocation: http://captive.example/\r\nContent-Length: 0\r\n\r\n"},
		{"302-captive", "HTTP/1.1 302 Found\r\nLocation: http://login.example/\r\nContent-Length: 0\r\n\r\n"},
		{"403-blocked", "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := catalog.Node{ID: "n1", Feed: "f", Kind: "http", Server: "edge.example", Port: 8080}
			p := &Plan{Index: catalog.Index{Nodes: map[string]catalog.Node{n.ID: n}}, Remote: map[string]bool{n.Feed: true}}
			p.Network.Lookup = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{public}, nil
			}
			p.Network.Dial = func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					buf := make([]byte, 1024)
					_, _ = b.Read(buf)
					_, _ = b.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
					_, _ = b.Read(buf)
					_, _ = b.Write([]byte(tc.resp))
				}()
				return a, nil
			}
			r := New(p, vpn.New(nil), observe.New(observe.Archive{}))
			h := r.Check(t.Context(), n, true)
			if h.Error != "probe_status" || h.Latency != 0 {
				t.Fatalf("%s 应返回 probe_status，实际 %+v", tc.name, h)
			}
		})
	}
}
