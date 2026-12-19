package catalog

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func resolvedFeed(ips ...string) Network {
	return Network{Lookup: func(_ context.Context, _ string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip))
		}
		return out, nil
	}}
}

func TestSubscriptionFakeIPBoundary(t *testing.T) {
	const origin = "https://feeds.example/secret?key=demo"
	for _, tc := range []struct {
		label, origin, ips string
		allowed, proxied   bool
	}{
		{"public", origin, "8.8.8.8", true, false},
		{"fake", origin, "198.18.0.2", true, true},
		{"mixed", origin, "198.18.0.2 8.8.8.8", false, false},
		{"private", origin, "10.0.0.1", false, false},
		{"mapped private", origin, "198.19.1.1 ::ffff:192.168.0.1", false, false},
		{"reserved", origin, "192.0.2.2", false, false},
		{"local", "https://lan.local/token", "198.18.0.2", false, false},
		{"internal", "https://mail.corp.internal/path", "198.18.0.2", false, false},
		{"numeric", "https://198.18.1.1/", "198.18.0.2", false, false},
		{"hex address", "https://0x7f.0x1/", "198.18.0.2", false, false},
		{"odd port", "https://feed.example:8443/", "198.18.0.1", false, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			n := resolvedFeed(strings.Fields(tc.ips)...)
			calls := 0
			u, _ := url.Parse(tc.origin)
			tr, err := n.feedTransport(t.Context(), u, func(host string) uint16 {
				calls++
				if host != "feeds.example" {
					t.Fatal("leaked path or wrong host")
				}
				return 17890
			})
			if tc.allowed != (err == nil) || tc.proxied != (calls == 1) || tr != nil && (tr.Proxy != nil) != tc.proxied {
				t.Fatalf("unexpected route err=%v calls=%d", err, calls)
			}
		})
	}
	fake := resolvedFeed("198.18.1.2")
	u, _ := url.Parse(origin)
	if _, err := fake.feedTransport(t.Context(), u, nil); err != FeedFakeIP {
		t.Fatal("unrequested fallback", err)
	}
	if _, err := fake.feedTransport(t.Context(), u, func(string) uint16 { return 0 }); err != FeedFakeIP {
		t.Fatal("missing proxy", err)
	}
	fake.Self = func(_ string) bool { return true }
	if _, err := fake.feedTransport(t.Context(), u, func(string) uint16 { return 17890 }); err != FeedFakeIP {
		t.Fatal("proxy loop")
	}
	fake.Restricted = func(host string) bool { return host == "feeds.example" }
	if _, err := fake.feedTransport(t.Context(), u, func(string) uint16 { t.Fatal("protected host"); return 17890 }); err == nil {
		t.Fatal("company destination")
	}
	fake.Restricted = nil
	if _, err := fake.External(t.Context(), "tcp", "feeds.example:443"); err != Unsafe {
		t.Fatal("node dial was relaxed")
	}
}

func TestSubscriptionCONNECTOnlyDisclosesAuthority(t *testing.T) {
	// The proxy terminates only CONNECT. The path must remain inside the authenticated TLS session.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/user/secret?token=mock" || r.UserAgent() != "ClashforWindows/0.20.39" {
			t.Error("invalid request")
		}
		io.WriteString(w, "proxies: []")
	}))
	defer origin.Close()
	tunnel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || r.RequestURI != "example.com:443" || r.Host != "example.com:443" || r.Header.Get("Authorization") != "" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Referer") != "" {
			t.Error("unexpected CONNECT")
			w.WriteHeader(400)
			return
		}
		upstream, err := net.DialTimeout("tcp", origin.Listener.Addr().String(), time.Second)
		if err != nil {
			t.Error("local TLS fixture")
			return
		}
		defer upstream.Close()
		var rw *bufio.ReadWriter
		client, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("tunnel setup")
			return
		}
		defer client.Close()
		io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() { io.Copy(upstream, rw); upstream.Close() }()
		io.Copy(client, upstream)
	}))
	defer tunnel.Close()
	proxy := func(string) uint16 { return uint16(tunnel.Listener.Addr().(*net.TCPAddr).Port) }
	n := resolvedFeed("198.18.0.2")
	// The routing engine rejects STALE FAKE-IP when given the synthetic
	// IP. It should only receive the host; this address is never dialled.
	n.Restricted = func(host string) bool { return host == "198.18.0.2" }
	u, _ := url.Parse("https://example.com/user/secret?token=mock")
	tr, err := n.feedTransport(ctx, u, proxy)
	if err != nil || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatal("unsafe transport")
	}
	tr.TLSClientConfig.RootCAs = x509.NewCertPool()
	tr.TLSClientConfig.RootCAs.AddCert(origin.Certificate())
	if body, _, err := fetch(ctx, u, tr); err != nil || body != "proxies: []" {
		t.Fatal("expected verified, tunneled response", err)
	}
}

func TestSubscriptionDirectPinsOnlyCheckedAddresses(t *testing.T) {
	u, _ := url.Parse("https://feeds.example:8443/foo")
	bad := resolvedFeed("8.8.8.8", "1.1.1.1")
	bad.Restricted = func(h string) bool { return h == "1.1.1.1" }
	if _, err := bad.feedTransport(t.Context(), u, nil); err != Unsafe {
		t.Fatal("protected public address was allowed")
	}
	queries, dials := 0, 0
	var n Network
	n.Lookup = func(_ context.Context, h string) ([]netip.Addr, error) {
		queries++
		if h != "feeds.example" || queries > 1 {
			t.Fatal("re-resolved or unexpected host")
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	n.Dial = func(_ context.Context, _, h string) (net.Conn, error) {
		dials++
		if h != "8.8.8.8:8443" {
			t.Fatal("address not pinned")
		}
		return nil, FetchFailed
	}
	tr, err := n.feedTransport(t.Context(), u, func(string) uint16 { t.Fatal("unexpected system proxy"); return 0 })
	if err != nil || tr.Proxy != nil {
		t.Fatal("expected direct", err)
	}
	if _, err = tr.DialContext(t.Context(), "tcp", "other.example:8443"); err != Unsafe {
		t.Fatal("unrelated host allowed")
	}
	if _, err = tr.DialContext(t.Context(), "tcp", "feeds.example:8443"); err != FetchFailed || queries != 1 || dials != 1 {
		t.Fatal("unexpected direct dial")
	}
}
