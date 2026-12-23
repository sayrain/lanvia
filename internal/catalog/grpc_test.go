package catalog

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
)

func TestGRPCSubscription(t *testing.T) {
	const source = `proxies:
 - {name: A, type: vless, server: edge.example, port: 443, uuid: ` + labUUID + `, tls: true, servername: virtual.example, network: grpc, grpc-opts: {grpc-service-name: private-service, grpc-user-agent: private-client, ping-interval: 30}, alpn: [h2, http/1.1], udp: true}
 - {name: B, type: trojan, server: edge.example, port: 443, password: private-password, network: grpc}
 - {name: C, type: vmess, server: edge.example, port: 443, uuid: ` + labUUID + `, alterId: 0, tls: true, network: grpc, grpc-opts: {grpc-service-name: /private-path/Stream}}
proxy-groups:
 - {name: Group, type: select, proxies: [A, B, C]}
rules:
 - MATCH,Group
`
	for _, remote := range []bool{false, true} {
		f := Feed{ID: "feed", Name: "demo", Text: source}
		if remote {
			f.URL = "https://provider.example/feed"
		}
		if err := f.Validate(); err != nil {
			t.Fatal(err)
		}
		p := f.Parsed
		if len(p.Nodes) != 3 || p.Skipped != 0 || len(p.Groups) != 1 || len(p.Groups[0].Members) != 3 ||
			len(p.Rules) != 1 || p.Rules[0].Target != p.Groups[0].ID {
			t.Fatal("missing gRPC nodes, group or rule")
		}
		if p.Nodes[0].GRPCPing != 30 || p.Nodes[1].GRPCPing != 0 {
			t.Fatal("per-node gRPC ping interval lost")
		}
		raw, err := json.Marshal(p)
		if err != nil || bytes.Count(raw, []byte(`"grpc":true`)) != 3 {
			t.Fatal("gRPC label missing")
		}
		for _, s := range []string{"private-", "virtual.example", "edge.example", labUUID} {
			if bytes.Contains(raw, []byte(s)) {
				t.Fatal("private transport settings in preview")
			}
		}
		sealed, err := f.SealedSource()
		if err != nil || !strings.Contains(sealed, "private-service") || !strings.Contains(sealed, "private-client") || !strings.Contains(sealed, "/private-path/Stream") {
			t.Fatal("missing transport settings in sealed source")
		}
		again, err := Parse(f.ID, sealed, remote)
		if err != nil || !slices.Equal(again.Nodes, p.Nodes) {
			t.Fatal("gRPC changed after reload")
		}
	}
}

func TestGRPCRejectsUnsupportedOptions(t *testing.T) {
	const node = "name: Test, type: vmess, server: edge.example, port: 443, uuid: " + labUUID
	for _, options := range []string{
		"network: grpc, tls: false", "network: tcp, grpc-opts: {grpc-service-name: x}",
		"network: grpc, tls: true, ws-opts: {path: /}",
		"network: grpc, tls: true, alpn: [http/1.1]",
		"network: grpc, tls: true, grpc-opts: invalid",
		"network: grpc, tls: true, grpc-opts: {grpc-service-name: [x]}",
		"network: grpc, tls: true, grpc-opts: {headers: {Cookie: private}}",
		"network: grpc, tls: true, grpc-opts: {grpc-service-name: '//foreign.test'}",
		"network: grpc, tls: true, grpc-opts: {grpc-service-name: '/%0d%0aFoo'}",
		"network: grpc, tls: true, grpc-opts: {grpc-service-name: '/%09Foo'}",
		"network: grpc, tls: true, grpc-opts: {grpc-service-name: '/a/../b'}",
		"network: grpc, tls: true, grpc-opts: {grpc-service-name: '/x?q=1'}",
		"network: grpc, tls: true, grpc-opts: {grpc-user-agent: \"bad\\r\\nX-Test: x\"}",
		"network: grpc, tls: true, grpc-opts: {mode: multi}",
		"network: grpc, tls: true, grpc-opts: {ping-interval: -1}",
		"network: grpc, tls: true, grpc-opts: {max-streams: 4}",
	} {
		p, err := Parse("f", "proxies: [{"+node+", "+options+"}]", true)
		if err != Empty || p.Skipped != 1 {
			t.Errorf("unexpected acceptance: %s", options)
		}
	}
	for _, fields := range []string{"type: http, tls: true", "type: socks5, tls: true", "type: trojan, password: test, tls: false", "type: vless, uuid: " + labUUID + ", tls: true, flow: xtls-rprx-vision"} {
		_, err := Parse("f", "proxies: [{name: X, server: edge.example, port: 443, network: grpc, "+fields+"}]", true)
		if err != Empty {
			t.Errorf("unsupported combination: %s", fields)
		}
	}
}

// Test peer uses the wire format directly, independent of the client codec.
type grpcTestPeer struct {
	net.Conn
	r    *bufio.Reader
	w    http.ResponseWriter
	left int
}

func (c *grpcTestPeer) Close() error { return nil }
func (c *grpcTestPeer) Read(p []byte) (int, error) {
	if c.left == 0 {
		var header [6]byte
		if _, err := io.ReadFull(c.r, header[:]); err != nil {
			return 0, err
		}
		length, err := binary.ReadUvarint(c.r)
		if err != nil || length == 0 || length > 65536 || header[0] != 0 || header[5] != 0x0a ||
			uint64(binary.BigEndian.Uint32(header[1:])) != length+1+uint64(len(binary.AppendUvarint(nil, length))) {
			return 0, Invalid
		}
		c.left = int(length)
	}
	n, err := c.r.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}
func (c *grpcTestPeer) Write(p []byte) (int, error) {
	frame := binary.AppendUvarint([]byte{0x0a}, uint64(len(p)))
	frame = append(frame, p...)
	if _, err := c.w.Write(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(frame)))); err != nil {
		return 0, err
	}
	n, err := c.w.Write(frame)
	c.w.(http.Flusher).Flush()
	if err != nil || n != len(frame) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func grpcTestServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}
func grpcLocalNode(t *testing.T, s *httptest.Server, fields string) Node {
	t.Helper()
	src := fmt.Sprintf("proxies: [{name: Test, server: 127.0.0.1, port: %d, network: grpc, tls: true, skip-cert-verify: true, udp: true, %s}]", s.Listener.Addr().(*net.TCPAddr).Port, fields)
	p, err := Parse("lab", src, false)
	if err != nil {
		t.Fatal(err)
	}
	return p.Nodes[0]
}

func TestGRPCStream(t *testing.T) {
	for _, tc := range []struct{ config, path string }{
		{"", "/GunService/Tun"},
		{", grpc-opts: null", "/GunService/Tun"},
		{", grpc-opts: {grpc-service-name: demo.Service}", "/demo.Service/Tun"},
		{", grpc-opts: {grpc-service-name: /custom/method, grpc-user-agent: example-client}", "/custom/method"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			s := grpcTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.TLS == nil || r.TLS.ServerName != "virtual.example" || r.ProtoMajor != 2 || r.Host != "virtual.example" || r.URL.Path != tc.path ||
					r.Method != "POST" || r.Header.Get("Te") != "trailers" || r.Header.Get("Content-Type") != "application/grpc" || r.Header.Get("Cookie") != "" ||
					tc.path == "/custom/method" && r.UserAgent() != "example-client" {
					t.Error("gRPC request metadata")
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Trailer", "Grpc-Status")
				peer := &grpcTestPeer{r: bufio.NewReader(r.Body), w: w}
				// Do not send HTTP headers before the client's first message.
				_, _ = io.CopyBuffer(peer, peer, make([]byte, 7000))
				w.Header().Set("Grpc-Status", "0")
			})
			n := grpcLocalNode(t, s, "type: trojan, password: test, sni: virtual.example"+tc.config)
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			conn, err := n.Reach(ctx, Network{}, false)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			cancel() // successful streams outlive the dial context
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			conn.SetReadDeadline(time.Now())
			if _, err = conn.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("stream did not time out", err)
			}
			conn.SetReadDeadline(time.Now().Add(4 * time.Second))
			for _, size := range []int{1, 127, 128, 16376, 65536, 3} {
				body := bytes.Repeat([]byte{byte(size + 1)}, size)
				if _, err = conn.Write(body); err != nil {
					t.Fatal("write", err)
				}
				got := make([]byte, size)
				if _, err = io.ReadFull(conn, got); err != nil || !bytes.Equal(body, got) {
					t.Fatal("read", size, err)
				}
			}
			if err = conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if _, err = conn.Read(make([]byte, 1)); err != io.EOF {
				t.Fatal("unclean gRPC close", err)
			}
		})
	}
}

func TestGRPCProxyDatagrams(t *testing.T) {
	for _, kind := range []string{"vless", "trojan", "vmess"} {
		t.Run(kind, func(t *testing.T) {
			done := make(chan error, 1)
			s := grpcTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Trailer", "Grpc-Status")
				defer w.Header().Set("Grpc-Status", "0")
				peer := &grpcTestPeer{r: bufio.NewReader(r.Body), w: w}
				if kind == "vmess" {
					h := new(echoHandler)
					service := vmess.NewService[string](h)
					defer service.Close()
					if err := service.UpdateUsers([]string{"test"}, []string{labUUID}, []int{0}); err != nil {
						done <- err
						return
					}
					if err := service.NewConnection(t.Context(), peer, M.Socksaddr{}, nil); err != nil {
						done <- err
						return
					}
					done <- h.err
					return
				}
				done <- serveStream(peer, Node{Kind: kind, Password: "demo"})
			})
			fields := "type: " + kind + ", uuid: " + labUUID
			if kind == "trojan" {
				fields = "type: trojan, password: demo"
			}
			node := grpcLocalNode(t, s, fields)
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			c, err := node.OpenDatagram(ctx, Network{}, false, "mirror.test:4443")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			exchangePackets(t, c)
			select {
			case err = <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func TestGRPCURLProbe(t *testing.T) {
	s := grpcTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		peer := &grpcTestPeer{r: bufio.NewReader(r.Body), w: w}
		req, err := vless.ReadRequest(peer)
		if err != nil || req.Destination.String() != "www.gstatic.com:80" || req.Command != vmess.CommandTCP {
			t.Error("missing inner VLESS request", err)
			return
		}
		h, err := http.ReadRequest(bufio.NewReader(peer))
		if err != nil || h.URL.Path != "/generate_204" {
			t.Error("missing 204 request", err)
			return
		}
		_, _ = peer.Write([]byte("\x00\x00HTTP/1.1 204 No Content\r\n\r\n"))
		w.Header().Set("Grpc-Status", "0")
	})
	n := grpcLocalNode(t, s, "type: vless, uuid: "+labUUID+", flow: '', encryption: none")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if result := n.ProbeURL(ctx, Network{}, false); result.Error != "" {
		t.Fatal(result.Error)
	}
	n.Insecure = false
	if result := n.Probe(ctx, Network{}, false); result.Error != "probe_certificate" {
		t.Fatal("untrusted certificate accepted", result.Error)
	}
}

func TestGRPCRejectsInvalidResponses(t *testing.T) {
	for _, tc := range []struct {
		name, body, status, trailer string
	}{
		{"nonzero status", "", "12", ""},
		{"missing status", "", "", ""},
		{"bad trailer", "", "0", "13"},
		{"compressed", "\x01\x00\x00\x00\x03\x0a\x01x", "", "0"},
		{"oversized", "\x00\x00\x40\x00\x01", "", "0"},
		{"truncated", "\x00\x00\x00\x00\x03\x0a", "", "0"},
		{"wrong field", "\x00\x00\x00\x00\x03\x12\x01x", "", "0"},
		{"bad protobuf length", "\x00\x00\x00\x00\x03\x0a\x02x", "", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{
				ProtoMajor: 2, StatusCode: http.StatusOK,
				Header:  http.Header{"Content-Type": {"application/grpc"}, "Grpc-Status": {tc.status}},
				Body:    io.NopCloser(strings.NewReader(tc.body)),
				Trailer: http.Header{"Grpc-Status": {tc.trailer}},
			}
			var out bytes.Buffer
			if err := receiveGRPC(&out, resp); err != errGRPC || out.Len() != 0 {
				t.Fatal("invalid response forwarded or reported as success", err)
			}
		})
	}
}

func TestGRPCNoFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	h1 := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("gRPC attempted HTTP/1.1")
	}))
	defer h1.Close()
	n := grpcLocalNode(t, h1, "type: trojan, password: test")
	if c, err := n.Reach(ctx, Network{}, false); err == nil {
		c.Close()
		t.Fatal("connection accepted without HTTP/2")
	}
	for _, tc := range []struct{ content, status string }{{"text/html", "0"}, {"application/grpc", "12"}} {
		s := grpcTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", tc.content)
			w.Header().Set("Grpc-Status", tc.status)
		})
		n := grpcLocalNode(t, s, "type: trojan, password: test")
		c, err := n.Reach(ctx, Network{}, false)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		_, readErr := c.Read(make([]byte, 1))
		_, writeErr := c.Write([]byte("test"))
		c.Close()
		if !errors.Is(readErr, errGRPC) || !errors.Is(writeErr, errGRPC) {
			t.Fatal("lost remote failure on stream read or write", readErr, writeErr)
		}
		if result := n.ProbeURL(ctx, Network{}, false); result.Error != "probe_grpc" {
			t.Fatal("wrong service or non-gRPC endpoint", result.Error)
		}
	}
}

func TestGRPCDialAndClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	started, stopped := make(chan struct{}), make(chan struct{})
	s := grpcTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		close(started)
		// A stalled peer has not even sent response headers.
		select {
		case <-r.Context().Done():
			close(stopped)
		case <-ctx.Done():
		}
	})
	n := grpcLocalNode(t, s, "type: trojan, password: test, sni: virtual.example")
	n.Server = "edge.example"
	lookups, dials := 0, 0
	network := Network{
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			lookups++
			if host != n.Server {
				return nil, Unsafe
			}
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials++
			if addr != fmt.Sprintf("93.184.216.34:%d", n.Port) {
				return nil, Unsafe
			}
			return new(net.Dialer).DialContext(ctx, network, s.Listener.Addr().String())
		},
	}
	c, err := n.Reach(ctx, network, true)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("RPC never started")
	}
	c.Close()
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("Close did not cancel stalled RPC")
	}
	if lookups != 1 || dials != 1 {
		t.Fatal("gRPC must use only the approved node socket")
	}
}

func TestGRPCNullOptionsAndAuthorityDefaultPort(t *testing.T) {
	// 1. YAML 中 grpc-opts 字段为 null / ~ 时不应作为字面量发出或丢弃节点
	const src = `proxies:
 - {name: NullOpts, type: trojan, server: edge.example, port: 443, password: p, network: grpc, grpc-opts: {grpc-service-name: ~, grpc-user-agent: null, ping-interval: null, max-streams: null}}
`
	parsed, err := Parse("f", src, true)
	if err != nil || len(parsed.Nodes) != 1 {
		t.Fatalf("expected null grpc-opts to parse cleanly, got err=%v nodes=%d", err, len(parsed.Nodes))
	}
	if parsed.Nodes[0].GRPCUserAgent != "" || parsed.Nodes[0].GRPCPing != 0 {
		t.Fatalf("unexpected non-empty null option values: ua=%q ping=%d", parsed.Nodes[0].GRPCUserAgent, parsed.Nodes[0].GRPCPing)
	}

	// 2. 443 端口且未显式配 sni 时 :authority 不应携带 :443；非 443 端口无 sni 时保留 :port
	for _, tc := range []struct {
		name     string
		port     uint16
		sni      string
		wantHost string
	}{
		{name: "443无SNI省略默认端口", port: 443, sni: "", wantHost: "edge.example"},
		{name: "非443无SNI保留端口", port: 8443, sni: "", wantHost: "edge.example:8443"},
		{name: "显式SNI保持原样", port: 8443, sni: "virtual.example", wantHost: "virtual.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			gotHost := make(chan string, 1)
			s := grpcTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				select {
				case gotHost <- r.Host:
				default:
				}
				<-r.Context().Done()
			})
			n := grpcLocalNode(t, s, "type: trojan, password: test")
			n.Server = "edge.example"
			n.Port = tc.port
			n.SNI = tc.sni
			network := Network{
				Lookup: func(context.Context, string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
				},
				Dial: func(ctx context.Context, netw, _ string) (net.Conn, error) {
					return new(net.Dialer).DialContext(ctx, netw, s.Listener.Addr().String())
				},
			}
			c, err := n.Reach(ctx, network, true)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			select {
			case h := <-gotHost:
				if h != tc.wantHost {
					t.Fatalf("authority host = %q, want %q", h, tc.wantHost)
				}
			case <-ctx.Done():
				t.Fatal("timed out waiting for gRPC request")
			}
		})
	}
}
