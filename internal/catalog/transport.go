package catalog

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

// Probe uses the actual first-hop handshake. No third-party URL, proxy
// authentication request or additional DNS check is involved.
func (n Node) Probe(ctx context.Context, netw Network, remote bool) Health {
	start := time.Now()
	c, reason := n.handshake(ctx, netw, remote)
	h := Health{Checked: start.Unix(), Error: reason}
	if c != nil {
		h.Latency = max(1, int(time.Since(start).Milliseconds()))
		c.Close()
	}
	return h
}

// ProbeURL 通过节点隧道执行标准 HTTP 204 端到端真延迟探测（Clash 风格 url-test）。
func (n Node) ProbeURL(ctx context.Context, netw Network, remote bool) Health {
	start := time.Now()
	c, reason := n.transport(ctx, netw, remote)
	if reason != "" {
		return Health{Checked: start.Unix(), Error: reason}
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	until := time.Now().Add(6 * time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(until) {
		until = limit
	}
	_ = c.SetDeadline(until)
	stream, err := n.request(c, "www.gstatic.com:80")
	if err != nil || stream == nil {
		c.Close()
		return Health{Checked: start.Unix(), Error: probeError(ctx, err)}
	}
	defer stream.Close()
	req := &http.Request{
		Method:     http.MethodGet,
		URL:        &url.URL{Path: "/generate_204"},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Host:       "www.gstatic.com",
		Header:     http.Header{"Connection": {"close"}, "User-Agent": {"Lanvia"}},
	}
	if err := req.Write(stream); err != nil {
		return Health{Checked: start.Unix(), Error: probeError(ctx, err)}
	}
	br := bufio.NewReader(io.LimitReader(stream, 8<<10))
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return Health{Checked: start.Unix(), Error: probeError(ctx, err)}
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return Health{Checked: start.Unix(), Error: "probe_status"}
	}
	return Health{Checked: start.Unix(), Latency: max(1, int(time.Since(start).Milliseconds()))}
}

func probeError(ctx context.Context, err error) string {
	var netErr net.Error
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return "probe_timeout"
	}
	if errors.Is(err, errGRPC) {
		return "probe_grpc"
	}
	return "probe_connect"
}

func (n Node) Reach(ctx context.Context, netw Network, remote bool) (net.Conn, error) {
	c, reason := n.transport(ctx, netw, remote)
	if reason != "" {
		return nil, FetchFailed
	}
	return c, nil
}

func (n Node) transport(ctx context.Context, netw Network, remote bool) (net.Conn, string) {
	c, reason := n.handshake(ctx, netw, remote)
	if reason != "" || !n.GRPC {
		return c, reason
	}
	stream, err := n.openGRPC(ctx, c)
	if err != nil {
		c.Close()
		return nil, "probe_grpc"
	}
	return stream, ""
}

// TLSServerName returns the effective certificate name, including the implicit
// server fallback. Both names have already been normalized while parsing.
func (n Node) TLSServerName() string {
	if n.SNI != "" {
		return n.SNI
	}
	return n.Server
}

func (n Node) handshake(ctx context.Context, netw Network, remote bool) (net.Conn, string) {
	if n.GRPC && (!n.TLS || n.WS) {
		return nil, "probe_grpc"
	}
	c, reason := netw.dialNode(ctx, "tcp", n.Endpoint(), remote)
	if reason != "" {
		return nil, reason
	}
	if n.TLS {
		cfg := &tls.Config{ServerName: n.TLSServerName(), MinVersion: tls.VersionTLS12, InsecureSkipVerify: n.Insecure}
		if n.GRPC {
			cfg.NextProtos = []string{"h2"}
		} else {
			cfg.NextProtos = n.alpnList()
		}
		tc := tls.Client(c, cfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			c.Close()
			var cert *tls.CertificateVerificationError
			if errors.As(err, &cert) {
				return nil, "probe_certificate"
			}
			return nil, "probe_tls"
		}
		if n.GRPC && tc.ConnectionState().NegotiatedProtocol != "h2" {
			tc.Close()
			return nil, "probe_grpc"
		}
		c = tc
	}
	if n.WS {
		stream, err := n.upgrade(ctx, c)
		if err != nil {
			c.Close()
			return nil, "probe_websocket"
		}
		c = stream
	}
	return c, ""
}
func (n Node) Open(ctx context.Context, netw Network, remote bool, addr string) (net.Conn, error) {
	c, err := n.Reach(ctx, netw, remote)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	until := time.Now().Add(10 * time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(until) {
		until = limit
	}
	_ = c.SetDeadline(until)
	out, err := n.request(c, addr)
	if err != nil || out == nil || !stop() || ctx.Err() != nil {
		c.Close()
		return nil, FetchFailed
	}
	_ = c.SetDeadline(time.Time{})
	return out, nil
}

type buffered struct {
	net.Conn
	reader io.Reader
}

func (b *buffered) Read(p []byte) (int, error) { return b.reader.Read(p) }
func (n Node) request(c net.Conn, addr string) (net.Conn, error) {
	dest := M.ParseSocksaddr(addr)
	if !dest.IsValid() || dest.Port == 0 {
		return nil, Invalid
	}
	switch n.Kind {
	case "http":
		req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: make(http.Header)}
		if n.User != "" {
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(n.User+":"+n.Password)))
		}
		if err := req.Write(c); err != nil {
			return nil, err
		}
		limited := &io.LimitedReader{R: c, N: 32 << 10}
		br := bufio.NewReader(limited)
		resp, err := http.ReadResponse(br, req)
		if err != nil || resp.StatusCode != 200 {
			return nil, FetchFailed
		}
		return &buffered{c, io.MultiReader(io.LimitReader(br, int64(br.Buffered())), c)}, nil
	case "socks5":
		_, err := socks.ClientHandshake5(c, socks5.CommandConnect, dest, n.User, n.Password)
		return c, err
	case "trojan":
		return c, n.trojanHeader(c, dest, 1)
	case "ss":
		method, err := shadowaead.New(n.Cipher, nil, n.Password)
		if err != nil {
			return nil, err
		}
		return method.DialConn(c, dest)
	case "vmess":
		client, err := vmess.NewClient(n.User, n.Cipher, 0)
		if err != nil {
			return nil, err
		}
		return client.DialConn(c, dest)
	case "vless":
		client, err := vless.NewClient(n.User, "", nil)
		if err != nil {
			return nil, err
		}
		return client.DialConn(c, dest)
	default:
		return nil, Invalid
	}
}

// Standard Trojan request over the node's TLS stream.
func (n Node) trojanHeader(c net.Conn, dest M.Socksaddr, command byte) error {
	digest := sha256.Sum224([]byte(n.Password))
	if _, err := io.WriteString(c, hex.EncodeToString(digest[:])+"\r\n"+string([]byte{command})); err != nil {
		return err
	}
	if err := M.SocksaddrSerializer.WriteAddrPort(c, dest); err != nil {
		return err
	}
	_, err := io.WriteString(c, "\r\n")
	return err
}
