package catalog

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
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

// Reach measures transport establishment only; no third-party test URL is fetched.
func (n Node) Reach(ctx context.Context, netw Network, remote bool) (net.Conn, error) {
	dial := netw.LocalNode
	if remote {
		dial = netw.External
	}
	c, e := dial(ctx, "tcp", n.Endpoint())
	if e != nil {
		return nil, FetchFailed
	}
	if n.TLS {
		host := n.SNI
		if host == "" {
			host = n.Server
		}
		tc := tls.Client(c, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, FetchFailed
		}
		c = tc
	}
	if n.WS {
		stream, err := n.upgrade(ctx, c)
		if err != nil {
			c.Close()
			return nil, FetchFailed
		}
		c = stream
	}
	return c, nil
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

// Standard Trojan request over a verified TLS stream.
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
