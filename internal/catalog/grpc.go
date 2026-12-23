package catalog

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"go.yaml.in/yaml/v3"
)

// Clash gRPC transports carry the original node protocol over TLS + HTTP/2.
// A provider may set a service path, a user agent and an idle ping interval.
func (n *Node) parseGRPC(opts *yaml.Node) bool {
	if !n.TLS || !slices.Contains([]string{"vmess", "vless", "trojan"}, n.Kind) ||
		n.ALPN != "" && !slices.Contains(n.alpnList(), "h2") {
		return false
	}
	n.GRPC = true
	if opts == nil || opts.ShortTag() == "!!null" {
		return true
	}
	if opts.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i < len(opts.Content); i += 2 {
		v := opts.Content[i+1]
		if v.Kind != yaml.ScalarNode {
			return false
		}
		switch opts.Content[i].Value {
		case "grpc-service-name":
			if v.ShortTag() != "!!null" {
				n.GRPCService = v.Value
			}
			if _, err := n.grpcPath(); err != nil {
				return false
			}
		case "grpc-user-agent":
			if v.ShortTag() == "!!null" {
				continue
			}
			if len(v.Value) > 256 || strings.TrimSpace(v.Value) != v.Value {
				return false
			}
			for _, r := range v.Value {
				if r < 0x20 || r > 0x7e {
					return false
				}
			}
			n.GRPCUserAgent = v.Value
		case "ping-interval":
			if v.ShortTag() == "!!null" {
				continue
			}
			seconds, err := strconv.ParseUint(v.Value, 10, 32)
			if err != nil {
				return false
			}
			n.GRPCPing = uint32(seconds)
		case "max-connections", "min-streams", "max-streams":
			if v.ShortTag() == "!!null" {
				continue
			}
			if v.Value != "0" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// A leading slash specifies the whole RPC path. A bare service uses Tun.
func (n Node) grpcPath() (*url.URL, error) {
	path := n.GRPCService
	if path == "" {
		path = "GunService"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path + "/Tun"
	}
	if len(path) > 2048 || strings.ContainsAny(path, "?#") {
		return nil, Invalid
	}
	u, err := url.ParseRequestURI(path)
	if err != nil || u.Host != "" || u.Scheme != "" || u.Opaque != "" || u.Path == "/" ||
		strings.Contains(u.Path, "//") || strings.ContainsAny(u.Path, "\\?#") || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return nil, Invalid
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return nil, Invalid
		}
	}
	return u, nil
}

// One stream per routed connection. The HTTP stack can only use the already
// checked node socket. In particular it cannot resolve the SNI or retry via a
// system proxy. A server may wait for the first payload before sending headers.
func (n Node) openGRPC(ctx context.Context, raw net.Conn) (net.Conn, error) {
	u, err := n.grpcPath()
	if err != nil {
		return nil, err
	}
	host := n.TLSServerName()
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if n.SNI == "" && n.Port != 443 {
		host = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(int(n.Port)))
	}
	u.Scheme, u.Host = "https", host
	agent := n.GRPCUserAgent
	if agent == "" {
		agent = "Lanvia"
	}
	tr := &http.Transport{
		Protocols:              &http.Protocols{},
		DisableCompression:     true,
		MaxResponseHeaderBytes: 32 << 10,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return raw, nil
		},
	}
	tr.Protocols.SetHTTP2(true)
	if n.GRPCPing != 0 {
		tr.HTTP2 = &http.HTTP2Config{SendPingTimeout: time.Duration(n.GRPCPing) * time.Second}
	}
	until := time.Now().Add(8 * time.Second)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	raw.SetDeadline(until)
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	cc, err := tr.NewClientConn(ctx, "https", n.Endpoint())
	if !stop() || ctx.Err() != nil || err != nil {
		if cc != nil {
			cc.Close()
		}
		return nil, FetchFailed
	}
	raw.SetDeadline(time.Time{})

	// net.Pipe supplies independent, resettable stream deadlines even when
	// HTTP/2 flow control has stopped the transport from reading the upload.
	client, server := net.Pipe()
	body := &grpcUpload{src: server}
	req := &http.Request{
		Method: http.MethodPost, URL: u, Header: http.Header{
			"Content-Type": {"application/grpc"}, "Te": {"trailers"}, "User-Agent": {agent},
		},
		Body: body, ContentLength: -1,
	}
	c := &grpcStream{Conn: client, raw: raw, cc: cc, upload: body}
	go func() {
		resp, err := cc.RoundTrip(req)
		if err == nil {
			err = receiveGRPC(server, resp)
		}
		if err != nil {
			c.failed.Store(true)
		}
		server.Close()
		if resp != nil {
			resp.Body.Close()
		}
		cc.Close()
	}()
	return c, nil
}

type grpcStream struct {
	net.Conn
	raw    net.Conn
	cc     *http.ClientConn
	upload *grpcUpload
	failed atomic.Bool
}

func (c *grpcStream) LocalAddr() net.Addr  { return c.raw.LocalAddr() }
func (c *grpcStream) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }
func (c *grpcStream) Close() error {
	c.Conn.Close()
	return c.cc.Close()
}
func (c *grpcStream) CloseWrite() error {
	c.Conn.SetWriteDeadline(time.Now())
	return c.upload.Close()
}

var errGRPC = errors.New("grpc_stream")

func (c *grpcStream) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF && c.failed.Load() {
		return n, errGRPC
	}
	return n, err
}

// A server can reject the RPC before the proxy finishes sending its request.
func (c *grpcStream) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err == io.ErrClosedPipe && c.failed.Load() {
		return n, errGRPC
	}
	return n, err
}

// gRPC message envelope followed by Hunk { bytes data = 1 }. The payload
// fits in 14 bits, so the protobuf length always uses one or two bytes.
type grpcUpload struct {
	src     net.Conn
	buf     [16 << 10]byte
	pending []byte
}

func (b *grpcUpload) Close() error { return b.src.SetReadDeadline(time.Now()) }
func (b *grpcUpload) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(b.pending) == 0 {
		n, err := b.src.Read(b.buf[8:])
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, io.EOF
		}
		if err != nil || n == 0 {
			return n, err
		}
		frame := b.buf[:8+n]
		if n < 128 {
			frame = frame[1:]
		}
		frame[0], frame[5] = 0, 0x0a
		binary.BigEndian.PutUint32(frame[1:5], uint32(len(frame)-5))
		binary.PutUvarint(frame[6:], uint64(n))
		b.pending = frame
	}
	n := copy(p, b.pending)
	b.pending = b.pending[n:]
	return n, nil
}

// Only uncompressed protobuf Hunks are supported. Validate both length
// fields before exposing any message bytes to the inner proxy protocol.
func receiveGRPC(dst io.Writer, resp *http.Response) error {
	ct, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK ||
		(ct != "application/grpc" && ct != "application/grpc+proto") {
		return errGRPC
	}
	if status := resp.Header.Get("Grpc-Status"); status != "" && status != "0" {
		return errGRPC
	}
	var header [5]byte
	var buf []byte
	for {
		if _, err := io.ReadFull(resp.Body, header[:]); err != nil {
			status := resp.Trailer.Get("Grpc-Status")
			if status == "" {
				status = resp.Header.Get("Grpc-Status")
			}
			if err == io.EOF && status == "0" {
				return nil
			}
			return errGRPC
		}
		size := binary.BigEndian.Uint32(header[1:])
		if header[0] != 0 || size > 4<<20 {
			return errGRPC
		}
		if size == 0 {
			continue
		}
		if cap(buf) < int(size) {
			buf = make([]byte, max(size, 16<<10))
		}
		frame := buf[:size]
		if _, err := io.ReadFull(resp.Body, frame); err != nil || frame[0] != 0x0a {
			return errGRPC
		}
		length, used := binary.Uvarint(frame[1:])
		if used <= 0 || length != uint64(len(frame)-1-used) {
			return errGRPC
		}
		if length > 0 {
			if _, err := dst.Write(frame[1+used:]); err != nil {
				return err
			}
		}
	}
}
