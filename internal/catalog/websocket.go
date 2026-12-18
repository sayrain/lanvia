package catalog

import (
	"context"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/websocket"
	"lanvia/internal/policy"
)

// Accept only a path and one HTTP virtual host, never cookies, user-specified
// request headers, cleartext WS credentials or early data.
func (n *Node) parseWS(opts *yaml.Node, remote bool) bool {
	if !n.TLS || n.Kind != "trojan" && n.Kind != "vless" && n.Kind != "vmess" {
		return false
	}
	n.WS = true
	n.WSPath = "/"
	if opts == nil {
		return true
	}
	if opts.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i < len(opts.Content); i += 2 {
		child := opts.Content[i+1]
		switch opts.Content[i].Value {
		case "path":
			path := child.Value
			if child.Kind != yaml.ScalarNode || len(path) > 2048 || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "?#\\") {
				return false
			}
			decoded, err := url.PathUnescape(path)
			if err != nil || strings.ContainsAny(decoded, "\x00\r\n\\") || strings.HasPrefix(decoded, "//") {
				return false
			}
			u, err := url.ParseRequestURI(path)
			if err != nil || u.Host != "" || u.Scheme != "" || u.Opaque != "" {
				return false
			}
			n.WSPath = u.EscapedPath()
		case "headers":
			if child.Kind != yaml.MappingNode || len(child.Content) != 2 || !strings.EqualFold(child.Content[0].Value, "Host") || child.Content[1].Kind != yaml.ScalarNode {
				return false
			}
			host, err := policy.Name(child.Content[1].Value)
			if err != nil || remote && !PublicName(host) {
				return false
			}
			n.WSHost = host
		case "max-early-data":
			if child.Kind != yaml.ScalarNode || child.Value != "0" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

type cappedHandshake struct {
	net.Conn
	remaining int
}

func (c *cappedHandshake) Read(b []byte) (int, error) {
	if c.remaining < 0 {
		return c.Conn.Read(b)
	}
	if c.remaining == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n, err := c.Conn.Read(b[:min(len(b), c.remaining)])
	c.remaining -= n
	return n, err
}

// Leave deadline and closure control with the underlying authenticated
// connection. In particular a failed upgrade or blocked peer cannot keep a
// stale route alive while a WebSocket close frame waits for the send lock.
type wsStream struct {
	net.Conn
	frames *websocket.Conn
}

func (c *wsStream) Read(b []byte) (int, error)  { return c.frames.Read(b) }
func (c *wsStream) Write(b []byte) (int, error) { return c.frames.Write(b) }

func (n Node) upgrade(ctx context.Context, raw net.Conn) (net.Conn, error) {
	host := n.WSHost
	if host == "" {
		host = n.SNI
		if host == "" {
			host = n.Server
		}
		if n.Port != 443 {
			host = net.JoinHostPort(host, strconv.Itoa(int(n.Port)))
		}
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") && net.ParseIP(host) != nil {
		host = "[" + host + "]"
	}
	if !n.TLS || !n.WS || host == "" {
		return nil, Invalid
	}
	config, err := websocket.NewConfig("wss://"+host+n.WSPath, "https://"+host)
	if err != nil {
		return nil, Invalid
	}
	limit := &cappedHandshake{Conn: raw, remaining: 32 << 10}
	deadline := time.Now().Add(8 * time.Second)
	if until, ok := ctx.Deadline(); ok && until.Before(deadline) {
		deadline = until
	}
	raw.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	frames, err := websocket.NewClient(config, limit)
	stopped := stop()
	if err != nil || !stopped || ctx.Err() != nil {
		return nil, FetchFailed
	}
	limit.remaining = -1
	raw.SetDeadline(time.Time{})
	frames.PayloadType = websocket.BinaryFrame
	return &wsStream{raw, frames}, nil
}
