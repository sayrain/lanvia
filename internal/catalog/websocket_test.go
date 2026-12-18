package catalog

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func TestSecureWebSocketImport(t *testing.T) {
	cases := []string{
		"path: //foreign.test", "path: /%0d%0aFoo", "path: https://other.test", "path: /?ed=2000",
		"max-early-data: 512", "headers: {Cookie: session}", "headers: {Host: localhost}",
		"headers: {host: edge.test, Host: other.test}", "headers: {Host: 10.1.1.1}", "path: [/unknown]",
	}
	proto := "proxies: [{name: Test, type: vless, server: public.example, port: 443, uuid: " + labUUID + ", tls: true, network: ws, ws-opts: {"
	for _, opt := range cases {
		if _, err := Parse("source", proto+opt+"}}]", true); err == nil {
			t.Fatalf("accepted unsafe options %s", opt)
		}
	}
	sample := proto + "path: '/private%20token', headers: {Host: vhost.example}}}]"
	r, err := Parse("source", sample, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(r)
	for _, s := range []string{"private", "token", "vhost", labUUID} {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatal("WebSocket configuration leaked")
		}
	}
	encoded, err := r.SealedSource()
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := Parse("source", encoded, true)
	if err != nil || reopened.Nodes[0] != r.Nodes[0] || !r.Nodes[0].WS {
		t.Fatal("roundtrip")
	}
	for _, s := range []string{strings.Replace(sample, "tls: true", "tls: false", 1), strings.Replace(sample, "network: ws", "network: tcp", 1)} {
		if _, err := Parse("source", s, true); err == nil {
			t.Fatal("WS downgraded")
		}
	}
}

func TestVerifiedWebSocketStream(t *testing.T) {
	reached := make(chan bool, 1)
	server := httptest.NewTLSServer(websocket.Handler(func(ws *websocket.Conn) {
		r := ws.Request()
		reached <- r.TLS != nil && r.Host == "virtual.example" && r.URL.EscapedPath() == "/stream%20path" && r.Header.Get("Origin") == "https://virtual.example" && r.Header.Get("Cookie") == ""
		ws.PayloadType = websocket.BinaryFrame
		io.Copy(ws, ws)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	port := server.Listener.Addr().(*net.TCPAddr).Port
	n := Node{Server: "127.0.0.1", Port: uint16(port), TLS: true, WS: true, WSHost: "virtual.example", WSPath: "/stream%20path"}
	if c, err := n.Reach(ctx, Network{}, false); err == nil {
		c.Close()
		t.Fatal("untrusted server certificate accepted")
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	raw, err := tls.Dial("tcp", n.Endpoint(), &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c, err := n.upgrade(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(2 * time.Second))
	defer c.Close()
	if !<-reached {
		t.Fatal("invalid WSS request")
	}
	for _, size := range []int{2, 256, 64000, 5} {
		buf := bytes.Repeat([]byte{0xbb}, size)
		if _, err := c.Write(buf); err != nil {
			t.Fatal(err)
		}
		dst := make([]byte, len(buf))
		if _, err := io.ReadFull(c, dst); err != nil || !bytes.Equal(dst, buf) {
			t.Fatal("stream changed", err)
		}
	}
}
func TestWebSocketRejectsOversizedHandshake(t *testing.T) {
	n := Node{TLS: true, WS: true, WSHost: "virtual.example", WSPath: "/"}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		http.ReadRequest(bufio.NewReader(b))
		io.WriteString(b, "HTTP/1.1 101 Switching Protocols\r\nX-Large: "+strings.Repeat("x", 40<<10))
	}()
	started := time.Now()
	if _, err := n.upgrade(t.Context(), a); err != FetchFailed || time.Since(started) > 2*time.Second {
		t.Fatal("unbounded response")
	}
}
