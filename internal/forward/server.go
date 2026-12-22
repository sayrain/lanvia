package forward

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing/protocol/socks/socks5"

	"lanvia/internal/observe"
	"lanvia/internal/policy"
)

type Server struct {
	listener net.Listener
	router   *Router
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	clients  map[net.Conn]bool
	done     chan struct{}
	process  func(netip.AddrPort, netip.AddrPort, string) (string, string)
}

func Listen(r *Router, port int, process func(netip.AddrPort, netip.AddrPort, string) (string, string)) (*Server, error) {
	if port < 0 || port > 65535 || port > 0 && port < 1024 {
		return nil, Blocked
	}
	var l net.Listener
	var err error
	if port == 0 {
		// 默认优先使用 Clash 行业惯例端口 7890，冲突时自动顺延或回退系统随机空闲端口，兼顾终端脚本复用与零冲突。
		for _, candidate := range []int{7890, 7891, 7892, 0} {
			l, err = net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(candidate)))
			if err == nil {
				break
			}
		}
	} else {
		l, err = net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	}
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{listener: l, router: r, ctx: ctx, cancel: cancel, clients: make(map[net.Conn]bool), done: make(chan struct{}), process: process}
	r.setAddress(s.Addr())
	go s.accept()
	return s, nil
}
func (s *Server) Addr() string { return s.listener.Addr().String() }
func (s *Server) accept() {
	defer close(s.done)
	for {
		c, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if len(s.clients) >= 4096 || s.ctx.Err() != nil {
			s.mu.Unlock()
			c.Close()
			continue
		}
		s.clients[c] = true
		s.mu.Unlock()
		go func() {
			defer func() { s.mu.Lock(); delete(s.clients, c); s.mu.Unlock(); c.Close() }()
			s.serve(c)
		}()
	}
}
func (s *Server) Close() {
	s.cancel()
	s.listener.Close()
	<-s.done
	s.mu.Lock()
	for c := range s.clients {
		c.Close()
	}
	s.mu.Unlock()
	s.router.setAddress("")
	s.router.Ledger.DropIf(func(e observe.Entry) bool { return e.Ingress == "local" })
}
func (s *Server) serve(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	gate := &io.LimitedReader{R: c, N: 65536}
	br := bufio.NewReader(gate)
	head, err := br.Peek(1)
	if err != nil {
		return
	}
	d := policy.Destination{Network: "tcp", Ingress: "local"}
	if s.process != nil {
		if ap, e := netip.ParseAddrPort(c.RemoteAddr().String()); e == nil {
			if dest, e := netip.ParseAddrPort(c.LocalAddr().String()); e == nil {
				d.Process, d.ProcessPath = s.process(ap, dest, "tcp")
			}
		}
	}
	ctx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
	defer cancel()
	var upstream net.Conn
	var plain *http.Request
	if head[0] == 5 {
		auth, e := socks5.ReadAuthRequest(br)
		if e != nil {
			return
		}
		if !slices.Contains(auth.Methods, socks5.AuthTypeNotRequired) {
			_ = socks5.WriteAuthResponse(c, socks5.AuthResponse{Method: socks5.AuthTypeNoAcceptedMethods})
			return
		}
		if socks5.WriteAuthResponse(c, socks5.AuthResponse{}) != nil {
			return
		}
		req, e := socks5.ReadRequest(br)
		if e != nil || req.Command != socks5.CommandConnect {
			_ = socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeUnsupported})
			return
		}
		d.Host = req.Destination.AddrString()
		d.Port = req.Destination.Port
		upstream, err = s.router.Dial(ctx, d)
		if err != nil {
			_ = socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeNotAllowed})
			return
		}
		defer upstream.Close()
		if socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess}) != nil {
			return
		}
	} else {
		req, e := http.ReadRequest(br)
		if e != nil || req.URL.User != nil || req.ProtoMajor != 1 {
			return
		}
		target := req.Host
		if req.Method != "CONNECT" {
			if req.URL.Scheme != "http" || req.URL.Host == "" {
				return
			}
			target = req.URL.Host
			if req.URL.Port() == "" {
				target = net.JoinHostPort(req.URL.Hostname(), "80")
			}
			plain = req
		}
		host, port, e := net.SplitHostPort(target)
		if e != nil {
			return
		}
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 {
			return
		}
		d.Host = host
		d.Port = uint16(n)
		upstream, err = s.router.Dial(ctx, d)
		if err != nil {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		defer upstream.Close()
		if plain == nil {
			if _, err = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				return
			}
		}
	}
	cancel()
	gate.N = 1 << 62
	_ = c.SetDeadline(time.Time{})
	if plain != nil {
		// Single transaction: no cross-origin keep-alive through an already chosen exit.
		plain.RequestURI = ""
		plain.Close = true
		plain.Trailer = nil
		for _, v := range plain.Header.Values("Connection") {
			for k := range strings.SplitSeq(v, ",") {
				plain.Header.Del(strings.TrimSpace(k))
			}
		}
		for _, k := range []string{"Proxy-Authorization", "Proxy-Connection", "Proxy-Authenticate", "Upgrade", "Connection", "Keep-Alive", "TE", "Trailer"} {
			plain.Header.Del(k)
		}
		if strings.EqualFold(plain.Header.Get("Expect"), "100-continue") {
			io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n")
			plain.Header.Del("Expect")
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
		_ = upstream.SetDeadline(time.Now().Add(2 * time.Minute))
		if plain.Write(upstream) != nil {
			return
		}
		io.Copy(c, upstream)
		return
	}
	Bridge(c, br, upstream)
}

func Bridge(client net.Conn, input io.Reader, upstream net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.Copy(upstream, input)
		if closer, ok := upstream.(interface{ CloseWrite() error }); ok && err == nil {
			_ = closer.CloseWrite()
		} else {
			upstream.Close()
		}
		_ = upstream.SetReadDeadline(time.Now().Add(30 * time.Second))
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.SetReadDeadline(time.Now())
	_ = upstream.SetWriteDeadline(time.Now())
	<-done
}
