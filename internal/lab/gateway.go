// Package lab contains a loopback-only HTTPS gateway used by integration tests.
// Production commands do not import it or carry any simulated session state.
package lab

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mipstack"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	User     = "tester"
	Password = "test-password"
	OTP      = "524378"
	cookie   = "authenticated001"
	Server   = "10.68.0.1"
	Client   = "10.68.0.2"
)

type Gateway struct {
	SplitAddress  atomic.Bool
	Delivered     atomic.Bool
	NoChallenge   atomic.Bool
	LoginDelayMs  atomic.Int64
	Verifications atomic.Int32
	Renewals      atomic.Int32
	Expired       atomic.Bool
	ExtraOTPs     map[string]bool
	net.Listener
	CA, URL                                              string
	cfg                                                  *tls.Config
	key                                                  *rsa.PrivateKey
	svc                                                  *http.Server
	stack                                                *mipstack.Stack
	mu                                                   sync.Mutex
	binding                                              string
	tracks                                               map[net.Conn]bool
	Queries, Logins, Logouts, Channels, Packets, Replies atomic.Int32
	deny                                                 atomic.Bool
}
type buffered struct {
	net.Conn
	reader *bufio.Reader
}

func (b *buffered) Read(p []byte) (int, error) { return b.reader.Read(p) }

type helloKey struct{}
type tagged struct {
	net.Conn
	id string
}

func New() (*Gateway, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Lanvia Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	g := &Gateway{CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), tracks: map[net.Conn]bool{}}
	g.cfg = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	g.key, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	g.stack, err = mipstack.New(mipstack.Config{LocalAddresses: []netip.Prefix{netip.MustParsePrefix(Server + "/32")}, MTU: 1400})
	if err != nil {
		return nil, err
	}
	if err = g.stack.Start(); err != nil {
		return nil, err
	}
	g.Listener, err = net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		g.stack.Close()
		return nil, err
	}
	g.URL = "https://" + g.Addr().String()
	g.svc = &http.Server{Handler: http.HandlerFunc(g.handle), ErrorLog: log.New(io.Discard, "", 0),
		ReadTimeout: 5 * time.Second, ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, helloKey{}, c.(*tagged).id)
		}}
	if err = g.services(); err != nil {
		g.Close()
		return nil, err
	}
	go g.svc.Serve(g)
	return g, nil
}

func (g *Gateway) Accept() (net.Conn, error) {
	for {
		raw, err := g.Listener.Accept()
		if err != nil {
			return nil, err
		}
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(raw)
		header, err := br.Peek(76)
		if err != nil {
			raw.Close()
			continue
		}
		id := ""
		if header[43] == 32 {
			id = string(header[44:76])
		}
		conn := tls.Server(&buffered{raw, br}, g.cfg)
		if err = conn.Handshake(); err != nil {
			raw.Close()
			continue
		}
		_ = conn.SetDeadline(time.Time{})
		if strings.HasPrefix(id, "L3IP") {
			go g.channel(conn)
			continue
		}
		return &tagged{conn, id}, nil
	}
}
func (g *Gateway) Drop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for c := range g.tracks {
		c.Close()
	}
}
func (g *Gateway) Close() error {
	e := g.Listener.Close()
	g.Drop()
	g.stack.Close()
	return e
}
func (g *Gateway) Shutdown()     { g.svc.Close(); g.Close() }
func (g *Gateway) RejectTunnel() { g.deny.Store(true) }
func (g *Gateway) validOTP(code string) bool {
	return code == OTP || g.ExtraOTPs[code]
}
func (g *Gateway) handle(w http.ResponseWriter, r *http.Request) {
	write := func(body string) { io.WriteString(w, "<Auth>"+body+"</Auth>") }
	c, _ := r.Cookie("TWFID")
	id := ""
	if c != nil {
		id = c.Value
	}
	switch r.URL.Path {
	case "/por/login_auth.csp":
		g.Logins.Add(1)
		write(fmt.Sprintf("<TwfID>pending</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY><CSRF_RAND_CODE>nonce</CSRF_RAND_CODE>", g.key.N))
	case "/por/login_psw.csp":
		if delay := g.LoginDelayMs.Load(); delay > 0 {
			time.Sleep(time.Duration(delay) * time.Millisecond)
		}
		enc, _ := hex.DecodeString(r.FormValue("svpn_password"))
		plain, err := rsa.DecryptPKCS1v15(rand.Reader, g.key, enc)
		if err != nil || id != "pending" {
			write("<Result>0</Result>")
			return
		}
		if r.FormValue("svpn_name") == "unsupported-user" {
			write("<NextAuth>8</NextAuth><NextService>auth/radius</NextService>")
			return
		}
		if r.FormValue("svpn_name") != User || string(plain) != Password+"_nonce" {
			write("<Result>0</Result>")
			return
		}
		if g.NoChallenge.Load() {
			write("<Result>1</Result><TwfID>" + cookie + "</TwfID>")
		} else if g.Delivered.Load() {
			write("<NextAuth>2</NextAuth><NextService>auth/sms</NextService><TwfID>delivery</TwfID>")
		} else {
			write("<NextAuth>7</NextAuth><TwfID>challenge</TwfID>")
		}
	case "/por/login_sms1.csp":
		g.Verifications.Add(1)
		if !g.Delivered.Load() || r.Method != "POST" || r.URL.RawQuery != "apiversion=1" || id != "delivery" && id != "retry" {
			w.WriteHeader(403)
			return
		}
		if !g.validOTP(r.PostFormValue("svpn_inputsms")) {
			write("<Result>0</Result><NextService>auth/sms</NextService><TwfID>retry</TwfID>")
			return
		}
		write("<Result>1</Result><TwfID>" + cookie + "</TwfID>")
	case "/por/login_token.csp":
		if g.Delivered.Load() || id != "challenge" || !g.validOTP(r.FormValue("svpn_inputtoken")) {
			write("<Result>0</Result><NextAuth>7</NextAuth>")
			return
		}
		write("<Result>1</Result><TwfID>" + cookie + "</TwfID>")
	case "/por/logout.csp":
		g.Logouts.Add(1)
		write("<Result>1</Result>")
	default:
		if id != cookie {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/por/conf.csp":
			raw := r.Context().Value(helloKey{}).(string)
			if len(raw) != 32 {
				w.WriteHeader(403)
				return
			}
			g.mu.Lock()
			g.binding = hex.EncodeToString([]byte(raw))[:31] + "\x00" + cookie
			g.mu.Unlock()
			write("<Result>1</Result>")
		case "/por/rclist.csp":
			write(`<Rc type="1" proto="-1" host="10.68.0.1~10.68.0.254;*.corp.test" port="0~65535;0~65535"/><Dns dnsserver="10.68.0.1;0.0.0.0"/>`)
		case "/por/update_session.csp":
			g.Renewals.Add(1)
			if g.Expired.Load() {
				write("<Message>session expired</Message><ErrorCode>0</ErrorCode>")
				return
			}
			write("<Message>success</Message><ErrorCode>1</ErrorCode>")
		default:
			w.WriteHeader(404)
		}
	}
}

func (g *Gateway) channel(c net.Conn) {
	defer c.Close()
	var frame [64]byte
	if _, err := io.ReadFull(c, frame[:]); err != nil {
		return
	}
	g.mu.Lock()
	valid := g.binding == string(frame[4:52])
	g.tracks[c] = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.tracks, c); g.mu.Unlock() }()
	if !valid || g.deny.Load() {
		c.Write([]byte{8})
		return
	}
	if frame[0] != 0 && !bytes.Equal(frame[60:], []byte{2, 0, 68, 10}) {
		return
	}
	g.Channels.Add(1)
	buf := make([]byte, 65535)
	switch frame[0] {
	case 0:
		if g.SplitAddress.Load() {
			c.Write([]byte{0, 0})
			c.Write([]byte{0, 0, 10, 68, 0, 2})
		} else {
			c.Write([]byte{0, 0, 0, 0, 10, 68, 0, 2})
		}
		io.Copy(io.Discard, c)
	case 5:
		c.Write([]byte{2})
		for {
			if _, e := io.ReadFull(c, buf[:4]); e != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(buf[2:4]))
			if n < 20 {
				return
			}
			if _, e := io.ReadFull(c, buf[4:n]); e != nil {
				return
			}
			g.Packets.Add(1)
			if _, e := g.stack.Write([][]byte{buf[:n]}, 0); e != nil {
				return
			}
		}
	case 6:
		c.Write([]byte{1})
		sizes := []int{0}
		for {
			n, e := g.stack.Read([][]byte{buf}, sizes, 0)
			if e != nil {
				return
			}
			if n == 1 {
				if _, e := c.Write(buf[:sizes[0]]); e != nil {
					return
				}
				g.Replies.Add(1)
			}
		}
	}
}

func (g *Gateway) services() error {
	ctx := context.Background()
	for _, port := range []uint16{22, 443, 3306, 5432} {
		listener, err := g.stack.ListenTCP(ctx, "tcp4", netip.AddrPortFrom(netip.MustParseAddr(Server), port))
		if err != nil {
			return err
		}
		go func() {
			for {
				c, err := listener.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); io.Copy(c, c) }()
			}
		}()
	}
	pc, err := g.stack.ListenUDP(ctx, "udp4", netip.MustParseAddrPort(Server+":53"))
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, e := pc.ReadFrom(buf)
			if e != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(buf[:n]) != nil || len(msg.Questions) != 1 {
				continue
			}
			g.Queries.Add(1)
			q := msg.Questions[0]
			msg.Response = true
			msg.RecursionAvailable = true
			msg.Additionals = nil
			if !strings.HasSuffix(q.Name.String(), ".corp.test.") {
				msg.RCode = dnsmessage.RCodeNameError
			} else if q.Type == dnsmessage.TypeA {
				msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{10, 68, 0, 1}}}}
			}
			data, e := msg.Pack()
			if e == nil {
				pc.WriteTo(data, from)
			}
		}
	}()
	return nil
}

// ListenIntranet binds only to the simulated server stack, never to a host port.
func (g *Gateway) ListenIntranet(ctx context.Context, port uint16) (net.Listener, error) {
	return g.stack.ListenTCP(ctx, "tcp4", netip.AddrPortFrom(netip.MustParseAddr(Server), port))
}
