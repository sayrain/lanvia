package vpn

import (
	"context"
	"encoding/binary"
	"encoding/xml"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mipstack"
)

const mtu = 1400

type tunnel struct {
	wake            chan struct{}
	info            Info
	stack           *mipstack.Stack
	gateway         *portal
	control, tx, rx net.Conn
	ctx             context.Context
	cancel          context.CancelFunc
	failure         error
	stop, logout    sync.Once
	done            chan struct{}
}

func Open(dial Dialer) Connector {
	return func(ctx context.Context, p Profile, cred Credentials, ask Prompt) (Link, error) {
		if err := ValidateProfile(p); err != nil {
			return nil, err
		}
		if p.Type == "wireguard" {
			return openWireGuard(ctx, p, cred, dial)
		}
		gw, err := newPortal(p, dial)
		if err != nil {
			return nil, err
		}
		if err = gw.login(ctx, p.Username, cred.Password, ask); err != nil {
			if gw.sessionID() != "" {
				gw.logout()
			}
			return nil, err
		}
		return gw.establish(ctx, p.DNS, time.Second)
	}
}

func (g *portal) establish(ctx context.Context, dns []string, settle time.Duration) (Link, error) {
	link := &tunnel{gateway: g, wake: make(chan struct{}, 1), done: make(chan struct{})}
	link.ctx, link.cancel = context.WithCancel(context.Background())
	active := false
	defer func() {
		if !active {
			link.Close()
		}
	}()
	token, err := g.bind(ctx)
	if err != nil {
		return nil, err
	}
	since := time.Now()
	body, err := g.request(ctx, "rclist.csp", nil)
	if err != nil {
		return nil, err
	}
	link.info, err = resources(body)
	if err != nil {
		return nil, err
	}
	if len(dns) > 0 {
		link.info.DNS = append([]string(nil), dns...)
	}
	if wait := settle - time.Since(since); wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	ip := [4]byte{255, 255, 255, 255}
	link.control, err = g.channel(ctx, token, 0, &ip)
	if err != nil {
		return nil, err
	}
	addr := netip.AddrFrom4(ip)
	if !addr.IsGlobalUnicast() || addr.IsLoopback() {
		return nil, Protocol
	}
	link.info.Address = addr.String()
	link.tx, err = g.channel(ctx, token, 5, &ip)
	if err != nil {
		return nil, err
	}
	link.rx, err = g.channel(ctx, token, 6, &ip)
	clear(token[:])
	if err != nil {
		return nil, err
	}
	link.stack, err = mipstack.New(mipstack.Config{LocalAddresses: []netip.Prefix{netip.PrefixFrom(addr, 32)}, MTU: mtu})
	if err != nil || link.stack.Start() != nil {
		return nil, Protocol
	}
	active = true
	go link.send()
	go link.receive()
	go link.maintain()
	go link.watch(link.control)
	go link.watch(link.tx)
	return link, nil
}
func (l *tunnel) Info() Info            { return l.info }
func (l *tunnel) Done() <-chan struct{} { return l.done }
func (l *tunnel) Err() error {
	select {
	case <-l.done:
		return l.failure
	default:
		return nil
	}
}
func (l *tunnel) stopWith(err error) {
	l.stop.Do(func() {
		l.failure = err
		close(l.done)
		l.cancel()
		for _, c := range []net.Conn{l.rx, l.tx, l.control} {
			if c != nil {
				if s, ok := c.(interface{ NetConn() net.Conn }); ok {
					s.NetConn().Close()
				} else {
					c.Close()
				}
			}
		}
		if l.stack != nil {
			l.stack.Close()
		}
	})
}
func (l *tunnel) Close() {
	l.stopWith(nil)
	l.logout.Do(l.gateway.logout)
}
func (l *tunnel) Dial(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error) {
	if !to.IsValid() || !to.Addr().Is4() || to.Addr().IsLoopback() || to.Addr().IsUnspecified() || to.Addr().IsMulticast() || to.Port() == 0 {
		return nil, Denied
	}
	if l.ctx.Err() != nil {
		return nil, Expired
	}
	switch network {
	case "tcp", "tcp4":
		return l.stack.DialTCP(ctx, "tcp4", netip.AddrPort{}, to)
	case "udp", "udp4":
		return l.stack.DialUDP(ctx, "udp4", netip.AddrPort{}, to)
	default:
		return nil, Denied
	}
}
func (l *tunnel) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return resolve(ctx, host, l.info.DNS, l.Dial, "ip4")
}
func (l *tunnel) send() {
	data := make([]byte, mtu)
	sizes := []int{0}
	for {
		n, err := l.stack.Read([][]byte{data}, sizes, 0)
		if err != nil {
			l.stopWith(Network)
			return
		}
		if n != 1 {
			continue
		}
		_ = l.tx.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if _, err = l.tx.Write(data[:sizes[0]]); err != nil {
			l.stopWith(Network)
			return
		}
	}
}

// Read a complete IP packet even when the peer combines or splits TLS records.
func readPacket(r io.Reader, buf []byte) ([]byte, error) {
	if len(buf) < 20 {
		return nil, Protocol
	}
	if _, err := io.ReadFull(r, buf[:1]); err != nil {
		return nil, Network
	}
	if buf[0] == 8 {
		return nil, Expired
	}
	if buf[0]>>4 != 4 || buf[0]&15 < 5 {
		return nil, Protocol
	}
	if _, err := io.ReadFull(r, buf[1:4]); err != nil {
		return nil, Network
	}
	n := int(binary.BigEndian.Uint16(buf[2:4]))
	if n < int(buf[0]&15)*4 || n > len(buf) {
		return nil, Protocol
	}
	if _, err := io.ReadFull(r, buf[4:n]); err != nil {
		return nil, Network
	}
	return buf[:n], nil
}
func (l *tunnel) receive() {
	buf := make([]byte, 65535)
	for {
		pkt, err := readPacket(l.rx, buf)
		if err != nil {
			l.stopWith(err)
			return
		}
		if _, err = l.stack.Write([][]byte{pkt}, 0); err != nil {
			l.stopWith(Network)
			return
		}
	}
}
func (l *tunnel) watch(c net.Conn) {
	var buf [128]byte
	for {
		n, err := c.Read(buf[:])
		if n > 0 && buf[0] == 8 {
			l.stopWith(Expired)
			return
		}
		if err != nil {
			l.stopWith(Network)
			return
		}
	}
}

// Some servers report an expired session in a successful HTTP response.
// Never adopt a replacement identity or treat malformed data as success.
func renewal(raw []byte, session string) error {
	var r struct {
		XMLName xml.Name `xml:"Auth"`
		Message string   `xml:"Message"`
		Code    string   `xml:"ErrorCode"`
		Result  string   `xml:"Result"`
		ID      string   `xml:"TwfID"`
	}
	if xml.Unmarshal(raw, &r) != nil {
		return Protocol
	}
	message := strings.ToLower(strings.TrimSpace(r.Message))
	if r.ID != "" && r.ID != session || strings.Contains(message, "expired") || strings.Contains(message, "过期") || r.Result != "" && r.Result != "1" || r.Code != "" && r.Code != "1" {
		return Expired
	}
	if r.Code == "1" && message == "success" || r.Result == "1" && (message == "" || message == "success") {
		return nil
	}
	return Protocol
}
func (l *tunnel) maintain() {
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-timer.C:
		case <-l.wake:
		}
		for attempt := 0; attempt < 2; attempt++ {
			sid := l.gateway.sessionID()
			ctx, cancel := context.WithTimeout(l.ctx, 12*time.Second)
			raw, err := l.gateway.request(ctx, "update_session.csp?apiversion=1&twfid="+url.QueryEscape(sid), nil)
			cancel()
			if err == noRefresh || l.ctx.Err() != nil {
				return
			}
			if err == nil {
				err = renewal(raw, sid)
			}
			if err == nil {
				break
			}
			if attempt == 0 && (err == Network || err == TimedOut) {
				select {
				case <-l.ctx.Done():
					return
				case <-time.After(3 * time.Second):
					continue
				}
			}
			l.stopWith(err)
			return
		}
		// Coalesce power and timer events arriving during the same request.
		select {
		case <-l.wake:
		default:
		}
		timer.Reset(time.Minute)
	}
}

func (l *tunnel) resume() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}
