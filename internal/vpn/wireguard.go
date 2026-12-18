package vpn

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mipstack"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// A single peer with explicit enterprise prefixes. There is no system
// interface, UAPI socket, config file or wildcard UDP listener.
type wgConfig struct {
	endpoint           string
	addresses, allowed []netip.Prefix
	peer               device.NoisePublicKey
	family             string
}

func wireKey(value string) ([32]byte, error) {
	var out [32]byte
	if len(value) != 44 {
		return out, Invalid
	}
	b, err := base64.StdEncoding.Strict().DecodeString(value)
	defer clear(b)
	if err != nil || len(b) != len(out) {
		return out, Invalid
	}
	copy(out[:], b)
	if out == [32]byte{} {
		return out, Invalid
	}
	return out, nil
}
func (c wgConfig) permits(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsLoopback() && ip.Zone() == "" && slices.ContainsFunc(c.allowed, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func parseWG(p Profile) (wgConfig, error) {
	var cfg wgConfig
	if p.CA != "" || p.Automatic || p.Username != "" || p.Keepalive != 0 && (p.Keepalive < 15 || p.Keepalive > 600) || len(p.Allowed) == 0 || len(p.Allowed) > 1024 {
		return cfg, Invalid
	}
	_, port, err := net.SplitHostPort(p.Gateway)
	if err != nil || port == "" || strings.ContainsAny(p.Gateway, "/#%?\n\r") {
		return cfg, Invalid
	}
	_, cfg.endpoint, err = ParseEndpoint(p.Gateway)
	if err != nil {
		return cfg, Invalid
	}
	cfg.peer, err = wireKey(p.PublicKey)
	if err != nil {
		return cfg, Invalid
	}
	families := map[bool]bool{}
	for _, address := range strings.Split(p.Address, ",") {
		text := strings.TrimSpace(address)
		ip, err := netip.ParseAddr(text)
		if err != nil {
			pfx, e := netip.ParsePrefix(text)
			if e != nil {
				return cfg, Invalid
			}
			ip = pfx.Addr()
		}
		if ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() || families[ip.Is4()] {
			return cfg, Invalid
		}
		families[ip.Is4()] = true
		cfg.addresses = append(cfg.addresses, netip.PrefixFrom(ip, ip.BitLen()))
	}
	cfg.family = "ip"
	if len(families) == 1 {
		cfg.family = "ip6"
		if families[true] {
			cfg.family = "ip4"
		}
	}
	for _, v := range p.Allowed {
		prefix, err := netip.ParsePrefix(v)
		if err != nil || prefix.Masked() != prefix || prefix.Addr().Is4In6() || !families[prefix.Addr().Is4()] || prefix.Bits() < 1 || !prefix.Addr().IsGlobalUnicast() {
			return cfg, Invalid
		}
		cfg.allowed = append(cfg.allowed, prefix)
	}
	for _, name := range p.DNS {
		ip, err := netip.ParseAddr(name)
		if err != nil || !cfg.permits(ip) {
			return cfg, Invalid
		}
	}
	return cfg, nil
}

type packetDevice struct {
	*mipstack.Stack
	events chan tun.Event
	once   sync.Once
}

func (d *packetDevice) File() *os.File           { return nil }
func (d *packetDevice) Name() (string, error)    { return "Lanvia", nil }
func (d *packetDevice) Events() <-chan tun.Event { return d.events }
func (d *packetDevice) Close() error {
	d.once.Do(func() { close(d.events); d.Stack.Close() })
	return nil
}

// A connected UDP socket restricts all inbound datagrams to the configured
// endpoint. A change of peer address requires a fresh, explicit connection.
type fixedBind struct {
	conn     net.Conn
	peer     netip.AddrPort
	mu       sync.Mutex
	opened   bool
	terminal chan struct{}
	once     sync.Once
}

func (b *fixedBind) failed() { b.once.Do(func() { close(b.terminal) }) }
func (b *fixedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.opened {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	local, err := netip.ParseAddrPort(b.conn.LocalAddr().String())
	if err != nil {
		return nil, 0, Invalid
	}
	b.opened = true
	return []conn.ReceiveFunc{b.receive}, local.Port(), nil
}
func (b *fixedBind) receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	n, err := b.conn.Read(bufs[0])
	if err != nil {
		b.failed()
		return 0, net.ErrClosed
	}
	sizes[0] = n
	eps[0] = &conn.StdNetEndpoint{AddrPort: b.peer}
	return 1, nil
}
func (b *fixedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if ep == nil || ep.DstToString() != b.peer.String() {
		return Denied
	}
	for _, v := range bufs {
		if _, err := b.conn.Write(v); err != nil {
			b.failed()
			return err
		}
	}
	return nil
}
func (b *fixedBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.opened {
		b.opened = false
		b.conn.Close()
	}
	return nil
}
func (b *fixedBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if s != b.peer.String() {
		return nil, Invalid
	}
	return &conn.StdNetEndpoint{AddrPort: b.peer}, nil
}
func (*fixedBind) BatchSize() int       { return 1 }
func (*fixedBind) SetMark(uint32) error { return nil }

type wireLink struct {
	info    Info
	cfg     wgConfig
	adapter *packetDevice
	device  *device.Device
	bind    *fixedBind
	once    sync.Once
}

func (l *wireLink) Info() Info            { return l.info }
func (l *wireLink) Done() <-chan struct{} { return l.bind.terminal }
func (l *wireLink) Err() error            { return Network }
func (l *wireLink) Close() {
	l.once.Do(func() {
		l.bind.failed()
		l.device.Close()
		l.bind.conn.Close()
	})
}
func (l *wireLink) Lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	return resolve(ctx, name, l.info.DNS, l.Dial, l.cfg.family)
}
func (l *wireLink) Dial(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	if !l.cfg.permits(dst.Addr()) || dst.Port() == 0 {
		return nil, Denied
	}
	select {
	case <-l.Done():
		return nil, Expired
	default:
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
		return l.adapter.DialTCP(ctx, "tcp", netip.AddrPort{}, dst)
	case "udp", "udp4", "udp6":
		return l.adapter.DialUDP(ctx, "udp", netip.AddrPort{}, dst)
	default:
		return nil, Denied
	}
}

// Never expose the UAPI dump. Parse only a completed handshake timestamp
// in-place and return no buffers to callers or to the state stream.
type handshakeClock int64

func (h *handshakeClock) Write(buf []byte) (int, error) {
	key := []byte("last_handshake_time_sec=")
	for line := range bytes.SplitSeq(buf, []byte{'\n'}) {
		if v, ok := bytes.CutPrefix(line, key); ok {
			n, err := strconv.ParseInt(string(v), 10, 64)
			if err == nil {
				*h = handshakeClock(n)
			}
		}
	}
	return len(buf), nil
}
func (l *wireLink) handshake(ctx context.Context) error {
	peer := l.device.LookupPeer(l.cfg.peer)
	if peer == nil {
		return Invalid
	}
	peer.SendKeepalive()
	ticker := time.NewTicker(90 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-l.Done():
			return Network
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			var stamp handshakeClock
			if l.device.IpcGetOperation(&stamp) != nil {
				return Network
			}
			if stamp > 0 {
				return nil
			}
		}
	}
}
func makeWireLink(p Profile, cfg wgConfig, private [32]byte, raw net.Conn) (*wireLink, error) {
	defer clear(private[:])
	peer, err := netip.ParseAddrPort(raw.RemoteAddr().String())
	if err != nil || !peer.Addr().IsValid() || peer.Port() == 0 {
		raw.Close()
		return nil, Invalid
	}
	stack, err := mipstack.New(mipstack.Config{MTU: mtu, LocalAddresses: cfg.addresses})
	if err != nil {
		raw.Close()
		return nil, Protocol
	}
	if stack.Start() != nil {
		stack.Close()
		raw.Close()
		return nil, Protocol
	}
	l := &wireLink{cfg: cfg, info: Info{Address: p.Address, DNS: slices.Clone(p.DNS)},
		adapter: &packetDevice{Stack: stack, events: make(chan tun.Event)}, bind: &fixedBind{conn: raw, peer: peer, terminal: make(chan struct{})}}
	l.device = device.NewDevice(l.adapter, l.bind, device.NewLogger(device.LogLevelSilent, ""))
	buf := make([]byte, 0, 192+len(cfg.allowed)*48)
	buf = append(buf, "private_key="...)
	buf = hex.AppendEncode(buf, private[:])
	buf = append(buf, "\nreplace_peers=true\npublic_key="...)
	buf = hex.AppendEncode(buf, cfg.peer[:])
	buf = fmt.Appendf(buf, "\nendpoint=%s\npersistent_keepalive_interval=%d\n", peer.String(), p.Keepalive)
	for _, prefix := range cfg.allowed {
		host := prefix.String()
		buf = fmt.Appendf(buf, "allowed_ip=%s\n", host)
		l.info.Resources = append(l.info.Resources, Resource{Host: host, Protocol: "all", To: 65535})
	}
	err = l.device.IpcSetOperation(bytes.NewReader(buf))
	clear(buf)
	if err != nil || l.device.Up() != nil {
		l.Close()
		return nil, Invalid
	}
	return l, nil
}
func openWireGuard(ctx context.Context, p Profile, c Credentials, dial Dialer) (Link, error) {
	cfg, err := parseWG(p)
	if err != nil {
		return nil, err
	}
	k, err := wireKey(c.Password)
	if err != nil {
		return nil, Invalid
	}
	defer clear(k[:])
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	raw, err := dial(ctx, "udp", cfg.endpoint)
	if err != nil {
		return nil, Network
	}
	link, err := makeWireLink(p, cfg, k, raw)
	if err != nil {
		return nil, err
	}
	if err = link.handshake(ctx); err != nil {
		link.Close()
		return nil, err
	}
	return link, nil
}
