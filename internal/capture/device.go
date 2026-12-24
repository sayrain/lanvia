package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"lanvia/internal/catalog"
	"lanvia/internal/forward"
	"lanvia/internal/policy"
)

var (
	// The only address ranges intentionally left out of the Darwin split.
	uncaptured  = [...]netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("::/16")}
	Permission  = errors.New("tun_permission")
	Conflict    = errors.New("tun_conflict")
	Resolver    = errors.New("tun_resolver")
	Uplink      = errors.New("tun_uplink")
	Lost        = errors.New("tun_lost")
	Unsupported = errors.New("tun_unavailable")
)

// A socket and its temporary system configuration belong to the same lease.
// Request may open the interface, but only Commit is allowed to install routes.
type Device interface {
	io.ReadWriteCloser
	Name() string
	Underlay() Physical
	Commit() error
	Lost() <-chan struct{}
}

type Physical struct {
	revision    uint64
	V4, V6      int
	DNS         []netip.Addr
	Local       []netip.Prefix
	Bind        func(context.Context, int, string, netip.AddrPort) (net.Conn, error)
	unreachable func()
}

func (p Physical) index(a netip.Addr) int {
	if a.Unmap().Is4() {
		return p.V4
	}
	return p.V6
}

func (p Physical) Check(table policy.CaptureRanges) error {
	if p.Bind == nil || p.V4 < 0 || p.V6 < 0 || p.V4 == 0 && p.V6 == 0 {
		return Unsupported
	}
	if len(p.DNS) > 8 || len(p.upstreams()) == 0 {
		return Resolver
	}
	for _, prefix := range p.Local {
		if !prefix.IsValid() || prefix.Overlaps(fake4) || prefix.Overlaps(fake6) || table.Conflicts(prefix) {
			return Conflict
		}
	}
	if table.Conflicts(fake4) || table.Conflicts(fake6) {
		return Conflict
	}
	for _, space := range uncaptured {
		if table.Conflicts(space) {
			return Conflict
		}
	}
	return nil
}

// 轻量级有界物理 DNS 缓存：随每次物理路径更换自然失效，避免重复解析开销。
type dnsCacheEntry struct {
	ips     []netip.Addr
	expires int64
}

type dnsCache struct {
	mu      sync.RWMutex
	entries map[string]dnsCacheEntry
}

func (c *dnsCache) get(host string) ([]netip.Addr, bool) {
	now := time.Now().Unix()
	c.mu.RLock()
	e, ok := c.entries[host]
	c.mu.RUnlock()
	if !ok || now >= e.expires {
		return nil, false
	}
	return slices.Clone(e.ips), true
}

func (c *dnsCache) put(host string, ips []netip.Addr) {
	now := time.Now().Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]dnsCacheEntry, 128)
	}
	if len(c.entries) >= 2048 {
		for k, v := range c.entries {
			if now >= v.expires {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= 2048 {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[host] = dnsCacheEntry{ips: slices.Clone(ips), expires: now + 30}
}

// Happy Eyeballs 错峰双栈建连：避免 IPv6 半通时阻塞 8 秒才切回 IPv4。
func dialHappy(ctx context.Context, ips []netip.Addr, dialOne func(context.Context, netip.Addr) (net.Conn, error)) (net.Conn, netip.Addr, error) {
	if len(ips) == 0 {
		return nil, netip.Addr{}, forward.Unavailable
	}
	if len(ips) == 1 {
		c, err := dialOne(ctx, ips[0])
		return c, ips[0], err
	}
	// 交错排列 IPv4/IPv6，确保前两个候选中尽可能包含不同地址族。
	ordered := make([]netip.Addr, 0, len(ips))
	var v4, v6 []netip.Addr
	for _, ip := range ips {
		if ip.Is4() {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	for i := 0; i < len(v4) || i < len(v6); i++ {
		if i < len(v4) {
			ordered = append(ordered, v4[i])
		}
		if i < len(v6) {
			ordered = append(ordered, v6[i])
		}
	}
	type outcome struct {
		conn net.Conn
		ip   netip.Addr
		err  error
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan outcome, len(ordered))
	limit := min(len(ordered), 4)
	started := 0
	launch := func(addr netip.Addr) {
		started++
		go func() {
			c, err := dialOne(raceCtx, addr)
			select {
			case results <- outcome{c, addr, err}:
			case <-raceCtx.Done():
				if c != nil {
					c.Close()
				}
			}
		}()
	}
	launch(ordered[0])
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	var lastErr error
	completed := 0
	for completed < limit {
		if started < limit {
			select {
			case r := <-results:
				completed++
				if r.err == nil && r.conn != nil {
					cancel()
					return r.conn, r.ip, nil
				}
				lastErr = r.err
				if started < limit {
					launch(ordered[started])
					timer.Reset(250 * time.Millisecond)
				}
			case <-timer.C:
				launch(ordered[started])
				if started < limit {
					timer.Reset(250 * time.Millisecond)
				}
			case <-ctx.Done():
				return nil, netip.Addr{}, ctx.Err()
			}
		} else {
			select {
			case r := <-results:
				completed++
				if r.err == nil && r.conn != nil {
					cancel()
					return r.conn, r.ip, nil
				}
				lastErr = r.err
			case <-ctx.Done():
				return nil, netip.Addr{}, ctx.Err()
			}
		}
	}
	if lastErr == nil {
		lastErr = forward.Unavailable
	}
	return nil, netip.Addr{}, lastErr
}

// The gateway, node connections, subscription transport and resolver must
// leave through a physical interface. Never fall back to a default dialer.
func (p Physical) network() catalog.Network {
	servers := p.upstreams()
	cache := &dnsCache{}
	numeric := func(ctx context.Context, proto string, ep netip.AddrPort) (net.Conn, error) {
		a := ep.Addr().Unmap()
		if !ep.IsValid() || ep.Port() == 0 || a.Zone() != "" || !a.IsGlobalUnicast() || Synthetic(a) || p.index(a) == 0 {
			return nil, Conflict
		}
		if strings.HasPrefix(proto, "udp") {
			proto = "udp"
		} else if strings.HasPrefix(proto, "tcp") {
			proto = "tcp"
		} else {
			return nil, Conflict
		}
		if a.Is4() {
			proto += "4"
		} else {
			proto += "6"
		}
		return p.Bind(ctx, p.index(a), proto, netip.AddrPortFrom(a, ep.Port()))
	}
	resolve := func(ctx context.Context, host string) ([]netip.Addr, error) {
		canonical, err := policy.Name(host)
		if err != nil {
			return nil, Resolver
		}
		if a, e := netip.ParseAddr(canonical); e == nil {
			return []netip.Addr{a.Unmap()}, nil
		}
		if cached, ok := cache.get(canonical); ok {
			return cached, nil
		}
		unroutable := 0
		for _, dns := range servers {
			// Count only kernel route failures on an actual lookup. The Go
			// resolver can dial concurrently for A and AAAA. A timeout,
			// refusal or NXDOMAIN is not evidence of a broken uplink.
			var failed, other atomic.Bool
			r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, netw, _ string) (net.Conn, error) {
				c, err := p.dialResolver(ctx, netw, dns)
				if errors.Is(err, syscall.ENETUNREACH) {
					failed.Store(true)
				} else {
					other.Store(true)
				}
				return c, err
			}}
			part, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
			ips, e := r.LookupNetIP(part, "ip", canonical+".")
			cancel()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if e != nil || len(ips) == 0 {
				if failed.Load() && !other.Load() && !errors.Is(e, context.DeadlineExceeded) {
					unroutable++
				}
				continue
			}
			filtered := ips[:0]
			for _, a := range ips {
				a = a.Unmap()
				if Synthetic(a) {
					return nil, errors.Join(Resolver, catalog.SyntheticAnswer)
				}
				if !a.IsGlobalUnicast() || a.Zone() != "" {
					return nil, Resolver
				}
				if p.index(a) > 0 {
					filtered = append(filtered, a)
				}
			}
			if len(filtered) > 0 {
				cache.put(canonical, filtered)
				return filtered, nil
			}
		}
		if unroutable > 0 && unroutable == len(servers) && p.unreachable != nil {
			p.unreachable()
			return nil, Uplink
		}
		return nil, Resolver
	}
	exchangeDNS := func(ctx context.Context, query []byte) ([]byte, error) {
		for _, dns := range servers {
			c, err := p.dialResolver(ctx, "udp", dns)
			if err != nil {
				continue
			}
			_ = c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
			if deadline, ok := ctx.Deadline(); ok {
				_ = c.SetDeadline(deadline)
			}
			if _, err := c.Write(query); err != nil {
				c.Close()
				continue
			}
			buf := make([]byte, 4096)
			n, err := c.Read(buf)
			c.Close()
			if err == nil && n >= 12 {
				return buf[:n], nil
			}
		}
		return nil, Resolver
	}
	return catalog.Network{Lookup: resolve, ExchangeDNS: exchangeDNS, Dial: func(ctx context.Context, network, endpoint string) (net.Conn, error) {
		if ap, err := netip.ParseAddrPort(endpoint); err == nil {
			return numeric(ctx, network, ap)
		}
		host, port, err := net.SplitHostPort(endpoint)
		if err != nil {
			return nil, Conflict
		}
		addr, e := netip.ParseAddrPort("127.0.0.1:" + port)
		if e != nil || addr.Port() == 0 {
			return nil, Conflict
		}
		ips, e := resolve(ctx, host)
		if e != nil {
			return nil, e
		}
		conn, _, err := dialHappy(ctx, ips, func(c context.Context, ip netip.Addr) (net.Conn, error) {
			return numeric(c, network, netip.AddrPortFrom(ip, addr.Port()))
		})
		if err != nil {
			return nil, forward.Unavailable
		}
		return conn, nil
	}}
}

type Session struct {
	device   Device
	physical Physical
	stack    *Stack
	names    *Names
	stop     sync.Once
	done     chan struct{}
	uplink   chan struct{}
}

func Prepare(d Device, router *forward.Router, names *Names, owner LookupProcess) (*Session, error) {
	p := d.Underlay()
	if err := p.Check(router.CaptureRanges()); err != nil {
		d.Close()
		return nil, err
	}
	if names == nil {
		names = NewNames()
	}
	stack, err := New(router, names, owner)
	if err != nil {
		d.Close()
		return nil, stackSetup
	}
	s := &Session{device: d, physical: p, stack: stack, names: names, done: make(chan struct{}), uplink: make(chan struct{}, 1)}
	go s.read()
	go s.write()
	go func() {
		select {
		case <-s.done:
		case <-d.Lost():
			s.Close()
		}
	}()
	return s, nil
}
func (s *Session) Name() string                { return s.device.Name() }
func (s *Session) UplinkLost() <-chan struct{} { return s.uplink }

// ProbeNetwork uses the physical DNS and interface without notifying the
// tunnel's failure handler. A single failed probe must not end the session.
func (s *Session) ProbeNetwork() catalog.Network { return s.physical.network() }

func (s *Session) Network() catalog.Network {
	p, signal := s.physical, s.uplink
	p.unreachable = func() {
		select {
		case signal <- struct{}{}:
		default:
		}
	}
	return p.network()
}
func (s *Session) Lookup(a netip.Addr) string             { return s.names.lookup(a) }
func (s *Session) Check(table policy.CaptureRanges) error { return s.physical.Check(table) }

type pathMonitor interface {
	Changes() <-chan struct{}
	Refresh(context.Context) (Physical, error)
}

func (s *Session) Changes() <-chan struct{} {
	if d, ok := s.device.(pathMonitor); ok {
		return d.Changes()
	}
	return nil
}
func (s *Session) ReadPath(ctx context.Context) (Physical, error) {
	d, ok := s.device.(pathMonitor)
	if !ok {
		return Physical{}, Unsupported
	}
	// Keep the authenticated interface across outages of arbitrary length.
	// A new path notification interrupts the backoff. Polling also covers
	// changes coalesced by macOS while asleep or returning to the same Wi-Fi.
	const initial = 200 * time.Millisecond
	delay := initial
	var verifyUntil time.Time
	for {
		if err := ctx.Err(); err != nil {
			return Physical{}, err
		}
		p, err := d.Refresh(ctx)
		switch err {
		case physicalPath, noResolvers, pathChanged:
			verifyUntil = time.Time{}
		case dnsVerify, incompleteRoutes, scopedResolvers, virtualResolvers:
			// Allow staged publication, but never treat a failed ownership
			// check or an unsafe resolver as an indefinite network outage.
			if verifyUntil.IsZero() {
				verifyUntil = time.Now().Add(5 * time.Second)
			} else if !time.Now().Before(verifyUntil) {
				return Physical{}, err
			}
			delay = initial
		default:
			return p, err
		}
		select {
		case <-ctx.Done():
			return Physical{}, ctx.Err()
		case <-s.done:
			return Physical{}, Lost
		case <-d.Changes():
			delay = initial
		case <-time.After(delay):
			delay = min(2*delay, 5*time.Second)
		}
	}
}

// A wake is only a reason to check the path. Do not tear down healthy
// application streams if the verified physical route is still the same.
func (s *Session) SamePath(p Physical) bool {
	old := s.physical
	return old.revision == p.revision && old.V4 == p.V4 && old.V6 == p.V6 &&
		slices.Equal(old.DNS, p.DNS) && slices.Equal(old.Local, p.Local)
}

// Only the engine event loop changes the active path. Previously created
// dialers and their late failure notifications belong to the old network.
func (s *Session) ApplyPath(p Physical, table policy.CaptureRanges) error {
	select {
	case <-s.done:
		return Lost
	default:
	}
	if err := p.Check(table); err != nil {
		return err
	}
	s.physical = p
	s.uplink = make(chan struct{}, 1)
	return nil
}
func (s *Session) Done() <-chan struct{} { return s.done }
func (s *Session) Commit() error {
	if err := s.device.Commit(); err != nil {
		s.Close()
		return err
	}
	select {
	case <-s.done:
		return Lost
	default:
		return nil
	}
}
func (s *Session) Close() {
	s.stop.Do(func() {
		s.device.Close()
		s.stack.Close()
		close(s.done)
	})
}

// Apple's utun datagrams carry a 32-bit address family in network byte order.
func family(data []byte) uint32 {
	if len(data) < 20 {
		return 0
	}
	if data[0]>>4 == 4 {
		return 2
	}
	if data[0]>>4 == 6 && len(data) >= 40 {
		return 30
	}
	return 0
}
func (s *Session) read() {
	defer s.Close()
	buf := make([]byte, 65535+4)
	for {
		n, err := s.device.Read(buf)
		if err != nil || n == 0 {
			return
		}
		if n < 24 {
			continue
		}
		packet := buf[4:n]
		if tag := family(packet); tag == 0 || binary.BigEndian.Uint32(buf[:4]) != tag {
			continue
		}
		if err := s.stack.Inject(packet); errors.Is(err, os.ErrClosed) {
			return
		}
	}
}
func (s *Session) write() {
	defer s.Close()
	buf := make([]byte, 65535+4)
	for {
		n, err := s.stack.Packet(buf[4:])
		if err != nil {
			return
		}
		f := family(buf[4 : 4+n])
		if f == 0 {
			continue
		}
		binary.BigEndian.PutUint32(buf[:4], f)
		if written, err := s.device.Write(buf[:n+4]); err != nil || written != n+4 {
			return
		}
	}
}
