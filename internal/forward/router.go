// Package forward connects the policy decision to concrete transports.
// It handles neither credentials on disk nor global system settings.
package forward

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"lanvia/internal/catalog"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

var (
	Blocked     = errors.New("blocked")
	Unavailable = errors.New("unavailable")
	Loop        = errors.New("loop")
)

type Plan struct {
	epoch   *byte
	Table   *policy.Table
	Index   catalog.Index
	Remote  map[string]bool
	Network catalog.Network
	Expand  func(netip.Addr) string
}
type Router struct {
	plan   atomic.Pointer[Plan]
	vpn    *vpn.Manager
	Ledger *observe.Ledger
	mu     sync.RWMutex
	listen string
}

func New(plan *Plan, manager *vpn.Manager, b *observe.Ledger) *Router {
	r := &Router{vpn: manager, Ledger: b}
	r.ReplaceNetwork(plan)
	return r
}

// Status-only refreshes (latency, favorites) must not revoke in-flight
// connections. Network replacement and security policy changes always do.
func (r *Router) Update(p *Plan) {
	next := *p
	next.epoch = r.Plan().epoch
	r.plan.Store(&next)
}
func (r *Router) ReplaceNetwork(p *Plan) {
	next := *p
	next.epoch = new(byte)
	r.plan.Store(&next)
}
func (r *Router) Install(p *Plan) {
	next := *p
	next.epoch = new(byte)
	p = &next
	old := r.plan.Swap(p)
	state, link := r.vpn.Snapshot()
	// Revoke stale exits, but avoid disrupting ordinary traffic when a
	// successful authentication adds unrelated company ranges.
	r.Ledger.DropIf(func(e observe.Entry) bool {
		d := policy.Destination{Host: e.Host, Port: e.Port, Network: e.Network, Process: e.Process}
		ip, _ := netip.ParseAddr(e.IP)
		if d.Host == "" {
			d.IP = ip
		}
		result := p.Table.MatchSession(d, link != nil, state.Grants)
		if result.NeedsIP && ip.IsValid() {
			d.IP = ip
			d.Resolved = true
			result = p.Table.MatchSession(d, link != nil, state.Grants)
		}
		if result.Target == policy.Block || result.Target != e.Group {
			return true
		}
		if ip.IsValid() && e.Exit != policy.Enterprise {
			d.Host = ""
			d.IP = ip
			guard := p.Table.MatchSession(d, link != nil, state.Grants)
			if guard.Protected && guard.Target != policy.Direct {
				return true
			}
		}
		if e.Node != "" {
			n, ok := p.Index.Nodes[e.Node]
			if !ok || old.Index.Nodes[e.Node] != n {
				return true
			}
		}
		for _, target := range p.Index.Candidates(result.Target) {
			if target == e.Node || target == e.Exit {
				return false
			}
		}
		return true
	})
}
func (r *Router) Plan() *Plan { return r.plan.Load() }
func (p *Plan) expand(d policy.Destination) policy.Destination {
	if p.Expand == nil {
		return d
	}
	ip := d.IP
	if d.Host != "" {
		ip, _ = netip.ParseAddr(d.Host)
	}
	if policy.Synthetic(ip) {
		if name := p.Expand(ip); name != "" {
			d.Host = name
			d.IP = netip.Addr{}
		}
	}
	return d
}
func (r *Router) CaptureRanges() policy.CaptureRanges {
	state, link := r.vpn.Snapshot()
	return r.Plan().Table.CaptureRanges(link != nil, state.Grants)
}
func (r *Router) Decide(d policy.Destination) policy.Decision {
	state, link := r.vpn.Snapshot()
	p := r.Plan()
	return p.Table.MatchSession(p.expand(d), link != nil, state.Grants)
}
func (r *Router) setAddress(addr string) { r.mu.Lock(); r.listen = addr; r.mu.Unlock() }

// IsListener checks the live listener even if it changed during DNS lookup.
func (r *Router) IsListener(addr string) bool { return r.self(addr) }
func (r *Router) self(addr string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.listen == "" {
		return false
	}
	_, listenPort, _ := net.SplitHostPort(r.listen)
	host, port, _ := net.SplitHostPort(addr)
	ip, _ := netip.ParseAddr(host)
	return port == listenPort && (host == "localhost" || ip.IsLoopback() || ip.IsUnspecified())
}

// Trace is populated by the same path as a real flow. It records only
// the user-requested diagnostic, never credentials or arbitrary payloads.
type Trace struct {
	Decision     policy.Decision `json:"decision"`
	IPs          []netip.Addr    `json:"ips,omitempty"`
	Exit         string          `json:"exit,omitempty"`
	Node         string          `json:"node,omitempty"`
	Method       string          `json:"method,omitempty"`
	Confirmation string          `json:"confirmation,omitempty"`
	LookupFailed bool            `json:"lookupFailed,omitempty"`
}

func (r *Router) Probe(ctx context.Context, d policy.Destination) (Trace, error) {
	var report Trace
	c, err := r.dial(ctx, d, &report)
	if c != nil {
		c.Close()
	}
	return report, err
}
func (r *Router) Dial(ctx context.Context, d policy.Destination) (net.Conn, error) {
	return r.dial(ctx, d, nil)
}
func (r *Router) dial(ctx context.Context, d policy.Destination, trace *Trace) (net.Conn, error) {
	if d.Network == "" {
		d.Network = "tcp"
	}
	if d.Port == 0 || d.Network != "tcp" && d.Network != "udp" {
		return nil, Blocked
	}
	if d.Host != "" {
		h, e := policy.Name(d.Host)
		if e != nil {
			return nil, Blocked
		}
		d.Host = h
		if ip, err := netip.ParseAddr(h); err == nil {
			d.IP = ip.Unmap()
			d.Host = ""
		}
	}
	if d.Host == "" && !d.IP.IsValid() {
		return nil, Blocked
	}
	plan := r.Plan()
	d = plan.expand(d)
	host := d.Host
	if host == "" {
		host = d.IP.String()
	}
	endpoint := net.JoinHostPort(host, strconv.Itoa(int(d.Port)))
	if r.self(endpoint) {
		return nil, Loop
	}
	state, link := r.vpn.Snapshot()
	result := plan.Table.MatchSession(d, link != nil, state.Grants)
	if trace != nil {
		trace.Decision = result
	}
	if result.NeedsIP {
		// Only a reached IP rule without no-resolve may ask for DNS. A
		// hostname already claimed by the VPN never enters this branch.
		if ips, err := plan.Network.Resolve(ctx, d.Host); err == nil && len(ips) > 0 {
			d.IP = ips[0].Unmap()
			d.Resolved = true
			result = plan.Table.MatchSession(d, link != nil, state.Grants)
			if trace != nil {
				trace.IPs = ips
				trace.Decision = result
			}
		} else if trace != nil {
			trace.LookupFailed = true
		}
		if plan.epoch != r.Plan().epoch {
			return nil, Unavailable
		}
	}
	if result.Target == policy.Block {
		return nil, Blocked
	}
	choices := plan.Index.Candidates(result.Target)
	if len(choices) == 0 {
		return nil, Unavailable
	}
	for _, target := range choices {
		if ctx.Err() != nil {
			return nil, Unavailable
		}
		var conn net.Conn
		var err error
		ip := ""
		node, feed, exit := "", "", target
		if d.IP.IsValid() {
			ip = d.IP.String()
		}
		switch target {
		case policy.Block:
			if trace != nil {
				trace.Method = "blocked"
			}
			return nil, Blocked
		case policy.Enterprise:
			if trace != nil {
				trace.Method = "enterprise"
			}
			if link == nil {
				return nil, Blocked
			}
			addresses := []netip.Addr{d.IP}
			if d.Host != "" {
				addresses, err = link.Lookup(ctx, d.Host)
				if err != nil {
					if trace != nil {
						trace.LookupFailed = true
					}
					return nil, vpn.NoDNS
				}
			}
			if trace != nil {
				trace.IPs = addresses
			}
			for _, addr := range addresses {
				// A permitted name must not bypass a more restrictive grant
				// on its numeric destination returned by enterprise DNS.
				resolved := d
				resolved.Host = ""
				resolved.IP = addr.Unmap()
				if check := plan.Table.MatchSession(resolved, true, state.Grants); check.Protected && check.Target != policy.Enterprise {
					continue
				}
				conn, err = link.Dial(ctx, d.Network, netip.AddrPortFrom(addr, d.Port))
				if err == nil {
					ip = addr.String()
					break
				}
			}
			if conn == nil {
				return nil, Unavailable
			}
		case policy.Direct:
			if trace != nil {
				trace.Method = "system"
			}
			ips := []netip.Addr{d.IP}
			if !d.Resolved {
				var e error
				ips, e = plan.Network.Resolve(ctx, host)
				if e != nil {
					if trace != nil {
						trace.LookupFailed = true
					}
					return nil, Unavailable
				}
			}
			if trace != nil {
				trace.IPs = ips
			}
			for _, a := range ips {
				a = a.Unmap()
				resolved := d
				resolved.Host = ""
				resolved.IP = a
				check := plan.Table.MatchSession(resolved, link != nil, state.Grants)
				if check.Protected && check.Target != policy.Direct || a.IsUnspecified() || a.IsMulticast() {
					return nil, Blocked
				}
				address := netip.AddrPortFrom(a, d.Port).String()
				if r.self(address) {
					return nil, Loop
				}
				conn, err = plan.Network.Direct(ctx, d.Network, address)
				if err == nil {
					ip = a.String()
					break
				}
			}
		default:
			if trace != nil {
				trace.Method = "node"
			}
			n, ok := plan.Index.Nodes[target]
			if !ok || r.self(n.Endpoint()) {
				return nil, Unavailable
			}
			node, feed, exit = n.ID, n.Feed, "PROXY"
			safe := plan.Network
			safe.Self = r.self
			if d.Network == "udp" {
				conn, err = n.OpenDatagram(ctx, safe, plan.Remote[feed], endpoint)
			} else {
				conn, err = n.Open(ctx, safe, plan.Remote[feed], endpoint)
			}
		}
		if err == nil && conn != nil {
			wrapped := r.Ledger.Wrap(conn, d, result, exit, node, feed, ip)
			if plan.epoch != r.Plan().epoch {
				wrapped.Close()
				return nil, Unavailable
			}
			if target == policy.Enterprise {
				if _, live := r.vpn.Snapshot(); live != link {
					wrapped.Close()
					return nil, Unavailable
				}
			}
			if trace != nil {
				trace.Exit, trace.Node = exit, node
				trace.Confirmation = "transport"
				if d.Network == "tcp" {
					if node == "" {
						trace.Confirmation = "tcp"
					} else if kind := plan.Index.Nodes[node].Kind; kind == "http" || kind == "socks5" {
						trace.Confirmation = "proxy"
					}
				}
			}
			return wrapped, nil
		}
	}
	return nil, Unavailable
}
func (r *Router) Check(ctx context.Context, expected catalog.Node) catalog.Health {
	p := r.Plan()
	n, exists := p.Index.Nodes[expected.ID]
	h := catalog.Health{Checked: time.Now().Unix()}
	if !exists || n != expected || r.self(n.Endpoint()) {
		h.Error = "invalid_node"
		return h
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	start := time.Now()
	safe := p.Network
	safe.Self = r.self
	c, e := n.Reach(ctx, safe, p.Remote[n.Feed])
	if e != nil {
		h.Error = "unreachable"
	} else {
		h.Latency = max(1, int(time.Since(start).Milliseconds()))
		c.Close()
	}
	return h
}
