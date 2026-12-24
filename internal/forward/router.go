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
	epoch          *byte
	waitingForPath bool
	Table          *policy.Table
	Index          catalog.Index
	Remote         map[string]bool
	Network        catalog.Network
	Expand         func(netip.Addr) string
	BlockProxyIPv6 bool
}

// Apply only to an unpublished plan. Empty network callbacks would fall
// back to system dialing and DNS, including for background requests.
func (p *Plan) PauseNetwork() {
	p.waitingForPath = true
	p.Network.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, Unavailable }
	p.Network.Lookup = func(context.Context, string) ([]netip.Addr, error) { return nil, Unavailable }
	p.Network.ExchangeDNS = func(context.Context, []byte) ([]byte, error) { return nil, Unavailable }
}

func (p *Plan) ResumeNetwork(n catalog.Network) {
	p.waitingForPath = false
	n.Restricted = p.Network.Restricted
	p.Network = n
}

type exitV4Entry struct {
	ip      netip.Addr
	err     error
	expires int64
}
type exitV4Call struct {
	done   chan struct{}
	cancel context.CancelFunc
	ip     netip.Addr
	err    error
}
type Router struct {
	plan       atomic.Pointer[Plan]
	vpn        *vpn.Manager
	Ledger     *observe.Ledger
	mu         sync.RWMutex
	listen     string
	v4mu       sync.Mutex
	v4Cache    map[string]exitV4Entry
	v4Inflight map[string]*exitV4Call
	dohUntil   map[string]int64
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

// Publish the new epoch and detach all resolver state in one critical section.
// Stable node IDs can refer to a different server after a subscription refresh.
func (r *Router) replacePlan(p *Plan) (old, current *Plan) {
	next := *p
	next.epoch = new(byte)
	r.v4mu.Lock()
	old = r.plan.Swap(&next)
	pending := r.v4Inflight
	r.v4Inflight = nil
	r.v4Cache = nil
	r.dohUntil = nil
	r.v4mu.Unlock()
	for _, call := range pending {
		call.cancel()
	}
	return old, &next
}
func (r *Router) ReplaceNetwork(p *Plan) {
	r.replacePlan(p)
}
func (r *Router) Install(p *Plan) {
	old, p := r.replacePlan(p)
	state, link := r.vpn.Snapshot()
	// Revoke stale exits, but avoid disrupting ordinary traffic when a
	// successful authentication adds unrelated company ranges.
	r.Ledger.ReviewRoutes(func(e observe.Entry) (int, bool) {
		if old != nil && old.BlockProxyIPv6 != p.BlockProxyIPv6 && e.Exit == "PROXY" {
			return 0, false
		}
		d := policy.Destination{Host: e.Host, Port: e.Port, Network: e.Network, Process: e.Process, ProcessPath: e.ProcessPath}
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
			return 0, false
		}
		if ip.IsValid() && e.Exit != policy.Enterprise {
			d.Host = ""
			d.IP = ip
			guard := p.Table.MatchSession(d, link != nil, state.Grants)
			if guard.Protected && guard.Target != policy.Direct {
				return 0, false
			}
		}
		if e.Node != "" {
			n, ok := p.Index.Nodes[e.Node]
			if !ok || old.Index.Nodes[e.Node] != n {
				return 0, false
			}
		}
		for _, target := range p.Index.CandidatesFor(result.Target, d.Network) {
			if target == e.Node || target == e.Exit {
				// Session grants can move subsequent rows. Only link to
				// a number if the original rule still matches.
				if result.Source == e.Source && result.Rule == e.Rule {
					return result.Order, true
				}
				return 0, true
			}
		}
		return 0, false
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

// ResolveBypass 为命中 Fake-IP 旁路的域名解析真实 IP（企业域走企业 DNS，专用内网域走内网 DNS，其余走物理 DNS）。
func (r *Router) ResolveBypass(ctx context.Context, host string) ([]netip.Addr, error) {
	plan := r.Plan()
	if plan.waitingForPath {
		return nil, Unavailable
	}
	state, link := r.vpn.Snapshot()
	d := policy.Destination{Host: host, Network: "tcp", Port: 443}
	decision := plan.Table.MatchSession(d, link != nil, state.Grants)
	if decision.Target == policy.Block {
		return nil, Blocked
	}
	if decision.Target == policy.Enterprise {
		if link == nil {
			return nil, Blocked
		}
		return link.Lookup(ctx, plan.Table.LookupName(host))
	}
	if servers := plan.Table.LANResolvers(host); len(servers) > 0 {
		return plan.lookupLocal(ctx, host, servers, link != nil, state.Grants)
	}
	if plan.Network.Lookup == nil {
		return nil, Unavailable
	}
	return plan.Network.Lookup(ctx, plan.Table.LookupName(host))
}

// PrefersDirect checks the logical first exit, before UDP capability
// filtering can remove a proxy and leave a fallback DIRECT in first place.
func (p *Plan) PrefersDirect(target string) bool {
	if target == policy.Direct {
		return true
	}
	if _, ok := p.Index.Groups[target]; !ok {
		return false
	}
	choices := p.Index.CandidatesFor(target, "tcp")
	return len(choices) > 0 && choices[0] == policy.Direct
}

// ForwardDNS 仅将明确属于内网专用 DNS 或明确直连（且非待解析公网域）的非 A/AAAA 查询透传给对应解析器；
// 凡走代理、走企业 VPN 或待 IP 规则判定的公网域名一律禁止发往物理 DNS，防止浏览器 HTTPS/SVCB 查询造成 DNS 泄漏。
func (r *Router) ForwardDNS(ctx context.Context, host string, packet []byte) ([]byte, error) {
	plan := r.Plan()
	if plan.waitingForPath {
		return nil, Unavailable
	}
	state, link := r.vpn.Snapshot()
	decision := plan.Table.MatchSession(policy.Destination{Host: host, Network: "udp", Port: 53}, link != nil, state.Grants)
	if decision.Target == policy.Block {
		return nil, Blocked
	}
	if servers := plan.Table.LANResolvers(host); len(servers) > 0 {
		// A LAN zone cannot override an enterprise or proxy route.
		if !plan.PrefersDirect(decision.Target) {
			return nil, Unavailable
		}
		for _, srv := range servers {
			c, err := plan.dialLocalDNS(ctx, "udp", srv, link != nil, state.Grants)
			if err != nil {
				continue
			}
			_ = c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
			_, werr := c.Write(packet)
			var buf [4096]byte
			n, rerr := c.Read(buf[:])
			c.Close()
			if werr == nil && rerr == nil && n >= 12 {
				return append([]byte(nil), buf[:n]...), nil
			}
		}
		return nil, Unavailable
	}
	if decision.NeedsIP || decision.Target != policy.Direct || plan.Network.ExchangeDNS == nil {
		return nil, Unavailable
	}
	return plan.Network.ExchangeDNS(ctx, packet)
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
	if plan.waitingForPath {
		return nil, Unavailable
	}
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
	lookup := host
	if plan.Expand != nil {
		// Only the TUN resolver forces absolute names. The native resolver
		// already applies the service's own search list outside TUN.
		lookup = plan.Table.LookupName(host)
	}
	servers := plan.Table.LANResolvers(d.Host)
	resolve := func() ([]netip.Addr, error) {
		if len(servers) > 0 {
			return plan.lookupLocal(ctx, d.Host, servers, link != nil, state.Grants)
		}
		return plan.Network.Resolve(ctx, lookup)
	}
	// Evaluating an IP rule for a proxy-bound name must not expose that name to
	// the physical network's resolver. Resolve through the selected exit instead;
	// if the exit cannot answer, the name still reaches it inside the tunnel.
	resolveExit := func(target string) (string, []netip.Addr, error) {
		// 出口 DNS 经 TCP 53 / TCP 443 DoH 隧道查询，始终按 tcp 候选查找代理节点，
		// 避免 UDP（例如 WebRTC STUN / QUIC）在节点不支持 UDP 时误判为无节点而泄漏给物理 DNS。
		choices := plan.Index.CandidatesFor(target, "tcp")
		if len(choices) == 0 {
			return "", nil, Unavailable
		}
		// 仅尝试位于任意非代理成员（如 DIRECT）之前的代理节点；第一候选为 DIRECT 时绝不发往后续代理。
		safe := plan.Network
		safe.Self = r.self
		var lastErr error = Unavailable
		var tried bool
		for _, id := range choices {
			node, ok := plan.Index.Nodes[id]
			if !ok {
				break
			}
			tried = true
			ips, err := node.ResolveVia(ctx, safe, plan.Remote[node.Feed], lookup)
			if err == nil && len(ips) > 0 {
				return node.ID, ips, nil
			}
			if errors.Is(err, catalog.ExitNoName) || errors.Is(err, catalog.ExitNoV4) {
				return node.ID, nil, err
			}
			lastErr = err
			if ctx.Err() != nil {
				return "", nil, ctx.Err()
			}
		}
		if !tried {
			return "", nil, Unavailable
		}
		return "", nil, lastErr
	}
	if trace != nil {
		trace.Decision = result
	}
	var exitResolvedNode string
	var exitResolvedIPs []netip.Addr
	var resolvedIPs []netip.Addr
	var exitResolvedNoName bool
	var exitResolvedNoV4 bool
	var exitResolveFailed bool
	needsIP := result.NeedsIP
	if needsIP {
		// Only a reached IP rule without no-resolve may ask for DNS. A
		// hostname already claimed by the VPN never enters this branch.
		var ips []netip.Addr
		var err error
		if len(servers) == 0 && result.Target != policy.Direct && result.Target != policy.Block && result.Target != policy.Enterprise {
			exitResolvedNode, ips, err = resolveExit(result.Target)
			exitResolvedIPs = ips
			exitResolvedNoName = errors.Is(err, catalog.ExitNoName)
			exitResolvedNoV4 = errors.Is(err, catalog.ExitNoV4)
			exitResolveFailed = err != nil || len(ips) == 0
			// 仅当目标非公网域名或当前完全未配置代理节点时才回退本机物理 DNS；
			// 公网域名在出口 DNS 返回 NXDOMAIN、无 A 记录、超时或解析失败时一律不回退物理 DNS，防止 DNS 泄漏。
			noProxyConfigured := len(plan.Index.Nodes) == 0 && errors.Is(err, Unavailable)
			if (err != nil || len(ips) == 0) && (!catalog.PublicName(d.Host) || noProxyConfigured) {
				exitResolvedNode = ""
				exitResolvedIPs = nil
				exitResolvedNoName = false
				exitResolvedNoV4 = false
				exitResolveFailed = false
				ips, err = resolve()
			}
		} else {
			ips, err = resolve()
		}
		if err == nil && len(ips) > 0 {
			d.IP = ips[0].Unmap()
			d.Resolved = true
			resolvedIPs = ips
			result = plan.Table.MatchSession(d, link != nil, state.Grants)
			if trace != nil {
				trace.IPs = ips
				trace.Decision = result
			}
		} else {
			if trace != nil {
				trace.LookupFailed = true
			}
			if len(servers) > 0 {
				return nil, Unavailable
			}
		}
		if plan.epoch != r.Plan().epoch {
			return nil, Unavailable
		}
	}
	if result.Target == policy.Block {
		return nil, Blocked
	}
	logicalChoices := plan.Index.CandidatesFor(result.Target, "tcp")
	choices := plan.Index.CandidatesFor(result.Target, d.Network)
	if len(choices) == 0 {
		return nil, Unavailable
	}
	// 判断用户/策略的首要意图是否为直连（显式 DIRECT 规则、手选 DIRECT 或策略组首位即 DIRECT）。
	// 当逻辑首位为代理节点时，严禁因出口 DNS 失败、严格 IPv4 策略或前方代理不支持 UDP 而静默滑落至组内后置 DIRECT 导致本机 DNS 与真实 IP 泄漏。
	explicitDirect := result.Target == policy.Direct || (len(logicalChoices) > 0 && logicalChoices[0] == policy.Direct)
	hasAnyProxyCandidate := false
	hasOnlyRemoteOrPublicProxy := false
	for _, id := range choices {
		if n, ok := plan.Index.Nodes[id]; ok {
			hasAnyProxyCandidate = true
			if plan.Remote[n.Feed] || catalog.PublicName(n.Server) {
				hasOnlyRemoteOrPublicProxy = true
			} else {
				hasOnlyRemoteOrPublicProxy = false
				break
			}
		}
	}
	if !explicitDirect && result.Target != policy.Enterprise {
		if exitResolvedNoName && d.Host != "" && catalog.PublicName(d.Host) {
			if !hasAnyProxyCandidate || (plan.BlockProxyIPv6 && hasOnlyRemoteOrPublicProxy) {
				return nil, Blocked
			}
		}
		if plan.BlockProxyIPv6 && exitResolvedNoV4 && d.Host != "" && catalog.PublicName(d.Host) {
			if !hasAnyProxyCandidate || hasOnlyRemoteOrPublicProxy {
				return nil, Blocked
			}
		}
		if plan.BlockProxyIPv6 && len(exitResolvedIPs) > 0 {
			hasV4 := false
			for _, candidate := range exitResolvedIPs {
				if candidate.Unmap().Is4() {
					hasV4 = true
					break
				}
			}
			if !hasV4 && (!hasAnyProxyCandidate || hasOnlyRemoteOrPublicProxy) {
				return nil, Blocked
			}
		}
	}
	// 检查是否存在排在 DIRECT 之前、且在 UDP 过滤中被剔除的代理节点，或此前公网出口预解析已失败。
	udpProxyFilteredBeforeDirect := false
	if d.Network == "udp" && !explicitDirect {
		for _, id := range logicalChoices {
			if id == policy.Direct {
				break
			}
			if n, ok := plan.Index.Nodes[id]; ok && !n.UDP {
				udpProxyFilteredBeforeDirect = true
				break
			}
		}
	}
	// 当关闭代理 IPv6 且前方代理节点因严格 IPv4 出口解析不可用被跳过、或 UDP 因前方代理不支持 UDP 被过滤、
	// 或公网代理出口预解析失败时，允许尝试组内其他可用代理节点，但绝不允许滑落至后续 DIRECT 候选。
	strictV4Skipped := (!explicitDirect && udpProxyFilteredBeforeDirect) ||
		(!explicitDirect && exitResolveFailed && d.Host != "" && catalog.PublicName(d.Host))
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
				addresses, err = link.Lookup(ctx, plan.Table.LookupName(d.Host))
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
			if strictV4Skipped {
				continue
			}
			if trace != nil {
				trace.Method = "system"
				if len(servers) > 0 {
					trace.Method = "lan"
				}
			}
			ips := resolvedIPs
			if len(ips) == 0 {
				ips = []netip.Addr{d.IP}
			}
			if !d.Resolved {
				var e error
				ips, e = resolve()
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
			valid := make([]netip.Addr, 0, len(ips))
			for _, a := range ips {
				a = a.Unmap()
				resolved := d
				resolved.IP = a
				resolved.Resolved = true
				if needsIP {
					// Apply the full rule order, including the original hostname,
					// process and port, before racing any alternative address.
					candidate := plan.Table.MatchSession(resolved, link != nil, state.Grants)
					if candidate.Target != result.Target && !plan.PrefersDirect(candidate.Target) {
						continue
					}
				}
				resolved.Host = ""
				check := plan.Table.MatchSession(resolved, link != nil, state.Grants)
				if check.Protected && check.Target != policy.Direct || a.IsUnspecified() || a.IsMulticast() {
					return nil, Blocked
				}
				address := netip.AddrPortFrom(a, d.Port).String()
				if r.self(address) {
					return nil, Loop
				}
				valid = append(valid, a)
			}
			if len(valid) == 0 || plan.epoch != r.Plan().epoch {
				return nil, Unavailable
			}
			winner := valid[0]
			if len(valid) == 1 {
				conn, err = plan.Network.Direct(ctx, d.Network, netip.AddrPortFrom(winner, d.Port).String())
			} else {
				conn, winner, err = dialDirectHappy(ctx, valid, d.Network, d.Port, plan.Network.Direct)
			}
			if err == nil && conn != nil {
				ip = winner.String()
				if needsIP && winner != d.IP {
					d.IP, d.Resolved = winner, true
					result = plan.Table.MatchSession(d, link != nil, state.Grants)
					if trace != nil {
						trace.Decision = result
					}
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
			dialEndpoint := endpoint
			if plan.BlockProxyIPv6 {
				if d.Host == "" {
					if d.IP.IsValid() && d.IP.Is6() {
						return nil, Blocked
					}
				} else {
					var v4 netip.Addr
					if exitResolvedNode == n.ID {
						if exitResolvedNoName {
							return nil, Blocked
						}
						for _, candidate := range exitResolvedIPs {
							if candidate = candidate.Unmap(); candidate.Is4() {
								v4 = candidate
								break
							}
						}
						if !v4.IsValid() && len(exitResolvedIPs) > 0 {
							// 出口 DNS 预解析已确认仅有非 IPv4 记录（无 A 记录），直接阻断且不再重复查询。
							return nil, Blocked
						}
					}
					if !v4.IsValid() {
						var rerr error
						v4, rerr = r.resolveExitV4(ctx, plan, n, lookup)
						if plan.epoch != r.Plan().epoch {
							return nil, Unavailable
						}
						if errors.Is(rerr, catalog.ExitNoV4) || errors.Is(rerr, catalog.ExitNoName) {
							return nil, Blocked
						}
						if rerr != nil {
							if ctx.Err() != nil {
								return nil, Unavailable
							}
							// 对远程订阅或公网节点，关闭代理 IPv6 时严格锁定 IPv4 出口：解析失败绝不透传域名，
							// 改为尝试下一代理节点，且禁止滑落至后续 DIRECT 候选；本机/内网私有代理允许由其自行解析。
							if plan.Remote[feed] || catalog.PublicName(n.Server) {
								strictV4Skipped = true
								continue
							}
						}
					}
					if v4.IsValid() {
						dialEndpoint = net.JoinHostPort(v4.String(), strconv.Itoa(int(d.Port)))
						ip = v4.String()
						if trace != nil && len(trace.IPs) == 0 {
							trace.IPs = []netip.Addr{v4}
						}
					}
				}
			}
			if d.Network == "udp" {
				conn, err = n.OpenDatagram(ctx, safe, plan.Remote[feed], dialEndpoint)
			} else {
				conn, err = n.Open(ctx, safe, plan.Remote[feed], dialEndpoint)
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
func (r *Router) resolveExitV4(ctx context.Context, plan *Plan, n catalog.Node, host string) (netip.Addr, error) {
	key := n.ID + "\x00" + host
	now := time.Now().Unix()
	wait := func(call *exitV4Call) (netip.Addr, error) {
		select {
		case <-call.done:
			if r.Plan().epoch != plan.epoch {
				return netip.Addr{}, Unavailable
			}
			return call.ip, call.err
		case <-ctx.Done():
			return netip.Addr{}, ctx.Err()
		}
	}
	r.v4mu.Lock()
	if r.Plan().epoch != plan.epoch {
		r.v4mu.Unlock()
		return netip.Addr{}, Unavailable
	}
	if entry, ok := r.v4Cache[key]; ok && now < entry.expires {
		r.v4mu.Unlock()
		return entry.ip, entry.err
	}
	if inflight, ok := r.v4Inflight[key]; ok {
		r.v4mu.Unlock()
		return wait(inflight)
	}
	preferDoH := r.dohUntil[n.ID] > now
	qctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	call := &exitV4Call{done: make(chan struct{}), cancel: cancel}
	if r.v4Inflight == nil {
		r.v4Inflight = make(map[string]*exitV4Call, 16)
	}
	r.v4Inflight[key] = call
	r.v4mu.Unlock()

	go func() {
		defer cancel()
		defer close(call.done)
		safe := plan.Network
		safe.Self = r.self
		ips, ttl, usedDoH, err := n.ResolveV4Via(qctx, safe, plan.Remote[n.Feed], host, preferDoH)
		var chosen netip.Addr
		if err == nil {
			for _, candidate := range ips {
				if candidate = candidate.Unmap(); candidate.Is4() {
					chosen = candidate
					break
				}
			}
			if !chosen.IsValid() {
				err = catalog.ExitNoV4
			}
		}
		call.ip = chosen
		call.err = err

		doneAt := time.Now().Unix()
		r.v4mu.Lock()
		defer r.v4mu.Unlock()
		if r.Plan().epoch != plan.epoch {
			return
		}
		delete(r.v4Inflight, key)
		if usedDoH && (err == nil || errors.Is(err, catalog.ExitNoV4) || errors.Is(err, catalog.ExitNoName)) {
			if r.dohUntil == nil {
				r.dohUntil = make(map[string]int64, 8)
			}
			r.dohUntil[n.ID] = doneAt + 600
		}
		if qctx.Err() == nil {
			var cacheFor int64
			switch {
			case err == nil && chosen.IsValid():
				cacheFor = max(int64(ttl/time.Second), 60)
			case errors.Is(err, catalog.ExitNoV4), errors.Is(err, catalog.ExitNoName):
				cacheFor = 60
			default:
				// 临时解析失败仅短冷却 3s，避免网络抖动长时间阻断 IPv4 出口。
				cacheFor = 3
			}
			if r.v4Cache == nil {
				r.v4Cache = make(map[string]exitV4Entry, 64)
			}
			if len(r.v4Cache) >= 2048 {
				for k, v := range r.v4Cache {
					if doneAt >= v.expires {
						delete(r.v4Cache, k)
					}
				}
				if len(r.v4Cache) >= 2048 {
					for k := range r.v4Cache {
						delete(r.v4Cache, k)
						break
					}
				}
			}
			r.v4Cache[key] = exitV4Entry{ip: chosen, err: err, expires: doneAt + cacheFor}
		}
	}()

	return wait(call)
}

func dialDirectHappy(ctx context.Context, ips []netip.Addr, network string, port uint16, direct func(context.Context, string, string) (net.Conn, error)) (net.Conn, netip.Addr, error) {
	ordered := make([]netip.Addr, 0, len(ips))
	var v4, v6 []netip.Addr
	for _, a := range ips {
		if a.Is4() {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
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
	type res struct {
		c   net.Conn
		ip  netip.Addr
		err error
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	limit := min(len(ordered), 4)
	// Only an active receiver can take ownership of a socket. After a
	// winner returns, every other dial must take the cancellation branch.
	ch := make(chan res)
	started := 0
	launch := func(a netip.Addr) {
		started++
		go func() {
			c, err := direct(raceCtx, network, netip.AddrPortFrom(a, port).String())
			select {
			case ch <- res{c, a, err}:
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
	done := 0
	for done < limit {
		if started < limit {
			select {
			case r := <-ch:
				done++
				if r.err == nil && r.c != nil {
					cancel()
					return r.c, r.ip, nil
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
			case r := <-ch:
				done++
				if r.err == nil && r.c != nil {
					cancel()
					return r.c, r.ip, nil
				}
				lastErr = r.err
			case <-ctx.Done():
				return nil, netip.Addr{}, ctx.Err()
			}
		}
	}
	return nil, netip.Addr{}, lastErr
}

func (r *Router) Check(ctx context.Context, expected catalog.Node, urlTest bool) catalog.Health {
	p := r.Plan()
	n, exists := p.Index.Nodes[expected.ID]
	if !exists || n != expected {
		return catalog.Health{Checked: time.Now().Unix(), Error: "invalid_node"}
	}
	if r.self(n.Endpoint()) {
		return catalog.Health{Checked: time.Now().Unix(), Error: "probe_loop"}
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	safe := p.Network
	safe.Self = r.self
	if urlTest {
		return n.ProbeURL(ctx, safe, p.Remote[n.Feed])
	}
	return n.Probe(ctx, safe, p.Remote[n.Feed])
}
