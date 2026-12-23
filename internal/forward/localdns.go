package forward

import (
	"context"
	"net"
	"net/netip"
	"time"

	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

// Both address lookups and raw DNS queries must respect the resolver IP's
// own route, even when the name itself belongs to a direct LAN zone.
func (p *Plan) dialLocalDNS(ctx context.Context, network string, server netip.Addr, online bool, grants map[vpn.Resource]bool) (net.Conn, error) {
	d := policy.Destination{IP: server, Port: 53, Network: network}
	if guard := p.Table.MatchSession(d, online, grants); guard.Protected || !p.PrefersDirect(guard.Target) {
		return nil, Blocked
	}
	return p.Network.Direct(ctx, network, netip.AddrPortFrom(server, 53).String())
}

// Use only the explicitly configured DNS servers for this zone. Under TUN,
// Network.Direct is the same bound physical dialer as the ordinary resolver.
// Never retry on a public resolver or change the selected exit on failure.
func (p *Plan) lookupLocal(ctx context.Context, host string, servers []netip.Addr, online bool, grants map[vpn.Resource]bool) ([]netip.Addr, error) {
	for _, server := range servers {
		resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return p.dialLocalDNS(ctx, network, server, online, grants)
		}}
		part, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		ips, err := resolver.LookupNetIP(part, "ip", p.Table.LookupName(host)+".")
		cancel()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil || len(ips) == 0 {
			continue
		}
		for _, ip := range ips {
			if !ip.Unmap().IsGlobalUnicast() || ip.Zone() != "" || policy.Synthetic(ip) {
				return nil, Blocked
			}
		}
		return ips, nil
	}
	return nil, Unavailable
}
