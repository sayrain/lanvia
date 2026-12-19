package capture

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// DNS servers belong to the physical path obtained before interception.
// Only a configured link-local DNS endpoint may use a zone. Do not grant
// arbitrary direct connections access to scoped destinations.
type upstream struct {
	ip    netip.Addr
	index int
}

func (p Physical) upstreams() []upstream {
	var out []upstream
	for _, raw := range p.DNS {
		ip := raw.Unmap()
		index := p.index(ip)
		if raw.Zone() != "" && (!ip.Is6() || !ip.IsLinkLocalUnicast()) {
			continue
		}
		switch {
		case ip.Is6() && ip.IsLinkLocalUnicast():
			// Link-local routing doesn't require a public IPv6 default.
			// A single-stack primary still identifies the physical link.
			if index <= 0 {
				index = p.V4
			}
			if index <= 0 {
				continue
			}
			zone := strconv.Itoa(index)
			if ip.Zone() != "" && ip.Zone() != zone {
				continue
			}
			ip = ip.WithZone(zone)
		case !ip.IsGlobalUnicast() || Synthetic(ip) || index <= 0:
			continue
		}
		server := upstream{ip, index}
		if !slices.Contains(out, server) {
			out = append(out, server)
		}
	}
	return out
}

func (p Physical) dialResolver(ctx context.Context, network string, s upstream) (net.Conn, error) {
	if strings.HasPrefix(network, "udp") {
		network = "udp"
	} else if strings.HasPrefix(network, "tcp") {
		network = "tcp"
	} else {
		return nil, Resolver
	}
	if s.ip.Is4() {
		network += "4"
	} else {
		network += "6"
	}
	return p.Bind(ctx, s.index, network, netip.AddrPortFrom(s.ip, 53))
}

func (p Physical) resolverError() error {
	if len(p.DNS) == 0 || len(p.DNS) > 8 {
		return noResolvers
	}
	if len(p.upstreams()) > 0 {
		return nil
	}
	for _, a := range p.DNS {
		if Synthetic(a) || a.IsLoopback() {
			return virtualResolvers
		}
	}
	return scopedResolvers
}
