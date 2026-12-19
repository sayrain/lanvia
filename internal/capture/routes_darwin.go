//go:build darwin && cgo

package capture

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// Include /0 and scoped entries when checking the original physical path.
// Neither one, nor a cached neighbor, is evidence of tunnel ownership.
func routeNetwork(r *route.RouteMessage) (netip.Prefix, bool) {
	if r.Flags&unix.RTF_UP == 0 || r.Flags&(unix.RTF_MULTICAST|unix.RTF_BROADCAST|unix.RTF_LLINFO|unix.RTF_WASCLONED) != 0 ||
		len(r.Addrs) <= unix.RTAX_DST {
		return netip.Prefix{}, false
	}
	var a netip.Addr
	switch address := r.Addrs[unix.RTAX_DST].(type) {
	case *route.Inet4Addr:
		a = netip.AddrFrom4(address.IP)
	case *route.Inet6Addr:
		a = netip.AddrFrom16(address.IP)
	default:
		return netip.Prefix{}, false
	}
	bits := a.BitLen()
	if r.Flags&unix.RTF_HOST == 0 {
		var mask net.IPMask
		if len(r.Addrs) > unix.RTAX_NETMASK {
			switch m := r.Addrs[unix.RTAX_NETMASK].(type) {
			case *route.Inet4Addr:
				mask = m.IP[:]
			case *route.Inet6Addr:
				mask = m.IP[:]
			}
		}
		n, size := mask.Size()
		if size != bits || n == 0 && !a.IsUnspecified() {
			return netip.Prefix{}, false
		}
		bits = n
	}
	if !a.IsUnspecified() && (!a.IsGlobalUnicast() || a.Is4In6()) {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, bits).Masked(), true
}

func prefixOf(r *route.RouteMessage) (netip.Prefix, bool) {
	p, ok := routeNetwork(r)
	return p, ok && p.Bits() > 0 && r.Flags&unix.RTF_IFSCOPE == 0
}

// Use a read-only RIB snapshot. No socket is opened for sending a probe,
// writing a route or querying a resolver.
func routes(own int, physical Physical) ([]netip.Prefix, error) {
	raw, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, routeRead
	}
	list, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return nil, routeRead
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, Lost
	}
	names := make(map[int]string, len(ifaces))
	for _, iface := range ifaces {
		names[iface.Index] = iface.Name
	}
	return inspectRoutes(list, own, physical, names)
}

var (
	cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")
	ulaPrefix   = netip.MustParsePrefix("fc00::/7")
)

// 允许 macOS Continuity/iCloud（ULA）、Docker Desktop（RFC1918）及 Tailscale（100.64/10、ULA）
// 等仅覆盖局部私有网段的 utun 共存，不误判为接管全网的第三方代理隧道。
func isLocalTunnelPrefix(p netip.Prefix) bool {
	if p.Bits() < 8 || p.Overlaps(fake4) || p.Overlaps(fake6) || slices.Contains(splitPrefixes, p.String()) {
		return false
	}
	a := p.Addr()
	if a.Is4() {
		return a.IsPrivate() || cgnatPrefix.Contains(a)
	}
	return ulaPrefix.Contains(a)
}

func inspectRoutes(list []route.Message, own int, physical Physical, names map[int]string) ([]netip.Prefix, error) {
	var local []netip.Prefix
	have4, have6 := physical.V4 == 0, physical.V6 == 0
	observed := make(map[string]bool, len(splitPrefixes))
	for _, m := range list {
		r, ok := m.(*route.RouteMessage)
		if !ok {
			continue
		}
		p, ok := routeNetwork(r)
		if !ok {
			continue
		}
		usable := r.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE) == 0
		name := names[r.Index]
		if r.Index != own && r.Flags&unix.RTF_IFSCOPE == 0 && (strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "tun")) {
			if isLocalTunnelPrefix(p) {
				local = append(local, p)
				continue
			}
			return nil, otherTunnel
		}
		if p.Bits() == 0 {
			if r.Index == own && own != 0 {
				return nil, Uplink
			}
			if usable && r.Index > 0 && physicalName.MatchString(names[r.Index]) {
				if p.Addr().Is4() && r.Index == physical.V4 {
					have4 = true
				}
				if p.Addr().Is6() && r.Index == physical.V6 {
					have6 = true
				}
			}
			continue
		}
		if r.Flags&unix.RTF_IFSCOPE != 0 {
			continue
		}
		// Reject the old 0/1 and ::/1, and any more-specific zero-key route.
		if p.Addr().IsUnspecified() {
			return nil, Uplink
		}
		if r.Index == own && own != 0 {
			if usable && slices.Contains(splitPrefixes, p.String()) {
				observed[p.String()] = true
			}
			continue
		}
		if p.Bits() <= 1 || Synthetic(p.Addr()) || slices.Contains(splitPrefixes, p.String()) {
			return nil, Conflict
		}
		local = append(local, p)
	}
	if !have4 || !have6 {
		return nil, physicalPath
	}
	if own != 0 && len(observed) != len(splitPrefixes) {
		return nil, incompleteRoutes
	}
	return local, nil
}
