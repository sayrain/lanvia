//go:build darwin && cgo

package capture

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// XNU may fall back to a longest-prefix lookup of the all-zero key when
// IP_BOUND_IF has no scoped route. A split must never own that lookup.
func TestSplitPrefixesLeavePhysicalDefault(t *testing.T) {
	var routes []netip.Prefix
	for _, text := range splitPrefixes {
		p := netip.MustParsePrefix(text)
		if p != p.Masked() || p.Addr().IsUnspecified() {
			t.Errorf("steals default route lookup: %s", p)
		}
		for _, prev := range routes {
			if prev.Overlaps(p) {
				t.Fatalf("overlapping tunnel routes: %s %s", prev, p)
			}
		}
		routes = append(routes, p)
	}
	for _, ip := range []string{"1.0.0.1", "10.0.0.1", "100.64.0.1", "198.18.0.1", "203.0.113.2", "64:ff9b::c000:221", "64:ff9b:1::2", "2001:db8::a", "fd7a:6c61:6e76:6961::1", "fd00::123"} {
		matches := 0
		for _, p := range routes {
			if p.Contains(netip.MustParseAddr(ip)) {
				matches++
			}
		}
		if matches != 1 {
			t.Errorf("%s covered %d times", ip, matches)
		}
	}
}

func routeFixture(text string, index, flags int) *route.RouteMessage {
	p := netip.MustParsePrefix(text)
	mask, _ := netip.AddrFromSlice(net.CIDRMask(p.Bits(), p.Addr().BitLen()))
	r := &route.RouteMessage{Index: index, Flags: unix.RTF_UP | flags, Addrs: make([]route.Addr, unix.RTAX_MAX)}
	if p.Addr().Is4() {
		r.Addrs[unix.RTAX_DST] = &route.Inet4Addr{IP: p.Addr().As4()}
		r.Addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: mask.As4()}
	} else {
		r.Addrs[unix.RTAX_DST] = &route.Inet6Addr{IP: p.Addr().As16()}
		r.Addrs[unix.RTAX_NETMASK] = &route.Inet6Addr{IP: mask.As16()}
	}
	return r
}

func TestCompleteSplitAndPhysicalOwnership(t *testing.T) {
	const wired = 4
	const utun = 77
	names := map[int]string{wired: "en0", 5: "en1", utun: "utun7", 88: "utun8"}
	physical := Physical{V4: wired, V6: wired}
	before := []route.Message{routeFixture("0.0.0.0/0", wired, unix.RTF_GATEWAY), routeFixture("::/0", wired, unix.RTF_GATEWAY), routeFixture("192.168.50.0/24", wired, 0)}
	if local, err := inspectRoutes(before, 0, physical, names); err != nil || len(local) != 1 {
		t.Fatal(local, err)
	}
	committed := append([]route.Message{}, before...)
	for _, spec := range splitPrefixes {
		committed = append(committed, routeFixture(spec, utun, 0))
	}
	if local, err := inspectRoutes(committed, utun, physical, names); err != nil || len(local) != 1 {
		t.Fatal(local, err)
	}
	if _, err := inspectRoutes(committed[1:], utun, Physical{V6: wired}, names); err != nil {
		t.Fatal("IPv6 only", err)
	}
	if _, err := inspectRoutes(append([]route.Message{before[0]}, committed[2:]...), utun, Physical{V4: wired}, names); err != nil {
		t.Fatal("IPv4 only", err)
	}
	for _, tc := range []struct {
		label    string
		position int
		replace  *route.RouteMessage
		want     error
	}{
		{"missing-v4", 0, nil, Uplink},
		{"wrong-v4", 0, routeFixture("0.0.0.0/0", 5, 0), Uplink},
		{"missing-v6", 1, nil, Uplink},
		{"blackhole", 1, routeFixture("::/0", wired, unix.RTF_BLACKHOLE), Uplink},
		{"old-split", 3, routeFixture("0.0.0.0/1", utun, 0), Uplink},
		{"nested-zero", 4, routeFixture("::/3", utun, 0), Uplink},
		{"scoped", 3, routeFixture(splitPrefixes[0], utun, unix.RTF_IFSCOPE), Conflict},
		{"rejected", 3, routeFixture(splitPrefixes[0], utun, unix.RTF_REJECT), Conflict},
		{"duplicate", 4, routeFixture(splitPrefixes[0], utun, 0), Conflict},
		{"other-owner", 3, routeFixture(splitPrefixes[0], 88, 0), Conflict},
		{"third-party", 2, routeFixture("203.0.113.0/24", 88, 0), Conflict},
		{"missing", len(committed) - 1, nil, Conflict},
	} {
		t.Run(tc.label, func(t *testing.T) {
			list := append([]route.Message{}, committed...)
			if tc.replace == nil {
				list = append(list[:tc.position], list[tc.position+1:]...)
			} else {
				list[tc.position] = tc.replace
			}
			if _, err := inspectRoutes(list, utun, physical, names); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
}

func TestNoGapOutsideZeroRanges(t *testing.T) {
	// For an excluded all-zero /n, the complementary prefixes are exactly
	// the n disjoint ranges starting at the first one bit in each position.
	expected := make(map[netip.Prefix]bool)
	for _, gap := range uncaptured {
		for n := 0; n < gap.Bits(); n++ {
			b := make([]byte, gap.Addr().BitLen()/8)
			b[n/8] = 1 << (7 - n%8)
			a, _ := netip.AddrFromSlice(b)
			expected[netip.PrefixFrom(a, n+1)] = true
		}
	}
	for _, spec := range splitPrefixes {
		p := netip.MustParsePrefix(spec)
		if !expected[p] {
			t.Fatal("unexpected split", p)
		}
		delete(expected, p)
	}
	if len(expected) != 0 {
		t.Fatal("uncovered ranges", expected)
	}
}

func TestPreflightDistinguishesScopedAndActiveTunnelDefaults(t *testing.T) {
	names := map[int]string{4: "en0", 9: "utun9"}
	ordinary := []route.Message{routeFixture("0.0.0.0/0", 4, unix.RTF_GATEWAY), routeFixture("::/0", 9, unix.RTF_IFSCOPE)}
	if _, err := inspectRoutes(ordinary, 0, Physical{}, names); err != nil {
		t.Fatal("scoped system tunnel must be left alone", err)
	}
	// macOS Continuity ULA、Tailscale CGNAT、Docker Desktop 私有网段应允许共存并记入局部网段列表。
	coexisting := append([]route.Message{}, ordinary...)
	coexisting = append(coexisting,
		routeFixture("100.64.0.0/10", 9, 0),
		routeFixture("192.168.65.0/24", 9, 0),
		routeFixture("fd12:3456:789a::/64", 9, 0),
	)
	if local, err := inspectRoutes(coexisting, 0, Physical{}, names); err != nil || len(local) != 3 {
		t.Fatalf("narrow private utun routes should coexist: local=%v err=%v", local, err)
	}
	for _, cidr := range []string{"0.0.0.0/0", "::/0", "0.0.0.0/1", "198.18.0.0/16", "fd7a:6c61:6e76:6961::/96", "203.0.113.0/24"} {
		if _, err := inspectRoutes(append(ordinary, routeFixture(cidr, 9, 0)), 0, Physical{}, names); FailureCode(err) != "tun_other_tunnel" {
			t.Fatal("another client already owns routes", cidr, err)
		}
	}
}
