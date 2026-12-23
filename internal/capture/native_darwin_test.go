//go:build darwin && cgo

package capture

import (
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestNativeReadinessChecks(t *testing.T) {
	fixture := "DNS configuration\n\nresolver #1\n  nameserver[0] : 198.18.0.1\n  nameserver[1] : fd7a:6c61:6e76:6961::1\n  order : 1\nresolver #2\n  domain : local\n  options : mdns\nDNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 192.0.2.53"
	if !defaultDNS(fixture) {
		t.Fatal("expected selected DNS")
	}
	for _, bad := range []string{
		strings.Replace(fixture, "198.18.0.1", "192.0.2.53", 1),
		strings.Replace(fixture, "resolver #1", "resolver #1\n domain : sub.example", 1),
		strings.Replace(fixture, "resolver #1", "resolver #1\n nameserver[0] : 192.0.2.53\nresolver #2", 1),
		"DNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 198.18.0.1",
		"resolver #1\n foo : no dns",
	} {
		if defaultDNS(bad) {
			t.Fatal("unverified DNS accepted")
		}
	}
	for _, cidr := range []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1", "10.0.0.0/8", "fd22:3333::/64"} {
		expected := netip.MustParsePrefix(cidr)
		mask, _ := netip.AddrFromSlice(net.CIDRMask(expected.Bits(), expected.Addr().BitLen()))
		r := &route.RouteMessage{Flags: unix.RTF_UP, Addrs: make([]route.Addr, unix.RTAX_MAX)}
		if expected.Addr().Is4() {
			r.Addrs[unix.RTAX_DST] = &route.Inet4Addr{IP: expected.Addr().As4()}
			r.Addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{IP: mask.As4()}
		} else {
			r.Addrs[unix.RTAX_DST] = &route.Inet6Addr{IP: expected.Addr().As16()}
			r.Addrs[unix.RTAX_NETMASK] = &route.Inet6Addr{IP: mask.As16()}
		}
		if value, ok := prefixOf(r); !ok || value != expected {
			t.Fatal("missing route", value, cidr)
		}
		r.Flags |= unix.RTF_IFSCOPE
		if _, ok := prefixOf(r); ok {
			t.Fatal("scoped route counted as interception")
		}
	}
	for _, bad := range []string{"", "0", strings.Repeat("a", 39) + `" or true`} {
		if _, e := Request(bad); e != Permission {
			t.Fatal("invalid digest")
		}
		if e := UpgradeService(bad); e != Permission {
			t.Fatal("invalid digest for upgrade")
		}
	}
	if _, e := Request(strings.Repeat("a", 40)); e != Permission {
		t.Fatal("empty bundleID must fail")
	}
}
