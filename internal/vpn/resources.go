package vpn

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

func resources(raw []byte) (Info, error) {
	var info Info
	dec := xml.NewDecoder(bytes.NewReader(raw))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Info{}, Protocol
		}
		tag, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		attrs := make(map[string]string)
		for _, a := range tag.Attr {
			attrs[strings.ToLower(a.Name.Local)] = a.Value
		}
		switch strings.ToLower(tag.Name.Local) {
		case "dns":
			for _, item := range strings.FieldsFunc(attrs["dnsserver"], func(r rune) bool { return r == ';' || r == ',' }) {
				ip, err := netip.ParseAddr(strings.TrimSpace(item))
				if err == nil && ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLoopback() && len(info.DNS) < 8 {
					info.DNS = append(info.DNS, ip.String())
				}
			}
		case "rc":
			if attrs["type"] != "1" && attrs["type"] != "2" {
				continue
			}
			proto := map[string]string{"-1": "all", "0": "tcp", "1": "udp", "2": "icmp"}[attrs["proto"]]
			names, ports := strings.Split(attrs["host"], ";"), strings.Split(attrs["port"], ";")
			if proto == "" || len(names) != len(ports) {
				continue
			}
			for i, part := range names {
				part = strings.TrimSpace(part)
				low, high, ok := strings.Cut(ports[i], "~")
				if !ok {
					high = low
				}
				if strings.Contains(part, "://") {
					u, e := url.Parse(part)
					if e != nil {
						continue
					}
					part = u.Hostname()
					if u.Port() != "" {
						low = u.Port()
						high = low
					}
				}
				lo, e1 := strconv.ParseUint(low, 10, 16)
				hi, e2 := strconv.ParseUint(high, 10, 16)
				if e1 != nil || e2 != nil || lo > hi {
					continue
				}
				if lo == 0 && hi == 0 {
					hi = 65535
				}
				if a, b, ok := strings.Cut(part, "~"); ok {
					first, err := netip.ParseAddr(a)
					last, e := netip.ParseAddr(b)
					if err != nil || e != nil || !first.Is4() || !last.Is4() || first.Compare(last) > 0 {
						continue
					}
					if !first.IsGlobalUnicast() || !last.IsGlobalUnicast() || first.As4()[0] != last.As4()[0] {
						return Info{}, Denied
					}
					part = first.String() + "~" + last.String()
				} else if prefix, e := netip.ParsePrefix(part); e == nil {
					if prefix.Bits() < 8 || prefix.Addr().Is4In6() || !prefix.Addr().IsGlobalUnicast() || prefix != prefix.Masked() {
						return Info{}, Denied
					}
					part = prefix.String()
				} else if ip, e := netip.ParseAddr(part); e == nil {
					if !ip.Unmap().IsGlobalUnicast() || ip.Zone() != "" {
						return Info{}, Denied
					}
					part = ip.Unmap().String()
				} else {
					name, e := idna.Lookup.ToASCII(strings.Trim(strings.TrimPrefix(part, "*."), "."))
					if e != nil || name == "" || len(name) > 253 || strings.Contains(name, "..") {
						continue
					}
					part = strings.ToLower(name)
					if suffix, icann := publicsuffix.PublicSuffix(part); suffix == part && icann {
						return Info{}, Denied
					}
				}
				if len(info.Resources) >= 8192 {
					return Info{}, Protocol
				}
				info.Resources = append(info.Resources, Resource{part, proto, uint16(lo), uint16(hi)})
			}
		}
	}
	return info, nil
}

// resolve uses no system DNS path. The trailing dot excludes host search domains.
func resolve(ctx context.Context, host string, servers []string, dial func(context.Context, string, netip.AddrPort) (net.Conn, error), family string) ([]netip.Addr, error) {
	if len(servers) == 0 {
		return nil, NoDNS
	}
	fqdn := strings.TrimSuffix(host, ".") + "."
	for _, server := range servers {
		ip, err := netip.ParseAddr(server)
		if err != nil || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dial(ctx, network, netip.AddrPortFrom(ip, 53))
		}}
		entries, err := resolver.LookupNetIP(ctx, family, fqdn)
		if err == nil && len(entries) > 0 {
			return entries, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, NoDNS
}
