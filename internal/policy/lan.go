package policy

import (
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// LocalDNS is a transient snapshot of the active physical service. It never
// enters Config, subscription data, a backup, or a log.
type LocalDNS struct {
	Search  []string `json:"search,omitempty"`
	Domains []string `json:"domains,omitempty"`
	Servers []string `json:"servers,omitempty"`
}

func (d LocalDNS) Clean() LocalDNS {
	var out LocalDNS
	add := func(values []string, dest *[]string) {
		for _, raw := range values[:min(len(values), 32)] {
			name, err := Name(strings.TrimPrefix(strings.TrimSpace(raw), "."))
			if err != nil || len(name) > 245 || slices.Contains(out.Search, name) || slices.Contains(out.Domains, name) {
				continue
			}
			if _, err := netip.ParseAddr(name); err == nil {
				continue
			}
			// Never let a search list turn all .com or .co.uk names into LAN traffic.
			if zone, icann := publicsuffix.PublicSuffix(name); zone == name && (icann || strings.Contains(name, ".")) && name != "home.arpa" {
				continue
			}
			*dest = append(*dest, name)
		}
	}
	add(d.Search, &out.Search)
	add(d.Domains, &out.Domains)
	for _, raw := range d.Servers[:min(len(d.Servers), 16)] {
		a, err := netip.ParseAddr(raw)
		a = a.Unmap()
		if err == nil && a.IsGlobalUnicast() && a.Zone() == "" && !Synthetic(a) && !slices.Contains(out.Servers, a.String()) {
			out.Servers = append(out.Servers, a.String())
		}
	}
	return out
}
func (d LocalDNS) Equal(other LocalDNS) bool {
	return slices.Equal(d.Search, other.Search) && slices.Equal(d.Domains, other.Domains) && slices.Equal(d.Servers, other.Servers)
}

// WithLocalDNS shares the compiled indexes. Existing connections may still
// hold the old table while a new network is being installed.
func (t *Table) WithLocalDNS(d LocalDNS) *Table {
	next := *t
	if t.scope.enabled && t.scope.useDNS {
		next.lan = d.Clean()
	} else {
		next.lan = LocalDNS{}
	}
	return &next
}

func (t *Table) local(d Destination) bool {
	if !t.scope.enabled {
		return false
	}
	if t.scope.prefixes.first(d.IP, 1) == 0 {
		return true
	}
	if d.Host == "" {
		if d.Port != 53 {
			return false
		}
		// A dedicated DNS endpoint belongs to the configured zone even when
		// the user has removed the enclosing subnet or disabled DHCP discovery.
		_, dedicated := t.scope.resolverIPs[d.IP]
		return dedicated || len(t.lan.Servers) > 0 && slices.Contains(t.lan.Servers, d.IP.String())
	}
	if t.scope.shortNames && !strings.Contains(d.Host, ".") || suffixFirst(t.scope.suffixes, d.Host, 1) == 0 {
		return true
	}
	for _, list := range [][]string{t.lan.Search, t.lan.Domains} {
		for _, zone := range list {
			if suffix(d.Host, zone) {
				return true
			}
		}
	}
	return false
}

// The bound resolver uses absolute names. Expand a short name once, using
// the first real search domain. Split-DNS match domains aren't search domains.
func (t *Table) LookupName(host string) string {
	if t.scope.shortNames && host != "" && host != "localhost" && !strings.ContainsAny(host, ".:") && len(t.lan.Search) > 0 {
		if qualified := host + "." + t.lan.Search[0]; len(qualified) <= 253 {
			return qualified
		}
	}
	return host
}
