package policy

import (
	"net/netip"

	"lanvia/internal/vpn"
)

// A synthetic address without a live reverse mapping must not leave via any exit.
var Virtual4 = netip.MustParsePrefix("198.18.0.0/15")
var Virtual6 = netip.MustParsePrefix("fd7a:6c61:6e76:6961::/96")

func Synthetic(a netip.Addr) bool { return Virtual4.Contains(a.Unmap()) || Virtual6.Contains(a) }

// CaptureRanges lists numeric destinations for which an existing, more
// specific interface route would violate the current forwarding contract.
type CaptureRanges struct{ entries []entry }

func (t *Table) CaptureRanges(online bool, grants map[vpn.Resource]bool) CaptureRanges {
	var scope CaptureRanges
	for _, r := range t.protected {
		if !r.prefix.IsValid() {
			continue
		}
		if t.scene == Follow && (!online || r.resource != nil && !grants[*r.resource]) {
			continue
		}
		scope.entries = append(scope.entries, r)
	}
	// An explicit VPN rule must also block offline. A physical bypass would
	// defeat it even before the user connects to a portal.
	if t.mode == "rule" {
		for _, r := range t.rules {
			if r.rule.Target == Enterprise && r.prefix.IsValid() {
				scope.entries = append(scope.entries, r)
			}
		}
	}
	return scope
}

// Do not claim protection if a more specific physical or existing route
// could win over either of the tunnel's /1 routes.
func (scope CaptureRanges) Conflicts(prefix netip.Prefix) bool {
	prefix = prefix.Masked()
	for _, rule := range scope.entries {
		if !rule.prefix.IsValid() || rule.prefix.Addr().BitLen() != prefix.Addr().BitLen() {
			continue
		}
		if prefix.Overlaps(rule.prefix) {
			return true
		}
		if rule.last.IsValid() && (prefix.Contains(rule.last) || prefix.Addr().Compare(rule.prefix.Addr()) >= 0 && prefix.Addr().Compare(rule.last) <= 0) {
			return true
		}
	}
	return false
}
