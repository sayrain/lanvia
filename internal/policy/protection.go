package policy

import (
	"net/netip"
	"sort"
	"strings"

	"lanvia/internal/vpn"
)

// Resource grants can overlap by name, address and port. Keep every matching
// grant, while avoiding a full scan on an unrelated public connection.
type protectionIndex struct {
	names map[string][]int
	spans [2][]span
}
type span struct {
	low, high, maxEnd netip.Addr
	order             int
}

func lastAddress(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	b := a.AsSlice()
	for k := p.Bits(); k < a.BitLen(); k++ {
		b[k/8] |= 1 << (7 - k%8)
	}
	last, _ := netip.AddrFromSlice(b)
	return last
}
func compileProtection(entries []entry) protectionIndex {
	var idx protectionIndex
	for i, e := range entries {
		if !e.prefix.IsValid() {
			if idx.names == nil {
				idx.names = make(map[string][]int)
			}
			idx.names[e.rule.Value] = append(idx.names[e.rule.Value], i)
			continue
		}
		high := e.last
		if !high.IsValid() {
			high = lastAddress(e.prefix)
		}
		low := e.prefix.Addr()
		f := family(low)
		idx.spans[f] = append(idx.spans[f], span{low: low, high: high, order: i})
	}
	for _, s := range idx.spans {
		sort.Slice(s, func(i, j int) bool { return s[i].low.Less(s[j].low) })
		var maxEnd netip.Addr
		for i, r := range s {
			if maxEnd.Less(r.high) {
				maxEnd = r.high
			}
			s[i].maxEnd = maxEnd
		}
	}
	return idx
}

func (idx *protectionIndex) visit(d Destination, match func(int)) {
	if len(idx.names) != 0 {
		for name := d.Host; name != ""; {
			for _, i := range idx.names[name] {
				match(i)
			}
			_, name, _ = strings.Cut(name, ".")
		}
	}
	if a := d.IP; a.IsValid() {
		s := idx.spans[family(a)]
		end := sort.Search(len(s), func(i int) bool { return a.Less(s[i].low) })
		for j := end - 1; j >= 0 && !s[j].maxEnd.Less(a); j-- {
			if !s[j].high.Less(a) {
				match(s[j].order)
			}
		}
	}
}

func (t *Table) company(d Destination, online bool, grants map[vpn.Resource]bool) (Decision, bool) {
	// The native client follows the connection state. Before successful
	// login (including OTP, failures and logout), ordinary rules own every
	// destination. Historical grants must not override another session.
	if t.scene == Follow && !online {
		return Decision{}, false
	}
	n := len(t.protected)
	first, resource, allowed := n, n, n
	t.protection.visit(d, func(i int) {
		r := t.protected[i].resource
		if t.scene == Follow && r != nil && grants != nil && !grants[*r] {
			return
		}
		first = min(first, i)
		if r == nil || t.scene != Away && t.scene != Follow {
			return
		}
		resource = min(resource, i)
		if grants != nil && !grants[*r] {
			return
		}
		if d.Port != 0 && (r.Protocol != "all" && r.Protocol != d.Network || d.Port < r.From || d.Port > r.To) {
			return
		}
		allowed = min(allowed, i)
	})
	if first == n {
		return Decision{}, false
	}
	target := Enterprise
	switch t.scene {
	case Office:
		target = Direct
	case Personal:
		target = Block
	case Away, Follow:
		// A broad local boundary defines which names to protect. It does not
		// extend the authenticated server's narrower grant.
		if resource < n {
			if allowed == n {
				first = resource
				target = Block
			} else {
				first = allowed
			}
		}
	}
	decision := t.protected[first].action(first + 1)
	decision.Target = target
	decision.Protected = true
	return t.decide(decision, online), true
}
