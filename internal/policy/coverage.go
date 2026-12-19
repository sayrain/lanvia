package policy

import (
	"net/netip"
	"strings"

	"lanvia/internal/vpn"
)

// Coverage is a structural fact, not a warning. A page compares effective
// exits against the current choices and checks the actual match separately.
type coverage struct {
	exact         map[string]int
	suffix        map[string]int
	keywords      keywordIndex
	raw, resolved prefixIndex
	match         int
	resolve       bool
}

func (c *coverage) check(e entry, order int) int {
	kind, key := e.rule.Kind, e.rule.Value
	best := order
	if c.match != 0 {
		// A catch-all ends the search, but an earlier condition may win.
		best = c.match
	}
	if !e.rule.NoResolve && (kind == "IP-CIDR" || kind == "GEOIP" || kind == "IP-RANGE") {
		c.resolve = true
	}
	switch kind {
	case "MATCH":
		c.match = best
	case "DOMAIN-KEYWORD":
		best = c.keywords.first(key, best)
		if best == order {
			c.keywords.insert(key, order)
		}
	case "DOMAIN", "DOMAIN-SUFFIX":
		// A literal keyword in the suffix occurs in every subdomain.
		best = c.keywords.first(key, suffixFirst(c.suffix, key, best))
		if kind == "DOMAIN" {
			best = c.same(kind, key, best, order)
		} else if best == order {
			insert(&c.suffix, key, order)
		}
	case "IP-CIDR":
		// A no-resolve rule before the first resolving rule only sees raw IPs.
		if c.resolve {
			best = c.resolved.cover(e.prefix, best)
			c.resolved.insert(e.prefix, order)
		} else {
			best = c.raw.cover(e.prefix, best)
		}
		c.raw.insert(e.prefix, order)
	default:
		if !c.resolve && (kind == "GEOIP" || kind == "IP-RANGE") {
			key = "raw:" + key
		}
		best = c.same(kind, key, best, order)
	}
	if best == order {
		return 0
	}
	return best
}

func (c *coverage) same(kind, key string, best, order int) int {
	tag := kind + "\x00" + key
	if prev := c.exact[tag]; prev != 0 {
		return min(best, prev)
	}
	insert(&c.exact, tag, order)
	return best
}

func (p *prefixIndex) cover(prefix netip.Prefix, best int) int {
	for _, bits := range p.lengths[family(prefix.Addr())] {
		if bits > prefix.Bits() {
			continue
		}
		parent, err := prefix.Addr().Prefix(bits)
		if err == nil {
			if prior := p.addresses[parent]; prior != 0 {
				best = min(best, prior)
			}
		}
	}
	return best
}

func (t *Table) CoveredBy(position int) int {
	return t.shadow[position]
}

// ordinaryAt translates the visible order, including the reserved loopback
// and LAN positions, into the compact list of enabled user and feed rules.
func (t *Table) ordinaryAt(order int) (entry, bool) {
	i := order - len(t.protected) - 2
	if t.scene == Follow && i >= t.localCount {
		if i == t.localCount {
			return entry{}, false
		}
		i--
	}
	if i < 0 || i >= len(t.rules) || t.mode != "rule" {
		return entry{}, false
	}
	return t.rules[i], true
}

// Review compares a listed rule with the winner for a concrete TCP example.
// Without a concrete host it returns only the provable covering condition.
// The caller must not present such a condition as an observed connection.
func (t *Table) Review(order int, online bool, grants map[vpn.Resource]bool) (requested, winner Decision, host string) {
	current, ok := t.ordinaryAt(order)
	if !ok {
		return
	}
	requested = t.decide(current.action(order), online)
	switch current.rule.Kind {
	case "DOMAIN", "DOMAIN-SUFFIX":
		host = current.rule.Value
		if current.rule.Kind == "DOMAIN-SUFFIX" && !strings.Contains(host, ".") {
			host = "www." + host
		}
	case "IP-CIDR", "IP-RANGE":
		host = current.prefix.Addr().String()
	default:
		earlier := t.CoveredBy(order)
		if prior, ok := t.ordinaryAt(earlier); ok {
			winner = t.decide(prior.action(earlier), online)
		}
		return
	}
	winner = t.MatchSession(Destination{Host: host, Network: "tcp", Port: 443}, online, grants)
	return
}
