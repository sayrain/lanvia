package policy

import (
	"net/netip"
	"strings"
)

// Only report a conflict when a prior condition covers the entire rule.
// Keep raw-address matches separate from fall-through DNS decisions.
type coverage struct {
	exact         map[string]int
	suffix        map[string]int
	raw, resolved prefixIndex
	match         int
	resolve       bool
}

func (c *coverage) check(e entry, order int) int {
	if c.match != 0 {
		return c.match
	}
	kind, key := e.rule.Kind, e.rule.Value
	if kind == "MATCH" {
		c.match = order
		return 0
	}
	if !e.rule.NoResolve && (kind == "IP-CIDR" || kind == "GEOIP" || kind == "IP-RANGE") {
		c.resolve = true
	}
	switch kind {
	case "DOMAIN", "DOMAIN-SUFFIX":
		if prev := suffixFirst(c.suffix, key, order); prev < order {
			return prev
		}
		if kind == "DOMAIN-SUFFIX" {
			insert(&c.suffix, key, order)
			return 0
		}
	case "IP-CIDR":
		prefix := e.prefix
		prior := c.raw.cover(prefix, order)
		if c.resolve {
			prior = c.resolved.cover(prefix, order)
			c.resolved.insert(prefix, order)
		}
		c.raw.insert(prefix, order)
		if prior < order {
			return prior
		}
		return 0
	case "GEOIP", "IP-RANGE":
		if !c.resolve {
			key = "raw:" + key
		}
	case "DOMAIN-KEYWORD":
		key = strings.ToLower(key)
	}
	tag := kind + "\x00" + key
	prior := c.exact[tag]
	insert(&c.exact, tag, order)
	return prior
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
