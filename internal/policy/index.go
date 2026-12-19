package policy

import (
	_ "embed"
	"net/netip"
	"strings"
	"sync"
)

// Each bucket stores the earliest rule number, not the longest prefix.
// Queries of different kinds compete on original position. This matters when
// a process rule precedes a host rule or a broad prefix precedes a narrow one.
type ruleIndex struct {
	resolveAt                  int
	afterResolve               prefixIndex
	rules                      []entry
	exact, suffixes, processes map[string]int
	keywords                   keywordIndex
	prefixes                   prefixIndex
	other                      []int
	catchAll                   int
}

type prefixIndex struct {
	addresses map[netip.Prefix]int
	lengths   [2][]int
}

func family(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

func (p *prefixIndex) insert(prefix netip.Prefix, order int) {
	if p.addresses == nil {
		p.addresses = make(map[netip.Prefix]int)
	}
	if _, exists := p.addresses[prefix]; exists {
		return
	}
	p.addresses[prefix] = order
	f := family(prefix.Addr())
	for _, v := range p.lengths[f] {
		if prefix.Bits() == v {
			return
		}
	}
	p.lengths[f] = append(p.lengths[f], prefix.Bits())
}
func (p *prefixIndex) first(addr netip.Addr, best int) int {
	if !addr.IsValid() {
		return best
	}
	for _, bits := range p.lengths[family(addr)] {
		prefix, err := addr.Prefix(bits)
		if err == nil {
			if v, ok := p.addresses[prefix]; ok {
				best = min(best, v)
			}
		}
	}
	return best
}

func insert(bucket *map[string]int, key string, order int) {
	if *bucket == nil {
		*bucket = map[string]int{}
	}
	if _, ok := (*bucket)[key]; !ok {
		(*bucket)[key] = order
	}
}
func suffixFirst(m map[string]int, host string, best int) int {
	if len(m) == 0 {
		return best
	}
	for host != "" {
		if v, ok := m[host]; ok {
			best = min(best, v)
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return best
}

// A normalized hostname is bounded to 253 bytes. Grouping literal keywords
// by byte length bounds a lookup by the host, even for very large lists.
// The earliest rule wins regardless of substring length or position.
type keywordIndex map[int]map[string]int

func (k *keywordIndex) insert(word string, order int) {
	if *k == nil {
		*k = make(keywordIndex)
	}
	words := (*k)[len(word)]
	insert(&words, word, order)
	(*k)[len(word)] = words
}

func (k keywordIndex) first(host string, best int) int {
	for size, words := range k {
		for i := 0; i+size <= len(host); i++ {
			if prev, ok := words[host[i:i+size]]; ok {
				best = min(best, prev)
			}
		}
	}
	return best
}

func indexRules(list []entry) ruleIndex {
	idx := ruleIndex{rules: list, catchAll: len(list), resolveAt: len(list)}
	for i, e := range list {
		if !e.rule.NoResolve && (e.rule.Kind == "IP-CIDR" || e.rule.Kind == "IP-RANGE" || e.rule.Kind == "GEOIP") {
			idx.resolveAt = min(i, idx.resolveAt)
		}
		switch e.rule.Kind {
		case "DOMAIN":
			insert(&idx.exact, e.rule.Value, i)
		case "DOMAIN-SUFFIX":
			insert(&idx.suffixes, e.rule.Value, i)
		case "DOMAIN-KEYWORD":
			idx.keywords.insert(e.rule.Value, i)
		case "PROCESS-NAME":
			insert(&idx.processes, e.rule.Value, i)
		case "IP-CIDR":
			idx.prefixes.insert(e.prefix, i)
			if i >= idx.resolveAt {
				idx.afterResolve.insert(e.prefix, i)
			}
		case "MATCH":
			idx.catchAll = i
			return idx
		default:
			idx.other = append(idx.other, i)
		}
	}
	return idx
}
func (idx *ruleIndex) first(d Destination) int {
	return idx.firstBefore(d, len(idx.rules))
}

// LAN traffic only uses the local part of the ordered rule index.
func (idx *ruleIndex) firstBefore(d Destination, limit int) int {
	best := min(idx.catchAll, limit)
	if v, ok := idx.exact[d.Host]; ok {
		best = min(best, v)
	}
	if v, ok := idx.processes[d.Process]; ok {
		best = min(best, v)
	}
	best = suffixFirst(idx.suffixes, d.Host, best)
	if d.Host != "" && best > 0 {
		best = idx.keywords.first(d.Host, best)
	}
	if d.Resolved {
		best = idx.afterResolve.first(d.IP, best)
	} else {
		best = idx.prefixes.first(d.IP, best)
	}
	for _, i := range idx.other {
		if i >= best {
			break
		}
		if d.Resolved && i < idx.resolveAt && idx.rules[i].rule.NoResolve && (idx.rules[i].rule.Kind == "IP-RANGE" || idx.rules[i].rule.Kind == "GEOIP") {
			continue
		}
		if idx.rules[i].matches(d) {
			best = i
			break
		}
	}
	if best == limit {
		return -1
	}
	return best
}

// These are pinned data, never network providers. See region/sources.json and
// the two license files. Rebuild only with the explicit offline import script.
//
//go:embed region/cn-domains.txt
var domainSource string

//go:embed region/cn-prefixes.txt
var prefixSource string

var domestic = sync.OnceValue(func() *ruleIndex {
	idx := new(ruleIndex)
	for line := range strings.SplitSeq(domainSource, "\n") {
		if line == "" {
			continue
		}
		if value, ok := strings.CutPrefix(line, "="); ok {
			insert(&idx.exact, value, 0)
		} else {
			insert(&idx.suffixes, line, 0)
		}
	}
	for line := range strings.SplitSeq(prefixSource, "\n") {
		if line != "" {
			idx.prefixes.insert(netip.MustParsePrefix(line), 0)
		}
	}
	return idx
})

func domesticName(host string) bool {
	if host == "" {
		return false
	}
	idx := domestic()
	if _, ok := idx.exact[host]; ok {
		return true
	}
	return suffixFirst(idx.suffixes, host, 1) == 0
}
func domesticIP(ip netip.Addr) bool {
	return ip.IsValid() && domestic().prefixes.first(ip, 1) == 0
}
