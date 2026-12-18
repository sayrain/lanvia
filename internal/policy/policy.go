// Package policy compiles ordered decisions. It has no resolver or network side effects.
package policy

import (
	"errors"
	"net/netip"
	"sort"
	"strings"

	"golang.org/x/net/idna"
	"lanvia/internal/vpn"
)

const (
	Direct     = "DIRECT"
	Block      = "REJECT"
	Enterprise = "VPN"
	Selected   = "SELECTED"
	Office     = "office"
	Away       = "away"
	Personal   = "personal"
	Follow     = "connection"
)

var BadRule = errors.New("invalid rule")

type Rule struct {
	NoResolve bool   `json:"noResolve,omitempty"`
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Value     string `json:"value"`
	Target    string `json:"target"`
	Disabled  bool   `json:"disabled,omitempty"`
	Source    string `json:"source,omitempty"`
}
type Config struct {
	Scene    string         `json:"scene"`
	Mode     string         `json:"mode"`
	Selected string         `json:"selected,omitempty"`
	Domains  []string       `json:"domains,omitempty"`
	Networks []string       `json:"networks,omitempty"`
	Local    []Rule         `json:"local,omitempty"`
	Learned  []vpn.Resource `json:"learned,omitempty"`
}
type Destination struct {
	Resolved bool       `json:"-"`
	Ingress  string     `json:"-"`
	Host     string     `json:"host"`
	IP       netip.Addr `json:"ip,omitempty"`
	Port     uint16     `json:"port,omitempty"`
	Process  string     `json:"process,omitempty"`
	Network  string     `json:"network,omitempty"`
}
type Decision struct {
	NeedsIP   bool   `json:"needsIP,omitempty"`
	Source    string `json:"source"`
	Rule      string `json:"rule"`
	Target    string `json:"target"`
	Protected bool   `json:"protected"`
	DNS       string `json:"dns"`
	Order     int    `json:"order"`
}
type entry struct {
	rule     Rule
	prefix   netip.Prefix
	last     netip.Addr
	resource *vpn.Resource
}
type Table struct {
	ordinary              ruleIndex
	protection            protectionIndex
	scene, mode, selected string
	protected             []entry
	rules                 []entry
	localCount            int
	localRules, subRules  ruleIndex
	Warnings              []string
	shadow                map[int]int
}

var dots = strings.NewReplacer("。", ".", "．", ".", "｡", ".")

func Name(raw string) (string, error) {
	if raw == "" || len(raw) > 1024 || strings.TrimSpace(raw) != raw {
		return "", BadRule
	}
	raw = strings.TrimSuffix(dots.Replace(raw), ".")
	if a, err := netip.ParseAddr(raw); err == nil && a.Zone() == "" {
		return a.Unmap().String(), nil
	}
	s, err := idna.Lookup.ToASCII(raw)
	if err != nil || s == "" || len(s) > 253 || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return "", BadRule
	}
	allNumeric := true
	for _, part := range strings.Split(s, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return "", BadRule
		}
		if strings.Trim(part, "0123456789") != "" {
			allNumeric = false
		}
	}
	if allNumeric {
		return "", BadRule
	}
	return strings.ToLower(s), nil
}
func normalize(d Destination) (Destination, error) {
	if d.Host != "" {
		h, err := Name(d.Host)
		if err != nil {
			return d, BadRule
		}
		d.Host = h
		if ip, err := netip.ParseAddr(h); err == nil {
			d.IP = ip.Unmap()
			d.Host = ""
		}
	}
	if d.Host == "" && !d.IP.IsValid() {
		return d, BadRule
	}
	d.IP = d.IP.Unmap()
	d.Process = strings.ToLower(d.Process)
	if d.Network == "" {
		d.Network = "tcp"
	}
	return d, nil
}
func parse(r Rule) (entry, error) {
	var e entry
	r.Kind = strings.ToUpper(r.Kind)
	r.Value = strings.TrimSpace(r.Value)
	if r.Target == "" || len(r.Target) > 256 || len(r.Value) > 512 || r.Kind != "MATCH" && r.Value == "" {
		return e, BadRule
	}
	switch r.Kind {
	case "DOMAIN", "DOMAIN-SUFFIX":
		h, err := Name(strings.TrimPrefix(r.Value, "*."))
		if err != nil {
			return e, err
		}
		if _, err := netip.ParseAddr(h); err == nil {
			return e, BadRule
		}
		r.Value = h
	case "IP-CIDR", "IP-CIDR6", "IP":
		if p, err := netip.ParsePrefix(r.Value); err == nil && !p.Addr().Is4In6() {
			e.prefix = p.Masked()
		} else if ip, err := netip.ParseAddr(r.Value); err == nil && ip.Zone() == "" {
			ip = ip.Unmap()
			e.prefix = netip.PrefixFrom(ip, ip.BitLen())
		} else {
			return e, BadRule
		}
		r.Value = e.prefix.String()
		r.Kind = "IP-CIDR"
	case "IP-RANGE":
		a, b, _ := strings.Cut(r.Value, "~")
		first, err := netip.ParseAddr(a)
		last, err2 := netip.ParseAddr(b)
		if err != nil || err2 != nil || first.BitLen() != last.BitLen() || first.Compare(last) > 0 {
			return e, BadRule
		}
		e.prefix = netip.PrefixFrom(first, first.BitLen())
		e.last = last
	case "GEOSITE", "GEOIP":
		if !strings.EqualFold(r.Value, "CN") {
			return e, BadRule
		}
		r.Value = "CN"
	case "DOMAIN-KEYWORD", "PROCESS-NAME":
		r.Value = strings.ToLower(r.Value)
	case "MATCH":
		r.Value = ""
	default:
		return e, BadRule
	}
	e.rule = r
	return e, nil
}
func Validate(r Rule) error { _, err := parse(r); return err }
func Compile(c Config, sub []Rule) (*Table, error) {
	if c.Scene != Office && c.Scene != Away && c.Scene != Personal && c.Scene != Follow || c.Mode != "rule" && c.Mode != "direct" && c.Mode != "global" {
		return nil, BadRule
	}
	if len(c.Local)+len(sub) > 150000 || len(c.Domains)+len(c.Networks)+len(c.Learned) > 32768 {
		return nil, BadRule
	}
	t := &Table{scene: c.Scene, mode: c.Mode, selected: c.Selected}
	add := func(kind, value, source string, resource *vpn.Resource) error {
		e, err := parse(Rule{Kind: kind, Value: value, Source: source, Target: Enterprise})
		if err != nil {
			return err
		}
		e.resource = resource
		t.protected = append(t.protected, e)
		return nil
	}
	for _, domain := range c.Domains {
		if err := add("DOMAIN-SUFFIX", domain, "company", nil); err != nil {
			return nil, err
		}
	}
	for _, network := range c.Networks {
		if err := add("IP-CIDR", network, "company", nil); err != nil {
			return nil, err
		}
	}
	for i, res := range c.Learned {
		kind := "DOMAIN-SUFFIX"
		if strings.Contains(res.Host, "~") {
			kind = "IP-RANGE"
		} else if _, err := netip.ParseAddr(res.Host); err == nil || strings.Contains(res.Host, "/") {
			kind = "IP-CIDR"
		}
		if err := add(kind, res.Host, "gateway", &c.Learned[i]); err != nil {
			return nil, err
		}
	}
	t.protection = compileProtection(t.protected)
	var prior coverage
	for n, list := range [][]Rule{c.Local, sub} {
		for _, r := range list {
			if n == 0 {
				r.Source = "local"
			}
			e, err := parse(r)
			if err != nil {
				return nil, err
			}
			if r.Disabled {
				continue
			}
			pos := len(t.protected) + 2 + len(t.rules)
			if prev := prior.check(e, pos); prev != 0 {
				if t.shadow == nil {
					t.shadow = map[int]int{}
				}
				t.shadow[pos] = prev
				if len(t.Warnings) < 128 {
					t.Warnings = append(t.Warnings, r.ID)
				}
			}
			if n == 0 {
				t.localCount++
			}
			t.rules = append(t.rules, e)
		}
	}
	if t.scene == Follow {
		t.ordinary = indexRules(t.rules)
	} else {
		t.localRules = indexRules(t.rules[:t.localCount])
		t.subRules = indexRules(t.rules[t.localCount:])
	}
	return t, nil
}
func suffix(host, s string) bool { return host == s || strings.HasSuffix(host, "."+s) }
func (e entry) matches(d Destination) bool {
	switch e.rule.Kind {
	case "GEOSITE":
		return domesticName(d.Host)
	case "GEOIP":
		return domesticIP(d.IP)
	case "DOMAIN":
		return d.Host == e.rule.Value
	case "DOMAIN-SUFFIX":
		return suffix(d.Host, e.rule.Value)
	case "DOMAIN-KEYWORD":
		return strings.Contains(d.Host, e.rule.Value)
	case "IP-CIDR":
		return e.prefix.Contains(d.IP)
	case "IP-RANGE":
		return d.IP.IsValid() && d.IP.Compare(e.prefix.Addr()) >= 0 && d.IP.Compare(e.last) <= 0
	case "PROCESS-NAME":
		return d.Process == e.rule.Value
	case "MATCH":
		return true
	}
	return false
}
func local(d Destination) bool {
	return d.IP.IsLoopback() || d.IP.IsLinkLocalUnicast() || d.IP.IsLinkLocalMulticast() || d.IP.IsPrivate() ||
		suffix(d.Host, "localhost") || suffix(d.Host, "local") || d.Host != "" && !strings.Contains(d.Host, ".")
}
func (t *Table) decide(res Decision, online bool) Decision {
	if res.Target == Selected {
		res.Target = t.selected
	}
	if res.Target == "" || res.Target == Selected {
		res.Target = Block
	}
	switch res.Target {
	case Enterprise:
		res.Protected = true
		if !online {
			res.Target = Block
			res.DNS = "blocked"
		} else {
			res.DNS = "enterprise"
		}
	case Direct:
		res.DNS = "system"
	case Block:
		res.DNS = "blocked"
	default:
		res.DNS = "node"
	}
	return res
}
func (e entry) action(order int) Decision {
	return Decision{Source: e.rule.Source, Rule: strings.TrimSpace(e.rule.Kind + " " + e.rule.Value), Target: e.rule.Target, Order: order}
}
func (t *Table) Match(dest Destination, online bool) Decision {
	return t.MatchSession(dest, online, nil)
}

// A running session overlays ordinary routing. Archived scenario policies
// are retained only for reading and testing earlier configuration versions.
func (t *Table) MatchSession(dest Destination, online bool, grants map[vpn.Resource]bool) Decision {
	d, err := normalize(dest)
	if err != nil {
		return Decision{Source: "system", Rule: "INVALID", Target: Block, DNS: "blocked"}
	}
	if Synthetic(d.IP) {
		return Decision{Source: "system", Rule: "STALE FAKE-IP", Target: Block, DNS: "blocked", Protected: true}
	}
	if decision, matched := t.company(d, online, grants); matched {
		return decision
	}
	offset := len(t.protected)
	if d.IP.IsLoopback() || suffix(d.Host, "localhost") {
		return t.decide(Decision{Source: "system", Rule: "LOOPBACK", Target: Direct, Order: offset + 1}, online)
	}
	if t.scene == Follow && t.mode == "rule" {
		// Keep every imported rule, including MATCH, ahead of built-in
		// fallbacks. Never short-circuit a user's .cn exception.
		i := t.ordinary.first(d)
		provisional := i < 0 || i >= t.ordinary.resolveAt
		needs := d.Host != "" && !d.IP.IsValid() && provisional && t.ordinary.resolveAt < len(t.rules)
		if i >= 0 {
			result := t.decide(t.rules[i].action(offset+2+i), online)
			result.NeedsIP = needs
			return result
		}
		offset += 1 + len(t.rules)
		result := Decision{Source: "system", NeedsIP: needs, Target: Direct}
		switch {
		case local(d):
			result.Rule = "LAN"
			result.Order = offset + 1
		case domesticName(d.Host) || domesticIP(d.IP):
			result.Rule = "DOMESTIC CN"
			result.Order = offset + 2
		default:
			result.Rule = "DEFAULT"
			result.Order = offset + 3
			if t.selected != "" {
				result.Target = Selected
			}
		}
		return t.decide(result, online)
	}
	if t.mode == "rule" {
		if i := t.localRules.first(d); i >= 0 {
			return t.decide(t.localRules.rules[i].action(offset+2+i), online)
		}
	}
	if t.scene == Follow {
		offset++
	} else {
		offset += 1 + t.localCount
	}
	if local(d) {
		return t.decide(Decision{Source: "system", Rule: "LAN", Target: Direct, Order: offset + 1}, online)
	}
	if t.mode != "rule" {
		value := Direct
		if t.mode == "global" {
			value = Selected
		}
		return t.decide(Decision{Source: "system", Rule: strings.ToUpper(t.mode), Target: value, Order: offset + 2}, online)
	}
	if domesticName(d.Host) || domesticIP(d.IP) {
		return t.decide(Decision{Source: "system", Rule: "DOMESTIC CN", Target: Direct, Order: offset + 2}, online)
	}
	offset++
	if i := t.subRules.first(d); i >= 0 {
		return t.decide(t.subRules.rules[i].action(offset+2+i), online)
	}
	fallback := Direct
	if t.selected != "" {
		fallback = Selected
	}
	return t.decide(Decision{Source: "system", Rule: "DEFAULT", Target: fallback, Order: offset + 2 + len(t.rules) - t.localCount}, online)
}
func (t *Table) Rules() []Rule {
	result := make([]Rule, 0, len(t.rules)+len(t.protected))
	for _, list := range [][]entry{t.protected, t.rules} {
		for _, e := range list {
			result = append(result, e.rule)
		}
	}
	return result
}
func Normalize(c *Config) {
	if c.Scene == "" {
		c.Scene = Personal
	}
	if c.Mode == "" {
		c.Mode = "rule"
	}
	for _, list := range [][]string{c.Domains, c.Networks} {
		sort.Strings(list)
	}
}
