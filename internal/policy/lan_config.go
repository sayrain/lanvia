package policy

import (
	_ "embed"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
)

// LANConfig is owned by the user's document, never by a provider. Nil is a
// pre-LAN document. An empty list is intentional and must survive a restart.
type LANConfig struct {
	Enabled    bool             `json:"enabled"`
	Target     string           `json:"target"`
	UseDNS     bool             `json:"useDNS"`
	ShortNames bool             `json:"shortNames"`
	Domains    []string         `json:"domains,omitempty"`
	Networks   []string         `json:"networks,omitempty"`
	Resolvers  []DomainResolver `json:"resolvers,omitempty"`
	Bypass     []string         `json:"bypass,omitempty"`
}

// 内置 Fake-IP 真实解析旁路清单：仅保留局域网、Captive Portal 与核心校时服务，
// 严禁旁路 STUN/WebRTC 或通用公网域名，避免向本机物理 DNS 泄漏域名及触发 WebRTC 泄漏。
var builtinFakeIPBypass = []string{
	"*.lan",
	"*.home.arpa",
	"captive.apple.com",
	"time.apple.com",
	"time.windows.com",
	"localhost.ptlogin2.qq.com",
}

func DefaultFakeIPBypass() []string { return slices.Clone(builtinFakeIPBypass) }

// An explicit local resolver is scoped to a suffix. Its address is not a
// general upstream for browsing, node probes, subscriptions or VPN traffic.
type DomainResolver struct {
	Domain  string   `json:"domain"`
	Servers []string `json:"servers"`
}

//go:embed default_lan.json
var lanTemplate []byte

var initialLAN = func() LANConfig {
	var c LANConfig
	if err := json.Unmarshal(lanTemplate, &c); err != nil {
		panic(err)
	}
	return c
}()

func (c *LANConfig) Clone() *LANConfig {
	if c == nil {
		return nil
	}
	next := *c
	next.Domains = slices.Clone(c.Domains)
	next.Networks = slices.Clone(c.Networks)
	next.Bypass = slices.Clone(c.Bypass)
	next.Resolvers = slices.Clone(c.Resolvers)
	for i := range next.Resolvers {
		next.Resolvers[i].Servers = slices.Clone(c.Resolvers[i].Servers)
	}
	return &next
}
func DefaultLAN() *LANConfig { return initialLAN.Clone() }

type lanScope struct {
	enabled, useDNS, shortNames bool
	target                      string
	prefixes                    prefixIndex
	suffixes                    map[string]int
	resolvers                   map[string][]netip.Addr
	resolverIPs                 map[netip.Addr]struct{}
	bypass                      []string
	exampleIP                   netip.Addr
	exampleDomain               string
}

func compileLAN(c *LANConfig) (lanScope, error) {
	if c == nil {
		c = &initialLAN
	}
	var s lanScope
	if len(c.Networks)+len(c.Domains)+len(c.Bypass) > 32768 || len(c.Resolvers) > 128 || c.Target != Direct && c.Target != Block {
		return s, BadRule
	}
	for _, raw := range c.Bypass {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" || len(p) > 253 || strings.ContainsAny(p, " \t\r\n/") {
			return s, BadRule
		}
		s.bypass = append(s.bypass, p)
	}
	s.enabled, s.useDNS, s.shortNames, s.target = c.Enabled, c.UseDNS, c.ShortNames, c.Target
	for _, v := range c.Networks {
		e, err := parse(Rule{Kind: "IP-CIDR", Value: v, Target: c.Target})
		if err != nil || e.prefix.Bits() == 0 || Synthetic(e.prefix.Addr()) {
			return s, BadRule
		}
		s.prefixes.insert(e.prefix, 0)
		if !s.exampleIP.IsValid() {
			a := e.prefix.Addr()
			if e.prefix.Contains(a.Next()) {
				a = a.Next()
			}
			s.exampleIP = a
		}
	}
	for _, rule := range c.Resolvers {
		e, err := parse(Rule{Kind: "DOMAIN-SUFFIX", Value: rule.Domain, Target: c.Target})
		if err != nil || len(rule.Servers) == 0 || len(rule.Servers) > 8 {
			return s, BadRule
		}
		domain := e.rule.Value
		if s.resolvers == nil {
			s.resolvers = make(map[string][]netip.Addr)
			s.resolverIPs = make(map[netip.Addr]struct{})
		}
		if _, found := s.resolvers[domain]; found {
			return s, BadRule
		}
		for _, raw := range rule.Servers {
			ip, err := netip.ParseAddr(strings.TrimSpace(raw))
			ip = ip.Unmap()
			if err != nil || ip.Zone() != "" || !ip.IsPrivate() || Synthetic(ip) {
				return s, BadRule
			}
			if !slices.Contains(s.resolvers[domain], ip) {
				s.resolvers[domain] = append(s.resolvers[domain], ip)
				s.resolverIPs[ip] = struct{}{}
			}
		}
		insert(&s.suffixes, domain, 0)
		if s.exampleDomain == "" {
			s.exampleDomain = domain
		}
	}
	for _, v := range c.Domains {
		e, err := parse(Rule{Kind: "DOMAIN-SUFFIX", Value: v, Target: c.Target})
		if err != nil {
			return s, err
		}
		insert(&s.suffixes, e.rule.Value, 0)
		if s.exampleDomain == "" {
			s.exampleDomain = e.rule.Value
		}
	}
	return s, nil
}

// matchBypassPattern 支持精确匹配、+.suffix / *.suffix 以及按点分段通配（例如 time.*.com）。
func matchBypassPattern(pattern, host string) bool {
	if pattern == "" || host == "" {
		return false
	}
	if strings.HasPrefix(pattern, "+.") {
		return suffix(host, pattern[2:])
	}
	if strings.HasPrefix(pattern, "*.") && !strings.Contains(pattern[2:], "*") {
		return strings.HasSuffix(host, pattern[1:])
	}
	if !strings.Contains(pattern, "*") {
		return host == pattern
	}
	pParts := strings.Split(pattern, ".")
	hParts := strings.Split(host, ".")
	if len(pParts) != len(hParts) {
		return false
	}
	for i := range pParts {
		if pParts[i] != "*" && pParts[i] != hParts[i] {
			return false
		}
	}
	return true
}

// BypassFakeIP 判断该域名在 TUN DNS 阶段是否应绕过 Fake-IP 直接返回真实 IP。
func (t *Table) BypassFakeIP(host string) bool {
	name, err := Name(host)
	if err != nil || name == "" {
		return false
	}
	for _, p := range builtinFakeIPBypass {
		if matchBypassPattern(p, name) {
			return true
		}
	}
	for _, p := range t.scope.bypass {
		if matchBypassPattern(p, name) {
			return true
		}
	}
	return false
}

// DNS choices are independent of the exit. A child zone can override its
// parent's resolver. The caller never receives the mutable config slice.
func (t *Table) LANResolvers(host string) []netip.Addr {
	if !t.scope.enabled || len(t.scope.resolvers) == 0 || host == "" {
		return nil
	}
	name, err := Name(host)
	if err != nil {
		return nil
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return nil
	}
	for zone := t.LookupName(name); zone != ""; {
		if servers, ok := t.scope.resolvers[zone]; ok {
			return slices.Clone(servers)
		}
		_, zone, _ = strings.Cut(zone, ".")
	}
	return nil
}

// Generate examples from the effective configuration without DNS or discovery.
func (t *Table) LANExamples() (netip.Addr, string) {
	s := t.scope
	if !s.enabled {
		return netip.Addr{}, ""
	}
	domain := s.exampleDomain
	// Prefer a user-configured split DNS example over a generic search domain.
	if len(s.resolvers) == 0 {
		if len(t.lan.Search) > 0 {
			domain = t.lan.Search[0]
		} else if len(t.lan.Domains) > 0 {
			domain = t.lan.Domains[0]
		}
	}
	name := ""
	if domain != "" {
		name = domain
		if len(domain) <= 245 {
			name = "printer." + domain
		}
	} else if s.shortNames {
		name = "printer"
	}
	return s.exampleIP, name
}
