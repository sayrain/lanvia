// Package catalog imports a data-only, explicitly supported subset of Clash.
// Never hand original YAML, scripts, file paths or URLs to a proxy runtime.
package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
	"lanvia/internal/policy"
)

const MaxBytes = 6 << 20
const maxIssues = 36

var (
	Invalid = errors.New("invalid_feed")
	Empty   = errors.New("no_supported_nodes")
	Unsafe  = errors.New("unsafe_feed")
	Expired = errors.New("preview_expired")
	Removed = errors.New("selected_removed")
)

type Node struct {
	WS       bool   `json:"ws,omitempty"`
	WSHost   string `json:"-"`
	WSPath   string `json:"-"`
	ID       string `json:"id"`
	Feed     string `json:"feed"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Region   string `json:"region,omitempty"`
	Server   string `json:"-"`
	Port     uint16 `json:"-"`
	User     string `json:"-"`
	Password string `json:"-"`
	Cipher   string `json:"-"`
	SNI      string `json:"-"`
	UDP      bool   `json:"udp"`
	TLS      bool   `json:"tls"`
}

func (n Node) Endpoint() string { return net.JoinHostPort(n.Server, strconv.Itoa(int(n.Port))) }

type Group struct {
	ID      string   `json:"id"`
	Feed    string   `json:"feed"`
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Members []string `json:"members"`
}
type Parsed struct {
	Nodes   []Node        `json:"nodes"`
	Groups  []Group       `json:"groups"`
	Rules   []policy.Rule `json:"rules"`
	Issues  []string      `json:"issues"`
	Skipped int           `json:"skipped"`
}

func (p *Parsed) warn(label string) {
	p.Skipped++
	if len(p.Issues) < maxIssues && !slices.Contains(p.Issues, label) {
		p.Issues = append(p.Issues, label)
	}
}
func key(feed, name string) string {
	h := sha256.Sum256([]byte(feed + "\x00" + name))
	return hex.EncodeToString(h[:12])
}
func validLabel(s string) bool {
	return s != "" && s == strings.TrimSpace(s) && len(s) <= 220 && strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}
func lookup(n *yaml.Node, k string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == k {
			return n.Content[i+1]
		}
	}
	return nil
}
func value(n *yaml.Node, k string) string {
	v := lookup(n, k)
	if v != nil && v.Kind == yaml.ScalarNode {
		return v.Value
	}
	return ""
}
func list(n *yaml.Node, k string) []*yaml.Node {
	v := lookup(n, k)
	if v != nil && v.Kind == yaml.SequenceNode {
		return v.Content
	}
	return nil
}
func bounded(n *yaml.Node, depth int, left *int) bool {
	*left--
	if *left < 0 || depth > 24 || n.Kind == yaml.AliasNode || n.Anchor != "" || len(n.Value) > 65536 || !slices.Contains([]string{"", "!!map", "!!seq", "!!str", "!!null", "!!int", "!!bool", "!!float", "!!timestamp"}, n.Tag) {
		return false
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			child := n.Content[i]
			if child.Kind != yaml.ScalarNode || seen[child.Value] || child.Value == "<<" {
				return false
			}
			seen[child.Value] = true
		}
	}
	for _, child := range n.Content {
		if !bounded(child, depth+1, left) {
			return false
		}
	}
	return true
}

var uuid = regexp.MustCompile(`(?i)^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

func parseNode(feed string, n *yaml.Node, remote bool) (Node, bool) {
	var node Node
	if n.Kind != yaml.MappingNode {
		return node, false
	}
	kind := strings.ToLower(value(n, "type"))
	for i := 0; i < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, n.Content[i+1]
		if k == "ws-opts" && value(n, "network") == "ws" {
			continue
		}
		if v.Kind != yaml.ScalarNode || len(v.Value) > 2048 {
			return node, false
		}
		switch k {
		case "name", "server", "port", "type", "username", "password", "cipher", "uuid", "sni", "servername", "country", "region":
		case "skip-cert-verify":
			// Trojan always uses verified TLS. Discard the opt-out at import.
			if v.Value != "false" && !(kind == "trojan" && v.Value == "true") {
				return node, false
			}
		case "tls", "udp":
			if v.Value != "false" && v.Value != "true" {
				return node, false
			}
		case "network":
			if v.Value != "" && v.Value != "tcp" && v.Value != "ws" {
				return node, false
			}
		case "alterId", "alter-id":
			if v.Value != "0" {
				return node, false
			}
		default:
			return node, false
		}
	}
	name := value(n, "name")
	if !validLabel(name) || strings.Contains(name, "://") {
		return node, false
	}
	host, err := policy.Name(value(n, "server"))
	if err != nil {
		return node, false
	}
	port, err := strconv.ParseUint(value(n, "port"), 10, 16)
	if err != nil || port == 0 {
		return node, false
	}
	if remote && !PublicName(host) {
		return node, false
	}
	node = Node{ID: key(feed, name), Feed: feed, Name: name, Kind: kind, Server: host, Port: uint16(port), User: value(n, "username"), Password: value(n, "password"), Cipher: value(n, "cipher"), SNI: value(n, "sni"), TLS: value(n, "tls") == "true", UDP: value(n, "udp") == "true", Region: value(n, "region")}
	if node.Region == "" {
		node.Region = value(n, "country")
	}
	if !validLabel(node.Region) || len(node.Region) > 40 {
		node.Region = ""
	}
	if node.SNI == "" {
		node.SNI = value(n, "servername")
	} else if other := value(n, "servername"); other != "" && !strings.EqualFold(node.SNI, other) {
		return node, false
	}
	if node.SNI != "" {
		node.SNI, err = policy.Name(node.SNI)
		if err != nil {
			return node, false
		}
	}
	if node.Kind == "https" || node.Kind == "trojan" {
		if value(n, "tls") == "false" {
			return node, false
		}
		node.TLS = true
		if node.Kind == "https" {
			node.Kind = "http"
		}
	}
	if !node.TLS && node.SNI != "" {
		return node, false
	}
	switch node.Kind {
	case "http", "socks5":
		if !node.TLS && (node.Password != "" || node.User != "") {
			return node, false
		}
		if strings.Contains(node.User, ":") || len(node.User) > 255 || len(node.Password) > 255 || (node.User == "") != (node.Password == "") {
			return node, false
		}
	case "ss":
		if !slices.Contains([]string{"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305"}, node.Cipher) || node.Password == "" || node.TLS {
			return node, false
		}
	case "trojan":
		if node.Password == "" {
			return node, false
		}
		node.TLS = true
	case "vless", "vmess":
		node.User = value(n, "uuid")
		if !uuid.MatchString(node.User) {
			return node, false
		}
		if node.Kind == "vless" && !node.TLS {
			return node, false
		}
		if node.Cipher == "" {
			node.Cipher = "auto"
		}
		if !slices.Contains([]string{"auto", "aes-128-gcm", "chacha20-poly1305"}, node.Cipher) {
			return node, false
		}
	default:
		return node, false
	}
	if value(n, "network") == "ws" && !node.parseWS(lookup(n, "ws-opts"), remote) {
		return node, false
	}
	return node, true
}
func PublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32"),
}

func PublicName(s string) bool {
	host, err := policy.Name(s)
	if err != nil {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return PublicIP(ip)
	}
	return strings.Contains(host, ".") && !strings.HasSuffix(host, ".local") && !strings.HasSuffix(host, ".localhost")
}
func Parse(feed, source string, remote bool) (Parsed, error) {
	var result Parsed
	if len(source) > MaxBytes || feed == "" {
		return result, Invalid
	}
	decoder := yaml.NewDecoder(strings.NewReader(source))
	var root, extra yaml.Node
	if decoder.Decode(&root) != nil || decoder.Decode(&extra) != io.EOF || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return result, Invalid
	}
	limit := 250000
	if !bounded(&root, 0, &limit) {
		return result, Unsafe
	}
	doc := root.Content[0]
	for i := 0; i < len(doc.Content); i += 2 {
		switch k := doc.Content[i].Value; k {
		case "proxies", "proxy-groups", "rules":
			if doc.Content[i+1].Kind != yaml.SequenceNode {
				return result, Invalid
			}
		case "script", "proxy-providers", "rule-providers", "listeners", "external-controller", "external-controller-unix", "external-ui", "tun", "dns", "hosts", "allow-lan", "secret", "authentication", "sniffer", "tunnels", "mixed-port", "port", "socks-port", "ruleset", "profile", "mode", "log-level", "ipv6", "unified-delay", "tcp-concurrent":
			result.warn("已忽略 " + k)
		default:
			result.warn("已忽略未支持的顶层配置")
		}
	}
	aliases := map[string]string{"DIRECT": policy.Direct, "REJECT": policy.Block, "REJECT-DROP": policy.Block}
	if len(list(doc, "proxies")) > 10000 || len(list(doc, "proxy-groups")) > 512 || len(list(doc, "rules")) > 100000 {
		return result, Invalid
	}
	ignoredCertSkips := 0
	for i, item := range list(doc, "proxies") {
		n, ok := parseNode(feed, item, remote)
		if !ok || aliases[n.Name] != "" {
			result.warn(fmt.Sprintf("节点 %d 不支持、名称重复或不安全", i+1))
			continue
		}
		if n.Kind == "trojan" && value(item, "skip-cert-verify") == "true" {
			ignoredCertSkips++
		}
		if n.UDP && !n.supportsDatagram() {
			n.UDP = false
			result.warn(fmt.Sprintf("节点 %d 的传输仅支持 TCP，已关闭 UDP", i+1))
		}
		aliases[n.Name] = n.ID
		result.Nodes = append(result.Nodes, n)
	}
	if ignoredCertSkips > 0 {
		// Count each ignored setting, but reserve just one leading issue even on noisy feeds.
		result.Skipped += ignoredCertSkips
		warning := fmt.Sprintf("已保留证书验证，忽略了 %d 个 Trojan 节点的跳过验证设置。证书无效时将拒绝连接。", ignoredCertSkips)
		result.Issues = slices.Insert(result.Issues[:min(len(result.Issues), maxIssues-1)], 0, warning)
	}
	groups := list(doc, "proxy-groups")
	accepted := make([]*yaml.Node, 0, len(groups))
	for i, group := range groups {
		name := value(group, "name")
		kind := value(group, "type")
		if !validLabel(name) || strings.Contains(name, "://") || aliases[name] != "" || !slices.Contains([]string{"select", "url-test", "fallback"}, kind) || len(list(group, "proxies")) == 0 {
			result.warn(fmt.Sprintf("策略组 %d 无法使用", i+1))
			continue
		}
		accepted = append(accepted, group)
		for j := 0; j < len(group.Content); j += 2 {
			switch group.Content[j].Value {
			case "name", "type", "proxies":
			case "url", "interval", "lazy", "tolerance", "timeout", "expected-status":
				result.warn("策略组测试地址和自动探测参数不导入，测速需手动触发")
			default:
				result.warn("策略组含不支持的设置，仅保留成员与类型")
			}
		}
		aliases[name] = key(feed, name)
		result.Groups = append(result.Groups, Group{ID: aliases[name], Feed: feed, Name: name, Kind: kind})
	}
	for i, group := range accepted {
		g := &result.Groups[i]
		seen := make(map[string]bool)
		for _, ref := range list(group, "proxies") {
			if id := aliases[ref.Value]; ref.Kind == yaml.ScalarNode && id != "" && id != g.ID && !seen[id] {
				g.Members = append(g.Members, id)
				seen[id] = true
			} else {
				result.warn("策略组有重复或无效成员")
			}
		}
	}
	if len(result.Groups) > 0 {
		idx := Index{Nodes: map[string]Node{}, Groups: map[string]Group{}}
		for _, n := range result.Nodes {
			idx.Nodes[n.ID] = n
		}
		for _, g := range result.Groups {
			idx.Groups[g.ID] = g
		}
		// Linear-time validation of the dependency graph. Never reinterpret
		// an invalid or cyclic group as DIRECT.
		marks := map[string]uint8{}
		var visit func(string) bool
		visit = func(id string) bool {
			switch marks[id] {
			case 1, 3:
				return false
			case 2:
				return true
			}
			g, ok := idx.Groups[id]
			if !ok {
				return true
			}
			marks[id] = 1
			valid := len(g.Members) > 0
			for _, m := range g.Members {
				if !visit(m) {
					valid = false
				}
			}
			if !valid {
				marks[id] = 3
				return false
			}
			marks[id] = 2
			return true
		}
		for i, g := range result.Groups {
			if !visit(g.ID) {
				result.warn(fmt.Sprintf("策略组 %d 存在循环或无可用出口，已阻止使用", i+1))
				result.Groups[i].Members = nil
			}
		}
	}
	for i, item := range list(doc, "rules") {
		failure := func() { result.warn(fmt.Sprintf("规则 %d 无法使用", i+1)) }
		r, ok := rawRule(item.Value)
		if !ok || aliases[r.Target] == "" {
			failure()
			continue
		}
		r.ID = feed + "-" + strconv.Itoa(i)
		r.Source = feed
		r.Target = aliases[r.Target]
		result.Rules = append(result.Rules, r)
	}
	if len(result.Nodes) == 0 {
		return result, Empty
	}
	return result, nil
}

type Health struct {
	Latency int    `json:"latency,omitempty"`
	Checked int64  `json:"checked,omitempty"`
	Error   string `json:"error,omitempty"`
}

type Index struct {
	Nodes   map[string]Node
	Groups  map[string]Group
	Choices map[string]string
	Health  map[string]Health
}

func (i Index) Candidates(target string) []string {
	var out []string
	seen := map[string]bool{}
	var walk func(string, int)
	walk = func(id string, depth int) {
		if seen[id] || depth > 24 {
			return
		}
		seen[id] = true
		if g, ok := i.Groups[id]; ok {
			order := slices.Clone(g.Members)
			switch g.Kind {
			case "select":
				selected := i.Choices[id]
				if selected == "" && len(order) > 0 {
					selected = order[0]
				}
				if slices.Contains(order, selected) {
					walk(selected, depth+1)
				}
				return
			case "url-test":
				weight := func(x string) int {
					h := i.Health[x]
					if h.Error != "" {
						return 1 << 30
					}
					if h.Latency < 1 {
						return 1 << 29
					}
					return h.Latency
				}
				sort.SliceStable(order, func(a, b int) bool { return weight(order[a]) < weight(order[b]) })
			}
			for _, member := range order {
				walk(member, depth+1)
			}
			return
		}
		if _, ok := i.Nodes[id]; ok || id == policy.Direct || id == policy.Block || id == policy.Enterprise {
			out = append(out, id)
		}
	}
	walk(target, 0)
	return out
}
