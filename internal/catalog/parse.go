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
	Expired      = errors.New("preview_expired")
	Removed      = errors.New("selected_removed")
	TLSDowngrade = errors.New("tls_downgrade")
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
	ALPN     string `json:"-"`
	UDP      bool   `json:"udp"`
	TLS      bool   `json:"tls"`
	Insecure bool   `json:"insecure,omitempty"`

	GRPC          bool   `json:"grpc,omitempty"`
	GRPCService   string `json:"-"`
	GRPCUserAgent string `json:"-"`
	GRPCPing      uint32 `json:"-"`
}

func (n Node) Endpoint() string { return net.JoinHostPort(n.Server, strconv.Itoa(int(n.Port))) }

func (n Node) alpnList() []string {
	if n.ALPN == "" {
		return nil
	}
	return strings.Split(n.ALPN, ",")
}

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
	// Safe runtime settings adopted from the subscription on first import.
	Mode string `json:"mode,omitempty"`
	Port int    `json:"port,omitempty"`
}

// Historical Skipped metadata also counts recognized mode and port labels.
// A newly recognized option alone must not trigger a destructive-update warning.
func (p Parsed) IgnoredCount() int {
	n := p.Skipped
	for _, label := range p.Issues {
		if label == "已应用订阅 mode" || label == "已应用订阅端口" {
			n--
		}
	}
	return max(0, n)
}

// Labels contain only known keys, positions and fixed explanations. Count
// every ignored item, even after the bounded list of distinct labels fills.
type importIssues struct {
	total  int
	labels []string
	counts []int
}

func (w *importIssues) add(label string) {
	w.total++
	if i := slices.Index(w.labels, label); i >= 0 {
		w.counts[i]++
	} else if len(w.labels) < maxIssues {
		w.labels = append(w.labels, label)
		w.counts = append(w.counts, 1)
	}
}

func (w *importIssues) summarize(p *Parsed, insecure int) {
	p.Skipped = w.total
	if insecure > 0 {
		p.Issues = append(p.Issues, fmt.Sprintf("已按订阅设置跳过 %d 个节点的证书验证，无法防止中间人攻击。", insecure))
	}
	left := w.total
	for i, label := range w.labels {
		count := w.counts[i]
		if len(p.Issues) == maxIssues-1 && left > count {
			p.Issues = append(p.Issues, fmt.Sprintf("另有 %d 项未逐一列出", left))
			break
		}
		if count > 1 {
			label += fmt.Sprintf("（%d 项）", count)
		}
		p.Issues = append(p.Issues, label)
		left -= count
	}
}

func key(feed, name string) string {
	h := sha256.Sum256([]byte(feed + "\x00" + name))
	return hex.EncodeToString(h[:12])
}
func validLabel(s string) bool {
	return s != "" && s == strings.TrimSpace(s) && len(s) <= 220 && strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) < 0
}

// Providers often encode the region only in the node name (a flag emoji and/or
// a local name) rather than a region/country field. Recover a display label from
// the name: an explicit local name wins, then the flag's ISO code. Ordered so a
// longer name (印度尼西亚) is matched before a prefix of it (印度).
var regions = []struct{ code, name string }{
	{"HK", "香港"}, {"MO", "澳门"}, {"TW", "台湾"}, {"CN", "中国"}, {"SG", "新加坡"},
	{"JP", "日本"}, {"KR", "韩国"}, {"US", "美国"}, {"GB", "英国"}, {"DE", "德国"},
	{"FR", "法国"}, {"RU", "俄罗斯"}, {"IN", "印度"}, {"AU", "澳大利亚"}, {"CA", "加拿大"},
	{"NL", "荷兰"}, {"IT", "意大利"}, {"ES", "西班牙"}, {"TR", "土耳其"}, {"BR", "巴西"},
	{"AR", "阿根廷"}, {"VN", "越南"}, {"TH", "泰国"}, {"MY", "马来西亚"}, {"PH", "菲律宾"},
	{"ID", "印度尼西亚"}, {"AE", "阿联酋"}, {"CH", "瑞士"}, {"SE", "瑞典"}, {"NO", "挪威"},
	{"FI", "芬兰"}, {"PL", "波兰"}, {"UA", "乌克兰"}, {"IE", "爱尔兰"}, {"NZ", "新西兰"},
	{"MX", "墨西哥"}, {"ZA", "南非"}, {"IL", "以色列"}, {"PT", "葡萄牙"}, {"GR", "希腊"},
	{"AT", "奥地利"}, {"BE", "比利时"}, {"DK", "丹麦"}, {"CZ", "捷克"}, {"HU", "匈牙利"},
	{"RO", "罗马尼亚"}, {"BG", "保加利亚"}, {"RS", "塞尔维亚"}, {"HR", "克罗地亚"}, {"IS", "冰岛"},
	{"LU", "卢森堡"}, {"EG", "埃及"}, {"SA", "沙特阿拉伯"}, {"QA", "卡塔尔"}, {"KW", "科威特"},
	{"PK", "巴基斯坦"}, {"BD", "孟加拉国"}, {"MM", "缅甸"}, {"KH", "柬埔寨"}, {"NP", "尼泊尔"},
	{"LK", "斯里兰卡"}, {"KZ", "哈萨克斯坦"}, {"GE", "格鲁吉亚"}, {"AM", "亚美尼亚"}, {"AZ", "阿塞拜疆"},
	{"BY", "白俄罗斯"}, {"MD", "摩尔多瓦"}, {"LT", "立陶宛"}, {"LV", "拉脱维亚"}, {"EE", "爱沙尼亚"},
	{"SK", "斯洛伐克"}, {"SI", "斯洛文尼亚"}, {"BA", "波黑"}, {"MK", "北马其顿"}, {"AL", "阿尔巴尼亚"},
	{"MT", "马耳他"}, {"CY", "塞浦路斯"}, {"IR", "伊朗"}, {"IQ", "伊拉克"}, {"JO", "约旦"},
	{"LB", "黎巴嫩"}, {"OM", "阿曼"}, {"BH", "巴林"},
}

var regionByCode = func() map[string]string {
	m := make(map[string]string, len(regions))
	for _, r := range regions {
		m[r.code] = r.name
	}
	return m
}()

func regionFromName(name string) string {
	best := ""
	for _, r := range regions {
		if strings.Contains(name, r.name) && len(r.name) > len(best) {
			best = r.name
		}
	}
	if best != "" {
		return best
	}
	runes := []rune(name)
	for i := 0; i+1 < len(runes); i++ {
		a, b := runes[i], runes[i+1]
		if a >= 0x1F1E6 && a <= 0x1F1FF && b >= 0x1F1E6 && b <= 0x1F1FF {
			code := string([]byte{byte('A' + a - 0x1F1E6), byte('A' + b - 0x1F1E6)})
			if n := regionByCode[code]; n != "" {
				return n
			}
			return code
		}
	}
	return ""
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
	network := strings.ToLower(value(n, "network"))
	var alpn []string
	for i := 0; i < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, n.Content[i+1]
		if k == "ws-opts" && network == "ws" || k == "grpc-opts" && network == "grpc" {
			continue
		}
		if k == "alpn" {
			switch v.Kind {
			case yaml.SequenceNode:
				if len(v.Content) > 8 {
					return node, false
				}
				for _, item := range v.Content {
					if item.Kind != yaml.ScalarNode || !validLabel(item.Value) || len(item.Value) > 32 || strings.Contains(item.Value, ",") {
						return node, false
					}
					alpn = append(alpn, item.Value)
				}
			case yaml.ScalarNode:
				for _, part := range strings.Split(v.Value, ",") {
					part = strings.TrimSpace(part)
					if part == "" {
						continue
					}
					if !validLabel(part) || len(part) > 32 {
						return node, false
					}
					alpn = append(alpn, part)
				}
				if len(alpn) > 8 {
					return node, false
				}
			default:
				return node, false
			}
			continue
		}
		if k == "smux" {
			// 未启用 smux 时安全忽略；显式启用 smux 需专用多路复用帧封装，拒绝导入以防假连通。
			if v.Kind == yaml.MappingNode && value(v, "enabled") != "true" {
				continue
			}
			return node, false
		}
		if v.Kind != yaml.ScalarNode || len(v.Value) > 2048 {
			return node, false
		}
		switch k {
		case "name", "server", "port", "type", "username", "password", "cipher", "uuid", "sni", "servername", "country", "region":
		case "skip-cert-verify":
			if v.Value != "false" && v.Value != "true" {
				return node, false
			}
		case "tls", "udp":
			if v.Value != "false" && v.Value != "true" {
				return node, false
			}
		case "tfo", "mptcp", "aead", "xudp", "global-padding", "authenticated-length":
			if v.Value != "" && v.Value != "false" && v.Value != "true" {
				return node, false
			}
		case "udp-over-tcp":
			// 尚未实现 UDP-over-TCP 封装：仅放行未启用项，显式启用时拒绝导入避免静默降级。
			if v.Value != "" && v.Value != "false" {
				return node, false
			}
		case "dialer-proxy":
			// 尚未实现链式跳板代理：显式指定前置代理时拒绝导入，防止静默退化为单跳直连暴露出口 IP。
			if v.Value != "" {
				return node, false
			}
		case "client-fingerprint", "ip-version", "packet-encoding", "interface-name", "routing-mark", "udp-over-tcp-version":
			if len(v.Value) > 128 {
				return node, false
			}
		case "network":
			if network != "" && network != "tcp" && network != "ws" && network != "grpc" {
				return node, false
			}
		case "flow", "encryption":
			// Some VLESS exporters spell out the empty/default options.
			empty := v.Value == "" || k == "encryption" && v.Value == "none"
			if kind != "vless" || network != "grpc" || !empty {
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
	node = Node{ID: key(feed, name), Feed: feed, Name: name, Kind: kind, Server: host, Port: uint16(port), User: value(n, "username"), Password: value(n, "password"), Cipher: value(n, "cipher"), SNI: value(n, "sni"), ALPN: strings.Join(alpn, ","), TLS: value(n, "tls") == "true", UDP: value(n, "udp") == "true", Region: value(n, "region")}
	if node.Region == "" {
		node.Region = value(n, "country")
	}
	if node.Region == "" {
		node.Region = regionFromName(name)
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
	// Standard Clash semantics: the opt-out applies only to the node's own TLS
	// stream. A plaintext node asking to skip verification stays rejected.
	node.Insecure = value(n, "skip-cert-verify") == "true"
	if node.Insecure && !node.TLS {
		return node, false
	}
	if network == "ws" && !node.parseWS(lookup(n, "ws-opts"), remote) {
		return node, false
	}
	if network == "grpc" && !node.parseGRPC(lookup(n, "grpc-opts")) {
		return node, false
	}
	return node, true
}

// Only native datagrams are implemented. Report each incompatible node
// once and never include provider-supplied option values in issue text.
func unsupportedUDPEncoding(item *yaml.Node) string {
	if value(item, "xudp") == "true" {
		return "XUDP"
	}
	encoding := lookup(item, "packet-encoding")
	if encoding == nil || encoding.ShortTag() == "!!null" {
		return ""
	}
	switch strings.ToLower(encoding.Value) {
	case "", "none":
		return ""
	case "xudp":
		return "XUDP"
	default:
		return "UDP"
	}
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
	var issues importIssues
	doc := root.Content[0]
	for i := 0; i < len(doc.Content); i += 2 {
		switch k := doc.Content[i].Value; k {
		case "proxies", "proxy-groups", "rules":
			if doc.Content[i+1].Kind != yaml.SequenceNode {
				return result, Invalid
			}
		case "mode":
			switch m := strings.ToLower(doc.Content[i+1].Value); m {
			case "rule", "global", "direct":
				result.Mode = m
				issues.add("已应用订阅 mode")
			default:
				issues.add("已忽略 mode")
			}
		case "mixed-port", "port":
			if p, e := strconv.Atoi(doc.Content[i+1].Value); e == nil && p >= 1024 && p <= 65535 {
				if result.Port == 0 {
					result.Port = p
					issues.add("已应用订阅端口")
				}
			} else {
				issues.add("已忽略 " + k)
			}
		case "script", "proxy-providers", "rule-providers", "listeners", "external-controller", "external-controller-unix", "external-ui", "tun", "dns", "hosts", "allow-lan", "secret", "authentication", "sniffer", "tunnels", "socks-port", "ruleset", "profile", "log-level", "ipv6", "unified-delay", "tcp-concurrent":
			issues.add("已忽略 " + k)
		default:
			issues.add("已忽略未支持的顶层配置")
		}
	}
	aliases := map[string]string{"DIRECT": policy.Direct, "REJECT": policy.Block, "REJECT-DROP": policy.Block}
	if len(list(doc, "proxies")) > 10000 || len(list(doc, "proxy-groups")) > 512 || len(list(doc, "rules")) > 100000 {
		return result, Invalid
	}
	insecureNodes := 0
	for i, item := range list(doc, "proxies") {
		n, ok := parseNode(feed, item, remote)
		if !ok || aliases[n.Name] != "" {
			issues.add(fmt.Sprintf("节点 %d 不支持、名称重复或不安全", i+1))
			continue
		}
		if n.Insecure {
			insecureNodes++
		}
		if label := unsupportedUDPEncoding(item); label != "" {
			n.UDP = false
			issues.add(fmt.Sprintf("节点 %d 的 %s 封装不受支持，仅保留 TCP", i+1, label))
		} else if n.UDP && !n.supportsDatagram() {
			n.UDP = false
			issues.add(fmt.Sprintf("节点 %d 的传输仅支持 TCP，已关闭 UDP", i+1))
		}
		aliases[n.Name] = n.ID
		result.Nodes = append(result.Nodes, n)
	}
	groups := list(doc, "proxy-groups")
	accepted := make([]*yaml.Node, 0, len(groups))
	for i, group := range groups {
		name := value(group, "name")
		kind := value(group, "type")
		if !validLabel(name) || strings.Contains(name, "://") || aliases[name] != "" || !slices.Contains([]string{"select", "url-test", "fallback"}, kind) || len(list(group, "proxies")) == 0 {
			issues.add(fmt.Sprintf("策略组 %d 无法使用", i+1))
			continue
		}
		accepted = append(accepted, group)
		for j := 0; j < len(group.Content); j += 2 {
			switch k := group.Content[j].Value; k {
			case "name", "type", "proxies":
			case "url", "interval", "lazy", "tolerance", "timeout", "expected-status":
				issues.add("已忽略策略组设置 " + k + "，测速需手动触发")
			default:
				issues.add("策略组含不支持的设置，仅保留成员与类型")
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
				issues.add("策略组有重复或无效成员")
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
				issues.add(fmt.Sprintf("策略组 %d 存在循环或无可用出口，已阻止使用", i+1))
				result.Groups[i].Members = nil
			}
		}
	}
	for i, item := range list(doc, "rules") {
		r, ok := rawRule(item.Value)
		if !ok {
			issues.add(fmt.Sprintf("已跳过第 %d 条规则，格式或类型不支持", i+1))
			continue
		}
		if aliases[r.Target] == "" {
			issues.add(fmt.Sprintf("已跳过第 %d 条规则，目标不可用", i+1))
			continue
		}
		r.ID = feed + "-" + strconv.Itoa(i)
		r.Source = feed
		r.Target = aliases[r.Target]
		result.Rules = append(result.Rules, r)
	}
	issues.summarize(&result, insecureNodes)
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
	return i.CandidatesFor(target, "tcp")
}

// CandidatesFor and Inspect follow the same choices, including transport
// compatibility and automatic group order. A stale selection fails closed.
func (i Index) CandidatesFor(target, network string) []string {
	return i.resolve(target, network, nil, false)
}

// Inspect includes the nested groups leading to the first usable candidate.
// Only a successful dial can determine the actual exit of a fallback group.
func (i Index) Inspect(target, network string) (candidates, path []string) {
	candidates = i.resolve(target, network, &path, false)
	return
}

func (i Index) GroupPaths() map[string][]string {
	paths := make(map[string][]string, len(i.Groups))
	for id := range i.Groups {
		var path []string
		i.resolve(id, "tcp", &path, true)
		paths[id] = path
	}
	return paths
}

func (i Index) resolve(target, network string, path *[]string, firstOnly bool) []string {
	var out []string
	var trail [25]string
	udp := strings.EqualFold(network, "udp")
	seen := map[string]bool{}
	var walk func(string, int)
	walk = func(id string, depth int) {
		if seen[id] || depth >= len(trail) {
			return
		}
		seen[id] = true
		if path != nil {
			trail[depth] = id
		}
		if g, ok := i.Groups[id]; ok {
			order := g.Members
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
				order = slices.Clone(order)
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
				if firstOnly && len(out) > 0 {
					break
				}
			}
			return
		}
		if node, ok := i.Nodes[id]; (ok && (!udp || node.UDP)) || id == policy.Direct || id == policy.Block || id == policy.Enterprise {
			if path != nil && len(out) == 0 {
				*path = slices.Clone(trail[:depth+1])
			}
			out = append(out, id)
		}
	}
	walk(target, 0)
	return out
}
