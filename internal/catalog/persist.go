package catalog

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"lanvia/internal/policy"
)

// Restored metadata may come from an untrusted backup. Only display fixed
// messages produced by the importer, including the 0.9.3 wording.
var savedIssue = regexp.MustCompile(`^(` +
	`已忽略 (script|proxy-providers|rule-providers|listeners|external-controller|external-controller-unix|external-ui|tun|dns|hosts|allow-lan|secret|authentication|sniffer|tunnels|mixed-port|port|socks-port|ruleset|profile|mode|log-level|ipv6|unified-delay|tcp-concurrent)|` +
	`已忽略未支持的顶层配置|已应用订阅 mode|已应用订阅端口|` +
	`已保留证书验证，忽略了 [0-9]+ 个 Trojan 节点的跳过验证设置。证书无效时将拒绝连接。|` +
	`已按订阅设置跳过 [0-9]+ 个节点的证书验证，无法防止中间人攻击。|` +
	`节点 [0-9]+ (不支持、名称重复或不安全|的传输仅支持 TCP，已关闭 UDP|的 X?UDP 封装不受支持，仅保留 TCP)|` +
	`策略组 [0-9]+ (无法使用|存在循环或无可用出口，已阻止使用)|策略组有重复或无效成员|策略组含不支持的设置，仅保留成员与类型|` +
	`策略组测试地址和自动探测参数不导入，测速需手动触发|已忽略策略组设置 (url|interval|lazy|tolerance|timeout|expected-status)，测速需手动触发|` +
	`规则 [0-9]+ 无法使用|已跳过第 [0-9]+ 条规则，(格式或类型不支持|目标不可用)|另有 [0-9]+ 项未逐一列出` +
	`)(（[0-9]+ 项）)?$`)

func (f Feed) savedIssues() []string {
	details := make([]string, 0, len(f.Issues))
	for _, line := range f.Issues {
		if savedIssue.MatchString(line) {
			details = append(details, line)
		}
	}
	if len(details) == 0 {
		return []string{fmt.Sprintf("历史记录仅保留了 %d 项的总数。请重新预览订阅以查看明细。", f.Skipped)}
	}
	return details
}

// SealedSource is used only for encrypted at-rest configuration or a
// user-requested encrypted backup. Rebuild a strict data-only subset instead of
// retaining a provider's original script, controller secret, comments, or other
// ignored credentials. The subset goes back through Parse when reopening.
func (p Parsed) SealedSource() (string, error) {
	aliases := map[string]string{policy.Direct: policy.Direct, policy.Block: policy.Block}
	nodes := make([]map[string]any, 0, len(p.Nodes))
	groups := make([]map[string]any, 0, len(p.Groups))
	rules := make([]string, 0, len(p.Rules))
	for _, n := range p.Nodes {
		row := map[string]any{"name": n.Name, "server": n.Server, "port": n.Port, "type": n.Kind}
		if n.Region != "" {
			row["region"] = n.Region
		}
		if n.WS {
			row["network"] = "ws"
			ws := map[string]any{"path": n.WSPath}
			if n.WSHost != "" {
				ws["headers"] = map[string]string{"Host": n.WSHost}
			}
			row["ws-opts"] = ws
		}
		if n.GRPC {
			row["network"] = "grpc"
			opts := map[string]any{"grpc-service-name": n.GRPCService}
			if n.GRPCUserAgent != "" {
				opts["grpc-user-agent"] = n.GRPCUserAgent
			}
			if n.GRPCPing != 0 {
				opts["ping-interval"] = n.GRPCPing
			}
			row["grpc-opts"] = opts
		}
		if n.TLS {
			row["tls"] = true
		}
		if n.Insecure {
			row["skip-cert-verify"] = true
		}
		if n.SNI != "" {
			row["sni"] = n.SNI
		}
		if list := n.alpnList(); len(list) > 0 {
			row["alpn"] = list
		}
		if n.UDP {
			row["udp"] = true
		}
		switch n.Kind {
		case "http", "socks5":
			if n.User != "" {
				row["username"] = n.User
				row["password"] = n.Password
			}
		case "ss":
			row["cipher"] = n.Cipher
			row["password"] = n.Password
		case "trojan":
			row["password"] = n.Password
		case "vmess", "vless":
			row["uuid"] = n.User
			row["cipher"] = n.Cipher
		default:
			return "", Invalid
		}
		nodes = append(nodes, row)
		aliases[n.ID] = n.Name
	}
	for _, g := range p.Groups {
		aliases[g.ID] = g.Name
	}
	for _, g := range p.Groups {
		members := make([]string, 0, len(g.Members))
		for _, id := range g.Members {
			if aliases[id] == "" {
				return "", Invalid
			}
			members = append(members, aliases[id])
		}
		if len(members) == 0 {
			// Preserve an invalid group as unusable, including references to it.
			members = []string{g.Name}
		}
		groups = append(groups, map[string]any{"name": g.Name, "type": g.Kind, "proxies": members})
	}
	for _, r := range p.Rules {
		if aliases[r.Target] == "" || strings.Contains(aliases[r.Target], ",") {
			return "", Invalid
		}
		line := strings.Join([]string{r.Kind, r.Value, aliases[r.Target]}, ",")
		if r.NoResolve {
			line += ",no-resolve"
		}
		rules = append(rules, line)
	}
	sealed := map[string]any{"proxies": nodes, "proxy-groups": groups, "rules": rules}
	if p.Mode != "" {
		sealed["mode"] = p.Mode
	}
	if p.Port > 0 {
		sealed["mixed-port"] = p.Port
	}
	blob, err := json.Marshal(sealed)
	if err != nil || len(blob) > MaxBytes {
		return "", Invalid
	}
	return string(blob), nil
}
