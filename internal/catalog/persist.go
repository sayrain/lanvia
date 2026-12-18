package catalog

import (
	"encoding/json"
	"strings"

	"lanvia/internal/policy"
)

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
		if n.TLS {
			row["tls"] = true
		}
		if n.SNI != "" {
			row["sni"] = n.SNI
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
	blob, err := json.Marshal(map[string]any{"proxies": nodes, "proxy-groups": groups, "rules": rules})
	if err != nil || len(blob) > MaxBytes {
		return "", Invalid
	}
	return string(blob), nil
}
