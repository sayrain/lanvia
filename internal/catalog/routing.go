package catalog

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
	"lanvia/internal/policy"
)

// A routing-only preview contains no node definitions, URLs or controller data.
// Only names referenced by rules need an explicit destination mapping.
type Routing struct {
	Rules    []policy.Rule
	Exits    []string
	Defaults map[string]string
	Issues   []string
	Skipped  int
}

func rawRule(value string) (policy.Rule, bool) {
	var r policy.Rule
	parts := strings.Split(value, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	if len(parts) == 4 && parts[3] == "no-resolve" {
		r.NoResolve = true
		parts = parts[:3]
	}
	if len(parts) == 2 && strings.EqualFold(parts[0], "MATCH") {
		parts = []string{"MATCH", "", parts[1]}
	}
	if len(parts) != 3 || !validLabel(parts[2]) || strings.Contains(parts[2], "://") {
		return r, false
	}
	r.Kind = strings.ToUpper(parts[0])
	r.Value = parts[1]
	r.Target = parts[2]
	if r.NoResolve && !slices.Contains([]string{"GEOIP", "IP-CIDR", "IP-CIDR6", "IP", "IP-RANGE"}, r.Kind) {
		return r, false
	}
	return r, policy.Validate(r) == nil
}

func ParseRouting(text string) (Routing, error) {
	out := Routing{Defaults: make(map[string]string)}
	if len(text) > MaxBytes {
		return out, Invalid
	}
	var doc, extra yaml.Node
	decoder := yaml.NewDecoder(strings.NewReader(text))
	if decoder.Decode(&doc) != nil || decoder.Decode(&extra) != io.EOF || len(doc.Content) != 1 {
		return out, Invalid
	}
	limit := 250000
	if !bounded(&doc, 0, &limit) {
		return out, Unsafe
	}
	root := doc.Content[0]
	rules := list(root, "rules")
	if len(rules) == 0 || len(rules) > 100000 {
		return out, Invalid
	}
	first := map[string]string{}
	for _, g := range list(root, "proxy-groups") {
		if members := list(g, "proxies"); value(g, "type") == "select" && len(members) > 0 {
			first[value(g, "name")] = members[0].Value
		}
	}
	for i, line := range rules {
		r, ok := rawRule(line.Value)
		if !ok || line.Kind != yaml.ScalarNode {
			out.Skipped++
			if len(out.Issues) < 32 {
				out.Issues = append(out.Issues, fmt.Sprintf("第 %d 条规则暂不支持", i+1))
			}
			continue
		}
		switch r.Target {
		case "REJECT-DROP":
			r.Target = policy.Block
		case "DIRECT", "REJECT":
		default:
			if _, seen := out.Defaults[r.Target]; !seen {
				if len(out.Exits) >= 128 {
					return Routing{}, Unsafe
				}
				out.Exits = append(out.Exits, r.Target)
				out.Defaults[r.Target] = policy.Selected
				if first[r.Target] == policy.Direct || first[r.Target] == policy.Block {
					out.Defaults[r.Target] = first[r.Target]
				}
			}
		}
		r.ID = "import-" + strconv.Itoa(i)
		r.Source = "local"
		out.Rules = append(out.Rules, r)
	}
	if len(out.Rules) == 0 {
		return out, Invalid
	}
	return out, nil
}
