package engine

import (
	"net/netip"
	"slices"
	"strings"

	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/store"
	"lanvia/internal/vpn"
)

type listedRule struct {
	policy.Rule
	Order    int           `json:"order"`
	Index    int           `json:"index,omitempty"`
	Group    string        `json:"group"`
	Covered  int           `json:"covered,omitempty"`
	Inactive bool          `json:"inactive,omitempty"`
	Resource *vpn.Resource `json:"resource,omitempty"`
}

// List a bounded window of the installed order. A disabled row retains its
// editable index but cannot occupy an effective position. Historic grants
// retain stable numbers without authorizing anything on a later session.
func (e *Engine) rulePage(q observe.Query) (any, error) {
	if q.Offset < 0 || q.Offset > 250000 || q.Limit < 1 || q.Limit > 500 || len(q.Search) > 512 ||
		!slices.Contains([]string{"", "local", "company", "gateway", "subscription", "system"}, q.Group) {
		return nil, store.Invalid
	}
	state, link := e.vpn.Snapshot()
	p := e.router.Plan()
	c := e.doc.Policy
	ordinary := c.Mode == "rule"
	search := strings.ToLower(strings.TrimSpace(q.Search))
	names := map[string]string{"DIRECT": "直连", "REJECT": "阻断", "VPN": "企业 vpn", "SELECTED": "当前策略"}
	if search != "" {
		for _, n := range p.Index.Nodes {
			names[n.ID] = n.Name
		}
		for _, g := range p.Index.Groups {
			names[g.ID] = g.Name
		}
		for _, f := range e.doc.Feeds {
			names[f.ID] = f.Name
		}
	}
	rows := make([]listedRule, 0, q.Limit)
	pos, count, conflicts := 0, 0, 0
	visit := func(r policy.Rule, group string, index int, resource *vpn.Resource, inactive bool) {
		order := 0
		if !r.Disabled {
			pos++
			order = pos
		}
		covered := p.Table.CoveredBy(order)
		if group == "system" || !ordinary {
			covered = 0
		}
		if covered > 0 {
			conflicts++
		}
		if q.Group != "" && q.Group != group || q.Level == "warning" && covered == 0 {
			return
		}
		if search != "" {
			hit := false
			for _, s := range []string{r.Kind, r.Value, r.Source, r.Target, names[r.Source], names[r.Target]} {
				if strings.Contains(strings.ToLower(s), search) {
					hit = true
					break
				}
			}
			if !hit {
				return
			}
		}
		count++
		if count <= q.Offset || len(rows) >= q.Limit {
			return
		}
		rows = append(rows, listedRule{Rule: r, Group: group, Order: order, Index: index, Resource: resource, Inactive: inactive, Covered: covered})
	}
	for _, value := range c.Domains {
		visit(policy.Rule{Kind: "DOMAIN-SUFFIX", Value: value, Source: "company", Target: policy.Enterprise}, "company", 0, nil, link == nil)
	}
	for _, value := range c.Networks {
		visit(policy.Rule{Kind: "IP-CIDR", Value: value, Source: "company", Target: policy.Enterprise}, "company", 0, nil, link == nil)
	}
	for i, r := range c.Learned {
		kind := "DOMAIN-SUFFIX"
		if strings.Contains(r.Host, "~") {
			kind = "IP-RANGE"
		} else if _, err := netip.ParseAddr(r.Host); err == nil || strings.Contains(r.Host, "/") {
			kind = "IP-CIDR"
		}
		visit(policy.Rule{Kind: kind, Value: r.Host, Source: "gateway", Target: policy.Enterprise}, "gateway", 0, &c.Learned[i], link == nil || !state.Grants[r])
	}
	system := func(kind, description, target string) {
		visit(policy.Rule{Kind: kind, Value: description, Source: "system", Target: target}, "system", 0, nil, false)
	}
	system("LOOPBACK", "本机回环", policy.Direct)
	catch := 0
	list := func(r policy.Rule, kind string, index int) {
		visit(r, kind, index, nil, !ordinary)
		if ordinary && !r.Disabled && catch == 0 && strings.EqualFold(r.Kind, "MATCH") {
			catch = pos
		}
	}
	for i, r := range c.Local {
		list(r, "local", i+1)
	}
	for _, f := range e.doc.Feeds {
		if f.Enabled {
			for _, r := range f.Parsed.Rules {
				list(r, "subscription", 0)
			}
		}
	}
	fallback := policy.Selected
	if ordinary {
		system("LAN", "未命中的局域网", policy.Direct)
		system("DOMESTIC CN", "未命中的国内目标", policy.Direct)
		if c.Selected == "" {
			fallback = policy.Direct
		}
		system("DEFAULT", "其余目标", fallback)
		if catch != 0 {
			for i := range rows {
				if rows[i].Group == "system" && rows[i].Order > catch {
					rows[i].Covered = catch
					rows[i].Inactive = true
				}
			}
		}
	} else {
		pos = len(c.Domains) + len(c.Networks) + len(c.Learned) + 1
		system("LAN", "局域网", policy.Direct)
		if c.Mode == "direct" {
			fallback = policy.Direct
		}
		system(strings.ToUpper(c.Mode), "其余目标", fallback)
	}
	return event{"rows": rows, "count": count, "conflicts": conflicts, "generation": e.generation, "local": len(c.Local)}, nil
}

func (e *Engine) editRule(c command, d *store.Document) error {
	if c.Generation != e.generation {
		return vpn.Stale
	}
	rows := d.Policy.Local
	idx := slices.IndexFunc(rows, func(r policy.Rule) bool { return r.ID == c.ID })
	if c.ID != "" && idx < 0 {
		return store.Invalid
	}
	if idx < 0 && c.Name != "save" {
		return store.Invalid
	}
	switch c.Name {
	case "delete":
		rows = slices.Delete(rows, idx, idx+1)
	case "toggle":
		rows[idx].Disabled = !c.On
	case "move", "save":
		var r policy.Rule
		if c.Name == "save" {
			if len(c.Rules) != 1 {
				return store.Invalid
			}
			r = c.Rules[0]
			r.ID = c.ID
			if r.ID == "" {
				r.ID = store.ID()
			}
			r.Source = "local"
			if r.Target != policy.Selected && r.Target != policy.Enterprise && len(e.router.Plan().Index.Candidates(r.Target)) == 0 {
				return store.Invalid
			}
		} else {
			r = rows[idx]
		}
		if idx >= 0 {
			rows = slices.Delete(rows, idx, idx+1)
		}
		if c.Position < 1 || c.Position > len(rows)+1 {
			return store.Invalid
		}
		rows = slices.Insert(rows, c.Position-1, r)
	default:
		return store.Invalid
	}
	d.Policy.Local = rows
	return nil
}
