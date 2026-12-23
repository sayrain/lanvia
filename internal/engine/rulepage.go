package engine

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/store"
	"lanvia/internal/vpn"
)

type listedRule struct {
	policy.Rule
	Order     int           `json:"order"`
	Index     int           `json:"index,omitempty"`
	Group     string        `json:"group"`
	Covered   int           `json:"covered,omitempty"`
	Conflict  bool          `json:"conflict,omitempty"`
	Exception string        `json:"exception,omitempty"`
	Hit       *ruleHit      `json:"hit,omitempty"`
	Inactive  bool          `json:"inactive,omitempty"`
	Resource  *vpn.Resource `json:"resource,omitempty"`
}

// Keep both routes: editing or inspecting the configured target must never
// silently redirect to the winning group. Only live connections know the
// successful member of a fallback group.
type ruleHit struct {
	policy.Decision
	Host      string   `json:"host,omitempty"`
	Path      []string `json:"path,omitempty"`
	Requested []string `json:"requested,omitempty"`
	Automatic bool     `json:"automatic,omitempty"`
}

type ruleExit struct {
	path     []string
	multiple bool
}

func (v ruleExit) leaf() string {
	if len(v.path) == 0 {
		return ""
	}
	return v.path[len(v.path)-1]
}

// List a bounded window of the installed order. A disabled row retains its
// editable index but cannot occupy an effective position. Gateway rows
// have exactly the lifetime and order of the authenticated session.
func (e *Engine) rulePage(q observe.Query) (any, error) {
	return e.listRules(q, nil)
}

func (e *Engine) listRules(q observe.Query, onConflict func(listedRule)) (event, error) {
	if q.Offset < 0 || q.Offset > 250000 || q.Limit < 1 || q.Limit > 500 || len(q.Search) > 512 ||
		!slices.Contains([]string{"", "local", "company", "gateway", "subscription", "system"}, q.Group) {
		return nil, store.Invalid
	}
	state, link := e.vpn.Snapshot()
	p := e.router.Plan()
	c := e.doc.Policy
	ordinary := c.Mode == "rule"
	search := strings.ToLower(strings.TrimSpace(q.Search))
	number, _ := strconv.Atoi(strings.TrimPrefix(search, "#"))
	byNumber := strings.HasPrefix(search, "#") && number > 0
	names := map[string]string{"DIRECT": "直连", "REJECT": "阻断", "VPN": "企业 vpn", "SELECTED": "当前策略"}
	if search != "" && !byNumber {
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
	exits := map[string]ruleExit{}
	exit := func(target string) ruleExit {
		if v, ok := exits[target]; ok {
			return v
		}
		candidates, path := p.Index.Inspect(target, "tcp")
		v := ruleExit{path, len(candidates) > 1}
		exits[target] = v
		return v
	}
	// Repeated copies of the same losing instruction are a single difference.
	type difference struct {
		condition, leaf string
		noResolve       bool
	}
	seen := map[difference]bool{}
	review := func(row *listedRule) {
		requested, winner, host := p.Table.Review(row.Order, link != nil, state.Grants)
		if winner.Rule == "" {
			return
		}
		want, got := exit(requested.Target), exit(winner.Target)
		row.Hit = &ruleHit{Decision: winner, Host: host, Path: got.path, Requested: want.path, Automatic: got.multiple}
		if winner.Source == "local" && winner.Order == row.Order {
			row.Exception = p.Table.ExceptionID(row.Order)
		}
		// A LAN/VPN override, a partial overlap on the example, an
		// unresolved address or an unavailable exit proves no conflict.
		if row.Covered == 0 || winner.Order != row.Covered || winner.NeedsIP ||
			want.leaf() == "" || got.leaf() == "" || want.leaf() == got.leaf() {
			return
		}
		key := difference{requested.Rule, want.leaf(), row.NoResolve}
		if !seen[key] {
			seen[key] = true
			row.Conflict = true
		}
	}
	rows := make([]listedRule, 0, q.Limit)
	pos, count, conflicts := 0, 0, 0
	visit := func(r policy.Rule, group string, index int, resource *vpn.Resource, inactive bool) {
		order := 0
		if !r.Disabled && (ordinary || group != "local" && group != "subscription") {
			pos++
			order = pos
		}
		row := listedRule{Rule: r, Group: group, Order: order, Index: index, Resource: resource, Inactive: inactive}
		active := order > 0 && ordinary && (group == "local" || group == "subscription")
		if active {
			row.Covered = p.Table.CoveredBy(order)
			// Deduplicate across the table before filtering, so searching
			// for a repeated row cannot change its status.
			if row.Covered > 0 {
				review(&row)
			}
		}
		if q.Group != "" && q.Group != group || byNumber && order != number {
			return
		}
		if search != "" && !byNumber {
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
		if row.Conflict {
			if onConflict != nil {
				onConflict(row)
			}
			conflicts++
		} else if q.Level == "warning" {
			return
		}
		count++
		if count > q.Offset && len(rows) < q.Limit {
			if active && row.Covered == 0 {
				// Non-overlapping examples are only needed on the visible page.
				review(&row)
			}
			rows = append(rows, row)
		}
	}
	for _, value := range c.Domains {
		visit(policy.Rule{Kind: "DOMAIN-SUFFIX", Value: value, Source: "company", Target: policy.Enterprise}, "company", 0, nil, link == nil)
	}
	for _, value := range c.Networks {
		visit(policy.Rule{Kind: "IP-CIDR", Value: value, Source: "company", Target: policy.Enterprise}, "company", 0, nil, link == nil)
	}
	for i, r := range state.Resources {
		kind := "DOMAIN-SUFFIX"
		if strings.Contains(r.Host, "~") {
			kind = "IP-RANGE"
		} else if _, err := netip.ParseAddr(r.Host); err == nil || strings.Contains(r.Host, "/") {
			kind = "IP-CIDR"
		}
		visit(policy.Rule{Kind: kind, Value: r.Host, Source: "gateway", Target: policy.Enterprise}, "gateway", 0, &state.Resources[i], false)
	}
	// VPN 准入交接期内 e.gateway.Resources 已编入 p.Table，但尚未随 connected 状态发布给前端。
	// 推进内部位置计数以对齐 CoveredBy/Review/ExceptionFor 的表内序号，同时不提前暴露未生效的 gateway 行。
	if len(state.Resources) == 0 && len(e.gateway.Resources) > 0 {
		pos += len(e.gateway.Resources)
	}
	system := func(kind, description, target string) {
		visit(policy.Rule{Kind: kind, Value: description, Source: "system", Target: target}, "system", 0, nil, false)
	}
	system("LOOPBACK", "本机回环", policy.Direct)
	catch := 0
	lan := func() {
		cfg := c.LAN
		if cfg == nil {
			cfg = policy.DefaultLAN()
		}
		visit(policy.Rule{Kind: "LAN", Value: "局域网范围", Source: "system", Target: cfg.Target}, "system", 0, nil, !cfg.Enabled)
	}
	list := func(r policy.Rule, kind string, index int) {
		visit(r, kind, index, nil, !ordinary)
		if ordinary && !r.Disabled && catch == 0 && strings.EqualFold(r.Kind, "MATCH") {
			catch = pos
		}
	}
	for i, r := range c.Local {
		list(r, "local", i+1)
	}
	if ordinary {
		lan()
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
		lan()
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
