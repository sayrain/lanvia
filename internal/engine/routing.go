package engine

import (
	"net/netip"
	"slices"
	"time"

	"lanvia/internal/catalog"
	"lanvia/internal/policy"
	"lanvia/internal/store"
)

type rulePreview struct {
	routing    catalog.Routing
	token      string
	until      time.Time
	generation uint64
}

func (e *Engine) previewRouting(text string) (any, error) {
	e.pendingRules = nil
	data, err := catalog.ParseRouting(text)
	if err != nil {
		return nil, err
	}
	e.pendingRules = &rulePreview{data, store.ID(), time.Now().Add(5 * time.Minute), e.generation}
	return event{"token": e.pendingRules.token, "count": len(data.Rules), "skipped": data.Skipped, "issues": data.Issues, "exits": data.Exits, "defaults": data.Defaults, "hasMatch": slices.ContainsFunc(data.Rules, func(r policy.Rule) bool { return r.Kind == "MATCH" })}, nil
}
func (e *Engine) mapRules(c command, d *store.Document) error {
	p := e.pendingRules
	if p == nil || p.token != c.ID || time.Now().After(p.until) || p.generation != e.generation {
		return catalog.Expired
	}
	for _, exit := range p.routing.Exits {
		target := c.Mapping[exit]
		if target != policy.Selected && target != policy.Block && target != policy.Direct && target != policy.Enterprise && len(e.router.Plan().Index.Candidates(target)) == 0 {
			return store.Invalid
		}
	}
	if c.On {
		d.Policy.Local = nil
	}
	for _, r := range p.routing.Rules {
		if r.Target != policy.Block && r.Target != policy.Direct {
			r.Target = c.Mapping[r.Target]
		}
		r.ID = store.ID()
		d.Policy.Local = append(d.Policy.Local, r)
	}
	return nil
}
func (e *Engine) inspectMatch(d policy.Destination) event {
	return e.inspectDecision(e.router.Decide(d), d)
}

func (e *Engine) inspectDecision(result policy.Decision, d policy.Destination) event {
	plan := e.router.Plan()
	candidates, path := plan.Index.Inspect(result.Target, d.Network)
	if len(candidates) > 0 {
		switch candidates[0] {
		case policy.Direct:
			result.DNS = "system"
			if len(plan.Table.LANResolvers(d.Host)) > 0 {
				result.DNS = "lan"
			}
		case policy.Block:
			result.DNS = "blocked"
		case policy.Enterprise:
			result.DNS = "enterprise"
		}
	}
	return event{"source": result.Source, "rule": result.Rule, "order": result.Order, "protected": result.Protected,
		"target": result.Target, "dns": result.DNS, "needsIP": result.NeedsIP, "candidates": candidates, "path": path}
}

const internationalExample = "www.google.com"

// Examples are computed against the installed table without opening a
// socket. The UI labels them as previews, including pending IP lookups.
func (e *Engine) projections() []event {
	rows := make([]event, 0, 4)
	add := func(example, host string, ip netip.Addr) {
		d := policy.Destination{Host: host, IP: ip, Network: "tcp", Port: 443}
		row := e.inspectMatch(d)
		row["example"] = example
		row["destination"] = d
		rows = append(rows, row)
	}
	add("international", internationalExample, netip.Addr{})
	add("domestic", "www.baidu.com", netip.Addr{})
	ip, host := e.router.Plan().Table.LANExamples()
	if ip.IsValid() {
		add("lan", "", ip)
	} else if host != "" {
		add("lan", host, netip.Addr{})
	} else {
		rows = append(rows, event{"example": "lan"})
	}
	lan := rows[len(rows)-1]
	if ip.IsValid() && host != "" {
		name := policy.Destination{Host: host, Network: "tcp", Port: 443}
		byName := e.inspectMatch(name)
		byName["destination"] = name
		lan["byName"] = byName
	}
	lan["localDNS"] = e.localDNS
	// Represent only a user-configured example. A gateway resource can be
	// conditional on port/protocol, and a disconnected VPN has no active grants.
	if domains := e.doc.Policy.Domains; len(domains) > 0 {
		add("company", domains[0], netip.Addr{})
	} else if networks := e.doc.Policy.Networks; len(networks) > 0 {
		if scope, err := netip.ParsePrefix(networks[0]); err == nil {
			ip := scope.Masked().Addr()
			if scope.Contains(ip.Next()) {
				ip = ip.Next()
			}
			add("company", "", ip)
		}
	}
	return rows
}
