package engine

import (
	"lanvia/internal/catalog"
	"slices"
)

// A feed is allowed to rotate endpoints. A named selection must not silently
// disappear, turn into a different kind of target or lose an explicit member.
// Count affected targets without persisting or disclosing names.
func (e *Engine) affected(next catalog.Feed) int {
	i := e.doc.Feed(next.ID)
	if i < 0 {
		return 0
	}
	old := e.doc.Feeds[i].Parsed
	available := make(map[string]string)
	groups := make(map[string]catalog.Group)
	for _, node := range next.Parsed.Nodes {
		available[node.ID] = "node"
	}
	for _, g := range next.Parsed.Groups {
		if len(g.Members) > 0 {
			available[g.ID] = g.Kind
			groups[g.ID] = g
		}
	}
	referenced := map[string]bool{e.doc.Policy.Selected: true}
	for _, r := range e.doc.Policy.Local {
		referenced[r.Target] = true
	}
	count := 0
	for _, node := range old.Nodes {
		if referenced[node.ID] && available[node.ID] != "node" {
			count++
		}
	}
	for _, g := range old.Groups {
		choice := e.doc.Choices[g.ID]
		explicit := choice != "" && g.Kind == "select" && slices.Contains(g.Members, choice)
		if len(g.Members) > 0 && (explicit || referenced[g.ID]) &&
			(available[g.ID] != g.Kind || explicit && !slices.Contains(groups[g.ID].Members, choice)) {
			count++
		}
	}
	return count
}

// A stable selection ID identifies a label, not the server whose certificate
// check the user waived. Keep exceptions scoped to the original TLS endpoint.
func (e *Engine) tlsDowngraded(next catalog.Feed) int {
	i := e.doc.Feed(next.ID)
	if i < 0 {
		return 0
	}
	cur := e.doc.Feeds[i]
	if cur.StrictTLS {
		return 0
	}
	type scope struct {
		id, kind, server, name string
		port                   uint16
		ws, grpc               bool
	}
	endpoint := func(n catalog.Node) scope {
		return scope{n.ID, n.Kind, n.Server, n.TLSServerName(), n.Port, n.WS, n.GRPC}
	}
	accepted := make(map[scope]bool, cur.RequestedSkip)
	for _, n := range cur.Parsed.Nodes {
		if n.Insecure {
			accepted[endpoint(n)] = true
		}
	}
	count := 0
	for _, n := range next.Parsed.Nodes {
		if n.Insecure && !accepted[endpoint(n)] {
			count++
		}
	}
	return count
}
