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
