package policy

import "strings"

// An exception is a local choice between two existing rules of one feed.
// No ordinal is persisted: updates can move rules, remove them or change a
// target. A changed pair must never turn into an unconditional local rule.
type Exception struct {
	ID          string `json:"id"`
	Feed        string `json:"feed"`
	Kind        string `json:"kind"`
	Value       string `json:"value"`
	Target      string `json:"target"`
	PriorKind   string `json:"priorKind"`
	PriorValue  string `json:"priorValue"`
	PriorTarget string `json:"priorTarget"`
}

const MaxExceptions = 2048

func (x Exception) Category() string {
	if x.Kind != "DOMAIN" && x.Kind != "DOMAIN-SUFFIX" || x.Feed == "" || x.Feed == "local" || x.Target == x.PriorTarget {
		return ""
	}
	for _, target := range []string{x.Target, x.PriorTarget} {
		if target == "" || target == Enterprise || target == Block || target == Selected || len(target) > 256 {
			return ""
		}
	}
	switch {
	case x.Kind == x.PriorKind && x.Value == x.PriorValue:
		return "manual"
	case x.PriorKind == "DOMAIN-SUFFIX" && suffix(x.Value, x.PriorValue):
		return "specific"
	case x.PriorKind == "DOMAIN-KEYWORD" && x.PriorValue != "" && strings.Contains(x.Value, x.PriorValue):
		return "specific"
	}
	return ""
}

func (t *Table) ExceptionFor(order int) Exception {
	earlier := t.CoveredBy(order)
	if earlier == 0 || t.scene != Follow {
		return Exception{}
	}
	now, ok := t.ordinaryAt(order)
	prior, valid := t.ordinaryAt(earlier)
	if !ok || !valid || now.rule.Source != prior.rule.Source {
		return Exception{}
	}
	return Exception{Feed: now.rule.Source, Kind: now.rule.Kind, Value: now.rule.Value, Target: now.rule.Target,
		PriorKind: prior.rule.Kind, PriorValue: prior.rule.Value, PriorTarget: prior.rule.Target}
}

type boundExceptions struct {
	// First select the normally winning rule. Only then refine its domain.
	byWinner map[int]map[string]int
	byID     map[string]int
	byOrder  map[int]string
}

func (t *Table) bindExceptions(saved []Exception) error {
	if len(saved) == 0 {
		return nil
	}
	if len(saved) > MaxExceptions {
		return BadRule
	}
	wanted := make(map[Exception]string, len(saved))
	seen := map[[3]string]bool{}
	for _, x := range saved {
		key := [3]string{x.Feed, x.Kind, x.Value}
		if x.ID == "" || x.Category() == "" || len(x.PriorValue) > 512 || seen[key] {
			return BadRule
		}
		host, err := Name(x.Value)
		if err != nil || host != x.Value {
			return BadRule
		}
		seen[key] = true
		id := x.ID
		x.ID = ""
		wanted[x] = id
	}
	if t.scene != Follow || t.mode != "rule" {
		return nil
	}
	b := boundExceptions{byWinner: map[int]map[string]int{}, byID: map[string]int{}, byOrder: map[int]string{}}
	// Iterate in installation order so repeated copies of a choice bind once.
	for i := t.localCount; i < len(t.rules) && len(wanted) > 0; i++ {
		order := len(t.protected) + 3 + i
		prev := t.shadow[order]
		if prev == 0 {
			continue
		}
		x := t.ExceptionFor(order)
		id, ok := wanted[x]
		if !ok {
			continue
		}
		delete(wanted, x)
		if b.byWinner[prev] == nil {
			b.byWinner[prev] = map[string]int{}
		}
		key := x.Value
		if x.Kind == "DOMAIN" {
			key = "=" + key
		}
		b.byWinner[prev][key] = order
		b.byID[id] = order
		b.byOrder[order] = id
	}
	t.exceptions = b
	return nil
}

func (t *Table) BoundOrder(id string) int     { return t.exceptions.byID[id] }
func (t *Table) ExceptionID(order int) string { return t.exceptions.byOrder[order] }

func (t *Table) applyException(winner Decision, host string) Decision {
	m := t.exceptions.byWinner[winner.Order]
	if m == nil || host == "" {
		return winner
	}
	order := m["="+host]
	for order == 0 && host != "" {
		order = m[host]
		_, host, _ = strings.Cut(host, ".")
	}
	if order == 0 {
		return winner
	}
	entry, ok := t.ordinaryAt(order)
	if !ok {
		return winner
	}
	out := entry.action(order)
	out.Source = "local"
	return out
}
