package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/store"
	"lanvia/internal/vpn"
)

// These are previews of group choices. A fallback may use another member at
// connection time. Empty UDP paths mean unavailable, never implicit DIRECT.
type exceptionOption struct {
	ID      string   `json:"id,omitempty"`
	Kind    string   `json:"kind"`
	Reason  string   `json:"reason,omitempty"`
	Feed    string   `json:"feed"`
	Rule    string   `json:"rule"`
	Value   string   `json:"value"`
	Prior   string   `json:"prior"`
	Order   int      `json:"order"`
	Earlier int      `json:"earlier"`
	TCP     []string `json:"tcp,omitempty"`
	UDP     []string `json:"udp,omitempty"`
	NextTCP []string `json:"nextTCP,omitempty"`
	NextUDP []string `json:"nextUDP,omitempty"`
}

func (e *Engine) option(row listedRule) exceptionOption {
	p := e.router.Plan()
	h := row.Hit
	o := exceptionOption{Order: row.Order, Earlier: h.Order, Feed: row.Source, Rule: row.Kind, Value: row.Value,
		Prior: h.Rule, TCP: h.Path, NextTCP: h.Requested}
	before, after := p.Index.Candidates(h.Target), p.Index.Candidates(row.Target)
	_, o.UDP = p.Index.Inspect(h.Target, "udp")
	_, o.NextUDP = p.Index.Inspect(row.Target, "udp")
	switch {
	case row.Group != "subscription" || row.Source != h.Source:
		o.Reason = "different_source"
	case slices.Contains(before, policy.Block) || slices.Contains(after, policy.Block):
		o.Reason = "blocked"
	default:
		x := p.Table.ExceptionFor(row.Order)
		o.Kind = x.Category()
		if o.Kind == "" || h.Host == "" {
			o.Reason = "unsupported"
			break
		}
		// Keep the reviewed scope identical to the saved exception. The
		// original spelling (case, wildcard, IDN) remains in the feed.
		o.Value = x.Value
		// Use an opaque identity for the exact choices the user reviewed.
		// A health update, DNS scope or VPN session can change the result
		// without incrementing the saved configuration's generation.
		o.ID = strconv.Itoa(o.Order) + "-" + exceptionDigest(o)
	}
	return o
}

func (e *Engine) previewExceptions(c command) (event, error) {
	q := c.Query
	if q.Limit < 1 || q.Limit > 100 || q.Offset < 0 || q.Offset > 250000 {
		return nil, store.Invalid
	}
	rows := make([]exceptionOption, 0, q.Limit)
	count := 0
	p := e.router.Plan()
	switch c.Name {
	case "active":
		list := e.doc.Policy.Exceptions
		count = len(list)
		for _, x := range list[min(q.Offset, count):min(count, q.Offset+q.Limit)] {
			order := p.Table.BoundOrder(x.ID)
			o := exceptionOption{ID: x.ID, Kind: "active", Feed: x.Feed, Order: order, Earlier: p.Table.CoveredBy(order),
				Rule: x.Kind, Value: x.Value, Prior: x.PriorKind + " " + x.PriorValue}
			if order == 0 {
				o.Reason = "inactive"
			}
			_, o.TCP = p.Index.Inspect(x.Target, "tcp")
			_, o.UDP = p.Index.Inspect(x.Target, "udp")
			_, o.NextTCP = p.Index.Inspect(x.PriorTarget, "tcp")
			_, o.NextUDP = p.Index.Inspect(x.PriorTarget, "udp")
			rows = append(rows, o)
		}
	case "":
		q.Level = "warning"
		result, err := e.listRules(q, nil)
		if err != nil {
			return nil, err
		}
		count = result["count"].(int)
		for _, row := range result["rows"].([]listedRule) {
			rows = append(rows, e.option(row))
		}
	default:
		return nil, store.Invalid
	}
	return event{"generation": e.generation, "rows": rows, "count": count}, nil
}

func exceptionDigest(v any) string {
	data, _ := json.Marshal(v)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Compute the proposed document on a clone, then run the real matcher on
// both versions. Never install the trial table, resolve a host or dial a node.
func (e *Engine) reviewChanges(c command, d *store.Document) (event, error) {
	if c.Generation != e.generation {
		return nil, vpn.Stale
	}
	if len(c.IDs) == 0 || len(c.IDs) > 512 {
		return nil, store.Invalid
	}
	op := c.Op
	if op == "reviewExceptionChanges" {
		op = c.Name
	}
	if op != "applyExceptions" && op != "removeExceptions" {
		return nil, store.Invalid
	}
	requested := make(map[string]bool, len(c.IDs))
	orders := map[int]bool{}
	for _, id := range c.IDs {
		if id == "" || len(id) > 96 || requested[id] {
			return nil, store.Invalid
		}
		requested[id] = true
		if op == "applyExceptions" {
			n, _, _ := strings.Cut(id, "-")
			order, err := strconv.Atoi(n)
			if err != nil || order < 1 || orders[order] {
				return nil, store.Invalid
			}
			orders[order] = true
		}
	}
	p := e.router.Plan()
	rows := make([]exceptionOption, 0, len(requested))
	if op == "removeExceptions" {
		d.Policy.Exceptions = slices.DeleteFunc(d.Policy.Exceptions, func(x policy.Exception) bool {
			if !requested[x.ID] {
				return false
			}
			order := p.Table.BoundOrder(x.ID)
			o := exceptionOption{ID: x.ID, Kind: "active", Feed: x.Feed, Order: order, Earlier: p.Table.CoveredBy(order),
				Rule: x.Kind, Value: x.Value, Prior: x.PriorKind + " " + x.PriorValue}
			if order == 0 {
				o.Reason = "inactive"
			}
			rows = append(rows, o)
			return true
		})
	} else {
		if len(d.Policy.Exceptions)+len(requested) > policy.MaxExceptions {
			return nil, store.Invalid
		}
		// Reconstruct only selected candidates from current conflicts.
		// The caller cannot supply arbitrary policy text or destinations.
		_, err := e.listRules(observe.Query{Level: "warning", Limit: 1}, func(row listedRule) {
			if !orders[row.Order] {
				return
			}
			o := e.option(row)
			if !requested[o.ID] {
				return
			}
			x := p.Table.ExceptionFor(row.Order)
			x.ID = store.ID()
			d.Policy.Exceptions = append(d.Policy.Exceptions, x)
			rows = append(rows, o)
		})
		if err != nil {
			return nil, err
		}
	}
	if len(rows) != len(requested) {
		return nil, vpn.Stale
	}
	trial := *d
	trial.Policy.Gateway = e.gateway.Resources
	t, index, _, err := trial.Compile(e.health)
	if err != nil {
		return nil, err
	}
	t = t.WithLocalDNS(e.localDNS)
	state, link := e.vpn.Snapshot()
	for i := range rows {
		o := &rows[i]
		if o.Reason == "inactive" {
			continue
		}
		// The listed rule is a scope, not necessarily a hostname. Review
		// supplies the same concrete example as the rules page, even for
		// one-label suffixes whose bare name is local to the LAN.
		_, _, host := p.Table.Review(o.Order, link != nil, state.Grants)
		if host == "" {
			return nil, vpn.Stale
		}
		for _, network := range []string{"tcp", "udp"} {
			dest := policy.Destination{Host: host, Network: network, Port: 443}
			old := p.Table.MatchSession(dest, link != nil, state.Grants)
			next := t.MatchSession(dest, link != nil, state.Grants)
			_, from := p.Index.Inspect(old.Target, network)
			_, to := index.Inspect(next.Target, network)
			if network == "tcp" {
				if op == "applyExceptions" && (old.Order != o.Earlier || next.Source != "local" || next.Order != o.Order ||
					next.NeedsIP || t.ExceptionID(next.Order) == "" || !slices.Equal(o.TCP, from) || !slices.Equal(o.NextTCP, to)) {
					return nil, vpn.Stale
				}
				o.TCP, o.NextTCP = from, to
			} else {
				o.UDP, o.NextUDP = from, to
			}
			if old.NeedsIP || next.NeedsIP {
				o.Reason = "pending_ip"
			}
		}
	}
	digest := exceptionDigest(rows)
	if c.Op != "reviewExceptionChanges" && (!c.On || c.Digest != digest) {
		return nil, vpn.Stale
	}
	return event{"generation": e.generation, "rows": rows, "digest": digest}, nil
}
