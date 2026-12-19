package engine

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"lanvia/internal/observe"
	"lanvia/internal/policy"
)

func TestRuleConflictsFollowInstalledExits(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	e.network.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("rule review performed a DNS lookup")
		return nil, nil
	}
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	run := func(c command) event {
		t.Helper()
		v, err := e.handle(c)
		if err != nil {
			t.Fatal(c.Op, err)
		}
		out, _ := v.(event)
		return out
	}
	const source = `proxies:
  - {name: SG, type: socks5, server: 127.0.0.1, port: 4021}
  - {name: JP, type: socks5, server: 127.0.0.1, port: 4022}
proxy-groups:
  - {name: Pick, type: select, proxies: [SG, JP]}
  - {name: Other, type: select, proxies: [Pick, DIRECT]}
rules:
  - DOMAIN,ai.google.dev,Pick
  - DOMAIN,ai.google.dev,Pick
  - DOMAIN-KEYWORD,google,Pick
  - DOMAIN-SUFFIX,google.com,Pick
  - DOMAIN,dl.google.com,Other
  - DOMAIN,dl.google.com,Other
  - DOMAIN-SUFFIX,google.test,DIRECT
  - DOMAIN-SUFFIX,lan.test,Pick
  - DOMAIN,printer.lan.test,DIRECT
  - MATCH,Other
  - DOMAIN,ai.google.dev,Pick
  - DOMAIN,extra.test,REJECT
`
	data := run(command{Op: "previewFile", Name: "fixture", Text: source})
	run(command{Op: "applyPreview", ID: data["token"].(string)})
	run(command{Op: "localDNS", LocalDNS: policy.LocalDNS{Search: []string{"lan.test"}}})
	parsed := e.doc.Feeds[0].Parsed
	before := slices.Clone(parsed.Rules)
	if len(before) != 12 {
		t.Fatal("unexpected rule count", len(before))
	}
	pick, other := parsed.Groups[0].ID, parsed.Groups[1].ID
	first, second := parsed.Nodes[0].ID, parsed.Nodes[1].ID
	page := func(q observe.Query, expected int) []listedRule {
		t.Helper()
		if q.Limit == 0 {
			q.Limit = 80
		}
		v := run(command{Op: "rulePage", Query: q})
		if v["conflicts"] != expected || q.Level == "warning" && v["count"] != expected {
			t.Fatalf("query %+v conflicts %v, count %v, want %d", q, v["conflicts"], v["count"], expected)
		}
		return v["rows"].([]listedRule)
	}
	all := page(observe.Query{}, 2)
	duplicate, nested, lan := all[3], all[6], all[10]
	if duplicate.Conflict || duplicate.Hit.Order != 3 || duplicate.Hit.Rule != "DOMAIN ai.google.dev" ||
		nested.Conflict || !slices.Equal(nested.Hit.Requested, []string{other, pick, first}) || !slices.Equal(nested.Hit.Path, []string{pick, first}) ||
		lan.Conflict || lan.Hit.Rule != "LAN" || lan.Hit.Target != policy.Direct {
		t.Fatal("same group, nested groups, and LAN should stay neutral", duplicate, nested, lan)
	}
	warnings := observe.Query{Level: "warning"}
	rows := page(warnings, 2)
	if rows[0].Order != 9 || rows[1].Order != 14 {
		t.Fatal("only a keyword and a catch-all change exits", rows)
	}
	run(command{Op: "choose", ID: other, Selected: policy.Direct})
	run(command{Op: "choose", ID: pick, Selected: second})
	rows = page(warnings, 3)
	if rows[0].Order != 7 || rows[0].Covered != 5 || rows[1].Order != 9 || rows[2].Order != 14 {
		t.Fatal("a repeated losing rule was counted twice or first match was wrong", rows)
	}
	hit := rows[0].Hit
	if !rows[0].Conflict || hit.Rule != "DOMAIN-KEYWORD google" || hit.Source != e.doc.Feeds[0].ID ||
		!slices.Equal(hit.Path, []string{pick, second}) || !slices.Equal(hit.Requested, []string{other, policy.Direct}) ||
		e.router.Decide(policy.Destination{Host: hit.Host, Network: "tcp", Port: 443}) != hit.Decision {
		t.Fatal("wrong winner or exit", hit)
	}
	page(observe.Query{Group: "local"}, 0)
	page(observe.Query{Search: "dl.google.com", Level: "warning"}, 1)
	page(observe.Query{Search: "#7", Level: "warning"}, 1)
	page(observe.Query{Search: "#8", Level: "warning"}, 0)
	if p := page(observe.Query{Limit: 1, Offset: 1, Level: "warning"}, 3); len(p) != 1 || p[0].Order != 9 {
		t.Fatal("warning pagination", p)
	}
	run(command{Op: "mode", Mode: "direct"})
	page(warnings, 0)
	run(command{Op: "mode", Mode: "rule"})
	run(command{Op: "choose", ID: other, Selected: pick})
	page(warnings, 2)
	if !slices.Equal(before, e.doc.Feeds[0].Parsed.Rules) {
		t.Fatal("inspection changed subscription rules")
	}
}

func TestRuleReviewRespectsRuntimeScopeAndResolution(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	for _, c := range []command{
		{Op: "company", Domains: []string{"office.test"}},
		{Op: "localRules", Rules: []policy.Rule{
			{Kind: "DOMAIN-SUFFIX", Value: "office.test", Target: policy.Block, Disabled: true},
			{Kind: "DOMAIN-SUFFIX", Value: "office.test", Target: policy.Direct},
			{Kind: "DOMAIN", Value: "docs.office.test", Target: policy.Block},
			{Kind: "IP-CIDR", Value: "203.0.113.0/24", Target: policy.Direct},
			{Kind: "DOMAIN-SUFFIX", Value: "public.test", Target: policy.Block},
			{Kind: "DOMAIN", Value: "docs.public.test", Target: policy.Direct},
			{Kind: "IP-CIDR6", Value: "2001:db8::/32", Target: policy.Direct},
			{Kind: "IP-CIDR6", Value: "2001:db8:1::/48", Target: policy.Block},
		}},
	} {
		if _, err := e.handle(c); err != nil {
			t.Fatal(c.Op, err)
		}
	}
	check := func(n int) []listedRule {
		t.Helper()
		data, err := e.rulePage(observe.Query{Group: "local", Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		page := data.(event)
		if page["conflicts"] != n {
			t.Fatalf("got %v conflicts, expected %d", page["conflicts"], n)
		}
		return page["rows"].([]listedRule)
	}
	rows := check(2)
	if rows[0].Order != 0 || rows[0].Hit != nil || rows[1].Hit.Order != 3 ||
		!rows[2].Conflict || rows[2].Hit.Order != 3 || rows[5].Conflict || !rows[5].Hit.NeedsIP ||
		!rows[7].Conflict || rows[7].Hit.Order != rows[6].Order {
		t.Fatal("disabled, pending and IPv6 conditions", rows)
	}
	setupRouteVPN(e, nil)
	startRouteVPN(t, e, "connected")
	rows = check(1)
	if rows[2].Conflict || rows[2].Hit.Source != "company" || rows[2].Hit.Order != 1 || !slices.Equal(rows[2].Hit.Path, []string{policy.Enterprise}) {
		t.Fatal("connected company must not be a rule conflict", rows[2])
	}
}
