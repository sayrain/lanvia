package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/store"
	"lanvia/internal/vpn"
)

const exceptionFeed = "proxies:\n" +
	"- {name: SG, type: socks5, server: 127.0.0.1, port: 4001, udp: true}\n" +
	"- {name: NoUDP, type: http, server: 127.0.0.1, port: 4002}\n" +
	"proxy-groups:\n- {name: Pick, type: select, proxies: [SG, NoUDP]}\n" +
	"rules:\n" +
	"- DOMAIN-SUFFIX,go.jp,DIRECT\n" +
	"- DOMAIN-SUFFIX,jma.go.jp,Pick\n" +
	"- DOMAIN-SUFFIX,npa.go.jp,Pick\n" +
	"- DOMAIN-KEYWORD,google,Pick\n" +
	"- DOMAIN,dl.google.com,DIRECT\n" +
	"- DOMAIN,dl.google.com,DIRECT\n" +
	"- DOMAIN-SUFFIX,hiwifi.com,Pick\n" +
	"- DOMAIN-SUFFIX,hiwifi.com,DIRECT\n" +
	"- DOMAIN-SUFFIX,blocked.test,REJECT\n" +
	"- DOMAIN,www.blocked.test,DIRECT\n" +
	"- MATCH,DIRECT\n"

func TestLocalConflictReview(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	e.network.Lookup = func(context.Context, string) ([]netip.Addr, error) { t.Fatal("unexpected DNS"); return nil, nil }
	run := func(c command) any {
		t.Helper()
		data, err := e.handle(c)
		if err != nil {
			t.Fatal(c.Op, err)
		}
		return data
	}
	p := run(command{Op: "previewFile", Name: "sample", Text: exceptionFeed}).(event)
	run(command{Op: "applyPreview", ID: p["token"].(string)})
	f := e.doc.Feeds[0]
	before := slices.Clone(f.Parsed.Rules)
	raw, _ := f.SealedSource()
	group := f.Parsed.Groups[0].ID
	type choice struct {
		ID, Kind, Value, Reason    string
		TCP, UDP, NextTCP, NextUDP []string
	}
	page := func(kind string, offset, limit int) []choice {
		t.Helper()
		data := run(command{Op: "previewExceptions", Name: kind, Query: observe.Query{Limit: limit, Offset: offset}})
		b, _ := json.Marshal(data)
		var result struct{ Rows []choice }
		if err := json.Unmarshal(b, &result); err != nil {
			t.Fatal(err)
		}
		return result.Rows
	}
	rows := page("", 0, 80)
	if len(rows) != 5 || rows[0].Kind != "specific" || rows[2].Kind != "specific" || rows[3].Kind != "manual" || rows[4].ID != "" || rows[4].Reason == "" {
		t.Fatal("expected three specific, one manual and one blocked conflict", rows)
	}
	if !slices.Equal(rows[0].TCP, []string{policy.Direct}) || !slices.Equal(rows[0].NextUDP, []string{group, f.Parsed.Nodes[0].ID}) || rows[3].ID != page("", 3, 1)[0].ID {
		t.Fatal("incorrect TCP/UDP preview or paging")
	}
	apply := command{Op: "applyExceptions", On: true, Generation: e.generation, IDs: []string{rows[0].ID, rows[2].ID, rows[3].ID}}
	for _, bad := range [][]string{{}, {rows[0].ID, "forged"}, {rows[1].ID, rows[1].ID}, {""}} {
		c := apply
		c.IDs = bad
		if _, err := e.handle(c); err == nil || e.generation != apply.Generation {
			t.Fatal("partial/invalid exception selection accepted")
		}
	}
	approve := func(c command) command {
		t.Helper()
		preview := c
		preview.Op = "reviewExceptionChanges"
		preview.Name = c.Op
		preview.On = false
		result := run(preview).(event)
		c.Digest, _ = result["digest"].(string)
		if c.Digest == "" || e.generation != c.Generation {
			t.Fatal("review mutated document or lacked an identity")
		}
		return c
	}
	if _, err := e.handle(apply); err == nil {
		t.Fatal("changes committed without a combined review")
	}
	apply = approve(apply)
	badDigest := apply
	badDigest.Digest = "mismatch"
	if _, err := e.handle(badDigest); err == nil || e.generation != apply.Generation {
		t.Fatal("stale aggregate applied")
	}
	run(apply)
	decide := func(host, network string) policy.Decision {
		return e.router.Decide(policy.Destination{Host: host, Network: network, Port: 443})
	}
	for host, expected := range map[string]string{"jma.go.jp": group, "a.jma.go.jp": group, "npa.go.jp": "DIRECT", "go.jp": "DIRECT", "dl.google.com": "DIRECT", "cdn.dl.google.com": group, "hiwifi.com": "DIRECT", "www.blocked.test": "REJECT", "other.test": "DIRECT"} {
		for _, network := range []string{"tcp", "udp"} {
			if got := decide(host, network); got.Target != expected {
				t.Fatal("unexpected route", host, network, got)
			}
		}
	}
	if hit := decide("jma.go.jp", "tcp"); hit.Order != 4 || hit.Source != "local" {
		t.Fatal("not traceable", hit)
	}
	after, _ := e.doc.Feeds[0].SealedSource()
	if raw != after || !slices.Equal(before, e.doc.Feeds[0].Parsed.Rules) || len(page("", 0, 80)) != 2 {
		t.Fatal("changed source or reintroduced conflicts")
	}
	if _, err := e.handle(apply); err != vpn.Stale {
		t.Fatal("replayed stale approval", err)
	}
	active := page("active", 0, 80)
	if len(active) != 3 {
		t.Fatal("missing management entries")
	}
	saved, err := e.doc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Decode(saved)
	if err != nil {
		t.Fatal(err)
	}
	tab, _, _, err := loaded.Compile(nil)
	if err != nil || tab.Match(policy.Destination{Host: "jma.go.jp"}, false).Target != group {
		t.Fatal("lost choice after reload")
	}
	run(approve(command{Op: "removeExceptions", IDs: []string{active[0].ID}, On: true, Generation: e.generation}))
	if decide("jma.go.jp", "tcp").Target != policy.Direct {
		t.Fatal("remove did not restore subscription order")
	}
	updated := e.doc.Clone()
	updated.Feeds[0].Updated = 123456
	if err := e.apply(updated, false, true); err != nil {
		t.Fatal(err)
	}
	run(command{Op: "undo"})
	if e.doc.Feeds[0].Updated != 123456 {
		t.Fatal("exception undo restored an obsolete provider snapshot")
	}
	if decide("jma.go.jp", "tcp").Target != group {
		t.Fatal("undo did not restore the exception")
	}
	run(command{Op: "localDNS", LocalDNS: policy.LocalDNS{Search: []string{"jma.go.jp"}}})
	if hit := decide("a.jma.go.jp", "tcp"); hit.Rule != "LAN" {
		t.Fatal("overrode local DNS", hit)
	}
	run(command{Op: "localDNS"})
	run(command{Op: "company", Domains: []string{"jma.go.jp"}})
	if hit := e.router.Plan().Table.Match(policy.Destination{Host: "a.jma.go.jp"}, true); hit.Target != policy.Enterprise {
		t.Fatal("overrode corporate policy", hit)
	}
	run(command{Op: "editRule", Name: "save", Position: 1, Generation: e.generation, Rules: []policy.Rule{{Kind: "DOMAIN", Value: "sensitive.jma.go.jp", Target: policy.Block}}})
	if decide("sensitive.jma.go.jp", "tcp").Target != policy.Block {
		t.Fatal("overrode an existing local rule")
	}
	run(command{Op: "choose", ID: group, Selected: f.Parsed.Nodes[1].ID})
	if p := page("", 0, 80); len(p) != 2 || len(p[0].NextUDP) > 0 {
		t.Fatal("missing UDP must not be reported as a direct exit")
	}
	run(command{Op: "enableFeed", ID: f.ID, On: false})
	if decide("jma.go.jp", "tcp").Source == "local" {
		t.Fatal("disabled subscription kept routing")
	}
	run(command{Op: "deleteFeed", ID: f.ID})
	if len(page("active", 0, 80)) != 0 {
		t.Fatal("orphaned exceptions")
	}
}

func TestCombinedExceptionsRespectOverlappingDomainsAndRefresh(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	base, _, _ := strings.Cut(exceptionFeed, "rules:")
	const rules = "rules:\n- DOMAIN-KEYWORD,cloud,DIRECT\n- DOMAIN-SUFFIX,cloud.test,SG\n- DOMAIN-SUFFIX,sub.cloud.test,NoUDP\n- DOMAIN,cloud.test,NoUDP\n- MATCH,DIRECT\n"
	run := func(c command) any {
		t.Helper()
		data, err := e.handle(c)
		if err != nil {
			t.Fatal(c.Op, err)
		}
		return data
	}
	change := func(id, source string) string {
		t.Helper()
		stage := run(command{Op: "previewFile", Name: "source", ID: id, Text: source}).(event)
		return run(command{Op: "applyPreview", ID: stage["token"].(string), On: true}).(string)
	}
	id := change("", base+rules)
	sg := e.doc.Feeds[0].Parsed.Nodes[0].ID
	noUDP := e.doc.Feeds[0].Parsed.Nodes[1].ID
	list := func(kind string) []exceptionOption {
		return run(command{Op: "previewExceptions", Name: kind, Query: observe.Query{Limit: 20}}).(event)["rows"].([]exceptionOption)
	}
	options := list("")
	if len(options) != 3 {
		t.Fatal("expected three differences", options)
	}
	review := command{Op: "reviewExceptionChanges", Name: "applyExceptions", Generation: e.generation, IDs: []string{options[0].ID, options[2].ID}}
	if _, err := e.handle(review); err == nil {
		t.Fatal("two different outcomes for same preview host accepted")
	}
	review.IDs = []string{options[0].ID, options[1].ID}
	checked := run(review).(event)
	commit := command{Op: review.Name, Generation: e.generation, IDs: review.IDs, On: true, Digest: checked["digest"].(string)}
	// A local resolver change does not advance the document version.
	run(command{Op: "localDNS", LocalDNS: policy.LocalDNS{Search: []string{"sub.cloud.test"}}})
	if _, err := e.handle(commit); err != vpn.Stale || len(e.doc.Policy.Exceptions) != 0 {
		t.Fatal("new LAN scope ignored", err)
	}
	run(command{Op: "localDNS"})
	run(commit)
	resolve := func(host string) policy.Decision {
		return e.router.Decide(policy.Destination{Host: host, Network: "tcp", Port: 443})
	}
	if resolve("a.sub.cloud.test").Target != noUDP || resolve("b.cloud.test").Target != sg || resolve("elsewhere.test").Target != policy.Direct {
		t.Fatal("longest matching exception or original fallback lost")
	}
	active := list("active")
	remove := command{Op: "reviewExceptionChanges", Name: "removeExceptions", Generation: e.generation, IDs: []string{active[1].ID}}
	reviewed := run(remove).(event)
	row := reviewed["rows"].([]exceptionOption)[0]
	if !slices.Equal(row.NextTCP, []string{sg}) || len(row.UDP) != 0 || !slices.Equal(row.NextUDP, []string{sg}) {
		t.Fatal("removing narrower exception must preview the remaining parent for TCP and UDP", row)
	}
	run(command{Op: remove.Name, IDs: remove.IDs, Generation: e.generation, On: true, Digest: reviewed["digest"].(string)})
	if resolve("sub.cloud.test").Target != sg {
		t.Fatal("removal diverged from preview")
	}
	change(id, base+strings.Replace(rules, "rules:\n", "rules:\n- DOMAIN,unrelated.test,DIRECT\n", 1))
	if hit := resolve("cloud.test"); hit.Source != "local" || hit.Order != 5 {
		t.Fatal("reordering broke stable pair binding", hit)
	}
	change(id, base+strings.Replace(rules, "DOMAIN-KEYWORD,cloud,DIRECT", "DOMAIN-KEYWORD,cloud,REJECT", 1))
	if hit := resolve("cloud.test"); hit.Target != policy.Block || list("active")[0].Reason != "inactive" {
		t.Fatal("updated block was bypassed", hit)
	}
	change(id, base+strings.Replace(rules, "DOMAIN-SUFFIX,cloud.test,SG", "DOMAIN-SUFFIX,cloud.test,NoUDP", 1))
	if hit := resolve("cloud.test"); hit.Target != policy.Direct || list("active")[0].Reason != "inactive" {
		t.Fatal("provider changed the target", hit)
	}
}

// Use the same canonical name and concrete host as the matcher. In
// particular a bare suffix such as "zone" is also a local short name.
func TestConflictReviewUsesMatchedDomain(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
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
		result, _ := v.(event)
		return result
	}
	base, _, _ := strings.Cut(exceptionFeed, "rules:")
	input := base + "rules:\n- DOMAIN-SUFFIX,example,DIRECT\n- DOMAIN-SUFFIX,*.Team.Example.,SG\n- DOMAIN-KEYWORD,zone,DIRECT\n- DOMAIN-SUFFIX,zone,SG\n- MATCH,DIRECT\n"
	p := run(command{Op: "previewFile", Name: "sample", Text: input})
	run(command{Op: "applyPreview", ID: p["token"].(string)})
	f := e.doc.Feeds[0]
	before := slices.Clone(f.Parsed.Rules)
	for _, op := range []string{"applyExceptions", "removeExceptions"} {
		list := command{Op: "previewExceptions", Query: observe.Query{Limit: 40}}
		want := f.Parsed.Nodes[0].ID
		if op == "removeExceptions" {
			list.Name = "active"
			want = policy.Direct
		}
		options := run(list)["rows"].([]exceptionOption)
		if len(options) != 2 {
			t.Fatal("expected two domain changes", options)
		}
		ids := []string{options[0].ID, options[1].ID}
		preview := run(command{Op: "reviewExceptionChanges", Name: op, Generation: e.generation, IDs: ids})
		rows := preview["rows"].([]exceptionOption)
		if rows[0].Value != "team.example" || rows[1].Value != "zone" {
			t.Fatal("inconsistent scope", rows)
		}
		for _, r := range rows {
			if !slices.Equal(r.NextTCP, []string{want}) || !slices.Equal(r.NextUDP, []string{want}) {
				t.Fatal("review did not use the rule's example host", r)
			}
		}
		run(command{Op: op, Generation: e.generation, IDs: ids, Digest: preview["digest"].(string), On: true})
		for _, host := range []string{"docs.team.example", "www.zone"} {
			if got := e.router.Decide(policy.Destination{Host: host, Network: "udp", Port: 443}); got.Target != want {
				t.Fatal("live matcher diverged from preview", got)
			}
		}
		if got := e.router.Decide(policy.Destination{Host: "zone", Network: "udp", Port: 443}); got.Rule != "LAN" {
			t.Fatal("short name left LAN", got)
		}
		if !slices.Equal(before, e.doc.Feeds[0].Parsed.Rules) {
			t.Fatal("provider name was normalized in place")
		}
	}
}

// Similar in size to a large provider file, but with only synthetic entries.
// Paging and search never define a new matching order.
func TestConflictSelectionAcrossPages(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("proxies: [{name: Edge, type: socks5, server: 127.0.0.1, port: 4444, udp: true}]\nrules:\n- DOMAIN-SUFFIX,scope.test,DIRECT\n")
	for i := range 149 {
		fmt.Fprintf(&b, "- DOMAIN,item%d.scope.test,Edge\n", i)
	}
	for i := range 8913 {
		fmt.Fprintf(&b, "- DOMAIN,other%d.example,Edge\n", i)
	}
	b.WriteString("- MATCH,DIRECT\n")
	run := func(c command) event {
		t.Helper()
		res, err := e.handle(c)
		if err != nil {
			t.Fatal(c.Op, err)
		}
		out, _ := res.(event)
		return out
	}
	preview := run(command{Op: "previewFile", Name: "sample", Text: b.String()})
	run(command{Op: "applyPreview", ID: preview["token"].(string)})
	if len(e.doc.Feeds[0].Parsed.Rules) != 9064 {
		t.Fatal("invalid test fixture")
	}
	original := slices.Clone(e.doc.Feeds[0].Parsed.Rules)
	var ids []string
	for start := 0; start < 149; start += 40 {
		q := observe.Query{Group: "subscription", Limit: 40, Offset: start}
		page := run(command{Op: "previewExceptions", Query: q})
		rows := page["rows"].([]exceptionOption)
		if page["count"] != 149 || len(rows) != min(40, 149-start) || rows[0].Value != fmt.Sprintf("item%d.scope.test", start) {
			t.Fatal("page drift", start)
		}
		for _, r := range rows {
			ids = append(ids, r.ID)
		}
	}
	review := run(command{Op: "reviewExceptionChanges", Name: "applyExceptions", IDs: ids, Generation: e.generation})
	if len(review["rows"].([]exceptionOption)) != 149 || len(e.doc.Policy.Exceptions) != 0 {
		t.Fatal("preview changed config")
	}
	run(command{Op: "applyExceptions", IDs: ids, Generation: e.generation, On: true, Digest: review["digest"].(string)})
	page := run(command{Op: "rulePage", Query: observe.Query{Limit: 40, Level: "warning"}})
	if page["conflicts"] != 0 || page["count"] != 0 || !slices.Equal(original, e.doc.Feeds[0].Parsed.Rules) || len(e.doc.Policy.Exceptions) != 149 {
		t.Fatal("batch was partial or changed subscription")
	}
	if hit := e.router.Decide(policy.Destination{Host: "still.scope.test", Network: "tcp", Port: 443}); hit.Target != policy.Direct || hit.Source == "local" {
		t.Fatal("broader rule changed", hit)
	}
	run(command{Op: "undo"})
	if page := run(command{Op: "rulePage", Query: observe.Query{Limit: 40, Level: "warning"}}); page["conflicts"] != 149 {
		t.Fatal("undo lost original conflict set")
	}
}
