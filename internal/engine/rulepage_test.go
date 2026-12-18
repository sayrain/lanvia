package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"lanvia/internal/observe"
	"lanvia/internal/policy"
)

func TestRulesOnlyAndOrderedEditing(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	run := func(c command) any {
		t.Helper()
		v, err := e.handle(c)
		if err != nil {
			t.Fatal(c.Op, err)
		}
		return v
	}
	fail := func(c command) {
		t.Helper()
		if _, err := e.handle(c); err == nil {
			t.Fatal(c.Op, "accepted")
		}
	}
	source := "proxy-groups:\n  - {name: Personal, type: select, proxies: [DIRECT, Edge]}\nrules:\n  - DOMAIN-SUFFIX,example.test,Personal\n  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n  - DOMAIN,one.example.test,REJECT\n  - MATCH,Other\n  - NOT-SUPPORTED,one,Other\n"
	preview := func() string {
		out := run(command{Op: "previewRules", Text: source}).(event)
		if out["count"] != 4 || out["skipped"] != 1 || out["hasMatch"] != true || out["defaults"].(map[string]string)["Personal"] != policy.Direct {
			t.Fatal(out)
		}
		return out["token"].(string)
	}
	c := command{Op: "applyRules", ID: preview()}
	if len(e.doc.Policy.Local) > 0 {
		t.Fatal("preview modified table")
	}
	fail(c)
	c.Mapping = map[string]string{"Personal": "DIRECT", "Other": "unknown"}
	fail(c)
	c.Mapping["Other"] = "SELECTED"
	e.pendingRules.until = time.Now().Add(-time.Second)
	fail(c)
	c.ID = preview()
	run(command{Op: "company", Domains: []string{"office.test"}})
	fail(c)
	c.ID = preview()
	run(c)
	fail(c)
	page := func(filter string, offset int) event {
		return run(command{Op: "rulePage", Query: observe.Query{Group: filter, Offset: offset, Limit: 3}}).(event)
	}
	all := page("", 0)
	list := all["rows"].([]listedRule)
	if len(list) != 3 || all["count"] != 9 || list[0].Group != "company" || !list[0].Inactive || list[1].Kind != "LOOPBACK" || list[2].Order != 3 {
		t.Fatal(all)
	}
	locals := page("local", 0)
	list = locals["rows"].([]listedRule)
	if list[2].Covered != 3 || list[1].Index != 2 || !list[1].NoResolve || locals["conflicts"] != 1 {
		t.Fatal(locals)
	}
	d := policy.Destination{Host: "one.example.test"}
	if v := e.router.Decide(d); v.Target != "DIRECT" || v.Order != list[0].Order {
		t.Fatal(v)
	}
	move := command{Op: "editRule", ID: list[2].ID, Name: "move", Position: 1, Generation: e.generation}
	run(move)
	fail(move)
	if v := e.router.Decide(d); v.Target != "REJECT" || v.Order != 3 {
		t.Fatal(v)
	}
	run(command{Op: "editRule", ID: move.ID, Name: "toggle", On: false, Generation: e.generation})
	if v := e.router.Decide(d); v.Target != "DIRECT" || v.Order != 3 {
		t.Fatal(v)
	}
	run(command{Op: "editRule", ID: move.ID, Name: "delete", Generation: e.generation})
	add := command{Op: "editRule", Name: "save", Position: 1, Generation: e.generation, Rules: []policy.Rule{{Kind: "DOMAIN", Value: "www.test", Target: "REJECT"}}}
	run(add)
	if v := e.router.Decide(policy.Destination{Host: "www.test"}); v.Target != "REJECT" || v.Order != 3 {
		t.Fatal(v)
	}
	if len(page("local", 3)["rows"].([]listedRule)) != 1 {
		t.Fatal("paging")
	}
	c.ID = preview()
	c.On = true
	run(c)
	if len(e.doc.Policy.Local) != 4 {
		t.Fatal("replace")
	}
}

func TestLargeRoutingPreview(t *testing.T) {
	if testing.Short() {
		t.Skip("large YAML")
	}
	var src strings.Builder
	src.WriteString("rules:\n")
	for i := range 9068 {
		fmt.Fprintf(&src, "  - DOMAIN-SUFFIX,domain-%d.example.test,DIRECT\n", i)
	}
	src.WriteString("  - GEOIP,CN,DIRECT\n  - MATCH,Sample\n")
	var status event
	e := newEngine(t.TempDir(), func(s event) {
		if s["event"] == "state" {
			status = s
		}
	})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	data, err := e.previewRouting(src.String())
	if err != nil || data.(event)["count"] != 9070 {
		t.Fatal(err)
	}
	if _, err := e.handle(command{Op: "applyRules", Mapping: map[string]string{"Sample": "REJECT"}, ID: data.(event)["token"].(string)}); err != nil {
		t.Fatal(err)
	}
	e.status()
	if status["localCount"] != 9070 || len(e.doc.Policy.Local) != 9070 {
		t.Fatal("snapshot mutated rules")
	}
	q := observe.Query{Group: "local", Search: "domain-8850.", Limit: 80}
	res, err := e.rulePage(q)
	if err != nil || res.(event)["count"] != 1 || res.(event)["rows"].([]listedRule)[0].Order != 8852 {
		t.Fatal(err, res)
	}
	if !e.router.Decide(policy.Destination{Host: "unknown.test"}).NeedsIP {
		t.Fatal("lost GEOIP")
	}
}
