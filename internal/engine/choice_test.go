package engine

import (
	"encoding/json"
	"slices"
	"testing"

	"lanvia/internal/catalog"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/store"
)

func TestChangingZoomKeepsImportApproval(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	preview, err := e.handle(command{Op: "previewFile", Name: "test", Text: "proxies: [{type: socks5, server: 127.0.0.1, name: test, port: 4021}]"})
	if err != nil {
		t.Fatal(err)
	}
	approve := command{Op: "applyPreview", ID: preview.(event)["token"].(string)}
	_, err = e.handle(command{Op: "preference", Name: "zoom", Value: json.RawMessage("90")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.handle(approve); err != nil {
		t.Fatal("scaling the editor invalidated the open preview", err)
	}
	if _, err = e.handle(command{Op: "undo"}); err != nil || len(e.doc.Feeds) > 0 || e.doc.Preferences.Zoom != 90 {
		t.Fatal("undo should not alter zoom", err)
	}
}

func TestSelectGroupsStayIndependentAndRespectMatch(t *testing.T) {
	var ui event
	e := newEngine(t.TempDir(), func(v event) {
		if v["event"] == "state" {
			ui = v
		}
	})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	const source = "proxies: [{type: socks5, server: 127.0.0.1, name: HK, port: 4021}, {type: socks5, server: 127.0.0.1, name: SG, port: 4022}]\n" +
		"proxy-groups: [{name: Pick, type: select, proxies: [HK, SG]}, {name: Final, type: select, proxies: [Pick, DIRECT]}]\n" +
		"rules: ['DOMAIN-SUFFIX,google.com,Pick', 'MATCH,Final']"
	preview, err := e.handle(command{Op: "previewFile", Name: "fixture", Text: source})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.handle(command{Op: "applyPreview", ID: preview.(event)["token"].(string)}); err != nil {
		t.Fatal(err)
	}
	parsed := e.doc.Feeds[0].Parsed
	var hk, sg, pick, final string
	for _, n := range parsed.Nodes {
		switch n.Name {
		case "HK":
			hk = n.ID
		case "SG":
			sg = n.ID
		}
	}
	for _, g := range parsed.Groups {
		switch g.Name {
		case "Pick":
			pick = g.ID
		case "Final":
			final = g.ID
		}
	}
	check := func(google, other string) {
		t.Helper()
		for host, want := range map[string]string{"www.google.com": google, "other.test": other} {
			d := policy.Destination{Host: host, Network: "tcp", Port: 443}
			r := e.router.Decide(d)
			got := e.router.Plan().Index.Candidates(r.Target)
			if host == "other.test" && (r.Rule != "MATCH" || r.Target != final) {
				t.Errorf("MATCH was overridden: %+v", r)
			}
			if len(got) != 1 || got[0] != want {
				t.Fatalf("%s exit %v, want %s", host, got, want)
			}
		}
		e.status()
		want := []string{final, pick, other}
		if other == policy.Direct {
			want = []string{final, policy.Direct}
		}
		fallback := ui["fallback"].(event)
		if !slices.Equal(ui["candidates"].([]string), []string{other}) || ui["usesSelection"] != false {
			t.Error("published state presents a dormant saved selection as the current exit")
		}
		if fallback["target"] != final || !slices.Equal(fallback["path"].([]string), want) || !slices.Equal(ui["groupPaths"].(map[string][]string)[final], want) {
			t.Fatal("fallback preview ignored a group", fallback)
		}
		page, err := e.rulePage(observe.Query{Limit: 30})
		if err != nil {
			t.Fatal(err)
		}
		rows := page.(event)["rows"].([]listedRule)
		row := rows[fallback["order"].(int)-1]
		if row.Kind != "MATCH" || row.Target != final || row.Inactive {
			t.Fatal("rule list disagreed with fallback", row)
		}
		if row := e.projections()[0]; row["target"] != pick || row["candidates"].([]string)[0] != google {
			t.Fatal("overview diverged from the installed policy", row)
		}
	}
	choose := func(group, value string) {
		t.Helper()
		if _, err := e.handle(command{Op: "choose", ID: group, Selected: value}); err != nil {
			t.Fatal(err)
		}
	}
	check(hk, hk)
	choose("", sg)
	if e.doc.Choices[pick] != "" || e.doc.Choices[final] != "" {
		t.Error("changing the global selection modified a manual group")
	}
	check(hk, hk)
	choose(pick, sg)
	check(sg, sg)
	choose(final, policy.Direct)
	check(sg, policy.Direct)
	choose(pick, hk)
	check(hk, policy.Direct)
	choose("", sg)
	check(hk, policy.Direct)
	if e.doc.Choices[final] != policy.Direct || e.doc.Choices[pick] != hk || e.doc.Policy.Selected != sg {
		t.Fatal("manual choices were not preserved")
	}
	raw, err := e.doc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	saved, err := store.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	table, index, _, err := saved.Compile(nil)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Policy.Selected != sg || !slices.Equal(index.Candidates(pick), []string{hk}) ||
		!slices.Equal(index.Candidates(table.Fallback(false).Target), []string{policy.Direct}) {
		t.Fatal("persisted document merged independent choices")
	}
	choose(final, pick)
	check(hk, hk)
}

func TestReplacingManuallySelectedMemberWarnsBeforeApproval(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	const prefix = "proxies: [{type: socks5, server: 127.0.0.1, name: A, port: 4021}, {type: socks5, server: 127.0.0.1, name: B, port: 4022}]\nproxy-groups: [{name: Pick, type: select, proxies: "
	read := func(id, list string) event {
		a, err := e.handle(command{Op: "previewFile", ID: id, Name: "fixture", Text: prefix + list + "}]\nrules: ['MATCH,Pick']"})
		if err != nil {
			t.Fatal(err)
		}
		return a.(event)
	}
	approve := func(a event) string {
		v, err := e.handle(command{Op: "applyPreview", ID: a["token"].(string)})
		if err != nil {
			t.Fatal(err)
		}
		return v.(string)
	}
	id := approve(read("", "[A,B]"))
	group := e.doc.Policy.Selected
	manual := e.doc.Feeds[0].Parsed.Nodes[1].ID
	if _, err := e.handle(command{Op: "choose", ID: group, Selected: manual}); err != nil {
		t.Fatal(err)
	}
	next := read(id, "[A,DIRECT]")
	if next["affected"] != 1 {
		t.Fatalf("manual exit removed without warning: %v", next["affected"])
	}
	if got := e.router.Plan().Index.Candidates(group); len(got) != 1 || got[0] != manual {
		t.Fatal("preview changed routing")
	}
	if _, err := e.handle(command{Op: "applyPreview", ID: next["token"].(string)}); err != catalog.Unsafe {
		t.Fatal("replaced active selection without confirmation", err)
	}
	if _, err := e.handle(command{Op: "applyPreview", ID: next["token"].(string), On: true}); err != nil {
		t.Fatal(err)
	}
	if len(e.router.Plan().Index.Candidates(group)) != 0 {
		t.Fatal("stale group silently chose a different exit")
	}
	if _, err := e.handle(command{Op: "choose", ID: group, Selected: policy.Direct}); err != nil {
		t.Fatal(err)
	}
	next = read(id, "[DIRECT,A]")
	if next["affected"] != 0 {
		t.Fatal("valid manual choice rejected")
	}
	approve(next)
	if e.doc.Choices[group] != policy.Direct {
		t.Fatal("explicit direct member changed")
	}
	if _, err := e.handle(command{Op: "deleteFeed", ID: id}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.doc.Choices[group]; ok {
		t.Fatal("deleted group left stale choice")
	}
}
