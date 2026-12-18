package engine

import (
	"encoding/json"
	"lanvia/internal/catalog"
	"lanvia/internal/policy"
	"testing"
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
