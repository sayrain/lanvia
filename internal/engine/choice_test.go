package engine

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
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

func TestUndoDeleteOnlyFeedRestoresExit(t *testing.T) {
	const nodes = "proxies: [{name: A, type: socks5, server: 127.0.0.1, port: 4101}, {name: B, type: socks5, server: 127.0.0.1, port: 4102}]"
	// No MATCH rule: a lost selection would silently turn the rule fallback
	// into DIRECT, while global mode would reject the same destination.
	for _, mode := range []string{"rule", "global"} {
		t.Run(mode, func(t *testing.T) {
			e := newEngine(t.TempDir(), func(event) {})
			defer e.close()
			if err := e.start(""); err != nil {
				t.Fatal(err)
			}
			send := func(c command) any {
				t.Helper()
				v, err := e.handle(c)
				if err != nil {
					t.Fatal(c.Op, err)
				}
				return v
			}
			source := nodes
			if mode == "global" {
				source += "\nproxy-groups: [{name: Pick, type: select, proxies: [A, B]}]"
			}
			p := send(command{Op: "previewFile", Name: "fixture", Text: source}).(event)
			id := send(command{Op: "applyPreview", ID: p["token"].(string)}).(string)
			send(command{Op: "mode", Mode: mode})
			f := e.doc.Feeds[0].Parsed
			node := f.Nodes[1].ID
			selected := node
			if mode == "global" {
				selected = f.Groups[0].ID
				send(command{Op: "choose", ID: selected, Selected: node})
			} else {
				send(command{Op: "choose", Selected: node})
			}
			checkRestored := func() {
				t.Helper()
				d := e.router.Decide(policy.Destination{Host: "outside.example.test", Port: 443, Network: "tcp"})
				got := e.router.Plan().Index.Candidates(d.Target)
				if e.doc.Feed(id) < 0 || e.doc.Policy.Selected != selected || d.Target != selected || !slices.Equal(got, []string{node}) {
					t.Fatalf("want original selection %q via %q, got selection %q, target %q, candidates %v", selected, node, e.doc.Policy.Selected, d.Target, got)
				}
			}
			checkDeleted := func() {
				t.Helper()
				if len(e.doc.Feeds) != 0 || e.doc.Policy.Selected != "" {
					t.Fatal("deletion left a dangling exit")
				}
			}
			checkRestored()
			send(command{Op: "deleteFeed", ID: id})
			checkDeleted()
			send(command{Op: "undo"})
			checkRestored()
			send(command{Op: "undo"}) // redo deletion
			checkDeleted()
			send(command{Op: "undo"})
			checkRestored()
		})
	}
}

// TestGlobalModeReimportAfterDeletingLastFeed 验证 P2-02：
// 全局模式下删除最后一个订阅后，重新导入新订阅必须自动初始化有效的全局出口且路由候选非空；
// 同时保证多订阅删其中一份、旧出口仍有效及普通刷新时绝不随意改变用户的有效选择，且无代理时不擅自回退 DIRECT。
func TestGlobalModeReimportAfterDeletingLastFeed(t *testing.T) {
	globalCandidates := func(e *Engine) []string {
		plan := e.router.Plan()
		dec := e.router.Decide(policy.Destination{Host: "www.google.com", Port: 443, Network: "tcp"})
		cands, _ := plan.Index.Inspect(dec.Target, "tcp")
		return cands
	}
	importFeed := func(t *testing.T, e *Engine, name, text string, exclusive bool) string {
		t.Helper()
		prev, err := e.handle(command{Op: "previewFile", Name: name, Text: text})
		if err != nil {
			t.Fatal(err)
		}
		id, err := e.handle(command{Op: "applyPreview", ID: prev.(event)["token"].(string), Name: name, Exclusive: exclusive})
		if err != nil {
			t.Fatal(err)
		}
		return id.(string)
	}

	subWithSelect := `
proxies:
  - {name: 东京 01, type: socks5, server: 127.0.0.1, port: 4101}
  - {name: 大阪 02, type: socks5, server: 127.0.0.1, port: 4102}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [东京 01, 大阪 02]}
rules:
  - MATCH,节点选择
`
	subOnlyNodes := `
proxies:
  - {name: 独立节点, type: socks5, server: 127.0.0.1, port: 4103}
rules:
  - MATCH,独立节点
`
	subNested := `
proxies:
  - {name: 新加坡 01, type: socks5, server: 127.0.0.1, port: 4104}
  - {name: 东京 01, type: socks5, server: 127.0.0.1, port: 4105}
proxy-groups:
  - {name: 外层策略, type: select, proxies: [内层节点]}
  - {name: 内层节点, type: select, proxies: [新加坡 01, 东京 01]}
rules:
  - MATCH,外层策略
`

	for _, choice := range []string{policy.Direct, policy.Block} {
		t.Run("删空与重导保留显式选择"+choice, func(t *testing.T) {
			e := newEngine(t.TempDir(), func(event) {})
			defer e.close()
			if err := e.start(""); err != nil {
				t.Fatal(err)
			}
			id := importFeed(t, e, "旧订阅", subWithSelect, false)
			for _, c := range []command{{Op: "mode", Mode: "global"}, {Op: "choose", Selected: choice}, {Op: "deleteFeed", ID: id}} {
				if _, err := e.handle(c); err != nil {
					t.Fatal(c.Op, err)
				}
			}
			if e.doc.Policy.Selected != choice {
				t.Fatal("delete lost explicit choice")
			}
			importFeed(t, e, "新订阅", subOnlyNodes, false)
			if got := globalCandidates(e); e.doc.Policy.Selected != choice || len(got) != 1 || got[0] != choice {
				t.Fatalf("reimport lost %s: %v", choice, got)
			}
		})
	}

	t.Run("删除唯一订阅后重导同名与异名订阅以及组内切换均有真实可用出口", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "vault")
		key := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))
		e := newEngine(root, func(event) {})
		defer e.close()
		if err := e.start(key); err != nil {
			t.Fatal(err)
		}
		id1 := importFeed(t, e, "主力订阅", subWithSelect, false)
		if _, err := e.handle(command{Op: "mode", Mode: "global"}); err != nil {
			t.Fatal(err)
		}
		if cands := globalCandidates(e); len(cands) == 0 {
			t.Fatal("initial global mode should have available exit")
		}

		// 1. 删除最后一个订阅 -> 无可用代理且不得擅自回退为 DIRECT
		if _, err := e.handle(command{Op: "deleteFeed", ID: id1}); err != nil {
			t.Fatal(err)
		}
		if e.doc.Policy.Selected != "" {
			t.Fatal("deleting the last feed must clear its invalid selection before any reimport")
		}
		if cands := globalCandidates(e); len(cands) != 0 && !(len(cands) == 1 && cands[0] == policy.Block) {
			t.Fatalf("expected no usable proxy exit when no feeds exist, got %v", cands)
		}
		// 即使历史配置中残留了失效的旧订阅 ID，从 0 订阅重导第一份新订阅也必须自动初始化有效出口
		staleDoc := e.doc.Clone()
		staleDoc.Policy.Selected = "legacy-deleted-feed-group-id"
		if err := e.apply(staleDoc, false, true); err != nil {
			t.Fatal(err)
		}
		if cands := globalCandidates(e); len(cands) != 0 {
			t.Fatalf("stale deleted ID should have 0 candidates, got %v", cands)
		}

		// 2. 取消导入（discard）与导入失败后保持原状
		prevDiscard, _ := e.handle(command{Op: "previewFile", Name: "取消", Text: subWithSelect})
		_, _ = e.handle(command{Op: "discard"})
		if _, err := e.handle(command{Op: "applyPreview", ID: prevDiscard.(event)["token"].(string)}); err == nil {
			t.Fatal("discarded preview should fail to apply")
		}
		if _, err := e.handle(command{Op: "previewFile", Name: "损坏", Text: "not: [valid"}); err == nil {
			t.Fatal("malformed feed preview should fail")
		}

		// 3. 重新导入同名订阅（含相同节点名但新内部 ID，不覆盖全局模式）
		id2 := importFeed(t, e, "主力订阅", subWithSelect, false)
		if e.doc.Policy.Mode != "global" {
			t.Fatalf("mode unexpectedly changed to %s", e.doc.Policy.Mode)
		}
		cands := globalCandidates(e)
		if len(cands) == 0 || cands[0] == policy.Direct {
			t.Fatalf("P2-02: reimporting after deleting last feed left 0 valid global exits: selected=%q cands=%v", e.doc.Policy.Selected, cands)
		}

		// 点击新订阅中的组内节点（大阪 02），实际路由出口必须切换为大阪 02
		newGroup := e.doc.Feeds[0].Parsed.Groups[0].ID
		osakaID := e.doc.Feeds[0].Parsed.Nodes[1].ID
		if _, err := e.handle(command{Op: "choose", ID: newGroup, Selected: osakaID}); err != nil {
			t.Fatal(err)
		}
		if got := globalCandidates(e); len(got) != 1 || got[0] != osakaID {
			t.Fatalf("expected global exit to follow selected group member %s, got %v", osakaID, got)
		}

		// 4. 持久化重启后全局出口依然有效
		e.close()
		e2 := newEngine(root, func(event) {})
		defer e2.close()
		if err := e2.start(key); err != nil {
			t.Fatal(err)
		}
		if got := globalCandidates(e2); len(got) != 1 || got[0] != osakaID {
			t.Fatalf("after restart global exit lost: selected=%q got=%v", e2.doc.Policy.Selected, got)
		}

		// 5. 再删唯一订阅并导入「仅节点」订阅 -> 必须自动选中该独立节点
		if _, err := e2.handle(command{Op: "deleteFeed", ID: id2}); err != nil {
			t.Fatal(err)
		}
		id3 := importFeed(t, e2, "纯节点订阅", subOnlyNodes, false)
		onlyNodeID := e2.doc.Feeds[0].Parsed.Nodes[0].ID
		if got := globalCandidates(e2); len(got) != 1 || got[0] != onlyNodeID {
			t.Fatalf("node-only reimport failed to initialize global exit: got %v want %s", got, onlyNodeID)
		}

		// 6. 再删唯一订阅并导入「嵌套策略组」订阅 -> 必须经外层->内层解析出有效节点
		if _, err := e2.handle(command{Op: "deleteFeed", ID: id3}); err != nil {
			t.Fatal(err)
		}
		_ = importFeed(t, e2, "嵌套组订阅", subNested, false)
		if got := globalCandidates(e2); len(got) == 0 {
			t.Fatalf("nested group reimport left 0 global exits: selected=%q", e2.doc.Policy.Selected)
		}
	})

	t.Run("多订阅删其一与普通刷新保留已有有效选择，规则与直连模式不受影响", func(t *testing.T) {
		e := newEngine(t.TempDir(), func(event) {})
		defer e.close()
		if err := e.start(""); err != nil {
			t.Fatal(err)
		}
		id1 := importFeed(t, e, "订阅一", subWithSelect, false)
		if _, err := e.handle(command{Op: "mode", Mode: "global"}); err != nil {
			t.Fatal(err)
		}
		keptSelected := e.doc.Policy.Selected

		// 新增第二份订阅（非互斥）不得随意切换有效全局出口
		id2 := importFeed(t, e, "订阅二", subOnlyNodes, false)
		if e.doc.Policy.Selected != keptSelected {
			t.Fatalf("adding second feed unexpectedly overwrote valid selected exit: %q -> %q", keptSelected, e.doc.Policy.Selected)
		}

		// 删除非选中订阅 id2 不得改变原有效选择
		if _, err := e.handle(command{Op: "deleteFeed", ID: id2}); err != nil {
			t.Fatal(err)
		}
		if e.doc.Policy.Selected != keptSelected || len(globalCandidates(e)) == 0 {
			t.Fatalf("deleting unrelated feed broke valid global exit")
		}

		// 普通替换刷新 id1（旧出口仍有效）不得改变有效选择
		prev, err := e.handle(command{Op: "previewFile", ID: id1, Name: "订阅一", Text: subWithSelect})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.handle(command{Op: "applyPreview", ID: prev.(event)["token"].(string), Name: "订阅一"}); err != nil {
			t.Fatal(err)
		}
		if e.doc.Policy.Selected != keptSelected {
			t.Fatalf("ordinary refresh altered valid global exit")
		}

		// 规则模式与直连模式不受影响
		if _, err := e.handle(command{Op: "mode", Mode: "rule"}); err != nil {
			t.Fatal(err)
		}
		if cands := globalCandidates(e); len(cands) == 0 {
			t.Fatal("rule mode should keep valid candidates")
		}
		if _, err := e.handle(command{Op: "mode", Mode: "direct"}); err != nil {
			t.Fatal(err)
		}
		if cands := globalCandidates(e); len(cands) != 1 || cands[0] != policy.Direct {
			t.Fatalf("direct mode should stay DIRECT, got %v", cands)
		}
	})
}
