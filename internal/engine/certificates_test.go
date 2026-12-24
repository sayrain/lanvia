package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lanvia/internal/catalog"
	"lanvia/internal/observe"
	"lanvia/internal/store"
	"lanvia/internal/vpn"
)

func TestStrictFeedCertificates(t *testing.T) {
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
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	source := fmt.Sprintf("mixed-port: 8090\nmode: rule\nsecret: secret-value\nproxies:\n"+
		"- {name: Alpha, type: trojan, server: 127.0.0.1, port: %d, password: test-secret, servername: wrong.test, skip-cert-verify: true}\n"+
		"- {name: Beta, type: http, server: 127.0.0.1, port: 4022, tls: true, skip-cert-verify: true}\n"+
		"- {name: Gamma, type: socks5, server: 127.0.0.1, port: 4023}\n"+
		"- {name: Delta, type: trojan, server: 127.0.0.1, port: 4024, password: mock}\n"+
		"rules: ['DOMAIN,example.test,Alpha','MATCH,DIRECT']", server.Listener.Addr().(*net.TCPAddr).Port)
	run := func(c command) any {
		t.Helper()
		v, err := e.handle(c)
		if err != nil {
			t.Fatal(c.Op, err)
		}
		return v
	}
	apply := func(name string) string {
		p := run(command{Op: "previewFile", Name: name, Text: source}).(event)
		return run(command{Op: "applyPreview", ID: p["token"].(string)}).(string)
	}
	id := apply("first")
	apply("second")
	f := e.doc.Feeds[0]
	sealed, _ := f.SealedSource()
	before := slices.Clone(f.Parsed.Nodes)
	other := e.doc.Feeds[1].Parsed.Nodes[0]
	probe := func() string {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		return e.router.Plan().Index.Nodes[before[0].ID].Probe(ctx, catalog.Network{}, false).Error
	}
	if probe() != "" {
		t.Fatal("fixture did not reproduce the subscription's existing skip setting")
	}
	review := command{Op: "reviewTLS", ID: id, Generation: e.generation, Query: observe.Query{Limit: 1}}
	v := run(review).(event)
	if !slices.Equal(v["names"].([]string), []string{"Alpha"}) || v["count"] != 2 {
		t.Fatal("wrong affected nodes")
	}
	review.Query.Offset = 1
	v = run(review).(event)
	raw, _ := json.Marshal(v)
	if !slices.Equal(v["names"].([]string), []string{"Beta"}) || strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "127.0.0.1") {
		t.Fatal("invalid review details")
	}
	act := command{Op: "strictFeedTLS", ID: id, On: true, Generation: e.generation}
	for _, invalid := range []command{{Op: act.Op, ID: id, Generation: e.generation}, {Op: act.Op, ID: "missing", Generation: e.generation, On: true}, {Op: act.Op, ID: id, Generation: e.generation - 1, On: true}} {
		if _, err := e.handle(invalid); err == nil {
			t.Fatal("invalid approval accepted")
		}
	}
	e.running[id] = true
	if _, err := e.handle(act); err != vpn.Busy {
		t.Fatal("raced a refresh", err)
	}
	delete(e.running, id)
	e.running[before[0].ID] = true
	if _, err := e.handle(act); err != vpn.Busy {
		t.Fatal("raced an affected probe", err)
	}
	delete(e.running, before[0].ID)
	var closed, unaffected bool
	e.book.Begin(observe.Entry{Host: "example.test", Port: 443, Network: "tcp", Group: before[0].ID, Node: before[0].ID, Feed: id}, func() { closed = true })
	ordinary := e.book.Begin(observe.Entry{Host: "other.test", Port: 443, Network: "tcp", Group: "DIRECT", Exit: "DIRECT"}, func() { unaffected = true })
	defer ordinary.Finish()
	e.health[before[0].ID] = catalog.Health{Latency: 22}
	e.health[other.ID] = catalog.Health{Latency: 33}
	run(act)
	if !closed || unaffected {
		t.Fatal("must revoke precisely the sessions using changed nodes")
	}
	if _, err := e.handle(review); err != vpn.Stale {
		t.Fatal("stale review was accepted")
	}
	if err := probe(); err != "probe_certificate" {
		t.Fatal("bad certificate did not stop the strict probe", err)
	}
	after, _ := e.doc.Feeds[0].SealedSource()
	if after != sealed || !slices.Equal(e.doc.Feeds[0].Parsed.Nodes, before) || !e.router.Plan().Index.Nodes[other.ID].Insecure || e.health[before[0].ID].Latency != 0 || e.health[other.ID].Latency != 33 {
		t.Fatal("mutated the source, affected another subscription or kept stale health")
	}
	e.status()
	nodes := ui["nodes"].([]catalog.Node)
	if nodes[0].Insecure || nodes[1].Insecure || nodes[2].TLS || nodes[3].Insecure || !nodes[4].Insecure {
		t.Fatal("state and installed transport disagree")
	}
	check := func(doc store.Document) {
		t.Helper()
		_, idx, _, err := doc.Compile(nil)
		if err != nil || len(idx.Nodes) != 8 || idx.Nodes[before[0].ID].Insecure || !idx.Nodes[other.ID].Insecure || !slices.Equal(doc.Feeds[0].Parsed.Rules, f.Parsed.Rules) {
			t.Fatal("strict subscription was lost on reload", err)
		}
	}
	blob, err := e.doc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := store.Decode(blob)
	if err != nil {
		t.Fatal(err)
	}
	check(doc)
	if ui["undoStrict"] != id {
		t.Fatal("missing certificate warning on undo")
	}
	if _, err := e.handle(command{Op: "undo"}); err != vpn.Stale {
		t.Fatal("generic undo disabled strict verification")
	}
	newer := e.doc.Clone()
	newer.Feeds[0].Updated = 123456
	if err := e.apply(newer, false, true); err != nil {
		t.Fatal(err)
	}
	run(command{Op: "undo", On: true, ID: id, Generation: e.generation})
	if e.doc.Feeds[0].StrictTLS || e.doc.Feeds[0].Updated != 123456 {
		t.Fatal("confirmed undo changed provider data")
	}
	run(command{Op: "undo"})
	check(e.doc)
	replacement := strings.ReplaceAll(source, "8090", "8091")
	preview := run(command{Op: "previewFile", ID: id, Name: "first", Text: replacement}).(event)
	raw, _ = json.Marshal(preview["feed"])
	var meta map[string]any
	if json.Unmarshal(raw, &meta) != nil || meta["strictTLS"] != true || meta["requestedSkip"] != float64(2) {
		t.Fatal("replacement preview did not report the local choice")
	}
	run(command{Op: "applyPreview", ID: preview["token"].(string)})
	check(e.doc)
	if e.doc.Preferences.Port != 8090 {
		t.Fatal("replacement changed local port")
	}
}

func TestStrictChoiceOnDownloadedReplacement(t *testing.T) {
	const header = "proxies:\n- {name: N, type: trojan, server: remote.example, port: 443, password: sample, skip-cert-verify: true}\n"
	f := catalog.Feed{ID: "test", Name: "test", StrictTLS: true, Enabled: true, URL: "https://feed.example/fixture", Text: header}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	next := "mixed-port: 8095\nmode: global\n" + header + "- {name: M, type: trojan, server: other.example, port: 443, password: sample, skip-cert-verify: true}\n"
	if err := parseDownload(&f, next, catalog.Usage{}, true); err != nil || !f.StrictTLS || f.RequestedSkip != 2 || f.Parsed.IgnoredCount() != 0 {
		t.Fatal("refresh reset local choice or counted supported settings as failures", err)
	}
	d := store.Default()
	d.Feeds = []catalog.Feed{f}
	_, idx, _, err := d.Compile(nil)
	if err != nil || len(idx.Nodes) != 2 {
		t.Fatal(err)
	}
	for _, node := range idx.Nodes {
		if node.Insecure {
			t.Fatal("new provider nodes bypassed strict mode")
		}
	}
	if err := parseDownload(&f, "dns: {}\n"+header, catalog.Usage{}, true); err != catalog.Unsafe || !f.StrictTLS || f.Nodes != 2 {
		t.Fatal("unsafe refresh replaced previous feed", err)
	}
	if err := parseDownload(&f, "mixed-port: 8095\nmode: global\n"+strings.ReplaceAll(header, "skip-cert-verify: true", "skip-cert-verify: false"), catalog.Usage{}, true); err != nil || f.RequestedSkip != 0 || !f.StrictTLS {
		t.Fatal("provider dropped its request", err)
	}
	if err := parseDownload(&f, header, catalog.Usage{}, true); err != nil || f.RequestedSkip != 1 || !f.StrictTLS {
		t.Fatal("later refresh dropped enforcement", err)
	}
}

// TestSubscriptionRefreshBlocksTLSDowngrade 验证 P1-02：
// 订阅手动/自动刷新首次引入跳过 TLS 证书验证、把正常验证节点改为跳过、或更换具体跳过节点集合时，
// 必须拒绝静默应用并保留原有安全配置，真实节点 TLS 探测仍强制校验证书；
// 而在风险未扩大、恢复正常验证、已开启本机严格验证或经用户预览显式确认后允许生效。
func TestSubscriptionRefreshBlocksTLSDowngrade(t *testing.T) {
	// 启动真实自签 TLS 节点目标服务器，用于验证最终生效连接是否真的执行 TLS 校验（非仅检查中间标志）
	badCertNode := httptest.NewTLSServer(http.NotFoundHandler())
	defer badCertNode.Close()
	nodePort := badCertNode.Listener.Addr().(*net.TCPAddr).Port

	var body atomic.Value
	srv, pool := makeFeedTLSServer(t, "feed-tls.example.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body.Load().(string)))
	}))

	newTestEngine := func(tb testing.TB, root string, initialText string, strictTLS bool, persistKey string) (*Engine, *[]event) {
		tb.Helper()
		var replies []event
		e := newEngine(root, func(ev event) {
			if ev["event"] == "response" {
				replies = append(replies, ev)
			}
		})
		if err := e.start(persistKey); err != nil {
			tb.Fatal(err)
		}
		tb.Cleanup(func() { e.close() })
		if initialText != "" {
			feed := catalog.Feed{
				ID:        "feed-tls",
				Name:      "证书回归订阅",
				Enabled:   true,
				Remote:    true,
				StrictTLS: strictTLS,
				Interval:  1,
				URL:       "https://feed-tls.example.test/sub.yaml",
				Text:      initialText,
			}
			if err := feed.Validate(); err != nil {
				tb.Fatal(err)
			}
			doc := e.doc.Clone()
			doc.Feeds = []catalog.Feed{feed}
			if err := e.apply(doc, false, true); err != nil {
				tb.Fatal(err)
			}
		}
		// 注入离线受控网络解析与拨号（仅允许访问本地模拟订阅服务器与本地模拟节点）
		e.network.RootCAs = pool
		e.network.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "feed-tls.example.test" {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			if host == "node-a.example.test" || host == "node-b.example.test" {
				return []netip.Addr{netip.MustParseAddr("93.184.216.35")}, nil
			}
			return nil, catalog.Unsafe
		}
		e.network.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "93.184.216.34:443" {
				return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			}
			if addr == fmt.Sprintf("93.184.216.35:%d", nodePort) {
				return (&net.Dialer{}).DialContext(ctx, network, badCertNode.Listener.Addr().String())
			}
			return nil, catalog.Unsafe
		}
		plan := *e.router.Plan()
		plan.Network = e.network
		e.router.Update(&plan)
		return e, &replies
	}

	probeNode := func(e *Engine, name string) string {
		t.Helper()
		for _, n := range e.router.Plan().Index.Nodes {
			if n.Name == name {
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				return n.Probe(ctx, e.network, true).Error
			}
		}
		t.Fatalf("node %s not found in router plan", name)
		return ""
	}

	runRefresh := func(e *Engine, replies *[]event, ticket string) string {
		t.Helper()
		before := len(*replies)
		if _, err := e.handle(command{Op: "refresh", ID: "feed-tls", Ticket: ticket}); err != deferred {
			t.Fatalf("refresh %s did not defer: %v", ticket, err)
		}
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(5 * time.Second):
			t.Fatalf("refresh %s timed out", ticket)
		}
		if len(*replies) <= before {
			t.Fatalf("missing refresh reply for %s", ticket)
		}
		if errCode, ok := (*replies)[len(*replies)-1]["error"].(string); ok {
			return errCode
		}
		return ""
	}

	yamlStrictAB := fmt.Sprintf(`proxies:
  - {name: NodeA, type: trojan, server: node-a.example.test, port: %d, password: p1, servername: wrong.test}
  - {name: NodeB, type: trojan, server: node-b.example.test, port: %d, password: p2, servername: wrong.test}
rules:
  - MATCH,NodeA
`, nodePort, nodePort)

	yamlSkipA := fmt.Sprintf(`proxies:
  - {name: NodeA, type: trojan, server: node-a.example.test, port: %d, password: p1, servername: wrong.test, skip-cert-verify: true}
  - {name: NodeB, type: trojan, server: node-b.example.test, port: %d, password: p2, servername: wrong.test}
rules:
  - MATCH,NodeA
`, nodePort, nodePort)

	yamlSkipB := fmt.Sprintf(`proxies:
  - {name: NodeA, type: trojan, server: node-a.example.test, port: %d, password: p1, servername: wrong.test}
  - {name: NodeB, type: trojan, server: node-b.example.test, port: %d, password: p2, servername: wrong.test, skip-cert-verify: true}
rules:
  - MATCH,NodeA
`, nodePort, nodePort)

	yamlSkipAPlusExtra := fmt.Sprintf(`proxies:
  - {name: NodeA, type: trojan, server: node-a.example.test, port: %d, password: p1, servername: wrong.test, skip-cert-verify: true}
  - {name: NodeB, type: trojan, server: node-b.example.test, port: %d, password: p2, servername: wrong.test}
  - {name: NodeC, type: socks5, server: node-b.example.test, port: 4444}
rules:
  - MATCH,NodeA
`, nodePort, nodePort)

	t.Run("同名节点的证书例外仅限原服务", func(t *testing.T) {
		for _, tc := range []struct{ name, old, next string }{
			{"server", "node-a.example.test", "node-b.example.test"},
			{"SNI", "wrong.test", "new.test"},
			{"port", fmt.Sprintf("port: %d", nodePort), fmt.Sprintf("port: %d", nodePort%65535+1)},
			{"protocol", "type: trojan", "type: https, username: test"},
			{"transport", "type: trojan", "type: trojan, network: grpc"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e, replies := newTestEngine(t, t.TempDir(), yamlSkipA, false, "")
				original := e.doc.Feeds[0].Parsed.Nodes[0]
				if probeNode(e, "NodeB") != "probe_certificate" {
					t.Fatal("strict control unexpectedly accepted the certificate")
				}
				replacement := strings.Replace(yamlSkipA, tc.old, tc.next, 1)
				body.Store(replacement)
				if code := runRefresh(e, replies, "moved"); code != "tls_downgrade" {
					t.Fatalf("same label, changed %s: refresh returned %q", tc.name, code)
				}
				if e.router.Plan().Index.Nodes[original.ID] != original || e.doc.Feeds[0].Parsed.Nodes[0] != original {
					t.Fatal("blocked refresh changed the saved or live endpoint")
				}
				p, err := e.handle(command{Op: "previewFile", ID: "feed-tls", Name: "test", Text: replacement})
				if err != nil || p.(event)["tlsDowngraded"] != 1 {
					t.Fatal("replacement preview did not warn about the new endpoint", err)
				}
				apply := command{Op: "applyPreview", ID: p.(event)["token"].(string)}
				if _, err := e.handle(apply); err != catalog.Unsafe {
					t.Fatal("unconfirmed exception was applied", err)
				}
				apply.On = true
				if _, err := e.handle(apply); err != nil || e.router.Plan().Index.Nodes[original.ID] == original {
					t.Fatal("explicitly approved replacement was not installed", err)
				}
			})
		}
	})

	t.Run("地址大小写和等价默认SNI不要求重复确认", func(t *testing.T) {
		before := strings.Replace(yamlSkipA, "servername: wrong.test, ", "", 1)
		e, replies := newTestEngine(t, t.TempDir(), before, false, "")
		body.Store(strings.NewReplacer("node-a.example.test", "Node-A.EXAMPLE.TEST.", "password: p1", "password: rotated, sni: node-a.example.test").Replace(before))
		if code := runRefresh(e, replies, "equivalent"); code != "" || e.doc.Feeds[0].Parsed.Nodes[0].Password != "rotated" {
			t.Fatalf("equivalent endpoint could not refresh: %q", code)
		}
	})

	t.Run("批量刷新同时返回已提交、被证书策略拦截和跳过的数量", func(t *testing.T) {
		e, replies := newTestEngine(t, t.TempDir(), yamlStrictAB, true, "")
		next := e.doc.Clone()
		for _, id := range []string{"unapproved", "in-progress"} {
			f := next.Feeds[0]
			f.ID, f.Name, f.StrictTLS, f.URL = id, id, false, "https://feed-tls.example.test/"+id
			next.Feeds = append(next.Feeds, f)
		}
		if err := e.apply(next, false, true); err != nil {
			t.Fatal(err)
		}
		e.running["in-progress"] = true
		body.Store(yamlSkipA)
		if _, err := e.handle(command{Op: "refreshAll", Ticket: "mixed"}); err != deferred {
			t.Fatal(err)
		}
		for e.refreshing != nil {
			select {
			case job := <-e.jobs:
				job(e)
			case <-time.After(5 * time.Second):
				t.Fatal("batch timeout")
			}
		}
		if len(*replies) != 1 {
			t.Fatal("expected one batch response")
		}
		reply := (*replies)[0]
		counts, ok := reply["data"].(event)
		if !ok || reply["ticket"] != "mixed" || reply["error"] != "fetch_failed" ||
			counts["success"] != 1 || counts["failed"] != 1 || counts["skipped"] != 1 {
			t.Fatal("partial result must include all counts", reply)
		}
		feeds := e.doc.Feeds
		node, found := e.router.Plan().Index.Nodes[feeds[0].Parsed.Nodes[0].ID]
		if feeds[0].RequestedSkip != 1 || !found || node.Insecure ||
			feeds[1].Text != yamlStrictAB || len(feeds[1].History) != 1 || feeds[1].History[0].Result != "tls_downgrade" ||
			feeds[2].Text != yamlStrictAB || len(feeds[2].History) != 0 {
			t.Fatal("committed feeds disagree with batch result")
		}
	})

	t.Run("批量刷新拦截同名换地址后可预览原来源", func(t *testing.T) {
		e, _ := newTestEngine(t, t.TempDir(), yamlSkipA, false, "")
		e.doc.Feeds[0].ViaSystem = true
		before := e.doc.Feeds[0]
		body.Store(strings.Replace(yamlSkipA, "node-a.example.test", "node-b.example.test", 1))
		for _, c := range []command{{Op: "refreshAll", Ticket: "batch"}, {Op: "previewURL", ID: before.ID, Ticket: "preview"}} {
			if _, err := e.handle(c); err != deferred {
				t.Fatal(c.Op, err)
			}
			select {
			case job := <-e.jobs:
				job(e)
			case <-time.After(5 * time.Second):
				t.Fatal(c.Op, "timed out")
			}
			current := e.doc.Feeds[0]
			if current.Text != before.Text || len(current.History) == 0 || current.History[0].Result != "tls_downgrade" {
				t.Fatal("batch must retain the original feed and record the reason")
			}
		}
		if e.pending == nil || !e.pending.feed.ViaSystem || e.pending.feed.URL != before.URL || e.tlsDowngraded(e.pending.feed) != 1 {
			t.Fatal("preview must reuse the exact approved source and still require TLS confirmation")
		}
		if _, err := e.handle(command{Op: "applyPreview", ID: e.pending.token}); err != catalog.Unsafe {
			t.Fatal("preview bypassed the approval guard", err)
		}
		if _, err := e.handle(command{Op: "previewURL", ID: before.ID, Name: "new", Link: "https://feed-tls.example.test/other"}); err != deferred {
			t.Fatal(err)
		}
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(5 * time.Second):
			t.Fatal("replacement URL timed out")
		}
		if e.pending == nil || e.pending.feed.URL == before.URL || e.pending.feed.ViaSystem {
			t.Fatal("a new address inherited local proxy permission")
		}
	})

	t.Run("首次降级拦截后可直接启用严格验证并重新刷新", func(t *testing.T) {
		e, replies := newTestEngine(t, t.TempDir(), yamlStrictAB, false, "")
		body.Store(yamlSkipA)
		if code := runRefresh(e, replies, "first"); code != "tls_downgrade" || e.doc.Feeds[0].RequestedSkip != 0 {
			t.Fatal("expected a blocked first exception", code)
		}
		if _, err := e.handle(command{Op: "strictFeedTLS", ID: "feed-tls", On: true, Generation: e.generation}); err != nil {
			t.Fatal("cannot protect a feed before its first exception", err)
		}
		if code := runRefresh(e, replies, "retry"); code != "" || !e.doc.Feeds[0].StrictTLS || e.doc.Feeds[0].RequestedSkip != 1 {
			t.Fatal("strict retry must apply the new feed", code)
		}
		if got := probeNode(e, "NodeA"); got != "probe_certificate" {
			t.Fatal("strict retry must reject the untrusted certificate", got)
		}
	})

	t.Run("正常验证节点手动与自动刷新变为跳过验证必须阻断并保持真实TLS校验", func(t *testing.T) {
		root := t.TempDir()
		e, replies := newTestEngine(t, root, yamlStrictAB, false, "")
		// 初始真实连接必须校验证书并拒绝自签证书
		if errCode := probeNode(e, "NodeA"); errCode != "probe_certificate" {
			t.Fatalf("initial NodeA must enforce TLS verification, got %q", errCode)
		}

		// 1. 手动刷新将 NodeA 降级为 skip-cert-verify: true
		body.Store(yamlSkipA)
		if errCode := runRefresh(e, replies, "manual-downgrade"); errCode != "tls_downgrade" {
			t.Fatalf("expected tls_downgrade on manual refresh, got %q", errCode)
		}
		// 真实生效连接仍必须强制校验证书
		if errCode := probeNode(e, "NodeA"); errCode != "probe_certificate" {
			t.Fatalf("NodeA silently downgraded after blocked manual refresh: %q", errCode)
		}

		// 2. 定时自动刷新（maintenance）也必须阻断并保留原配置
		e.doc.Feeds[0].Next = time.Now().Add(-time.Minute).Unix()
		e.maintenance()
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(5 * time.Second):
			t.Fatal("scheduled refresh did not run")
		}
		if errCode := probeNode(e, "NodeA"); errCode != "probe_certificate" {
			t.Fatalf("NodeA silently downgraded after scheduled maintenance refresh: %q", errCode)
		}

		// 3. 预览确认流程：未勾选确认（On: false）必须拒绝应用，保留原校验
		prevRes, err := e.handle(command{Op: "previewFile", ID: "feed-tls", Name: "证书回归订阅", Text: yamlSkipA})
		if err != nil {
			t.Fatal(err)
		}
		prev := prevRes.(event)
		if prev["tlsDowngraded"] != 1 {
			t.Fatalf("preview must report tlsDowngraded=1, got %v", prev["tlsDowngraded"])
		}
		token := prev["token"].(string)
		if _, err := e.handle(command{Op: "applyPreview", ID: token, Name: "证书回归订阅", On: false}); err != catalog.Unsafe {
			t.Fatalf("unconfirmed preview with TLS downgrade must be rejected with catalog.Unsafe, got %v", err)
		}
		if errCode := probeNode(e, "NodeA"); errCode != "probe_certificate" {
			t.Fatalf("NodeA downgraded despite rejected applyPreview: %q", errCode)
		}

		// 4. 用户显式确认（On: true）后才允许生效，并且跳过验证真正生效
		if _, err := e.handle(command{Op: "applyPreview", ID: token, Name: "证书回归订阅", On: true}); err != nil {
			t.Fatalf("explicitly confirmed applyPreview failed: %v", err)
		}
		if errCode := probeNode(e, "NodeA"); errCode != "" {
			t.Fatalf("confirmed skip-cert-verify should take effect, got %q", errCode)
		}
	})

	t.Run("跳过验证集合未扩大或恢复正常验证允许刷新，换节点跳过必须拦截", func(t *testing.T) {
		e, replies := newTestEngine(t, t.TempDir(), yamlSkipA, false, "")
		// 1. 已有 NodeA 跳过，新增普通 NodeC（未扩大跳过风险）-> 正常刷新通过
		body.Store(yamlSkipAPlusExtra)
		if errCode := runRefresh(e, replies, "same-risk"); errCode != "" {
			t.Fatalf("normal refresh without expanding skip-cert-verify should succeed, got %q", errCode)
		}
		if len(e.doc.Feeds[0].Parsed.Nodes) != 3 {
			t.Fatalf("expected 3 nodes after normal refresh, got %d", len(e.doc.Feeds[0].Parsed.Nodes))
		}

		// 2. 跳过验证节点总数仍为 1，但从 NodeA 换成 NodeB -> 具体受影响节点变化，必须拦截！
		body.Store(yamlSkipB)
		if errCode := runRefresh(e, replies, "swap-target"); errCode != "tls_downgrade" {
			t.Fatalf("swapping insecure node from NodeA to NodeB must trigger tls_downgrade, got %q", errCode)
		}
		if errCode := probeNode(e, "NodeB"); errCode != "probe_certificate" {
			t.Fatalf("NodeB must still enforce TLS verification after blocked swap, got %q", errCode)
		}

		// 3. NodeA 从跳过验证恢复为正常验证 -> 安全性提升，正常刷新通过！
		body.Store(yamlStrictAB)
		if errCode := runRefresh(e, replies, "upgrade-strict"); errCode != "" {
			t.Fatalf("upgrading node back to normal TLS verification should succeed, got %q", errCode)
		}
		if errCode := probeNode(e, "NodeA"); errCode != "probe_certificate" {
			t.Fatalf("NodeA should now enforce TLS verification, got %q", errCode)
		}

		// 4. 恢复正常后若再次退回跳过验证，必须重新拦截！
		body.Store(yamlSkipA)
		if errCode := runRefresh(e, replies, "re-downgrade"); errCode != "tls_downgrade" {
			t.Fatalf("re-introducing skip-cert-verify after upgrade must trigger tls_downgrade, got %q", errCode)
		}
		if errCode := probeNode(e, "NodeA"); errCode != "probe_certificate" {
			t.Fatalf("NodeA must stay verified after blocked re-downgrade, got %q", errCode)
		}
	})

	t.Run("开启本机严格验证后刷新新增跳过不阻塞且保持强制TLS校验", func(t *testing.T) {
		e, replies := newTestEngine(t, t.TempDir(), yamlStrictAB, true, "")
		body.Store(yamlSkipA)
		if errCode := runRefresh(e, replies, "strict-enabled"); errCode != "" {
			t.Fatalf("strictTLS feed refresh must not be blocked, got %q", errCode)
		}
		if !e.doc.Feeds[0].StrictTLS {
			t.Fatalf("StrictTLS flag was lost after refresh")
		}
		if errCode := probeNode(e, "NodeA"); errCode != "probe_certificate" {
			t.Fatalf("strictTLS feed must keep enforcing real TLS verification, got %q", errCode)
		}
	})

	t.Run("持久化重启重载后刷新降级依然拦截", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "vault")
		key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
		e1, _ := newTestEngine(t, root, yamlStrictAB, false, key)
		e1.close()

		// 重新打开同一数据目录模拟应用重启
		e2, replies2 := newTestEngine(t, root, "", false, key)
		if len(e2.doc.Feeds) != 1 || e2.doc.Feeds[0].ID != "feed-tls" {
			t.Fatalf("reloaded engine did not restore persisted feed: %d", len(e2.doc.Feeds))
		}
		body.Store(yamlSkipA)
		if errCode := runRefresh(e2, replies2, "after-restart"); errCode != "tls_downgrade" {
			t.Fatalf("after restart, TLS downgrade refresh must still be blocked, got %q", errCode)
		}
		if errCode := probeNode(e2, "NodeA"); errCode != "probe_certificate" {
			t.Fatalf("after restart, NodeA must still enforce TLS verification, got %q", errCode)
		}
	})
}
