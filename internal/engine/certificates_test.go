package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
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
