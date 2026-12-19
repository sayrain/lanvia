package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lanvia/internal/catalog"
	"lanvia/internal/vpn"
)

func TestProbeConcurrencyAndInvalidation(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	var active, high, count atomic.Int64
	e.network = catalog.Network{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		n := active.Add(1)
		count.Add(1)
		defer active.Add(-1)
		for old := high.Load(); n > old; old = high.Load() {
			if high.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}}
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	text.WriteString("proxies:\n")
	for i := 0; i < 72; i++ {
		fmt.Fprintf(&text, "- {name: N%d, type: socks5, server: 127.0.0.1, port: %d}\n", i, 11000+i)
	}
	candidate, err := e.handle(command{Op: "previewFile", Name: "Demo", Text: text.String()})
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.handle(command{Op: "applyPreview", ID: candidate.(event)["token"].(string)})
	if err != nil {
		t.Fatal(err)
	}
	if count.Load() > 0 {
		t.Fatal("probe on import")
	}
	var ids []string
	for _, node := range e.doc.Feeds[0].Parsed.Nodes {
		ids = append(ids, node.ID)
	}
	for _, batch := range [][]string{ids[:36], ids[36:]} {
		if _, err = e.handle(command{Op: "probe", IDs: batch}); err != deferred {
			t.Fatal(err)
		}
		if _, err = e.handle(command{Op: "probe", IDs: batch}); err != vpn.Busy {
			t.Fatal("duplicate probe")
		}
	}
	jobs := 0
	for len(e.running) > 0 {
		select {
		case job := <-e.jobs:
			job(e)
			jobs++
		case <-time.After(3 * time.Second):
			t.Fatal("lost jobs")
		}
	}
	t.Logf("probes=%d peak=%d updates=%d health=%d", count.Load(), high.Load(), jobs, len(e.health))
	if high.Load() > 6 || count.Load() != 72 || jobs > 12 || len(e.health) != 72 {
		t.Errorf("probes=%d peak=%d updates=%d health=%d", count.Load(), high.Load(), jobs, len(e.health))
	}
	next := strings.Replace(text.String(), "11000", "13000", 1)
	candidate, err = e.handle(command{Op: "previewFile", ID: id.(string), Name: "edited", Text: next})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.handle(command{Op: "applyPreview", ID: candidate.(event)["token"].(string)}); err != nil {
		t.Fatal(err)
	}
	if _, exists := e.health[ids[0]]; exists || len(e.health) != 71 {
		t.Error("latency reused for changed endpoint")
	}
	if _, err = e.handle(command{Op: "deleteFeed", ID: id.(string)}); err != nil {
		t.Fatal(err)
	}
	if len(e.health) != 0 {
		t.Error("orphan latency measurements")
	}
}

func TestProbeFakeIPBatch(t *testing.T) {
	const size = 18
	var response event
	e := newEngine(t.TempDir(), func(v event) {
		if v["event"] == "response" && v["op"] == "probe" && v["ticket"] == "batch" {
			response = v
		}
	})
	defer e.close()
	var text strings.Builder
	text.WriteString("proxies:\n")
	wantLookups := map[string]int{}
	for i := range size {
		host := fmt.Sprintf("relay%d.provider.example", i)
		wantLookups[host] = 1
		fmt.Fprintf(&text, "- {name: hidden-node-%d, type: trojan, server: %s, port: 443, password: hidden-password}\n", i, host)
	}
	feed := catalog.Feed{ID: "fixture", Name: "Demo", Enabled: true, URL: "https://provider.example/hidden-token", Text: text.String()}
	if err := feed.Validate(); err != nil {
		t.Fatal(err)
	}
	e.doc.Feeds = []catalog.Feed{feed}
	var mu sync.Mutex
	lookups := map[string]int{}
	var dials atomic.Int64
	e.network = catalog.Network{
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			mu.Lock()
			lookups[host]++
			mu.Unlock()
			return []netip.Addr{netip.MustParseAddr("198.18.0.42")}, nil
		},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, catalog.FetchFailed
		},
	}
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, node := range feed.Parsed.Nodes {
		ids = append(ids, node.ID)
	}
	if _, err := e.handle(command{Op: "probe", IDs: ids, Ticket: "batch"}); err != deferred {
		t.Fatal(err)
	}
	timeout := time.After(3 * time.Second)
	for response == nil {
		select {
		case job := <-e.jobs:
			job(e)
		case <-timeout:
			t.Fatal("missing probe response")
		}
	}
	if !maps.Equal(lookups, wantLookups) || dials.Load() != 0 {
		t.Fatalf("expected one lookup per node and no dials, got %v and %d dials", lookups, dials.Load())
	}
	data, _ := response["data"].(event)
	reasons, _ := data["reasons"].(map[string]int)
	if response["error"] != nil || data["failed"] != size || !maps.Equal(reasons, map[string]int{"probe_fake_ip": size}) {
		t.Errorf("expected %d failures attributed only to Fake-IP", size)
	}
	for _, id := range ids {
		if h := e.health[id]; h.Error != "probe_fake_ip" || h.Latency != 0 || h.Checked == 0 {
			t.Error("missing or misclassified Fake-IP health result")
			break
		}
	}
	output, err := json.Marshal([]any{response, e.health, e.book.Events()})
	if err != nil {
		t.Fatal(err)
	}
	report := string(output)
	for _, secret := range []string{"hidden-node-", "provider.example", "198.18.0.42", "hidden-password", "hidden-token"} {
		if strings.Contains(report, secret) {
			t.Fatal("probe failure exposed node or subscription details")
		}
	}
}

func TestRefreshAllVisitsEveryEnabledRemote(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	var lookups atomic.Int64
	e.network = catalog.Network{Lookup: func(context.Context, string) ([]netip.Addr, error) {
		lookups.Add(1)
		return nil, catalog.FetchFailed
	}}
	for i := 0; i < 18; i++ {
		f := catalog.Feed{ID: fmt.Sprintf("f%d", i), Name: "Test", Enabled: i < 17, URL: "https://sample.example.test/fixture", Text: "proxies: [{name: A, type: socks5, server: example.test, port: 11000}]"}
		if err := f.Validate(); err != nil {
			t.Fatal(err)
		}
		e.doc.Feeds = append(e.doc.Feeds, f)
	}
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	_, err := e.handle(command{Op: "refreshAll", Ticket: "batch"})
	for len(e.running) > 0 {
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(time.Second):
			t.Fatal("stuck queue")
		}
	}
	if lookups.Load() != 17 || err != deferred {
		t.Fatalf("refreshes=%d expected=17 result=%v", lookups.Load(), err)
	}
	for i, f := range e.doc.Feeds {
		if len(f.Parsed.Nodes) != 1 || (i < 17 && (len(f.History) != 1 || f.History[0].Result != "fetch_failed")) || (i == 17 && len(f.History) != 0) {
			t.Fatal("bad history", i)
		}
	}
}
