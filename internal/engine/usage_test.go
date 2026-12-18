package engine

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"lanvia/internal/catalog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lanvia/internal/observe"
	"lanvia/internal/store"
)

func TestUsageOptOutAndClear(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Lanvia")
	var output event
	e := newEngine(root, func(v event) { output = v })
	if err := e.start(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{12}, 32))); err != nil {
		t.Fatal(err)
	}
	defer e.close()
	sample := e.book.Begin(observe.Entry{Host: "restricted.example.test", Process: "private-client", Exit: "VPN"}, func() {})
	defer sample.Finish()
	sample.Count(true, 42)
	e.flush()
	query := observe.Query{Section: "stats", Period: "total"}
	stats, err := e.handle(command{Op: "view", Query: query})
	if err != nil || stats.(observe.View).HistorySize < 28 || stats.(observe.View).Totals["app:private-client"].Up != 42 {
		t.Fatal("missing traffic")
	}
	file := filepath.Join(root, "traffic.lv")
	encoded, err := os.ReadFile(file)
	if err != nil || bytes.Contains(encoded, []byte("private-client")) {
		t.Fatal("unsealed history")
	}
	before, _ := os.Stat(file)
	e.flush()
	after, _ := os.Stat(file)
	if !os.SameFile(before, after) {
		t.Fatal("unchanged history rewritten")
	}
	p := e.doc.Preferences
	save := func(p store.Preferences) {
		if _, err := e.handle(command{Op: "preferences", Preferences: p}); err != nil {
			t.Fatal(err)
		}
	}
	p.Scope = "exits"
	save(p)
	data, _ := json.Marshal(e.vault.History())
	if bytes.Contains(data, []byte("private-client")) || !bytes.Contains(data, []byte("exit:VPN")) {
		t.Fatal("history did not shrink immediately")
	}
	p.History = false
	save(p)
	sample.Count(true, 555)
	e.flush()
	if _, err = os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("history persisted while disabled")
	}
	p.History = true
	save(p)
	sample.Count(true, 22)
	e.flush()
	if e.vault.History().Total.Up != 22 {
		t.Fatal("opt-out data returned")
	}
	_, err = e.handle(command{Op: "watch", Live: false, Query: observe.Query{Section: "connections"}})
	if err != nil || len(output["data"].(observe.View).Connections) != 0 || e.live {
		t.Fatal("hidden summary")
	}
	if _, err = e.handle(command{Op: "view", Query: observe.Query{Period: "bad"}}); err != store.Invalid {
		t.Fatal("invalid query")
	}
	_, err = e.handle(command{Op: "clear", On: true})
	if err != nil {
		t.Fatal(err)
	}
	e.flush()
	if _, err = os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("cleared file recreated")
	}
}

func TestIdleTimerOwnership(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()
	if !e.nextWork().IsZero() {
		t.Fatal("fresh engine polling")
	}
	e.pending = &preview{until: time.Now().Add(3 * time.Minute)}
	if e.nextWork() != e.pending.until {
		t.Fatal("preview uses polling")
	}
	e.pending.until = time.Now().Add(-time.Minute)
	e.maintenance()
	if e.pending != nil || !e.nextWork().IsZero() {
		t.Fatal("expired preview")
	}
	due := time.Now().Add(3 * time.Hour).Unix()
	e.doc.Feeds = []catalog.Feed{{ID: "demo", Enabled: true, Remote: true, Next: due, Interval: 3}}
	if e.nextWork().Unix() != due {
		t.Fatal("wrong schedule")
	}
	e.doc.Feeds[0].Enabled = false
	if !e.nextWork().IsZero() {
		t.Fatal("disabled schedule")
	}
}

func TestVisibleWindowQuiescesAndRestartsOnTraffic(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	watch := func(on bool) {
		if _, err := e.handle(command{Op: "watch", Live: on, Query: observe.Query{Section: "summary"}}); err != nil {
			t.Fatal(err)
		}
	}
	watch(true)
	if e.sampling() || e.nextWork().IsZero() {
		t.Fatal("idle should have only a calendar boundary")
	}
	s := e.book.Begin(observe.Entry{Exit: "DIRECT"}, func() {})
	select {
	case <-e.book.Started():
		e.wakeSampling()
	default:
		t.Fatal("lost connection wakeup")
	}
	if !e.sampling() {
		t.Fatal("connection failed to restart sampling")
	}
	s.Count(false, 1024)
	s.Finish()
	e.traffic()
	watch(false)
	if e.sampling() || !e.nextWork().IsZero() {
		t.Fatal("hidden graph kept a clock")
	}
	watch(true)
	e.sampleUntil = time.Now().Add(-time.Second)
	if e.sampling() {
		t.Fatal("quiet window did not settle")
	}
}
