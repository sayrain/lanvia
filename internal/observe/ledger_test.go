package observe

import (
	"net"
	"sync"
	"testing"
	"time"

	"lanvia/internal/policy"
)

func TestAccountingAndRotation(t *testing.T) {
	yesterday := time.Now().AddDate(0, 0, -1).Format(time.DateOnly)
	book := New(Archive{Days: []Day{{Date: yesterday, Bytes: Bytes{Up: 50}}}, Total: Bytes{Up: 50}})
	book.Configure(7, 2)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			s := book.Begin(Entry{Exit: "VPN", Process: "example", Node: "a", Feed: "f"}, func() {})
			for range 100 {
				s.Count(true, 20)
				s.Count(false, 40)
			}
			book.Snapshot(false)
			s.Finish()
			s.Finish()
		})
	}
	wg.Wait()
	for range 30 {
		book.Log("vpn", "info", "off")
	}
	v := book.Snapshot(true)
	if v.Active != 0 || v.Today.Up != 64000 || v.Today.Down != 128000 || v.Total.Up != 64050 || v.Yesterday.Up != 50 || v.Week.Up != 64050 || v.Totals["node:a"].Up != 64000 || v.Totals["exit:VPN"].Down != 128000 || len(v.Events) != 2 {
		t.Fatal("unexpected accounting", v)
	}
	s := book.Begin(Entry{}, func() {})
	if !book.Close(s.entry.ID) || book.Close(s.entry.ID) {
		t.Fatal("close wrong connection")
	}
	book.Clear(false)
	if book.Snapshot(false).Total.Up != 0 {
		t.Fatal("history")
	}
}
func BenchmarkConnections(b *testing.B) {
	l := New(Archive{})
	for range 10000 {
		l.Begin(Entry{Host: "example.test", Process: "app"}, func() {})
	}
	for b.Loop() {
		l.Snapshot(true)
	}
}

func BenchmarkConnectionQuery(b *testing.B) {
	l := New(Archive{})
	for i := range 10000 {
		l.Begin(Entry{Host: "site.test", Network: "tcp", Process: "Sample", Port: uint16(i + 1), Exit: "PROXY"}, func() {})
	}
	for _, query := range []Query{{Section: "summary"}, {Section: "connections", Limit: 100, Sort: "bytes"}, {Section: "connections", Group: "app", Search: "sample", Limit: 100}} {
		b.Run(query.Section+query.Group, func(b *testing.B) {
			for b.Loop() {
				l.View(query)
			}
		})
	}
}

func TestConnectionPreservesMatchedOrderAndActualExit(t *testing.T) {
	book := New(Archive{})
	left, right := net.Pipe()
	defer right.Close()
	d := policy.Destination{Host: "example.test", Network: "tcp", Port: 443}
	decision := policy.Decision{Rule: "DOMAIN-SUFFIX example.test", Order: 137, Source: "fixture", Target: "failover"}
	flow := book.Wrap(left, d, decision, "PROXY", "second", "fixture", "")
	defer flow.Close()
	decision.Order = 1370
	another := book.Begin(Entry{Order: decision.Order, Rule: decision.Rule, Exit: policy.Direct}, func() {})
	defer another.Finish()
	q := Query{Section: "connections", Search: "#137", Limit: 10}
	view := book.View(q)
	if view.Matches != 1 || len(view.Connections) != 1 {
		t.Fatal("expected exact order", view.Matches)
	}
	row := view.Connections[0]
	if row.Order != 137 || row.Rule != decision.Rule || row.Source != "fixture" || row.Group != "failover" || row.Node != "second" || row.Exit != "PROXY" {
		t.Fatal(row)
	}
	q.Search = "example.test"
	if book.View(q).Matches != 2 {
		t.Fatal("lost text search")
	}
	other := book.Begin(Entry{Order: 137, Rule: decision.Rule, Source: "other"}, func() {})
	defer other.Finish()
	moved := book.Begin(Entry{Order: 137, Rule: "MATCH", Source: decision.Source}, func() {})
	defer moved.Finish()
	q.Search = "#137"
	if book.View(q).Matches != 3 {
		t.Fatal("typed search must retain old positions")
	}
	q.Rule, q.Source = decision.Rule, decision.Source
	if book.View(q).Matches != 1 {
		t.Fatal("link included unrelated flows which reused the number")
	}
}
