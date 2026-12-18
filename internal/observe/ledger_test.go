package observe

import (
	"sync"
	"testing"
	"time"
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
