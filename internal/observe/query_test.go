package observe

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPeriodsPrivacyAndQuota(t *testing.T) {
	now := time.Now()
	b := New(Archive{Days: []Day{
		{Date: now.AddDate(0, 0, -8).Format(time.DateOnly), Bytes: Bytes{Down: 11}, Totals: map[string]Bytes{"feed:f": {Down: 11}}},
		{Date: now.AddDate(0, 0, -1).Format(time.DateOnly), Bytes: Bytes{Down: 20}, Totals: map[string]Bytes{"feed:f": {Down: 20}}},
	}, Total: Bytes{Down: 31}})
	b.Retention(31, 10, 1, "all")
	s := b.Begin(Entry{Host: "not-persisted.internal.test", IP: "10.4.2.1", Process: "fixture", Exit: "VPN", Feed: "f", Node: "n"}, func() {})
	s.Count(false, 30)
	for period, n := range map[string]int64{"week": 50, "total": 61, "yesterday": 20, "today": 30} {
		v := b.View(Query{Section: "stats", Period: period})
		if v.Totals["feed:f"].Down != n || len(v.Connections) > 0 || len(v.Events) > 0 || v.Active != 1 {
			t.Fatal(period, v)
		}
	}
	a, rev := b.Pending(0)
	if rev == 0 || a.Total.Down != 61 {
		t.Fatal("untracked update")
	}
	if more, again := b.Pending(rev); again != rev || len(more.Days) > 0 {
		t.Fatal("idle save")
	}
	for _, scope := range []string{"exits", "summary"} {
		b.Retention(1, 10, 1, scope)
		s.Count(false, 1)
		next, newRev := b.Pending(rev)
		if len(next.Days) != 1 || newRev <= rev || !next.Partial {
			t.Fatal("retention", scope)
		}
		rev = newRev
		raw, _ := json.Marshal(next)
		for _, leak := range []string{"fixture", "feed:f", "node:n", "internal.test", "10.4.2.1"} {
			if strings.Contains(string(raw), leak) {
				t.Fatal("retained", leak, scope)
			}
		}
		if strings.Contains(string(raw), "exit:VPN") != (scope == "exits") {
			t.Fatal("exit scope")
		}
	}
	s.Finish()
	var many Archive
	for i := 60; i > 0; i-- {
		row := Day{Date: now.AddDate(0, 0, -i).Format(time.DateOnly), Totals: map[string]Bytes{}}
		for n := range 740 {
			row.Totals[fmt.Sprintf("app:%04d-service-abcdefghijklmn", n)] = Bytes{Down: 1}
		}
		many.Days = append(many.Days, row)
	}
	b = New(many)
	b.Retention(90, 10, 1, "all")
	capped := b.Archive()
	blob, _ := json.Marshal(capped)
	if len(blob)+28 > 1<<20 || len(capped.Days) < 2 || len(capped.Days) >= 60 {
		t.Fatal("space limit", len(blob), len(capped.Days))
	}
}
func TestDayBoundaryWhileHidden(t *testing.T) {
	b := New(Archive{})
	s := b.Begin(Entry{Exit: "VPN"}, func() {})
	b.setBucket(time.Now().AddDate(0, 0, -1))
	s.down.Store(100)
	s.Count(false, 70)
	s.Finish()
	v := b.Snapshot(false)
	if v.Today.Down != 70 || v.Yesterday.Down != 100 || v.Total.Down != 170 {
		t.Fatal("cross-day double billing", v)
	}
}

func TestQueriesAreScoped(t *testing.T) {
	b := New(Archive{})
	for i := range 45 {
		exit := "PROXY"
		if i%2 == 1 {
			exit = "VPN"
		}
		s := b.Begin(Entry{Host: fmt.Sprintf("host%02d.test", i), Network: "tcp", Process: "sample", Exit: exit, Port: 22}, func() {})
		s.Count(true, i+1)
	}
	b.Log("vpn", "error", "expired")
	b.Log("core", "info", "ready")
	q := Query{Section: "connections", Search: "SampLE", Exit: "VPN", Sort: "up", Limit: 10, Offset: 1}
	v := b.View(q)
	if len(v.Connections) != 10 || v.Connections[0].Up != 42 || v.Active != 45 || v.Matches != 22 || v.Events != nil || len(v.Totals) != 0 {
		t.Fatal("filter", v)
	}
	q.Group = "app"
	q.Offset = 0
	v = b.View(q)
	if len(v.Groups) != 1 || v.Groups[0].Count != 22 || v.Groups[0].Up != 506 || v.Connections != nil {
		t.Fatal("aggregation", v)
	}
	v = b.View(Query{Section: "logs", Level: "error", Search: "exp"})
	if len(v.Events) != 1 || v.Connections != nil || len(v.Days) != 0 {
		t.Fatal("log scope", v)
	}
	v = b.View(Query{})
	if len(v.Connections)+len(v.Events)+len(v.Days)+len(v.Totals)+len(v.Groups) != 0 {
		t.Fatal("summary leaks details")
	}
}
