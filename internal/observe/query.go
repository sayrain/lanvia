package observe

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Query struct {
	Aliases   map[string]string `json:"-"`
	Section   string            `json:"section"` // summary, stats, connections, logs, full
	Period    string            `json:"period"`  // today, yesterday, week, month, total
	Search    string            `json:"search"`
	Rule      string            `json:"rule,omitempty"`
	Source    string            `json:"source,omitempty"`
	Exit      string            `json:"exit"`
	Network   string            `json:"network"`
	Group     string            `json:"group"`
	Sort      string            `json:"sort"`
	Ascending bool              `json:"ascending"`
	Level     string            `json:"level"`
	Kind      string            `json:"kind"`
	Offset    int               `json:"offset"`
	Limit     int               `json:"limit"`
}

type Aggregate struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
	Bytes
}

func (q Query) Valid() bool {
	return len(q.Rule) <= 1024 && len(q.Source) <= 256 && len(q.Search) <= 256 && len(q.Sort) <= 16 && len(q.Group) <= 32 && len(q.Level) <= 16 &&
		len(q.Kind) <= 32 && len(q.Exit) <= 32 && len(q.Network) <= 16 &&
		slices.Contains([]string{"", "today", "yesterday", "week", "month", "total"}, q.Period) &&
		slices.Contains([]string{"", "summary", "stats", "connections", "logs", "full"}, q.Section) &&
		q.Offset >= 0 && q.Offset <= 50000 && q.Limit >= 0 && q.Limit <= 5000
}

func (q Query) matches(e Entry) bool {
	// A configuration change can reuse the position of a still-live flow.
	if q.Rule != "" && e.Rule != q.Rule || q.Source != "" && e.Source != q.Source {
		return false
	}
	if q.Exit != "" && e.Exit != q.Exit || q.Network != "" && e.Network != q.Network {
		return false
	}
	if q.Search == "" {
		return true
	}
	if n, ok := strings.CutPrefix(q.Search, "#"); ok {
		if order, err := strconv.Atoi(n); err == nil && order > 0 {
			return e.Order == order
		}
	}
	for _, word := range []string{e.Process, e.Host, e.IP, strconv.Itoa(int(e.Port)), e.Rule, e.Source, e.Group, e.Exit, e.Node, e.Feed, e.Network, e.Ingress} {
		if strings.Contains(strings.ToLower(word), q.Search) || strings.Contains(q.Aliases[word], q.Search) {
			return true
		}
	}
	return false
}
func (q Query) key(e Entry) string {
	var s string
	switch q.Group {
	case "app":
		s = e.Process
	case "node":
		s = e.Node
	case "feed":
		s = e.Feed
	case "exit":
		s = e.Exit
	case "target":
		s = e.Host
		if s == "" {
			s = e.IP
		}
	case "group":
		s = e.Group
	case "rule":
		s = e.Rule
	case "network":
		s = e.Network
	default:
		return ""
	}
	if s == "" {
		return "—"
	}
	return s
}

func (q Query) compare(a, b Entry) int {
	order := 0
	switch q.Sort {
	case "up":
		order = cmp.Compare(a.Up, b.Up)
	case "down":
		order = cmp.Compare(a.Down, b.Down)
	case "bytes":
		order = cmp.Compare(a.Up+a.Down, b.Up+b.Down)
	case "app":
		order = cmp.Compare(a.Process, b.Process)
	case "host":
		order = cmp.Compare(a.Host, b.Host)
	case "duration":
		order = cmp.Compare(b.Started, a.Started)
	case "port":
		order = cmp.Compare(a.Port, b.Port)
	}
	if order == 0 {
		order = cmp.Compare(a.ID, b.ID)
	}
	if q.Ascending {
		return order
	}
	return -order
}

func page[T any](v []T, q Query) []T {
	if q.Section == "full" {
		return v
	}
	offset := min(max(0, q.Offset), len(v))
	size := q.Limit
	if size <= 0 || size > 5000 {
		size = 500
	}
	return v[offset:min(offset+size, len(v))]
}

func (v *View) connections(q Query) {
	if len(v.Connections) == 0 {
		return
	}
	selected := v.Connections[:0]
	var groups map[string]Aggregate
	if q.Group != "" {
		groups = map[string]Aggregate{}
	}
	for _, e := range v.Connections {
		if !q.matches(e) {
			continue
		}
		if key := q.key(e); key != "" {
			row := groups[key]
			row.Key = key
			row.Count++
			row.Add(e.Bytes)
			groups[key] = row
		} else {
			selected = append(selected, e)
		}
		v.Matches++
	}
	if len(groups) > 0 {
		v.GroupCount = len(groups)
		for _, g := range groups {
			v.Groups = append(v.Groups, g)
		}
		slices.SortFunc(v.Groups, func(a, b Aggregate) int {
			n := cmp.Compare(b.Up+b.Down, a.Up+a.Down)
			switch q.Sort {
			case "count":
				n = cmp.Compare(b.Count, a.Count)
			case "up":
				n = cmp.Compare(b.Up, a.Up)
			case "down":
				n = cmp.Compare(b.Down, a.Down)
			}
			if n == 0 {
				n = cmp.Compare(a.Key, b.Key)
			}
			if q.Ascending {
				return -n
			}
			return n
		})
		v.Groups = page(v.Groups, q)
		v.Connections = nil
		return
	}
	slices.SortFunc(selected, q.compare)
	v.Connections = page(selected, q)
}
func (v *View) logs(q Query) {
	out := v.Events[:0]
	for _, e := range v.Events {
		if q.Kind != "" && e.Kind != q.Kind || q.Level != "" && e.Level != q.Level {
			continue
		}
		if q.Search != "" && !strings.Contains(strings.ToLower(e.Kind+" "+e.Level+" "+e.Code), q.Search) {
			continue
		}
		out = append(out, e)
	}
	if q.Section == "logs" {
		v.Matches = len(out)
		if !q.Ascending {
			slices.Reverse(out)
		}
	}
	v.Events = page(out, q)
}
func (b *Ledger) Snapshot(detail bool) View {
	section := "summary"
	if detail {
		section = "full"
	}
	return b.View(Query{Section: section, Period: "today"})
}

// Copy live entries only for the connections page. Sorting, filtering and
// grouping happen outside the accounting lock.
func (b *Ledger) View(q Query) View {
	if !q.Valid() {
		q = Query{}
	}
	now := time.Now()
	q.Search = strings.ToLower(strings.TrimSpace(q.Search))
	b.mu.Lock()
	b.tick(now)
	v := View{Total: b.archive.Total, Active: len(b.active), Rate: b.rate, At: now.Unix(), Section: q.Section}
	stats := q.Section == "stats" || q.Section == "full"
	rows := q.Section == "connections" || q.Section == "full"
	events := q.Section == "logs" || q.Section == "full"
	if rows {
		v.Connections = make([]Entry, 0, len(b.active))
		for _, s := range b.active {
			v.Connections = append(v.Connections, s.entry)
		}
	}
	if events {
		v.Events = slices.Clone(b.events)
	}
	if stats {
		v.Partial = b.archive.Partial
		v.Period = q.Period
		if v.Period == "" {
			v.Period = "today"
		}
		if v.Period == "total" {
			v.Totals = maps.Clone(b.archive.Cumulative)
		}
		if v.Totals == nil {
			v.Totals = map[string]Bytes{}
		}
	}
	today := now.Format(time.DateOnly)
	y := now.AddDate(0, 0, -1).Format(time.DateOnly)
	first := now.AddDate(0, 0, -6).Format(time.DateOnly)
	for _, day := range b.archive.Days {
		if day.Date > today {
			continue
		}
		month := len(day.Date) >= 7 && day.Date[:7] == today[:7]
		if day.Date == today {
			v.Today = day.Bytes
		}
		if day.Date == y {
			v.Yesterday = day.Bytes
		}
		if day.Date >= first {
			v.Week.Add(day.Bytes)
		}
		if month {
			v.Month.Add(day.Bytes)
		}
		if !stats {
			continue
		}
		v.Days = append(v.Days, Day{Date: day.Date, Bytes: day.Bytes})
		if v.Period == "week" && day.Date >= first || v.Period == "month" && month || v.Period == "yesterday" && day.Date == y || v.Period == "today" && day.Date == today {
			for k, n := range day.Totals {
				addTotal(v.Totals, k, n, 4096)
			}
		}
	}
	b.mu.Unlock()
	if rows {
		v.connections(q)
	}
	if events {
		v.logs(q)
	}
	return v
}
