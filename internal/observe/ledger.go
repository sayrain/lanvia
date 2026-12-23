// Package observe counts client payload exactly once. VPN encapsulation, DNS
// bookkeeping, portal traffic, refreshes and probes are deliberately not billed.
package observe

import (
	"encoding/json"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lanvia/internal/policy"
)

type Bytes struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

func (b *Bytes) Add(v Bytes) { b.Up += v.Up; b.Down += v.Down }

type Day struct {
	Date string `json:"date"`
	Bytes
	Totals map[string]Bytes `json:"totals"`
}
type Archive struct {
	Cumulative map[string]Bytes `json:"cumulative,omitempty"`
	Partial    bool             `json:"partial,omitempty"`
	Days       []Day            `json:"days"`
	Total      Bytes            `json:"total"`
}
type Entry struct {
	Ingress string `json:"ingress,omitempty"`
	ID      uint64 `json:"id"`
	Host    string `json:"host"`
	IP      string `json:"ip"`
	Port    uint16 `json:"port"`
	Network     string `json:"network"`
	Process     string `json:"process"`
	ProcessPath string `json:"processPath,omitempty"`
	Source      string `json:"source"`
	Rule    string `json:"rule"`
	Order   int    `json:"order,omitempty"`
	Group   string `json:"group"`
	Exit    string `json:"exit"`
	Node    string `json:"node"`
	Feed    string `json:"feed"`
	Started int64  `json:"started"`
	Bytes
}
type Session struct {
	entry    Entry
	up, down atomic.Int64
	close    func()
	book     *Ledger
	done     sync.Once
}

func (s *Session) Count(up bool, n int) {
	if n <= 0 {
		return
	}
	if now := time.Now(); now.Unix() >= s.book.boundary.Load() {
		s.book.mu.Lock()
		s.book.rotate(now)
		s.book.mu.Unlock()
	}
	if up {
		s.up.Add(int64(n))
	} else {
		s.down.Add(int64(n))
	}
}
func (s *Session) Finish() {
	s.done.Do(func() {
		b := s.book
		b.mu.Lock()
		defer b.mu.Unlock()
		b.settle(s, b.rotate(time.Now()))
		delete(b.active, s.entry.ID)
	})
}

type counted struct {
	net.Conn
	s *Session
}

func (c *counted) Read(buf []byte) (int, error) {
	n, e := c.Conn.Read(buf)
	c.s.Count(false, n)
	return n, e
}
func (c *counted) Write(buf []byte) (int, error) {
	n, e := c.Conn.Write(buf)
	c.s.Count(true, n)
	return n, e
}
func (c *counted) Close() error { e := c.Conn.Close(); c.s.Finish(); return e }
func (c *counted) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return nil
}

type Event struct {
	At    int64  `json:"at"`
	Kind  string `json:"kind"`
	Level string `json:"level"`
	Code  string `json:"code"`
}
type View struct {
	At          int64            `json:"at"`
	Section     string           `json:"section,omitempty"`
	Period      string           `json:"period,omitempty"`
	Matches     int              `json:"matches,omitempty"`
	Groups      []Aggregate      `json:"groups,omitempty"`
	GroupCount  int              `json:"groupCount,omitempty"`
	Partial     bool             `json:"partial,omitempty"`
	Active      int              `json:"active"`
	Rate        Bytes            `json:"rate"`
	Today       Bytes            `json:"today"`
	Yesterday   Bytes            `json:"yesterday"`
	Week        Bytes            `json:"week"`
	Month       Bytes            `json:"month"`
	Total       Bytes            `json:"total"`
	Totals      map[string]Bytes `json:"totals,omitempty"`
	Connections []Entry          `json:"connections,omitempty"`
	Events      []Event          `json:"events,omitempty"`
	HistorySize int              `json:"historySize,omitempty"`
	Days        []Day            `json:"days,omitempty"`
}
type Ledger struct {
	started        chan struct{}
	mu             sync.Mutex
	serial         uint64
	active         map[uint64]*Session
	events         []Event
	archive        Archive
	last           time.Time
	baseline, rate Bytes
	days, limit    int
	budget         int
	scope          string
	revision       uint64
	bucket         time.Time
	boundary       atomic.Int64
}

func New(archive Archive) *Ledger {
	now := time.Now()
	if archive.Cumulative == nil {
		archive.Cumulative = map[string]Bytes{}
		var reconstructed Bytes
		for _, d := range archive.Days {
			reconstructed.Add(d.Bytes)
			for key, delta := range d.Totals {
				addTotal(archive.Cumulative, key, delta, 1536)
			}
		}
		if reconstructed != archive.Total {
			archive.Partial = true
		}
	}
	b := &Ledger{started: make(chan struct{}, 1), active: map[uint64]*Session{}, archive: archive, days: 31, limit: 500, budget: 8 << 20, scope: "all", last: now, baseline: archive.Total}
	b.setBucket(now)
	return b
}

func (b *Ledger) Configure(days, limit int) {
	b.Retention(days, limit, 8, "all")
}
func (b *Ledger) Retention(days, limit, mb int, scope string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if scope == "" {
		scope = "all"
	}
	if mb == 0 {
		mb = 8
	}
	if b.scope != scope || b.days != days || b.budget != mb<<20 {
		b.revision++
	}
	b.days = max(1, min(366, days))
	b.budget = max(1, min(32, mb)) << 20
	b.scope = scope
	b.limit = max(0, min(5000, limit))
	if len(b.events) > b.limit {
		b.events = slices.Clone(b.events[len(b.events)-b.limit:])
	}
	if scope != "all" {
		discard := func(k string, _ Bytes) bool { return scope != "exits" || !strings.HasPrefix(k, "exit:") }
		maps.DeleteFunc(b.archive.Cumulative, discard)
		for _, day := range b.archive.Days {
			maps.DeleteFunc(day.Totals, discard)
		}
		if b.archive.Total != (Bytes{}) {
			b.archive.Partial = true
		}
	}
	b.rotate(time.Now())
}

func (b *Ledger) setBucket(now time.Time) {
	b.bucket = now
	y, m, d := now.Date()
	b.boundary.Store(time.Date(y, m, d+1, 0, 0, 0, 0, now.Location()).Unix())
}
func (b *Ledger) rotate(now time.Time) *Day {
	if now.Unix() >= b.boundary.Load() || now.Before(b.bucket) && now.Format(time.DateOnly) != b.bucket.Format(time.DateOnly) {
		old := b.today(b.bucket)
		for _, s := range b.active {
			b.settle(s, old)
		}
		b.setBucket(now)
		b.revision++
	}
	return b.today(now)
}
func (b *Ledger) Begin(e Entry, close func()) *Session {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.serial++
	e.ID = b.serial
	e.Started = time.Now().Unix()
	if e.Process == "" {
		e.Process = "未知应用"
	}
	s := &Session{book: b, entry: e, close: close}
	b.active[e.ID] = s
	if len(b.active) == 1 {
		select {
		case b.started <- struct{}{}:
		default:
		}
	}
	return s
}
func (b *Ledger) Wrap(c net.Conn, d policy.Destination, r policy.Decision, exit, node, feed, ip string) net.Conn {
	e := Entry{Ingress: d.Ingress, Host: d.Host, IP: ip, Port: d.Port, Network: d.Network, Process: d.Process, ProcessPath: d.ProcessPath, Source: r.Source, Rule: r.Rule, Order: r.Order, Group: r.Target, Exit: exit, Node: node, Feed: feed}
	return &counted{c, b.Begin(e, func() { c.Close() })}
}
func (b *Ledger) Close(id uint64) bool {
	b.mu.Lock()
	s := b.active[id]
	b.mu.Unlock()
	if s == nil {
		return false
	}
	s.close()
	s.Finish()
	return true
}
func (b *Ledger) Drop(exit string) {
	b.DropIf(func(e Entry) bool { return exit == "" || e.Exit == exit })
}

func (b *Ledger) DropIf(revoke func(Entry) bool) {
	b.ReviewRoutes(func(e Entry) (int, bool) { return e.Order, !revoke(e) })
}

// ReviewRoutes updates rule numbers for surviving connections and closes
// revoked connections outside the ledger lock.
func (b *Ledger) ReviewRoutes(review func(Entry) (order int, keep bool)) {
	b.mu.Lock()
	pending := make([]*Session, 0)
	for _, s := range b.active {
		if order, keep := review(s.entry); keep {
			s.entry.Order = order
		} else {
			pending = append(pending, s)
		}
	}
	b.mu.Unlock()
	for _, s := range pending {
		s.close()
		s.Finish()
	}
}
func (b *Ledger) today(now time.Time) *Day {
	days := b.archive.Days
	date := now.Format(time.DateOnly)
	earliest := now.AddDate(0, 0, 1-b.days).Format(time.DateOnly)
	for len(days) > 0 && days[0].Date < earliest {
		days[0] = Day{}
		b.revision++
		days = days[1:]
	}
	if len(days) == 0 || days[len(days)-1].Date != date {
		for i := range days {
			if days[i].Date == date {
				b.archive.Days = days
				return &days[i]
			}
		}
		days = append(days, Day{Date: date, Totals: map[string]Bytes{}})
	}
	if len(days) > b.days {
		days = slices.Clone(days[len(days)-b.days:])
		b.revision++
	}
	b.archive.Days = days
	return &days[len(days)-1]
}
func addTotal(totals map[string]Bytes, id string, delta Bytes, cap int) {
	if _, ok := totals[id]; !ok && len(totals) >= cap && !strings.HasPrefix(id, "exit:") {
		prefix, _, _ := strings.Cut(id, ":")
		id = prefix + ":other"
	}
	n := totals[id]
	n.Add(delta)
	totals[id] = n
}
func (b *Ledger) settle(s *Session, d *Day) {
	u, v := s.up.Load(), s.down.Load()
	delta := Bytes{u - s.entry.Up, v - s.entry.Down}
	if delta == (Bytes{}) {
		return
	}
	s.entry.Bytes = Bytes{u, v}
	d.Bytes.Add(delta)
	b.archive.Total.Add(delta)
	b.revision++
	if b.scope == "summary" {
		return
	}
	if d.Totals == nil {
		d.Totals = map[string]Bytes{}
	}
	if b.archive.Cumulative == nil {
		b.archive.Cumulative = map[string]Bytes{}
	}
	add := func(category, key string) {
		if key == "" {
			return
		}
		if len(key) > 128 {
			key = "other"
		}
		id := category + ":" + key
		addTotal(d.Totals, id, delta, 768)
		addTotal(b.archive.Cumulative, id, delta, 1536)
	}
	add("exit", s.entry.Exit)
	if b.scope != "all" {
		return
	}
	add("app", s.entry.Process)
	add("node", s.entry.Node)
	add("feed", s.entry.Feed)
}
func (b *Ledger) tick(now time.Time) {
	d := b.rotate(now)
	for _, s := range b.active {
		b.settle(s, d)
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed >= 0.8 {
		total := b.archive.Total
		b.rate = Bytes{int64(float64(total.Up-b.baseline.Up) / elapsed), int64(float64(total.Down-b.baseline.Down) / elapsed)}
		b.last = now
		b.baseline = total
	}
}

// Bound the saved JSON including the 12-byte random nonce and 16-byte tag.
// Evict entire oldest days so per-category numbers keep the same time range.
func (b *Ledger) trim() {
	const overhead = 28
	if len(b.archive.Days) <= 1 {
		return
	}
	raw, _ := json.Marshal(b.archive)
	remaining := len(raw) + overhead
	days := b.archive.Days
	for len(days) > 1 && remaining > b.budget {
		first, _ := json.Marshal(days[0])
		remaining -= len(first) + 1
		days[0] = Day{}
		days = days[1:]
		b.revision++
	}
	b.archive.Days = days
}
func (b *Ledger) copyArchive() Archive {
	out := Archive{Total: b.archive.Total, Partial: b.archive.Partial, Cumulative: maps.Clone(b.archive.Cumulative)}
	for _, d := range b.archive.Days {
		d.Totals = maps.Clone(d.Totals)
		out.Days = append(out.Days, d)
	}
	return out
}
func (b *Ledger) Archive() Archive {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tick(time.Now())
	b.trim()
	return b.copyArchive()
}
func (b *Ledger) Pending(last uint64) (Archive, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tick(time.Now())
	if last == b.revision {
		return Archive{}, last
	}
	b.trim()
	return b.copyArchive(), b.revision
}
func (b *Ledger) Events() []Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.events)
}
func (b *Ledger) Log(kind, level, code string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit == 0 {
		return
	}
	if len(b.events) >= b.limit {
		b.events = b.events[1:]
	}
	b.events = append(b.events, Event{time.Now().Unix(), kind, level, code})
}
func (b *Ledger) Revision() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.revision
}
func (b *Ledger) ForgetTraffic() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.forget()
}
func (b *Ledger) forget() {
	b.tick(time.Now())
	b.archive = Archive{}
	b.revision++
	b.last = time.Now()
	b.baseline = Bytes{}
	b.rate = Bytes{}
}
func (b *Ledger) Clear(logsOnly bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = nil
	if !logsOnly {
		b.forget()
	}
}

func (b *Ledger) Started() <-chan struct{} { return b.started }
func (b *Ledger) NeedsFlush(last uint64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.revision != last || len(b.active) > 0
}
