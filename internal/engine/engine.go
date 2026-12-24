// Package engine is the sole owner of mutable application state. Commands,
// completed background operations and gateway notifications are serialized here.
package engine

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"lanvia/internal/build"
	"lanvia/internal/capture"
	"lanvia/internal/catalog"
	"lanvia/internal/forward"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/store"
	"lanvia/internal/vpn"
)

type command struct {
	LAN           *policy.LANConfig `json:"lan"`
	Generation    uint64            `json:"generation"`
	Position      int               `json:"position"`
	Mapping       map[string]string `json:"mapping"`
	batch         bool
	Op            string             `json:"op"`
	API           string             `json:"api"`
	Ticket        string             `json:"ticket"`
	ID            string             `json:"id"`
	Digest        string             `json:"digest"`
	Key           string             `json:"key"`
	Profile       vpn.Profile        `json:"profile"`
	Password      string             `json:"password"`
	Seed          string             `json:"seed"`
	Challenge     uint64             `json:"challenge"`
	Code          string             `json:"code"`
	Text          string             `json:"text"`
	Link          string             `json:"link"`
	Name          string             `json:"name"`
	Interval      int                `json:"interval"`
	Port          int                `json:"port,omitempty"`
	On            bool               `json:"on"`
	Exclusive     bool               `json:"exclusive"`
	Scene         string             `json:"scene"`
	Mode          string             `json:"mode"`
	Selected      string             `json:"selected"`
	Domains       []string           `json:"domains"`
	LocalDNS      policy.LocalDNS    `json:"localDNS"`
	Networks      []string           `json:"networks"`
	Rules         []policy.Rule      `json:"rules"`
	Destination   policy.Destination `json:"destination"`
	Value         json.RawMessage    `json:"value,omitempty"`
	Preferences   store.Preferences  `json:"preferences"`
	Connection    uint64             `json:"connection"`
	IDs           []string           `json:"ids"`
	Query         observe.Query      `json:"query"`
	Detail        bool               `json:"detail"`
	Live          bool               `json:"live"`
}
type event map[string]any
type resolution func(*Engine)
type preview struct {
	feed  catalog.Feed
	until time.Time
	token string
}
type Engine struct {
	pendingRules         *rulePreview
	root                 string
	vault                *store.Vault
	lock                 *os.File
	doc                  store.Document
	localDNS             policy.LocalDNS
	gateway              vpn.Info // current admission only, never part of e.doc
	undo                 *store.Document
	undoKind             string
	undoFeedID           string
	undoAffected         map[string]bool
	undoModePort         bool
	vpn                  *vpn.Manager
	router               *forward.Router
	proxy                *forward.Server
	book                 *observe.Ledger
	health               map[string]catalog.Health
	probeSlots           chan struct{}
	pending              *preview
	restore              *restoration
	generation           uint64
	emit                 func(event)
	ctx                  context.Context
	cancel               context.CancelFunc
	jobs                 chan resolution
	running              map[string]bool
	refreshing           *feedBatch
	fetching             int
	fetchTimeout         time.Duration
	retryAfter           time.Time
	nextFlush            time.Time
	live                 bool
	sampleUntil, nextDay time.Time
	query                observe.Query
	recovered            bool
	first                bool
	lastVPN              vpn.State
	network              catalog.Network
	session              *capture.Session
	tunChanging          bool
	tunRefreshing        bool
	tunRefreshCancel     context.CancelFunc
	tunFailure           string
	sysProxy               capture.SystemProxyLease
	sysProxyChanging       bool
	sysProxyRecovery       bool
	sysProxyPendingRecover bool
	sysProxyEpoch          uint64
	sysProxyFailure        string
	sysProxyDigest         string
	sysProxyPort           uint16
	staleSysProxies        []capture.SystemProxyLease
	names                  *capture.Names
	requestDevice          func(string) (capture.Device, error)
	requestSysProxy        func(string, uint16) (capture.SystemProxyLease, error)
	recoverSysProxy        func(string, uint16) (capture.ProxyRecoverResult, error)
	identifyService        func(string) error
	upgradeService         func(string) error
	inspectLiveProxy       func(uint16) capture.ProxyRecoverResult
	wifiChecking           bool
	leakChecking           bool
	exitRevision           uint64
	leakConfig             *leakCheckConfig
	lastSaved              uint64
	historySize            int
}

func newEngine(root string, emit func(event)) *Engine {
	ctx, cancel := context.WithCancel(context.Background())
	return &Engine{probeSlots: make(chan struct{}, 6), requestDevice: capture.Request, requestSysProxy: capture.RequestSystemProxy, recoverSysProxy: capture.RecoverSystemProxy, identifyService: capture.IdentifyService, upgradeService: capture.UpgradeService, inspectLiveProxy: capture.InspectLiveSystemProxy, root: root, emit: emit, doc: store.Default(), health: map[string]catalog.Health{}, running: map[string]bool{}, jobs: make(chan resolution, 48), ctx: ctx, cancel: cancel, first: true}
}
func (e *Engine) compile(doc store.Document) (*forward.Plan, error) {
	return e.compileFor(doc, e.gateway)
}

func (e *Engine) compileFor(doc store.Document, gateway vpn.Info) (*forward.Plan, error) {
	doc.Policy.Gateway = gateway.Resources
	table, index, remote, err := doc.Compile(e.health)
	if err != nil {
		return nil, err
	}
	table = table.WithLocalDNS(e.localDNS)
	n := e.network
	var expand func(netip.Addr) string
	if e.session != nil {
		state, link := e.vpn.Snapshot()
		// Protect manual ranges during the entire admission hand-off.
		enforce := link != nil || state.Phase == "connecting" || state.Phase == "otp"
		if err := e.session.Check(table.CaptureRanges(enforce, gateway.Grants)); err != nil {
			return nil, err
		}
		n = e.session.Network()
		expand = e.session.Lookup
	}
	n.Restricted = func(host string) bool {
		var state vpn.State
		var active vpn.Link
		if e.vpn != nil {
			state, active = e.vpn.Snapshot()
		}
		d := table.MatchSession(policy.Destination{Host: host}, active != nil, state.Grants)
		return d.Protected || d.Target == policy.Enterprise
	}
	plan := &forward.Plan{Table: table, Index: index, Remote: remote, Network: n, Expand: expand, BlockProxyIPv6: !doc.Preferences.ProxyIPv6}
	// Local DNS and VPN events can rebuild the plan during an outage.
	if e.tunRefreshing {
		plan.PauseNetwork()
	}
	return plan, nil
}
func (e *Engine) unlock(key string) error {
	if e.vault != nil {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 32 {
		return store.Locked
	}
	defer clear(raw)
	v, err := store.Open(e.root, raw)
	if err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(e.root, "core.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return store.Locked
	}
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		lock.Close()
		return vpn.Busy
	}
	d, recovered, err := v.Load()
	if err != nil {
		lock.Close()
		return err
	}
	if !e.first {
		if _, err := os.Stat(filepath.Join(e.root, "settings.lv")); !os.IsNotExist(err) || recovered {
			lock.Close()
			return store.Locked
		}
		if err := v.Save(e.doc); err != nil {
			lock.Close()
			return err
		}
	} else {
		e.doc = d
		e.recovered = recovered
		if recovered {
			e.doc.Policy.Scene = policy.Personal
		}
	}
	e.vault = v
	e.lock = lock
	return nil
}
func (e *Engine) start(key string) error {
	if !e.first {
		return vpn.Busy
	}
	if key != "" {
		if err := e.unlock(key); err != nil {
			return err
		}
	}
	// Normalize old snapshots. The new UI has no manual office/away mode.
	if !e.recovered {
		e.doc.Policy.Scene = policy.Follow
	}
	archive := observe.Archive{}
	if e.vault != nil && e.doc.Preferences.History {
		archive = e.vault.History()
		e.historySize = e.vault.HistorySize()
	}
	e.book = observe.New(archive)
	e.retention(e.doc.Preferences)
	p, err := e.compile(e.doc)
	if err != nil {
		return err
	}
	e.vpn = vpn.New(e.open)
	e.vpn.BeforeConnect = e.admit
	e.router = forward.New(p, e.vpn, e.book)
	e.book.Log("core", "info", "ready")
	e.first = false
	e.nextFlush = time.Now().Add(time.Minute)
	return nil
}
func (e *Engine) open(ctx context.Context, p vpn.Profile, c vpn.Credentials, ask vpn.Prompt) (vpn.Link, error) {
	// 企业网关连接独立于订阅分流；未开启 TUN 时同样预绑定当前物理网卡，确保已连 VPN 后开启 TUN 不会发生回环。
	plan := e.router.Plan()
	dial := plan.Network.Direct
	if plan.Network.Dial == nil {
		dial = capture.PhysicalDial
	}
	l, err := vpn.Open(dial)(ctx, p, c, ask)
	if err != nil {
		return nil, err
	}
	return l, nil
}
func (e *Engine) admit(ctx context.Context, info vpn.Info) error {
	ack := make(chan error, 1)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case e.jobs <- func(e *Engine) {
		if ctx.Err() != nil {
			ack <- ctx.Err()
			return
		}
		// Install the checked table before the manager publishes its link.
		// MatchSession additionally requires that live link and its exact
		// grant set. A test login must never change the running plan.
		next, err := e.compileFor(e.doc, info)
		if err != nil {
			if errors.Is(err, capture.Conflict) {
				ack <- vpn.RouteConflict
			} else {
				ack <- vpn.Denied
			}
			return
		}
		state, _ := e.vpn.Snapshot()
		if !state.Test && ctx.Err() == nil && len(info.Resources) > 0 {
			e.gateway = vpn.Info{Resources: info.Resources, Grants: info.Grants}
			// Stage the new routing epoch. Review live connections only
			// when the manager publishes the authenticated link.
			e.router.ReplaceNetwork(next)
		}
		ack <- ctx.Err()
	}:
	}
	select {
	case result := <-ack:
		return result
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Terminal events can arrive after a disconnect command or be coalesced
// during reconnect. Retire the old table before the next operation.
func (e *Engine) releaseGateway() {
	if len(e.gateway.Resources) == 0 {
		return
	}
	e.gateway = vpn.Info{}
	next, err := e.compile(e.doc)
	if err != nil {
		// Never continue using a TUN path that failed revalidation.
		e.stopTUN(err)
		next, err = e.compile(e.doc)
	}
	if err == nil {
		e.router.Install(next)
	}
}

func (e *Engine) apply(d store.Document, remember, reset bool) error {
	next, err := e.compile(d)
	if err != nil {
		return err
	}
	if e.vault != nil {
		if err = e.vault.Save(d); err != nil {
			return err
		}
	}
	if remember {
		old := e.doc.Clone()
		e.undo = &old
	}
	settingsChanged := e.doc.Preferences != d.Preferences
	if d.Preferences.History != e.doc.Preferences.History {
		// Never persist data collected during an opt-out period.
		e.book.ForgetTraffic()
		e.lastSaved = e.book.Revision()
		e.historySize = 0
	}
	if !d.Preferences.History && e.vault != nil {
		if err := e.vault.ClearHistory(); err != nil {
			e.book.Log("system", "error", "vault_locked")
		}
	}
	if len(e.health) > 0 {
		old := e.router.Plan().Index.Nodes
		for id := range e.health {
			if node, ok := next.Index.Nodes[id]; !ok || node != old[id] {
				delete(e.health, id)
				delete(next.Index.Health, id)
			}
		}
	}
	if reset {
		// Provider refreshes can change the endpoint or transport without
		// changing its public ID. Only export a counter, never node secrets.
		old := e.router.Plan()
		id := e.preferredExit()
		if n, ok := old.Index.Nodes[id]; ok && (next.Index.Nodes[id] != n || next.Remote[n.Feed] != old.Remote[n.Feed]) {
			e.exitRevision++
		}
	}
	e.doc = d
	e.generation++
	e.pendingRules = nil
	e.restore = nil
	e.pending = nil
	if reset {
		e.router.Install(next)
	} else {
		e.router.Update(next)
	}
	if settingsChanged {
		e.retention(d.Preferences)
		e.flush()
		if e.live {
			e.traffic()
		}
	}
	return nil
}
func (e *Engine) undoStrictFeed() string {
	if e.undoKind == "strictFeedTLS" && e.undo != nil {
		for _, f := range e.doc.Feeds {
			if i := e.undo.Feed(f.ID); i >= 0 && f.StrictTLS && !e.undo.Feeds[i].StrictTLS {
				return f.ID
			}
		}
	}
	return ""
}
func (e *Engine) status() {
	if e.first {
		return
	}
	state, link := e.vpn.Snapshot()
	p := e.router.Plan()
	addr := ""
	if e.proxy != nil {
		addr = e.proxy.Addr()
	}
	var nodes []catalog.Node
	var groups []catalog.Group
	for _, f := range e.doc.Feeds {
		if !f.Enabled {
			continue
		}
		for _, n := range f.Parsed.Nodes {
			nodes = append(nodes, p.Index.Nodes[n.ID])
		}
		groups = append(groups, f.Parsed.Groups...)
	}
	view := e.doc
	if view.Policy.LAN == nil {
		view.Policy.LAN = policy.DefaultLAN()
	}
	view.Policy.Local = nil
	view.Policy.Exceptions = nil
	fallback := e.inspectDecision(p.Table.Fallback(link != nil), policy.Destination{Network: "tcp"})
	residualPort := 0
	if e.sysProxyFailure == "proxy_residual" {
		residualPort = int(e.sysProxyPort)
	}
	e.emit(event{
		"event": "state", "generation": e.generation, "vpn": state, "config": view, "proxy": addr,
		"localCount": len(e.doc.Policy.Local), "exceptionCount": len(e.doc.Policy.Exceptions), "activeGrants": len(state.Grants),
		"tun": e.tunName(), "tunChanging": e.tunChanging, "tunRefreshing": e.tunRefreshing, "tunFailure": e.tunFailure,
		"sysProxy": e.sysProxy != nil, "sysProxyChanging": e.sysProxyChanging, "sysProxyRecovery": e.hasPendingSysProxyRecovery(), "sysProxyFailure": e.sysProxyFailure, "sysProxyResidualPort": residualPort,
		"nodes": nodes, "groups": groups, "groupPaths": p.Index.GroupPaths(), "health": e.health, "running": e.running,
		"fallback": fallback, "candidates": fallback["candidates"], "usesSelection": p.Table.UsesSelection(),
		"lanDefaults": policy.DefaultLAN(), "projections": e.projections(), "exitRevision": e.exitRevision,
		"persistent": e.vault != nil, "recovered": e.recovered, "canUndo": e.undo != nil, "undoStrict": e.undoStrictFeed(),
	})
}
func (e *Engine) retention(p store.Preferences) {
	e.book.Retention(p.Days, p.Logs, p.Space, p.Scope)
}
func (e *Engine) view(q observe.Query) observe.View {
	if q.Section == "connections" && q.Search != "" {
		q.Aliases = map[string]string{"DIRECT": "直连", "VPN": "企业 vpn", "PROXY": "代理", "company": "公司", "gateway": "网关", "local": "本地"}
		for _, f := range e.doc.Feeds {
			q.Aliases[f.ID] = strings.ToLower(f.Name)
			for _, n := range f.Parsed.Nodes {
				q.Aliases[n.ID] = strings.ToLower(n.Name)
			}
			for _, g := range f.Parsed.Groups {
				q.Aliases[g.ID] = strings.ToLower(g.Name)
			}
		}
	}
	v := e.book.View(q)
	v.HistorySize = e.historySize
	return v
}

// With no active streams, the visible client wakes at the next local
// midnight, on a state change or on the first stream. Keep a short clock
// during a live VPN session to show elapsed time. A completed graph is
// allowed to scroll for the remainder of its 60-second window.
func (e *Engine) sampling() bool {
	return e.live && (e.lastVPN.Phase == "connected" || time.Now().Before(e.sampleUntil))
}
func (e *Engine) wakeSampling() {
	if !e.live {
		return
	}
	if !e.sampling() {
		e.traffic()
	}
	if until := time.Now().Add(2200 * time.Millisecond); until.After(e.sampleUntil) {
		e.sampleUntil = until
	}
}
func (e *Engine) traffic() {
	if e.first {
		return
	}
	v := e.view(e.query)
	now := time.Now()
	if v.Rate.Up != 0 || v.Rate.Down != 0 {
		e.sampleUntil = now.Add(61 * time.Second)
	} else if v.Active > 0 {
		if until := now.Add(2200 * time.Millisecond); until.After(e.sampleUntil) {
			e.sampleUntil = until
		}
	}
	if e.live {
		y, m, d := now.Date()
		e.nextDay = time.Date(y, m, d+1, 0, 0, 0, 0, now.Location())
	}
	e.emit(event{"event": "traffic", "data": v})
}
func (e *Engine) vpnEvent() {
	state, _ := e.vpn.Snapshot()
	wasConnected := e.lastVPN.Phase == "connected"
	if wasConnected && state.Phase != "connected" {
		e.book.Drop("VPN")
	}
	if (state.Phase == "off" || state.Phase == "error") && len(e.gateway.Resources) > 0 {
		e.releaseGateway()
	} else if state.Phase == "connected" || wasConnected {
		// A fast reconnect can coalesce off/connecting into a second
		// connected event. Recheck even when the phase label is unchanged.
		e.router.Install(e.router.Plan())
	}
	if state.Phase != e.lastVPN.Phase || state.Failure != e.lastVPN.Failure {
		level := "info"
		code := state.Phase
		if state.Phase == "otp" && state.CodeKind == vpn.DeliveredCode {
			code = "await_message"
		}
		if state.Failure != "" {
			level = "error"
			code = string(state.Failure)
		}
		e.book.Log("vpn", level, code)
	}
	e.lastVPN = state
	e.status()
	if wasConnected && state.Phase != "connected" {
		e.traffic()
	}
}
func (e *Engine) flush() {
	if !e.first && e.vault != nil && e.doc.Preferences.History {
		stats, rev := e.book.Pending(e.lastSaved)
		if rev != e.lastSaved {
			if e.vault.SaveHistory(stats) != nil {
				e.book.Log("system", "error", "vault_locked")
			} else {
				e.lastSaved = rev
				e.historySize = e.vault.HistorySize()
			}
		}
	}
}
func (e *Engine) close() {
	e.cancel()
	e.sysProxyEpoch++
	if e.sysProxy != nil {
		_ = e.sysProxy.Close()
		e.sysProxy = nil
	}
	for _, stale := range e.staleSysProxies {
		_ = stale.Close()
	}
	e.staleSysProxies = nil
	if e.sysProxyPendingRecover && e.sysProxyDigest != "" && e.recoverSysProxy != nil {
		_, _ = e.recoverSysProxy(e.sysProxyDigest, e.sysProxyPort)
	}
	e.sysProxyPendingRecover = false
	e.sysProxyRecovery = false
	e.sysProxyPort = 0
	if e.proxy != nil {
		e.proxy.Close()
		e.proxy = nil
	}
	if e.vpn != nil {
		e.vpn.Disconnect()
	}
	if e.session != nil {
		e.session.Close()
	}
	e.flush()
	if e.lock != nil {
		e.lock.Close()
	}
}
func safeError(err error) string {
	if code := capture.FailureCode(err); code != "" {
		return code
	}
	var code vpn.Failure
	if errors.As(err, &code) {
		return string(code)
	}
	for _, known := range []error{catalog.Invalid, catalog.Unsafe, catalog.Empty, catalog.FeedFakeIP, catalog.FeedRedirect, catalog.FeedLimited, catalog.FeedDenied, catalog.FetchFailed, catalog.Expired, catalog.Removed, catalog.TLSDowngrade, store.Invalid, store.BackupPassword, store.BackupInvalid, store.Missing, store.Locked, store.Review, forward.Blocked, forward.Loop, forward.Unavailable, capture.Conflict, capture.Lost, capture.Resolver, capture.Uplink, capture.Permission, capture.Unsupported, policy.BadRule} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	if msg := err.Error(); strings.HasPrefix(msg, "proxy_") || strings.HasPrefix(msg, "tun_") {
		return msg
	}
	return "failed"
}
func (e *Engine) reply(c command, err error, value any) {
	result := event{"event": "response", "op": c.Op, "ticket": c.Ticket, "data": value}
	if err != nil {
		result["error"] = safeError(err)
	}
	e.emit(result)
}
func (e *Engine) refresh() {
	p := *e.router.Plan()
	p.Index.Health = maps.Clone(e.health)
	e.router.Update(&p)
}

// With no visible graph, lease preview, pending history or enabled interval,
// the event loop has no timer. Subscriptions are scheduled by their own due
// date and never by a page visit.
func (e *Engine) nextWork() time.Time {
	var next time.Time
	if e.first {
		return next
	}
	earlier := func(t time.Time) {
		if next.IsZero() || t.Before(next) {
			next = t
		}
	}
	if e.live && !e.nextDay.IsZero() {
		earlier(e.nextDay)
	}
	if e.pending != nil {
		earlier(e.pending.until)
	}
	if e.pendingRules != nil {
		earlier(e.pendingRules.until)
	}
	if e.restore != nil {
		earlier(e.restore.until)
	}
	if e.vault != nil && e.doc.Preferences.History && e.book.NeedsFlush(e.lastSaved) {
		earlier(e.nextFlush)
	}
	if !e.recovered && !e.tunChanging && e.fetching < maxFetch {
		for _, f := range e.doc.Feeds {
			if f.Enabled && f.Remote && f.Interval > 0 && f.Next > 0 && !e.running[f.ID] {
				due := time.Unix(f.Next, 0)
				if due.Before(e.retryAfter) {
					due = e.retryAfter
				}
				earlier(due)
			}
		}
	}
	return next
}
func (e *Engine) maintenance() {
	if e.first {
		return
	}
	now := time.Now()
	if e.live && !e.nextDay.IsZero() && !now.Before(e.nextDay) {
		e.traffic()
	}
	if e.pending != nil && !now.Before(e.pending.until) {
		e.pending = nil
	}
	if e.pendingRules != nil && !now.Before(e.pendingRules.until) {
		e.pendingRules = nil
	}
	if e.restore != nil && !now.Before(e.restore.until) {
		e.restore = nil
	}
	if !now.Before(e.nextFlush) {
		e.flush()
		e.nextFlush = now.Add(time.Minute)
	}
	if e.tunChanging || e.recovered || now.Before(e.retryAfter) {
		return
	}
	started := false
	for _, f := range e.doc.Feeds {
		if e.fetching >= maxFetch {
			break
		}
		if f.Enabled && f.Remote && f.Interval > 0 && f.Next > 0 && f.Next <= now.Unix() && !e.running[f.ID] {
			if e.beginFetch(command{Op: "refresh", ID: f.ID}) == deferred {
				started = true
			} else {
				e.retryAfter = now.Add(5 * time.Minute)
			}
		}
	}
	if started {
		e.status()
	}
}

// Serve exposes no network management port. A private child-process pipe is the
// capability. Every frame must carry the API version negotiated by the parent.
func Serve(ctx context.Context, in io.Reader, out io.Writer, root string) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	encoder := json.NewEncoder(out)
	e := newEngine(root, func(v event) {
		if encoder.Encode(v) != nil {
			cancel()
		}
	})
	defer e.close()
	e.emit(event{"event": "hello", "api": build.API, "version": build.Version})
	input := make(chan command)
	go func() {
		defer close(input)
		scanner := bufio.NewScanner(in)
		scanner.Buffer(make([]byte, 4096), 60<<20)
		for scanner.Scan() {
			var c command
			bytes := scanner.Bytes()
			err := json.Unmarshal(bytes, &c)
			clear(bytes)
			if err != nil || c.API != build.API || len(c.Op) > 48 || len(c.Ticket) > 128 {
				c = command{Op: "invalid"}
			}
			select {
			case input <- c:
			case <-ctx.Done():
				return
			}
			c = command{}
		}
	}()
	work := time.NewTimer(time.Hour)
	work.Stop()
	defer work.Stop()
	var tick *time.Ticker
	defer func() {
		if tick != nil {
			tick.Stop()
		}
	}()
	for {
		var notify <-chan struct{}
		var pulse, due <-chan time.Time
		var began <-chan struct{}
		if !e.first && (e.live || e.vault != nil && e.doc.Preferences.History) {
			began = e.book.Started()
		}
		if next := e.nextWork(); !next.IsZero() {
			work.Reset(time.Until(next))
			due = work.C
		} else {
			work.Stop()
		}
		var networkLost, uplinkLost, pathChanged, sysProxyLost, sysProxyRecoveryCh <-chan struct{}
		if e.session != nil && (!e.tunChanging || e.tunRefreshing) {
			networkLost = e.session.Done()
			if !e.tunRefreshing {
				uplinkLost = e.session.UplinkLost()
				pathChanged = e.session.Changes()
			}
		}
		if e.sysProxy != nil && !e.sysProxyChanging {
			sysProxyLost = e.sysProxy.Done()
			if !e.sysProxyRecovery {
				sysProxyRecoveryCh = e.sysProxy.Recovery()
			}
		}
		if e.vpn != nil {
			notify = e.vpn.Changes()
		}
		if e.sampling() {
			if tick == nil {
				tick = time.NewTicker(time.Second)
			}
			pulse = tick.C
		} else if tick != nil {
			tick.Stop()
			tick = nil
		}
		select {
		case <-ctx.Done():
			return
		case c, ok := <-input:
			if !ok || c.Op == "quit" {
				return
			}
			value, err := e.handle(c)
			if err != deferred {
				e.reply(c, err, value)
			}
			if !slices.Contains([]string{"wifiCheck", "snapshot", "watch", "view", "rules", "rulePage", "reviewTLS", "previewExceptions", "reviewExceptionChanges", "export", "match", "close", "logs", "restorePreview", "diagnose", "previewRules", "previewFile", "invalid"}, c.Op) {
				e.status()
			}
		case <-pathChanged:
			e.refreshTUN(networkChange)
			e.status()
		case <-networkLost:
			e.stopTUN(capture.Lost)
			e.status()
		case <-uplinkLost:
			e.uplinkLost()
			e.status()
		case <-sysProxyRecoveryCh:
			e.onSysProxyRecovery()
			e.status()
		case <-sysProxyLost:
			e.onSysProxyDone()
			e.status()
		case <-notify:
			e.vpnEvent()
		case job := <-e.jobs:
			job(e)
			e.status()
		case <-pulse:
			e.traffic()
		case <-began:
			e.wakeSampling()
		case <-due:
			e.maintenance()
		}
	}
}

var deferred = errors.New("deferred")
