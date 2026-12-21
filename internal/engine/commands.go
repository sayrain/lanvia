package engine

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"lanvia/internal/capture"
	"lanvia/internal/catalog"
	"lanvia/internal/forward"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/store"
	"lanvia/internal/vpn"
)

func (e *Engine) handle(c command) (any, error) {
	if c.Op == "initialize" {
		return nil, e.start(c.Key)
	}
	if e.first {
		return nil, store.Locked
	}
	// Only the native shell supplies physical-service DNS metadata. Do not
	// persist network changes or invalidate an approved import/undo token.
	if c.Op == "localDNS" {
		dns := c.LocalDNS.Clean()
		if !dns.Equal(e.localDNS) {
			old := e.localDNS
			e.localDNS = dns
			next, err := e.compile(e.doc)
			if err != nil {
				e.localDNS = old
				return nil, err
			}
			e.router.Install(next)
		}
		return nil, nil
	}
	if e.recovered && !slices.Contains([]string{"company", "suspend", "wake", "watch", "snapshot", "view", "match", "rules", "rulePage", "logs", "export", "disconnect", "clear"}, c.Op) {
		return nil, store.Review
	}
	if c.Op == "persist" {
		return nil, e.unlock(c.Key)
	}
	active, _ := e.vpn.Snapshot()
	busy := active.Phase == "connected" || active.Phase == "otp" || active.Phase == "connecting"
	handshaking := active.Phase == "otp" || active.Phase == "connecting"
	if e.tunChanging && !((c.Op == "proxy" || c.Op == "sysProxy") && !c.On) && !slices.Contains([]string{"suspend", "wake", "watch", "snapshot", "view", "match", "rules", "rulePage", "export", "logs", "close", "disconnect", "serviceCheck"}, c.Op) {
		return nil, vpn.Busy
	}
	switch c.Op {
	case "serviceCheck":
		if e.session != nil || e.sysProxy != nil {
			return nil, nil
		}
		if e.tunChanging || e.sysProxyChanging {
			return nil, vpn.Busy
		}
		digest, err := hex.DecodeString(c.Digest)
		if err != nil || len(digest) != 20 {
			return nil, capture.Permission
		}
		tag := command{Op: c.Op, Ticket: c.Ticket}
		check, hash := e.identifyService, c.Digest
		go func() {
			err := check(hash)
			e.publish(func(e *Engine) {
				if err != nil {
					code := capture.FailureCode(err)
					if code != "" {
						e.reply(tag, errors.New(code), nil)
						return
					}
				}
				e.reply(tag, err, nil)
			})
		}()
		return nil, deferred
	case "tunPreflight":
		if handshaking || e.session != nil {
			return nil, vpn.Busy
		}
		// Read-only. Check for another TUN before asking for system rights.
		err := capture.Preflight()
		e.tunFailure = ""
		if err != nil {
			e.tunFailure = safeError(err)
			e.book.Log("system", "error", e.tunFailure)
		}
		return nil, err
	case "tun":
		if handshaking {
			return nil, vpn.Busy
		}
		return nil, e.switchTUN(c)
	case "sysProxy":
		return nil, e.switchSysProxy(c)
	case "view":
		if !c.Query.Valid() {
			return nil, store.Invalid
		}
		return e.view(c.Query), nil
	case "watch":
		if !c.Query.Valid() {
			return nil, store.Invalid
		}
		e.live = c.Live
		e.query = c.Query
		if c.Detail && e.query.Section == "" {
			e.query.Section = "full"
		}
		if !e.live {
			e.query.Section = "summary"
		}
		e.traffic()
		return nil, nil
	case "snapshot":
		e.status()
		e.traffic()
		return nil, nil
	case "proxy":
		if c.On && e.proxy == nil {
			s, err := forward.Listen(e.router, e.doc.Preferences.Port, processName)
			if err != nil {
				e.book.Log("system", "error", "port")
				return nil, forward.Unavailable
			}
			e.proxy = s
			e.book.Log("core", "info", "listening")
		} else if !c.On && e.proxy != nil {
			e.proxy.Close()
			e.proxy = nil
			e.book.Log("core", "info", "stopped")
		}
		if e.proxy != nil {
			addr, _ := netip.ParseAddrPort(e.proxy.Addr())
			return addr.Port(), nil
		}
		return nil, nil
	case "connect", "reconnect", "test":
		idx := e.doc.Profile(c.ID)
		if idx < 0 {
			return nil, store.Invalid
		}
		// A profile may be edited or restored while a password window is open.
		// Require the exact metadata shown to the user, before ending a live
		// session or handing any secret to a connector.
		saved, _ := json.Marshal(e.doc.Profiles[idx])
		shown, _ := json.Marshal(c.Profile)
		if !bytes.Equal(saved, shown) {
			return nil, vpn.Stale
		}
		if e.session != nil {
			// Manual network overlaps are already known before sending credentials.
			if err := e.session.Check(e.router.Plan().Table.CaptureRanges(true, nil)); err != nil {
				return nil, err
			}
		}
		if c.Op == "reconnect" {
			if active.Phase == "otp" || active.Phase == "connecting" {
				return nil, vpn.Busy
			}
			e.vpn.Disconnect()
		}
		p := e.doc.Profiles[idx]
		if c.Name != "" {
			p.Username = c.Name
		}
		if p.Type == "easyconnect" && p.Username == "" {
			return nil, vpn.Invalid
		}
		return nil, e.vpn.Start(p, vpn.Credentials{Password: c.Password, Seed: c.Seed}, c.Op == "test")
	case "suspend":
		e.book.Log("system", "info", "sleep")
		e.live = false
		if active.Phase == "connecting" || active.Phase == "otp" {
			e.vpn.Disconnect()
		}
		return nil, nil
	case "wake":
		e.book.Log("system", "info", "wake")
		// Dynamic Store notifications can be coalesced while asleep.
		// Only a still-active, authenticated session may refresh on wake.
		if e.session != nil && e.session.Changes() != nil {
			e.refreshTUN(afterWake)
		}
		e.vpn.Wake()
		return nil, nil
	case "disconnect":
		e.vpn.Disconnect()
		return nil, nil
	case "code":
		return nil, e.vpn.Submit(c.Challenge, c.Code)
	case "resendCode":
		tag := command{Op: c.Op, Ticket: c.Ticket}
		serial := c.Challenge
		go func() {
			err := e.vpn.Resend(e.ctx, serial)
			e.publish(func(e *Engine) { e.reply(tag, err, nil) })
		}()
		return nil, deferred
	case "match":
		return e.inspectMatch(c.Destination), nil
	case "rulePage":
		return e.rulePage(c.Query)
	case "previewExceptions":
		return e.previewExceptions(c)
	case "reviewExceptionChanges":
		trial := e.doc.Clone()
		return e.reviewChanges(c, &trial)
	case "rules":
		return e.router.Plan().Table.Rules(), nil
	case "close":
		if c.Connection == 0 && c.On {
			e.book.DropIf(func(observe.Entry) bool { return true })
			e.traffic()
			return nil, nil
		}
		if !e.book.Close(c.Connection) {
			return nil, forward.Unavailable
		}
		e.traffic()
		return nil, nil
	case "clear":
		e.book.Clear(!c.On)
		if c.On && e.vault != nil {
			e.lastSaved = e.book.Revision()
			e.historySize = 0
			if err := e.vault.ClearHistory(); err != nil {
				return nil, store.Locked
			}
		}
		e.traffic()
		return nil, nil
	case "logs":
		return e.book.Events(), nil
	case "export":
		data, err := e.doc.Export()
		return string(data), err
	case "backupEncrypted", "backupFeed", "previewEncrypted":
		return nil, e.protectedBackup(c)
	case "restorePreview":
		preview, err := e.doc.Restore([]byte(c.Text))
		if err != nil {
			return nil, err
		}
		return e.stageRestore(preview, false), nil
	case "diagnose":
		return e.diagnose(c)
	case "previewRules":
		return e.previewRouting(c.Text)
	case "reviewTLS":
		if c.Generation != e.generation {
			return nil, vpn.Stale
		}
		i := e.doc.Feed(c.ID)
		q := c.Query
		if i < 0 || q.Offset < 0 || q.Offset > 10000 || q.Limit < 1 || q.Limit > 100 {
			return nil, store.Invalid
		}
		names := make([]string, 0, q.Limit)
		count := 0
		for _, n := range e.doc.Feeds[i].Parsed.Nodes {
			if n.Insecure {
				if count >= q.Offset && len(names) < q.Limit {
					names = append(names, n.Name)
				}
				count++
			}
		}
		return event{"names": names, "count": count, "generation": e.generation}, nil
	case "previewFile":
		f := catalog.Feed{ID: store.ID(), Name: c.Name, Text: c.Text, Enabled: true}
		if c.ID != "" {
			if e.doc.Feed(c.ID) < 0 {
				return nil, store.Invalid
			}
			f.ID = c.ID
		}
		if err := f.Validate(); err != nil {
			return nil, err
		}
		return e.stage(f), nil
	case "previewURL", "refresh":
		return nil, e.beginFetch(c)
	case "discard":
		e.pendingRules = nil
		e.restore = nil
		e.pending = nil
		return nil, nil
	case "probe":
		return nil, e.probe(c)
	case "refreshAll":
		return nil, e.refreshAll(c)
	}
	d := e.doc.Clone()
	var returnValue any
	reset := false
	switch c.Op {
	case "saveProfile":
		p := c.Profile
		if p.ID == "" {
			p.ID = store.ID()
			d.Profiles = append(d.Profiles, p)
		} else {
			i := d.Profile(p.ID)
			if i < 0 {
				return nil, store.Invalid
			}
			if active.Profile == p.ID && busy {
				return nil, vpn.Busy
			}
			d.Profiles[i] = p
		}
		if err := vpn.ValidateProfile(p); err != nil {
			return nil, err
		}
		d.Current = p.ID
		returnValue = p.ID
	case "current":
		if d.Profile(c.ID) < 0 || busy {
			return nil, store.Invalid
		}
		d.Current = c.ID
	case "copyProfile", "deleteProfile":
		i := d.Profile(c.ID)
		if i < 0 {
			return nil, store.Invalid
		}
		if c.Op == "copyProfile" {
			p := d.Profiles[i]
			p.ID = store.ID()
			p.Name += " 副本"
			p.Automatic = false
			d.Profiles = append(d.Profiles, p)
			d.Current = p.ID
			returnValue = p.ID
		} else {
			if busy && active.Profile == c.ID {
				return nil, vpn.Busy
			}
			d.Profiles = slices.Delete(d.Profiles, i, i+1)
			if d.Current == c.ID {
				d.Current = ""
				if len(d.Profiles) > 0 {
					d.Current = d.Profiles[0].ID
				}
			}
		}
	case "mode":
		d.Policy.Mode = c.Mode
		reset = true
	case "lan":
		if c.LAN == nil {
			return nil, store.Invalid
		}
		if c.Generation != e.generation {
			return nil, vpn.Stale
		}
		d.Policy.LAN = c.LAN.Clone()
		d.Policy.LAN.Networks = clean(c.LAN.Networks)
		d.Policy.LAN.Domains = clean(c.LAN.Domains)
		d.Policy.LAN.Bypass = clean(c.LAN.Bypass)
		reset = true
	case "company":
		d.Policy.Scene = policy.Follow
		d.Policy.Domains = clean(c.Domains)
		d.Policy.Networks = clean(c.Networks)
		reset = true
	case "clearLearned":
		if busy {
			return nil, vpn.Busy
		}
		d.Policy.Learned = nil
		reset = true
	case "applyRules":
		if err := e.mapRules(c, &d); err != nil {
			return nil, err
		}
		reset = true
		returnValue = len(d.Policy.Local)
	case "applyExceptions", "removeExceptions":
		if _, err := e.reviewChanges(c, &d); err != nil {
			return nil, err
		}
		returnValue = len(c.IDs)
		reset = true
	case "editRule":
		if err := e.editRule(c, &d); err != nil {
			return nil, err
		}
		reset = true
	case "localRules":
		d.Policy.Local = c.Rules
		for i := range d.Policy.Local {
			r := &d.Policy.Local[i]
			r.Source = "local"
			if r.ID == "" {
				r.ID = store.ID()
			}
		}
		reset = true
	case "choose":
		reset = true
		p := e.router.Plan()
		if len(p.Index.Candidates(c.Selected)) == 0 || c.Selected == policy.Enterprise {
			return nil, store.Invalid
		}
		if c.ID == "" {
			d.Policy.Selected = c.Selected
		} else {
			g, ok := p.Index.Groups[c.ID]
			if !ok || g.Kind != "select" || !slices.Contains(g.Members, c.Selected) {
				return nil, store.Invalid
			}
			d.Choices[c.ID] = c.Selected
		}
	case "star":
		if _, ok := e.router.Plan().Index.Nodes[c.ID]; !ok {
			return nil, store.Invalid
		}
		if c.On {
			d.Stars[c.ID] = true
		} else {
			delete(d.Stars, c.ID)
		}
	case "applyPreview":
		if e.pending == nil || c.ID != e.pending.token || time.Now().After(e.pending.until) {
			return nil, catalog.Expired
		}
		f := e.pending.feed
		if !c.On && e.affected(f) > 0 {
			return nil, catalog.Unsafe
		}
		if e.running[f.ID] {
			return nil, vpn.Busy
		}
		if c.Name != "" {
			f.Name = c.Name
		}
		if c.Interval < 0 || c.Interval > 720 {
			return nil, store.Invalid
		}
		f.Interval = c.Interval
		if err := f.Validate(); err != nil {
			return nil, err
		}
		i := d.Feed(f.ID)
		if i >= 0 {
			f.History = d.Feeds[i].History
			f.Enabled = d.Feeds[i].Enabled
		}
		f.Record("ok", time.Now())
		if i >= 0 {
			d.Feeds[i] = f
		} else {
			if c.Exclusive {
				for j := range d.Feeds {
					if !e.running[d.Feeds[j].ID] {
						d.Feeds[j].Enabled = false
					}
				}
			}
			d.Feeds = append(d.Feeds, f)
			// 仅首次导入时采用订阅自带的安全运行参数，避免覆盖用户已选模式或端口。
			if len(d.Feeds) == 1 {
				if f.Parsed.Mode != "" {
					d.Policy.Mode = f.Parsed.Mode
				}
				if f.Parsed.Port > 0 {
					d.Preferences.Port = f.Parsed.Port
				}
			}
		}
		if d.Policy.Selected == "" || (i < 0 && c.Exclusive) {
			d.Policy.Selected = f.Parsed.Nodes[0].ID
			for _, g := range f.Parsed.Groups {
				if len(g.Members) > 0 {
					d.Policy.Selected = g.ID
					break
				}
			}
		}
		returnValue = f.ID
		reset = true
	case "strictFeedTLS":
		if c.Generation != e.generation {
			return nil, vpn.Stale
		}
		i := d.Feed(c.ID)
		if i < 0 || !c.On || d.Feeds[i].StrictTLS || d.Feeds[i].RequestedSkip == 0 {
			return nil, store.Invalid
		}
		if e.running[c.ID] {
			return nil, vpn.Busy
		}
		for _, n := range d.Feeds[i].Parsed.Nodes {
			if n.Insecure && e.running[n.ID] {
				return nil, vpn.Busy
			}
		}
		d.Feeds[i].StrictTLS = true
		reset = true
	case "deleteFeed", "editFeed", "copyFeed", "enableFeed":
		i := d.Feed(c.ID)
		if i < 0 || e.running[c.ID] {
			return nil, store.Invalid
		}
		f := d.Feeds[i]
		switch c.Op {
		case "deleteFeed":
			d.Policy.Exceptions = slices.DeleteFunc(d.Policy.Exceptions, func(x policy.Exception) bool { return x.Feed == f.ID })
			for _, n := range f.Parsed.Nodes {
				delete(d.Stars, n.ID)
			}
			for _, g := range f.Parsed.Groups {
				delete(d.Choices, g.ID)
			}
			d.Feeds = slices.Delete(d.Feeds, i, i+1)
			reset = true
		case "editFeed":
			d.Feeds[i].Name = c.Name
			if err := d.Feeds[i].Validate(); err != nil {
				return nil, err
			}
			if err := d.SetInterval(c.ID, c.Interval); err != nil {
				return nil, err
			}
		case "copyFeed":
			f.ID = store.ID()
			f.ViaSystem = false
			f.Name += " 副本"
			f.Enabled = false
			f.History = nil
			f.Next = 0
			if err := f.Validate(); err != nil {
				return nil, err
			}
			d.Feeds = append(d.Feeds, f)
			returnValue = f.ID
		case "enableFeed":
			if c.On && c.Exclusive {
				for j := range d.Feeds {
					if j != i && !e.running[d.Feeds[j].ID] {
						d.Feeds[j].Enabled = false
					}
				}
				if len(d.Feeds[i].Parsed.Nodes) > 0 {
					d.Policy.Selected = d.Feeds[i].Parsed.Nodes[0].ID
					for _, g := range d.Feeds[i].Parsed.Groups {
						if len(g.Members) > 0 {
							d.Policy.Selected = g.ID
							break
						}
					}
				}
			}
			d.Feeds[i].Enabled = c.On
			if err := d.SetInterval(c.ID, f.Interval); err != nil {
				return nil, err
			}
			reset = true
		}
	case "preference":
		// Apply only the edited control to the newest state. Several clicks
		// may be queued while the previous state is still in transit.
		p := &d.Preferences
		fields := map[string]any{
			"zoom": &p.Zoom, "scope": &p.Scope, "space": &p.Space, "days": &p.Days, "logs": &p.Logs,
			"history": &p.History, "port": &p.Port, "alerts": &p.Alerts,
			"hideDock": &p.HideDock, "hideMenu": &p.HideMenu, "showRate": &p.ShowRate,
			"showVPN": &p.ShowVPN, "hotkey": &p.Hotkey, "appearance": &p.Appearance,
			"probeMode": &p.ProbeMode, "autoTakeover": &p.AutoTakeover, "classicMenu": &p.ClassicMenu,
			"popoverMenu": &p.PopoverMenu, "proxyIPv6": &p.ProxyIPv6,
		}
		dst, ok := fields[c.Name]
		if !ok || bytes.Equal(bytes.TrimSpace(c.Value), []byte("null")) || json.Unmarshal(c.Value, dst) != nil {
			return nil, store.Invalid
		}
		if c.Name == "proxyIPv6" {
			reset = true
		}
		if c.Name == "zoom" {
			// Presentation only. Do not interrupt a live preview, invalidate
			// rule revisions, reset connections, or consume the undo slot.
			if err := d.Validate(); err != nil || p.Zoom == 0 {
				return nil, store.Invalid
			}
			if e.vault != nil {
				if err := e.vault.SaveZoom(d); err != nil {
					return nil, err
				}
			}
			e.doc.Preferences.Zoom = p.Zoom
			if e.restore != nil {
				e.restore.doc.Preferences.Zoom = p.Zoom
			}
			if e.undo != nil {
				e.undo.Preferences.Zoom = p.Zoom
			}
			return nil, nil
		}
	case "preferences":
		if c.Preferences.ProxyIPv6 != e.doc.Preferences.ProxyIPv6 {
			reset = true
		}
		d.Preferences = c.Preferences
	case "restore", "previous", "undo":
		if busy || len(e.running) > 0 {
			return nil, vpn.Busy
		}
		var err error
		if c.Op == "restore" {
			if e.restore == nil || e.restore.token != c.ID || time.Now().After(e.restore.until) {
				return nil, catalog.Expired
			}
			d = e.restore.doc.Clone()
		} else if c.Op == "undo" && e.undo != nil {
			// Background refreshes do not consume the undo slot. Undo only
			// the local choice, never the newer subscription or its history.
			if id := e.undoStrictFeed(); id != "" || c.ID != "" {
				if id == "" || !c.On || c.ID != id || c.Generation != e.generation {
					return nil, vpn.Stale
				}
			}
			switch e.undoKind {
			case "strictFeedTLS":
				for i, f := range d.Feeds {
					if j := e.undo.Feed(f.ID); j >= 0 {
						d.Feeds[i].StrictTLS = e.undo.Feeds[j].StrictTLS
					}
				}
			case "applyExceptions", "removeExceptions":
				d.Policy.Exceptions = slices.Clone(e.undo.Policy.Exceptions)
			default:
				d = e.undo.Clone()
			}
		} else if c.Op == "previous" && e.vault != nil {
			d, err = e.vault.Previous()
			d.Preferences.Zoom = e.doc.Preferences.Zoom
		} else {
			return nil, store.Missing
		}
		if err != nil {
			return nil, err
		}
		d.Policy.Scene = policy.Follow
		d.Learn(e.doc.Policy.Learned)
		reset = true
	default:
		return nil, store.Invalid
	}
	if err := e.apply(d, true, reset); err != nil {
		return nil, err
	}
	if c.Op != "undo" {
		e.undoKind = c.Op
	}
	if c.Op == "company" && e.recovered {
		e.recovered = false
		e.book.Log("system", "info", "recovery_confirmed")
	}
	if c.Op == "applyPreview" {
		e.pending = nil
		e.book.Log("subscription", "info", "imported")
	}
	return returnValue, nil
}
func clean(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
func (e *Engine) stage(f catalog.Feed) event {
	if i := e.doc.Feed(f.ID); i >= 0 {
		f.StrictTLS = e.doc.Feeds[i].StrictTLS
	}
	e.pending = &preview{feed: f, token: store.ID(), until: time.Now().Add(5 * time.Minute)}
	return event{"token": e.pending.token, "affected": e.affected(f), "feed": f, "groups": len(f.Parsed.Groups), "rules": len(f.Parsed.Rules), "skipped": f.Parsed.Skipped}
}
func (e *Engine) diagnose(c command) (any, error) {
	d := c.Destination
	initial := e.inspectMatch(d)
	info := event{"tun": e.tunName(), "tunFailure": e.tunFailure, "decision": initial}
	if e.proxy != nil {
		info["proxy"] = e.proxy.Addr()
	}
	if !c.On {
		return info, nil
	}
	if d.Port == 0 || d.Network != "tcp" && d.Network != "udp" && d.Network != "" {
		return nil, store.Invalid
	}
	if d.Host != "" {
		if _, err := policy.Name(d.Host); err != nil {
			return nil, store.Invalid
		}
	} else if !d.IP.IsValid() {
		return nil, store.Invalid
	}
	if e.running["diagnose"] {
		return nil, vpn.Busy
	}
	e.running["diagnose"] = true
	ctx, cancel := context.WithTimeout(e.ctx, 7*time.Second)
	tag := command{Ticket: c.Ticket, Op: c.Op}
	go func() {
		defer cancel()
		report, err := e.router.Probe(ctx, d)
		info["trace"] = report
		e.publish(func(e *Engine) {
			delete(e.running, "diagnose")
			e.reply(tag, err, info)
		})
	}()
	return nil, deferred
}
