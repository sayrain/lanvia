package engine

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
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
	active, _ := e.vpn.Snapshot()
	if active.Phase == "off" || active.Phase == "error" {
		e.releaseGateway()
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
	busy := active.Phase == "connected" || active.Phase == "otp" || active.Phase == "connecting"
	handshaking := active.Phase == "otp" || active.Phase == "connecting"
	// Waiting for a physical path can outlast any other operation. A manual
	// stop must cancel that wait, even during VPN authentication.
	if e.tunRefreshing && c.Op == "tun" && !c.On {
		return nil, e.switchTUN(c)
	}
	// Offline diagnostics read the same in-memory decision as "match".
	if e.tunChanging && !((c.Op == "proxy" || c.Op == "sysProxy" || c.Op == "diagnose") && !c.On) && !slices.Contains([]string{"suspend", "wake", "watch", "snapshot", "view", "match", "rules", "rulePage", "export", "logs", "close", "disconnect", "serviceCheck", "serviceUpgrade"}, c.Op) {
		return nil, vpn.Busy
	}
	switch c.Op {
	case "wifiCheck":
		return e.checkWiFi(c)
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
	case "serviceUpgrade":
		if e.session != nil || e.sysProxy != nil || e.tunChanging || e.sysProxyChanging || e.hasPendingSysProxyRecovery() {
			return nil, vpn.Busy
		}
		digest, err := hex.DecodeString(c.Digest)
		if err != nil || len(digest) != 20 {
			return nil, capture.Permission
		}
		tag := command{Op: c.Op, Ticket: c.Ticket}
		upgrade, hash := e.upgradeService, c.Digest
		go func() {
			err := upgrade(hash)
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
		return e.switchSysProxy(c)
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
		if c.On {
			if c.Port != 0 {
				if c.Port < 1024 || c.Port > 65535 {
					return nil, store.Invalid
				}
				// 待恢复保护期仅允许精确恢复已知残留端口，避免换绑随机新端口导致系统代理继续指向死端口。
				if e.hasPendingSysProxyRecovery() && e.sysProxyPort != 0 && uint16(c.Port) != e.sysProxyPort {
					return nil, store.Invalid
				}
			}
			if e.proxy == nil {
				port := e.doc.Preferences.Port
				if c.Port != 0 {
					port = c.Port
				}
				s, err := forward.Listen(e.router, port, processIdentity)
				if err != nil {
					e.book.Log("system", "error", "port")
					return nil, forward.Unavailable
				}
				e.proxy = s
				e.book.Log("core", "info", "listening")
			} else if c.Port != 0 {
				addr, _ := netip.ParseAddrPort(e.proxy.Addr())
				if int(addr.Port()) != c.Port {
					return nil, forward.Unavailable
				}
			}
		} else if e.proxy != nil {
			// 特权系统代理处于活跃、切换或待恢复状态时，禁止绕过系统代理释放直接停掉本地监听导致断网；
			// 仅当后台已无恢复记录且确认处于 proxy_residual（由用户主动触发「清理代理残留…」）时允许先停本机监听以配合清理。
			if e.sysProxy != nil || e.sysProxyChanging || (e.hasPendingSysProxyRecovery() && e.sysProxyFailure != "proxy_residual") {
				return nil, vpn.Busy
			}
			e.proxy.Close()
			e.proxy = nil
			e.book.Log("core", "info", "stopped")
			e.traffic()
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
			e.releaseGateway()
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
		e.releaseGateway()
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
		rules := e.router.Plan().Table.Rules()
		if active.Phase != "connected" && len(e.gateway.Resources) > 0 {
			rules = slices.DeleteFunc(rules, func(r policy.Rule) bool { return r.Source == "gateway" })
		}
		return rules, nil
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
	case "leakCheck":
		return nil, e.runLeakCheck(c)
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
	preserveVerified := false
	undoFeedID := ""
	var undoAffected map[string]bool
	undoModePort := false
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
			expected := d.Profiles[i]
			expected.Username = p.Username
			want, _ := json.Marshal(expected)
			got, _ := json.Marshal(p)
			onlyUsernameChanged := bytes.Equal(want, got)
			if active.Profile == p.ID && busy {
				// 正式连接成功后仅允许持久化当前会话已登录的用户名，其它配置字段在连接中保持锁定。
				if active.Phase != "connected" || p.Username == "" || p.Username != e.vpn.ActiveUsername() || !onlyUsernameChanged {
					return nil, vpn.Busy
				}
			} else if !busy && active.Verified && active.Profile == p.ID &&
				p.Username != "" && p.Username == e.vpn.VerifiedUsername() && onlyUsernameChanged {
				// 测试登录成功后自动持久化本次认证通过的用户名：仅此场景保留 Verified 状态，
				// 修改网关/CA/其他字段或改为其他用户名仍会触发 ResetIdle 清空验证状态。
				preserveVerified = true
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
		if !c.On && (e.affected(f) > 0 || e.tlsDowngraded(f) > 0) {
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
					if d.Feeds[j].Enabled {
						if undoAffected == nil {
							undoAffected = map[string]bool{}
						}
						undoAffected[d.Feeds[j].ID] = true
					}
					d.Feeds[j].Enabled = false
					d.Feeds[j].Next = 0
				}
			}
			d.Feeds = append(d.Feeds, f)
			// 仅首次导入时采用订阅自带的安全运行参数，避免覆盖用户已选模式或端口；记录变更标记以支持连续撤销对称还原。
			if len(d.Feeds) == 1 {
				if f.Parsed.Mode != "" {
					d.Policy.Mode = f.Parsed.Mode
				}
				if f.Parsed.Port > 0 {
					d.Preferences.Port = f.Parsed.Port
				}
				undoModePort = d.Policy.Mode != e.doc.Policy.Mode || d.Preferences.Port != e.doc.Preferences.Port
			}
		}
		if (d.Policy.Selected == "" || (i < 0 && c.Exclusive) || (len(e.doc.Feeds) == 0 && i < 0 && !selectedTargetValid(d))) && len(f.Parsed.Nodes) > 0 {
			d.Policy.Selected = f.Parsed.Nodes[0].ID
			for _, g := range f.Parsed.Groups {
				if len(g.Members) > 0 {
					d.Policy.Selected = g.ID
					break
				}
			}
		}
		returnValue = f.ID
		undoFeedID = f.ID
		reset = true
	case "strictFeedTLS":
		if c.Generation != e.generation {
			return nil, vpn.Stale
		}
		i := d.Feed(c.ID)
		// A blocked first downgrade leaves the current feed with zero exceptions.
		// Users must still be able to opt in before retrying that refresh.
		if i < 0 || !c.On || d.Feeds[i].StrictTLS {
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
		undoFeedID = c.ID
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
			if len(d.Feeds) == 0 && !selectedTargetValid(d) {
				d.Policy.Selected = ""
			}
			undoFeedID = f.ID
			reset = true
		case "editFeed":
			d.Feeds[i].Name = c.Name
			if err := d.Feeds[i].Validate(); err != nil {
				return nil, err
			}
			if err := d.SetInterval(c.ID, c.Interval); err != nil {
				return nil, err
			}
			undoFeedID = f.ID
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
			undoFeedID = f.ID
			returnValue = f.ID
		case "enableFeed":
			if c.On && c.Exclusive {
				for j := range d.Feeds {
					if j != i {
						if d.Feeds[j].Enabled {
							if undoAffected == nil {
								undoAffected = map[string]bool{}
							}
							undoAffected[d.Feeds[j].ID] = true
						}
						d.Feeds[j].Enabled = false
						d.Feeds[j].Next = 0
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
			undoFeedID = f.ID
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
			"probeMode": &p.ProbeMode, "autoTakeover": &p.AutoTakeover,
			"disableWiFiCheck": &p.DisableWiFiCheck,
			"popoverMenu":      &p.PopoverMenu, "proxyIPv6": &p.ProxyIPv6,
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
					if e.undoFeedID != "" && f.ID != e.undoFeedID {
						continue
					}
					if j := e.undo.Feed(f.ID); j >= 0 {
						d.Feeds[i].StrictTLS = e.undo.Feeds[j].StrictTLS
					}
				}
			case "applyExceptions", "removeExceptions":
				d.Policy.Exceptions = slices.Clone(e.undo.Policy.Exceptions)
			case "mode":
				d.Policy.Mode = e.undo.Policy.Mode
			case "choose":
				d.Policy.Selected = e.undo.Policy.Selected
				d.Choices = maps.Clone(e.undo.Choices)
			case "star":
				d.Stars = maps.Clone(e.undo.Stars)
			case "lan":
				d.Policy.LAN = e.undo.Policy.LAN.Clone()
			case "company":
				d.Policy.Scene = e.undo.Policy.Scene
				d.Policy.Domains = slices.Clone(e.undo.Policy.Domains)
				d.Policy.Networks = slices.Clone(e.undo.Policy.Networks)
			case "applyRules", "editRule", "localRules":
				d.Policy.Local = slices.Clone(e.undo.Policy.Local)
			case "preference", "preferences":
				zoom := d.Preferences.Zoom
				d.Preferences = e.undo.Preferences
				d.Preferences.Zoom = zoom
			case "saveProfile", "current", "copyProfile", "deleteProfile":
				prev := e.undo.Clone()
				d.Profiles = prev.Profiles
				d.Current = prev.Current
			case "editFeed":
				// 仅还原被编辑的目标订阅，绝不覆盖其他无关订阅的最新刷新计划 Next 或元数据。
				for i, f := range d.Feeds {
					if e.undoFeedID != "" && f.ID != e.undoFeedID {
						continue
					}
					if j := e.undo.Feed(f.ID); j >= 0 {
						d.Feeds[i].Name = e.undo.Feeds[j].Name
						d.Feeds[i].Interval = e.undo.Feeds[j].Interval
						d.Feeds[i].Next = e.undo.Feeds[j].Next
					}
				}
			case "enableFeed":
				// 仅还原目标订阅以及原互斥操作实际改变过启用状态的订阅，绝不回滚无关订阅的最新 Next。
				for i, f := range d.Feeds {
					isTarget := e.undoFeedID == "" || f.ID == e.undoFeedID
					isAffected := e.undoAffected[f.ID]
					if !isTarget && !isAffected {
						continue
					}
					if j := e.undo.Feed(f.ID); j >= 0 {
						prevEnabled := e.undo.Feeds[j].Enabled
						wasEnabled := d.Feeds[i].Enabled
						d.Feeds[i].Enabled = prevEnabled
						if isTarget {
							d.Feeds[i].Next = e.undo.Feeds[j].Next
						} else if wasEnabled != prevEnabled {
							if !prevEnabled {
								d.Feeds[i].Next = 0
							} else if e.undo.Feeds[j].Next > d.Feeds[i].Next {
								d.Feeds[i].Next = e.undo.Feeds[j].Next
							}
						}
					}
				}
				d.Policy.Selected = e.undo.Policy.Selected
			case "copyFeed", "deleteFeed", "applyPreview":
				// 仅按目标订阅 ID 及实际受互斥影响的订阅集合做对称差量撤销/重做，
				// 完整保留其他订阅的最新节点、规则、流量、历史与刷新计划 Next。
				prev := e.undo.Clone()
				targetID := e.undoFeedID
				if targetID == "" {
					d = prev
					break
				}
				oldIdx := prev.Feed(targetID)
				curIdx := d.Feed(targetID)
				// Deleting the last subscription clears its selected exit.
				// Restore the matching selection on both undo and redo.
				if e.undoKind == "deleteFeed" || e.undoKind == "applyPreview" {
					d.Policy.Selected = prev.Policy.Selected
				}
				if oldIdx < 0 {
					// 撤销新增订阅（copyFeed 或新增 applyPreview）：仅移除该订阅及其关联的局部元数据。
					if curIdx >= 0 {
						removed := d.Feeds[curIdx]
						d.Policy.Exceptions = slices.DeleteFunc(d.Policy.Exceptions, func(x policy.Exception) bool { return x.Feed == removed.ID })
						for _, n := range removed.Parsed.Nodes {
							delete(d.Stars, n.ID)
						}
						for _, g := range removed.Parsed.Groups {
							delete(d.Choices, g.ID)
						}
						d.Feeds = slices.Delete(d.Feeds, curIdx, curIdx+1)
					}
					if e.undoKind == "applyPreview" {
						// 仅还原原互斥导入实际停用过的订阅，绝不触碰非互斥或无关订阅的最新 Next。
						if len(e.undoAffected) > 0 {
							for i, f := range d.Feeds {
								if !e.undoAffected[f.ID] {
									continue
								}
								if j := prev.Feed(f.ID); j >= 0 {
									wasEnabled := d.Feeds[i].Enabled
									d.Feeds[i].Enabled = prev.Feeds[j].Enabled
									if wasEnabled != prev.Feeds[j].Enabled {
										if !prev.Feeds[j].Enabled {
											d.Feeds[i].Next = 0
										} else if prev.Feeds[j].Next > d.Feeds[i].Next {
											d.Feeds[i].Next = prev.Feeds[j].Next
										}
									}
								}
							}
						}
						if e.undoModePort {
							d.Policy.Mode = prev.Policy.Mode
							d.Preferences.Port = prev.Preferences.Port
						}
					}
				} else {
					// 撤销删除订阅（deleteFeed）、撤销替换订阅（applyPreview）或重做新增：仅还原目标订阅。
					restored := prev.Feeds[oldIdx]
					if curIdx >= 0 {
						d.Feeds[curIdx] = restored
					} else {
						insertAt := min(oldIdx, len(d.Feeds))
						d.Feeds = slices.Insert(d.Feeds, insertAt, restored)
					}
					// 仅同步目标订阅关联的星标、策略选择与例外，不动其他订阅。
					for _, n := range restored.Parsed.Nodes {
						if prev.Stars[n.ID] {
							d.Stars[n.ID] = true
						} else {
							delete(d.Stars, n.ID)
						}
					}
					for _, g := range restored.Parsed.Groups {
						if val, ok := prev.Choices[g.ID]; ok {
							d.Choices[g.ID] = val
						} else {
							delete(d.Choices, g.ID)
						}
					}
					d.Policy.Exceptions = slices.DeleteFunc(d.Policy.Exceptions, func(x policy.Exception) bool { return x.Feed == targetID })
					for _, x := range prev.Policy.Exceptions {
						if x.Feed == targetID {
							d.Policy.Exceptions = append(d.Policy.Exceptions, x)
						}
					}
					if e.undoKind == "applyPreview" {
						if len(e.undoAffected) > 0 {
							for i, f := range d.Feeds {
								if f.ID == targetID || !e.undoAffected[f.ID] {
									continue
								}
								if j := prev.Feed(f.ID); j >= 0 {
									wasEnabled := d.Feeds[i].Enabled
									d.Feeds[i].Enabled = prev.Feeds[j].Enabled
									if wasEnabled != prev.Feeds[j].Enabled {
										if !prev.Feeds[j].Enabled {
											d.Feeds[i].Next = 0
										} else if prev.Feeds[j].Next > d.Feeds[i].Next {
											d.Feeds[i].Next = prev.Feeds[j].Next
										}
									}
								}
							}
						}
						if e.undoModePort {
							d.Policy.Mode = prev.Policy.Mode
							d.Preferences.Port = prev.Preferences.Port
						}
					}
				}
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
		reset = true
	default:
		return nil, store.Invalid
	}
	if err := e.apply(d, true, reset); err != nil {
		return nil, err
	}
	if !busy && !preserveVerified && (slices.Contains([]string{"saveProfile", "current", "copyProfile", "deleteProfile", "restore", "previous"}, c.Op) ||
		(c.Op == "undo" && slices.Contains([]string{"saveProfile", "current", "copyProfile", "deleteProfile", "restore", "previous", ""}, e.undoKind))) {
		e.vpn.ResetIdle()
	}
	if c.Op != "undo" {
		e.undoKind = c.Op
		e.undoFeedID = undoFeedID
		e.undoAffected = undoAffected
		e.undoModePort = undoModePort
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
// selectedTargetValid 判断全局/默认出口 d.Policy.Selected 在当前文档中是否仍然有效：
// 显式手选 DIRECT / REJECT 视为有效（绝不覆盖）；其余须匹配当前任一已启用订阅中的节点或非空策略组。
func selectedTargetValid(d store.Document) bool {
	sel := d.Policy.Selected
	if sel == "" {
		return false
	}
	if sel == policy.Direct || sel == policy.Block {
		return true
	}
	for _, feed := range d.Feeds {
		if !feed.Enabled {
			continue
		}
		for _, n := range feed.Parsed.Nodes {
			if n.ID == sel {
				return true
			}
		}
		for _, g := range feed.Parsed.Groups {
			if g.ID == sel && len(g.Members) > 0 {
				return true
			}
		}
	}
	return false
}

func (e *Engine) stage(f catalog.Feed) event {
	if i := e.doc.Feed(f.ID); i >= 0 {
		f.StrictTLS = e.doc.Feeds[i].StrictTLS
	}
	e.pending = &preview{feed: f, token: store.ID(), until: time.Now().Add(5 * time.Minute)}
	return event{"token": e.pending.token, "affected": e.affected(f), "tlsDowngraded": e.tlsDowngraded(f), "feed": f, "groups": len(f.Parsed.Groups), "rules": len(f.Parsed.Rules), "skipped": f.Parsed.Skipped}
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
