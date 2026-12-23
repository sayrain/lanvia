package engine

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"lanvia/internal/forward"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

// Use the same manager and router through two logins, including a shared
// internal name whose permitted port changes from one gateway to the next.
func TestGatewaySessionScope(t *testing.T) {
	var last event
	e := newEngine(t.TempDir(), func(v event) {
		if v["event"] == "state" {
			last = v
		}
	})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()
	a := vpn.Resource{Host: "service.test", Protocol: "tcp", From: 443, To: 443}
	b := vpn.Resource{Host: "service.test", Protocol: "tcp", From: 22, To: 22}
	subnet := vpn.Resource{Host: "10.25.0.0/16", Protocol: "all", To: 65535}
	e.vpn = vpn.New(func(_ context.Context, p vpn.Profile, _ vpn.Credentials, _ vpn.Prompt) (vpn.Link, error) {
		resources := []vpn.Resource{a, subnet, a}
		if p.ID == "B" {
			resources = []vpn.Resource{b}
		}
		return &routeLink{vpn.Info{Resources: resources}, make(chan struct{})}, nil
	})
	e.vpn.BeforeConnect = e.admit
	e.router = forward.New(e.router.Plan(), e.vpn, e.book)
	send := func(c command) any {
		t.Helper()
		v, err := e.handle(c)
		if err != nil {
			t.Fatal(c.Op, err)
		}
		return v
	}
	send(command{Op: "company", Domains: []string{"manual.test"}})
	send(command{Op: "localDNS", LocalDNS: policy.LocalDNS{Search: []string{"office.test"}}})
	generation := e.generation
	// A local connection can outlive several VPN sessions. Its displayed
	// rule number must follow the LAN row, never a newly inserted grant.
	printer := policy.Destination{Host: "printer.office.test", Network: "tcp", Port: 80}
	initial := e.router.Decide(printer)
	live := e.book.Begin(observe.Entry{Host: printer.Host, Port: printer.Port, Network: printer.Network,
		Group: initial.Target, Exit: initial.Target, Order: initial.Order, Source: initial.Source, Rule: initial.Rule},
		func() { t.Error("unchanged LAN connection was revoked") })
	defer live.Finish()
	start := func(id string, test bool) {
		t.Helper()
		if err := e.vpn.Start(vpn.Profile{ID: id}, vpn.Credentials{Password: "fixture"}, test); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		for {
			s, link := e.vpn.Snapshot()
			if s.Phase == "error" {
				t.Fatal("VPN admission", s.Failure)
			}
			if link != nil || s.Verified {
				e.vpnEvent()
				return
			}
			select {
			case job := <-e.jobs:
				job(e)
			case <-e.vpn.Changes():
			case <-ctx.Done():
				t.Fatal("VPN admission timed out")
			}
		}
	}
	checkRows := func(want ...vpn.Resource) {
		t.Helper()
		e.status()
		result := send(command{Op: "rulePage", Query: observe.Query{Group: "gateway", Limit: 20}}).(event)
		rows := result["rows"].([]listedRule)
		if len(rows) != len(want) || result["count"] != len(want) || last["activeGrants"] != len(want) {
			t.Errorf("want %d live grants, got %d rows, %v active", len(want), len(rows), last["activeGrants"])
		} else {
			for i, r := range want {
				if rows[i].Inactive || rows[i].Resource == nil || *rows[i].Resource != r || rows[i].Order != i+2 {
					t.Errorf("wrong gateway rule at %d", i)
				}
			}
		}
		all := send(command{Op: "rules"}).([]policy.Rule)
		if len(all) != 1+len(want)+len(e.doc.Policy.Local) || all[0].Source != "company" {
			t.Errorf("unexpected full list of rules: %d", len(all))
		}
		lan := e.router.Decide(printer)
		page := send(command{Op: "rulePage", Query: observe.Query{Search: "#" + fmt.Sprint(lan.Order), Limit: 1}}).(event)
		found := page["rows"].([]listedRule)
		if lan.Rule != "LAN" || lan.Order != 3+len(want)+len(e.doc.Policy.Local) || len(found) != 1 || found[0].Kind != "LAN" {
			t.Errorf("LAN position drift: %+v", lan)
		}
		flows := e.book.View(observe.Query{Section: "connections", Limit: 10, Search: fmt.Sprintf("#%d", lan.Order)})
		if len(flows.Connections) != 1 || flows.Connections[0].Host != printer.Host {
			t.Errorf("live LAN flow no longer points to rule #%d", lan.Order)
		}
		raw, err := e.doc.Marshal()
		if err != nil || bytes.Contains(raw, []byte("service.test")) || bytes.Contains(raw, []byte("10.25.")) || bytes.Contains(raw, []byte("office.test")) || !bytes.Contains(raw, []byte("manual.test")) {
			t.Error("gateway or network snapshot written into saved settings, or manual rules lost")
		}
	}
	match := func(host string, port uint16, want string) {
		t.Helper()
		got := e.router.Decide(policy.Destination{Host: host, Network: "tcp", Port: port})
		if got.Target != want {
			t.Errorf("%s:%d got %s, want %s", host, port, got.Target, want)
		}
	}
	checkRows()
	start("A", true)
	checkRows()
	start("A", false)
	checkRows(a, subnet)
	match("manual.test", 80, policy.Enterprise)
	match(a.Host, 443, policy.Enterprise)
	match(a.Host, 22, policy.Block)
	match("10.25.1.5", 80, policy.Enterprise)
	if !e.router.CaptureRanges().Conflicts(netip.MustParsePrefix("10.25.1.0/24")) {
		t.Error("active grant missing from TUN")
	}
	send(command{Op: "disconnect"})
	checkRows()
	match("manual.test", 80, policy.Direct)
	match("10.25.1.5", 80, policy.Direct)
	// A reconnect may coalesce the manager's off/connecting notifications.
	// A flow opened in the gap must still be rechecked when B becomes live.
	revoked := false
	interim := e.book.Begin(observe.Entry{Host: "manual.test", Port: 80, Network: "tcp",
		Group: policy.Direct, Exit: policy.Direct}, func() { revoked = true })
	defer interim.Finish()
	start("B", false)
	if !revoked {
		t.Error("a direct connection opened between A and B survived the new company's policy")
	}
	checkRows(b)
	match(a.Host, 443, policy.Block)
	match(a.Host, 22, policy.Enterprise)
	match("10.25.1.5", 80, policy.Direct)
	if e.router.CaptureRanges().Conflicts(netip.MustParsePrefix("10.25.1.0/24")) {
		t.Error("TUN still reserves A")
	}
	if e.generation != generation {
		t.Error("VPN transition changed configuration generation")
	}
	send(command{Op: "mode", Mode: "global"})
	checkRows(b)
	match(b.Host, 22, policy.Enterprise)
	send(command{Op: "disconnect"})
	checkRows()

	// Hold the hand-off after admission but before the manager publishes
	// its link. Cancellation here must leave no visible or usable grants.
	send(command{Op: "mode", Mode: "rule"})
	send(command{Op: "localRules", Rules: []policy.Rule{{Kind: "DOMAIN", Value: "override.test", Target: policy.Block}}})
	e.vpn.BeforeConnect = func(ctx context.Context, info vpn.Info) error {
		if err := e.admit(ctx, info); err != nil {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	}
	if err := e.vpn.Start(vpn.Profile{ID: "A"}, vpn.Credentials{Password: "fixture"}, false); err != nil {
		t.Fatal(err)
	}
	select {
	case job := <-e.jobs:
		job(e)
	case <-time.After(3 * time.Second):
		t.Fatal("pending admission timed out")
	}
	if state, link := e.vpn.Snapshot(); state.Phase != "connecting" || link != nil || len(e.gateway.Resources) != 2 {
		t.Fatal("fixture did not reach admission hand-off")
	}
	pending := send(command{Op: "rulePage", Query: observe.Query{Group: "gateway", Limit: 20}}).(event)
	all := send(command{Op: "rules"}).([]policy.Rule)
	if pending["count"] != 0 || len(all) != 2 || all[0].Source != "company" || all[1].Source != "local" {
		t.Error("pending grants exposed before the link was established")
	}
	// 准入交接期内 rulePage 的普通规则 order 必须与 p.Table 实际序号对齐（不因未公开的 gateway 规则产生偏移错位）
	allPending := send(command{Op: "rulePage", Query: observe.Query{Group: "local", Limit: 20}}).(event)
	localRows := allPending["rows"].([]listedRule)
	if len(localRows) != 1 || localRows[0].Value != "override.test" {
		t.Fatalf("missing local rule during admission: %+v", localRows)
	}
	dec := e.router.Decide(policy.Destination{Host: "override.test", Port: 443, Network: "tcp"})
	// One manual domain, two pending grants and loopback precede our rule.
	if dec.Source != "local" || dec.Target != policy.Block || dec.Order != 5 || localRows[0].Order != dec.Order {
		t.Errorf("pending admission rulePage order=%d, decision %+v", localRows[0].Order, dec)
	}
	match(a.Host, 443, policy.Direct)
	send(command{Op: "disconnect"})
	checkRows()
}
