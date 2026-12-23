package engine

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lanvia/internal/capture"
	"lanvia/internal/forward"
	"lanvia/internal/policy"
	"lanvia/internal/store"
	"lanvia/internal/vpn"
)

// A device with one physical route (172.16.8.0/24) and a link that never
// opens actual sockets. Exercise both the policy and the admission callback.
type routeLink struct {
	info vpn.Info
	end  chan struct{}
}

func (l *routeLink) Dial(context.Context, string, netip.AddrPort) (net.Conn, error) {
	return nil, vpn.Denied
}
func (l *routeLink) Lookup(context.Context, string) ([]netip.Addr, error) { return nil, vpn.NoDNS }
func (l *routeLink) Done() <-chan struct{}                                { return l.end }
func (l *routeLink) Err() error                                           { return vpn.Network }
func (l *routeLink) Close()                                               { close(l.end) }

func (l *routeLink) Info() vpn.Info { return l.info }

func setupRouteVPN(e *Engine, resources []vpn.Resource) *atomic.Int32 {
	var attempts atomic.Int32
	e.vpn = vpn.New(func(context.Context, vpn.Profile, vpn.Credentials, vpn.Prompt) (vpn.Link, error) {
		attempts.Add(1)
		return &routeLink{vpn.Info{Resources: resources}, make(chan struct{})}, nil
	})
	e.vpn.BeforeConnect = e.admit
	e.router = forward.New(e.router.Plan(), e.vpn, e.book)
	return &attempts
}

func startRouteVPN(t *testing.T, e *Engine, want string) vpn.State {
	t.Helper()
	if err := e.vpn.Start(vpn.Profile{ID: "fixture"}, vpn.Credentials{Password: "fixture"}, false); err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	for {
		s, _ := e.vpn.Snapshot()
		if s.Phase == want {
			return s
		}
		if s.Phase == "connected" || s.Phase == "error" {
			t.Fatalf("wanted %s, got %s %s", want, s.Phase, s.Failure)
		}
		select {
		case job := <-e.jobs:
			job(e)
		case <-e.vpn.Changes():
		case <-timer.C:
			t.Fatal("admission hung")
		}
	}
}
func TestDormantAndActiveRoutesOnOfficeLAN(t *testing.T) {
	old := vpn.Resource{Host: "172.16.8.128/25", Protocol: "all", To: 65535}
	other := vpn.Resource{Host: "10.23.0.0/16", Protocol: "all", To: 65535}
	for _, scenario := range []string{"manual", "old-grant", "current-grant", "new-grant", "pinned", "old-interval"} {
		t.Run(scenario, func(t *testing.T) {
			e := newEngine(t.TempDir(), func(event) {})
			if err := e.start(""); err != nil {
				t.Fatal(err)
			}
			defer e.close()
			current := other
			if scenario == "current-grant" || scenario == "new-grant" {
				current = old
			}
			attempts := setupRouteVPN(e, []vpn.Resource{current})
			doc := e.doc.Clone()
			switch scenario {
			case "manual":
				doc.Policy.Networks = []string{old.Host}
			case "old-grant", "current-grant", "old-interval":
				legacy := old
				if scenario == "old-interval" {
					legacy.Host = "172.16.0.1~172.16.15.255"
				}
				// Open an actual previous-version document, including its
				// obsolete grants. New configurations cannot set this field.
				raw, err := json.Marshal(event{"schema": doc.Schema, "preferences": doc.Preferences,
					"policy": event{"mode": "rule", "scene": policy.Follow, "learned": []vpn.Resource{legacy}}})
				if err != nil {
					t.Fatal(err)
				}
				doc, err = store.Decode(raw)
				if err != nil {
					t.Fatal(err)
				}
			case "pinned":
				doc.Policy.Local = []policy.Rule{{ID: "manual", Kind: "IP-CIDR", Value: old.Host, Target: policy.Enterprise}}
			}
			if err := e.apply(doc, true, true); err != nil {
				t.Fatal(err)
			}
			device := &fixtureDevice{lost: make(chan struct{}), closed: make(chan struct{})}
			e.requestDevice = func(string) (capture.Device, error) { return device, nil }
			c := command{Op: "tun", On: true, Digest: strings.Repeat("a", 40)}
			if _, err := e.handle(c); err != deferred {
				t.Fatal(err)
			}
			for e.tunChanging {
				select {
				case job := <-e.jobs:
					job(e)
				case <-time.After(3 * time.Second):
					t.Fatal("device transition hung")
				}
			}
			if scenario == "pinned" {
				if e.tunName() != "" || e.tunFailure != "tun_conflict" || device.commits.Load() != 0 {
					t.Fatal("an explicit always-VPN rule could be bypassed")
				}
				return
			}
			if e.tunName() == "" || device.commits.Load() != 1 {
				t.Fatal("dormant VPN blocked ordinary TUN", e.tunFailure)
			}
			dst := policy.Destination{Host: "172.16.8.155", Port: 443}
			if got := e.router.Decide(dst); got.Target != policy.Direct || got.Protected {
				t.Fatal("office routing changed", got)
			}
			switch scenario {
			case "manual":
				p := vpn.Profile{Name: "fixture", Type: "easyconnect", Gateway: "https://vpn.example.test/", Username: "tester"}
				id, err := e.handle(command{Op: "saveProfile", Profile: p})
				if err != nil {
					t.Fatal(err)
				}
				p.ID = id.(string)
				if _, err = e.handle(command{Op: "connect", Profile: p, ID: p.ID, Password: "fixture"}); err != capture.Conflict || attempts.Load() != 0 {
					t.Fatal("known overlap must be caught before login", err)
				}
			case "new-grant", "current-grant":
				if s := startRouteVPN(t, e, "error"); s.Failure != "tun_conflict" {
					t.Fatal("overlapping grant not rejected", s.Failure)
				}
			default:
				startRouteVPN(t, e, "connected")
				if got := e.router.Decide(dst); got.Target != policy.Direct || got.Protected {
					t.Fatal("another gateway inherited a stale grant", got)
				}
				if got := e.router.Decide(policy.Destination{Host: "10.23.3.4", Port: 22}); got.Target != policy.Enterprise {
					t.Fatal("current grant missing", got)
				}
				if _, err := e.handle(command{Op: "company", Networks: []string{old.Host}}); err != capture.Conflict {
					t.Fatal("live reconfiguration allowed bypass", err)
				}
				e.vpn.Disconnect()
			}
			if e.tunName() == "" || device.ends.Load() != 0 {
				t.Fatal("ordinary TUN was disrupted")
			}
		})
	}
}
