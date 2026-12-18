package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lanvia/internal/capture"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

type fixtureDevice struct {
	closed, lost  chan struct{}
	commits, ends atomic.Int32
	failure       error
}

func (f *fixtureDevice) Name() string          { return "utun994" }
func (f *fixtureDevice) Lost() <-chan struct{} { return f.lost }
func (f *fixtureDevice) Commit() error         { f.commits.Add(1); return f.failure }
func (f *fixtureDevice) Close() error {
	if f.ends.Add(1) == 1 {
		close(f.closed)
	}
	return nil
}
func (f *fixtureDevice) Read([]byte) (int, error)    { <-f.closed; return 0, io.EOF }
func (f *fixtureDevice) Write(b []byte) (int, error) { return len(b), nil }
func (f *fixtureDevice) Underlay() capture.Physical {
	return capture.Physical{V4: 2, DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}, Local: []netip.Prefix{netip.MustParsePrefix("172.16.8.0/24")},
		Bind: func(context.Context, int, string, netip.AddrPort) (net.Conn, error) { return nil, capture.Lost }}
}

func TestTunnelTransaction(t *testing.T) {
	for _, scenario := range []string{"enable-disable", "overlap", "commit-failure", "peer-lost", "authorization", "grant-refused", "parent-exit"} {
		t.Run(scenario, func(t *testing.T) {
			secret := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("A", 32)))
			var output string
			e := newEngine(t.TempDir(), func(v event) { b, _ := json.Marshal(v); output += string(b) })
			if err := e.start(""); err != nil {
				t.Fatal(err)
			}
			if scenario != "parent-exit" {
				defer e.close()
			}
			setupRouteVPN(e, nil)
			device := &fixtureDevice{lost: make(chan struct{}), closed: make(chan struct{})}
			var requestBytes []byte
			e.requestDevice = func(_ string, ticket []byte) (capture.Device, error) {
				requestBytes = ticket
				if scenario == "grant-refused" {
					return nil, capture.Permission
				}
				return device, nil
			}
			c := command{Op: "tun", On: true, Digest: strings.Repeat("a", 40), Authorization: secret, Ticket: "change"}
			if scenario == "authorization" {
				c.Authorization = "bad"
				if _, err := e.handle(c); err != capture.Permission || e.tunChanging {
					t.Fatal("bad authorization proceeded")
				}
				return
			}
			if scenario == "overlap" {
				if _, err := e.handle(command{Op: "company", Networks: []string{"172.16.8.128/25"}}); err != nil {
					t.Fatal(err)
				}
				// A disconnected client now follows ordinary rules. Pin this
				// range to VPN so capture still has to enforce it at startup.
				rule := policy.Rule{ID: "protected", Kind: "IP-CIDR", Value: "172.16.8.128/25", Target: policy.Enterprise}
				if _, err := e.handle(command{Op: "localRules", Rules: []policy.Rule{rule}}); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "commit-failure" {
				device.failure = capture.Resolver
			}
			if _, err := e.handle(c); err != deferred || !e.tunChanging {
				t.Fatal("not deferred", err)
			}
			if scenario == "parent-exit" {
				e.close()
				select {
				case <-device.closed:
				case <-time.After(time.Second):
					t.Fatal("orphan device")
				}
				return
			}
			if _, err := e.handle(c); err != vpn.Busy {
				t.Fatal("parallel activation accepted")
			}
			if _, err := e.handle(command{Op: "scene", Scene: "office"}); err != vpn.Busy {
				t.Fatal("policy changed during commit")
			}
			for e.tunChanging {
				if e.tunName() != "" {
					t.Fatal("unverified status")
				}
				select {
				case job := <-e.jobs:
					job(e)
					e.status()
				case <-time.After(2 * time.Second):
					t.Fatal("stuck transition")
				}
			}
			if strings.Contains(output, secret) || len(requestBytes) != 32 || strings.Trim(string(requestBytes), "\x00") != "" {
				t.Fatal("grant retained in response or memory")
			}
			switch scenario {
			case "grant-refused":
				if e.tunFailure != "tun_permission" || device.commits.Load() != 0 {
					t.Fatal("authorization result")
				}
				return
			case "overlap":
				if e.tunFailure != "tun_conflict" || device.commits.Load() != 0 {
					t.Fatal("committed conflict")
				}
			case "commit-failure":
				if e.tunFailure != "tun_resolver" || device.commits.Load() != 1 {
					t.Fatal("commit failure")
				}
			default:
				if e.tunName() != device.Name() || e.router.Plan().Expand == nil {
					t.Fatal("missing live state")
				}
				// The manual overlay is active only in an authenticated session.
				startRouteVPN(t, e, "connected")
				_, err := e.handle(command{Op: "company", Networks: []string{"172.16.0.0/16"}})
				if err != capture.Conflict || len(e.doc.Policy.Networks) != 0 {
					t.Fatal("active conflict committed")
				}
				e.vpn.Disconnect()
				if scenario == "peer-lost" {
					close(device.lost)
					select {
					case <-e.session.Done():
					case <-time.After(time.Second):
						t.Fatal("stale peer")
					}
					if e.tunName() != "" {
						t.Fatal("stale status")
					}
					e.stopTUN(capture.Lost)
					if e.tunFailure != "tun_lost" {
						t.Fatal("missing reason")
					}
				} else if _, err = e.handle(command{Op: "tun"}); err != nil {
					t.Fatal(err)
				}
			}
			if e.tunName() != "" || device.ends.Load() != 1 || e.router.Plan().Expand != nil || e.router.Plan().Network.Dial != nil {
				t.Fatal("rollback incomplete")
			}
		})
	}
}
