package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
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

type fakeProxyLease struct {
	done    chan struct{}
	changed atomic.Bool
	closed  atomic.Int32
}

func (l *fakeProxyLease) Done() <-chan struct{}     { return l.done }
func (l *fakeProxyLease) Recovery() <-chan struct{} { return nil }
func (l *fakeProxyLease) Changed() bool             { return l.changed.Load() }
func (l *fakeProxyLease) RecoveryFailed() bool      { return false }
func (l *fakeProxyLease) Restored() bool            { return false }
func (l *fakeProxyLease) Outcome() capture.ProxyRecoverOutcome {
	if l.changed.Load() {
		return capture.ProxyRecoverExternalChanged
	}
	return capture.ProxyRecoverRestored
}
func (l *fakeProxyLease) Close() error {
	if l.closed.Add(1) == 1 {
		close(l.done)
	}
	return nil
}

// 验证免密启动 TUN、VPN 已连接状态下热切 TUN，以及特权服务免密系统代理租约的启停与第三方变更回收。
func TestPasswordlessTUNHotToggleAndDaemonProxy(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	defer e.close()
	setupRouteVPN(e, nil)
	startRouteVPN(t, e, "connected")

	device := &fixtureDevice{lost: make(chan struct{}), closed: make(chan struct{})}
	e.requestDevice = func(_ string, ticket []byte) (capture.Device, error) {
		if len(ticket) != 0 {
			t.Errorf("expected passwordless empty ticket, got %d bytes", len(ticket))
		}
		return device, nil
	}
	// VPN 已连接时直接免密热启 TUN，不应报 vpn.Busy，也不应断开已有 VPN。
	if _, err := e.handle(command{Op: "tun", On: true, Digest: strings.Repeat("b", 40)}); err != deferred {
		t.Fatalf("hot-enabling TUN while VPN connected failed: %v", err)
	}
	for e.tunChanging {
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(2 * time.Second):
			t.Fatal("TUN transition timed out")
		}
	}
	if e.tunName() != device.Name() {
		t.Fatalf("expected active TUN, got failure %q", e.tunFailure)
	}
	if state, link := e.vpn.Snapshot(); state.Phase != "connected" || link == nil {
		t.Fatalf("VPN disconnected during hot TUN toggle: %+v", state)
	}

	// 测试特权服务免密系统代理开启、第三方篡改检测与关闭。
	lease := &fakeProxyLease{done: make(chan struct{})}
	var gotPort uint16
	e.requestSysProxy = func(_ string, port uint16) (capture.SystemProxyLease, error) {
		gotPort = port
		return lease, nil
	}
	if _, err := e.handle(command{Op: "sysProxy", On: true, Digest: strings.Repeat("c", 40)}); err != deferred {
		t.Fatalf("sysProxy enable failed: %v", err)
	}
	for e.sysProxyChanging {
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(2 * time.Second):
			t.Fatal("sysProxy transition timed out")
		}
	}
	if e.sysProxy == nil || gotPort < 1024 || e.proxy == nil {
		t.Fatalf("expected active daemon system proxy lease, port=%d", gotPort)
	}
	if _, err := e.handle(command{Op: "sysProxy", On: false}); err != nil {
		t.Fatal(err)
	}
	if e.sysProxy != nil || e.proxy != nil || lease.closed.Load() != 1 {
		t.Fatal("daemon system proxy did not cleanly restore and stop listener")
	}
	e.vpn.Disconnect()
	if _, err := e.handle(command{Op: "tun", On: false}); err != nil {
		t.Fatal(err)
	}
}

// 只读后台网络服务探测（serviceCheck）：用于启动与排查时提前发现版本升级导致的签名失配或服务失联，
// 既覆盖 TUN 也覆盖系统代理免密切换，绝不修改网络设置。
func TestServiceCheckIdentifiesStaleAndHealthyService(t *testing.T) {
	var replies []event
	e := newEngine(t.TempDir(), func(ev event) {
		if ev["event"] == "response" {
			replies = append(replies, ev)
		}
	})
	t.Cleanup(e.close)
	if _, err := e.handle(command{Op: "initialize"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.handle(command{Op: "serviceCheck", Digest: "bad"}); err != capture.Permission {
		t.Fatalf("expected invalid digest to fail with Permission, got %v", err)
	}
	cases := []struct {
		name      string
		result    error
		wantError string
	}{
		{"identity-mismatch", errors.New("tun_identity"), "tun_identity"},
		{"service-down", errors.New("tun_service_down"), "tun_service_down"},
		{"healthy", nil, ""},
	}
	for _, tc := range cases {
		replies = nil
		e.identifyService = func(hash string) error {
			if len(hash) != 40 {
				t.Errorf("unexpected hash len %d", len(hash))
			}
			return tc.result
		}
		if _, err := e.handle(command{Op: "serviceCheck", Ticket: tc.name, Digest: strings.Repeat("d", 40)}); err != deferred {
			t.Fatalf("%s: expected deferred, got %v", tc.name, err)
		}
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: serviceCheck timed out", tc.name)
		}
		if len(replies) != 1 || replies[0]["ticket"] != tc.name {
			t.Fatalf("%s: unexpected replies %+v", tc.name, replies)
		}
		got, _ := replies[0]["error"].(string)
		if got != tc.wantError {
			t.Fatalf("%s: error = %q, want %q", tc.name, got, tc.wantError)
		}
		if e.tunName() != "" || e.sysProxy != nil {
			t.Fatalf("%s: read-only check must not open TUN or system proxy", tc.name)
		}
	}
}
