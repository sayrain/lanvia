package engine

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lanvia/internal/capture"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

type movingDevice struct {
	dualDevice
	changes chan struct{}
	resume  chan struct{}
	next    capture.Physical
	fail    error
}

func (d *movingDevice) Changes() <-chan struct{} { return d.changes }
func (d *movingDevice) Refresh(ctx context.Context) (capture.Physical, error) {
	if d.resume != nil {
		if _, timed := ctx.Deadline(); timed {
			return capture.Physical{}, context.DeadlineExceeded
		}
		select {
		case <-d.resume:
		case <-ctx.Done():
			return capture.Physical{}, ctx.Err()
		}
	}
	return d.next, d.fail
}

func TestTUNMovesWithoutRegistration(t *testing.T) {
	for _, tc := range []string{"mixed DNS", "lost path", "overlap", "empty", "old reply", "cancel wait", "offline wake", "wake", "stable wake", "uplink first", "unreachable"} {
		t.Run(tc, func(t *testing.T) {
			e := newEngine(t.TempDir(), func(event) {})
			if err := e.start(""); err != nil {
				t.Fatal(err)
			}
			defer e.close()
			d := &movingDevice{changes: make(chan struct{}, 1)}
			d.lost = make(chan struct{})
			d.closed = make(chan struct{})
			attempts := 0
			e.requestDevice = func(string) (capture.Device, error) { attempts++; return d, nil }
			if _, err := e.handle(command{Op: "localRules", Rules: []policy.Rule{{ID: "protected", Kind: "IP-CIDR", Value: "10.21.0.0/16", Target: policy.Enterprise}}}); err != nil {
				t.Fatal(err)
			}
			job := func() {
				t.Helper()
				select {
				case f := <-e.jobs:
					f(e)
				case <-time.After(2 * time.Second):
					t.Fatal("completion missing")
				}
			}
			if _, err := e.handle(command{Op: "tun", On: true, Digest: strings.Repeat("a", 40)}); err != deferred {
				t.Fatal(err)
			}
			for e.tunChanging {
				job()
			}
			if e.tunName() == "" {
				t.Fatal(e.tunFailure)
			}
			old := e.session
			oldSignal := old.UplinkLost()
			d.next = d.Underlay()
			d.next.V4 = 9
			d.next.DNS = []netip.Addr{netip.MustParseAddr("192.0.2.12"), netip.MustParseAddr("fe80::1")}
			d.next.Bind = func(_ context.Context, index int, _ string, addr netip.AddrPort) (net.Conn, error) {
				if index != 9 || addr.String() != "203.0.113.17:443" {
					return nil, capture.Lost
				}
				return echoPair()
			}
			flow, err := e.router.Dial(t.Context(), policy.Destination{Ingress: "tun", Host: "203.0.113.17", Network: "tcp", Port: 443})
			if err != nil {
				t.Fatal("open before change", err)
			}
			defer flow.Close()
			want := ""
			switch tc {
			case "cancel wait", "offline wake":
				d.resume = make(chan struct{})
			case "unreachable", "stable wake":
				d.next = d.Underlay()
			case "lost path":
				d.fail = capture.Lost
				want = "tun_lost"
			case "overlap":
				d.next.Local = []netip.Prefix{netip.MustParsePrefix("10.21.0.0/24")}
				want = "tun_conflict"
			case "empty":
				d.next.DNS = nil
				want = "tun_resolver"
			}
			if tc == "uplink first" || tc == "unreachable" {
				e.uplinkLost()
			} else if strings.HasSuffix(tc, "wake") {
				for _, op := range []string{"suspend", "wake"} {
					if _, err := e.handle(command{Op: op}); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				d.changes <- struct{}{}
				<-e.session.Changes()
				e.refreshTUN(networkChange)
			}
			if !e.tunRefreshing || e.tunName() == "" {
				t.Fatal("transient refresh incorrectly hid active tunnel")
			}
			if tc == "offline wake" {
				// The sheet uses diagnose (not match) even for local previews.
				d := command{Op: "diagnose", Destination: policy.Destination{Host: "preview.test", Port: 443, Network: "tcp"}}
				if data, err := e.handle(d); err != nil || data.(event)["decision"] == nil {
					t.Fatalf("offline preview should remain available: %v", err)
				}
				d.On = true
				if _, err := e.handle(d); err != vpn.Busy {
					t.Fatalf("online verification during recovery: %v", err)
				}
				// DNS may republish while the physical route is still missing.
				updated, err := e.compile(e.doc)
				if err != nil {
					t.Fatal(err)
				}
				e.router.Install(updated)
			}
			netw := e.router.Plan().Network
			if c, err := netw.Direct(t.Context(), "tcp", "203.0.113.17:443"); err == nil {
				c.Close()
				t.Error("new dial used an unverified path")
			}
			if netw.Lookup == nil || netw.ExchangeDNS == nil {
				t.Fatal("system DNS fallback enabled while waiting")
			}
			if _, err := netw.ExchangeDNS(t.Context(), nil); err == nil {
				t.Fatal("DNS forwarded while waiting")
			}
			e.refreshTUN(networkChange)
			stopped := tc == "old reply" || tc == "cancel wait"
			if stopped {
				if _, err := e.handle(command{Op: "tun", On: false}); err != nil {
					t.Fatal("could not stop during refresh", err)
				}
			} else if d.resume != nil {
				close(d.resume)
			}
			job()
			if attempts != 1 || d.commits.Load() != 1 || e.tunFailure != want || e.tunRefreshing || e.tunChanging {
				t.Fatal("second authorization, commit or stale status", attempts, e.tunFailure)
			}
			_ = flow.SetDeadline(time.Now().Add(time.Second))
			_, writeErr := flow.Write([]byte("x"))
			if tc == "stable wake" {
				var b [1]byte
				if n, err := flow.Read(b[:]); writeErr != nil || n != 1 || err != nil || b[0] != 'x' {
					t.Fatal("an unchanged wake closed a valid connection", writeErr, err)
				}
			} else if writeErr == nil {
				t.Fatal("old network connection survived path change")
			}
			if want != "" || stopped {
				if e.session != nil || d.ends.Load() != 1 || e.router.Plan().Expand != nil {
					t.Fatal("failed refresh retained tunnel")
				}
				return
			}
			if old != e.session || oldSignal == e.session.UplinkLost() {
				t.Fatal("stale route lease")
			}
			conn, err := e.router.Dial(t.Context(), policy.Destination{Ingress: "tun", Host: "203.0.113.17", Network: "tcp", Port: 443})
			if err != nil {
				t.Fatal("new binding missing", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(time.Second))
			var b [1]byte
			if _, err := conn.Write([]byte("y")); err != nil {
				t.Fatal(err)
			}
			if n, err := conn.Read(b[:]); err != nil || n != 1 || b[0] != 'y' {
				t.Fatal("forwarding did not resume", err)
			}
		})
	}
}
