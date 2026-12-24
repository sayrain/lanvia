package capture

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

type pathDevice struct {
	*memoryDevice
	changes chan struct{}
	read    func() (Physical, error)
}

func (d *pathDevice) Changes() <-chan struct{}                  { return d.changes }
func (d *pathDevice) Refresh(context.Context) (Physical, error) { return d.read() }

func TestPathRecoveryKeepsPacketStack(t *testing.T) {
	r := newRouter(t)
	d := &pathDevice{memoryDevice: fakeDevice(t), changes: make(chan struct{}, 1)}
	s, err := Prepare(d, r, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Commit(); err != nil {
		t.Fatal(err)
	}
	plan := *r.Plan()
	plan.Network, plan.Expand = s.Network(), s.Lookup
	r.ReplaceNetwork(&plan)
	ip := question(t, d.peer, "udp", "host.example.test", false, false)
	exercise(t, d.peer, "tcp", ip, 443, false)
	plan.PauseNetwork()
	r.ReplaceNetwork(&plan)
	exercise(t, d.peer, "tcp", ip, 443, true)

	next := d.Underlay()
	bind := next.Bind
	next.V4, next.V6 = 9, 0
	next.DNS = []netip.Addr{netip.MustParseAddr("192.0.2.99")}
	next.Bind = func(ctx context.Context, i int, network string, addr netip.AddrPort) (net.Conn, error) {
		if i != 9 || (addr.Port() == 53 && addr.Addr() != next.DNS[0]) {
			return nil, Conflict
		}
		return bind(ctx, 4, network, addr)
	}
	offline := true
	d.read = func() (Physical, error) {
		if offline {
			offline = false
			d.changes <- struct{}{}
			return Physical{}, physicalPath
		}
		return next, nil
	}
	p, err := s.ReadPath(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyPath(p, r.CaptureRanges()); err != nil {
		t.Fatal(err)
	}
	plan.ResumeNetwork(s.Network())
	r.ReplaceNetwork(&plan)
	if got := question(t, d.peer, "tcp", "host.example.test", false, false); got != ip {
		t.Fatal("lost synthetic mapping during network change")
	}
	exercise(t, d.peer, "tcp", ip, 443, false)
	exercise(t, d.peer, "udp", ip, 2022, false)
	if d.applied.Load() != 1 || d.closed.Load() != 0 {
		t.Fatal("reopened or released the device")
	}
}

// A missed notification must not strand an otherwise healthy lease. One
// minute of virtual time exercises both the old 5s and 8s deadlines.
func TestPathWaitsForNetwork(t *testing.T) {
	for _, notification := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			calls := 0
			d := &pathDevice{changes: make(chan struct{}, 1)}
			d.read = func() (Physical, error) {
				calls++
				if time.Since(start) >= time.Minute {
					return Physical{V4: 9}, nil
				}
				if time.Since(start) < 30*time.Second {
					return Physical{}, physicalPath
				}
				return Physical{}, noResolvers
			}
			s := &Session{device: d, done: make(chan struct{})}
			if notification {
				time.AfterFunc(time.Minute, func() { d.changes <- struct{}{} })
			}
			ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second)
			defer cancel()
			p, err := s.ReadPath(ctx)
			if err != nil || p.V4 != 9 {
				t.Fatalf("path was not restored: %d, %v", p.V4, err)
			}
			if calls < 2 || calls > 30 {
				t.Fatalf("unexpected retry rate: %d reads", calls)
			}
			if elapsed := time.Since(start) - time.Minute; elapsed > 5*time.Second || (notification && elapsed > 0) {
				t.Fatalf("delayed path refresh: %v", elapsed)
			}
		})
	}
}

func TestPathWaitStopsOnLossOrCancellation(t *testing.T) {
	for _, cancelWait := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d := &pathDevice{read: func() (Physical, error) { return Physical{}, physicalPath }}
			s := &Session{device: d, done: make(chan struct{})}
			result := make(chan error, 1)
			go func() {
				_, err := s.ReadPath(ctx)
				result <- err
			}()
			time.Sleep(time.Minute)
			if cancelWait {
				cancel()
			} else {
				close(s.done)
			}
			want := Lost
			if cancelWait {
				want = context.Canceled
			}
			before := time.Now()
			if err := <-result; err != want || !time.Now().Equal(before) {
				t.Fatalf("wait did not stop promptly: %v", err)
			}
		})
	}
}

func TestPathVerificationRemainsBounded(t *testing.T) {
	for _, failure := range []error{Lost, Permission, otherTunnel, Uplink, Conflict, dnsVerify, incompleteRoutes, virtualResolvers, scopedResolvers} {
		synctest.Test(t, func(t *testing.T) {
			d := &pathDevice{read: func() (Physical, error) { return Physical{}, failure }}
			s := &Session{device: d, done: make(chan struct{})}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if _, err := s.ReadPath(ctx); err != failure {
				t.Errorf("expected %v, got %v", failure, err)
			}
		})
	}
}
