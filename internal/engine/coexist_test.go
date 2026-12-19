package engine

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lanvia/internal/capture"
)

type dualDevice struct {
	fixtureDevice
	bound atomic.Int32
}

func echoPair() (net.Conn, error) {
	a, b := net.Pipe()
	go func() { defer b.Close(); io.Copy(b, b) }()
	return a, nil
}
func (d *dualDevice) Underlay() capture.Physical {
	p := d.fixtureDevice.Underlay()
	p.Bind = func(_ context.Context, i int, n string, a netip.AddrPort) (net.Conn, error) {
		if i != p.V4 || n != "tcp4" || a.String() != "203.0.113.17:443" {
			return nil, capture.Conflict
		}
		d.bound.Add(1)
		return echoPair()
	}
	return p
}

// Only the in-process proxy listener may open a loopback port. Both the
// physical interface and the destination are pipes, even after rollback.
func TestIndependentIngresses(t *testing.T) {
	for _, tc := range []string{"proxy-first", "tun-first", "commit-failure", "lost", "quit"} {
		t.Run(tc, func(t *testing.T) {
			e := newEngine(t.TempDir(), func(event) {})
			var plain atomic.Int32
			e.network.Dial = func(_ context.Context, n, address string) (net.Conn, error) {
				if n != "tcp" || address != "203.0.113.17:443" {
					return nil, capture.Conflict
				}
				plain.Add(1)
				return echoPair()
			}
			if err := e.start(""); err != nil {
				t.Fatal(err)
			}
			closed := false
			defer func() {
				if !closed {
					e.close()
				}
			}()
			dev := &dualDevice{fixtureDevice: fixtureDevice{lost: make(chan struct{}), closed: make(chan struct{})}}
			if tc == "commit-failure" {
				dev.failure = capture.Uplink
			}
			e.requestDevice = func(string, []byte) (capture.Device, error) { return dev, nil }
			tunnel := func(on bool) {
				t.Helper()
				cmd := command{Op: "tun", On: on, Digest: strings.Repeat("1", 40), Authorization: base64.StdEncoding.EncodeToString(make([]byte, 32))}
				if _, err := e.handle(cmd); (on && err != deferred) || (!on && err != nil) {
					t.Fatal(err)
				}
				for e.tunChanging {
					select {
					case job := <-e.jobs:
						job(e)
					case <-time.After(3 * time.Second):
						t.Fatal("transition timed out")
					}
				}
			}
			proxy := func(on bool) {
				if _, err := e.handle(command{Op: "proxy", On: on}); err != nil {
					t.Fatal(err)
				}
			}
			if tc == "tun-first" {
				tunnel(true)
			}
			proxy(true)
			addr := e.proxy.Addr()
			check := func(bound bool) {
				t.Helper()
				if e.proxy == nil || e.proxy.Addr() != addr || (e.tunName() != "") != bound {
					t.Fatal("incorrect ingress state")
				}
				c, err := net.DialTimeout("tcp", addr, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				a, b := plain.Load(), dev.bound.Load()
				io.WriteString(c, "CONNECT 203.0.113.17:443 HTTP/1.1\r\nHost: 203.0.113.17:443\r\n\r\n")
				reader := bufio.NewReader(c)
				if resp, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"}); err != nil || resp.StatusCode != 200 {
					t.Fatal("proxy failed", err)
				}
				io.WriteString(c, "check")
				var reply [5]byte
				if _, err := io.ReadFull(reader, reply[:]); err != nil || string(reply[:]) != "check" {
					t.Fatal(err)
				}
				if bound && (plain.Load() != a || dev.bound.Load() != b+1) || !bound && (plain.Load() != a+1 || dev.bound.Load() != b) {
					t.Fatal("wrong uplink or recursion")
				}
			}
			if tc != "tun-first" {
				check(false)
				tunnel(true)
			}
			if tc == "commit-failure" {
				if e.tunFailure != "tun_uplink" || dev.ends.Load() != 1 {
					t.Fatal("failed tunnel not released")
				}
				check(false)
				return
			}
			check(true)
			switch tc {
			case "quit":
				done := e.session.Done()
				e.close()
				closed = true
				select {
				case <-done:
				default:
					t.Fatal("tunnel survived exit")
				}
				if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
					c.Close()
					t.Fatal("proxy survived exit")
				}
			case "tun-first":
				proxy(false)
				if e.proxy != nil || e.tunName() != dev.Name() || dev.ends.Load() != 0 {
					t.Fatal("proxy stopped the tunnel")
				}
				tunnel(false)
			case "lost":
				close(dev.lost)
				select {
				case <-e.session.Done():
				case <-time.After(3 * time.Second):
					t.Fatal("link still active")
				}
				e.stopTUN(capture.Lost)
				check(false)
			default:
				tunnel(false)
				check(false)
				proxy(false)
			}
			if dev.ends.Load() != 1 {
				t.Fatal("bad lease release count")
			}
		})
	}
}
