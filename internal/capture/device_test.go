package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mipstack"
	"golang.org/x/net/dns/dnsmessage"
	"lanvia/internal/forward"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

type memoryDevice struct {
	peer            *mipstack.Stack
	lost            chan struct{}
	physical        Physical
	closed, applied atomic.Int32
	fail            bool
}

func (d *memoryDevice) Name() string { return "utun40" }
func (d *memoryDevice) Commit() error {
	if d.fail {
		return Resolver
	}
	d.applied.Add(1)
	return nil
}
func (d *memoryDevice) Lost() <-chan struct{} { return d.lost }
func (d *memoryDevice) Underlay() Physical    { return d.physical }
func (d *memoryDevice) Close() error          { d.closed.Add(1); return d.peer.Close() }
func (d *memoryDevice) Read(b []byte) (int, error) {
	sizes := []int{0}
	for {
		n, e := d.peer.Read([][]byte{b[4:]}, sizes, 0)
		if e != nil {
			return 0, e
		}
		if n == 0 {
			continue
		}
		tag := uint32(2)
		if b[4]>>4 == 6 {
			tag = 30
		}
		binary.BigEndian.PutUint32(b, tag)
		return sizes[0] + 4, nil
	}
}
func (d *memoryDevice) Write(b []byte) (int, error) {
	tag := binary.BigEndian.Uint32(b)
	if !(tag == 2 && b[4]>>4 == 4 || tag == 30 && b[4]>>4 == 6) {
		return 0, errors.New("framing")
	}
	_, e := d.peer.Write([][]byte{b[4:]}, 0)
	return len(b), e
}
func fakeDevice(t *testing.T) *memoryDevice {
	t.Helper()
	host, e := mipstack.New(mipstack.Config{MTU: MTU, LocalAddresses: []netip.Prefix{netip.MustParsePrefix("198.18.0.2/32"), netip.MustParsePrefix("fd7a:6c61:6e76:6961::2/128")}})
	if e != nil {
		t.Fatal(e)
	}
	if e = host.Start(); e != nil {
		t.Fatal(e)
	}
	return &memoryDevice{peer: host, lost: make(chan struct{}), physical: Physical{V4: 4, V6: 6, DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}, Bind: func(ctx context.Context, index int, netw string, a netip.AddrPort) (net.Conn, error) {
		if a.Addr().Is4() && index != 4 || a.Addr().Is6() && index != 6 {
			return nil, Conflict
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			if a.Port() != 53 {
				io.Copy(server, server)
				return
			}
			// A pipe implements a stream, so net.Resolver uses a DNS length prefix.
			var sz [2]byte
			if _, err := io.ReadFull(server, sz[:]); err != nil {
				return
			}
			data := make([]byte, binary.BigEndian.Uint16(sz[:]))
			if _, err := io.ReadFull(server, data); err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(data) != nil || len(q.Questions) != 1 {
				return
			}
			question := q.Questions[0]
			if question.Name.String() != "host.example.test." {
				return
			}
			q.Response = true
			q.RecursionAvailable = true
			q.Additionals = nil
			if question.Type == dnsmessage.TypeA {
				q.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Class: question.Class, Type: question.Type, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 23}}}}
			}
			out, err := q.Pack()
			if err != nil {
				return
			}
			server.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
		}()
		return client, nil
	}}}
}
func newRouter(t *testing.T) *forward.Router {
	table, e := policy.Compile(policy.Config{Mode: "rule", Scene: policy.Away, Domains: []string{"company.test"}, Networks: []string{"10.8.0.0/16", "fd23::/48"}, Learned: []vpn.Resource{{Host: "172.16.0.4~172.16.254.99", Protocol: "all", From: 0, To: 65535}}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	return forward.New(&forward.Plan{Table: table}, vpn.New(nil), observe.New(observe.Archive{}))
}
func TestDeviceSession(t *testing.T) {
	router := newRouter(t)
	d := fakeDevice(t)
	session, err := Prepare(d, router, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	old := router.Plan()
	next := *old
	next.Network = session.Network()
	next.Expand = session.Lookup
	router.Update(&next)
	if d.applied.Load() != 0 {
		t.Fatal("early route mutation")
	}
	if err = session.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, v6 := range []bool{false, true} {
		question(t, d.peer, "udp", "intranet.company.test", v6, true)
		ip := question(t, d.peer, "tcp", "host.example.test", v6, false)
		if session.Lookup(ip) != "host.example.test" {
			t.Fatal("lost name")
		}
		exercise(t, d.peer, "tcp", ip, 22, false)
		exercise(t, d.peer, "udp", ip, 2022, false)
		c, err := router.Dial(t.Context(), policy.Destination{Host: ip.String(), Port: 443})
		if err != nil {
			t.Fatal("crossing TUN and local proxy", err)
		}
		c.Close()
		if old.Table.Match(policy.Destination{IP: ip}, true).Target != policy.Block {
			t.Fatal("stale fake IP allowed")
		}
	}
	for _, a := range []string{"[fd23:1::1]:1234", "203.0.113.4:1234", "host.example.test:443"} {
		c, e := next.Network.Direct(t.Context(), "tcp", a)
		if e != nil {
			t.Fatal("physical interface", e)
		}
		c.Close()
	}
	for _, a := range []string{"198.18.0.11:443", "[fd7a:6c61:6e76:6961::9]:53", "0.0.0.0:10", "127.0.0.1:0"} {
		if _, e := next.Network.Direct(t.Context(), "tcp", a); e == nil {
			t.Fatal("underlay loop")
		}
	}
	close(d.lost)
	select {
	case <-session.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("stale interface")
	}
	session.Close()
	if d.closed.Load() != 1 || d.applied.Load() != 1 {
		t.Fatal("lease lifecycle")
	}
}
func TestDeviceRefusal(t *testing.T) {
	r := newRouter(t)
	for _, prefix := range []string{"10.8.23.0/24", "10.0.0.0/8", "172.16.4.0/24", "172.16.254.5/32", "fd23::/64", "198.18.1.0/24", "fd7a:6c61:6e76:6961::/64"} {
		d := fakeDevice(t)
		d.physical.Local = []netip.Prefix{netip.MustParsePrefix(prefix)}
		if _, err := Prepare(d, r, nil, nil); err != Conflict || d.closed.Load() != 1 || d.applied.Load() != 0 {
			t.Fatal("overlap", prefix, err)
		}
	}
	for _, resolver := range []string{"127.0.0.1", "::1", "198.18.0.1", "ff02::1"} {
		d := fakeDevice(t)
		d.physical.DNS = []netip.Addr{netip.MustParseAddr(resolver)}
		if _, err := Prepare(d, r, nil, nil); err != Resolver || d.closed.Load() != 1 {
			t.Fatal("bad resolver", resolver)
		}
	}
	d := fakeDevice(t)
	d.fail = true
	session, e := Prepare(d, r, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = session.Commit(); e != Resolver || d.closed.Load() != 1 {
		t.Fatal("failure rollback", e)
	}
}
