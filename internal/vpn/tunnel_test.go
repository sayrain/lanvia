package vpn

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"testing"
	"time"

	"lanvia/internal/lab"
)

func setupTunnel(t *testing.T, reject bool) (*Manager, *lab.Gateway) {
	gateway, err := lab.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.Shutdown)
	if reject {
		gateway.RejectTunnel()
	}
	m := New(Open(nil))
	t.Cleanup(m.Disconnect)
	p := Profile{ID: "intranet", Name: "Test", Type: "easyconnect", Gateway: gateway.URL, Username: lab.User, CA: gateway.CA}
	if err = m.Start(p, Credentials{Password: lab.Password}, false); err != nil {
		t.Fatal(err)
	}
	s := await(t, m, "otp")
	if err = m.Submit(s.Challenge, lab.OTP); err != nil {
		t.Fatal(err)
	}
	return m, gateway
}
func TestActualTLSAndPackets(t *testing.T) {
	m, g := setupTunnel(t, false)
	state := await(t, m, "connected")
	if state.Address != lab.Client || len(state.DNS) != 1 || state.DNS[0] != lab.Server || len(state.Resources) != 2 || g.Channels.Load() != 3 {
		t.Fatalf("missing data plane %+v", state)
	}
	_, link := m.Snapshot()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ips, err := link.Lookup(ctx, "git.corp.test")
	if err != nil || len(ips) != 1 || ips[0].String() != lab.Server {
		t.Fatalf("enterprise DNS: %v %v, q=%d tx=%d rx=%d", ips, err, g.Queries.Load(), g.Packets.Load(), g.Replies.Load())
	}
	for _, port := range []uint16{22, 443, 3306, 5432} {
		conn, err := link.Dial(ctx, "tcp", netip.AddrPortFrom(ips[0], port))
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		data := bytes.Repeat([]byte("lanvia-packet"), 1024)
		if _, e := conn.Write(data); e != nil {
			t.Fatal(e)
		}
		got := make([]byte, len(data))
		if _, e := io.ReadFull(conn, got); e != nil || !bytes.Equal(data, got) {
			t.Fatalf("TCP %d: %v", port, e)
		}
		conn.Close()
	}
	if g.Queries.Load() < 1 || g.Packets.Load() < 16 || g.Replies.Load() < 16 {
		t.Fatal("data plane was skipped")
	}
	g.Drop()
	if a := await(t, m, "error"); a.Failure != Network {
		t.Fatalf("%+v", a)
	}
	if _, current := m.Snapshot(); current != nil || g.Logins.Load() != 1 || g.Logouts.Load() != 1 {
		t.Fatal("session leaked or reconnected")
	}
}
func TestTunnelRefused(t *testing.T) {
	m, g := setupTunnel(t, true)
	if state := await(t, m, "error"); state.Failure != Expired || g.Logouts.Load() != 1 {
		t.Fatalf("refused %+v", state)
	}
}
func TestDeliveredCodeOpensTunnel(t *testing.T) {
	g, err := lab.New()
	if err != nil {
		t.Fatal(err)
	}
	defer g.Shutdown()
	g.Delivered.Store(true)
	m := New(Open(nil))
	defer m.Disconnect()
	p := Profile{ID: "intranet", Name: "Test", Type: "easyconnect", Gateway: g.URL, CA: g.CA, Username: lab.User}
	if err := m.Start(p, Credentials{Password: lab.Password}, false); err != nil {
		t.Fatal(err)
	}
	challenge := await(t, m, "otp")
	if challenge.CodeKind != DeliveredCode || g.Channels.Load() != 0 || g.Verifications.Load() != 0 {
		t.Fatal("tunnel active before verification")
	}
	if err := m.Submit(challenge.Challenge, lab.OTP); err != nil {
		t.Fatal(err)
	}
	active := await(t, m, "connected")
	if active.Address != lab.Client || len(active.Resources) != 2 || g.Channels.Load() != 3 || g.Verifications.Load() != 1 {
		t.Fatal("incomplete tunnel after verification")
	}
	m.Disconnect()
	if g.Logouts.Load() != 1 || g.Logins.Load() != 1 {
		t.Fatal("session was not released once")
	}
}
func TestMalformedPacket(t *testing.T) {
	for _, p := range [][]byte{{8}, {0x41}, {0x45, 0, 0, 1}, {0x45, 0, 0, 90}, {0x60, 0, 0, 20}} {
		if _, err := readPacket(bytes.NewReader(p), make([]byte, 64)); err == nil {
			t.Fatal("bad packet accepted")
		}
	}
}
func TestNoEnterpriseDNS(t *testing.T) {
	if _, e := resolve(t.Context(), "private.corp.test", nil, nil, "ip4"); e != NoDNS {
		t.Fatal("system fallback")
	}
}

func TestRenewalDetectsExpiredSessionInHTTP200(t *testing.T) {
	m, g := setupTunnel(t, false)
	await(t, m, "connected")
	_, link := m.Snapshot()
	g.Expired.Store(true)
	link.(*tunnel).resume()
	select {
	case <-link.Done():
		if link.Err() != Expired {
			t.Fatal("wrong error", link.Err())
		}
	case <-time.After(1250 * time.Millisecond):
		t.Fatal("session still connected after server declared expiry", g.Renewals.Load())
	}
	if g.Logins.Load() != 1 {
		t.Fatal("unrequested login")
	}
}

func TestRenewalShapes(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want error
	}{
		{"<Auth><Result>1</Result></Auth>", nil},
		{"<Auth><Message>success</Message><ErrorCode>1</ErrorCode><TwfID>a</TwfID></Auth>", nil},
		{"<Auth><Message>session expired</Message><Result>1</Result></Auth>", Expired},
		{"<Auth><TwfID>b</TwfID><Result>1</Result></Auth>", Expired},
		{"<Auth><ErrorCode>-3</ErrorCode></Auth>", Expired},
		{"<Auth><Message>未知</Message></Auth>", Protocol},
		{"<html>login</html>", Protocol},
	} {
		if got := renewal([]byte(tc.raw), "a"); got != tc.want {
			t.Errorf("got %v want %v", got, tc.want)
		}
	}
}
func TestSplitAddressResponse(t *testing.T) {
	g, err := lab.New()
	if err != nil {
		t.Fatal(err)
	}
	defer g.Shutdown()
	g.SplitAddress.Store(true)
	p := Profile{ID: "intranet", Name: "Test", Type: "easyconnect", Gateway: g.URL, CA: g.CA, Username: lab.User}
	link, err := Open(nil)(t.Context(), p, Credentials{Password: lab.Password}, func(context.Context, CodeKind, bool) (string, error) { return lab.OTP, nil })
	if err != nil {
		t.Fatal("fragmented address response", err)
	}
	defer link.Close()
	if link.Info().Address != lab.Client {
		t.Fatal("incorrect IP")
	}
}
