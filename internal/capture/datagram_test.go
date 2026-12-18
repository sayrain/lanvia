package capture

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"lanvia/internal/catalog"
	"lanvia/internal/forward"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

// Single-threaded peer for the real loopback UDP socket. The client must
// encrypt both the remote name and the datagram body before transmission.
type udpPeer struct {
	*net.UDPConn
	sender *net.UDPAddr
}

func (p *udpPeer) Read(b []byte) (int, error) {
	n, sender, err := p.ReadFromUDP(b)
	if err != nil {
		return 0, err
	}
	if bytes.Contains(b[:n], []byte("payloadpayload")) || bytes.Contains(b[:n], []byte("stream.example.test")) {
		return 0, errors.New("cleartext datagram")
	}
	p.sender = sender
	return n, nil
}
func (p *udpPeer) Write(b []byte) (int, error) { return p.WriteToUDP(b, p.sender) }

func TestUDPThroughGroupOverEncryptedRelay(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	socket.SetDeadline(time.Now().Add(6 * time.Second))
	ss := catalog.Node{ID: "shadowsocks", Feed: "example", Kind: "ss", Cipher: "aes-256-gcm", Password: "local-test", UDP: true, Server: "127.0.0.1", Port: uint16(socket.LocalAddr().(*net.UDPAddr).Port)}
	node := catalog.Node{ID: "inactive", Kind: "http", Server: "127.0.0.1", Port: 1}
	index := catalog.Index{Nodes: map[string]catalog.Node{ss.ID: ss, node.ID: node}, Groups: map[string]catalog.Group{"group": {ID: "group", Kind: "fallback", Members: []string{"inactive", ss.ID}}}}
	table, err := policy.Compile(policy.Config{Mode: "global", Scene: policy.Away, Selected: "group", Domains: []string{"corp.test"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := shadowaead.New(ss.Cipher, nil, ss.Password)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		pc := relay.DialPacketConn(&udpPeer{UDPConn: socket})
		buf := make([]byte, 65535)
		for range 6 {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				done <- err
				return
			}
			if from.String() != "stream.example.test:443" {
				done <- errors.New("wrong UDP target")
				return
			}
			if _, err = pc.WriteTo(buf[:n], from); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	book := observe.New(observe.Archive{})
	router := forward.New(&forward.Plan{Network: catalog.Network{
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			t.Error("unexpected client DNS")
			return nil, forward.Blocked
		},
		Dial: func(ctx context.Context, proto, addr string) (net.Conn, error) {
			if proto != "udp" || addr != ss.Endpoint() {
				t.Error("unexpected direct dial")
				return nil, forward.Blocked
			}
			return (&net.Dialer{}).DialContext(ctx, proto, addr)
		},
	}, Table: table, Index: index}, vpn.New(nil), book)
	host, _ := virtualHost(t, router)
	for _, v6 := range []bool{false, true} {
		question(t, host, "udp", "secret.corp.test", v6, true)
		ip := question(t, host, "udp", "stream.example.test", v6, false)
		exercise(t, host, "udp", ip, 443, false)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	snapshot := book.Snapshot(true)
	expect := observe.Bytes{Up: 3444, Down: 3444}
	if snapshot.Total != expect || snapshot.Totals["node:"+ss.ID] != expect || snapshot.Totals["feed:example"] != expect {
		t.Fatalf("incorrect UDP accounting %#v", snapshot.Totals)
	}
}
