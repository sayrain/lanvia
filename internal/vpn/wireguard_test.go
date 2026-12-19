package vpn

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type localDatagrams struct {
	*net.UDPConn
	peer *net.UDPAddr
}

func (l *localDatagrams) RemoteAddr() net.Addr { return l.peer }
func (l *localDatagrams) Read(b []byte) (int, error) {
	for {
		n, source, err := l.ReadFromUDP(b)
		if err != nil {
			return 0, err
		}
		if source.AddrPort() == l.peer.AddrPort() {
			return n, nil
		}
	}
}
func (l *localDatagrams) Write(b []byte) (int, error) { return l.WriteToUDP(b, l.peer) }
func wgKeys(t *testing.T) ([32]byte, string) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return [32]byte(key.Bytes()), base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
}
func wgProfile(host, key, address string, allowed ...string) Profile {
	return Profile{ID: "sample", Name: "Work", Type: "wireguard", Gateway: host, PublicKey: key, Address: address, Allowed: allowed}
}
func TestWireGuardProfileBoundaries(t *testing.T) {
	_, pub := wgKeys(t)
	p := wgProfile("fixture.test:5555", pub, "10.0.0.2/24", "10.0.0.0/24")
	if err := ValidateProfile(p); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*Profile){
		func(p *Profile) { p.Address = "::" },
		func(p *Profile) { p.Gateway = "https://fixture.test:5555" },
		func(p *Profile) { p.Gateway = "fixture.test" },
		func(p *Profile) { p.PublicKey += "\nallowed_ip=0.0.0.0/0" },
		func(p *Profile) { p.Allowed = []string{"0.0.0.0/0"} },
		func(p *Profile) { p.Allowed = []string{"10.0.0.0/24\nallowed_ip=0.0.0.0/0"} },
		func(p *Profile) { p.Allowed = []string{"fd00::/64"} },
		func(p *Profile) { p.Automatic = true },
		func(p *Profile) { p.DNS = []string{"203.0.113.1"} },
		func(p *Profile) { p.Keepalive = 1 },
	} {
		bad := p
		edit(&bad)
		if ValidateProfile(bad) == nil {
			t.Fatal("invalid input accepted")
		}
	}
}
func TestWireGuardActualPeers(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	sk, sp := wgKeys(t)
	ck, cp := wgKeys(t)
	srv := wgProfile("127.0.0.1:5555", cp, "10.10.0.1/24,fd77::1/64", "10.10.0.2/32", "fd77::2/128")
	sc, err := parseWG(srv)
	if err != nil {
		t.Fatal(err)
	}
	profile := wgProfile(server.LocalAddr().String(), sp, "10.10.0.2/24,fd77::2/64", "10.10.0.1/32", "fd77::1/128")
	credential := base64.StdEncoding.EncodeToString(ck[:])
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	targets := []string{"10.10.0.1:8080", "[fd77::1]:8080"}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "udp" || address != server.LocalAddr().String() {
			return nil, Invalid
		}
		raw, e := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
		if e != nil {
			return nil, e
		}
		passive, e := makeWireLink(srv, sc, sk, &localDatagrams{server, raw.LocalAddr().(*net.UDPAddr)})
		if e != nil {
			raw.Close()
			return nil, e
		}
		t.Cleanup(passive.Close)
		for _, target := range targets {
			l, e := passive.adapter.ListenTCP(ctx, "tcp", netip.MustParseAddrPort(target))
			if e != nil {
				raw.Close()
				return nil, e
			}
			t.Cleanup(func() { l.Close() })
			go func() {
				c, e := l.Accept()
				if e != nil {
					return
				}
				defer c.Close()
				io.Copy(c, c)
			}()
		}
		return raw, nil
	}
	link, err := Open(dial)(ctx, profile, Credentials{Password: credential}, func(context.Context, CodeKind, bool) (string, error) { t.Fatal("OTP requested"); return "", Invalid })
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	data, _ := json.Marshal(link.Info())
	if bytes.Contains(data, []byte(credential)) || len(link.Info().Resources) != 2 {
		t.Fatal("leaked credential or missing destinations")
	}
	for _, target := range targets {
		c, e := link.Dial(ctx, "tcp", netip.MustParseAddrPort(target))
		if e != nil {
			t.Fatal(e)
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		request := strings.Repeat("WireGuard fixture", 400)
		if _, e = io.WriteString(c, request); e != nil {
			t.Fatal(e)
		}
		reply := make([]byte, len(request))
		if _, e = io.ReadFull(c, reply); e != nil || string(reply) != request {
			t.Fatal("invalid reply", target, e)
		}
		c.Close()
	}
	if _, err = link.Dial(ctx, "tcp", netip.MustParseAddrPort("10.10.0.3:8080")); err != Denied {
		t.Fatal("out of allowed ips")
	}
	link.Close()
	select {
	case <-link.Done():
	case <-ctx.Done():
		t.Fatal("tunnel close stuck")
	}
}
func TestWireGuardRequiresATrueHandshake(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	k, _ := wgKeys(t)
	_, pub := wgKeys(t)
	p := wgProfile(server.LocalAddr().String(), pub, "10.11.1.2", "10.11.1.0/24")
	ctx, cancel := context.WithTimeout(t.Context(), 350*time.Millisecond)
	defer cancel()
	link, err := Open(nil)(ctx, p, Credentials{Password: base64.StdEncoding.EncodeToString(k[:])}, nil)
	if link != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("invalid outcome %v", err)
	}
}
