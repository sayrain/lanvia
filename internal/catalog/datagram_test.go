package catalog

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

const labUUID = "f1234ada-1759-4cb4-8753-28369ac091be"

var packetBodies = [][]byte{[]byte("Lanvia-datagram-01"), bytes.Repeat([]byte("123456789"), 154), {0x73}}

type echoHandler struct{ err error }

func (h *echoHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
	h.err = errors.New("expected UDP")
}
func (h *echoHandler) NewPacketConnectionEx(_ context.Context, c N.PacketConn, _ M.Socksaddr, dst M.Socksaddr, _ N.CloseHandlerFunc) {
	if dst.String() != "mirror.test:4443" {
		h.err = Invalid
		return
	}
	h.err = echoPackets(c.(net.PacketConn), false)
}
func echoPackets(pc net.PacketConn, wrong bool) error {
	buf := make([]byte, 65535)
	for _, want := range packetBodies {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		if !bytes.Equal(buf[:n], want) {
			return errors.New("packet length or contents")
		}
		src := M.ParseSocksaddr("mirror.test:4443")
		if wrong {
			src.Port++
		}
		buf[0] ^= 1
		if _, err = pc.WriteTo(buf[:n], src); err != nil {
			return err
		}
		if wrong {
			return nil
		}
	}
	return nil
}
func serveStream(c net.Conn, n Node) error {
	defer c.Close()
	trojan := n.Kind == "trojan"
	if trojan {
		prefix := make([]byte, 59)
		hash := sha256.Sum224([]byte(n.Password))
		if _, err := io.ReadFull(c, prefix); err != nil || string(prefix) != hex.EncodeToString(hash[:])+"\r\n\x03" {
			return errors.New("trojan header")
		}
		dest, err := M.SocksaddrSerializer.ReadAddrPort(c)
		if err != nil || dest.String() != "mirror.test:4443" {
			return Invalid
		}
		if _, err := io.ReadFull(c, prefix[:2]); err != nil || string(prefix[:2]) != "\r\n" {
			return Invalid
		}
	} else {
		r, err := vless.ReadRequest(c)
		if err != nil || r.Command != vmess.CommandUDP || r.Destination.String() != "mirror.test:4443" || hex.EncodeToString(r.UUID[:]) != "f1234ada17594cb4875328369ac091be" {
			return errors.New("vless request")
		}
	}
	for i, want := range packetBodies {
		var reply bytes.Buffer
		if trojan {
			dest, err := M.SocksaddrSerializer.ReadAddrPort(c)
			if err != nil || dest.String() != "mirror.test:4443" {
				return Invalid
			}
			M.SocksaddrSerializer.WriteAddrPort(&reply, dest)
		} else if i == 0 {
			reply.Write([]byte{0, 0})
		}
		var size uint16
		if err := binary.Read(c, binary.BigEndian, &size); err != nil || int(size) != len(want) {
			return errors.New("packet length")
		}
		binary.Write(&reply, binary.BigEndian, size)
		if trojan {
			var pad [2]byte
			if _, err := io.ReadFull(c, pad[:]); err != nil || pad != [2]byte{13, 10} {
				return Invalid
			}
			reply.Write(pad[:])
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(c, body); err != nil || !bytes.Equal(body, want) {
			return errors.New("payload")
		}
		body[0] ^= 1
		reply.Write(body)
		if _, err := c.Write(reply.Bytes()); err != nil {
			return err
		}
	}
	return nil
}

func exchangePackets(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := c.Write(make([]byte, 65536)); err == nil {
		t.Fatal("oversized packet sent")
	}
	for i, b := range packetBodies {
		if n, err := c.Write(b); err != nil || n != len(b) {
			t.Fatalf("write packet %d: %d %v", i, n, err)
		}
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		buf[0] ^= 1
		if err != nil || !bytes.Equal(buf[:n], b) {
			t.Fatalf("read packet %d: %d %v", i, n, err)
		}
	}
}
func TestDatagramDialects(t *testing.T) {
	for _, kind := range []string{"ss", "trojan", "vless", "vmess"} {
		t.Run(kind, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			a.SetDeadline(time.Now().Add(3 * time.Second))
			b.SetDeadline(time.Now().Add(3 * time.Second))
			node := Node{Kind: kind, User: labUUID, Cipher: "aes-128-gcm", Password: "fictitious", UDP: true, TLS: kind == "vless" || kind == "trojan"}
			done := make(chan error, 1)
			go func() {
				switch kind {
				case "vmess":
					h := new(echoHandler)
					service := vmess.NewService[string](h)
					defer service.Close()
					if err := service.UpdateUsers([]string{"test"}, []string{labUUID}, []int{0}); err != nil {
						done <- err
						return
					}
					if err := service.NewConnection(t.Context(), b, M.Socksaddr{}, nil); err != nil {
						done <- err
						return
					}
					done <- h.err
				case "ss":
					method, err := shadowaead.New(node.Cipher, nil, node.Password)
					if err != nil {
						done <- err
						return
					}
					done <- echoPackets(method.DialPacketConn(b), false)
				default:
					done <- serveStream(b, node)
				}
			}()
			c, err := node.datagrams(t.Context(), Network{}, false, a, M.ParseSocksaddr("mirror.test:4443"))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			exchangePackets(t, c)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDatagramOptInAndBinding(t *testing.T) {
	node := Node{Kind: "ss", Server: "127.0.0.1", Port: 4012, Password: "fixture", Cipher: "aes-256-gcm"}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	calls := 0
	netw := Network{Dial: func(_ context.Context, proto, addr string) (net.Conn, error) {
		calls++
		if proto != "udp" || addr != "127.0.0.1:4012" {
			return nil, Invalid
		}
		return a, nil
	}}
	if _, err := node.OpenDatagram(t.Context(), netw, false, "mirror.test:4443"); err != Invalid || calls != 0 {
		t.Fatal("UDP default enabled")
	}
	node.UDP = true
	if _, err := node.OpenDatagram(t.Context(), netw, true, "mirror.test:4443"); err == nil || calls != 0 {
		t.Fatal("remote dialled loopback")
	}
	c, err := node.OpenDatagram(t.Context(), netw, false, "mirror.test:4443")
	if err != nil || calls != 1 {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	result := make(chan error, 1)
	go func() {
		method, _ := shadowaead.New(node.Cipher, nil, node.Password)
		result <- echoPackets(method.DialPacketConn(b), true)
	}()
	if _, err = c.Write(packetBodies[0]); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Read(make([]byte, 64)); err != Unsafe {
		t.Fatalf("wrong port accepted: %v", err)
	}
	if err = <-result; err != nil {
		t.Fatal(err)
	}
	if packetSource(M.ParseSocksaddr("192.0.2.1:53"), M.ParseSocksaddr("192.0.2.2:53")) {
		t.Fatal("wrong address accepted")
	}
	p, err := Parse("test", "proxies: [{name: HTTP, type: http, server: local.test, port: 4443, udp: true}]", false)
	if err != nil || p.Nodes[0].UDP || len(p.Issues) == 0 {
		t.Fatal("false UDP capabilities")
	}
}

func TestSOCKS5Association(t *testing.T) {
	for _, bad := range []bool{false, true} {
		t.Run(fmt.Sprint(bad), func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			server.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan error, 1)
			go func() {
				ctrl, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer ctrl.Close()
				ctrl.SetDeadline(time.Now().Add(3 * time.Second))
				var req [3]byte
				if _, err := io.ReadFull(ctrl, req[:]); err != nil || req != [3]byte{5, 1, 0} {
					done <- Invalid
					return
				}
				ctrl.Write([]byte{5, 0})
				r, err := socks5.ReadRequest(bufio.NewReader(ctrl))
				if err != nil || r.Command != socks5.CommandUDPAssociate {
					done <- Invalid
					return
				}
				addr := M.SocksaddrFromNet(server.LocalAddr())
				if bad {
					addr.Addr = netip.MustParseAddr("127.0.0.2")
				}
				if err = socks5.WriteResponse(ctrl, socks5.Response{Bind: addr}); err != nil || bad {
					done <- err
					return
				}
				buf := make([]byte, 65535)
				for _, want := range packetBodies {
					n, from, err := server.ReadFromUDP(buf)
					if err != nil || n < 3 || !bytes.Equal(buf[:3], []byte{0, 0, 0}) {
						done <- Invalid
						return
					}
					reader := bytes.NewReader(buf[3:n])
					dst, err := M.SocksaddrSerializer.ReadAddrPort(reader)
					if err != nil || dst.String() != "mirror.test:4443" || !bytes.Equal(buf[n-reader.Len():n], want) {
						done <- Invalid
						return
					}
					buf[n-reader.Len()] ^= 1
					server.WriteToUDP(buf[:n], from)
				}
				_, err = ctrl.Read(req[:])
				if err != io.EOF {
					done <- Invalid
					return
				}
				done <- nil
			}()
			node := Node{Kind: "socks5", Server: "127.0.0.1", Port: uint16(listener.Addr().(*net.TCPAddr).Port), UDP: true}
			c, err := node.OpenDatagram(t.Context(), Network{}, false, "mirror.test:4443")
			if bad {
				if err == nil {
					c.Close()
					t.Fatal("foreign relay accepted")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
				exchangePackets(t, c)
				c.Close()
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
