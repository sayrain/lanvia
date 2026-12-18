package catalog

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

// One connected UDP flow per destination. Never copy a packet transport as a
// stream: several implementations embed the raw, unencrypted socket.
type datagram struct {
	net.Conn
	read    func([]byte) (int, error)
	write   func([]byte) (int, error)
	control net.Conn
	rx, tx  sync.Mutex
	limit   int
}

func (c *datagram) Read(b []byte) (int, error) {
	c.rx.Lock()
	defer c.rx.Unlock()
	return c.read(b)
}
func (c *datagram) Write(b []byte) (int, error) {
	if len(b) > c.limit {
		return 0, io.ErrShortBuffer
	}
	c.tx.Lock()
	defer c.tx.Unlock()
	return c.write(b)
}
func (c *datagram) Close() error {
	if c.control != nil {
		c.control.Close()
	}
	return c.Conn.Close()
}

func (n Node) supportsDatagram() bool {
	switch n.Kind {
	case "ss":
		return !n.TLS
	case "trojan", "vless":
		return n.TLS
	case "vmess":
		return true
	// TLS on the SOCKS control stream cannot protect the UDP relay.
	case "socks5":
		return !n.TLS && n.User == "" && n.Password == ""
	}
	return false
}

func (n Node) OpenDatagram(ctx context.Context, network Network, remote bool, address string) (net.Conn, error) {
	dst := M.ParseSocksaddr(address)
	if !n.UDP || !n.supportsDatagram() || !dst.IsValid() || dst.Port == 0 {
		return nil, Invalid
	}
	var raw net.Conn
	var err error
	if n.Kind == "ss" {
		dial := network.LocalNode
		if remote {
			dial = network.External
		}
		raw, err = dial(ctx, "udp", n.Endpoint())
	} else {
		raw, err = n.Reach(ctx, network, remote)
	}
	if err != nil {
		return nil, FetchFailed
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	until := time.Now().Add(8 * time.Second)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	raw.SetDeadline(until)
	conn, err := n.datagrams(ctx, network, remote, raw, dst)
	stopped := stop()
	if err != nil || conn == nil || !stopped || ctx.Err() != nil {
		if conn != nil {
			conn.Close()
		} else {
			raw.Close()
		}
		return nil, FetchFailed
	}
	raw.SetDeadline(time.Time{})
	if conn.control != nil {
		// An association expires as soon as the control stream ends.
		go func() { var b [1]byte; conn.control.Read(b[:]); conn.Close() }()
	}
	return conn, nil
}

func packetSource(dst, from M.Socksaddr) bool {
	if dst.Port != from.Port || !from.IsValid() {
		return false
	}
	if dst.IsFqdn() {
		// A remote resolver can reply with the resolved numeric address.
		return strings.EqualFold(from.Fqdn, dst.Fqdn) || from.Addr.IsValid() && !from.Addr.IsMulticast() && !from.Addr.IsUnspecified()
	}
	return from.Addr.IsValid() && from.Addr.Unmap() == dst.Addr.Unmap()
}

func (n Node) datagrams(ctx context.Context, network Network, remote bool, c net.Conn, dst M.Socksaddr) (*datagram, error) {
	d := &datagram{Conn: c, limit: 65507}
	switch n.Kind {
	case "ss":
		method, err := shadowaead.New(n.Cipher, nil, n.Password)
		if err != nil {
			return nil, err
		}
		pc := method.DialPacketConn(c)
		d.limit -= 32 + 16 + M.SocksaddrSerializer.AddrPortLen(dst)
		d.write = func(b []byte) (int, error) { return pc.WriteTo(b, dst) }
		d.read = func(b []byte) (int, error) {
			p := b
			if len(p) < 65535 {
				p = make([]byte, 65535)
			}
			n, source, err := pc.ReadFrom(p)
			if err != nil {
				return 0, err
			}
			if !packetSource(dst, M.SocksaddrFromNet(source)) {
				return 0, Unsafe
			}
			if n > len(b) {
				return 0, io.ErrShortBuffer
			}
			return copy(b, p[:n]), nil
		}
	case "vmess":
		client, err := vmess.NewClient(n.User, n.Cipher, 0)
		if err != nil {
			return nil, err
		}
		pc, err := client.DialPacketConn(c, dst)
		if err != nil {
			return nil, err
		}
		// One VMess chunk has one destination and one payload.
		d.limit = vmess.WriteChunkSize
		d.read = func(b []byte) (int, error) { n, _, err := pc.ReadFrom(b); return n, err }
		d.write = func(b []byte) (int, error) { return pc.WriteTo(b, dst) }
	case "trojan", "vless":
		trojan := n.Kind == "trojan"
		if trojan {
			if err := n.trojanHeader(c, dst, 3); err != nil {
				return nil, err
			}
		} else {
			id, err := hex.DecodeString(strings.ReplaceAll(n.User, "-", ""))
			if err != nil || len(id) != 16 {
				return nil, Invalid
			}
			// Emit only the request here. DialPacketConn would also write
			// an unsolicited zero-length datagram on establishment.
			if err = vless.WritePacketRequest(c, vless.Request{UUID: [16]byte(id), Command: vmess.CommandUDP, Destination: dst}, nil); err != nil {
				return nil, err
			}
		}
		var replied bool
		d.read = func(b []byte) (int, error) {
			if trojan {
				src, err := M.SocksaddrSerializer.ReadAddrPort(c)
				if err != nil || !packetSource(dst, src) {
					return 0, Unsafe
				}
			} else if !replied {
				if err := vless.ReadResponse(c); err != nil {
					return 0, err
				}
				replied = true
			}
			var header [4]byte
			count := 2
			if trojan {
				count = 4
			}
			if _, err := io.ReadFull(c, header[:count]); err != nil {
				return 0, err
			}
			if trojan && (header[2] != 13 || header[3] != 10) {
				return 0, Invalid
			}
			length := int(binary.BigEndian.Uint16(header[:]))
			if length > len(b) || length > d.limit {
				return 0, io.ErrShortBuffer
			}
			return io.ReadFull(c, b[:length])
		}
		d.write = func(b []byte) (int, error) {
			var header bytes.Buffer
			if trojan {
				if err := M.SocksaddrSerializer.WriteAddrPort(&header, dst); err != nil {
					return 0, err
				}
			}
			binary.Write(&header, binary.BigEndian, uint16(len(b)))
			if trojan {
				header.WriteString("\r\n")
			}
			header.Write(b)
			if err := writeFrame(c, header.Bytes()); err != nil {
				return 0, err
			}
			return len(b), nil
		}
	case "socks5":
		return associate(ctx, network, remote, c, dst)
	default:
		return nil, Invalid
	}
	return d, nil
}

func writeFrame(c net.Conn, p []byte) error {
	n, err := c.Write(p)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}

func associate(ctx context.Context, network Network, remote bool, control net.Conn, dst M.Socksaddr) (*datagram, error) {
	peer, err := netip.ParseAddrPort(control.RemoteAddr().String())
	if err != nil {
		return nil, Invalid
	}
	reply, err := socks.ClientHandshake5(control, socks5.CommandUDPAssociate, M.Socksaddr{Addr: peer.Addr()}, "", "")
	if err != nil {
		return nil, err
	}
	relay := reply.Bind
	// A subscription must not turn the relay response into a dial primitive.
	if relay.Port == 0 || !relay.Addr.IsValid() || !relay.Addr.IsUnspecified() && relay.Addr.Unmap() != peer.Addr().Unmap() {
		return nil, Unsafe
	}
	dial := network.LocalNode
	if remote {
		dial = network.External
	}
	socket, err := dial(ctx, "udp", netip.AddrPortFrom(peer.Addr(), relay.Port).String())
	if err != nil {
		return nil, err
	}
	d := &datagram{Conn: socket, control: control, limit: 65507 - 3 - M.SocksaddrSerializer.AddrPortLen(dst)}
	d.write = func(b []byte) (int, error) {
		var frame bytes.Buffer
		frame.Write([]byte{0, 0, 0})
		if err := M.SocksaddrSerializer.WriteAddrPort(&frame, dst); err != nil {
			return 0, err
		}
		frame.Write(b)
		if err := writeFrame(socket, frame.Bytes()); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	d.read = func(b []byte) (int, error) {
		packet := b
		if len(packet) < 65535 {
			packet = make([]byte, 65535)
		}
		n, err := socket.Read(packet)
		if err != nil {
			return 0, err
		}
		if n < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
			return 0, Invalid
		}
		reader := bytes.NewReader(packet[3:n])
		src, err := M.SocksaddrSerializer.ReadAddrPort(reader)
		if err != nil || !packetSource(dst, src) {
			return 0, Unsafe
		}
		if reader.Len() > len(b) {
			return 0, io.ErrShortBuffer
		}
		return copy(b, packet[n-reader.Len():n]), nil
	}
	return d, nil
}
