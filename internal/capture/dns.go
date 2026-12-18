// Package capture translates packets received from an explicitly approved
// packet interface into the same policy decisions used by the local proxy.
package capture

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"lanvia/internal/forward"
	"lanvia/internal/policy"
)

var fake4 = policy.Virtual4
var fake6 = policy.Virtual6

const slots = 1<<17 - 8

// Slots are never reused for a different host within a core lifetime.
// A stale address can therefore never turn into an unrelated public target.
// Unknown addresses from a previous client or after restart fail closed.
type Names struct {
	mu      sync.RWMutex
	forward map[string]uint32
	reverse map[uint32]string
	cursor  uint32
}

func NewNames() *Names {
	var seed [4]byte
	rand.Read(seed[:])
	return &Names{forward: map[string]uint32{}, reverse: map[uint32]string{}, cursor: binary.BigEndian.Uint32(seed[:]) % slots}
}
func (n *Names) assign(host string, v6 bool) (netip.Addr, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	index, ok := n.forward[host]
	if !ok {
		if len(n.reverse) >= slots {
			return netip.Addr{}, false
		}
		index = 4 + n.cursor
		n.cursor = (n.cursor + 1) % slots
		n.forward[host] = index
		n.reverse[index] = host
	}
	if v6 {
		b := fake6.Addr().As16()
		binary.BigEndian.PutUint32(b[12:], index)
		return netip.AddrFrom16(b), true
	}
	base := fake4.Addr().As4()
	binary.BigEndian.PutUint32(base[:], binary.BigEndian.Uint32(base[:])+index)
	return netip.AddrFrom4(base), true
}
func Synthetic(ip netip.Addr) bool { return policy.Synthetic(ip) }
func (n *Names) lookup(ip netip.Addr) string {
	ip = ip.Unmap()
	var id uint32
	if fake4.Contains(ip) {
		b, base := ip.As4(), fake4.Addr().As4()
		id = binary.BigEndian.Uint32(b[:]) - binary.BigEndian.Uint32(base[:])
	} else if fake6.Contains(ip) {
		b := ip.As16()
		id = binary.BigEndian.Uint32(b[12:])
	} else {
		return ""
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.reverse[id]
}

// DNS is a policy decision. Resolution for the selected exit is delayed until
// the original name is recovered and rechecked at connection time. Never
// forward an unknown record or client-supplied ECS option to public resolvers.
func (n *Names) answer(router *forward.Router, packet []byte, process string) []byte {
	var in dnsmessage.Message
	if len(packet) > 4096 || len(packet) < 12 || in.Unpack(packet) != nil || in.Response || len(in.Questions) != 1 {
		return nil
	}
	q := in.Questions[0]
	res := dnsmessage.Message{Header: dnsmessage.Header{ID: in.ID, Response: true, RecursionDesired: in.RecursionDesired, RecursionAvailable: true}, Questions: in.Questions}
	host, err := policy.Name(q.Name.String())
	_, numeric := netip.ParseAddr(host)
	switch {
	case err != nil || numeric == nil || q.Class != dnsmessage.ClassINET || in.OpCode != 0:
		res.RCode = dnsmessage.RCodeRefused
	case router.Decide(policy.Destination{Host: host, Process: process}).Target == policy.Block:
		res.RCode = dnsmessage.RCodeRefused
	case q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeAAAA:
		v6 := q.Type == dnsmessage.TypeAAAA
		ip, ok := n.assign(host, v6)
		if !ok {
			res.RCode = dnsmessage.RCodeServerFailure
			break
		}
		record := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 20}}
		if v6 {
			record.Body = &dnsmessage.AAAAResource{AAAA: ip.As16()}
		} else {
			record.Body = &dnsmessage.AResource{A: ip.As4()}
		}
		res.Answers = []dnsmessage.Resource{record}
	}
	data, err := res.Pack()
	if err != nil {
		return nil
	}
	return data
}
func (s *Stack) dnsTCP(c net.Conn, process string) {
	defer c.Close()
	var header [2]byte
	var packet [4096]byte
	for range 128 {
		c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, e := io.ReadFull(c, header[:]); e != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(header[:]))
		if size < 12 || size > len(packet) {
			return
		}
		if _, e := io.ReadFull(c, packet[:size]); e != nil {
			return
		}
		response := s.names.answer(s.router, packet[:size], process)
		if len(response) == 0 {
			return
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(response))), response...)); err != nil {
			return
		}
	}
}
