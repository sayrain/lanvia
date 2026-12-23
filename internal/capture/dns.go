// Package capture translates packets received from an explicitly approved
// packet interface into the same policy decisions used by the local proxy.
package capture

import (
	"context"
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

// Names 维护双栈 Fake-IP 双向映射；接近满载时安全淘汰超过 1 小时未活跃的最旧槽位，避免长期运行后永久 SERVFAIL。
type Names struct {
	mu      sync.RWMutex
	forward map[string]uint32
	reverse map[uint32]string
	usedAt  map[uint32]int64
	cursor  uint32
}

func NewNames() *Names {
	var seed [4]byte
	rand.Read(seed[:])
	return &Names{
		forward: map[string]uint32{},
		reverse: map[uint32]string{},
		usedAt:  map[uint32]int64{},
		cursor:  binary.BigEndian.Uint32(seed[:]) % slots,
	}
}
func (n *Names) evictOldestLocked(now int64) (uint32, bool) {
	var oldestID uint32
	var oldestTS int64 = 1<<62 - 1
	for id, ts := range n.usedAt {
		if ts < oldestTS {
			oldestTS = ts
			oldestID = id
		}
	}
	if oldestID == 0 {
		return 0, false
	}
	// 优先仅淘汰远超 20s TTL（>= 1 小时）的陈旧映射；表完全写满时保底淘汰最旧项。
	if now-oldestTS < 3600 && len(n.reverse) < slots {
		return 0, false
	}
	if host, ok := n.reverse[oldestID]; ok {
		delete(n.forward, host)
		delete(n.reverse, oldestID)
	}
	delete(n.usedAt, oldestID)
	return oldestID, true
}
func (n *Names) assign(host string, v6 bool) (netip.Addr, bool) {
	now := time.Now().Unix()
	n.mu.Lock()
	defer n.mu.Unlock()
	index, ok := n.forward[host]
	if !ok {
		if len(n.reverse) >= slots {
			evicted, ok := n.evictOldestLocked(now)
			if !ok {
				return netip.Addr{}, false
			}
			index = evicted
		} else {
			for {
				candidate := 4 + n.cursor
				n.cursor = (n.cursor + 1) % slots
				if _, taken := n.reverse[candidate]; !taken {
					index = candidate
					break
				}
			}
		}
		n.forward[host] = index
		n.reverse[index] = host
	}
	n.usedAt[index] = now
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
	host := n.reverse[id]
	n.mu.RUnlock()
	return host
}

// needsAsyncDNS 判断该查询是否需要访问上游真实解析器（命中 Fake-IP 旁路，或明确直连/内网的非 A/AAAA 记录）。
func needsAsyncDNS(router *forward.Router, packet []byte) bool {
	var in dnsmessage.Message
	if len(packet) > 4096 || len(packet) < 12 || in.Unpack(packet) != nil || in.Response || len(in.Questions) != 1 {
		return false
	}
	q := in.Questions[0]
	if q.Class != dnsmessage.ClassINET || in.OpCode != 0 {
		return false
	}
	host, err := policy.Name(q.Name.String())
	if err != nil {
		return false
	}
	if q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA {
		d := router.Decide(policy.Destination{Host: host, Network: "udp", Port: 53})
		plan := router.Plan()
		if len(plan.Table.LANResolvers(host)) > 0 {
			return plan.PrefersDirect(d.Target)
		}
		return !d.NeedsIP && d.Target == policy.Direct
	}
	return router.Plan().Table.BypassFakeIP(host)
}

func (n *Names) answer(router *forward.Router, packet []byte, process string) []byte {
	return n.answerCtx(context.Background(), router, packet, process)
}

// answerCtx 按策略应答 TUN DNS：
// 1. 被阻断域名直接 REFUSED；
// 2. 命中 Fake-IP 旁路（LAN / Captive Portal / 核心校时 / 用户自定义例外）时返回真实解析 IP；
// 3. 仅明确直连/内网的非 A/AAAA 查询透传上游，走代理或待判定公网域返回空 NOERROR 防止 DNS 泄漏；
// 4. 普通域名（含 STUN/WebRTC）返回低延迟双栈 Fake-IP，实际建连时再按最新规则与 VPN 状态决定出口。
func (n *Names) answerCtx(ctx context.Context, router *forward.Router, packet []byte, process string) []byte {
	var in dnsmessage.Message
	if len(packet) > 4096 || len(packet) < 12 || in.Unpack(packet) != nil || in.Response || len(in.Questions) != 1 {
		return nil
	}
	q := in.Questions[0]
	res := dnsmessage.Message{Header: dnsmessage.Header{ID: in.ID, Response: true, RecursionDesired: in.RecursionDesired, RecursionAvailable: true}, Questions: in.Questions}
	host, err := policy.Name(q.Name.String())
	_, numeric := netip.ParseAddr(host)
	var decision policy.Decision
	if err == nil && numeric != nil && q.Class == dnsmessage.ClassINET && in.OpCode == 0 {
		decision = router.Decide(policy.Destination{Host: host, Process: process})
	}
	switch {
	case err != nil || numeric == nil || q.Class != dnsmessage.ClassINET || in.OpCode != 0:
		res.RCode = dnsmessage.RCodeRefused
	case decision.Target == policy.Block:
		res.RCode = dnsmessage.RCodeRefused
	case q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeAAAA:
		v6 := q.Type == dnsmessage.TypeAAAA
		plan := router.Plan()
		if plan.Table.BypassFakeIP(host) {
			if ips, err := router.ResolveBypass(ctx, host); err == nil {
				for _, ip := range ips {
					ip = ip.Unmap()
					if v6 != ip.Is6() || Synthetic(ip) {
						continue
					}
					record := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, Type: q.Type, TTL: 20}}
					if v6 {
						record.Body = &dnsmessage.AAAAResource{AAAA: ip.As16()}
					} else {
						record.Body = &dnsmessage.AResource{A: ip.As4()}
					}
					res.Answers = append(res.Answers, record)
				}
				break
			}
		}
		// 关闭代理 IPv6（默认）时，对走代理或待 IP 判定的公网域名返回空 AAAA（NOERROR），
		// 引导浏览器优先使用 IPv4 出口，避免机场随机 IPv6 池导致出口 IP 频繁漂移；
		// 明确直连与企业 VPN 域名仍保留完整双栈解析。
		if v6 && plan.BlockProxyIPv6 && (decision.NeedsIP || (decision.Target != policy.Direct && decision.Target != policy.Enterprise)) {
			break
		}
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
	case decision.Target == policy.Enterprise:
		// The tunnel only supports address lookups. Keep other questions
		// private even if the session ends before a second policy lookup.
	default:
		if raw, err := router.ForwardDNS(ctx, host, packet); err == nil && len(raw) >= 12 && len(raw) <= 4096 {
			return raw
		}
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
		qctx, cancel := context.WithTimeout(s.ctx, 3*time.Second)
		response := s.names.answerCtx(qctx, s.router, packet[:size], process)
		cancel()
		if len(response) == 0 {
			return
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(response))), response...)); err != nil {
			return
		}
	}
}
