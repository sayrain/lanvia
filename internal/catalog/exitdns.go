package catalog

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"lanvia/internal/policy"
)

// ExitNoName 表示出口公网解析器明确返回 NXDOMAIN（公网不存在该域名，可能为本地内网域名）。
var ExitNoName = errors.New("exit_nxdomain")

// ExitNoV4 表示出口公网解析器明确返回 NOERROR，但该域名无任何 IPv4（A）记录（例如纯 IPv6 探测域）。
var ExitNoV4 = errors.New("exit_no_ipv4")

// Public resolvers reached only inside an already-selected encrypted exit.
// Evaluating an IP rule needs a real address, but asking the physical network's
// resolver would expose every proxied name to the local (ISP/LAN) DNS. Sending
// the query through the exit keeps the name off the physical network entirely.
var exitResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// 当代理节点屏蔽 TCP 53 端口时，通过同一代理节点走 443 端口加密 DoH（RFC 8484）完成无泄漏解析。
var exitDoHResolvers = []struct {
	endpoint, serverName, hostHeader, path string
}{
	{"1.1.1.1:443", "1.1.1.1", "1.1.1.1", "/dns-query"},
	{"8.8.8.8:443", "dns.google", "dns.google", "/dns-query"},
}

// ResolveVia resolves host through the node's encrypted tunnel, never through
// Network.Lookup. It is used only to evaluate IP rules for proxy-bound names;
// the connection itself still carries the original name to the exit.
func (n Node) ResolveVia(ctx context.Context, netw Network, remote bool, host string) ([]netip.Addr, error) {
	name, err := policy.Name(host)
	if err != nil {
		return nil, Unsafe
	}
	if ip, e := netip.ParseAddr(name); e == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, Unsafe
	}
	var nxdomain, noV4 bool
	for _, resolver := range exitResolvers {
		ips, e := n.exitLookup(ctx, netw, remote, resolver, qname)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if e == nil && len(ips) > 0 {
			return ips, nil
		}
		if errors.Is(e, ExitNoName) {
			nxdomain = true
			break
		}
		if errors.Is(e, ExitNoV4) {
			noV4 = true
			break
		}
	}
	if !nxdomain && !noV4 {
		for _, doh := range exitDoHResolvers {
			ips, _, e := n.exitLookupDoH(ctx, netw, remote, doh.endpoint, doh.serverName, doh.hostHeader, doh.path, qname)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if e == nil && len(ips) > 0 {
				return ips, nil
			}
			if errors.Is(e, ExitNoName) {
				nxdomain = true
				break
			}
			if errors.Is(e, ExitNoV4) {
				noV4 = true
				break
			}
		}
	}
	if nxdomain {
		return nil, ExitNoName
	}
	if noV4 {
		return nil, ExitNoV4
	}
	return nil, FetchFailed
}

// ResolveV4Via 仅通过代理节点的加密隧道查询公网 IPv4（A）记录，用于锁定落地机固定 IPv4 出口。
// 采用 TCP 53 与 DoH 443 并发竞速策略，首个拿到确定性结果（IPv4、ExitNoV4、ExitNoName）的路径立即胜出并取消其余请求，
// 避免部分机场屏蔽 TCP 53 时串行等待触发上游 6 秒超时回退。绝不访问本机物理 DNS。
func (n Node) ResolveV4Via(ctx context.Context, netw Network, remote bool, host string, preferDoH bool) ([]netip.Addr, time.Duration, bool, error) {
	name, err := policy.Name(host)
	if err != nil {
		return nil, 0, false, Unsafe
	}
	if ip, e := netip.ParseAddr(name); e == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			return []netip.Addr{ip}, 5 * time.Minute, false, nil
		}
		return nil, 0, false, ExitNoV4
	}
	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, 0, false, Unsafe
	}
	tryTCP53 := func(rctx context.Context) ([]netip.Addr, time.Duration, error) {
		var sawEmpty bool
		for _, resolver := range exitResolvers {
			qctx, cancel := context.WithTimeout(rctx, 1800*time.Millisecond)
			ips, ttl, e := n.exitLookupTypes(qctx, netw, remote, resolver, qname, []dnsmessage.Type{dnsmessage.TypeA})
			cancel()
			if rctx.Err() != nil {
				return nil, 0, rctx.Err()
			}
			if e == nil && len(ips) > 0 {
				return ips, ttl, nil
			}
			if errors.Is(e, ExitNoName) {
				return nil, 60 * time.Second, ExitNoName
			}
			if errors.Is(e, ExitNoV4) {
				sawEmpty = true
				break
			}
		}
		if sawEmpty {
			return nil, 60 * time.Second, ExitNoV4
		}
		return nil, 0, FetchFailed
	}
	trySingleDoH := func(rctx context.Context, idx int) ([]netip.Addr, time.Duration, error) {
		doh := exitDoHResolvers[idx]
		qctx, cancel := context.WithTimeout(rctx, 3*time.Second)
		ips, ttl, e := n.exitLookupDoH(qctx, netw, remote, doh.endpoint, doh.serverName, doh.hostHeader, doh.path, qname)
		cancel()
		if rctx.Err() != nil {
			return nil, 0, rctx.Err()
		}
		if e == nil && len(ips) > 0 {
			return ips, ttl, nil
		}
		if errors.Is(e, ExitNoName) {
			return nil, 60 * time.Second, ExitNoName
		}
		if errors.Is(e, ExitNoV4) {
			return nil, 60 * time.Second, ExitNoV4
		}
		return nil, 0, FetchFailed
	}
	tryDoH := func(rctx context.Context) ([]netip.Addr, time.Duration, error) {
		var sawEmpty bool
		for idx := range exitDoHResolvers {
			ips, ttl, e := trySingleDoH(rctx, idx)
			if rctx.Err() != nil {
				return nil, 0, rctx.Err()
			}
			if e == nil && len(ips) > 0 {
				return ips, ttl, nil
			}
			if errors.Is(e, ExitNoName) {
				return nil, 60 * time.Second, ExitNoName
			}
			if errors.Is(e, ExitNoV4) {
				sawEmpty = true
				break
			}
		}
		if sawEmpty {
			return nil, 60 * time.Second, ExitNoV4
		}
		return nil, 0, FetchFailed
	}

	if preferDoH && len(exitDoHResolvers) >= 2 {
		// 已知节点屏蔽 TCP 53 时，采用 Happy Eyeballs 错峰并发双路 DoH：主 DoH 立即发起，150ms 无响应或提前失败即并行发起备 DoH。
		ips, ttl, usedDoH, e := raceV4Lookups(ctx, []v4LookupArm{
			{usedDoH: true, delay: 0, fn: func(c context.Context) ([]netip.Addr, time.Duration, error) { return trySingleDoH(c, 0) }},
			{usedDoH: true, delay: 150 * time.Millisecond, fn: func(c context.Context) ([]netip.Addr, time.Duration, error) { return trySingleDoH(c, 1) }},
		})
		if e == nil || errors.Is(e, ExitNoV4) || errors.Is(e, ExitNoName) || ctx.Err() != nil {
			return ips, ttl, usedDoH, e
		}
		// 极端情况下双路 DoH 均失败，再兜底尝试一次 TCP 53。
		ips, ttl, e = tryTCP53(ctx)
		return ips, ttl, false, e
	}

	// 默认采用 Happy Eyeballs 错峰并发：先发 TCP 53；若 250ms 内未返回或提前失败，立刻并行拉起 DoH 443 竞速。
	// TCP 53 正常时不产生多余 DoH 连接，TCP 53 被黑洞屏蔽时 250ms 即切入 DoH，彻底消除串行超时。
	return raceV4Lookups(ctx, []v4LookupArm{
		{usedDoH: false, delay: 0, fn: tryTCP53},
		{usedDoH: true, delay: 250 * time.Millisecond, fn: tryDoH},
	})
}

type v4LookupArm struct {
	usedDoH bool
	delay   time.Duration
	fn      func(context.Context) ([]netip.Addr, time.Duration, error)
}

type v4LookupOutcome struct {
	ips     []netip.Addr
	ttl     time.Duration
	usedDoH bool
	err     error
}

func raceV4Lookups(ctx context.Context, arms []v4LookupArm) ([]netip.Addr, time.Duration, bool, error) {
	if len(arms) == 0 {
		return nil, 0, false, FetchFailed
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	wake := make(chan struct{})
	var wakeOnce sync.Once
	triggerFallback := func() { wakeOnce.Do(func() { close(wake) }) }
	ch := make(chan v4LookupOutcome, len(arms))
	for _, arm := range arms {
		arm := arm
		go func() {
			if arm.delay > 0 {
				timer := time.NewTimer(arm.delay)
				select {
				case <-raceCtx.Done():
					timer.Stop()
					ch <- v4LookupOutcome{usedDoH: arm.usedDoH, err: raceCtx.Err()}
					return
				case <-wake:
					timer.Stop()
				case <-timer.C:
				}
			}
			ips, ttl, err := arm.fn(raceCtx)
			if err != nil && !errors.Is(err, ExitNoV4) && !errors.Is(err, ExitNoName) {
				triggerFallback()
			}
			ch <- v4LookupOutcome{ips: ips, ttl: ttl, usedDoH: arm.usedDoH, err: err}
		}()
	}
	var lastErr error = FetchFailed
	for range arms {
		select {
		case <-ctx.Done():
			return nil, 0, false, ctx.Err()
		case res := <-ch:
			if res.err == nil && len(res.ips) > 0 {
				cancel()
				return res.ips, res.ttl, res.usedDoH, nil
			}
			if errors.Is(res.err, ExitNoV4) || errors.Is(res.err, ExitNoName) {
				cancel()
				return res.ips, res.ttl, res.usedDoH, res.err
			}
			if res.err != nil {
				lastErr = res.err
			}
		}
	}
	if ctx.Err() != nil {
		return nil, 0, false, ctx.Err()
	}
	return nil, 0, false, lastErr
}

func (n Node) exitLookup(ctx context.Context, netw Network, remote bool, resolver string, qname dnsmessage.Name) ([]netip.Addr, error) {
	ips, _, err := n.exitLookupTypes(ctx, netw, remote, resolver, qname, []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA})
	return ips, err
}

func (n Node) exitLookupTypes(ctx context.Context, netw Network, remote bool, resolver string, qname dnsmessage.Name, types []dnsmessage.Type) ([]netip.Addr, time.Duration, error) {
	c, err := n.Open(ctx, netw, remote, resolver)
	if err != nil {
		return nil, 0, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	until := time.Now().Add(4 * time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(until) {
		until = limit
	}
	_ = c.SetDeadline(until)
	var seed [2]byte
	rand.Read(seed[:])
	id := binary.BigEndian.Uint16(seed[:])
	var out []netip.Addr
	var minTTL time.Duration
	sawEmpty := false
	for _, kind := range types {
		id++
		query := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: qname, Type: kind, Class: dnsmessage.ClassINET}},
		}
		data, e := query.Pack()
		if e != nil {
			break
		}
		if _, e = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)); e != nil {
			break
		}
		var header [2]byte
		if _, e = io.ReadFull(c, header[:]); e != nil {
			break
		}
		size := int(binary.BigEndian.Uint16(header[:]))
		if size < 12 || size > 4096 {
			break
		}
		buf := make([]byte, size)
		if _, e = io.ReadFull(c, buf); e != nil {
			break
		}
		ips, ttl, status := extractPublicAnswers(buf, id)
		if status == answerNXDomain {
			return nil, 0, ExitNoName
		}
		if status == answerEmpty {
			sawEmpty = true
			continue
		}
		if status != answerOK {
			if len(out) > 0 {
				break
			}
			return nil, 0, FetchFailed
		}
		if minTTL == 0 || (ttl > 0 && ttl < minTTL) {
			minTTL = ttl
		}
		out = append(out, ips...)
	}
	if len(out) == 0 {
		if sawEmpty && len(types) == 1 && types[0] == dnsmessage.TypeA {
			return nil, 60 * time.Second, ExitNoV4
		}
		return nil, 0, FetchFailed
	}
	if minTTL == 0 {
		minTTL = 90 * time.Second
	}
	return out, minTTL, nil
}

func (n Node) exitLookupDoH(ctx context.Context, netw Network, remote bool, endpoint, serverName, hostHeader, path string, qname dnsmessage.Name) ([]netip.Addr, time.Duration, error) {
	c, err := n.Open(ctx, netw, remote, endpoint)
	if err != nil {
		return nil, 0, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	until := time.Now().Add(5 * time.Second)
	if limit, ok := ctx.Deadline(); ok && limit.Before(until) {
		until = limit
	}
	_ = c.SetDeadline(until)
	tc := tls.Client(c, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12, RootCAs: netw.RootCAs})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, 0, FetchFailed
	}
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qname, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	wire, err := query.Pack()
	if err != nil {
		return nil, 0, err
	}
	req := &http.Request{
		Method:        http.MethodPost,
		URL:           &url.URL{Path: path},
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Host:          hostHeader,
		ContentLength: int64(len(wire)),
		Body:          io.NopCloser(bytes.NewReader(wire)),
		Header: http.Header{
			"Content-Type": {"application/dns-message"},
			"Accept":       {"application/dns-message"},
			"Connection":   {"close"},
		},
	}
	if err := req.Write(tc); err != nil {
		return nil, 0, FetchFailed
	}
	br := bufio.NewReader(io.LimitReader(tc, 16<<10))
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, 0, FetchFailed
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, FetchFailed
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil || len(body) < 12 {
		return nil, 0, FetchFailed
	}
	ips, ttl, status := extractPublicAnswers(body, 0)
	if status == answerNXDomain {
		return nil, 0, ExitNoName
	}
	if status == answerEmpty {
		return nil, 60 * time.Second, ExitNoV4
	}
	if status != answerOK || len(ips) == 0 {
		return nil, 0, FetchFailed
	}
	return ips, ttl, nil
}

const (
	answerInvalid = iota
	answerOK
	answerEmpty
	answerNXDomain
)

func extractPublicAnswers(buf []byte, expectedID uint16) ([]netip.Addr, time.Duration, int) {
	var resp dnsmessage.Message
	if err := resp.Unpack(buf); err != nil || !resp.Response || (expectedID != 0 && resp.ID != expectedID) {
		return nil, 0, answerInvalid
	}
	if resp.RCode == dnsmessage.RCodeNameError {
		return nil, 0, answerNXDomain
	}
	if resp.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, answerInvalid
	}
	var out []netip.Addr
	var minTTL uint32
	for _, answer := range resp.Answers {
		var ip netip.Addr
		switch record := answer.Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(record.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(record.AAAA)
		default:
			continue
		}
		ip = ip.Unmap()
		// A recursive answer must never redirect the dial into the fake-IP
		// space or onto a non-public address.
		if !ip.IsGlobalUnicast() || ip.Zone() != "" || policy.Synthetic(ip) {
			return nil, 0, answerInvalid
		}
		if minTTL == 0 || (answer.Header.TTL > 0 && answer.Header.TTL < minTTL) {
			minTTL = answer.Header.TTL
		}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, 60 * time.Second, answerEmpty
	}
	ttl := time.Duration(minTTL) * time.Second
	if ttl < 60*time.Second {
		ttl = 60 * time.Second
	} else if ttl > 300*time.Second {
		ttl = 300 * time.Second
	}
	return out, ttl, answerOK
}
