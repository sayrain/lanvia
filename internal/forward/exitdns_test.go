package forward

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"lanvia/internal/catalog"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

// A loopback DNS-over-TCP server standing in for the public resolver reached
// through the exit. It counts every query so the test can prove the name was
// resolved inside the tunnel rather than on the physical network.
func fakeDNS(t *testing.T, answer netip.Addr, queries *atomic.Int32) net.Listener {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				for range 8 {
					c.SetDeadline(time.Now().Add(4 * time.Second))
					var header [2]byte
					if _, e := io.ReadFull(c, header[:]); e != nil {
						return
					}
					buf := make([]byte, int(binary.BigEndian.Uint16(header[:])))
					if _, e := io.ReadFull(c, buf); e != nil {
						return
					}
					var in dnsmessage.Message
					if e := in.Unpack(buf); e != nil || len(in.Questions) != 1 {
						return
					}
					queries.Add(1)
					q := in.Questions[0]
					out := dnsmessage.Message{
						Header:    dnsmessage.Header{ID: in.ID, Response: true, RecursionDesired: in.RecursionDesired, RecursionAvailable: true},
						Questions: in.Questions,
					}
					if q.Type == dnsmessage.TypeA {
						out.Answers = []dnsmessage.Resource{{
							Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60},
							Body:   &dnsmessage.AResource{A: answer.As4()},
						}}
					}
					data, e := out.Pack()
					if e != nil {
						return
					}
					if _, e := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)); e != nil {
						return
					}
				}
			}()
		}
	}()
	return l
}

// An IP rule without no-resolve forces address evaluation before the catch-all
// proxy rule. The name must be resolved through the exit, never on the physical
// resolver, while a direct-classified name keeps using the physical resolver.
func TestIPRuleEvaluationDoesNotLeakProxiedNames(t *testing.T) {
	local := echo(t)
	answer := netip.MustParseAddr("203.0.113.77")
	directIP := netip.MustParseAddr("192.0.2.10")
	var physicalDNS, exitDNS, nodeDNS atomic.Int32
	dns := fakeDNS(t, answer, &exitDNS)
	target := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", local.Addr().String())
	}

	plain, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "direct"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	node := start(t, &Plan{Table: plain, Network: catalog.Network{
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			nodeDNS.Add(1)
			if host != "site.example" {
				return nil, fmt.Errorf("unexpected exit name %s", host)
			}
			return []netip.Addr{answer}, nil
		},
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			switch addr {
			case "1.1.1.1:53", "8.8.8.8:53":
				return (&net.Dialer{}).DialContext(ctx, "tcp4", dns.Addr().String())
			case answer.String() + ":443":
				return target(ctx)
			}
			return nil, fmt.Errorf("unexpected exit target %s", addr)
		},
	}}, vpn.New(nil))
	_, port, _ := net.SplitHostPort(node.Addr())
	feed, err := catalog.Parse("daily", fmt.Sprintf(`proxies:
  - {name: Local, type: http, server: 127.0.0.1, port: %s}
proxy-groups:
  - {name: Normal, type: select, proxies: [Local]}
rules:
  - DOMAIN-SUFFIX,example.cn,DIRECT
  - IP-CIDR,192.168.0.0/16,DIRECT
  - MATCH,Normal
`, port), false)
	if err != nil {
		t.Fatal(err)
	}
	table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule"}, feed.Rules)
	if err != nil {
		t.Fatal(err)
	}
	group, member := feed.Groups[0], feed.Nodes[0]
	server := start(t, &Plan{Table: table, Index: catalog.Index{
		Groups: map[string]catalog.Group{group.ID: group}, Nodes: map[string]catalog.Node{member.ID: member},
	}, Network: catalog.Network{
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			physicalDNS.Add(1)
			if host == "news.example.cn" {
				return []netip.Addr{directIP}, nil
			}
			return nil, fmt.Errorf("physical resolver must not see %s", host)
		},
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			switch addr {
			case node.Addr():
				return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
			case directIP.String() + ":443":
				return target(ctx)
			}
			return nil, fmt.Errorf("unexpected direct target %s", addr)
		},
	}}, vpn.New(nil))

	roundtrip(t, tunnel(t, server.Addr(), "site.example:443"))
	if got := physicalDNS.Load(); got != 0 {
		t.Fatalf("proxied name reached the physical resolver %d times", got)
	}
	if exitDNS.Load() == 0 {
		t.Fatal("expected the IP rule to be evaluated through the exit resolver")
	}
	if nodeDNS.Load() != 1 {
		t.Fatalf("exit resolved the connection name %d times, want 1", nodeDNS.Load())
	}

	// A direct-classified name still resolves on the physical network: that is
	// the intended split, not a leak.
	roundtrip(t, tunnel(t, server.Addr(), "news.example.cn:443"))
	if physicalDNS.Load() != 1 {
		t.Fatalf("direct name physical lookups = %d, want 1", physicalDNS.Load())
	}
}

// 当代理节点封禁 53 / 443 上游 DNS 时，公网域名绝不能回退到本机物理 DNS 造成泄漏，
// 应直接把原始域名交给代理节点在远端解析建连。
func TestExitDNSFailureNeverLeaksPublicNameToPhysicalResolver(t *testing.T) {
	local := echo(t)
	answer := netip.MustParseAddr("203.0.113.88")
	var physicalDNS, nodeDNS atomic.Int32
	plain, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "direct"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	node := start(t, &Plan{Table: plain, Network: catalog.Network{
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			nodeDNS.Add(1)
			return []netip.Addr{answer}, nil
		},
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr == answer.String()+":443" {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", local.Addr().String())
			}
			// 模拟机场节点屏蔽 1.1.1.1:53 / 8.8.8.8:53 与 DoH 解析地址
			return nil, Unavailable
		},
	}}, vpn.New(nil))
	_, port, _ := net.SplitHostPort(node.Addr())
	feed, err := catalog.Parse("daily", fmt.Sprintf(`proxies:
  - {name: Local, type: http, server: 127.0.0.1, port: %s}
proxy-groups:
  - {name: Normal, type: select, proxies: [Local]}
rules:
  - GEOIP,CN,DIRECT
  - MATCH,Normal
`, port), false)
	if err != nil {
		t.Fatal(err)
	}
	table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule"}, feed.Rules)
	if err != nil {
		t.Fatal(err)
	}
	group, member := feed.Groups[0], feed.Nodes[0]
	server := start(t, &Plan{Table: table, Index: catalog.Index{
		Groups: map[string]catalog.Group{group.ID: group}, Nodes: map[string]catalog.Node{member.ID: member},
	}, Network: catalog.Network{
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			physicalDNS.Add(1)
			return nil, fmt.Errorf("leaked public host %s to physical DNS", host)
		},
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
		},
	}}, vpn.New(nil))

	roundtrip(t, tunnel(t, server.Addr(), "leakcheck.example:443"))
	if physicalDNS.Load() != 0 {
		t.Fatalf("public host leaked to physical DNS %d times", physicalDNS.Load())
	}
	if nodeDNS.Load() != 1 {
		t.Fatalf("expected proxy node to resolve target remotely, got %d", nodeDNS.Load())
	}
}

// 当节点不支持 UDP（例如仅 TCP 的代理节点）且规则含 GEOIP,CN,DIRECT 时，
// WebRTC STUN 等公网 UDP 流量必须 fail-closed 阻断，绝不能因 UDP 候选项为空而回退本机物理 DNS 或直连泄漏真实 IP。
func TestUDPWithTCPOnlyNodeNeverLeaksPublicSTUNToPhysicalDNS(t *testing.T) {
	var physicalDNS, directDial atomic.Int32
	feed, err := catalog.Parse("daily", `proxies:
  - {name: TCPOnly, type: http, server: 127.0.0.1, port: 1}
proxy-groups:
  - {name: Normal, type: select, proxies: [TCPOnly]}
rules:
  - GEOIP,CN,DIRECT
  - MATCH,Normal
`, false)
	if err != nil {
		t.Fatal(err)
	}
	table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule"}, feed.Rules)
	if err != nil {
		t.Fatal(err)
	}
	group, member := feed.Groups[0], feed.Nodes[0]
	router := New(&Plan{
		Table: table,
		Index: catalog.Index{
			Groups: map[string]catalog.Group{group.ID: group},
			Nodes:  map[string]catalog.Node{member.ID: member},
		},
		Network: catalog.Network{
			Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
				physicalDNS.Add(1)
				return []netip.Addr{netip.MustParseAddr("114.114.114.114")}, nil
			},
			Dial: func(_ context.Context, network, addr string) (net.Conn, error) {
				if network == "udp" || network == "udp4" {
					directDial.Add(1)
				}
				return nil, Unavailable
			},
		},
	}, vpn.New(nil), observe.New(observe.Archive{}))

	conn, err := router.Dial(t.Context(), policy.Destination{Host: "stun.l.google.com", Port: 19302, Network: "udp"})
	if conn != nil {
		conn.Close()
	}
	if err == nil {
		t.Fatal("expected UDP dial to fail closed when proxy node does not support UDP")
	}
	if physicalDNS.Load() != 0 {
		t.Fatalf("STUN UDP leaked to physical DNS %d times", physicalDNS.Load())
	}
	if directDial.Load() != 0 {
		t.Fatalf("STUN UDP leaked to direct dial %d times", directDial.Load())
	}
}

// 默认关闭代理 IPv6（BlockProxyIPv6=true）时：
// 1. 双栈公网域名经代理节点加密隧道仅查 A 记录，并将 IPv4 目标直接交给代理节点建连，锁定节点固定 IPv4 出口，且同域名命中缓存不重复解析；
// 2. 纯 IPv6 域名（无 A 记录）与纯 IPv6 字面量走代理时直接阻断，避免暴露随机漂移 IPv6 池；
// 3. 全程 0 次触发本机物理 DNS 泄漏；开启代理 IPv6（BlockProxyIPv6=false）后恢复双栈透传。
func TestBlockProxyIPv6LocksExitToIPv4AndBlocksV6Only(t *testing.T) {
	local := echo(t)
	v4Answer := netip.MustParseAddr("104.18.12.34")
	var physicalDNS, exitDNS, nodeDNS atomic.Int32
	var dialedTargets []string
	var mu sync.Mutex

	// 自定义模拟远端 DNS：dual.example 返回 A 记录，v6only.example 返回空 NOERROR（无 A 记录）。
	dnsListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dnsListener.Close() })
	go func() {
		for {
			c, err := dnsListener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for range 8 {
					_ = c.SetDeadline(time.Now().Add(4 * time.Second))
					var hdr [2]byte
					if _, err := io.ReadFull(c, hdr[:]); err != nil {
						return
					}
					buf := make([]byte, int(binary.BigEndian.Uint16(hdr[:])))
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					var in dnsmessage.Message
					if err := in.Unpack(buf); err != nil || len(in.Questions) != 1 {
						return
					}
					exitDNS.Add(1)
					q := in.Questions[0]
					out := dnsmessage.Message{
						Header:    dnsmessage.Header{ID: in.ID, Response: true, RecursionDesired: in.RecursionDesired, RecursionAvailable: true},
						Questions: in.Questions,
					}
					if q.Type == dnsmessage.TypeA && q.Name.String() == "dual.example." {
						out.Answers = []dnsmessage.Resource{{
							Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 120},
							Body:   &dnsmessage.AResource{A: v4Answer.As4()},
						}}
					}
					data, err := out.Pack()
					if err != nil {
						return
					}
					if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)); err != nil {
						return
					}
				}
			}()
		}
	}()

	plain, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "direct"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	node := start(t, &Plan{Table: plain, Network: catalog.Network{
		Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
			nodeDNS.Add(1)
			return []netip.Addr{v4Answer}, nil
		},
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr == "1.1.1.1:53" || addr == "8.8.8.8:53" {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", dnsListener.Addr().String())
			}
			mu.Lock()
			dialedTargets = append(dialedTargets, addr)
			mu.Unlock()
			if addr == v4Answer.String()+":443" {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", local.Addr().String())
			}
			return nil, fmt.Errorf("unexpected target %s", addr)
		},
	}}, vpn.New(nil))
	_, port, _ := net.SplitHostPort(node.Addr())
	feed, err := catalog.Parse("daily", fmt.Sprintf(`proxies:
  - {name: SG, type: http, server: 127.0.0.1, port: %s}
proxy-groups:
  - {name: Proxy, type: select, proxies: [SG]}
rules:
  - MATCH,Proxy
`, port), false)
	if err != nil {
		t.Fatal(err)
	}
	table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule"}, feed.Rules)
	if err != nil {
		t.Fatal(err)
	}
	group, member := feed.Groups[0], feed.Nodes[0]
	router := New(&Plan{
		Table:          table,
		BlockProxyIPv6: true,
		Index: catalog.Index{
			Groups: map[string]catalog.Group{group.ID: group},
			Nodes:  map[string]catalog.Node{member.ID: member},
		},
		Network: catalog.Network{
			Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
				physicalDNS.Add(1)
				return nil, fmt.Errorf("physical DNS leak: %s", host)
			},
			Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
			},
		},
	}, vpn.New(nil), observe.New(observe.Archive{}))

	// 1. 连续两次访问 dual.example：均直接向节点发送 IPv4 目标，节点端 0 次自行解析域名，且第二次命中缓存。
	for range 2 {
		c, err := router.Dial(t.Context(), policy.Destination{Host: "dual.example", Port: 443, Network: "tcp"})
		if err != nil {
			t.Fatalf("dual.example dial failed: %v", err)
		}
		roundtrip(t, c)
	}
	if exitDNS.Load() != 1 {
		t.Fatalf("expected 1 cached exit A lookup, got %d", exitDNS.Load())
	}
	if nodeDNS.Load() != 0 {
		t.Fatalf("expected proxy node to receive literal IPv4 (0 remote DNS), got %d", nodeDNS.Load())
	}
	// 2. 纯 IPv6 域名（无 A 记录）应被直接阻断。
	if c, err := router.Dial(t.Context(), policy.Destination{Host: "v6only.example", Port: 443, Network: "tcp"}); err == nil {
		c.Close()
		t.Fatal("expected v6-only domain to be blocked when BlockProxyIPv6 is enabled")
	}
	// 3. 纯 IPv6 字面量目标走代理应被直接阻断。
	if c, err := router.Dial(t.Context(), policy.Destination{IP: netip.MustParseAddr("2606:4700::1111"), Port: 443, Network: "tcp"}); err == nil {
		c.Close()
		t.Fatal("expected literal IPv6 proxy target to be blocked when BlockProxyIPv6 is enabled")
	}
	if physicalDNS.Load() != 0 {
		t.Fatalf("physical DNS leaked %d times", physicalDNS.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(dialedTargets) != 2 || dialedTargets[0] != v4Answer.String()+":443" || dialedTargets[1] != v4Answer.String()+":443" {
		t.Fatalf("unexpected targets sent to proxy node: %v", dialedTargets)
	}
}
