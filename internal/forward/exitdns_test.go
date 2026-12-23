package forward

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks/socks5"
	"golang.org/x/net/dns/dnsmessage"
	"lanvia/internal/catalog"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

// A new network or a replaced node may keep exactly the same ID and target.
// Delay both resolvers to force a late completion from the previous plan.
func TestExitDNSInflightBoundToPlan(t *testing.T) {
	for _, replace := range []bool{true, false} {
		t.Run(map[bool]string{true: "network", false: "node"}[replace], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				node := catalog.Node{Kind: "http", ID: "same", Server: "127.0.0.1", Port: 4080}
				type resolver struct {
					release chan struct{}
					calls   atomic.Int32
				}
				plan := func(s *resolver) *Plan {
					return &Plan{Network: catalog.Network{Dial: func(context.Context, string, string) (net.Conn, error) {
						s.calls.Add(1)
						<-s.release
						return nil, Unavailable
					}}}
				}
				old, next := &resolver{release: make(chan struct{})}, &resolver{release: make(chan struct{})}
				r := New(plan(old), vpn.New(nil), observe.New(observe.Archive{}))
				query := func() <-chan error {
					p, n := r.Plan(), node
					done := make(chan error, 1)
					go func() {
						_, err := r.resolveExitV4(t.Context(), p, n, "test.example")
						done <- err
					}()
					synctest.Wait()
					return done
				}
				first := query()
				if replace {
					r.ReplaceNetwork(plan(next))
				} else {
					node.Port++
					r.Install(plan(next))
				}
				second := query()
				if old.calls.Load() != 1 || next.calls.Load() != 1 {
					t.Errorf("expected one lookup per plan, got %d and %d", old.calls.Load(), next.calls.Load())
				}
				close(old.release)
				synctest.Wait()
				if err := <-first; err != Unavailable {
					t.Errorf("old plan returned %v", err)
				}
				r.Update(r.Plan()) // metadata refresh must still coalesce
				third := query()
				if next.calls.Load() != 1 {
					t.Error("old completion removed new in-flight lookup")
				}
				close(next.release)
				if a, b := <-second, <-third; a == nil || a != b || a == Unavailable {
					t.Errorf("new callers did not share their own result: %v, %v", a, b)
				}
			})
		})
	}
}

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

// 涉及 IP 分流规则（如 GEOIP,CN,DIRECT）时，若代理出口 DNS 对公网域名返回 NXDOMAIN，
// 绝不能回退到本机物理 DNS，防止随机域名探测造成的真实 DNS 泄漏。
func TestPublicNXDOMAINNeverFallsBackToPhysicalDNS(t *testing.T) {
	var physicalDNS, exitDNS atomic.Int32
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
				for range 4 {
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
					out := dnsmessage.Message{
						Header: dnsmessage.Header{
							ID:                 in.ID,
							Response:           true,
							RecursionDesired:   in.RecursionDesired,
							RecursionAvailable: true,
							RCode:              dnsmessage.RCodeNameError,
						},
						Questions: in.Questions,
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
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr == "1.1.1.1:53" || addr == "8.8.8.8:53" {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", dnsListener.Addr().String())
			}
			return nil, Unavailable
		},
	}}, vpn.New(nil))
	_, port, _ := net.SplitHostPort(node.Addr())
	feed, err := catalog.Parse("daily", fmt.Sprintf(`proxies:
  - {name: Exit, type: http, server: 127.0.0.1, port: %s}
proxy-groups:
  - {name: Proxy, type: select, proxies: [Exit]}
rules:
  - GEOIP,CN,DIRECT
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
				return nil, fmt.Errorf("public NXDOMAIN leaked to physical DNS: %s", host)
			},
			Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
			},
		},
	}, vpn.New(nil), observe.New(observe.Archive{}))

	c, err := router.Dial(t.Context(), policy.Destination{Host: "random-probe.dnsleaktest.com", Port: 443, Network: "tcp"})
	if c != nil {
		c.Close()
	}
	if err != Blocked {
		t.Fatalf("期望公网 NXDOMAIN 阻断且不回退，实际 err=%v", err)
	}
	if exitDNS.Load() == 0 {
		t.Fatal("未经过出口 DNS 查询")
	}
	if physicalDNS.Load() != 0 {
		t.Fatalf("公网 NXDOMAIN 回退泄漏至物理 DNS %d 次", physicalDNS.Load())
	}
}

// makeFakeDoHServer 生成隔离测试 CA 与带 1.1.1.1 / dns.google SAN 的本地 DoH 服务器，
// 完整验证 TCP 53 失败后经真实 TLS 1.2+ DoH 443 解析路径。
func makeFakeDoHServer(t *testing.T, respond func(dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource)) (net.Listener, *x509.CertPool, *atomic.Int32) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "Lanvia Test DoH CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: "dns.google"},
		DNSNames:     []string{"dns.google"},
		IPAddresses:  []net.IP{net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvDER, caDER},
			PrivateKey:  srvKey,
		}},
	}
	rawL, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := tls.NewListener(rawL, tlsCfg)
	t.Cleanup(func() { l.Close() })
	var queries atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var in dnsmessage.Message
		if err := in.Unpack(body); err != nil || len(in.Questions) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		queries.Add(1)
		rcode, answers := respond(in.Questions[0])
		out := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: in.ID, Response: true, RecursionDesired: true, RecursionAvailable: true, RCode: rcode},
			Questions: in.Questions,
			Answers:   answers,
		}
		wire, err := out.Pack()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(wire)
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { srv.Close() })
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return l, pool, &queries
}

// mockRemoteProxy 模拟满足生产公网校验的 HTTP CONNECT 代理节点，真实记录代理连接、出口 TCP 53/DoH 443 与业务目标拨号。
type mockRemoteProxy struct {
	listener       net.Listener
	proxyConns     atomic.Int32
	tcp53Attempts  atomic.Int32
	doh443Attempts atomic.Int32
	nodeNameDials  atomic.Int32
	nodeIPDials    atomic.Int32
	mu             sync.Mutex
	dialedTargets  []string
}

func startMockRemoteProxy(t *testing.T, onTarget func(ctx context.Context, target string) (net.Conn, error)) *mockRemoteProxy {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	p := &mockRemoteProxy{listener: l}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			p.proxyConns.Add(1)
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(6 * time.Second))
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				target := req.Host
				switch target {
				case "1.1.1.1:53", "8.8.8.8:53":
					p.tcp53Attempts.Add(1)
				case "1.1.1.1:443", "8.8.8.8:443":
					p.doh443Attempts.Add(1)
				default:
					host, _, _ := net.SplitHostPort(target)
					if _, perr := netip.ParseAddr(host); perr == nil {
						p.nodeIPDials.Add(1)
					} else {
						p.nodeNameDials.Add(1)
					}
					p.mu.Lock()
					p.dialedTargets = append(p.dialedTargets, target)
					p.mu.Unlock()
				}
				up, err := onTarget(context.Background(), target)
				if err != nil || up == nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				_ = c.SetDeadline(time.Time{})
				Bridge(c, br, up)
			}()
		}
	}()
	return p
}

// 回归验证 TEST-02 & P1-02：
// 使用符合远程订阅安全约束的虚拟公网代理域名（proxy-a.example / proxy-b.example）经可控测试 Network 映射回环，
// 正向断言代理连接已真实建立、出口 TCP 53 与 DoH 443 均真实尝试，并全面覆盖：
// 1. 单远程节点出口 DNS 全不可用 -> 失败关闭，0 次透传域名，0 次本机 DNS，0 次直连；
// 2. fallback [ProxyA(DNS不可用), DIRECT] -> 严禁因严格 IPv4 策略跳过代理后滑落至 DIRECT 泄漏本机 DNS 与真实 IP！
// 3. fallback [ProxyA(DNS不可用), ProxyB(DNS可用), DIRECT] -> 切换到 ProxyB 拿到 IPv4 成功建连；
// 4. fallback [DIRECT, ProxyA] 与显式 DIRECT -> 合法直连不受影响；
// 5. TCP 53 失败自动通过 DoH 443 成功返回 IPv4，以及 NXDOMAIN / 仅 AAAA / SERVFAIL 精确区分；
// 6. 本地私有代理（非 remote，127.0.0.1）保留自行解析兼容性边界。
func TestBlockProxyIPv6FailsClosedWhenExitDNSUnavailable(t *testing.T) {
	localEcho := echo(t)
	// 使用满足生产 catalog.PublicIP 校验的模拟公网单播地址；所有连接均由下方自定义 Network.Dial 拦截至本机回环服务，绝不访问外网。
	v4Target := netip.MustParseAddr("93.184.216.55")
	directTarget := netip.MustParseAddr("93.184.216.88")
	proxyAIP := netip.MustParseAddr("93.184.216.34")
	proxyBIP := netip.MustParseAddr("93.184.216.35")
	for _, ip := range []netip.Addr{v4Target, directTarget, proxyAIP, proxyBIP} {
		if !catalog.PublicIP(ip) {
			t.Fatalf("测试夹具地址未通过生产 PublicIP 校验: %s", ip)
		}
	}

	// 1. 单节点与含 DIRECT 的 fallback 组：ProxyA 封禁全部出口 53/443。
	t.Run("remote-single-and-fallback-with-direct-never-leak", func(t *testing.T) {
		proxyA := startMockRemoteProxy(t, func(_ context.Context, target string) (net.Conn, error) {
			// 全部 53/443 出口 DNS 均不可用；如果错误透传域名过来会记录 nodeNameDials 并失败。
			return nil, Unavailable
		})
		_, portA, _ := net.SplitHostPort(proxyA.listener.Addr().String())
		feed, err := catalog.Parse("daily", fmt.Sprintf(`proxies:
  - {name: BlockedA, type: http, server: proxy-a.example, port: %s}
proxy-groups:
  - {name: SingleProxy, type: select, proxies: [BlockedA]}
  - {name: FallbackWithDirect, type: fallback, proxies: [BlockedA, DIRECT]}
  - {name: DirectFirst, type: fallback, proxies: [DIRECT, BlockedA]}
rules:
  - DOMAIN,single.example,SingleProxy
  - DOMAIN,fallback-direct.example,FallbackWithDirect
  - DOMAIN,direct-first.example,DirectFirst
  - MATCH,SingleProxy
`, portA), true)
		if err != nil {
			t.Fatal(err)
		}
		table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule"}, feed.Rules)
		if err != nil {
			t.Fatal(err)
		}
		idx := catalog.Index{Groups: map[string]catalog.Group{}, Nodes: map[string]catalog.Node{}}
		for _, g := range feed.Groups {
			idx.Groups[g.ID] = g
		}
		for _, n := range feed.Nodes {
			idx.Nodes[n.ID] = n
		}
		var physicalDNS, directDial atomic.Int32
		router := New(&Plan{
			Table:          table,
			BlockProxyIPv6: true,
			Remote:         map[string]bool{"daily": true},
			Index:          idx,
			Network: catalog.Network{
				Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
					if host == "proxy-a.example" {
						return []netip.Addr{proxyAIP}, nil
					}
					physicalDNS.Add(1)
					if host == "direct-first.example" {
						return []netip.Addr{directTarget}, nil
					}
					return []netip.Addr{v4Target}, nil
				},
				Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
					if addr == net.JoinHostPort(proxyAIP.String(), portA) {
						return (&net.Dialer{}).DialContext(ctx, "tcp4", proxyA.listener.Addr().String())
					}
					directDial.Add(1)
					if addr == net.JoinHostPort(directTarget.String(), "443") {
						return (&net.Dialer{}).DialContext(ctx, "tcp4", localEcho.Addr().String())
					}
					return (&net.Dialer{}).DialContext(ctx, "tcp4", localEcho.Addr().String())
				},
			},
		}, vpn.New(nil), observe.New(observe.Archive{}))

		// (a) 单远程节点：必须真实连接代理并尝试 TCP 53 + DoH 443，最终返回 Unavailable，0 域名透传、0 物理 DNS、0 直连。
		c, err := router.Dial(t.Context(), policy.Destination{Host: "single.example", Port: 443, Network: "tcp"})
		if c != nil {
			c.Close()
		}
		if err != Unavailable {
			t.Fatalf("单节点出口 DNS 不可用期望 Unavailable，实际 err=%v", err)
		}
		if proxyA.proxyConns.Load() == 0 || proxyA.tcp53Attempts.Load() == 0 || proxyA.doh443Attempts.Load() == 0 {
			t.Fatalf("测试未真正进入出口 DNS 路径: conns=%d tcp53=%d doh443=%d", proxyA.proxyConns.Load(), proxyA.tcp53Attempts.Load(), proxyA.doh443Attempts.Load())
		}
		if proxyA.nodeNameDials.Load() != 0 || physicalDNS.Load() != 0 || directDial.Load() != 0 {
			t.Fatalf("严格 IPv4 单节点泄漏: nodeName=%d physicalDNS=%d directDial=%d", proxyA.nodeNameDials.Load(), physicalDNS.Load(), directDial.Load())
		}

		// (b) P1-02 核心复现：fallback [BlockedA, DIRECT] 绝不能在 BlockedA 出口 DNS 失败后滑落到 DIRECT！
		beforeConns := proxyA.proxyConns.Load()
		c, err = router.Dial(t.Context(), policy.Destination{Host: "fallback-direct.example", Port: 443, Network: "tcp"})
		if c != nil {
			c.Close()
		}
		if err != Unavailable {
			t.Fatalf("fallback [Proxy, DIRECT] 在严格 IPv4 解析失败时必须返回 Unavailable，实际 err=%v", err)
		}
		if proxyA.proxyConns.Load() <= beforeConns {
			t.Fatal("fallback 组未实际尝试代理节点出口 DNS")
		}
		if physicalDNS.Load() != 0 || directDial.Load() != 0 || proxyA.nodeNameDials.Load() != 0 {
			t.Fatalf("P1-02 泄漏：严格 IPv4 解析失败后滑落至 DIRECT！physicalDNS=%d directDial=%d nodeName=%d",
				physicalDNS.Load(), directDial.Load(), proxyA.nodeNameDials.Load())
		}

		// (c) 显式 DIRECT 作为第一候选（DirectFirst = [DIRECT, BlockedA]）：合法直连必须正常放行。
		c, err = router.Dial(t.Context(), policy.Destination{Host: "direct-first.example", Port: 443, Network: "tcp"})
		if err != nil {
			t.Fatalf("显式第一候选 DIRECT 不应受影响: %v", err)
		}
		roundtrip(t, c)
		if physicalDNS.Load() != 1 || directDial.Load() != 1 {
			t.Fatalf("第一候选 DIRECT 计数异常: physicalDNS=%d directDial=%d", physicalDNS.Load(), directDial.Load())
		}
	})

	// 2. 多节点 fallback + DoH 443 真实解析 + NXDOMAIN / 无 A / SERVFAIL 精确区分。
	t.Run("multi-node-fallback-doh-and-rcodes", func(t *testing.T) {
		dohSrv, dohPool, dohQueries := makeFakeDoHServer(t, func(q dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource) {
			switch q.Name.String() {
			case "ok-doh.example.":
				return dnsmessage.RCodeSuccess, []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: q.Class, TTL: 120},
					Body:   &dnsmessage.AResource{A: v4Target.As4()},
				}}
			case "nxdomain.example.":
				return dnsmessage.RCodeNameError, nil
			case "v6only.example.":
				return dnsmessage.RCodeSuccess, nil
			default:
				return dnsmessage.RCodeServerFailure, nil
			}
		})
		proxyA := startMockRemoteProxy(t, func(_ context.Context, _ string) (net.Conn, error) {
			return nil, Unavailable
		})
		proxyB := startMockRemoteProxy(t, func(ctx context.Context, target string) (net.Conn, error) {
			switch target {
			case "1.1.1.1:53", "8.8.8.8:53":
				// 模拟节点屏蔽 TCP 53，迫使走真实 DoH 443。
				return nil, Unavailable
			case "1.1.1.1:443", "8.8.8.8:443":
				return (&net.Dialer{}).DialContext(ctx, "tcp4", dohSrv.Addr().String())
			case net.JoinHostPort(v4Target.String(), "443"):
				return (&net.Dialer{}).DialContext(ctx, "tcp4", localEcho.Addr().String())
			default:
				return nil, Unavailable
			}
		})
		_, portA, _ := net.SplitHostPort(proxyA.listener.Addr().String())
		_, portB, _ := net.SplitHostPort(proxyB.listener.Addr().String())
		feed, err := catalog.Parse("daily", fmt.Sprintf(`proxies:
  - {name: BlockedA, type: http, server: proxy-a.example, port: %s}
  - {name: DoHNodeB, type: http, server: proxy-b.example, port: %s}
proxy-groups:
  - {name: Chain, type: fallback, proxies: [BlockedA, DoHNodeB, DIRECT]}
rules:
  - MATCH,Chain
`, portA, portB), true)
		if err != nil {
			t.Fatal(err)
		}
		table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule"}, feed.Rules)
		if err != nil {
			t.Fatal(err)
		}
		idx := catalog.Index{Groups: map[string]catalog.Group{}, Nodes: map[string]catalog.Node{}}
		for _, g := range feed.Groups {
			idx.Groups[g.ID] = g
		}
		for _, n := range feed.Nodes {
			idx.Nodes[n.ID] = n
		}
		var physicalDNS, directDial atomic.Int32
		router := New(&Plan{
			Table:          table,
			BlockProxyIPv6: true,
			Remote:         map[string]bool{"daily": true},
			Index:          idx,
			Network: catalog.Network{
				RootCAs: dohPool,
				Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
					switch host {
					case "proxy-a.example":
						return []netip.Addr{proxyAIP}, nil
					case "proxy-b.example":
						return []netip.Addr{proxyBIP}, nil
					default:
						physicalDNS.Add(1)
						return nil, fmt.Errorf("unexpected physical DNS for %s", host)
					}
				},
				Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
					switch addr {
					case net.JoinHostPort(proxyAIP.String(), portA):
						return (&net.Dialer{}).DialContext(ctx, "tcp4", proxyA.listener.Addr().String())
					case net.JoinHostPort(proxyBIP.String(), portB):
						return (&net.Dialer{}).DialContext(ctx, "tcp4", proxyB.listener.Addr().String())
					default:
						directDial.Add(1)
						return nil, Unavailable
					}
				},
			},
		}, vpn.New(nil), observe.New(observe.Archive{}))

		// (a) ok-doh.example：BlockedA 出口 DNS 失败 -> 切至 DoHNodeB -> TCP 53 失败 -> DoH 443 成功 -> 纯 IPv4 建连！
		c, err := router.Dial(t.Context(), policy.Destination{Host: "ok-doh.example", Port: 443, Network: "tcp"})
		if err != nil {
			t.Fatalf("多节点 fallback 经 DoH 解析应成功: %v", err)
		}
		roundtrip(t, c)
		if dohQueries.Load() == 0 || proxyB.doh443Attempts.Load() == 0 || proxyB.nodeIPDials.Load() != 1 || proxyB.nodeNameDials.Load() != 0 {
			t.Fatalf("DoH IPv4 出口断言失败: dohQ=%d dohConn=%d ipDials=%d nameDials=%d",
				dohQueries.Load(), proxyB.doh443Attempts.Load(), proxyB.nodeIPDials.Load(), proxyB.nodeNameDials.Load())
		}

		// (b) NXDOMAIN 与无 A 记录（仅 AAAA）：应明确返回 Blocked（绝不回退 DIRECT 或节点解析）。
		for _, host := range []string{"nxdomain.example", "v6only.example"} {
			c, err := router.Dial(t.Context(), policy.Destination{Host: host, Port: 443, Network: "tcp"})
			if c != nil {
				c.Close()
			}
			if err != Blocked {
				t.Fatalf("%s 期望 Blocked，实际 err=%v", host, err)
			}
		}

		// (c) SERVFAIL：非确定性失败，尝试完所有代理节点后不滑落 DIRECT，返回 Unavailable。
		c, err = router.Dial(t.Context(), policy.Destination{Host: "servfail.example", Port: 443, Network: "tcp"})
		if c != nil {
			c.Close()
		}
		if err != Unavailable {
			t.Fatalf("SERVFAIL 期望 Unavailable，实际 err=%v", err)
		}
		if physicalDNS.Load() != 0 || directDial.Load() != 0 || proxyA.nodeNameDials.Load() != 0 || proxyB.nodeNameDials.Load() != 0 {
			t.Fatalf("发生本机 DNS/直连/节点域名解析泄漏: phys=%d direct=%d nameA=%d nameB=%d",
				physicalDNS.Load(), directDial.Load(), proxyA.nodeNameDials.Load(), proxyB.nodeNameDials.Load())
		}
	})

	// 3. 本地私有代理（非 remote，127.0.0.1）：出口 DNS 不可用时允许由本地上游代理自行解析。
	t.Run("local-private-proxy-keeps-remote-resolution-compat", func(t *testing.T) {
		localProxy := startMockRemoteProxy(t, func(ctx context.Context, target string) (net.Conn, error) {
			if target == "intranet.example:443" {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", localEcho.Addr().String())
			}
			return nil, Unavailable
		})
		_, portL, _ := net.SplitHostPort(localProxy.listener.Addr().String())
		feed, err := catalog.Parse("local", fmt.Sprintf(`proxies:
  - {name: LocalPriv, type: http, server: 127.0.0.1, port: %s}
proxy-groups:
  - {name: LocalGroup, type: select, proxies: [LocalPriv]}
rules:
  - MATCH,LocalGroup
`, portL), false)
		if err != nil {
			t.Fatal(err)
		}
		table, err := policy.Compile(policy.Config{Scene: policy.Follow, Mode: "rule"}, feed.Rules)
		if err != nil {
			t.Fatal(err)
		}
		router := New(&Plan{
			Table:          table,
			BlockProxyIPv6: true,
			Remote:         map[string]bool{"local": false},
			Index: catalog.Index{
				Groups: map[string]catalog.Group{feed.Groups[0].ID: feed.Groups[0]},
				Nodes:  map[string]catalog.Node{feed.Nodes[0].ID: feed.Nodes[0]},
			},
			Network: catalog.Network{
				Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
				},
			},
		}, vpn.New(nil), observe.New(observe.Archive{}))

		c, err := router.Dial(t.Context(), policy.Destination{Host: "intranet.example", Port: 443, Network: "tcp"})
		if err != nil {
			t.Fatalf("本地私有代理兼容路径失败: %v", err)
		}
		roundtrip(t, c)
		if localProxy.nodeNameDials.Load() != 1 {
			t.Fatalf("期望本地私有代理收到原始域名解析 1 次，实际 %d", localProxy.nodeNameDials.Load())
		}
	})
}

type virtualPeerConn struct {
	net.Conn
	remote net.Addr
}

func (c virtualPeerConn) RemoteAddr() net.Addr { return c.remote }

// mockRemoteSOCKS5Proxy 完整模拟符合远程公网约束的 SOCKS5 节点：
// 支持 TCP CONNECT（用于出口 TCP 53 / DoH 443 解析）及 UDP ASSOCIATE（用于真实 QUIC/STUN UDP 转发），
// 精确记录代理连接、TCP 53、DoH 443、节点域名解析次数、IPv4 拨号地址和 UDP 报文目标。
type mockRemoteSOCKS5Proxy struct {
	tcpListener    net.Listener
	udpConn        *net.UDPConn
	proxyConns     atomic.Int32
	udpAssocCount  atomic.Int32
	tcp53Attempts  atomic.Int32
	doh443Attempts atomic.Int32
	nodeNameDials  atomic.Int32
	nodeIPDials    atomic.Int32
	udpDatagrams   atomic.Int32
	mu             sync.Mutex
	udpTargets     []string
}

func startMockRemoteSOCKS5Proxy(t *testing.T, onTCP func(ctx context.Context, target string) (net.Conn, error)) *mockRemoteSOCKS5Proxy {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		l.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close(); u.Close() })
	p := &mockRemoteSOCKS5Proxy{tcpListener: l, udpConn: u}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := u.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
				continue
			}
			reader := bytes.NewReader(buf[3:n])
			dst, err := M.SocksaddrSerializer.ReadAddrPort(reader)
			if err != nil {
				continue
			}
			p.udpDatagrams.Add(1)
			if dst.IsFqdn() {
				p.nodeNameDials.Add(1)
			} else {
				p.nodeIPDials.Add(1)
			}
			p.mu.Lock()
			p.udpTargets = append(p.udpTargets, dst.String())
			p.mu.Unlock()
			_, _ = u.WriteToUDP(buf[:n], from)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			p.proxyConns.Add(1)
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(6 * time.Second))
				var hello [3]byte
				if _, err := io.ReadFull(c, hello[:]); err != nil || hello[0] != 5 {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				br := bufio.NewReader(c)
				req, err := socks5.ReadRequest(br)
				if err != nil {
					return
				}
				switch req.Command {
				case socks5.CommandUDPAssociate:
					p.udpAssocCount.Add(1)
					bind := M.Socksaddr{Addr: netip.IPv4Unspecified(), Port: uint16(u.LocalAddr().(*net.UDPAddr).Port)}
					if err := socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess, Bind: bind}); err != nil {
						return
					}
					_ = c.SetDeadline(time.Time{})
					var drain [1]byte
					_, _ = c.Read(drain[:])
				case socks5.CommandConnect:
					target := req.Destination.String()
					switch target {
					case "1.1.1.1:53", "8.8.8.8:53":
						p.tcp53Attempts.Add(1)
					case "1.1.1.1:443", "8.8.8.8:443":
						p.doh443Attempts.Add(1)
					default:
						if req.Destination.IsFqdn() {
							p.nodeNameDials.Add(1)
						} else {
							p.nodeIPDials.Add(1)
						}
					}
					up, err := onTCP(context.Background(), target)
					if err != nil || up == nil {
						_ = socks5.WriteResponse(c, socks5.Response{ReplyCode: 1})
						return
					}
					defer up.Close()
					_ = socks5.WriteResponse(c, socks5.Response{ReplyCode: socks5.ReplyCodeSuccess, Bind: M.Socksaddr{Addr: netip.IPv4Unspecified(), Port: 1}})
					_ = c.SetDeadline(time.Time{})
					Bridge(c, br, up)
				}
			}()
		}
	}()
	return p
}

// mockEnterpriseLink 用于测试企业 VPN 域名的 UDP 专属解析与拨号不被公网代理策略误拦。
type mockEnterpriseLink struct {
	info    vpn.Info
	lookups atomic.Int32
	dials   atomic.Int32
	echoUDP *net.UDPConn
}

func (m *mockEnterpriseLink) Info() vpn.Info        { return m.info }
func (m *mockEnterpriseLink) Done() <-chan struct{} { return make(chan struct{}) }
func (m *mockEnterpriseLink) Err() error            { return nil }
func (m *mockEnterpriseLink) Close()                {}
func (m *mockEnterpriseLink) Lookup(_ context.Context, host string) ([]netip.Addr, error) {
	m.lookups.Add(1)
	if host == "voice.corp.internal" {
		return []netip.Addr{netip.MustParseAddr("10.68.0.25")}, nil
	}
	return nil, vpn.NoDNS
}
func (m *mockEnterpriseLink) Dial(ctx context.Context, network string, _ netip.AddrPort) (net.Conn, error) {
	m.dials.Add(1)
	return (&net.Dialer{}).DialContext(ctx, network, m.echoUDP.LocalAddr().String())
}

// 回归验证 TEST-04 & P1-04：
// 全面验证 UDP（QUIC/STUN）、TCP-only 节点、SOCKS5 UDP 节点、嵌套策略组、GEOIP 预解析、Fake-IP 恢复、
// 显式/首位 DIRECT、局域网与企业 VPN 在严格 IPv4 与出口 DNS 各种响应下的行为，并进行 8 维精确计数断言。
func TestUDPAndExitDNSPolicyMatrix(t *testing.T) {
	// 本地回环 UDP 回显服务，模拟直连与企业 VPN UDP 目标。
	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udpEcho.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(buf[:n], from)
		}
	}()

	// 虚拟公网单播 IP（全部通过 catalog.PublicIP，经测试 Network.Dial 强制映射回环，绝不访问外网）。
	proxyTCPOnlyIP := netip.MustParseAddr("93.184.216.41")
	proxyUDPIP := netip.MustParseAddr("93.184.216.42")
	publicTargetV4 := netip.MustParseAddr("93.184.216.90")
	directTargetV4 := netip.MustParseAddr("93.184.216.91")
	for _, ip := range []netip.Addr{proxyTCPOnlyIP, proxyUDPIP, publicTargetV4, directTargetV4} {
		if !catalog.PublicIP(ip) {
			t.Fatalf("测试地址未通过 PublicIP: %s", ip)
		}
	}

	// 可控出口 DNS（TCP 53 与 DoH 443）：精确控制 NXDOMAIN / SERVFAIL / 无 A / 正常 IPv4 / 超时。
	respondDNS := func(q dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource, bool) {
		switch q.Name.String() {
		case "nx-udp.example.", "fake-nx.example.":
			return dnsmessage.RCodeNameError, nil, false
		case "servfail-udp.example.":
			return dnsmessage.RCodeServerFailure, nil, false
		case "noa-udp.example.":
			return dnsmessage.RCodeSuccess, nil, false
		case "timeout-udp.example.":
			return dnsmessage.RCodeSuccess, nil, true
		case "quic-ok.example.", "stun.l.google.com.", "fake-quic.example.":
			if q.Type == dnsmessage.TypeA {
				return dnsmessage.RCodeSuccess, []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: q.Class, TTL: 60},
					Body:   &dnsmessage.AResource{A: publicTargetV4.As4()},
				}}, false
			}
			return dnsmessage.RCodeSuccess, nil, false
		default:
			return dnsmessage.RCodeServerFailure, nil, false
		}
	}
	var tcpDNSQueries atomic.Int32
	tcpDNSL, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcpDNSL.Close() })
	go func() {
		for {
			c, err := tcpDNSL.Accept()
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
					tcpDNSQueries.Add(1)
					rcode, ans, stall := respondDNS(in.Questions[0])
					if stall {
						// 模拟解析超时：挂起直到客户端取消/关闭。
						var wait [1]byte
						_, _ = c.Read(wait[:])
						return
					}
					out := dnsmessage.Message{
						Header:    dnsmessage.Header{ID: in.ID, Response: true, RecursionDesired: in.RecursionDesired, RecursionAvailable: true, RCode: rcode},
						Questions: in.Questions,
						Answers:   ans,
					}
					wire, err := out.Pack()
					if err != nil {
						return
					}
					if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)); err != nil {
						return
					}
				}
			}()
		}
	}()
	dohSrv, dohPool, dohQueries := makeFakeDoHServer(t, func(q dnsmessage.Question) (dnsmessage.RCode, []dnsmessage.Resource) {
		rcode, ans, _ := respondDNS(q)
		return rcode, ans
	})

	// 代理 1：仅支持 TCP 的 HTTP 代理（能连 TCP 53，不能做 UDP）。
	tcpOnlyProxy := startMockRemoteProxy(t, func(ctx context.Context, target string) (net.Conn, error) {
		switch target {
		case "1.1.1.1:53", "8.8.8.8:53":
			return (&net.Dialer{}).DialContext(ctx, "tcp4", tcpDNSL.Addr().String())
		case "1.1.1.1:443", "8.8.8.8:443":
			return (&net.Dialer{}).DialContext(ctx, "tcp4", dohSrv.Addr().String())
		default:
			return nil, Unavailable
		}
	})
	// 代理 2：支持 TCP + UDP 的 SOCKS5 代理（屏蔽 TCP 53 迫使走 DoH 443，同时支持真实 UDP ASSOCIATE）。
	udpProxy := startMockRemoteSOCKS5Proxy(t, func(ctx context.Context, target string) (net.Conn, error) {
		switch target {
		case "1.1.1.1:53", "8.8.8.8:53":
			return nil, Unavailable
		case "1.1.1.1:443", "8.8.8.8:443":
			return (&net.Dialer{}).DialContext(ctx, "tcp4", dohSrv.Addr().String())
		default:
			return nil, Unavailable
		}
	})

	_, portTCPOnly, _ := net.SplitHostPort(tcpOnlyProxy.listener.Addr().String())
	_, portUDP, _ := net.SplitHostPort(udpProxy.tcpListener.Addr().String())
	udpRelayPort := fmt.Sprint(udpProxy.udpConn.LocalAddr().(*net.UDPAddr).Port)

	feed, err := catalog.Parse("remote-udp", fmt.Sprintf(`proxies:
  - {name: TCPOnlyNode, type: http, server: tcponly.example, port: %s}
  - {name: UDPNode, type: socks5, server: udpnode.example, port: %s, udp: true}
proxy-groups:
  - {name: TCPOnlyFallbackDirect, type: fallback, proxies: [TCPOnlyNode, DIRECT]}
  - {name: MixedFallbackInner, type: fallback, proxies: [TCPOnlyNode, UDPNode, DIRECT]}
  - {name: NestedOuter, type: select, proxies: [MixedFallbackInner, DIRECT]}
  - {name: DirectFirstGroup, type: fallback, proxies: [DIRECT, TCPOnlyNode]}
rules:
  - DOMAIN,explicit-direct.example,DIRECT
  - DOMAIN,direct-first.example,DirectFirstGroup
  - DOMAIN,quic-ok.example,NestedOuter
  - DOMAIN,stun.l.google.com,NestedOuter
  - DOMAIN,fake-quic.example,NestedOuter
  - DOMAIN,fake-nopreresolve.example,TCPOnlyFallbackDirect
  - GEOIP,CN,DIRECT
  - MATCH,TCPOnlyFallbackDirect
`, portTCPOnly, portUDP), true)
	if err != nil {
		t.Fatal(err)
	}
	table, err := policy.Compile(policy.Config{
		Scene:   policy.Follow,
		Mode:    "rule",
		Domains: []string{"corp.internal"},
	}, feed.Rules)
	if err != nil {
		t.Fatal(err)
	}
	idx := catalog.Index{Groups: map[string]catalog.Group{}, Nodes: map[string]catalog.Node{}}
	for _, g := range feed.Groups {
		idx.Groups[g.ID] = g
	}
	for _, n := range feed.Nodes {
		idx.Nodes[n.ID] = n
	}

	var physicalDNS, directDial atomic.Int32
	var directDialed []string
	var mu sync.Mutex
	fakeMap := map[netip.Addr]string{
		netip.MustParseAddr("198.18.0.10"): "fake-quic.example",
		netip.MustParseAddr("198.18.0.11"): "fake-nx.example",
		netip.MustParseAddr("198.18.0.12"): "fake-nopreresolve.example",
	}

	corpLink := &mockEnterpriseLink{
		info: vpn.Info{
			Address: "10.68.0.2",
			DNS:     []string{"10.68.0.1"},
		},
		echoUDP: udpEcho,
	}
	vpnMgr := vpn.New(func(_ context.Context, _ vpn.Profile, _ vpn.Credentials, _ vpn.Prompt) (vpn.Link, error) {
		return corpLink, nil
	})
	if err := vpnMgr.Start(vpn.Profile{ID: "corp", Name: "Corp", Type: "easyconnect", Gateway: "https://127.0.0.1:443"}, vpn.Credentials{Password: "x"}, false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st, _ := vpnMgr.Snapshot(); st.Phase == "connected" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st, _ := vpnMgr.Snapshot(); st.Phase != "connected" {
		t.Fatalf("mock vpn did not connect: %+v", st)
	}
	t.Cleanup(func() { vpnMgr.Disconnect() })

	router := New(&Plan{
		Table:          table,
		BlockProxyIPv6: true,
		Remote:         map[string]bool{"remote-udp": true},
		Index:          idx,
		Expand:         func(ip netip.Addr) string { return fakeMap[ip.Unmap()] },
		Network: catalog.Network{
			RootCAs: dohPool,
			Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
				switch host {
				case "tcponly.example":
					return []netip.Addr{proxyTCPOnlyIP}, nil
				case "udpnode.example":
					return []netip.Addr{proxyUDPIP}, nil
				default:
					physicalDNS.Add(1)
					return []netip.Addr{directTargetV4}, nil
				}
			},
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				switch addr {
				case net.JoinHostPort(proxyTCPOnlyIP.String(), portTCPOnly):
					return (&net.Dialer{}).DialContext(ctx, "tcp4", tcpOnlyProxy.listener.Addr().String())
				case net.JoinHostPort(proxyUDPIP.String(), portUDP):
					raw, err := (&net.Dialer{}).DialContext(ctx, "tcp4", udpProxy.tcpListener.Addr().String())
					if err != nil {
						return nil, err
					}
					pNum, _ := net.LookupPort("tcp", portUDP)
					return virtualPeerConn{Conn: raw, remote: &net.TCPAddr{IP: net.ParseIP(proxyUDPIP.String()), Port: pNum}}, nil
				case net.JoinHostPort(proxyUDPIP.String(), udpRelayPort):
					return (&net.Dialer{}).DialContext(ctx, "udp4", udpProxy.udpConn.LocalAddr().String())
				default:
					directDial.Add(1)
					mu.Lock()
					directDialed = append(directDialed, network+"|"+addr)
					mu.Unlock()
					if network == "udp" || network == "udp4" {
						return (&net.Dialer{}).DialContext(ctx, "udp4", udpEcho.LocalAddr().String())
					}
					return nil, Unavailable
				}
			},
		},
	}, vpnMgr, observe.New(observe.Archive{}))

	// 1. P1-04 核心矩阵：UDP + TCP-only 节点 + 后置 DIRECT + GEOIP 预解析。
	// 无论出口 DNS 返回 NXDOMAIN、SERVFAIL、无 A 记录还是超时，都绝不能滑落到 DIRECT（0 本机 DNS，0 直连，0 节点域名解析）。
	cases := []struct {
		name    string
		host    string
		wantErr error
		timeout time.Duration
	}{
		{"udp-nxdomain", "nx-udp.example", Blocked, 3 * time.Second},
		{"udp-servfail", "servfail-udp.example", Unavailable, 3 * time.Second},
		{"udp-no-a-record", "noa-udp.example", Blocked, 3 * time.Second},
		{"udp-timeout", "timeout-udp.example", Unavailable, 350 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), tc.timeout)
			defer cancel()
			beforeConns := tcpOnlyProxy.proxyConns.Load()
			beforeTCP53 := tcpOnlyProxy.tcp53Attempts.Load()
			c, err := router.Dial(ctx, policy.Destination{Host: tc.host, Port: 443, Network: "udp"})
			if c != nil {
				c.Close()
			}
			if err != tc.wantErr {
				t.Fatalf("%s 期望错误 %v，实际 %v", tc.name, tc.wantErr, err)
			}
			if tcpOnlyProxy.proxyConns.Load() <= beforeConns || tcpOnlyProxy.tcp53Attempts.Load() <= beforeTCP53 {
				t.Fatalf("%s 未真正经代理发起出口 DNS 查询: conns=%d tcp53=%d", tc.name, tcpOnlyProxy.proxyConns.Load(), tcpOnlyProxy.tcp53Attempts.Load())
			}
			if physicalDNS.Load() != 0 || directDial.Load() != 0 || tcpOnlyProxy.nodeNameDials.Load() != 0 {
				t.Fatalf("P1-04 泄漏 (%s): physicalDNS=%d directDial=%d nodeName=%d",
					tc.name, physicalDNS.Load(), directDial.Load(), tcpOnlyProxy.nodeNameDials.Load())
			}
		})
	}

	// 2. Fake-IP 恢复后：
	// (a) 命中 GEOIP 预解析且出口 DNS 返回 NXDOMAIN -> fail-closed 返回 Blocked；
	// (b) 直接命中无预解析的 DOMAIN 规则（TCP-only + DIRECT）-> fail-closed 返回 Unavailable，绝不滑落 DIRECT。
	c, err := router.Dial(t.Context(), policy.Destination{IP: netip.MustParseAddr("198.18.0.11"), Port: 443, Network: "udp"})
	if c != nil {
		c.Close()
	}
	if err != Blocked {
		t.Fatalf("Fake-IP 恢复后 NXDOMAIN 期望 Blocked，实际 %v", err)
	}
	c, err = router.Dial(t.Context(), policy.Destination{IP: netip.MustParseAddr("198.18.0.12"), Port: 443, Network: "udp"})
	if c != nil {
		c.Close()
	}
	if err != Unavailable {
		t.Fatalf("Fake-IP 恢复后无预解析 TCP-only+DIRECT 期望 Unavailable，实际 %v", err)
	}
	if physicalDNS.Load() != 0 || directDial.Load() != 0 {
		t.Fatalf("Fake-IP 阻断场景发生泄漏: physicalDNS=%d directDial=%d", physicalDNS.Load(), directDial.Load())
	}

	// 3. 嵌套策略组 NestedOuter -> fallback [TCPOnlyNode, UDPNode, DIRECT]：
	// QUIC(443)、STUN(3478) 与 Fake-IP 恢复后的 QUIC 均应跳过 TCPOnlyNode，经 UDPNode 通过 DoH 443 拿到纯 IPv4 后成功转发！
	for _, dst := range []policy.Destination{
		{Host: "quic-ok.example", Port: 443, Network: "udp"},
		{Host: "stun.l.google.com", Port: 3478, Network: "udp"},
		{IP: netip.MustParseAddr("198.18.0.10"), Port: 443, Network: "udp"},
	} {
		conn, err := router.Dial(t.Context(), dst)
		if err != nil {
			t.Fatalf("嵌套 UDP 代理拨号 %+v 失败: %v", dst, err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte("quic-ping")); err != nil {
			conn.Close()
			t.Fatalf("UDP 写入失败: %v", err)
		}
		var replyBuf [32]byte
		n, err := conn.Read(replyBuf[:])
		conn.Close()
		if err != nil || string(replyBuf[:n]) != "quic-ping" {
			t.Fatalf("UDP 回显异常: n=%d err=%v", n, err)
		}
	}
	if udpProxy.udpAssocCount.Load() != 3 || udpProxy.udpDatagrams.Load() != 3 ||
		udpProxy.doh443Attempts.Load() == 0 || dohQueries.Load() == 0 {
		t.Fatalf("UDP 节点路径未完整触发: assoc=%d dgrams=%d dohConn=%d dohQ=%d",
			udpProxy.udpAssocCount.Load(), udpProxy.udpDatagrams.Load(), udpProxy.doh443Attempts.Load(), dohQueries.Load())
	}
	if udpProxy.nodeNameDials.Load() != 0 || udpProxy.nodeIPDials.Load() != 3 {
		t.Fatalf("严格 IPv4 下 UDP 节点必须仅收到纯 IPv4 地址: nameDials=%d ipDials=%d",
			udpProxy.nodeNameDials.Load(), udpProxy.nodeIPDials.Load())
	}
	udpProxy.mu.Lock()
	for _, target := range udpProxy.udpTargets {
		h, _, _ := net.SplitHostPort(target)
		ip, perr := netip.ParseAddr(h)
		if perr != nil || !ip.Is4() || ip != publicTargetV4 {
			udpProxy.mu.Unlock()
			t.Fatalf("UDP 转发目标非预期 IPv4: %s", target)
		}
	}
	udpProxy.mu.Unlock()
	if physicalDNS.Load() != 0 || directDial.Load() != 0 {
		t.Fatalf("代理 UDP 发生本机 DNS 或直连泄漏: physicalDNS=%d directDial=%d", physicalDNS.Load(), directDial.Load())
	}

	// 4. 合法企业 VPN 域名走 UDP：必须走企业 VPN DNS 与隧道，不触发本机物理 DNS 也不触碰公网代理。
	vpnConn, err := router.Dial(t.Context(), policy.Destination{Host: "voice.corp.internal", Port: 3478, Network: "udp"})
	if err != nil {
		t.Fatalf("企业 VPN UDP 失败: %v", err)
	}
	vpnConn.Close()
	if corpLink.lookups.Load() != 1 || corpLink.dials.Load() != 1 || physicalDNS.Load() != 0 || directDial.Load() != 0 {
		t.Fatalf("企业 VPN UDP 计数异常: corpDNS=%d corpDial=%d phys=%d direct=%d",
			corpLink.lookups.Load(), corpLink.dials.Load(), physicalDNS.Load(), directDial.Load())
	}

	// 5. 显式 DIRECT 规则与首位 DIRECT 策略组：合法直连 UDP 必须正常放行（绝不误伤）。
	for _, host := range []string{"explicit-direct.example", "direct-first.example"} {
		dc, err := router.Dial(t.Context(), policy.Destination{Host: host, Port: 3478, Network: "udp"})
		if err != nil {
			t.Fatalf("合法直连 UDP %s 不应被阻断: %v", host, err)
		}
		dc.Close()
	}
	if physicalDNS.Load() != 2 || directDial.Load() != 2 {
		t.Fatalf("合法直连 UDP 计数异常: physicalDNS=%d directDial=%d", physicalDNS.Load(), directDial.Load())
	}
	if tcpDNSQueries.Load() == 0 {
		t.Fatal("未观察到真实 TCP 53 出口 DNS 查询")
	}
}
