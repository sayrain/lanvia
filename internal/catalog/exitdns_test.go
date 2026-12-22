package catalog

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestRaceV4LookupsFastArmWinsAndCancelsSlowArm(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var slowCancelled atomic.Bool
	wantIP := netip.MustParseAddr("1.2.3.4")

	start := time.Now()
	ips, ttl, usedDoH, err := raceV4Lookups(ctx, []v4LookupArm{
		{
			usedDoH: false,
			delay:   0,
			fn: func(c context.Context) ([]netip.Addr, time.Duration, error) {
				// 模拟 TCP 53 被机场黑洞屏蔽，持续阻塞直到被竞速取消。
				<-c.Done()
				slowCancelled.Store(true)
				return nil, 0, c.Err()
			},
		},
		{
			usedDoH: true,
			delay:   40 * time.Millisecond,
			fn: func(c context.Context) ([]netip.Addr, time.Duration, error) {
				time.Sleep(15 * time.Millisecond)
				return []netip.Addr{wantIP}, 120 * time.Second, nil
			},
		},
	})
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("期望 DoH 胜出，实际返回错误: %v", err)
	}
	if !usedDoH {
		t.Fatalf("期望 usedDoH=true")
	}
	if len(ips) != 1 || ips[0] != wantIP || ttl != 120*time.Second {
		t.Fatalf("返回结果异常: ips=%v ttl=%v", ips, ttl)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("竞速耗时过长: %v", elapsed)
	}
	// 等待极短时间确认慢路径确实收到取消信号。
	deadline := time.Now().Add(300 * time.Millisecond)
	for !slowCancelled.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !slowCancelled.Load() {
		t.Fatalf("慢路径未被取消")
	}
}

func TestRaceV4LookupsDefinitiveEmptyWinsOverBlackhole(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, _, usedDoH, err := raceV4Lookups(ctx, []v4LookupArm{
		{
			usedDoH: false,
			fn: func(c context.Context) ([]netip.Addr, time.Duration, error) {
				<-c.Done()
				return nil, 0, c.Err()
			},
		},
		{
			usedDoH: true,
			fn: func(c context.Context) ([]netip.Addr, time.Duration, error) {
				time.Sleep(15 * time.Millisecond)
				return nil, 60 * time.Second, ExitNoV4
			},
		},
	})
	if !errors.Is(err, ExitNoV4) || !usedDoH {
		t.Fatalf("期望 ExitNoV4 且 usedDoH=true，实际 err=%v usedDoH=%v", err, usedDoH)
	}
}

func TestRaceV4LookupsPrimarySuccessSkipsDelayedFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	var fallbackStarted atomic.Bool
	wantIP := netip.MustParseAddr("1.2.3.4")

	ips, _, usedDoH, err := raceV4Lookups(ctx, []v4LookupArm{
		{
			usedDoH: false,
			delay:   0,
			fn: func(c context.Context) ([]netip.Addr, time.Duration, error) {
				return []netip.Addr{wantIP}, 90 * time.Second, nil
			},
		},
		{
			usedDoH: true,
			delay:   250 * time.Millisecond,
			fn: func(c context.Context) ([]netip.Addr, time.Duration, error) {
				fallbackStarted.Store(true)
				return nil, 0, FetchFailed
			},
		},
	})
	if err != nil || usedDoH || len(ips) != 1 || ips[0] != wantIP {
		t.Fatalf("期望主路径直接胜出，实际 ips=%v usedDoH=%v err=%v", ips, usedDoH, err)
	}
	time.Sleep(20 * time.Millisecond)
	if fallbackStarted.Load() {
		t.Fatalf("主路径已迅速成功，不应启动延迟备路径")
	}
}

func TestRaceV4LookupsEarlyFailureWakesDelayedFallbackImmediately(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	wantIP := netip.MustParseAddr("5.6.7.8")
	start := time.Now()
	ips, _, usedDoH, err := raceV4Lookups(ctx, []v4LookupArm{
		{
			usedDoH: false,
			delay:   0,
			fn: func(c context.Context) ([]netip.Addr, time.Duration, error) {
				return nil, 0, FetchFailed
			},
		},
		{
			usedDoH: true,
			delay:   800 * time.Millisecond,
			fn: func(c context.Context) ([]netip.Addr, time.Duration, error) {
				return []netip.Addr{wantIP}, 90 * time.Second, nil
			},
		},
	})
	if err != nil || !usedDoH || len(ips) != 1 || ips[0] != wantIP {
		t.Fatalf("期望备路径被立刻唤醒并胜出，实际 ips=%v usedDoH=%v err=%v", ips, usedDoH, err)
	}
	if time.Since(start) > 300*time.Millisecond {
		t.Fatalf("主路径失败后未立即唤醒备路径，耗时: %v", time.Since(start))
	}
}

func TestExitLookupTypesKeepsIPv4WhenAAAAFails(t *testing.T) {
	// 构造极简内存 DNS 服务器：同一 TCP 隧道上 TypeA 返回有效 IPv4，TypeAAAA 返回 SERVFAIL。
	// 验证 exitLookupTypes 不会因第二条查询失败而丢弃已获取的有效 IPv4。
	node := Node{ID: "n1", Kind: "http", Server: "edge.example", Port: 8080}
	wantIP := netip.MustParseAddr("93.184.216.34")
	netw := Network{
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				buf := make([]byte, 2048)
				_, _ = b.Read(buf)
				_, _ = b.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				for range 2 {
					var hdr [2]byte
					if _, err := io.ReadFull(b, hdr[:]); err != nil {
						return
					}
					qbuf := make([]byte, int(hdr[0])<<8|int(hdr[1]))
					if _, err := io.ReadFull(b, qbuf); err != nil {
						return
					}
					var req dnsmessage.Message
					if err := req.Unpack(qbuf); err != nil || len(req.Questions) != 1 {
						return
					}
					q := req.Questions[0]
					resp := dnsmessage.Message{
						Header:    dnsmessage.Header{ID: req.ID, Response: true, RecursionDesired: true, RecursionAvailable: true},
						Questions: req.Questions,
					}
					if q.Type == dnsmessage.TypeA {
						resp.Answers = []dnsmessage.Resource{{
							Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: q.Class, TTL: 120},
							Body:   &dnsmessage.AResource{A: wantIP.As4()},
						}}
					} else {
						resp.Header.RCode = dnsmessage.RCodeServerFailure
					}
					packed, err := resp.Pack()
					if err != nil {
						return
					}
					frame := append([]byte{byte(len(packed) >> 8), byte(len(packed))}, packed...)
					_, _ = b.Write(frame)
				}
			}()
			return a, nil
		},
	}
	qname := dnsmessage.MustNewName("partial.example.")
	ips, _, err := node.exitLookupTypes(t.Context(), netw, true, "1.1.1.1:53", qname, []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA})
	if err != nil || len(ips) != 1 || ips[0] != wantIP {
		t.Fatalf("期望保留已解析的 IPv4，实际 ips=%v err=%v", ips, err)
	}
}
