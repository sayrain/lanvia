package policy

import (
	"fmt"
	"lanvia/internal/vpn"
	"net/netip"
	"testing"
)

func TestIntranetWins(t *testing.T) {
	for _, scene := range []string{Personal, Away, Office} {
		for _, mode := range []string{"direct", "rule", "global"} {
			c := Config{Scene: scene, Mode: mode, Selected: "external", Domains: []string{"corp.test"}, Networks: []string{"10.42.0.0/16", "fd00:8::/32"},
				Learned: []vpn.Resource{{Host: "172.22.2.1~172.22.2.9", From: 22, To: 22, Protocol: "tcp"}},
				Local:   []Rule{{Kind: "DOMAIN", Value: "git.corp.test", Target: Direct}}}
			table, err := Compile(c, []Rule{{Kind: "MATCH", Target: "external", Source: "feed"}})
			if err != nil {
				t.Fatal(err)
			}
			for _, online := range []bool{true, false} {
				expected := Block
				if scene == Office {
					expected = Direct
				} else if scene == Away && online {
					expected = Enterprise
				}
				for _, host := range []string{"git.corp.test", "CORP.Test.", "git.corp.test。", "10.42.3.4", "::ffff:10.42.1.2", "fd00:8::1", "172.22.2.5"} {
					d := table.Match(Destination{Host: host, Port: 22}, online)
					if d.Target != expected || !d.Protected {
						t.Errorf("%s %s %s %t: %+v want %s", mode, scene, host, online, d, expected)
					}
				}
				if d := table.Match(Destination{Host: "192.168.1.19"}, online); d.Target != Direct {
					t.Fatal("printer intercepted")
				}
				if d := table.Match(Destination{Host: "notcorp.test"}, online); d.Protected {
					t.Fatal("suffix boundary")
				}
			}
		}
	}
}
func TestRuleOrder(t *testing.T) {
	table, e := Compile(Config{Scene: Personal, Mode: "rule", Local: []Rule{
		{ID: "a", Kind: "PROCESS-NAME", Value: "Git", Target: Block},
		{ID: "b", Kind: "DOMAIN-KEYWORD", Value: "books", Target: "node"},
		{ID: "c", Kind: "DOMAIN-KEYWORD", Value: "books", Target: Direct},
		{ID: "d", Kind: "DOMAIN", Value: "example.test", Target: Block, Disabled: true},
	}}, []Rule{{Kind: "MATCH", Target: "group", Source: "sub"}})
	if e != nil || len(table.shadow) != 1 || table.CoveredBy(4) != 3 {
		t.Fatal("coverage", e)
	}
	for _, x := range []struct{ host, process, want string }{
		{"books.test", "git", Block}, {"books.test", "curl", "node"}, {"example.test", "curl", "group"}, {"printer.local", "", Direct}, {"::1", "", Direct},
		{"00000001", "", Block}, {"host..test", "", Block},
	} {
		if d := table.Match(Destination{Host: x.host, Process: x.process}, false); d.Target != x.want {
			t.Errorf("%v %+v", x, d)
		}
	}
}
func BenchmarkLargeTable(b *testing.B) {
	rules := make([]Rule, 50000)
	for n := range rules {
		rules[n] = Rule{Kind: "DOMAIN-SUFFIX", Value: fmt.Sprintf("n%d.test", n), Target: Direct}
	}
	table, _ := Compile(Config{Scene: Follow, Mode: "rule"}, rules)
	for b.Loop() {
		table.Match(Destination{Host: "n49999.test"}, false)
	}
}

func TestDomesticPrecedence(t *testing.T) {
	c := Config{Scene: Away, Mode: "rule", Selected: "outside", Domains: []string{"private.example.cn"}, Local: []Rule{{ID: "specific", Kind: "DOMAIN", Value: "outside.example.cn", Target: Block}}}
	table, err := Compile(c, []Rule{{Kind: "MATCH", Target: "outside"}})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{"example.cn": Direct, "www.qq.com": Direct, "www.baidu.com": Direct, "1.1.8.9": Direct, "2400:3200::2": Direct, "www.example.org": "outside", "10.0.0.1": Direct, "private.example.cn": Block, "outside.example.cn": Block, "notqq.com": "outside"} {
		if got := table.Match(Destination{Host: host}, false); got.Target != want {
			t.Errorf("%s: %+v, want %s", host, got, want)
		}
	}
}
func TestImportedCatchAllKeepsItsOwnTarget(t *testing.T) {
	sub := []Rule{
		{ID: "cn", Kind: "DOMAIN-SUFFIX", Value: "example.cn", Target: "direct-group", Source: "feed"},
		{ID: "catch", Kind: "MATCH", Target: "subgroup", Source: "feed"},
	}
	table, err := Compile(Config{Scene: Follow, Mode: "rule", Selected: "chosen"}, sub)
	if err != nil {
		t.Fatal(err)
	}
	if d := table.Match(Destination{Host: "foreign.test", Port: 443}, false); d.Target != "subgroup" {
		t.Fatalf("overrode subscription MATCH: %s", d.Target)
	}
	if d := table.Match(Destination{Host: "www.example.cn", Port: 443}, false); d.Target != "direct-group" {
		t.Fatalf("specific imported rule overridden: %s", d.Target)
	}
	table2, _ := Compile(Config{Scene: Follow, Mode: "rule"}, sub)
	if d := table2.Match(Destination{Host: "foreign.test", Port: 443}, false); d.Target != "subgroup" {
		t.Fatalf("subscription MATCH changed without a default: %s", d.Target)
	}
	table3, _ := Compile(Config{Scene: Personal, Mode: "rule", Selected: "chosen", Local: []Rule{{ID: "l", Kind: "MATCH", Target: "localtarget"}}}, nil)
	if d := table3.Match(Destination{Host: "foreign.test", Port: 443}, false); d.Target != "localtarget" {
		t.Fatalf("local MATCH overridden: %s", d.Target)
	}
}

func TestIndexPreservesFirstHit(t *testing.T) {
	rules := []Rule{
		{Kind: "DOMAIN-KEYWORD", Value: "cache", Target: "keyword"},
		{Kind: "IP-CIDR", Value: "2001:db8::/32", Target: "ipv6"},
		{Kind: "DOMAIN-SUFFIX", Value: "example.test", Target: "suffix"},
		{Kind: "DOMAIN-SUFFIX", Value: "api.example.test", Target: "deeper"},
		{Kind: "IP", Value: "203.0.113.6", Target: "exact"},
		{Kind: "DOMAIN", Value: "app.example.test", Target: "app"},
		{Kind: "IP-CIDR", Value: "203.0.113.0/24", Target: "v4"},
		{Kind: "PROCESS-NAME", Value: "git", Target: "process"},
		{Kind: "IP-RANGE", Value: "203.0.111.2~203.0.111.10", Target: "range"},
		{Kind: "MATCH", Target: "last"},
	}
	table, err := Compile(Config{Scene: Away, Mode: "rule", Local: rules}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{"x.api.example.test": "suffix", "app.example.test": "suffix", "cache.api.example.test": "keyword", "tooexample.test": "last", "2001:db8::1": "ipv6", "203.0.113.6": "exact", "203.0.113.10": "v4", "203.0.111.6": "range", "203.0.111.11": "last"} {
		if got := table.Match(Destination{Host: host}, true); got.Target != want {
			t.Errorf("%s %+v, want %s", host, got, want)
		}
	}
	if got := table.Match(Destination{Host: "other.test", Process: "Git"}, false); got.Target != "process" {
		t.Fatal(got)
	}
}
func TestPriorGatewayDoesNotAuthorizeCurrentSession(t *testing.T) {
	r := vpn.Resource{Host: "old.example", Protocol: "tcp", From: 22, To: 22}
	table, e := Compile(Config{Scene: Away, Mode: "rule", Learned: []vpn.Resource{r}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	d := Destination{Host: "git.old.example", Port: 22}
	if got := table.MatchSession(d, true, map[vpn.Resource]bool{}); got.Target != Block || got.DNS != "blocked" {
		t.Fatal(got)
	}
	if got := table.MatchSession(d, true, map[vpn.Resource]bool{r: true}); got.Target != Enterprise || got.DNS != "enterprise" {
		t.Fatal(got)
	}
	d.Port = 80
	if got := table.MatchSession(d, true, map[vpn.Resource]bool{r: true}); got.Target != Block {
		t.Fatal("inactive port leaked")
	}
}

func TestManualBoundaryDoesNotGrantAnotherResource(t *testing.T) {
	for _, host := range []string{"build.corp.test", "10.23.1.2"} {
		r := vpn.Resource{Host: host, From: 22, To: 22, Protocol: "tcp"}
		table, err := Compile(Config{Mode: "global", Scene: Away, Selected: "node", Domains: []string{"corp.test"}, Networks: []string{"10.23.0.0/16"}, Learned: []vpn.Resource{r}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			port   uint16
			proto  string
			active bool
			want   string
		}{
			{22, "tcp", true, Enterprise}, {443, "tcp", true, Block}, {22, "udp", true, Block}, {22, "tcp", false, Block},
		} {
			d := Destination{Host: host, Port: tc.port, Network: tc.proto}
			if got := table.MatchSession(d, true, map[vpn.Resource]bool{r: tc.active}); got.Target != tc.want || !got.Protected {
				t.Errorf("%v %v got %s", host, tc, got.Target)
			}
		}
	}
}
func BenchmarkProtectedSuffix(b *testing.B) {
	c := Config{Mode: "rule", Scene: Follow}
	for i := 0; i < 30000; i++ {
		c.Learned = append(c.Learned, vpn.Resource{Host: fmt.Sprintf("internal%d.corp.test", i), Protocol: "all", To: 65535})
	}
	table, err := Compile(c, nil)
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		table.Match(Destination{Host: "public.test", Port: 443}, true)
	}
}

// The current product only overlays an authenticated VPN. A disconnected VPN
// must not imply DIRECT or REJECT. Existing local and provider rules decide.
func TestSessionOverlayDoesNotReplaceOrdinaryPolicy(t *testing.T) {
	resource := vpn.Resource{Host: "db.private.test", Protocol: "tcp", From: 5432, To: 5432}
	table, err := Compile(Config{Scene: "connection", Mode: "rule", Domains: []string{"corp.test"}, Networks: []string{"10.52.0.0/16"}, Learned: []vpn.Resource{resource},
		Local: []Rule{{ID: "block", Kind: "DOMAIN", Value: "blocked.corp.test", Target: Block}, {ID: "direct", Kind: "DOMAIN", Value: "local.corp.test", Target: Direct}},
	}, []Rule{
		{Source: "sub", ID: "private", Kind: "IP-CIDR", Value: "10.0.0.0/8", NoResolve: true, Target: Direct},
		{Source: "sub", ID: "printer", Kind: "IP-CIDR", Value: "192.168.0.0/16", NoResolve: true, Target: Direct},
		{Source: "sub", ID: "domestic", Kind: "DOMAIN-SUFFIX", Value: "baidu.com", Target: Direct},
		{Source: "sub", ID: "node", Kind: "MATCH", Target: "example-node"},
	})
	if err != nil {
		t.Fatal(err)
	}
	grants := map[vpn.Resource]bool{resource: true}
	for _, c := range []struct {
		host          string
		port          uint16
		without, with string
	}{
		{"example.org", 443, "example-node", "example-node"},
		{"corp.test", 443, "example-node", Enterprise}, {"local.corp.test", 443, Direct, Enterprise}, {"blocked.corp.test", 443, Block, Enterprise},
		{"db.private.test", 5432, "example-node", Enterprise}, {"db.private.test", 80, "example-node", Block},
		{"10.52.0.4", 443, Direct, Enterprise}, {"192.168.1.5", 443, Direct, Direct}, {"www.baidu.com", 443, Direct, Direct},
	} {
		d := Destination{Host: c.host, Port: c.port}
		off := table.MatchSession(d, false, nil)
		on := table.MatchSession(d, true, grants)
		if off.Target != c.without || on.Target != c.with || off.Protected {
			t.Errorf("%s off=%+v on=%+v", c.host, off, on)
		}
	}
	if d := table.MatchSession(Destination{Host: resource.Host, Port: 5432}, true, map[vpn.Resource]bool{}); d.Target != "example-node" {
		t.Fatal("another gateway's stale resource remained active")
	}
}

func TestProviderOrderAndNoResolve(t *testing.T) {
	// Use a non-LAN address so this exercises provider rules, not local policy.
	rules := []Rule{
		{Kind: "IP-CIDR", Value: "198.51.100.0/24", Target: "first", NoResolve: true},
		{Kind: "DOMAIN", Value: "news.example.cn", Target: "node"},
		{Kind: "GEOIP", Value: "CN", Target: "china"},
		{Kind: "IP-CIDR", Value: "198.51.100.0/24", Target: "last", NoResolve: true},
		{Kind: "MATCH", Target: "rest"},
	}
	p, err := Compile(Config{Mode: "rule", Scene: Follow}, rules)
	if err != nil {
		t.Fatal(err)
	}
	if d := p.Match(Destination{Host: "news.example.cn"}, false); d.Target != "node" || d.NeedsIP {
		t.Fatal("domain exception shadowed", d)
	}
	if d := p.Match(Destination{Host: "plain.example.org"}, false); !d.NeedsIP {
		t.Fatal("GEOIP ignored", d)
	}
	if d := p.Match(Destination{Host: "198.51.100.2"}, false); d.Target != "first" {
		t.Fatal("numeric prescan", d)
	}
	for host, want := range map[string]string{"10.0.0.2": Direct, "198.51.100.2": "last", "1.1.8.9": "china", "203.0.113.44": "rest"} {
		if d := p.Match(Destination{Host: "plain.example.org", IP: netip.MustParseAddr(host), Resolved: true}, false); d.NeedsIP || d.Target != want {
			t.Error(host, want, d)
		}
	}
}

// Fallback must follow the exact order used by the installed matcher, including
// the synthetic LAN slot and disabled or shadowed rules.
func TestFallbackMatchesInstalledRules(t *testing.T) {
	for _, scene := range []string{Follow, Personal} {
		for _, mode := range []string{"rule", "global", "direct"} {
			for _, target := range []string{"", Direct, Block, "final", Selected, Enterprise} {
				for _, local := range []bool{false, true} {
					c := Config{Scene: scene, Mode: mode, Selected: "saved", Domains: []string{"office.test"}, Local: []Rule{{Kind: "DOMAIN", Value: "first.test", Target: Direct}, {Kind: "MATCH", Target: Block, Disabled: true}}}
					sub := []Rule{{Kind: "DOMAIN", Value: "second.test", Target: "named"}}
					if target != "" {
						rule := Rule{Kind: "MATCH", Source: "feed", Target: target}
						if local {
							c.Local = append(c.Local, rule)
						} else {
							sub = append(sub, rule)
						}
						sub = append(sub, Rule{Kind: "MATCH", Source: "feed", Target: "shadowed"})
					}
					table, err := Compile(c, sub)
					if err != nil {
						t.Fatal(err)
					}
					for _, online := range []bool{false, true} {
						want := table.Match(Destination{Host: "other.test", Port: 443}, online)
						if got := table.Fallback(online); got != want {
							t.Fatal(scene, mode, local, target, online, got, want)
						}
					}
				}
			}
		}
	}
}
func TestSelectionIsOfferedOnlyWhenReferenced(t *testing.T) {
	for _, tc := range []struct {
		mode  string
		rules []Rule
		sub   bool
		show  bool
	}{
		{"rule", nil, true, false},
		{"rule", nil, false, true},
		{"rule", []Rule{{Kind: "MATCH", Target: Direct}, {Kind: "DOMAIN", Value: "late.test", Target: Selected}}, true, false},
		{"rule", []Rule{{Kind: "DOMAIN", Value: "first.test", Target: Selected}}, true, true},
		{"rule", []Rule{{Kind: "DOMAIN", Value: "first.test", Target: Selected, Disabled: true}}, true, false},
		{"rule", []Rule{{Kind: "MATCH", Target: Selected}}, true, true},
		{"global", nil, true, true},
		{"direct", nil, false, false},
	} {
		var sub []Rule
		if tc.sub {
			sub = []Rule{{Kind: "MATCH", Target: "final", Source: "feed"}}
		}
		table, err := Compile(Config{Scene: Follow, Mode: tc.mode, Local: tc.rules}, sub)
		if err != nil || table.UsesSelection() != tc.show {
			t.Fatal(tc, err)
		}
	}
}

func TestExtendedRuleKindsAndFakeIPBypass(t *testing.T) {
	cfg := Config{
		Scene: Follow,
		Mode:  "rule",
		LAN: &LANConfig{
			Enabled: true,
			Target:  Direct,
			Bypass:  []string{"*.lan", "ntp.corp.test"},
		},
		Local: []Rule{
			{ID: "p1", Kind: "DST-PORT", Value: "22", Target: Direct},
			{ID: "p2", Kind: "DST-PORT", Value: "8000-8080", Target: "proxy"},
			{ID: "n1", Kind: "NETWORK", Value: "udp", Target: Block},
			{ID: "pp", Kind: "PROCESS-PATH", Value: "/Applications/Xcode.app/Contents/MacOS/xcodebuild", Target: Direct},
		},
	}
	table, err := Compile(cfg, []Rule{{ID: "m", Kind: "MATCH", Target: "fallback"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := table.Match(Destination{Host: "git.example.org", Port: 22}, false); got.Target != Direct {
		t.Fatalf("DST-PORT single failed: %+v", got)
	}
	if got := table.Match(Destination{Host: "api.example.org", Port: 8042}, false); got.Target != "proxy" {
		t.Fatalf("DST-PORT range failed: %+v", got)
	}
	if got := table.Match(Destination{Host: "dns.example.org", Port: 443, Network: "udp"}, false); got.Target != Block {
		t.Fatalf("NETWORK udp failed: %+v", got)
	}
	// PROCESS-PATH 仅匹配完整路径，绝不能因为进程名相同而误匹配其他目录下的同名进程或无路径进程。
	if got := table.Match(Destination{Host: "dl.example.org", Port: 443, Process: "xcodebuild"}, false); got.Target == Direct {
		t.Fatalf("PROCESS-PATH must not match bare process name: %+v", got)
	}
	if got := table.Match(Destination{Host: "dl.example.org", Port: 443, Process: "xcodebuild", ProcessPath: "/tmp/xcodebuild"}, false); got.Target == Direct {
		t.Fatalf("PROCESS-PATH must not match different directory with same process name: %+v", got)
	}
	if got := table.Match(Destination{Host: "dl.example.org", Port: 443, Process: "xcodebuild", ProcessPath: "/Applications/Xcode.app/Contents/MacOS/xcodebuild"}, false); got.Target != Direct {
		t.Fatalf("PROCESS-PATH exact path failed: %+v", got)
	}
	if !table.BypassFakeIP("printer.lan") || !table.BypassFakeIP("ntp.corp.test") || !table.BypassFakeIP("captive.apple.com") || table.BypassFakeIP("github.com") {
		t.Fatal("Fake-IP bypass check failed")
	}
}

// 回归验证 P2-02：不同目录同名进程、同进程同时存在 PROCESS-NAME 与 PROCESS-PATH 规则（含不同优先级）、
// 仅有进程名、仅有完整进程路径（自动派生进程名）、以及无进程信息时，实际转发与规则诊断保持完全一致。
func TestProcessNameAndPathRuleConsistency(t *testing.T) {
	// 场景 A：PROCESS-NAME 优先级高于 PROCESS-PATH
	tableNameFirst, err := Compile(Config{
		Scene: Follow,
		Mode:  "rule",
		Local: []Rule{
			{ID: "r1", Kind: "PROCESS-NAME", Value: "xcodebuild", Target: "by-name"},
			{ID: "r2", Kind: "PROCESS-PATH", Value: "/Applications/Xcode.app/Contents/MacOS/xcodebuild", Target: "by-path"},
		},
	}, []Rule{{ID: "m", Kind: "MATCH", Target: "fallback"}})
	if err != nil {
		t.Fatal(err)
	}
	// 仅传入 ProcessPath（如规则测试窗直接输入完整路径）必须派生 Process="xcodebuild" 并命中优先级更高的 PROCESS-NAME！
	if got := tableNameFirst.Match(Destination{Host: "api.example.org", Port: 443, ProcessPath: "/Applications/Xcode.app/Contents/MacOS/xcodebuild"}, false); got.Target != "by-name" {
		t.Fatalf("仅传 ProcessPath 时未命中高优先级 PROCESS-NAME: %+v", got)
	}
	// 同时传 Process 与 ProcessPath 与仅传 ProcessPath 结果必须完全一致。
	if got := tableNameFirst.Match(Destination{Host: "api.example.org", Port: 443, Process: "xcodebuild", ProcessPath: "/Applications/Xcode.app/Contents/MacOS/xcodebuild"}, false); got.Target != "by-name" {
		t.Fatalf("同时传 Process 与 ProcessPath 结果不一致: %+v", got)
	}
	// 仅把完整路径写在 Process 字段（历史/CLI 输入）同样派生两者。
	if got := tableNameFirst.Match(Destination{Host: "api.example.org", Port: 443, Process: "/Applications/Xcode.app/Contents/MacOS/xcodebuild/"}, false); got.Target != "by-name" {
		t.Fatalf("Process 含完整路径时结果不一致: %+v", got)
	}

	// 场景 B：PROCESS-PATH 优先级高于 PROCESS-NAME
	tablePathFirst, err := Compile(Config{
		Scene: Follow,
		Mode:  "rule",
		Local: []Rule{
			{ID: "r1", Kind: "PROCESS-PATH", Value: "/Applications/Xcode.app/Contents/MacOS/xcodebuild", Target: "by-path"},
			{ID: "r2", Kind: "PROCESS-NAME", Value: "xcodebuild", Target: "by-name"},
		},
	}, []Rule{{ID: "m", Kind: "MATCH", Target: "fallback"}})
	if err != nil {
		t.Fatal(err)
	}
	// 精确路径命中 PROCESS-PATH
	if got := tablePathFirst.Match(Destination{Host: "api.example.org", Port: 443, ProcessPath: "/Applications/Xcode.app/Contents/MacOS/xcodebuild"}, false); got.Target != "by-path" {
		t.Fatalf("仅传精确 ProcessPath 应命中高优先级 PROCESS-PATH: %+v", got)
	}
	// 其他目录同名进程不命中 PROCESS-PATH，但应回落命中 PROCESS-NAME
	if got := tablePathFirst.Match(Destination{Host: "api.example.org", Port: 443, ProcessPath: "/tmp/xcodebuild"}, false); got.Target != "by-name" {
		t.Fatalf("不同目录同名进程仅传 ProcessPath 应命中 PROCESS-NAME: %+v", got)
	}
	// 仅有进程名时跳过 PROCESS-PATH，命中 PROCESS-NAME
	if got := tablePathFirst.Match(Destination{Host: "api.example.org", Port: 443, Process: "xcodebuild"}, false); got.Target != "by-name" {
		t.Fatalf("仅有进程名时应命中 PROCESS-NAME: %+v", got)
	}
	// 无法获取进程信息时落入 MATCH
	if got := tablePathFirst.Match(Destination{Host: "api.example.org", Port: 443}, false); got.Target != "fallback" {
		t.Fatalf("无进程信息时应命中 fallback: %+v", got)
	}
}
