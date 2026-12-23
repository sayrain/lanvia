package catalog_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"lanvia/internal/catalog"
	"lanvia/internal/store"
)

func reloadFeed(t *testing.T, f catalog.Feed) catalog.Feed {
	t.Helper()
	doc := store.Default()
	doc.Feeds = []catalog.Feed{f}
	data, err := doc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	return got.Feeds[0]
}

func TestSubscriptionIssueDetails(t *testing.T) {
	var source strings.Builder
	source.WriteString("mode: rule\nsecret: controller-secret\nprivate-option-one: 1\nprivate-option-two: 2\nproxies:\n")
	for i := range 18 {
		fmt.Fprintf(&source, "  - {name: N%d, type: trojan, server: private.example, port: 443, password: node-secret, skip-cert-verify: true}\n", i)
	}
	source.WriteString("proxy-groups: [{name: G, type: url-test, proxies: [N0], url: 'https://private.example/probe-key', interval: 12345}]\nrules: ['UNKNOWN,private.example,G']\n")
	f := catalog.Feed{ID: "demo", Name: "demo", Enabled: true, Text: source.String()}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	before := slices.Clone(f.Issues)
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	f = reloadFeed(t, f)
	if f.Skipped != 7 || f.Parsed.Skipped != 7 || !slices.Equal(before, f.Issues) || !slices.Equal(before, f.Parsed.Issues) {
		t.Fatalf("lost preview details after validation or reload: %d, %v", f.Skipped, f.Issues)
	}
	encoded, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"18 个节点", "已应用订阅 mode", "已忽略 secret", "2 项", "策略组设置 url", "策略组设置 interval", "跳过第 1 条规则"} {
		if !strings.Contains(strings.Join(f.Issues, "\n"), label) {
			t.Errorf("missing issue %q in %v", label, f.Issues)
		}
	}
	for _, private := range []string{"private-option", "private.example", "controller-secret", "node-secret", "probe-key", "12345"} {
		if strings.Contains(string(encoded), private) {
			t.Error("issue details disclosed a raw value")
		}
	}
	f.Text = "proxies: [{name: X, type: socks5, server: edge.example, port: 443}]"
	if err := f.Validate(); err != nil || f.Skipped != 0 || len(f.Issues) != 0 {
		t.Fatal("previous issues survived replacement of the source")
	}
}

func TestSubscriptionIssueHistory(t *testing.T) {
	// Sealing a cyclic group replaces its members with a self-reference. Parsing
	// this placeholder again must not add two rejected member warnings.
	source := "proxies: [{name: X, type: socks5, server: edge.example, port: 443}]\nproxy-groups: [{name: A, type: select, proxies: [B]}, {name: B, type: select, proxies: [A]}]"
	f := catalog.Feed{ID: "demo", Name: "demo", Text: source}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	original := slices.Clone(f.Issues)
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	if f.Skipped != 2 || !slices.Equal(original, f.Issues) {
		t.Errorf("revalidated placeholders changed counts: %d, %v", f.Skipped, f.Issues)
	}
	f.Issues, f.Skipped = original, 2
	restored := reloadFeed(t, f)
	if restored.Skipped != 2 || !slices.Equal(original, restored.Issues) {
		t.Errorf("stored issue details changed: %d, %v", restored.Skipped, restored.Issues)
	}
	f.Issues, f.Skipped = nil, 25
	legacy := reloadFeed(t, f)
	if legacy.Skipped != 25 || len(legacy.Issues) != 1 || !strings.Contains(legacy.Issues[0], "25") || !slices.Equal(legacy.Parsed.Issues, legacy.Issues) {
		t.Errorf("empty legacy detail: %d, %v", legacy.Skipped, legacy.Issues)
	}
	f.Issues = []string{"已忽略 mode", "规则 1 无法使用"}
	legacy = reloadFeed(t, f)
	if legacy.Skipped != 25 || len(legacy.Issues) < 2 || !slices.Equal(legacy.Issues[:2], f.Issues) {
		t.Error("legacy warning text lost")
	}
	for _, text := range []string{" ", "已忽略 https://private.example/secret", "规则 1 无法使用\nprivate-value"} {
		f.Issues = []string{text}
		legacy = reloadFeed(t, f)
		if legacy.Skipped != 25 || len(legacy.Issues) != 1 || !strings.Contains(legacy.Issues[0], "25") || strings.Contains(legacy.Issues[0], "private") {
			t.Fatal("invalid stored issue exposed or discarded the count")
		}
	}
}

func TestUDPEncodingCompatibility(t *testing.T) {
	for _, tc := range []struct {
		option string
		warn   bool
	}{
		{"xudp: true", true},
		{"packet-encoding: xudp", true},
		{"xudp: true, packet-encoding: xudp", true},
		{"packet-encoding: packetaddr", true},
		{"packet-encoding: private-option", true},
		{"xudp: false, packet-encoding: ''", false},
		{"packet-encoding: null", false},
		{"packet-encoding: none", false},
	} {
		t.Run(tc.option, func(t *testing.T) {
			raw := "proxies:\n" +
				"  - {name: A, type: vless, server: edge.example, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: grpc, tls: true, udp: true, " + tc.option + "}\n" +
				"  - {name: B, type: vmess, server: edge.example, port: 443, uuid: 11111111-2222-3333-4444-555555555555, udp: true, " + tc.option + "}\n"
			f := catalog.Feed{ID: "demo", Name: "demo", Enabled: true, URL: "https://feed.example/test", Text: raw}
			if err := f.Validate(); err != nil {
				t.Fatal(err)
			}
			check := func(f catalog.Feed) {
				t.Helper()
				if len(f.Parsed.Nodes) != 2 || !f.Parsed.Nodes[0].GRPC {
					t.Fatal("lost compatible TCP nodes")
				}
				for _, n := range f.Parsed.Nodes {
					if n.UDP == tc.warn {
						t.Fatalf("unexpected UDP capability on %s: %v", n.Kind, n.UDP)
					}
				}
				if tc.warn {
					if f.Parsed.IgnoredCount() != 2 || len(f.Issues) != 2 || !strings.Contains(f.Issues[0], "UDP 封装") || strings.Contains(strings.Join(f.Issues, " "), "private-option") {
						t.Fatalf("expected a fixed warning per affected node: %v", f.Issues)
					}
					if strings.Contains(tc.option, "xudp") && !strings.Contains(f.Issues[0], "XUDP") {
						t.Fatalf("missing XUDP warning: %v", f.Issues)
					}
				} else if f.Skipped != 0 || len(f.Issues) != 0 {
					t.Fatalf("unexpected warning for default encoding: %v", f.Issues)
				}
			}
			check(f)
			check(reloadFeed(t, f))
		})
	}
}

func TestSubscriptionIssueLimit(t *testing.T) {
	source := "proxies: [{name: T, type: trojan, server: edge.example, port: 443, password: mock, skip-cert-verify: true}]\nrules:\n" + strings.Repeat("  - 'UNKNOWN,private.example,DIRECT'\n", 100)
	f := catalog.Feed{ID: "demo", Name: "demo", Text: source}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	f = reloadFeed(t, f)
	if f.Skipped != 100 || len(f.Issues) != 36 || !strings.HasPrefix(f.Issues[0], "已按订阅设置跳过") || !strings.Contains(f.Issues[35], "66 项") {
		t.Fatalf("wrong issue summary: %d, %v", f.Skipped, f.Issues)
	}
}
