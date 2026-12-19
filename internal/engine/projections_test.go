package engine

import (
	"testing"

	"lanvia/internal/policy"
)

func TestPreviewUsesRealRulesAndSelectedNode(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	apply := func(c command) any {
		t.Helper()
		value, err := e.handle(c)
		if err != nil {
			t.Fatal(c.Op, err)
		}
		return value
	}
	assertPath := func(i int, label, address, exit string) {
		t.Helper()
		rows := e.projections()
		if len(rows) <= i {
			t.Fatalf("missing %s", label)
		}
		row := rows[i]
		d := row["destination"].(policy.Destination)
		host := d.Host
		if host == "" {
			host = d.IP.String()
		}
		got := row["candidates"].([]string)
		if row["example"] != label || host != address || len(got) == 0 || got[0] != exit || d.Port != 443 || d.Network != "tcp" {
			t.Fatalf("%s wrong path: %#v", label, row)
		}
	}
	const international = "www.google.com"
	assertPath(0, "international", international, policy.Direct)
	const sample = `proxies:
  - {name: first, type: socks5, server: 127.0.0.1, port: 1}
  - {name: second, type: socks5, server: 127.0.0.1, port: 2}
proxy-groups:
  - {name: Choose, type: select, proxies: [first, second, DIRECT]}
rules:
  - DOMAIN-SUFFIX,google.com,Choose
  - DOMAIN-SUFFIX,corp.test,Choose
  - DOMAIN-SUFFIX,baidu.com,REJECT
  - IP-CIDR,192.168.0.0/24,first,no-resolve
  - MATCH,DIRECT`
	token := apply(command{Op: "previewFile", Name: "fixture", Text: sample}).(event)["token"].(string)
	apply(command{Op: "applyPreview", ID: token})
	parsed := e.doc.Feeds[0].Parsed
	a, b := parsed.Nodes[0].ID, parsed.Nodes[1].ID
	assertPath(0, "international", international, a)
	assertPath(1, "domestic", "www.baidu.com", policy.Block)
	// A provider IP rule cannot change a device on the current LAN.
	assertPath(2, "lan", "192.168.0.1", policy.Direct)
	apply(command{Op: "localRules", Rules: []policy.Rule{{ID: "pinned", Kind: "IP", Value: "192.168.0.1", Target: a, NoResolve: true}}})
	assertPath(2, "lan", "192.168.0.1", a)
	apply(command{Op: "choose", ID: parsed.Groups[0].ID, Selected: b})
	apply(command{Op: "company", Domains: []string{"corp.test"}})
	assertPath(0, "international", international, b)
	assertPath(3, "company", "corp.test", b)
	apply(command{Op: "choose", ID: parsed.Groups[0].ID, Selected: policy.Direct})
	assertPath(0, "international", international, policy.Direct)
	apply(command{Op: "company", Networks: []string{"10.0.0.0/16"}})
	assertPath(3, "company", "10.0.0.1", policy.Direct)
	apply(command{Op: "mode", Mode: "direct"})
	assertPath(1, "domestic", "www.baidu.com", policy.Direct)
	assertPath(2, "lan", "192.168.0.1", policy.Direct)
}
