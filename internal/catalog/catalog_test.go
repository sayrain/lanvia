package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

const valid = `
mixed-port: 8888
script: {code: "untrusted"}
external-controller: "0.0.0.0:8080"
proxy-providers: {alien: {path: /tmp/other}}
proxies:
 - {name: A, type: trojan, server: service.example, port: 443, password: mock-hidden}
 - {name: B, type: socks5, server: service.example, port: 1080}
 - {name: Unsupported, type: ss, server: service.example, port: 80, cipher: rc4-md5}
 - {name: C, type: http, server: service.example, port: 443, tls: true, skip-cert-verify: true}
 - {name: Local, type: http, server: 127.0.0.1, port: 1234}
proxy-groups:
 - {name: Auto, type: url-test, proxies: [A, B], url: "http://ignored.invalid"}
 - {name: Pick, type: select, proxies: [Auto, B]}
 - {name: Chain, type: fallback, proxies: [A, B]}
 - {name: Loop, type: select, proxies: [Loop]}
rules:
 - DOMAIN-SUFFIX,example.test,Pick
 - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
 - MATCH,Chain
`

func TestSanitizedImport(t *testing.T) {
	v, err := Parse("a", valid, true)
	if err != nil || len(v.Nodes) != 3 || len(v.Groups) != 4 || len(v.Rules) != 3 || v.Skipped < 7 {
		t.Fatalf("bad preview: %+v, %v", v, err)
	}
	raw, _ := json.Marshal(v)
	for _, s := range []string{"mock-hidden", "untrusted", "ignored.invalid", "service.example", "/tmp/other"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("private preview leak %s", s)
		}
	}
	index := Index{Nodes: map[string]Node{}, Groups: map[string]Group{}, Choices: map[string]string{}, Health: map[string]Health{}}
	for _, n := range v.Nodes {
		index.Nodes[n.ID] = n
	}
	for _, g := range v.Groups {
		index.Groups[g.ID] = g
	}
	index.Health[v.Nodes[0].ID] = Health{Latency: 84}
	index.Health[v.Nodes[1].ID] = Health{Latency: 12}
	if list := index.Candidates(v.Rules[0].Target); len(list) != 2 || list[0] != v.Nodes[1].ID {
		t.Fatal("selection", list)
	}
	if list := index.Candidates(v.Rules[2].Target); len(list) != 2 || list[0] != v.Nodes[0].ID {
		t.Fatal("failover", list)
	}
	if list := index.Candidates(v.Groups[3].ID); len(list) != 0 {
		t.Fatal("cycle", list)
	}
	for _, bad := range []string{"x: &x [*x]", "a: 1\na: 2", valid + "\n---\n" + valid, "!!bad {proxies: []}", strings.Repeat("x", MaxBytes+1)} {
		if _, err := Parse("source", bad, true); err == nil {
			t.Fatal("unsafe input")
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestFetchBoundaries(t *testing.T) {
	for _, raw := range []string{"http://example.test", "https://localhost", "https://[::1]", "https://[::ffff:127.0.0.1]", "https://100.64.1.2", "https://user:pass@host.test", "https://metadata.local.", "https://10.1.1.1", "file:///example"} {
		if _, e := sourceURL(raw); e != Unsafe {
			t.Error("accepted", raw)
		}
	}
	u, _ := url.Parse("https://provider.example/secret?key=test")
	requests := 0
	tr := roundTrip(func(r *http.Request) (*http.Response, error) {
		requests++
		headers := http.Header{"Location": {"https://other.example/secret"}, "Subscription-Userinfo": {"upload=3; download=4; total=80; expire=1893456000; balance=2.5; reset=1820000000"}}
		code := 302
		if requests == 2 {
			code = 200
		}
		if requests == 3 {
			return nil, errors.New(u.String())
		}
		return &http.Response{StatusCode: code, Header: headers, Body: io.NopCloser(strings.NewReader(valid)), Request: r}, nil
	})
	if _, _, err := fetch(t.Context(), u, tr); err != FeedRedirect || requests != 1 {
		t.Fatal("redirect followed")
	}
	body, us, err := fetch(t.Context(), u, tr)
	if err != nil || body != valid || *us.Total != 80 || *us.Upload != 3 || *us.Download != 4 || *us.Balance != 2.5 || *us.Reset != 1820000000 || *us.Expires != 1893456000 {
		t.Fatal("provider info")
	}
	if _, _, err := fetch(t.Context(), u, tr); err != FetchFailed {
		t.Fatal("fetch error leak")
	}
	f := Feed{ID: "a", Name: "demo", URL: u.String(), Interval: 2, Enabled: true, Text: body}
	if f.Validate() != nil {
		t.Fatal("feed invalid")
	}
	now := time.Now()
	f.Record("ok", now)
	if f.Next != now.Add(2*time.Hour).Unix() {
		t.Fatal("bad schedule")
	}
	for range 40 {
		f.Record("failed", now)
	}
	out, _ := json.Marshal(f)
	if strings.Contains(string(out), "secret") || len(f.History) != 20 {
		t.Fatal("history")
	}
}
func TestRemoteRejectsRebinding(t *testing.T) {
	n := Network{Lookup: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	},
		Dial: func(context.Context, string, string) (net.Conn, error) { t.Fatal("private dial"); return nil, nil }}
	if _, e := n.External(t.Context(), "tcp", "feed.example:443"); e != Unsafe {
		t.Fatal("no protection")
	}
}

func TestStrictCredentialAndGroupOptions(t *testing.T) {
	for _, option := range []string{
		"type: https, username: 'a:b', password: bogus",
		"type: https, password: bogus",
		"type: https, tls: false",
		"type: socks5, tls: true, username: 'a:b'",
		"type: trojan, password: bogus, tls: false",
		"type: http, tls: true, username: user, password: bogus, sni: a.example, servername: b.example",
	} {
		if _, err := Parse("id", "proxies: [{name: A, port: 443,server: node.example, "+option+"}]", true); err == nil {
			t.Error("accepted inconsistent authentication fields", option)
		}
	}
	sample := "proxies: [{name: A, port: 443, server: node.example, type: http}]\nproxy-groups:\n - {name: G, type: unsupported, proxies: [DIRECT]}\n - {name: G, type: select, proxies: [A]}\n"
	v, err := Parse("id", sample, true)
	if err != nil || len(v.Groups) != 1 || len(v.Groups[0].Members) != 1 || v.Groups[0].Members[0] != v.Nodes[0].ID {
		t.Fatal("invalid earlier group supplied members for later group")
	}
}

func TestTolerantClashNodeMetadataAndALPN(t *testing.T) {
	sample := `
proxies:
  - name: Edge-Trojan
    type: trojan
    server: edge.example
    port: 443
    password: secret
    sni: cdn.example
    tfo: true
    mptcp: false
    client-fingerprint: chrome
    udp: true
    udp-over-tcp: false
    ip-version: dual
    alpn: [h2, http/1.1]
    smux: {enabled: false}
  - name: Smux-Enabled
    type: trojan
    server: edge.example
    port: 443
    password: secret
    smux: {enabled: true}
rules:
  - DST-PORT,22,DIRECT
  - NETWORK,udp,REJECT
  - PROCESS-PATH,/usr/bin/ssh,DIRECT
  - MATCH,Edge-Trojan
`
	f := Feed{ID: "meta", Name: "Meta", Enabled: true, Text: sample}
	if err := f.Validate(); err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	if len(f.Parsed.Nodes) != 1 || f.Parsed.Nodes[0].ALPN != "h2,http/1.1" {
		t.Fatalf("unexpected parsed nodes: %+v", f.Parsed.Nodes)
	}
	if len(f.Parsed.Rules) != 4 {
		t.Fatalf("expected 4 parsed rules, got %d", len(f.Parsed.Rules))
	}
	sealed, err := f.SealedSource()
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := Parse("meta", sealed, false)
	if err != nil || len(reopened.Nodes) != 1 || reopened.Nodes[0].ALPN != "h2,http/1.1" {
		t.Fatalf("ALPN lost across SealedSource roundtrip: %+v %v", reopened.Nodes, err)
	}
}
