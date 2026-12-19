package catalog

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTrojanCertificateWarningAndSealedSource(t *testing.T) {
	const row = "  - {name: T%d, type: trojan, server: edge.example, port: 443, password: mock, sni: tls.example, skip-cert-verify: %t}\n"
	var source strings.Builder
	source.WriteString("proxies:\n")
	source.WriteString(strings.Repeat("  - {type: unsupported}\n", 40))
	for i := range 18 {
		fmt.Fprintf(&source, row, i, true)
	}
	fmt.Fprintf(&source, row, 0, true) // Duplicate name, not a retained override.
	fmt.Fprintf(&source, row, 18, false)
	f := Feed{ID: "demo", Name: "demo", URL: "https://provider.example/feed", Text: source.String()}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	const skipped = 40 + 1
	if f.Nodes != 19 || f.Skipped != skipped || len(f.Issues) != 36 {
		t.Fatalf("nodes=%d skipped=%d issues=%d", f.Nodes, f.Skipped, len(f.Issues))
	}
	warning := f.Issues[0]
	if !strings.HasPrefix(warning, "已按订阅设置跳过") || !strings.Contains(warning, "18 个节点") ||
		!strings.Contains(warning, "无法防止中间人攻击") || strings.Count(strings.Join(f.Issues, "\n"), "已按订阅设置跳过") != 1 {
		t.Fatal("missing or duplicated certificate warning")
	}
	for i, n := range f.Parsed.Nodes {
		if !n.TLS || n.SNI != "tls.example" || n.Insecure != (i < 18) {
			t.Fatal("TLS, SNI or verification opt-out lost")
		}
	}
	sealed, err := f.SealedSource()
	if err != nil || sealed != f.Text || strings.Count(sealed, `"skip-cert-verify":true`) != 18 {
		t.Fatal("verification opt-out not preserved in sanitized source")
	}
	reopened, err := Parse(f.ID, sealed, true)
	if err != nil || reopened.Skipped != 0 || len(reopened.Issues) != 1 || reopened.Issues[0] != warning || !slices.Equal(reopened.Nodes, f.Parsed.Nodes) {
		t.Fatal("sanitized nodes changed on reimport")
	}
	if err := f.Validate(); err != nil || f.Skipped != skipped || f.Parsed.Skipped != skipped ||
		len(f.Issues) != 36 || f.Issues[0] != warning {
		t.Fatal("preview warning or count changed when applying the feed")
	}
}

func TestTrojanCertificateOverrideRemainsNarrow(t *testing.T) {
	for _, fields := range []string{
		"type: trojan, password: mock, skip-cert-verify: yes",
		"type: trojan, password: mock, skip-cert-verify: true, tls: false",
		"type: trojan, password: mock, skip-cert-verify: true, sni: a.example, servername: b.example",
		"type: trojan, password: mock, skip-cert-verify: true, unknown: true",
		"type: trojan, skip-cert-verify: true",
		"type: socks5, skip-cert-verify: true",
		"type: ss, cipher: aes-128-gcm, password: mock, skip-cert-verify: true",
		"type: vmess, uuid: " + labUUID + ", skip-cert-verify: true",
	} {
		source := "proxies: [{name: T, server: edge.example, port: 443, " + fields + "}]"
		p, err := Parse("demo", source, true)
		if err != Empty || p.Skipped != 1 || strings.Contains(strings.Join(p.Issues, "\n"), "已按订阅设置跳过") {
			t.Errorf("unexpected import result for %s", fields)
		}
	}
}

func TestInsecureOptOutAppliesToEveryTLSKind(t *testing.T) {
	for _, fields := range []string{
		"type: trojan, password: mock",
		"type: https",
		"type: socks5, tls: true",
		"type: vless, tls: true, uuid: " + labUUID,
		"type: vmess, tls: true, uuid: " + labUUID,
	} {
		source := "proxies: [{name: T, server: edge.example, port: 443, skip-cert-verify: true, " + fields + "}]"
		p, err := Parse("demo", source, true)
		if err != nil || len(p.Nodes) != 1 || !p.Nodes[0].TLS || !p.Nodes[0].Insecure {
			t.Errorf("opt-out not retained for %s: %v", fields, err)
		}
	}
}

func TestTrojanInsecureOverrideSkipsVerification(t *testing.T) {
	sni := make(chan string, 2)
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		sni <- hello.ServerName
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port
	source := fmt.Sprintf("proxies: [{name: T, type: trojan, server: 127.0.0.1, port: %d, password: mock, servername: tls.example, skip-cert-verify: true}, {name: V, type: trojan, server: 127.0.0.1, port: %d, password: mock, servername: tls.example}]", port, port)
	p, err := Parse("demo", source, false)
	if err != nil || p.Skipped != 0 || len(p.Issues) != 1 {
		t.Fatal("Trojan nodes were not retained with a warning")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if h := p.Nodes[0].Probe(ctx, Network{}, false); h.Error != "" || h.Latency < 1 {
		t.Fatalf("insecure node did not connect: %+v", h)
	}
	if h := p.Nodes[1].Probe(ctx, Network{}, false); h.Error != "probe_certificate" || h.Latency != 0 {
		t.Fatalf("untrusted TLS certificate not reported for verifying node: %+v", h)
	}
	for range 2 {
		select {
		case host := <-sni:
			if host != "tls.example" {
				t.Fatal("incorrect TLS server name")
			}
		default:
			t.Fatal("connection failed before TLS negotiation")
		}
	}
}
