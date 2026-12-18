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
	const skipped = 40 + 18 + 1
	if f.Nodes != 19 || f.Skipped != skipped || len(f.Issues) != 36 {
		t.Fatalf("nodes=%d skipped=%d issues=%d", f.Nodes, f.Skipped, len(f.Issues))
	}
	warning := f.Issues[0]
	if !strings.HasPrefix(warning, "已保留证书验证") || !strings.Contains(warning, "18 个 Trojan") ||
		!strings.Contains(warning, "证书无效时将拒绝连接") || strings.Count(strings.Join(f.Issues, "\n"), "已保留证书验证") != 1 {
		t.Fatal("missing or duplicated certificate warning")
	}
	for _, n := range f.Parsed.Nodes {
		if !n.TLS || n.SNI != "tls.example" {
			t.Fatal("TLS or SNI lost")
		}
	}
	sealed, err := f.SealedSource()
	if err != nil || sealed != f.Text || strings.Contains(sealed, "skip-cert-verify") {
		t.Fatal("certificate override retained in sanitized source")
	}
	reopened, err := Parse(f.ID, sealed, true)
	if err != nil || reopened.Skipped != 0 || len(reopened.Issues) != 0 || !slices.Equal(reopened.Nodes, f.Parsed.Nodes) {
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
		"type: https, skip-cert-verify: true",
		"type: socks5, tls: true, skip-cert-verify: true",
		"type: vless, tls: true, uuid: " + labUUID + ", skip-cert-verify: true",
	} {
		source := "proxies: [{name: T, server: edge.example, port: 443, " + fields + "}]"
		p, err := Parse("demo", source, true)
		if err != Empty || p.Skipped != 1 || strings.Contains(strings.Join(p.Issues, "\n"), "已保留证书验证") {
			t.Errorf("unexpected import result for %s", fields)
		}
	}
}

func TestTrojanIgnoredOverrideStillVerifiesTLS(t *testing.T) {
	sni := make(chan string, 1)
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		sni <- hello.ServerName
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port
	source := fmt.Sprintf("proxies: [{name: T, type: trojan, server: 127.0.0.1, port: %d, password: mock, servername: tls.example, skip-cert-verify: true}]", port)
	p, err := Parse("demo", source, false)
	if err != nil || p.Skipped != 1 || len(p.Issues) != 1 {
		t.Fatal("Trojan node was not retained with a warning")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if c, err := p.Nodes[0].Reach(ctx, Network{}, false); err == nil {
		c.Close()
		t.Fatal("accepted untrusted TLS certificate")
	}
	select {
	case host := <-sni:
		if host != "tls.example" {
			t.Fatal("incorrect TLS server name")
		}
	default:
		t.Fatal("connection failed before TLS negotiation")
	}
}
