package catalog

import "testing"

func TestRejectsUnsupportedDialerProxyAndUDPOverTCP(t *testing.T) {
	raw := `
proxies:
  - name: "OK-Node"
    type: vless
    server: ok.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    udp-over-tcp: false
  - name: "Relay-Chain-Node"
    type: vless
    server: hop.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    dialer-proxy: "OK-Node"
  - name: "UoT-Enabled-Node"
    type: ss
    server: uot.example.com
    port: 8388
    cipher: aes-256-gcm
    password: secret
    udp-over-tcp: true
`
	parsed, err := Parse("feed1", raw, true)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(parsed.Nodes) != 1 || parsed.Nodes[0].Name != "OK-Node" {
		t.Fatalf("expected only OK-Node imported, got %+v", parsed.Nodes)
	}
	if parsed.Skipped < 2 {
		t.Fatalf("expected dialer-proxy and udp-over-tcp nodes counted as skipped, got skipped=%d", parsed.Skipped)
	}
}
