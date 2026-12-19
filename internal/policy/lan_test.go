package policy

import (
	"net/netip"
	"testing"
)

func TestLANDNSAndProviderMatch(t *testing.T) {
	cfg := Config{Scene: Follow, Mode: "rule", Selected: "default", Domains: []string{"lab.example.test"},
		Local: []Rule{{Kind: "DOMAIN", Value: "deny.lab.example.test", Target: Block}, {Kind: "IP-CIDR", Value: "192.168.0.0/24", NoResolve: true, Target: "local-node"}}}
	sub := []Rule{
		{Kind: "DOMAIN", Value: "relay.lab.example.test", Target: "explicit"},
		{Kind: "IP-CIDR", Value: "192.168.70.0/24", NoResolve: true, Target: "by-IP"},
		{Kind: "MATCH", Target: "catch", Source: "feed"},
	}
	table, err := Compile(cfg, sub)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"printer", "nas.local", "NAS.lan.", "host.home.arpa", "10.1.2.3", "fd00::3"} {
		if d := table.Match(Destination{Host: name}, false); d.Target != Direct || d.NeedsIP {
			t.Errorf("LAN %q reached subscription catch-all: %+v", name, d)
		}
	}
	snapshot := LocalDNS{Search: []string{"Lab.Example.TEST.", ".lab.example.test", "co.uk", "com", "*", "."},
		Domains: []string{"staff.example.test", "lab.example.test"}, Servers: []string{"192.0.2.53", "198.18.0.1", "::1", "bad", "192.0.2.53"}}
	clean := snapshot.Clean()
	if len(clean.Search) != 1 || len(clean.Domains) != 1 || len(clean.Servers) != 1 || !clean.Equal(clean.Clean()) {
		t.Fatal(clean)
	}
	lan := table.WithLocalDNS(snapshot)
	if table.Match(Destination{Host: "files.lab.example.test"}, false).Target != "catch" {
		t.Fatal("mutated previous snapshot")
	}
	for _, tc := range []struct {
		host    string
		port    uint16
		off, on string
	}{
		{"printer", 443, Direct, Enterprise},
		{"LAB.EXAMPLE.test.", 443, Direct, Enterprise},
		{"files.lab.example.test", 443, Direct, Enterprise},
		{"deny.lab.example.test", 443, Block, Enterprise},
		{"deny", 443, Block, Enterprise},
		{"relay.lab.example.test", 443, Direct, Enterprise},
		{"192.168.70.7", 443, Direct, Direct},
		{"staff.example.test", 443, Direct, Direct},
		{"192.168.0.20", 443, "local-node", "local-node"},
		{"foo.unstaff.example.test", 443, "catch", "catch"},
		{"mail.example.com", 443, "catch", "catch"},
		{"shop.example.co.uk", 443, "catch", "catch"},
		{"192.0.2.53", 53, Direct, Direct},
		{"192.0.2.53", 443, "catch", "catch"},
	} {
		d := Destination{Host: tc.host, Port: tc.port}
		if off, on := lan.Match(d, false), lan.Match(d, true); off.Target != tc.off || on.Target != tc.on || off.NeedsIP {
			t.Errorf("unexpected scope %v: off=%v on=%v", tc, off, on)
		}
	}
	for _, mode := range []string{"rule", "direct", "global"} {
		p, err := Compile(Config{Scene: Follow, Mode: mode, Selected: "chosen"}, sub)
		if err != nil {
			t.Fatal(err)
		}
		if d := p.WithLocalDNS(snapshot).Match(Destination{Host: "host.lab.example.test"}, false); d.Target != Direct || d.Rule != "LAN" {
			t.Error(mode, d)
		}
	}
	p, err := Compile(Config{Scene: Follow, Mode: "rule", Local: []Rule{{Kind: "MATCH", Target: "mine"}}}, sub)
	if err != nil || p.WithLocalDNS(snapshot).Match(Destination{Host: "host.lab.example.test"}, false).Target != "mine" {
		t.Errorf("user MATCH ignored %v", err)
	}
}

func TestImportedBlockIsNotAnExitPicker(t *testing.T) {
	table, err := Compile(Config{Scene: Follow, Mode: "rule", Selected: "default"}, []Rule{{Kind: "MATCH", Target: Block, Source: "feed"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"public.test", "example.org"} {
		if d := table.Match(Destination{Host: host}, false); d.Target != Block {
			t.Errorf("%s: %+v", host, d)
		}
	}
}
func TestLocalAnswerAtCatchAll(t *testing.T) {
	table, err := Compile(Config{Scene: Follow, Mode: "rule", Selected: "default"}, []Rule{
		{Kind: "IP-CIDR", Value: "10.0.0.0/8", NoResolve: true, Target: "explicit"},
		{Kind: "GEOIP", Value: "CN", Target: "cn"},
		{Kind: "MATCH", Target: "catch"},
	})
	if err != nil {
		t.Fatal(err)
	}
	d := Destination{Host: "intranet.example.test"}
	if v := table.Match(d, false); !v.NeedsIP || v.Target != "catch" {
		t.Fatal(v)
	}
	d.Resolved = true
	for ip, want := range map[string]string{"10.0.0.1": Direct, "fd00::1": Direct, "198.18.0.5": Block, "203.0.113.10": "catch"} {
		d.IP = netip.MustParseAddr(ip)
		if v := table.Match(d, false); v.NeedsIP || v.Target != want {
			t.Error(ip, v)
		}
	}
}

func TestLANResolverEndpointsAndLocalExceptions(t *testing.T) {
	cfg := Config{Scene: Follow, Mode: "rule", LAN: &LANConfig{Enabled: true, Target: Direct, Resolvers: []DomainResolver{
		{Domain: "team.test", Servers: []string{"10.0.3.53", "fd00::53"}},
	}}}
	sub := []Rule{{Kind: "MATCH", Target: Block}}
	s, err := Compile(cfg, sub)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"10.0.3.53", "fd00::53"} {
		for port, want := range map[uint16]string{53: Direct, 443: Block} {
			if decision := s.Match(Destination{Host: address, Port: port}, false); decision.Target != want {
				t.Fatal(address, port, decision)
			}
		}
	}
	cfg.Local = []Rule{{Kind: "IP-CIDR", Value: "10.0.3.53/32", Target: Block}}
	s, err = Compile(cfg, sub)
	if err != nil {
		t.Fatal(err)
	}
	if d := s.Match(Destination{Host: "10.0.3.53", Port: 53}, false); d.Target != Block {
		t.Fatal("explicit local rejection ignored", d)
	}
}
