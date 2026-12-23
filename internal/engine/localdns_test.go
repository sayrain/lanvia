package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/store"
	"lanvia/internal/vpn"
)

func TestLANPreviewAndNetworkChange(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	e.network.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("preview must not resolve a name")
		return nil, nil
	}
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	send := func(c command) any {
		t.Helper()
		r, err := e.handle(c)
		if err != nil {
			t.Fatal(c.Op, err)
		}
		return r
	}
	data := send(command{Op: "previewFile", Name: "sample", Text: "proxies: [{type: socks5, server: 127.0.0.1, name: Edge, port: 2001}]\nrules: ['IP-CIDR,192.168.1.0/24,Edge,no-resolve','MATCH,Edge','DOMAIN,unused.test,DIRECT']"}).(event)
	send(command{Op: "applyPreview", ID: data["token"].(string)})
	gen := e.generation
	id := e.doc.Policy.Selected
	dry := func(host string) policy.Decision { return e.router.Decide(policy.Destination{Host: host, Port: 443}) }
	if dry("printer.office.test").Target != id {
		t.Fatal("incorrect before network change")
	}
	send(command{Op: "localDNS", LocalDNS: policy.LocalDNS{Search: []string{"Office.TEST."}, Servers: []string{"192.168.1.53"}}})
	lan := e.projections()[2]
	name := lan["byName"].(event)
	if name["destination"].(policy.Destination).Host != "printer.office.test" || name["target"] != policy.Direct || lan["target"] != policy.Direct || e.generation != gen {
		t.Fatal(lan)
	}
	if data, err := json.Marshal(e.doc); err != nil || strings.Contains(string(data), "office.test") || strings.Contains(string(data), "192.168.1.53") {
		t.Fatal("network metadata persisted")
	}
	rows := send(command{Op: "rulePage", Query: observe.Query{Limit: 30}}).(event)["rows"].([]listedRule)
	first, second := dry("printer.office.test"), dry("external.test")
	if first.Order+2 != second.Order || rows[first.Order-1].Kind != "LAN" || rows[first.Order-1].Inactive ||
		rows[second.Order-1].Kind != "MATCH" || rows[second.Order-1].Target != id ||
		rows[second.Order].Covered != second.Order {
		t.Fatal(first, second, rows)
	}
	send(command{Op: "localDNS", LocalDNS: policy.LocalDNS{Search: []string{"guest.test"}, Servers: []string{"192.168.40.53"}}})
	if dry("printer.office.test").Target != id || dry("printer.guest.test").Rule != "LAN" ||
		len(e.localDNS.Servers) != 1 || e.localDNS.Servers[0] != "192.168.40.53" || e.generation != gen {
		t.Fatal("changing physical networks must replace automatic domains and DNS servers")
	}
	send(command{Op: "localDNS"})
	if dry("printer.office.test").Target != id || dry("printer.guest.test").Target != id || len(e.localDNS.Servers) != 0 ||
		e.projections()[2]["byName"].(event)["destination"].(policy.Destination).Host != "printer.local" {
		t.Fatal("old search domains survived")
	}
}

func TestLANSettingsAreLocalAndRoundTrip(t *testing.T) {
	roundTrip := func(d store.Document) store.Document {
		t.Helper()
		raw, err := d.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		next, err := store.Decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	legacy := store.Default()
	legacy.Policy.LAN = nil
	migrated := roundTrip(legacy).Policy.LAN
	if migrated == nil || !migrated.Enabled || len(migrated.Networks) == 0 {
		t.Fatal("missing migration defaults")
	}
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	change := func(cfg *policy.LANConfig, generation uint64) error {
		_, err := e.handle(command{Op: "lan", Generation: generation, LAN: cfg})
		return err
	}
	match := func(host string) policy.Decision { return e.router.Decide(policy.Destination{Host: host, Port: 443}) }
	gen := e.generation
	cfg := &policy.LANConfig{Enabled: true, Target: policy.Block, Networks: []string{"10.7.0.0/16"}, Domains: []string{"team.test"},
		Resolvers: []policy.DomainResolver{{Domain: "lab.test", Servers: []string{"10.7.1.53"}}}}
	if err := change(cfg, gen); err != nil {
		t.Fatal(err)
	}
	cfg.Resolvers[0].Servers[0] = "10.7.1.99"
	if e.doc.Policy.LAN.Resolvers[0].Servers[0] != "10.7.1.53" {
		t.Fatal("resolver aliased the command")
	}
	if err := change(migrated, gen); err != vpn.Stale {
		t.Fatal("stale write", err)
	}
	for _, host := range []string{"10.7.1.7", "files.team.test", "files.lab.test"} {
		if got := match(host); got.Target != policy.Block || got.Rule != "LAN" {
			t.Fatal(host, got)
		}
	}
	invalid := e.doc.Clone().Policy.LAN
	invalid.Resolvers[0].Servers[0] = "203.0.113.53"
	gen = e.generation
	if err := change(invalid, gen); err == nil || e.generation != gen || e.doc.Policy.LAN.Resolvers[0].Servers[0] != "10.7.1.53" {
		t.Fatal("invalid resolver modified live settings", err)
	}
	empty := &policy.LANConfig{Enabled: true, Target: policy.Direct}
	if err := change(empty, e.generation); err != nil {
		t.Fatal(err)
	}
	restored := roundTrip(e.doc).Policy.LAN
	if restored == nil || !restored.Enabled || len(restored.Networks)+len(restored.Domains)+len(restored.Resolvers) != 0 || restored.UseDNS || restored.ShortNames {
		t.Fatal("cleared settings overwritten with defaults", restored)
	}
	cfg.Enabled = false
	if err := change(cfg, e.generation); err != nil {
		t.Fatal(err)
	}
	if match("files.team.test").Rule == "LAN" || len(e.router.Plan().Table.LANResolvers("files.lab.test")) != 0 || roundTrip(e.doc).Policy.LAN.Enabled {
		t.Fatal("disabled config remained active")
	}
}
