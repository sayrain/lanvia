package store

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"lanvia/internal/catalog"
	"lanvia/internal/vpn"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivateStorageAndRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Lanvia")
	key := make([]byte, 32)
	rand.Read(key)
	vault, err := Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	d, recovered, e := vault.Load()
	if e != nil || recovered {
		t.Fatal(e)
	}
	f := catalog.Feed{ID: ID(), Name: "Premium", Enabled: true, URL: "https://feed.example/private-url", Text: "proxies: [{name: Sample, type: trojan, server: example.test, port: 443, password: password-abc}]"}
	if err = f.Validate(); err != nil {
		t.Fatal(err)
	}
	d.Feeds = []catalog.Feed{f}
	d.Profiles = []vpn.Profile{{ID: ID(), Type: "easyconnect", Name: "Corporate", Username: "sensitive-user", Gateway: "edge.example:4439"}}
	if err = vault.Save(d); err != nil {
		t.Fatal(err)
	}
	exported, _ := d.Export()
	for _, s := range []string{"password-abc", "private-url", "sensitive-user"} {
		if bytes.Contains(exported, []byte(s)) {
			t.Fatal("export leaked")
		}
	}
	d.Policy.Mode = "global"
	if e = vault.Save(d); e != nil {
		t.Fatal(e)
	}
	for _, file := range []string{current, backup} {
		path := filepath.Join(dir, file)
		b, _ := os.ReadFile(path)
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0600 || bytes.Contains(b, []byte("password-abc")) || bytes.Contains(b, []byte("private-url")) {
			t.Fatal("not sealed")
		}
	}
	loaded, _, err := vault.Load()
	if err != nil || loaded.Feeds[0].URL != f.URL || loaded.Policy.Mode != "global" {
		t.Fatal("roundtrip")
	}
	prior, err := vault.Previous()
	if err != nil || prior.Policy.Mode != "rule" {
		t.Fatal("previous")
	}
	bad := strings.ReplaceAll(string(exported), "edge.example", "different.test")
	restored, e := d.Restore([]byte(bad))
	if e != nil || restored.Profiles[0].ID == d.Profiles[0].ID || restored.Profiles[0].Username != "" {
		t.Fatal("credential rebinding")
	}
	if err = os.WriteFile(filepath.Join(dir, current), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	d, recovered, e = vault.Load()
	if e != nil || !recovered || d.Policy.Mode != "rule" {
		t.Fatal("no recovery")
	}
	wrong, _ := Open(dir, bytes.Repeat([]byte{1}, 32))
	if _, _, e = wrong.Load(); e != Locked {
		t.Fatal("wrong key accepted")
	}
	if wrong.Save(Default()) != Locked {
		t.Fatal("overwriting locked storage")
	}
}
func TestVersionMigration(t *testing.T) {
	d := Document{Schema: 1}
	b, _ := json.Marshal(d)
	m, e := Decode(b)
	if e != nil || m.Schema != Schema || m.Policy.Scene != "personal" {
		t.Fatal("version migration", e)
	}
	if _, e = Decode([]byte(`{"schema":100}`)); e != Invalid {
		t.Fatal("future data modified")
	}
}

func TestStorageIsolation(t *testing.T) {
	root := t.TempDir()
	v, err := Open(filepath.Join(root, "store"), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Save(Default()); err != nil {
		t.Fatal(err)
	}
	if err = os.Link(filepath.Join(v.dir, current), filepath.Join(root, "unexpected")); err != nil {
		t.Fatal(err)
	}
	if _, _, e := v.Load(); e != Locked {
		t.Fatal("accepted linked settings", e)
	}
}

func TestLegacyGatewayGrantsRemovedOnRecovery(t *testing.T) {
	root := t.TempDir()
	v, err := Open(filepath.Join(root, "store"), bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	doc := Default()
	doc.Policy.Domains = []string{"manual.test"}
	raw, err := doc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	prior := bytes.Replace(raw, []byte(`"policy":{`),
		[]byte(`"policy":{"learned":[{"host":"app.intranet.test","protocol":"all","to":65535}],`), 1)
	if bytes.Equal(prior, raw) {
		t.Fatal("invalid legacy fixture")
	}
	if err = v.write(current, prior); err != nil {
		t.Fatal(err)
	}
	doc, recovered, err := v.Load()
	if err != nil || recovered || len(doc.Policy.Gateway) != 0 {
		t.Fatal("legacy grants became active", err)
	}
	doc.Preferences.Zoom = 110
	if err = v.Save(doc); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{current, backup} {
		data, err := v.read(file)
		if err != nil || bytes.Contains(data, []byte("learned")) || bytes.Contains(data, []byte("intranet.test")) || !bytes.Contains(data, []byte("manual.test")) {
			t.Fatal("configuration retained a legacy grant or lost manual rules", file, err)
		}
	}
	if err = os.WriteFile(filepath.Join(v.dir, current), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	got, fallback, err := v.Load()
	if err != nil || !fallback || len(got.Policy.Gateway) != 0 || len(got.Policy.Domains) != 1 || got.Policy.Domains[0] != "manual.test" || got.Preferences.Zoom == 110 {
		t.Fatal("recovery must retain only user configuration", err)
	}
}

func TestStoredFeedDropsIgnoredCredentials(t *testing.T) {
	doc := Default()
	f := catalog.Feed{ID: ID(), Name: "Test", Enabled: true, Text: "secret: unrelated-controller-secret\nexternal-controller: localhost:9000\nscript: {code: unrelated-script}\nproxies: [{name: A, type: trojan, server: edge.example.test, password: allowed-provider-key, port: 443},{name: Old, type: unsupported, password: legacy-node-data}]\nproxy-groups: [{name: Work, type: select, proxies: [A]}]\nrules: ['DOMAIN-SUFFIX,example.test,Work','MATCH,DIRECT']"}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	doc.Feeds = []catalog.Feed{f}
	data, err := doc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, ignored := range []string{"unrelated-controller-secret", "localhost:9000", "unrelated-script", "legacy-node-data"} {
		if bytes.Contains(data, []byte(ignored)) {
			t.Errorf("ignored field retained: %s", ignored)
		}
	}
	restored, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	p := restored.Feeds[0].Parsed
	if len(p.Nodes) != 1 || p.Nodes[0].Password != "allowed-provider-key" || len(p.Rules) != 2 || len(p.Groups) != 1 || p.Rules[0].Target != p.Groups[0].ID || p.Skipped < f.Parsed.Skipped {
		t.Fatal("wrong restored subset")
	}
}
