package store

import (
	"bytes"
	"lanvia/internal/catalog"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
	"strings"
	"testing"
)

func TestPortableBackup(t *testing.T) {
	src := Default()
	f := catalog.Feed{ID: ID(), Name: "Private", URL: "https://service.example/token/path", Text: "proxies: [{name: A, type: trojan, server: host.example, port: 443, password: demo-secret}]", Enabled: true, Interval: 2, Next: 1234567}
	if err := f.Validate(); err != nil {
		t.Fatal(err)
	}
	f.ViaSystem = true
	src.Feeds = []catalog.Feed{f}
	localBytes, err := src.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if reopened, err := Decode(localBytes); err != nil || !reopened.Feeds[0].ViaSystem {
		t.Fatal("lost local approval")
	}
	id := ID()
	src.Profiles = []vpn.Profile{{ID: id, Gateway: "vpn.example:4439", Username: "private-user", Name: "Gateway", Type: "easyconnect", Automatic: true}}
	src.Current = id
	src.Policy.Scene = policy.Office
	src.Policy.Gateway = []vpn.Resource{{Host: "foreign-gateway.test", Protocol: "all", To: 65535}}
	src.Preferences.Alerts = true
	if _, err := src.Backup([]byte("short")); err != BackupPassword {
		t.Fatal(err)
	}
	secret := "mango umbrella cloud sunrise"
	temp := []byte(secret)
	blob, err := src.Backup(temp)
	if err != nil || !bytes.Equal(temp, make([]byte, len(secret))) {
		t.Fatal(err)
	}
	second, err := src.Backup([]byte(secret))
	if err != nil || second == blob {
		t.Fatal("no fresh salt or nonce")
	}
	for _, key := range []string{"demo-secret", "private-user", "vpn.example", "token/path", secret} {
		if strings.Contains(blob, key) {
			t.Fatal("plaintext in backup")
		}
	}
	local := Default()
	local.Policy.Gateway = []vpn.Resource{{Host: "internal.test", Protocol: "all", To: 65535}}
	changed := []byte(blob)
	i := len(blob) / 2
	changed[i] = 'A'
	if blob[i] == 'A' {
		changed[i] = 'B'
	}
	for _, bad := range []string{"", blob[1:], blob[:len(blob)-5], string(changed)} {
		if _, err = local.RestoreBackup(bad, []byte(secret)); err != BackupInvalid {
			t.Fatal("tampered file accepted")
		}
	}
	if _, err = local.RestoreBackup(blob, []byte(secret+"!")); err != BackupInvalid {
		t.Fatal("wrong key accepted")
	}
	dst, err := local.RestoreBackup(blob, []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	if dst.Profiles[0].ID == id || dst.Current != dst.Profiles[0].ID || dst.Profiles[0].Automatic || dst.Policy.Scene != policy.Personal || dst.Preferences.Alerts || len(dst.Policy.Gateway) != 0 {
		t.Fatal("restored foreign privileges")
	}
	if dst.Feeds[0].ViaSystem || !src.Feeds[0].ViaSystem || dst.Feeds[0].URL != f.URL || dst.Feeds[0].Parsed.Nodes[0].Password != "demo-secret" || dst.Feeds[0].Interval != 0 || dst.Feeds[0].Next != 0 {
		t.Fatal("backup lost feed or activated schedule")
	}
}

func TestRestoreKeepsLocalPrivacyAndCompanyBoundary(t *testing.T) {
	local, file := Default(), Default()
	local.Preferences.History = false
	local.Preferences.Scope = "summary"
	local.Policy.Scene = policy.Away
	local.Policy.Domains = []string{"corp.test"}
	local.Policy.Networks = []string{"172.20.0.0/18"}
	file.Preferences.Alerts = true
	file.Preferences.Port = 18123
	file.Policy.Scene = policy.Office
	file.Policy.Domains = []string{"site.test"}
	file.Policy.Networks = []string{"192.168.4.0/24"}
	raw, _ := file.Export()
	password := "one time local passphrase"
	backup, err := file.Backup([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	for _, encrypt := range []bool{false, true} {
		var restored Document
		if encrypt {
			restored, err = local.RestoreBackup(backup, []byte(password))
		} else {
			restored, err = local.Restore(raw)
		}
		if err != nil {
			t.Fatal(err)
		}
		if restored.Preferences != local.Preferences || restored.Policy.Scene != policy.Personal {
			t.Errorf("encrypted=%v: restore changed local consent or enabled office mode", encrypt)
		}
		if len(restored.Policy.Domains) != 2 || len(restored.Policy.Networks) != 2 {
			t.Errorf("encrypted=%v: lost protected domains or networks", encrypt)
		}
	}
}

func TestAppearanceAndVisibilityRecovery(t *testing.T) {
	d := Default()
	d.Preferences.Appearance = "system"
	d.Preferences.HideDock = true
	if d.Validate() != nil {
		t.Fatal("valid hidden dock")
	}
	d.Preferences.HideMenu = true
	if d.Validate() == nil {
		t.Fatal("both control surfaces hidden")
	}
	d.Preferences.HideDock = false
	d.Preferences.Appearance = "unknown"
	if d.Validate() == nil {
		t.Fatal("unsupported appearance")
	}
	d.Preferences.Appearance = "dark"
	d.Preferences.Hotkey = true
	raw, err := d.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Decode(raw)
	if err != nil || loaded.Preferences != d.Preferences {
		t.Fatal(err)
	}
	raw, _ = d.Export()
	restored, err := Default().Restore(raw)
	if err != nil || restored.Preferences.Hotkey || restored.Preferences.HideMenu {
		t.Fatal(err)
	}
}

func TestFeedFileCanOnlyAppendDisabled(t *testing.T) {
	source := Default()
	feed := catalog.Feed{ID: ID(), Name: "Selected", URL: "https://provider.example/token", Text: "proxies: [{name: Demo, type: trojan, server: host.example, port: 443, password: demo-secret, skip-cert-verify: true}]", Enabled: true, Interval: 24}
	feed.StrictTLS = true
	if err := feed.Validate(); err != nil {
		t.Fatal(err)
	}
	source.Feeds = []catalog.Feed{feed}
	source.Policy.Domains = []string{"other.test"}
	pass := "independent backup password"
	blob, err := source.BackupFeed(feed.ID, []byte(pass))
	if err != nil || !strings.HasPrefix(blob, FeedHeader) || strings.Contains(blob, "demo-secret") {
		t.Fatal(err)
	}
	local := Default()
	local.Feeds = []catalog.Feed{feed}
	local.Policy.Networks = []string{"192.168.44.0/24"}
	merged, err := local.RestoreBackup(blob, []byte(pass))
	if err != nil || len(merged.Feeds) != 2 || len(merged.Policy.Domains) != 0 || len(merged.Policy.Networks) != 1 || !merged.Feeds[0].Enabled {
		t.Fatal("clobbered local settings", err)
	}
	f := merged.Feeds[1]
	if !f.StrictTLS || f.RequestedSkip != 1 {
		t.Fatal("lost explicit strict verification on encrypted export")
	}
	if f.Skipped != 0 || len(f.Issues) != 1 || f.Issues[0] != feed.Issues[0] {
		t.Fatal("missing compatibility detail after subscription restore")
	}
	if f.ID == feed.ID || f.URL != feed.URL || f.Enabled || f.Interval != 0 || f.Parsed.Nodes[0].Password != "demo-secret" {
		t.Fatal("invalid clone")
	}
	if _, err := local.RestoreBackup(strings.Replace(blob, FeedHeader, header, 1), []byte(pass)); err == nil {
		t.Fatal("header change accepted")
	}
}
