package engine

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestRapidPreferencesPreserveOtherSettings(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	apply := func(s string) error {
		var c command
		if err := json.Unmarshal([]byte(s), &c); err != nil {
			t.Fatal(err)
		}
		_, err := e.handle(c)
		return err
	}
	for _, s := range []string{
		`{"op":"preference","name":"zoom","value":90}`,
		`{"op":"preference","name":"hideDock","value":true}`,
		`{"op":"preference","name":"appearance","value":"light"}`,
		`{"op":"preference","name":"port","value":14567}`,
	} {
		if err := apply(s); err != nil {
			t.Fatal(err)
		}
	}
	want := e.doc.Preferences
	if want.Zoom != 90 || !want.HideDock || want.Appearance != "light" || want.Port != 14567 || want.Logs == 0 {
		t.Fatal("lost a rapid preference")
	}
	for _, s := range []string{
		`{"op":"preference","name":"hideMenu","value":true}`,
		`{"op":"preference","name":"hideDock","value":null}`,
		`{"op":"preference","name":"port","value":"1234"}`,
		`{"op":"preference","name":"unknown","value":1234}`,
		`{"op":"preference","name":"history"}`,
		`{"op":"preference","name":"alerts","value":1}`,
		`{"op":"preference","name":"port","value":80}`,
		`{"op":"preference","name":"zoom","value":300}`,
		`{"op":"preference","name":"zoom","value":-1}`,
	} {
		if err := apply(s); err == nil || e.doc.Preferences != want {
			t.Fatal("unsafe update", s)
		}
	}
}

func TestZoomPersistsWithoutReplacingNetworkRollback(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Lanvia")
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	start := func() *Engine {
		e := newEngine(root, func(event) {})
		if err := e.start(key); err != nil {
			t.Fatal(err)
		}
		return e
	}
	e := start()
	for _, domain := range []string{"first.example.test", "second.example.test"} {
		if _, err := e.handle(command{Op: "company", Domains: []string{domain}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, value := range []string{"90", "80", "100", "125"} {
		if _, err := e.handle(command{Op: "preference", Name: "zoom", Value: json.RawMessage(value)}); err != nil {
			t.Fatal(err)
		}
	}
	e.close()
	e = start()
	defer e.close()
	if e.doc.Preferences.Zoom != 125 || e.doc.Policy.Domains[0] != "second.example.test" {
		t.Fatal("restart lost state")
	}
	if _, err := e.handle(command{Op: "previous"}); err != nil {
		t.Fatal(err)
	}
	if e.doc.Policy.Domains[0] != "first.example.test" || e.doc.Preferences.Zoom != 125 {
		t.Fatal("zoom replaced disk rollback or rollback reset zoom")
	}
}
