package engine

import (
	"encoding/json"
	"lanvia/internal/catalog"
	"lanvia/internal/store"
	"strings"
	"testing"
	"time"
)

func TestEncryptedBackupRequiresConsentAndPreview(t *testing.T) {
	var last event
	e := newEngine(t.TempDir(), func(v event) { last = v })
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	pass := "never save this password"
	export := command{Op: "backupEncrypted", Password: pass}
	if _, err := e.handle(export); err != store.Invalid {
		t.Fatal("missing opt-in")
	}
	job := func(c command) event {
		if _, err := e.handle(c); err != deferred {
			t.Fatal(err)
		}
		if _, err := e.handle(c); err == nil {
			t.Fatal("concurrent work")
		}
		select {
		case job := <-e.jobs:
			job(e)
		case <-time.After(15 * time.Second):
			t.Fatal("backup timeout")
		}
		data, _ := json.Marshal(last)
		if strings.Contains(string(data), pass) || last["error"] != nil {
			t.Fatal("secret or error in response")
		}
		return last
	}
	export.On = true
	blob := job(export)["data"].(string)
	c := command{Op: "previewEncrypted", On: true, Password: pass, Text: blob}
	p := job(c)["data"].(event)
	if _, err := e.handle(command{Op: "restore", ID: "unapproved"}); err != catalog.Expired {
		t.Fatal("wrong token")
	}
	if _, err := e.handle(command{Op: "mode", Mode: "direct"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.handle(command{Op: "restore", ID: p["token"].(string)}); err != catalog.Expired {
		t.Fatal("stale token")
	}
	p = job(c)["data"].(event)
	if e.doc.Policy.Mode != "direct" {
		t.Fatal("preview wrote data")
	}
	if _, err := e.handle(command{Op: "restore", ID: p["token"].(string)}); err != nil {
		t.Fatal(err)
	}
	if e.doc.Policy.Mode != "rule" || e.restore != nil {
		t.Fatal("missing restore")
	}
	if _, err := e.handle(command{Op: "undo"}); err != nil || e.doc.Policy.Mode != "direct" {
		t.Fatal("rollback")
	}
}
