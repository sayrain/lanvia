package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"lanvia/internal/vpn"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lanvia/internal/lab"
	"lanvia/internal/policy"
	"lanvia/internal/store"
)

type session struct {
	t      *testing.T
	send   *json.Encoder
	events chan event
	output bytes.Buffer
	done   chan struct{}
	in     *io.PipeWriter
}

func startCore(t *testing.T, root string) *session {
	r, w := io.Pipe()
	inputs, outputs := io.Pipe()
	s := &session{t: t, send: json.NewEncoder(w), in: w, events: make(chan event, 100), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		defer outputs.Close()
		Serve(t.Context(), r, io.MultiWriter(outputs, &s.output), root)
	}()
	go func() {
		defer close(s.events)
		decoder := json.NewDecoder(inputs)
		for {
			var v event
			if decoder.Decode(&v) != nil {
				return
			}
			s.events <- v
		}
	}()
	t.Cleanup(func() { w.Close(); <-s.done; inputs.Close() })
	if v := s.read("hello"); v["api"] != "1" {
		t.Fatal("missing handshake")
	}
	return s
}
func (s *session) read(kind string) event {
	s.t.Helper()
	timer := time.NewTimer(7 * time.Second)
	defer timer.Stop()
	for {
		select {
		case v, ok := <-s.events:
			if !ok {
				s.t.Fatal("core closed")
			}
			if v["event"] == kind {
				return v
			}
		case <-timer.C:
			s.t.Fatalf("timeout waiting for %s", kind)
		}
	}
}
func (s *session) call(c command) any {
	s.t.Helper()
	c.API = "1"
	if s.send.Encode(c) != nil {
		s.t.Fatal("write")
	}
	v := s.read("response")
	if v["error"] != nil || v["op"] != c.Op {
		s.t.Fatalf("%s failed: %v", c.Op, v["error"])
	}
	return v["data"]
}
func (s *session) phase(want string) map[string]any {
	s.t.Helper()
	for {
		v := s.read("state")
		state := v["vpn"].(map[string]any)
		if state["phase"] == want {
			return state
		}
		if state["phase"] == "error" {
			s.t.Fatal("unexpected VPN error", state["failure"])
		}
	}
}
func TestStdioLifecycle(t *testing.T) {
	g, err := lab.New()
	if err != nil {
		t.Fatal(err)
	}
	defer g.Shutdown()
	root := filepath.Join(t.TempDir(), "Lanvia")
	s := startCore(t, root)
	raw := make([]byte, 32)
	rand.Read(raw)
	key := base64.StdEncoding.EncodeToString(raw)
	s.call(command{Op: "initialize", Key: key})
	// Explicit user blocking rules still persist across disconnection.
	s.call(command{Op: "localRules", Rules: []policy.Rule{{Kind: "DOMAIN-SUFFIX", Value: "corp.test", Target: policy.Block}}})
	s.call(command{Op: "proxy", On: true})
	address := s.read("state")["proxy"].(string)
	if !strings.HasPrefix(address, "127.0.0.1:") {
		t.Fatal("listener not local")
	}
	c := command{Op: "saveProfile"}
	c.Profile.Name = "Lab"
	c.Profile.Gateway = g.URL
	c.Profile.CA = g.CA
	c.Profile.Username = lab.User
	c.Profile.Type = "easyconnect"
	profile := s.call(c).(string)
	c.Profile.ID = profile
	s.call(command{Op: "connect", ID: profile, Profile: c.Profile, Password: lab.Password})
	challenge := uint64(s.phase("otp")["challenge"].(float64))
	s.call(command{Op: "code", Challenge: challenge, Code: lab.OTP})
	s.phase("connected")
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	io.WriteString(conn, "CONNECT git.corp.test:22 HTTP/1.1\r\nHost: git.corp.test:22\r\n\r\n")
	line, _ := bufio.NewReader(conn).ReadString('\n')
	if !strings.HasPrefix(line, "HTTP/1.1 200") {
		t.Fatal("expected a tunnel", line)
	}
	conn.Close()
	s.call(command{Op: "disconnect"})
	res := s.call(command{Op: "match", Destination: policy.Destination{Host: "git.corp.test", Port: 22}}).(map[string]any)
	if res["target"] != "REJECT" || res["source"] != "local" {
		t.Fatal("missing persistent protection")
	}
	s.in.Close()
	<-s.done
	for _, secret := range []string{lab.Password, lab.OTP, key, "authenticated001", "TWFID"} {
		if strings.Contains(s.output.String(), secret) {
			t.Fatal("credential on output pipe")
		}
		data, err := os.ReadFile(filepath.Join(root, "settings.lv"))
		if err != nil || bytes.Contains(data, []byte(secret)) {
			t.Fatal("credential in store")
		}
	}
	s = startCore(t, root)
	s.call(command{Op: "initialize", Key: key})
	state := s.read("state")
	if state["proxy"] != "" || state["vpn"].(map[string]any)["phase"] != "off" {
		t.Fatal("unrequested startup")
	}
	res = s.call(command{Op: "match", Destination: policy.Destination{Host: "git.corp.test", Port: 22}}).(map[string]any)
	if res["target"] != "REJECT" || g.Logins.Load() != 1 {
		t.Fatal("restart leaked")
	}
}

func TestPreviewRollbackAndFeedIsolation(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	defer e.close()
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	sample := "proxies: [{name: Edge, type: socks5, server: 127.0.0.1, port: 10000}]\nrules: ['MATCH,Edge']"
	data, err := e.handle(command{Op: "previewFile", Name: "Demo", Text: sample})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.doc.Feeds) != 0 {
		t.Fatal("preview applied")
	}
	token := data.(event)["token"].(string)
	if _, err = e.handle(command{Op: "applyPreview", ID: "stale"}); err == nil {
		t.Fatal("unapproved apply")
	}
	id, err := e.handle(command{Op: "applyPreview", ID: token})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.handle(command{Op: "localRules", Rules: []policy.Rule{{Kind: "DOMAIN", Value: "work.test", Target: "REJECT"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = e.handle(command{Op: "copyFeed", ID: id.(string)}); err != nil {
		t.Fatal(err)
	}
	if len(e.doc.Feeds) != 2 || e.doc.Feeds[1].Enabled {
		t.Fatal("copy")
	}
	if _, err = e.handle(command{Op: "undo"}); err != nil || len(e.doc.Feeds) != 1 {
		t.Fatal("undo")
	}
	if _, err = e.handle(command{Op: "previewFile", ID: id.(string), Name: "Edited", Text: "bad"}); err == nil {
		t.Fatal("bad file accepted")
	}
	if len(e.doc.Policy.Local) != 1 || e.doc.Feeds[0].Text != sample {
		t.Fatal("overwritten")
	}
	if _, err = e.handle(command{Op: "scene", Scene: "not-a-mode"}); err == nil || e.doc.Policy.Scene != policy.Follow {
		t.Fatal("invalid scene changed state")
	}
}
func TestNoImplicitStorageAndWrongAPI(t *testing.T) {
	root := filepath.Join(t.TempDir(), "new")
	s := startCore(t, root)
	s.send.Encode(command{Op: "initialize", API: "0"})
	if s.read("response")["error"] == nil {
		t.Fatal("version mismatch allowed")
	}
	s.call(command{Op: "initialize"})
	s.call(command{Op: "mode", Mode: "rule"})
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("unexpected files")
	}
}
func TestLock(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Lanvia")
	raw := make([]byte, 32)
	rand.Read(raw)
	key := base64.StdEncoding.EncodeToString(raw)
	first := newEngine(root, func(event) {})
	second := newEngine(root, func(event) {})
	defer first.close()
	defer second.close()
	if err := first.start(key); err != nil {
		t.Fatal(err)
	}
	if err := second.start(key); err == nil || err == store.Invalid {
		t.Fatal("lock not honored")
	}
}

func TestCredentialPromptMustMatchSavedProfile(t *testing.T) {
	e := newEngine(t.TempDir(), func(event) {})
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	e.vpn = vpn.New(func(context.Context, vpn.Profile, vpn.Credentials, vpn.Prompt) (vpn.Link, error) {
		t.Error("stale sign-in reached the changed connector")
		return nil, vpn.Denied
	})
	defer e.close()
	old := vpn.Profile{Name: "One", Gateway: "original.example.test:4439", Type: "easyconnect", Username: "fixture"}
	value, err := e.handle(command{Op: "saveProfile", Profile: old})
	if err != nil {
		t.Fatal(err)
	}
	old.ID = value.(string)
	changed := old
	changed.Gateway = "new.example.test:4439"
	if _, err = e.handle(command{Op: "saveProfile", Profile: changed}); err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"connect", "test", "reconnect"} {
		if _, err = e.handle(command{Op: op, ID: old.ID, Profile: old, Password: "fixture"}); err != vpn.Stale {
			t.Fatal("stale prompt accepted", op, err)
		}
	}
}

func TestAutomaticRecoveryPausesNetworking(t *testing.T) {
	root := filepath.Join(t.TempDir(), "Lanvia")
	key := bytes.Repeat([]byte{7}, 32)
	vault, err := store.Open(root, key)
	if err != nil {
		t.Fatal(err)
	}
	doc := store.Default()
	doc.Policy.Scene = policy.Office
	if err = vault.Save(doc); err != nil {
		t.Fatal(err)
	}
	doc.Policy.Domains = []string{"intranet.example.test"}
	if err = vault.Save(doc); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "settings.lv"), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	e := newEngine(root, func(event) {})
	defer e.close()
	if err = e.start(base64.StdEncoding.EncodeToString(key)); err != nil {
		t.Fatal(err)
	}
	if !e.recovered || e.doc.Policy.Scene != policy.Personal {
		t.Fatal("unsafe restoration")
	}
	for _, op := range []string{"connect", "reconnect", "test", "tun", "proxy", "previewURL", "refresh", "probe", "diagnose", "restore", "undo", "mode", "scene"} {
		if _, err = e.handle(command{Op: op}); err != store.Review {
			t.Fatal("recovery allowed", op, err)
		}
	}
	e.maintenance()
	if len(e.running) > 0 {
		t.Fatal("automatic background work")
	}
	if _, err = e.handle(command{Op: "company", Domains: doc.Policy.Domains}); err != nil || e.recovered {
		t.Fatal("confirmation failed")
	}
	if _, err = e.handle(command{Op: "mode", Mode: "rule"}); err != nil || e.doc.Policy.Scene != policy.Follow {
		t.Fatal(err)
	}
}

func TestSuspendCancelsInFlightAndNeverLogsIn(t *testing.T) {
	g, err := lab.New()
	if err != nil {
		t.Fatal(err)
	}
	defer g.Shutdown()
	s := startCore(t, filepath.Join(t.TempDir(), "Lanvia"))
	s.call(command{Op: "initialize"})
	s.call(command{Op: "mode", Mode: "global"})
	p := vpn.Profile{Type: "easyconnect", Name: "Lab", Gateway: g.URL, CA: g.CA, Username: lab.User}
	p.ID = s.call(command{Op: "saveProfile", Profile: p}).(string)
	s.call(command{Op: "connect", ID: p.ID, Profile: p, Password: lab.Password})
	s.phase("otp")
	s.call(command{Op: "suspend"})
	s.phase("off")
	s.call(command{Op: "wake"})
	snap := s.read("state")
	if snap["config"].(map[string]any)["policy"].(map[string]any)["mode"] != "global" || snap["vpn"].(map[string]any)["phase"] != "off" || g.Logins.Load() != 1 || g.Logouts.Load() != 1 || g.Renewals.Load() != 0 {
		t.Fatal("user selection or authentication changed after wake")
	}
}
