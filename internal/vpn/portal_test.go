package vpn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

const tokenID = "session-client01"
const user = "demo"
const pass = "sample-only"
const correctCode = "480217"

type simulator struct {
	t                           *testing.T
	profile                     Profile
	kind                        string
	auth, submit, codes, logout atomic.Int32
	server                      *httptest.Server
}

func startPortal(t *testing.T, kind string) *simulator {
	s := &simulator{t: t, kind: kind}
	s.server = httptest.NewTLSServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.server.Close)
	s.profile = Profile{ID: "test", Type: "easyconnect", Name: "isolated", Gateway: s.server.URL, Username: user,
		CA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.server.Certificate().Raw}))}
	return s
}
func (s *simulator) handle(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.TLS.Version < tls.VersionTLS12 {
		s.t.Error("unprotected transport")
	}
	if s.kind == "redirect" {
		w.Header().Set("Location", "/other")
		w.WriteHeader(302)
		return
	}
	cookie, _ := r.Cookie("TWFID")
	id := ""
	if cookie != nil {
		id = cookie.Value
	}
	write := func(body string) { io.WriteString(w, "<ResultSet>"+body+"</ResultSet>") }
	switch r.URL.Path {
	case "/por/login_auth.csp":
		s.auth.Add(1)
		if s.kind == "interrupt" {
			<-r.Context().Done()
			return
		}
		if s.kind == "garbage" {
			io.WriteString(w, "<error>private diagnostics")
			return
		}
		write(fmt.Sprintf("<TwfID>initial</TwfID><RSA_ENCRYPT_KEY>%x</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>65537</RSA_ENCRYPT_EXP><CSRF_RAND_CODE>nonce</CSRF_RAND_CODE>", testKey().N))
	case "/por/login_psw.csp":
		s.submit.Add(1)
		if r.Method != "POST" || id != "initial" || r.FormValue("svpn_name") != user || r.FormValue("svpn_req_randcode") != "nonce" {
			s.t.Error("password stage lost session")
			w.WriteHeader(403)
			return
		}
		encrypted, _ := hex.DecodeString(r.FormValue("svpn_password"))
		value, err := rsa.DecryptPKCS1v15(rand.Reader, testKey(), encrypted)
		if err != nil || string(value) != pass+"_nonce" {
			write("<Result>0</Result><Message>private diagnostics</Message>")
			return
		}
		switch s.kind {
		case "plain":
			write("<Result>1</Result><NextAuth>-1</NextAuth><TwfID>" + tokenID + "</TwfID>")
		case "sms":
			write("<NextService>auth/sms</NextService><NextAuth>2</NextAuth>")
		case "unknown":
			write("<NextService>auth/other</NextService><Result>1</Result>")
		case "legacy":
			write("<NextAuth>7</NextAuth><TwfID>challenge</TwfID>")
		default:
			write("<NextService>auth/token</NextService><TwfID>challenge</TwfID>")
		}
	case "/por/login_token.csp":
		n := s.codes.Add(1)
		if r.Method != "POST" || id != "challenge" && id != "second" {
			s.t.Error("unexpected token session")
			w.WriteHeader(403)
			return
		}
		code := r.FormValue("svpn_inputtoken")
		switch {
		case s.kind == "negative":
			write("<Message>not Totp auth successful</Message><TwfID>" + tokenID + "</TwfID>")
		case s.kind == "expired":
			w.WriteHeader(401)
		case s.kind == "always" || s.kind == "retry" && n == 1:
			write("<Result>0</Result><NextAuth>7</NextAuth><TwfID>second</TwfID>")
		case s.kind == "auto" && len(code) == 6 || code == correctCode:
			if s.kind == "retry" && id != "second" {
				s.t.Error("the rotated session was lost")
			}
			write("<Message><![CDATA[Totp auth succ]]></Message><TwfID>" + tokenID + "</TwfID>")
		default:
			write("<Result>0</Result><Message>private diagnostics</Message>")
		}
	case "/por/logout.csp":
		s.logout.Add(1)
		write("<Result>1</Result>")
	case "/por/conf.csp":
		write("<Result>1</Result>")
	case "/por/update_session.csp":
		write("<Result>1</Result>")
	case "/por/rclist.csp":
		write(`<Rc type="1" proto="-1" host="10.68.0.1~10.68.0.254;*.corp.test" port="0~65535;0~65535"/><Dns dnsserver="10.68.0.1;0.0.0.0"/>`)
	default:
		w.WriteHeader(404)
	}
}

type testLink struct{ done chan struct{} }

func (l *testLink) Info() Info { return Info{Address: "10.68.0.2"} }
func (l *testLink) Dial(context.Context, string, netip.AddrPort) (net.Conn, error) {
	return nil, Denied
}
func (l *testLink) Lookup(context.Context, string) ([]netip.Addr, error) { return nil, Denied }
func (l *testLink) Done() <-chan struct{}                                { return l.done }
func (l *testLink) Err() error                                           { return Expired }
func (l *testLink) Close()                                               {}

func manager(t *testing.T) *Manager {
	m := New(func(ctx context.Context, p Profile, c Credentials, ask Prompt) (Link, error) {
		g, e := newPortal(p, nil)
		if e != nil {
			return nil, e
		}
		if e = g.login(ctx, p.Username, c.Password, ask); e != nil {
			return nil, e
		}
		if g.session != tokenID {
			return nil, Protocol
		}
		return &testLink{make(chan struct{})}, nil
	})
	t.Cleanup(m.Disconnect)
	return m
}
func await(t *testing.T, m *Manager, phase string) State {
	t.Helper()
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	for {
		s, _ := m.Snapshot()
		if s.Phase == phase {
			return s
		}
		select {
		case <-m.Changes():
		case <-timer.C:
			t.Fatalf("wanted %s, got %+v", phase, s)
		}
	}
}
func begin(t *testing.T, m *Manager, s *simulator, test bool) {
	t.Helper()
	if err := m.Start(s.profile, Credentials{Password: pass}, test); err != nil {
		t.Fatal(err)
	}
}
func TestGatewayIdentity(t *testing.T) {
	for _, tc := range []struct{ input, output string }{
		{"https://edge.example.test:4439/", "edge.example.test:4439"}, {"[2001:db8::1]:8443", "[2001:db8::1]:8443"},
		{"example.test", "example.test:443"}, {"http://bad.test", ""}, {"https://a@b/", ""}, {"x.test:0", ""}, {"x.test/abc", ""}, {"x.test?a=b", ""}, {"https://test.example:65536", ""},
	} {
		_, addr, err := ParseEndpoint(tc.input)
		if addr != tc.output || (err != nil) != (tc.output == "") {
			t.Errorf("%s = %s %v", tc.input, addr, err)
		}
	}
	s := startPortal(t, "plain")
	for _, mode := range []string{"untrusted", "hostname", "bad pem", "legacy"} {
		p := s.profile
		if mode == "untrusted" {
			p.CA = ""
		}
		if mode == "bad pem" {
			p.CA = "not a certificate"
		}
		if mode == "hostname" {
			p.Gateway = strings.Replace(p.Gateway, "127.0.0.1", "wrong.test", 1)
		}
		if mode == "legacy" {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(s.handle))
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11}
			srv.StartTLS()
			defer srv.Close()
			p.Gateway = srv.URL
		}
		g, e := newPortal(p, func(ctx context.Context, network, addr string) (net.Conn, error) {
			if mode == "hostname" {
				addr = s.server.Listener.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		})
		if e == nil {
			e = g.login(t.Context(), user, pass, nil)
		}
		if mode == "legacy" && e != Compatibility || mode != "legacy" && e != Certificate {
			t.Errorf("%s returned %v", mode, e)
		}
	}
	if s.auth.Load() != 0 {
		t.Fatal("request made despite identity failure")
	}
}

func TestPortalStates(t *testing.T) {
	for _, tc := range []struct {
		mode  string
		want  Failure
		input string
	}{
		{"plain", "", ""}, {"manual", "", correctCode}, {"legacy", "", correctCode}, {"wrong", Code, "00BAD"}, {"expired", Expired, correctCode},
		{"password", Password, ""}, {"sms", Challenge, ""}, {"unknown", Challenge, ""}, {"redirect", Protocol, ""}, {"garbage", Protocol, ""}, {"auto", "", ""},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			s := startPortal(t, tc.mode)
			m := manager(t)
			c := Credentials{Password: pass}
			if tc.mode == "password" {
				c.Password = "no"
			}
			if tc.mode == "auto" {
				s.profile.Automatic = true
				c.Seed = "JBSWY3DPEHPK3PXP"
			}
			if err := m.Start(s.profile, c, false); err != nil {
				t.Fatal(err)
			}
			if tc.input != "" {
				a := await(t, m, "otp")
				if a.Deadline <= time.Now().UnixMilli() {
					t.Fatal("invalid deadline")
				}
				if err := m.Submit(a.Challenge, tc.input); err != nil {
					t.Fatal(err)
				}
				if m.Submit(a.Challenge, tc.input) != Stale {
					t.Error("replayed input")
				}
			}
			phase := "connected"
			if tc.want != "" {
				phase = "error"
			}
			a := await(t, m, phase)
			if a.Failure != tc.want {
				t.Errorf("%+v", a)
			}
			b, _ := json.Marshal(a)
			for _, sensitive := range []string{pass, tokenID, correctCode, "private diagnostics", "00BAD", user, "JBSWY3DPEHPK3PXP"} {
				if strings.Contains(string(b), sensitive) {
					t.Fatal("sensitive state")
				}
			}
		})
	}
}
func TestResubmitAndBounds(t *testing.T) {
	for _, mode := range []string{"retry", "always"} {
		s := startPortal(t, mode)
		m := manager(t)
		begin(t, m, s, false)
		n := 2
		if mode == "always" {
			n = 3
		}
		for i := 0; i < n; i++ {
			a := await(t, m, "otp")
			if i != 0 && a.Failure != Code {
				t.Fatal("missing retry message")
			}
			code := strconv.Itoa(881000 + i)
			if i == n-1 {
				code = correctCode
			}
			if m.Submit(a.Challenge, code) != nil {
				t.Fatal("input")
			}
		}
		if mode == "always" {
			if await(t, m, "error").Failure != Code {
				t.Fatal("limit")
			}
		} else {
			await(t, m, "connected")
		}
		if s.codes.Load() != int32(n) || s.auth.Load() != 1 {
			t.Fatal("unexpected retry")
		}
		m.Disconnect()
	}
}
func TestCancelTimeoutAndConcurrency(t *testing.T) {
	s := startPortal(t, "manual")
	m := manager(t)
	begin(t, m, s, false)
	first := await(t, m, "otp")
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			if m.Start(s.profile, Credentials{Password: pass}, false) != Busy {
				t.Error("allowed concurrent attempt")
			}
			a, _ := m.Snapshot()
			if a.Challenge != first.Challenge {
				t.Error("duplicate popup")
			}
		})
	}
	wg.Wait()
	m.Disconnect()
	if m.Submit(first.Challenge, correctCode) != Stale || s.codes.Load() != 0 || s.auth.Load() != 1 {
		t.Fatal("cancelled code reused")
	}
	m.otpTTL = 40 * time.Millisecond
	begin(t, m, s, false)
	if a := await(t, m, "error"); a.Failure != TimedOut || s.codes.Load() != 0 {
		t.Fatalf("timeout %+v", a)
	}
}
func TestTestLoginCannotReplay(t *testing.T) {
	s := startPortal(t, "manual")
	m := manager(t)
	begin(t, m, s, true)
	if err := m.Submit(await(t, m, "otp").Challenge, correctCode); err != nil {
		t.Fatal(err)
	}
	if !await(t, m, "off").Verified {
		t.Fatal("test did not complete")
	}
	begin(t, m, s, false)
	ticket := await(t, m, "otp").Challenge
	if m.Submit(ticket, correctCode) != Reused || s.codes.Load() != 1 {
		t.Fatal("test credential replayed")
	}
	m.Disconnect()
}
func TestNetworkCancellationAndSessionLoss(t *testing.T) {
	s := startPortal(t, "interrupt")
	m := manager(t)
	begin(t, m, s, false)
	limit := time.Now().Add(time.Second)
	for s.auth.Load() == 0 && time.Now().Before(limit) {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	m.Disconnect()
	if time.Since(start) > time.Second {
		t.Fatal("blocked on portal")
	}
	s = startPortal(t, "plain")
	begin(t, m, s, false)
	await(t, m, "connected")
	_, l := m.Snapshot()
	close(l.(*testLink).done)
	if await(t, m, "error").Failure != Expired {
		t.Fatal("expiry not propagated")
	}
	if s.auth.Load() != 1 {
		t.Fatal("unrequested auto-login")
	}
}

func TestUnambiguousEndpoints(t *testing.T) {
	for _, bad := range []string{"https://.co.test", "https://127.1", "https://0177.0.0.1/", "https://vpn.test/%2F", "https://vpn.test/#", "https://vpn.test..", "https://[::ffff:127.0.0.1]:0", "https://" + strings.Repeat("x", 64) + ".test", "https://[example.test]"} {
		if _, _, e := ParseEndpoint(bad); e == nil {
			t.Errorf("accepted ambiguous endpoint %s", bad)
		}
	}
	for raw, want := range map[string]string{"https://gateway.test:4439/": "gateway.test:4439", "https://[::1]:4443/": "[::1]:4443", "Vpn.TEST.": "vpn.test:443", "https://gateway.test:04439/": "gateway.test:4439"} {
		_, got, e := ParseEndpoint(raw)
		if e != nil || got != want {
			t.Errorf("endpoint %s got %s %v", raw, got, e)
		}
	}
}
func TestCopyDoesNotResetOneTimeCode(t *testing.T) {
	s := startPortal(t, "manual")
	m := manager(t)
	begin(t, m, s, true)
	if err := m.Submit(await(t, m, "otp").Challenge, correctCode); err != nil {
		t.Fatal(err)
	}
	if !await(t, m, "off").Verified {
		t.Fatal("test did not finish")
	}
	s.profile.ID = "other-copy"
	s.profile.Gateway += "/"
	begin(t, m, s, false)
	if err := m.Submit(await(t, m, "otp").Challenge, correctCode); err != Reused {
		t.Fatal("copied profile replayed a test code", err)
	}
	m.Disconnect()
}
func TestResourcesRejectExcessiveAuthority(t *testing.T) {
	for _, host := range []string{"0.0.0.0~255.255.255.255", "*.com", "*.co.uk", "0.0.0.0/0", "::/0"} {
		raw := []byte(fmt.Sprintf(`<ResultSet><Rc type="1" proto="-1" host="%s" port="0~65535"/></ResultSet>`, host))
		if _, e := resources(raw); e != Denied {
			t.Error("accepted excessive gateway route", host)
		}
	}
}

func TestDataPlaneIdentityAndTLSFloor(t *testing.T) {
	for _, scenario := range []string{"untrusted", "mismatch", "legacy", "modern"} {
		t.Run(scenario, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected credential submission") }))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
			if scenario == "legacy" {
				server.TLS.MinVersion = tls.VersionTLS11
				server.TLS.MaxVersion = tls.VersionTLS11
			}
			server.StartTLS()
			defer server.Close()
			rawCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			if scenario == "untrusted" {
				rawCA = ""
			}
			profile := Profile{Gateway: server.URL, CA: rawCA}
			if scenario == "mismatch" {
				profile.Gateway = strings.Replace(profile.Gateway, "127.0.0.1", "untrusted.test", 1)
			}
			var calls atomic.Int32
			portal, err := newPortal(profile, func(ctx context.Context, network, addr string) (net.Conn, error) {
				calls.Add(1)
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, data := range []bool{false, true} {
				c, e := portal.secure(t.Context(), data)
				if c != nil {
					c.Close()
				}
				if scenario == "legacy" && e != Compatibility || scenario == "modern" && e != nil || scenario != "modern" && scenario != "legacy" && e != Certificate {
					t.Fatalf("data=%t err=%v", data, e)
				}
			}
			if calls.Load() != 2 {
				t.Fatal("implicit retry or downgrade")
			}
		})
	}
}

func TestPaddedPortDoesNotResetOneTimeCode(t *testing.T) {
	s := startPortal(t, "manual")
	m := manager(t)
	begin(t, m, s, true)
	if err := m.Submit(await(t, m, "otp").Challenge, correctCode); err != nil {
		t.Fatal(err)
	}
	if !await(t, m, "off").Verified {
		t.Fatal("missing test result")
	}
	split := strings.LastIndexByte(s.profile.Gateway, ':')
	s.profile.Gateway = s.profile.Gateway[:split+1] + "0" + s.profile.Gateway[split+1:]
	begin(t, m, s, false)
	if err := m.Submit(await(t, m, "otp").Challenge, correctCode); err != Reused {
		t.Fatal("padded port replay", err)
	}
	m.Disconnect()
}
func TestNegativeChallengeMessage(t *testing.T) {
	s := startPortal(t, "negative")
	g, e := newPortal(s.profile, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.login(t.Context(), user, pass, func(context.Context, bool) (string, error) { return correctCode, nil }); e != Code {
		t.Fatal("unconfirmed challenge accepted", e)
	}
}
func TestProfileTextBoundaries(t *testing.T) {
	for _, field := range []string{"name", "user", "address", "key", "dns", "host"} {
		p := Profile{Name: "Test", ID: "profile", Type: "easyconnect", Gateway: "portal.example:4439", Username: "user"}
		switch field {
		case "name":
			p.Name = "corp\u202e.test"
		case "user":
			p.Username = "hidden\x00value"
		case "address":
			p.Address = "unrelated"
		case "key":
			p.PublicKey = "unrelated"
		case "dns":
			p.DNS = []string{"::ffff:127.0.0.1"}
		case "host":
			p.Gateway = "vpn\u200b.example"
		}
		if ValidateProfile(p) == nil {
			t.Errorf("unsafe field accepted: %s", field)
		}
	}
}
