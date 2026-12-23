package engine

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"lanvia/internal/lab"
	"lanvia/internal/observe"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

// Exercise bytes, not status labels. An ordinary proxy must see the domain
// before and after a VPN session but never receive the VPN request itself.
func TestConnectionPolicyOnWire(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var routed atomic.Int32
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != "CONNECT" || req.Host != "git.corp.test:22" {
					return
				}
				routed.Add(1)
				io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				buf := make([]byte, 5)
				for {
					if _, err := io.ReadFull(br, buf); err != nil {
						return
					}
					io.WriteString(c, "proxy")
				}
			}()
		}
	}()
	g, err := lab.New()
	if err != nil {
		t.Fatal(err)
	}
	defer g.Shutdown()
	s := startCore(t, filepath.Join(t.TempDir(), "Lanvia"))
	s.call(command{Op: "initialize"})
	s.call(command{Op: "company", Domains: []string{"corp.test"}})
	text := fmt.Sprintf("proxies: [{name: provider, type: http, server: 127.0.0.1, port: %d}]\nrules: ['DOMAIN-SUFFIX,corp.test,provider']", listener.Addr().(*net.TCPAddr).Port)
	preview := s.call(command{Op: "previewFile", Text: text, Name: "test"}).(map[string]any)
	s.call(command{Op: "applyPreview", ID: preview["token"].(string)})
	s.call(command{Op: "proxy", On: true})
	endpoint := s.read("state")["proxy"].(string)
	open := func(payload string) net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp", endpoint, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, "CONNECT git.corp.test:22 HTTP/1.1\r\nHost: git.corp.test:22\r\n\r\n")
		br := bufio.NewReader(c)
		response, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
		if err != nil || response.StatusCode != 200 {
			t.Fatal("tunnel did not open", err)
		}
		io.WriteString(c, "probe")
		data := make([]byte, 5)
		if _, err = io.ReadFull(br, data); err != nil || !bytes.Equal(data, []byte(payload)) {
			t.Fatal("wrong actual exit", err)
		}
		return c
	}
	// Verify the actual active flow, not just the offline prediction. The
	// installed rules acquire new positions when the lab grants resources.
	checkFlow := func(exit string) {
		t.Helper()
		v := s.call(command{Op: "match", Destination: policy.Destination{Host: "git.corp.test", Port: 22, Network: "tcp"}}).(map[string]any)
		q := observe.Query{Section: "connections", Limit: 5, Search: fmt.Sprintf("#%.0f", v["order"])}
		page := s.call(command{Op: "view", Query: q}).(map[string]any)
		rows, _ := page["connections"].([]any)
		if len(rows) != 1 {
			t.Fatal("missing active flow", exit, len(rows))
		}
		flow := rows[0].(map[string]any)
		if flow["exit"] != exit || flow["rule"] != v["rule"] || flow["order"] != v["order"] || flow["source"] != v["source"] || flow["group"] != v["target"] {
			t.Fatal("live flow disagrees with matcher", flow, v)
		}
	}
	checkGrants := func(want int) {
		t.Helper()
		data := s.call(command{Op: "rulePage", Query: observe.Query{Group: "gateway", Limit: 10}}).(map[string]any)
		rows, _ := data["rows"].([]any)
		if data["count"] != float64(want) || len(rows) != want {
			t.Fatalf("expected %d gateway rules, got count %v and %d rows", want, data["count"], len(rows))
		}
	}
	before := open("proxy")
	checkFlow("PROXY")
	p := vpn.Profile{Type: "easyconnect", Name: "Lab", Gateway: g.URL, CA: g.CA, Username: lab.User}
	p.ID = s.call(command{Op: "saveProfile", Profile: p}).(string)
	s.call(command{Op: "connect", ID: p.ID, Profile: p, Password: lab.Password})
	n := s.phase("otp")["challenge"].(float64)
	checkGrants(0)
	waiting := open("proxy")
	s.call(command{Op: "code", Challenge: uint64(n), Code: lab.OTP})
	s.phase("connected")
	checkGrants(2)
	for _, c := range []net.Conn{before, waiting} {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err = c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatal("stale proxy still live", err)
		}
	}
	active := open("probe")
	checkFlow("VPN")
	if routed.Load() != 2 || g.Queries.Load() != 1 {
		t.Fatal("name or traffic escaped", routed.Load(), g.Queries.Load())
	}
	diagnostic := command{Op: "diagnose", Destination: policy.Destination{Host: "git.corp.test", Port: 22, Network: "tcp"}}
	dry := s.call(diagnostic).(map[string]any)
	if dry["trace"] != nil || g.Queries.Load() != 1 || routed.Load() != 2 {
		t.Fatal("diagnosis preview used network")
	}
	diagnostic.On = true
	actual := s.call(diagnostic).(map[string]any)["trace"].(map[string]any)
	if actual["exit"] != "VPN" || actual["method"] != "enterprise" || actual["confirmation"] != "tcp" || routed.Load() != 2 {
		t.Fatal(actual)
	}
	g.Drop()
	s.phase("error")
	checkGrants(0)
	active.SetReadDeadline(time.Now().Add(time.Second))
	if _, err = active.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("orphan VPN stream", err)
	}
	open("proxy").Close()
	if routed.Load() != 3 {
		t.Fatal("ordinary routing was not restored")
	}
	actual = s.call(diagnostic).(map[string]any)["trace"].(map[string]any)
	if actual["exit"] != "PROXY" || actual["method"] != "node" || actual["confirmation"] != "proxy" || routed.Load() != 4 {
		t.Fatal(actual)
	}
	d := s.call(command{Op: "match", Destination: policy.Destination{Host: "192.168.1.13", Port: 80}}).(map[string]any)
	if d["target"] != "DIRECT" {
		t.Fatal("LAN no longer direct")
	}
}
