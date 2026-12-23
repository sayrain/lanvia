package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type wifiRoundTrip func(*http.Request) (*http.Response, error)

func (f wifiRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWiFiCommand(t *testing.T) {
	var reply event
	e := newEngine(t.TempDir(), func(v event) { reply = v })
	defer e.close()
	var destinations []string
	e.network.Dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		destinations = append(destinations, addr)
		return nil, errors.New("private diagnostic text")
	}
	if err := e.start(""); err != nil {
		t.Fatal(err)
	}
	c := command{Op: "wifiCheck", Ticket: "probe", Name: "ignored.invalid"}
	e.doc.Preferences.DisableWiFiCheck = true
	if got, err := e.handle(c); got != "unknown" || err != nil {
		t.Fatalf("disabled probe unexpectedly dispatched: %v %v", got, err)
	}
	e.doc.Preferences.DisableWiFiCheck = false
	if _, err := e.handle(c); err != deferred {
		t.Fatalf("expected asynchronous probe, got %v", err)
	}
	select {
	case complete := <-e.jobs:
		complete(e)
	case <-time.After(2 * time.Second):
		t.Fatal("Wi-Fi probe blocked the core")
	}
	if strings.Join(destinations, ",") != "captive.apple.com:80,www.microsoft.com:443" ||
		reply["data"] != "offline" || reply["ticket"] != "probe" || reply["error"] != nil {
		t.Fatalf("unexpected probe destinations or unsafe response: %v %v", destinations, reply)
	}
}

func TestWiFiStatus(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  int
		body  string
		https bool
		want  string
		count int
	}{
		{"normal", 200, "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>", false, "online", 1},
		{"redirect", 302, "", false, "portal", 2},
		{"login form", 200, "<html><form action='/login'>", false, "portal", 2},
		{"authentication required", 511, "", false, "portal", 2},
		{"offline", 0, "", false, "offline", 2},
		{"HTTP filtered", 0, "", true, "online", 2},
		{"intercept with working internet", 302, "", true, "online", 2},
		{"server failure", 503, "<html>", false, "unknown", 1},
		{"access policy", 403, "blocked", false, "unknown", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			rt := wifiRoundTrip(func(r *http.Request) (*http.Response, error) {
				n++
				if r.Body != nil || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" {
					t.Fatal("probe must not send user data")
				}
				h := http.Header{}
				code, body := tc.code, tc.body
				switch n {
				case 1:
					if r.Method != "GET" || r.URL.String() != "http://captive.apple.com/hotspot-detect.html" {
						t.Fatalf("unexpected first destination %v", r.URL)
					}
					h.Set("Set-Cookie", "session=ignored")
					h.Set("Location", "http://login.invalid/never-follow")
				case 2:
					if r.Method != "HEAD" || r.URL.String() != "https://www.microsoft.com/" {
						t.Fatalf("unexpected fallback or followed redirect %v", r.URL)
					}
					code, body = 0, ""
					if tc.https {
						code = 204
					}
				default:
					t.Fatal("unexpected extra request")
				}
				if code == 0 {
					return nil, errors.New("network unreachable")
				}
				return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			if got := wifiStatus(context.Background(), rt); got != tc.want || n != tc.count {
				t.Fatalf("got %q with %d requests, want %q with %d", got, n, tc.want, tc.count)
			}
		})
	}
}
