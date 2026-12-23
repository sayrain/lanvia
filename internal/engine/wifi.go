package engine

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"lanvia/internal/capture"
)

// Only fixed destinations on the physical connection. Never follow an
// intercepted Location, store a cookie or pass the page to the UI.
func (e *Engine) checkWiFi(c command) (any, error) {
	if e.doc.Preferences.DisableWiFiCheck || e.sysProxyChanging || e.wifiChecking {
		return "unknown", nil
	}
	dial := e.network.Dial
	if e.session != nil {
		dial = e.session.ProbeNetwork().Dial
	}
	if dial == nil {
		dial = capture.PhysicalDial
	}
	vpnState, vpnLink := e.vpn.Snapshot()
	vpnConnected := vpnLink != nil && vpnState.Phase == "connected"
	e.wifiChecking = true
	tag := command{Op: c.Op, Ticket: c.Ticket}
	go func() {
		transport := &http.Transport{
			DialContext: dial, DisableKeepAlives: true, DisableCompression: true,
			MaxResponseHeaderBytes: 16 << 10,
		}
		result := wifiStatus(e.ctx, transport)
		// 纯公司内网无公网出口但企业 VPN 已连通时，公网探测超时不代表 Wi-Fi 断网，避免误杀工作中的 VPN。
		if result == "offline" && vpnConnected {
			result = "unknown"
		}
		e.publish(func(e *Engine) {
			e.wifiChecking = false
			e.reply(tag, nil, result)
		})
	}()
	return nil, deferred
}

func wifiStatus(ctx context.Context, transport http.RoundTripper) string {
	client := &http.Client{
		Transport: transport, Timeout: 4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	request := func(method, url string) (*http.Response, error) {
		r, err := http.NewRequestWithContext(ctx, method, url, nil)
		if err != nil {
			return nil, err
		}
		r.Header.Set("User-Agent", "")
		return client.Do(r)
	}
	result := "offline"
	if res, err := request("GET", "http://captive.apple.com/hotspot-detect.html"); err == nil {
		b, readErr := io.ReadAll(io.LimitReader(res.Body, 4096))
		res.Body.Close()
		body := strings.ToLower(string(b))
		switch {
		case res.StatusCode == 200 && readErr == nil && strings.Contains(body, "<body>success</body>"):
			return "online"
		case res.StatusCode == 511, res.StatusCode >= 300 && res.StatusCode < 400 && res.Header.Get("Location") != "",
			res.StatusCode == 200 && (strings.Contains(body, "<form") || strings.Contains(body, "<html")):
			result = "portal"
		default:
			return "unknown"
		}
	}
	// A single blocked test site or disabled HTTP must not knock out working
	// connections. Any authenticated HTTPS response rules out a total outage.
	if res, err := request("HEAD", "https://www.microsoft.com/"); err == nil {
		res.Body.Close()
		return "online"
	}
	if ctx.Err() != nil {
		return "unknown"
	}
	return result
}
