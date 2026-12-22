package catalog

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"lanvia/internal/policy"
)

var (
	FetchFailed     = errors.New("fetch_failed")
	SyntheticAnswer = errors.New("synthetic_answer")
	FeedFakeIP      = errors.New("feed_fake_ip")
	FeedRedirect    = errors.New("feed_redirect")
	FeedLimited     = errors.New("feed_limited")
	FeedDenied      = errors.New("feed_denied")
)

type Usage struct {
	Upload   *int64   `json:"upload,omitempty"`
	Download *int64   `json:"download,omitempty"`
	Total    *int64   `json:"total,omitempty"`
	Expires  *int64   `json:"expires,omitempty"`
	Reset    *int64   `json:"reset,omitempty"`
	Balance  *float64 `json:"balance,omitempty"`
}
type Update struct {
	At     int64  `json:"at"`
	Result string `json:"result"`
	Count  int    `json:"count"`
}
type Feed struct {
	sealed   string
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	Interval int      `json:"interval"`
	Updated  int64    `json:"updated"`
	Next     int64    `json:"next"`
	Source   string   `json:"source"`
	Usage    Usage    `json:"usage"`
	History  []Update `json:"history,omitempty"`
	Remote   bool     `json:"remote"`
	// Set only after a successful preview through a system loopback proxy.
	// This approval never comes from the provider or portable backups.
	ViaSystem bool `json:"viaSystem,omitempty"`
	// StrictTLS belongs to the local subscription, never the provider file.
	// RequestedSkip is derived from the parsed source even for disabled feeds.
	StrictTLS     bool     `json:"strictTLS,omitempty"`
	RequestedSkip int      `json:"requestedSkip"`
	Nodes         int      `json:"nodes"`
	Skipped       int      `json:"skipped,omitempty"`
	Issues        []string `json:"issues,omitempty"`
	Parsed        Parsed   `json:"-"`
	URL           string   `json:"-"`
	Text          string   `json:"-"`
}

func (f *Feed) Record(result string, now time.Time) {
	f.Next = 0
	if f.Interval > 0 && f.Enabled && f.Remote {
		f.Next = now.Add(time.Duration(f.Interval) * time.Hour).Unix()
	}
	if result == "ok" {
		f.Updated = now.Unix()
	}
	f.History = append([]Update{{At: now.Unix(), Result: result, Count: len(f.Parsed.Nodes)}}, f.History[:min(19, len(f.History))]...)
}

// Imported backups are untrusted, even after successful decryption. Match
// provider-header limits so that native dates and usage sums stay in range.
func (f Feed) ValidMetadata() bool {
	u := f.Usage
	for _, n := range []*int64{u.Upload, u.Download, u.Total} {
		if n != nil && (*n < 0 || *n > 1<<61) {
			return false
		}
	}
	for _, v := range []*int64{u.Expires, u.Reset} {
		if v != nil && (*v <= 0 || *v >= 253402300800) {
			return false
		}
	}
	stamp := func(n int64) bool { return n >= 0 && n < 253402300800 }
	if v := u.Balance; v != nil && !(*v >= 0 && *v < 1e15) {
		return false
	}
	if !stamp(f.Next) || !stamp(f.Updated) || len(f.History) > 20 || len(f.Issues) > maxIssues ||
		f.Skipped < 0 || f.Skipped > 500000 {
		return false
	}
	for _, h := range f.History {
		if !stamp(h.At) || h.Count < 0 || h.Count > 10000 || len(h.Result) > 64 {
			return false
		}
	}
	for _, line := range f.Issues {
		if len(line) > 256 {
			return false
		}
	}
	return true
}
func (f *Feed) Validate() error {
	if !f.ValidMetadata() {
		return Invalid
	}
	if len(f.ID) > 64 || !validLabel(f.Name) || strings.Contains(f.Name, "://") || f.Interval < 0 || f.Interval > 720 {
		return Invalid
	}
	f.Remote = f.URL != ""
	if f.Remote {
		u, err := sourceURL(f.URL)
		if err != nil {
			return err
		}
		f.Source = "https://" + u.Host + "/••••"
	} else {
		f.Source = "本地文件"
		f.Interval = 0
	}
	p, err := Parse(f.ID, f.Text, f.Remote)
	if err != nil {
		return err
	}
	safe, err := p.SealedSource()
	if err != nil {
		return Invalid
	}
	if safe != f.Text {
		// A valid import must be readable again using the same resource limits.
		reopened, e := Parse(f.ID, safe, f.Remote)
		if e != nil || len(reopened.Nodes) != len(p.Nodes) || len(reopened.Groups) != len(p.Groups) || len(reopened.Rules) != len(p.Rules) {
			return Invalid
		}
	}
	// The sealed subset omits rejected options and replaces blocked groups
	// with self-references, so a reparse can raise or lower the issue count.
	// Older persisted sources may predate the current canonical encoding.
	reopening := f.sealed == f.Text || (f.sealed == "" && (safe == f.Text || f.Skipped >= p.Skipped))
	if reopening && f.Skipped > 0 {
		p.Skipped = f.Skipped
		p.Issues = f.savedIssues()
	}
	f.sealed = safe
	if p.Skipped > 0 {
		f.Text = safe
	}
	f.Parsed = p
	f.RequestedSkip = 0
	for _, n := range p.Nodes {
		if n.Insecure {
			f.RequestedSkip++
		}
	}
	f.Nodes = len(p.Nodes)
	f.Skipped = p.Skipped
	f.Issues = p.Issues
	return nil
}

func (f Feed) SealedSource() (string, error) {
	if f.sealed != "" {
		return f.sealed, nil
	}
	return f.Parsed.SealedSource()
}
func usage(header string) Usage {
	var u Usage
	for _, item := range strings.Split(header, ";") {
		k, s, ok := strings.Cut(strings.TrimSpace(item), "=")
		if !ok {
			continue
		}
		if strings.EqualFold(k, "balance") {
			if v, e := strconv.ParseFloat(s, 64); e == nil && v >= 0 && v < 1e15 {
				u.Balance = &v
			}
			continue
		}
		v, e := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if e != nil || v < 0 || v > 1<<61 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "upload":
			u.Upload = &v
		case "download":
			u.Download = &v
		case "total":
			u.Total = &v
		case "expire", "expires":
			if v > 0 && v < 253402300800 {
				u.Expires = &v
			}
		case "reset":
			if v > 0 && v < 253402300800 {
				u.Reset = &v
			}
		}
	}
	return u
}
func sourceURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if len(s) > 8192 || err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !PublicName(u.Hostname()) {
		return nil, Unsafe
	}
	if u.Port() != "" {
		if p, e := strconv.ParseUint(u.Port(), 10, 16); e != nil || p == 0 {
			return nil, Unsafe
		}
	}
	return u, nil
}

type Network struct {
	Dial        func(context.Context, string, string) (net.Conn, error)
	Lookup      func(context.Context, string) ([]netip.Addr, error)
	ExchangeDNS func(context.Context, []byte) ([]byte, error)
	Restricted  func(string) bool
	Self        func(string) bool
	RootCAs     *x509.CertPool
}

// Node diagnostics are fixed categories. Preserve the original public error
// contract for callers that are not measuring the first hop.
func nodeResult(c net.Conn, reason string) (net.Conn, error) {
	switch reason {
	case "":
		return c, nil
	case "probe_blocked", "probe_fake_ip", "probe_loop":
		return nil, Unsafe
	default:
		return nil, FetchFailed
	}
}

func (n Network) External(ctx context.Context, network, endpoint string) (net.Conn, error) {
	return nodeResult(n.dialNode(ctx, network, endpoint, true))
}

// Local files may explicitly name LAN hosts, but not protected names or our listener.
func (n Network) LocalNode(ctx context.Context, network, endpoint string) (net.Conn, error) {
	return nodeResult(n.dialNode(ctx, network, endpoint, false))
}

// Resolve once. Diagnose the same answer that will be used for the connection.
// Never re-query a different resolver or dial a partially validated answer set.
func (n Network) dialNode(ctx context.Context, network, endpoint string, remote bool) (net.Conn, string) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || remote && !PublicName(host) || n.Restricted != nil && n.Restricted(host) {
		return nil, "probe_blocked"
	}
	addresses, err := n.Resolve(ctx, host)
	if errors.Is(err, SyntheticAnswer) {
		return nil, "probe_fake_ip"
	}
	if err != nil || len(addresses) == 0 {
		return nil, "probe_dns"
	}
	if remote {
		for _, ip := range addresses {
			if policy.Synthetic(ip) {
				return nil, "probe_fake_ip"
			}
			if !PublicIP(ip) || n.Restricted != nil && n.Restricted(ip.String()) {
				return nil, "probe_blocked"
			}
		}
	}
	return n.dialNumeric(ctx, network, addresses, port)
}

func (n Network) dialNumeric(ctx context.Context, network string, addresses []netip.Addr, port string) (net.Conn, string) {
	for _, ip := range addresses {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.IsMulticast() || ip.IsUnspecified() || ip.Zone() != "" || n.Restricted != nil && n.Restricted(ip.String()) {
			return nil, "probe_blocked"
		}
		if n.Self != nil && n.Self(net.JoinHostPort(ip.String(), port)) {
			return nil, "probe_loop"
		}
	}
	var last error
	for _, ip := range addresses {
		c, err := n.Direct(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return c, ""
		}
		last = err
	}
	var netErr net.Error
	switch {
	case errors.Is(last, context.DeadlineExceeded), errors.As(last, &netErr) && netErr.Timeout():
		return nil, "probe_timeout"
	case errors.Is(last, syscall.ECONNREFUSED):
		return nil, "probe_refused"
	default:
		return nil, "probe_connect"
	}
}
func (n Network) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	normalized, err := policy.Name(host)
	if err != nil {
		return nil, Unsafe
	}
	if ip, e := netip.ParseAddr(normalized); e == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if n.Lookup != nil {
		return n.Lookup(ctx, normalized)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", normalized)
}
func (n Network) Direct(ctx context.Context, network, addr string) (net.Conn, error) {
	if n.Dial != nil {
		return n.Dial(ctx, network, addr)
	}
	return (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, network, addr)
}

// Only a user-entered HTTPS subscription may opt into the existing macOS
// proxy for synthetic DNS responses. Never pass an untrusted response, path,
// header or node through this exception. Public answers are still pinned.
func (n Network) feedTransport(ctx context.Context, u *url.URL, proxy func(string) uint16) (*http.Transport, error) {
	host, err := policy.Name(u.Hostname())
	if err != nil || !PublicName(host) || n.Restricted != nil && n.Restricted(host) {
		return nil, Unsafe
	}
	addresses, err := n.Resolve(ctx, host)
	if err != nil || len(addresses) == 0 {
		return nil, FetchFailed
	}
	fake := 0
	for _, ip := range addresses {
		ip = ip.Unmap()
		// Synthetic answers are markers only. The router intentionally
		// rejects stale virtual IPs, and we must never dial them.
		if policy.Virtual4.Contains(ip) {
			fake++
			continue
		}
		if !PublicIP(ip) || n.Restricted != nil && n.Restricted(ip.String()) {
			return nil, Unsafe
		}
	}
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: n.RootCAs}}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if fake == 0 {
		tr.DialContext = func(ctx context.Context, network, endpoint string) (net.Conn, error) {
			h, p, splitErr := net.SplitHostPort(endpoint)
			normalized, normalizeErr := policy.Name(h)
			if splitErr != nil || normalizeErr != nil || normalized != host || p != port {
				return nil, Unsafe
			}
			return nodeResult(n.dialNumeric(ctx, network, addresses, port))
		}
		return tr, nil
	}
	if fake != len(addresses) || port != "443" || !strings.EqualFold(host, u.Hostname()) || !proxyDomain(host) {
		return nil, Unsafe
	}
	if proxy == nil {
		return nil, FeedFakeIP
	}
	localPort := proxy(host)
	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(localPort)))
	if localPort < 1024 || n.Self != nil && n.Self(endpoint) {
		return nil, FeedFakeIP
	}
	// CONNECT carries only the hostname and port. TLS to the original host
	// completes before the request path is sent. No proxy credentials or PAC.
	tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: endpoint})
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != endpoint || n.Self != nil && n.Self(addr) {
			return nil, Unsafe
		}
		return n.Direct(ctx, network, endpoint)
	}
	return tr, nil
}

func proxyDomain(host string) bool {
	_, tld, ok := strings.Cut(host, ".")
	if !ok {
		return false
	}
	tld = tld[strings.LastIndexByte(tld, '.')+1:]
	switch tld {
	case "home", "internal", "corp", "lan", "localdomain", "localhost", "local", "arpa", "onion", "invalid", "test":
		return false
	}
	return len(tld) >= 2 && strings.Trim(tld, "abcdefghijklmnopqrstuvwxyz") == ""
}

func (n Network) Fetch(ctx context.Context, raw string, proxy func(string) uint16) (string, Usage, bool, error) {
	u, err := sourceURL(raw)
	if err != nil {
		return "", Usage{}, false, err
	}
	tr, err := n.feedTransport(ctx, u, proxy)
	if err != nil {
		return "", Usage{}, false, err
	}
	text, usage, err := fetch(ctx, u, tr)
	return text, usage, err == nil && tr.Proxy != nil, err
}
func fetch(ctx context.Context, u *url.URL, tr http.RoundTripper) (string, Usage, error) {
	client := http.Client{Timeout: 20 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", Usage{}, Invalid
	}
	// Subscription panels pick the response format from the User-Agent. An
	// unknown client gets base64 share links instead of Clash YAML, so present
	// a widely recognized Clash client here.
	req.Header.Set("User-Agent", "ClashforWindows/0.20.39")
	resp, err := client.Do(req)
	if err != nil {
		return "", Usage{}, FetchFailed
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return "", Usage{}, FeedRedirect
	case resp.StatusCode == http.StatusTooManyRequests:
		return "", Usage{}, FeedLimited
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return "", Usage{}, FeedDenied
	case resp.StatusCode != http.StatusOK:
		return "", Usage{}, FetchFailed
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxBytes+1))
	if err != nil || len(raw) > MaxBytes {
		return "", Usage{}, FetchFailed
	}
	return string(raw), usage(resp.Header.Get("Subscription-Userinfo")), nil
}
