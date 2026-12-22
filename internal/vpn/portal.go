package vpn

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/idna"
)

var noRefresh = errors.New("optional keepalive unavailable")

var cookiePattern = regexp.MustCompile(`^[a-zA-Z0-9._~-]{1,128}$`)

type portal struct {
	mu                      sync.Mutex
	host, endpoint, session string
	roots                   *x509.CertPool
	dial                    Dialer
	client                  *http.Client
	legacyTLS               bool
}

func (g *portal) sessionID() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.session
}

func (g *portal) setSessionID(id string) {
	g.mu.Lock()
	g.session = id
	g.mu.Unlock()
}

func concealed(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
	}) >= 0
}

func ParseEndpoint(address string) (string, string, error) {
	if concealed(address) || len(address) > 1024 || strings.ContainsAny(address, "#%") {
		return "", "", Invalid
	}
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Path != "" && u.Path != "/" || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(u.Host, "%") || strings.HasSuffix(u.Host, ":") {
		return "", "", Invalid
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	} else {
		host, err = idna.Lookup.ToASCII(strings.TrimSuffix(host, "."))
		for _, label := range strings.Split(host, ".") {
			if label == "" || len(label) > 63 {
				return "", "", Invalid
			}
		}
		if err != nil || host == "" || len(host) > 253 || strings.Trim(host, ".0123456789") == "" {
			return "", "", Invalid
		}
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", "", Invalid
	}
	return host, net.JoinHostPort(host, strconv.FormatUint(n, 10)), nil
}

func trust(ca string) (*x509.CertPool, error) {
	if ca == "" {
		return nil, nil
	}
	if len(ca) > 256<<10 {
		return nil, Certificate
	}
	pool := x509.NewCertPool()
	rest := []byte(strings.TrimSpace(ca))
	for len(rest) > 0 {
		block, left := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || !strings.HasPrefix(string(rest), "-----BEGIN CERTIFICATE-----") {
			return nil, Certificate
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return nil, Certificate
		}
		pool.AddCert(cert)
		rest = []byte(strings.TrimSpace(string(left)))
	}
	if len(pool.Subjects()) == 0 {
		return nil, Certificate
	}
	return pool, nil
}

func ValidateProfile(p Profile) error {
	if concealed(p.Name) || concealed(p.Username) || concealed(p.ID) || p.ID == "" || len(p.ID) > 64 || strings.TrimSpace(p.Name) == "" || len(p.Name) > 160 || len(p.Username) > 256 {
		return Invalid
	}
	if len(p.DNS) > 8 {
		return Invalid
	}
	for _, s := range p.DNS {
		ip, err := netip.ParseAddr(s)
		if err != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.Zone() != "" {
			return Invalid
		}
	}
	if p.Type == "wireguard" {
		if p.LegacyTLS {
			return Invalid
		}
		_, err := parseWG(p)
		return err
	}
	if p.PublicKey != "" || p.Address != "" || len(p.Allowed) > 0 || p.Keepalive != 0 {
		return Invalid
	}
	if _, _, err := ParseEndpoint(p.Gateway); err != nil {
		return Invalid
	}
	if _, err := trust(p.CA); err != nil {
		return err
	}
	if p.Type != "easyconnect" {
		return Challenge
	}
	return nil
}

func newPortal(p Profile, dial Dialer) (*portal, error) {
	host, endpoint, err := ParseEndpoint(p.Gateway)
	if err != nil {
		return nil, err
	}
	roots, err := trust(p.CA)
	if err != nil {
		return nil, err
	}
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	tr := &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: roots},
		TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768}
	client := &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &portal{host: host, endpoint: endpoint, roots: roots, dial: dial, client: client, legacyTLS: p.LegacyTLS}, nil
}

func transportFailure(err error) error {
	if err == nil {
		return nil
	}
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var host x509.HostnameError
	var validation *tls.CertificateVerificationError
	var timeout net.Error
	switch {
	case errors.As(err, &unknown), errors.As(err, &invalid), errors.As(err, &host), errors.As(err, &validation):
		return Certificate
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.As(err, &timeout) && timeout.Timeout():
		return TimedOut
	}
	// Error text is only inspected locally and never returned to the caller.
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "certificate") || strings.Contains(s, "x509:") {
		return Certificate
	}
	if strings.Contains(s, "tls:") || strings.Contains(s, "protocol version") {
		return Compatibility
	}
	return Network
}
func (g *portal) request(ctx context.Context, path string, form url.Values) ([]byte, error) {
	method := http.MethodGet
	var body io.Reader
	if form != nil {
		method = http.MethodPost
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+g.endpoint+"/por/"+path, body)
	if err != nil {
		return nil, Invalid
	}
	req.Header.Set("User-Agent", "EasyConnect_windows")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if sid := g.sessionID(); sid != "" {
		req.AddCookie(&http.Cookie{Name: "TWFID", Value: sid})
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, transportFailure(err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200:
	case 401, 403:
		if strings.HasPrefix(path, "login_psw.") {
			return nil, Password
		}
		return nil, Expired
	case 429:
		return nil, Refused
	case http.StatusNotFound:
		if strings.HasPrefix(path, "update_session.csp?") {
			return nil, noRefresh
		}
		return nil, Protocol
	default:
		return nil, Protocol
	}
	const limit = 2 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, Network
	}
	if len(raw) > limit {
		return nil, Protocol
	}
	return raw, nil
}

type reply struct {
	ID       string     `xml:"TwfID"`
	Modulus  string     `xml:"RSA_ENCRYPT_KEY"`
	Exponent string     `xml:"RSA_ENCRYPT_EXP"`
	Nonce    string     `xml:"CSRF_RAND_CODE"`
	Captcha  string     `xml:"RndImg"`
	Next     authMarker `xml:"NextAuth"`
	Service  authMarker `xml:"NextService"`
	Result   authMarker `xml:"Result"`
	Message  string     `xml:"Message"`
}

func (g *portal) exchange(ctx context.Context, path string, form url.Values) (reply, error) {
	raw, err := g.request(ctx, path, form)
	if err != nil {
		return reply{}, err
	}
	var r reply
	if xml.Unmarshal(raw, &r) != nil {
		return reply{}, Protocol
	}
	if r.ID != "" {
		if !cookiePattern.MatchString(r.ID) {
			return reply{}, Protocol
		}
		g.setSessionID(r.ID)
	}
	message := strings.ToLower(r.Message)
	if strings.HasPrefix(path, "login_sms1.csp") && (strings.Contains(message, "验证码已过期") ||
		strings.Contains(message, "验证码过期") || strings.Contains(message, "验证码已失效") ||
		strings.Contains(message, "code expired") || strings.Contains(message, "code has expired")) {
		return reply{}, MessageExpired
	}
	if strings.Contains(message, "expired") || strings.Contains(message, "会话过期") || strings.Contains(message, "会话已过期") {
		return reply{}, Expired
	}
	return r, nil
}
func (g *portal) login(ctx context.Context, user, password string, prompt Prompt) error {
	if strings.TrimSpace(user) == "" || len(user) > 256 || concealed(user) || password == "" {
		return Invalid
	}
	hello, err := g.exchange(ctx, "login_auth.csp?apiversion=1", nil)
	if err != nil {
		return err
	}
	if !hello.allowsPassword() {
		return hello.unsupported("start")
	}
	if hello.ID == "" || len(hello.Modulus) > 2048 {
		return Protocol
	}
	modulus, ok := new(big.Int).SetString(hello.Modulus, 16)
	if !ok || modulus.Sign() != 1 || modulus.BitLen() < 2048 || modulus.BitLen() > 8192 || modulus.Bit(0) == 0 {
		return Compatibility
	}
	if hello.Exponent != "" && hello.Exponent != "65537" {
		return Compatibility
	}
	if hello.Nonce != "" {
		password += "_" + hello.Nonce
	}
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, &rsa.PublicKey{N: modulus, E: 65537}, []byte(password))
	password = ""
	if err != nil {
		return Invalid
	}
	data := url.Values{"svpn_name": {user}, "svpn_password": {hex.EncodeToString(encrypted)}, "svpn_rand_code": {""}, "mitm": {""}, "svpn_req_randcode": {hello.Nonce}}
	r, err := g.exchange(ctx, "login_psw.csp?anti_replay=1&encrypt=1&type=cs", data)
	if err != nil {
		return err
	}
	kind, err := r.nextCode("password")
	if err != nil {
		return err
	}
	if kind == "" {
		if r.Result.value != "1" {
			return Password
		}
		return nil
	}
	if kind == DeliveredCode {
		if hook, ok := ctx.Value(smsHookKey{}).(func(func(context.Context) error, string)); ok && hook != nil {
			hook(g.resendSMS, r.deliveryNote())
		}
	}
	return g.verifyCode(ctx, kind, prompt)
}
func (g *portal) logout() {
	if g.sessionID() == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = g.request(ctx, "logout.csp?apiversion=1", nil)
}
