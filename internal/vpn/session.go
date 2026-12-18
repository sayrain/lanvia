// Package vpn owns a single explicit authentication attempt and its data plane.
// Observers (including the status item) never initiate networking.
package vpn

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp/totp"
)

type Failure string

func (f Failure) Error() string { return string(f) }

const (
	Invalid       Failure = "invalid"
	Busy          Failure = "busy"
	Network       Failure = "network"
	Certificate   Failure = "certificate"
	Compatibility Failure = "tls"
	Password      Failure = "password"
	Challenge     Failure = "unsupported"
	Code          Failure = "otp"
	Reused        Failure = "reused"
	TimedOut      Failure = "timeout"
	Expired       Failure = "expired"
	Protocol      Failure = "protocol"
	Refused       Failure = "refused"
	NoDNS         Failure = "dns"
	Denied        Failure = "denied"
	RouteConflict Failure = "tun_conflict"
	Stale         Failure = "stale"
)

func failure(err error) Failure {
	var f Failure
	if errors.As(err, &f) {
		return f
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return TimedOut
	}
	return Network
}

type Profile struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Gateway   string   `json:"gateway"`
	Username  string   `json:"username,omitempty"`
	CA        string   `json:"ca,omitempty"`
	DNS       []string `json:"dns,omitempty"`
	Automatic bool     `json:"automatic,omitempty"`
	Address   string   `json:"address,omitempty"`
	PublicKey string   `json:"publicKey,omitempty"`
	Allowed   []string `json:"allowed,omitempty"`
	Keepalive int      `json:"keepalive,omitempty"`
}

// Credentials have no persistence or state representation.
type Credentials struct {
	Password string `json:"-"`
	Seed     string `json:"-"`
}
type Resource struct {
	Host     string `json:"host"`
	Protocol string `json:"protocol"`
	From     uint16 `json:"from"`
	To       uint16 `json:"to"`
}
type Info struct {
	Address   string            `json:"address,omitempty"`
	DNS       []string          `json:"dns,omitempty"`
	Resources []Resource        `json:"resources,omitempty"`
	Grants    map[Resource]bool `json:"-"`
}
type State struct {
	Phase     string  `json:"phase"`
	Profile   string  `json:"profile,omitempty"`
	Failure   Failure `json:"failure,omitempty"`
	Challenge uint64  `json:"challenge,omitempty"`
	Deadline  int64   `json:"deadline,omitempty"`
	Since     int64   `json:"since,omitempty"`
	Test      bool    `json:"test,omitempty"`
	Verified  bool    `json:"verified,omitempty"`
	Info
}
type Link interface {
	Info() Info
	Dial(context.Context, string, netip.AddrPort) (net.Conn, error)
	Lookup(context.Context, string) ([]netip.Addr, error)
	Done() <-chan struct{}
	Err() error
	Close()
}
type Prompt func(context.Context, bool) (string, error)
type Connector func(context.Context, Profile, Credentials, Prompt) (Link, error)
type Dialer func(context.Context, string, string) (net.Conn, error)

type attempt struct {
	scope  string
	cancel context.CancelFunc
	done   chan struct{}
	code   chan string
}

type Manager struct {
	BeforeConnect func(context.Context, Info) error
	mu            sync.Mutex
	state         State
	run           *attempt
	link          Link
	open          Connector
	change        chan struct{}
	serial        uint64
	otpTTL        time.Duration
	nonce         [32]byte
	used          map[[32]byte]time.Time
}

func New(connector Connector) *Manager {
	m := &Manager{open: connector, state: State{Phase: "off"}, change: make(chan struct{}, 1), otpTTL: 90 * time.Second, used: make(map[[32]byte]time.Time)}
	rand.Read(m.nonce[:])
	return m
}
func (m *Manager) Changes() <-chan struct{} { return m.change }
func (m *Manager) Snapshot() (State, Link)  { m.mu.Lock(); defer m.mu.Unlock(); return m.state, m.link }
func (m *Manager) notify() {
	select {
	case m.change <- struct{}{}:
	default:
	}
}
func (m *Manager) Start(profile Profile, creds Credentials, test bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.run != nil {
		return Busy
	}
	if profile.ID == "" || creds.Password == "" || profile.Automatic && creds.Seed == "" {
		return Invalid
	}
	ctx, cancel := context.WithCancel(context.Background())
	scope := profile.ID
	if _, endpoint, e := ParseEndpoint(profile.Gateway); e == nil {
		scope = endpoint + "\x00" + strings.ToLower(strings.TrimSpace(profile.Username))
	}
	a := &attempt{scope: scope, cancel: cancel, done: make(chan struct{})}
	m.run = a
	m.state = State{Phase: "connecting", Profile: profile.ID, Test: test}
	m.notify()
	go m.execute(ctx, a, profile, creds)
	return nil
}

func (m *Manager) execute(ctx context.Context, a *attempt, p Profile, c Credentials) {
	// Release login-only state before waiting on a long-lived tunnel.
	connectCtx, end := context.WithTimeout(ctx, 4*time.Minute)
	link, err := m.open(connectCtx, p, c, func(challenge context.Context, retry bool) (string, error) {
		if p.Automatic {
			if retry {
				return "", Code
			}
			code, e := totp.GenerateCode(strings.TrimSpace(c.Seed), time.Now())
			if e != nil {
				return "", Invalid
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if !m.consume(a.scope, code) {
				return "", Reused
			}
			return code, nil
		}
		return m.prompt(challenge, a, retry)
	})
	c = Credentials{}
	var info Info
	if err == nil && link != nil {
		// Admit the exact resource set that will later become live.
		info = link.Info()
		info.Grants = make(map[Resource]bool, len(info.Resources))
		for _, r := range info.Resources {
			info.Grants[r] = true
		}
		if m.BeforeConnect != nil {
			err = m.BeforeConnect(connectCtx, info)
		}
	}
	end()
	m.mu.Lock()
	test := m.state.Test
	if err == nil && link == nil {
		err = Protocol
	}
	if ctx.Err() == nil && err == nil && !test {
		m.link = link
		m.state = State{Phase: "connected", Profile: p.ID, Info: info, Since: time.Now().Unix()}
		m.notify()
		m.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-link.Done():
			err = link.Err()
			if err == nil {
				err = Network
			}
		}
		m.mu.Lock()
	}
	m.link = nil
	a.code = nil
	if m.state.Phase == "connected" {
		m.state = State{Phase: "off"}
	}
	// A terminal status is also a guarantee that the previous lease has been
	// released, or that the bounded logout has finished.
	m.mu.Unlock()
	if link != nil {
		link.Close()
	}
	m.mu.Lock()
	m.state = State{Phase: "off"}
	if ctx.Err() == nil {
		if err != nil {
			m.state = State{Phase: "error", Profile: p.ID, Test: test, Failure: failure(err)}
		} else if test {
			m.state = State{Phase: "off", Profile: p.ID, Test: true, Verified: true}
		}
	}
	a.cancel()
	m.run = nil
	close(a.done)
	m.notify()
	m.mu.Unlock()
}
func (m *Manager) prompt(ctx context.Context, a *attempt, retry bool) (string, error) {
	m.mu.Lock()
	if ctx.Err() != nil || m.run != a {
		m.mu.Unlock()
		return "", context.Canceled
	}
	m.serial++
	ch := make(chan string, 1)
	a.code = ch
	ttl := m.otpTTL
	m.state.Phase = "otp"
	m.state.Challenge = m.serial
	m.state.Deadline = time.Now().Add(ttl).UnixMilli()
	if retry {
		m.state.Failure = Code
	}
	m.notify()
	m.mu.Unlock()
	timer := time.NewTimer(ttl)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-timer.C:
		return "", TimedOut
	case val := <-ch:
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return val, nil
	}
}

// Only a short-lived keyed digest is kept to prevent reusing test and login codes.
func (m *Manager) consume(profile, code string) bool {
	now := time.Now()
	for k, until := range m.used {
		if !now.Before(until) {
			delete(m.used, k)
		}
	}
	mac := hmac.New(sha256.New, m.nonce[:])
	mac.Write([]byte(profile))
	mac.Write([]byte{0})
	mac.Write([]byte(code))
	var key [32]byte
	copy(key[:], mac.Sum(nil))
	if _, exists := m.used[key]; exists {
		return false
	}
	m.used[key] = now.Add(2 * time.Minute)
	return true
}
func (m *Manager) Submit(serial uint64, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.run == nil || m.run.code == nil || m.state.Phase != "otp" || m.state.Challenge != serial {
		return Stale
	}
	if time.Now().UnixMilli() >= m.state.Deadline {
		return TimedOut
	}
	code = strings.TrimSpace(code)
	if len(code) < 1 || len(code) > 64 || strings.IndexFunc(code, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return Invalid
	}
	if !m.consume(m.run.scope, code) {
		m.state.Failure = Reused
		m.notify()
		return Reused
	}
	m.run.code <- code
	m.run.code = nil
	m.state.Phase = "connecting"
	m.state.Challenge = 0
	m.state.Deadline = 0
	m.state.Failure = ""
	m.notify()
	return nil
}
func (m *Manager) Disconnect() {
	m.mu.Lock()
	a := m.run
	if a != nil {
		a.cancel()
		m.link = nil
		a.code = nil
	}
	m.state = State{Phase: "off"}
	m.notify()
	m.mu.Unlock()
	if a != nil {
		<-a.done
	}
}

// Wake is advisory. Only a current authenticated connection may perform a
// renewal. WireGuard keeps its own handshake and keepalive policy.
func (m *Manager) Wake() {
	_, link := m.Snapshot()
	if live, ok := link.(interface{ resume() }); ok {
		live.resume()
	}
}
