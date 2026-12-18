package forward

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/proxy"
	"lanvia/internal/lab"
	"lanvia/internal/policy"
	"lanvia/internal/vpn"
)

// These fixtures use the same client-facing SOCKS listener as the application.
// A successful test requires authenticating the application protocol, receiving
// actual data, and accounting for that data on the protected exit.
func simulatedService(t *testing.T, port uint16, scene string) (net.Listener, proxy.Dialer, *Server, *lab.Gateway) {
	t.Helper()
	g, err := lab.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Shutdown)
	listener, err := g.ListenIntranet(t.Context(), port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	m := vpn.New(vpn.Open(nil))
	t.Cleanup(m.Disconnect)
	table, err := policy.Compile(policy.Config{Scene: scene, Mode: "rule", Domains: []string{"corp.test"}}, []policy.Rule{{Kind: "MATCH", Target: policy.Block}})
	if err != nil {
		t.Fatal(err)
	}
	s := start(t, &Plan{Table: table}, m)
	p := vpn.Profile{ID: "work", Name: "Sample", Type: "easyconnect", Gateway: g.URL, CA: g.CA, Username: lab.User}
	if err = m.Start(p, vpn.Credentials{Password: lab.Password}, false); err != nil {
		t.Fatal(err)
	}
	if err = m.Submit(wait(t, m, "otp").Challenge, lab.OTP); err != nil {
		t.Fatal(err)
	}
	wait(t, m, "connected")
	d, err := proxy.SOCKS5("tcp", s.Addr(), nil, &net.Dialer{Timeout: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return listener, d, s, g
}
func checkVPNBytes(t *testing.T, s *Server, g *lab.Gateway) {
	t.Helper()
	traffic := s.router.Ledger.Snapshot(true)
	v := traffic.Totals["exit:VPN"]
	if v.Up == 0 || v.Down == 0 || traffic.Total != v || g.Queries.Load() == 0 || g.Packets.Load() == 0 || g.Replies.Load() == 0 {
		t.Fatalf("incomplete protected flow, up=%d down=%d DNS=%d", v.Up, v.Down, g.Queries.Load())
	}
}
func ephemeral(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}
func serveSSH(l net.Listener, host ssh.Signer, client ssh.PublicKey) error {
	conn, err := l.Accept()
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	cfg := &ssh.ServerConfig{MaxAuthTries: 1, PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != "sample" || subtle.ConstantTimeCompare(client.Marshal(), key.Marshal()) != 1 {
			return nil, errors.New("unknown key")
		}
		return &ssh.Permissions{}, nil
	}}
	cfg.AddHostKey(host)
	server, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return err
	}
	defer server.Close()
	go ssh.DiscardRequests(reqs)
	ch := <-chans
	if ch == nil || ch.ChannelType() != "session" {
		return errors.New("session missing")
	}
	channel, requests, err := ch.Accept()
	if err != nil {
		return err
	}
	defer channel.Close()
	req := <-requests
	var payload struct{ Command string }
	if req == nil || req.Type != "exec" || ssh.Unmarshal(req.Payload, &payload) != nil || payload.Command != "lanvia-fixture" {
		return errors.New("unexpected session")
	}
	// The server has no command execution facility. It returns a fixed message.
	if err = req.Reply(true, nil); err != nil {
		return err
	}
	if _, err = io.WriteString(channel, "inside virtual network\n"); err != nil {
		return err
	}
	_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
	return err
}
func TestSSHOverProtectedTunnel(t *testing.T) {
	for _, scene := range []string{policy.Away, policy.Follow} {
		t.Run(scene, func(t *testing.T) {
			checkSSHOverProtectedTunnel(t, scene)
		})
	}
}

func checkSSHOverProtectedTunnel(t *testing.T, scene string) {
	l, d, s, g := simulatedService(t, 2222, scene)
	host, client := ephemeral(t), ephemeral(t)
	done := make(chan error, 1)
	go func() { done <- serveSSH(l, host, client.PublicKey()) }()
	addr := "git.corp.test:2222"
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(6 * time.Second))
	cfg := &ssh.ClientConfig{User: "sample", Auth: []ssh.AuthMethod{ssh.PublicKeys(client)}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey())}
	secured, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := ssh.NewClient(secured, chans, reqs)
	defer c.Close()
	session, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	response, err := session.Output("lanvia-fixture")
	if err != nil || string(response) != "inside virtual network\n" {
		t.Fatalf("SSH response invalid: %v", err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	checkVPNBytes(t, s, g)
}

func TestPostgreSQLOverProtectedTunnel(t *testing.T) {
	for _, scene := range []string{policy.Away, policy.Follow} {
		t.Run(scene, func(t *testing.T) {
			checkPostgreSQLOverProtectedTunnel(t, scene)
		})
	}
}

func checkPostgreSQLOverProtectedTunnel(t *testing.T, scene string) {
	bin := os.Getenv("LANVIA_TEST_PG_BIN")
	if bin == "" {
		t.Skip("optional: set LANVIA_TEST_PG_BIN to the directory of the PostgreSQL 18 test binaries")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("expected absolute path to the test build")
	}
	root, err := os.MkdirTemp("", "lvpg-")
	if err != nil {
		t.Fatal(err)
	}
	// macOS sockets have short path limits. Use the application-owned test directory.
	if len(root) > 76 {
		os.Remove(root)
		root, err = os.MkdirTemp("/private/tmp", "lvpg-")
		if err != nil {
			t.Fatal(err)
		}
	}
	defer os.RemoveAll(root)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	key := make([]byte, 32)
	rand.Read(key)
	pw := hex.EncodeToString(key)
	secret := filepath.Join(root, "pw")
	auth := filepath.Join(root, "pgpass")
	data := filepath.Join(root, "db")
	serverDir := filepath.Join(root, "sv")
	clientDir := filepath.Join(root, "cl")
	for _, d := range []string{serverDir, clientDir} {
		if err = os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.WriteFile(secret, []byte(pw+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(auth, []byte("*:*:postgres:lanvia_probe:"+pw+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := func(name string, args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, filepath.Join(bin, name), args...)
		c.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin", "HOME=" + root, "PGPASSFILE=" + auth, "PGCONNECT_TIMEOUT=5"}
		c.Dir = root
		return c
	}
	init := cmd("initdb", "-D", data, "--no-locale", "--encoding=UTF8", "--no-sync", "--auth=scram-sha-256", "--pwfile="+secret, "-U", "lanvia_probe")
	if buf, e := init.CombinedOutput(); e != nil {
		t.Fatalf("isolated initdb failed: %s", bytes.ReplaceAll(buf, []byte(pw), []byte("[redacted]")))
	}
	const port = 15432
	portStr := strconv.Itoa(port)
	pg := cmd("postgres", "-D", data, "-h", "", "-p", portStr, "-k", serverDir, "-c", "unix_socket_permissions=0700")
	var output bytes.Buffer
	pg.Stderr = &output
	if err = pg.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	go func() { pg.Wait(); close(stopped) }()
	defer func() {
		pg.Process.Signal(os.Interrupt)
		select {
		case <-stopped:
		case <-time.After(4 * time.Second):
			pg.Process.Kill()
			<-stopped
		}
	}()
	socket := ".s.PGSQL." + portStr
	for {
		select {
		case <-ctx.Done():
			t.Fatal("postgres not ready")
		case <-stopped:
			t.Fatalf("isolated database failed to start: %s", bytes.ReplaceAll(output.Bytes(), []byte(pw), []byte("[redacted]")))
		case <-time.After(40 * time.Millisecond):
		}
		if cmd("pg_isready", "-q", "-h", serverDir, "-p", portStr, "-U", "lanvia_probe", "-d", "postgres").Run() == nil {
			break
		}
	}
	l, d, s, g := simulatedService(t, port, scene)
	front, err := net.Listen("unix", filepath.Join(clientDir, socket))
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	fail := make(chan error, 2)
	bridge := func(from net.Listener, dial func() (net.Conn, error)) {
		in, e := from.Accept()
		if e != nil {
			fail <- e
			return
		}
		defer in.Close()
		out, e := dial()
		if e != nil {
			fail <- e
			return
		}
		defer out.Close()
		in.SetDeadline(time.Now().Add(9 * time.Second))
		out.SetDeadline(time.Now().Add(9 * time.Second))
		Bridge(in, in, out)
		fail <- nil
	}
	go bridge(l, func() (net.Conn, error) { return net.Dial("unix", filepath.Join(serverDir, socket)) })
	go bridge(front, func() (net.Conn, error) { return d.Dial("tcp", "db.corp.test:"+portStr) })
	query := "select current_user, 6 * 7, inet_server_addr() is null, current_setting('listen_addresses') = '';"
	psql := cmd("psql", "-XAtw", "-h", clientDir, "-p", portStr, "-U", "lanvia_probe", "-d", "postgres", "-c", query)
	result, e := psql.CombinedOutput()
	if e != nil || strings.TrimSpace(string(result)) != "lanvia_probe|42|t|t" {
		t.Fatal(fmt.Errorf("isolated psql failed (%v): %s", e, bytes.ReplaceAll(result, []byte(pw), []byte("[redacted]"))))
	}
	for range 2 {
		select {
		case err = <-fail:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("fixture did not finish")
		}
	}
	checkVPNBytes(t, s, g)
}
