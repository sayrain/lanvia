// Execute the QA-only native test harness against a disposable loopback portal.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"lanvia/internal/lab"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	g, err := lab.New()
	if err != nil {
		return err
	}
	defer g.Shutdown()
	lockState, _ := exec.Command("/usr/sbin/ioreg", "-n", "Root", "-d", "1").Output()
	locked := bytes.Contains(lockState, []byte(`"CGSSessionScreenIsLocked"=Yes`))
	measure := os.Getenv("LANVIA_MEASURE") == "1"
	deadline := 95 * time.Second
	if measure {
		deadline = 155 * time.Second
	}
	data, _ := json.Marshal(map[string]any{"measure": measure, "locked": locked, "gateway": g.URL, "ca": g.CA, "username": lab.User, "password": lab.Password, "otp": lab.OTP})
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	app := filepath.Clean(filepath.Join(os.Args[1], "../../.."))
	dir := filepath.Dir(app)
	fifo, stdout, stderr := filepath.Join(dir, "test-input"), filepath.Join(dir, "result"), filepath.Join(dir, "diagnostics")
	if err = syscall.Mkfifo(fifo, 0600); err != nil {
		return err
	}
	go func() {
		writer, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err == nil {
			writer.Write(data)
			writer.Close()
		}
	}()
	cmd := exec.CommandContext(ctx, "/usr/bin/open", "-n", "-W", "--stdin", fifo, "--stdout", stdout, "--stderr", stderr, app)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	done := make(chan error, 1)
	if measure {
		go func() { done <- echo(ctx, dir) }()
	}
	start := time.Now()
	err = cmd.Run()
	b, _ := os.ReadFile(stdout)
	os.Stdout.Write(b)
	stderrData, _ := os.ReadFile(stderr)
	os.Stderr.Write(stderrData)
	if err != nil {
		return err
	}
	if !bytes.Contains(b, []byte("shared status passed")) {
		return fmt.Errorf("UI assertions failed")
	}
	if measure {
		if err := <-done; err != nil {
			return err
		}
		if g.Queries.Load() < 1 || g.Packets.Load() < 1000 {
			return fmt.Errorf("no tunnel traffic")
		}
		fmt.Println("load 20 MiB each direction, DNS requests", g.Queries.Load(), "packets", g.Packets.Load())
	}
	if g.Logins.Load() != 2 || g.Logouts.Load() != 2 || g.Channels.Load() != 3 || g.Renewals.Load() != 1 {
		return fmt.Errorf("unexpected gateway counters login=%d logout=%d channels=%d renewals=%d", g.Logins.Load(), g.Logouts.Load(), g.Channels.Load(), g.Renewals.Load())
	}
	if locked {
		fmt.Println("PENDING: foreground key-window assertion requires an unlocked Mac")
	}
	fmt.Printf("Native flow passed · %.2fs · 2 logins, 2 logouts, 3 tunnel channels, 1 renewal\n", time.Since(start).Seconds())
	return nil
}
