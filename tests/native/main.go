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
	if len(os.Args) == 3 && os.Args[2] == "--offline-auth" {
		// 分别验证带延迟（稳定覆盖旧空闲/旧连接帧竞态）与零延迟（A06 无验证码快速认证）两种无验证码场景。
		for _, delayMs := range []int64{60, 0} {
			if err := verifyOfflineNoChallenge(os.Args[1], delayMs); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		for _, delivered := range []bool{false, true} {
			if err := verifyOffline(os.Args[1], delivered); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		return
	}
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func verifyOfflineNoChallenge(binary string, delayMs int64) error {
	g, err := lab.New()
	if err != nil {
		return err
	}
	defer g.Shutdown()
	g.NoChallenge.Store(true)
	g.LoginDelayMs.Store(delayMs)
	data, err := json.Marshal(map[string]any{
		"gateway": g.URL, "ca": g.CA, "username": lab.User, "password": lab.Password,
		"noChallenge": true,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--offline-auth")
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.CombinedOutput()
	if bytes.Contains(out, []byte(lab.Password)) {
		return fmt.Errorf("credential in no-challenge(delay=%dms) QA output", delayMs)
	}
	os.Stdout.Write(out)
	if err != nil {
		return err
	}
	if !bytes.Contains(out, []byte("Offline verification passed")) || g.Logins.Load() < 14 || g.Verifications.Load() != 0 {
		return fmt.Errorf("unexpected no-challenge(delay=%dms) authentication flow login=%d logout=%d channels=%d verifications=%d",
			delayMs, g.Logins.Load(), g.Logouts.Load(), g.Channels.Load(), g.Verifications.Load())
	}
	return nil
}

func verifyOffline(binary string, delivered bool) error {
	g, err := lab.New()
	if err != nil {
		return err
	}
	defer g.Shutdown()
	g.Delivered.Store(delivered)
	extraOTPs := []string{"524379", "524380", "524381", "524382", "524383", "524384"}
	g.ExtraOTPs = map[string]bool{}
	for _, code := range extraOTPs {
		g.ExtraOTPs[code] = true
	}
	data, err := json.Marshal(map[string]any{
		"gateway": g.URL, "ca": g.CA, "username": lab.User, "password": lab.Password,
		"otp": lab.OTP, "extraOtps": extraOTPs, "delivered": delivered,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--offline-auth")
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.CombinedOutput()
	if bytes.Contains(out, []byte(lab.OTP)) || bytes.Contains(out, []byte(lab.Password)) {
		return fmt.Errorf("credential in QA output")
	}
	for _, code := range extraOTPs {
		if bytes.Contains(out, []byte(code)) {
			return fmt.Errorf("extra OTP in QA output")
		}
	}
	os.Stdout.Write(out)
	if err != nil {
		return err
	}
	if !bytes.Contains(out, []byte("Offline verification passed")) || g.Logins.Load() != 10 || g.Logouts.Load() != 10 ||
		g.Channels.Load() != 21 || delivered && g.Verifications.Load() != 8 {
		return fmt.Errorf("unexpected authentication flow login=%d logout=%d channels=%d verifications=%d", g.Logins.Load(), g.Logouts.Load(), g.Channels.Load(), g.Verifications.Load())
	}
	return nil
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
