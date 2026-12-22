//go:build darwin && cgo

package engine

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The child owns a connected socket so the lookup cannot match the engine itself.
func TestSocketChild(t *testing.T) {
	endpoint := os.Getenv("LANVIA_TEST_PEER")
	if endpoint == "" {
		return
	}
	addr, err := netip.ParseAddrPort(endpoint)
	network := os.Getenv("LANVIA_TEST_PROTOCOL")
	if err != nil || !addr.Addr().IsLoopback() || (network != "tcp" && network != "udp") {
		t.Fatal("invalid test peer")
	}
	c, err := net.DialTimeout(network, endpoint, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Println(c.LocalAddr())
	io.Copy(io.Discard, os.Stdin)
}

func TestSocketIdentity(t *testing.T) {
	for _, family := range []string{"4", "6"} {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(network+family, func(t *testing.T) {
				endpoint := "127.0.0.1:0"
				if family == "6" {
					endpoint = "[::1]:0"
				}
				if network == "tcp" {
					listener, err := net.Listen(network+family, endpoint)
					if err != nil {
						t.Fatal(err)
					}
					defer listener.Close()
					endpoint = listener.Addr().String()
				} else {
					packet, err := net.ListenPacket(network+family, endpoint)
					if err != nil {
						t.Fatal(err)
					}
					defer packet.Close()
					endpoint = packet.LocalAddr().String()
				}
				exe, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				proc := exec.Command(exe, "-test.run=^TestSocketChild$")
				proc.Env = append(os.Environ(), "LANVIA_TEST_PEER="+endpoint, "LANVIA_TEST_PROTOCOL="+network, "GORACE=atexit_sleep_ms=0")
				stream, err := proc.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				release, err := proc.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err = proc.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() { release.Close(); proc.Wait() }()
				line, err := bufio.NewReader(stream).ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
				src, err := netip.ParseAddrPort(strings.TrimSpace(line))
				if err != nil {
					t.Fatal(err)
				}
				dst := netip.MustParseAddrPort(endpoint)
				found, foundPath := processIdentity(src, dst, network)
				if !strings.HasPrefix(found, "engine.test") {
					t.Fatalf("child process lookup failed %q", found)
				}
				wantPath, _ := filepath.EvalSymlinks(exe)
				gotPath, _ := filepath.EvalSymlinks(foundPath)
				if foundPath == "" || !strings.HasPrefix(foundPath, "/") || (wantPath != "" && gotPath != wantPath) {
					t.Fatalf("child process path mismatch: got %q want %q", foundPath, exe)
				}
				before := time.Now()
				for range 50 {
					if processName(src, dst, network) != found {
						t.Fatal("unstable owner")
					}
				}
				t.Logf("recent PID lookup %s", time.Since(before)/50)
				wrong := netip.AddrPortFrom(dst.Addr(), dst.Port()^1)
				if processName(src, wrong, network) != "" {
					t.Fatal("different destination matched")
				}
				if processName(src, dst, map[string]string{"tcp": "udp", "udp": "tcp"}[network]) != "" {
					t.Fatal("different protocol matched")
				}
			})
		}
	}
}
