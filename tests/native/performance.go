package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// Out-of-process load is intentionally excluded from app/child accounting.
func echo(ctx context.Context, dir string) error {
	var endpoint netip.AddrPort
	for {
		data, err := os.ReadFile(filepath.Join(dir, "endpoint"))
		if err == nil {
			endpoint, err = netip.ParseAddrPort(string(data))
			if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 {
				return errors.New("expected loopback")
			}
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(80 * time.Millisecond):
		}
	}
	c, err := net.DialTimeout("tcp", endpoint.String(), 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(25 * time.Second))
	if _, err = io.WriteString(c, "CONNECT perf.corp.test:443 HTTP/1.1\r\nHost: perf.corp.test:443\r\n\r\n"); err != nil {
		return err
	}
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || res.StatusCode != 200 {
		return errors.New("load tunnel unavailable")
	}
	send := bytes.Repeat([]byte("Lanvia01"), 8192)
	got := make([]byte, len(send))
	start := time.Now()
	for i := 0; i < 320; i++ {
		send[0] = byte(i)
		if _, err = c.Write(send); err != nil {
			return err
		}
		if _, err = io.ReadFull(br, got); err != nil || !bytes.Equal(send, got) {
			return errors.New("echo mismatch")
		}
		time.Sleep(time.Until(start.Add(time.Second * time.Duration(i+1) / 16)))
	}
	return nil
}
