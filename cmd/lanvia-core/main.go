package main

import (
	"context"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"lanvia/internal/engine"
)

func main() {
	if os.Geteuid() == 0 || len(os.Args) != 2 || os.Args[1] != "--stdio" {
		os.Exit(2)
	}
	input, err := os.Stdin.Stat()
	if err != nil || input.Mode()&os.ModeNamedPipe == 0 {
		os.Exit(2)
	}
	output, err := os.Stdout.Stat()
	if err != nil || output.Mode()&os.ModeNamedPipe == 0 {
		os.Exit(2)
	}
	log.SetOutput(io.Discard)
	dir, e := os.UserConfigDir()
	if e != nil {
		os.Exit(3)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	engine.Serve(ctx, os.Stdin, os.Stdout, filepath.Join(dir, "Lanvia"))
}
