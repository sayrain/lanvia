//go:build !darwin || !cgo

package engine

import "net/netip"

func processName(netip.AddrPort, netip.AddrPort, string) string { return "" }
