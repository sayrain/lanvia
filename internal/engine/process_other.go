//go:build !darwin || !cgo

package engine

import "net/netip"

func systemFeedProxy(string) uint16 { return 0 }

func processName(netip.AddrPort, netip.AddrPort, string) string { return "" }
