//go:build !darwin || !cgo

package capture

import (
	"context"
	"net"
	"time"
)

type SystemProxyLease interface {
	Done() <-chan struct{}
	Recovery() <-chan struct{}
	Changed() bool
	RecoveryFailed() bool
	Restored() bool
	Outcome() ProxyRecoverOutcome
	Close() error
}

func Request(hash string) (Device, error)                                   { return nil, Unsupported }
func RequestSystemProxy(hash string, port uint16) (SystemProxyLease, error) { return nil, Unsupported }
func RecoverSystemProxy(hash string, expectedPort uint16) (ProxyRecoverResult, error) {
	return ProxyRecoverResult{Outcome: ProxyRecoverUnconfirmed}, Unsupported
}
func IdentifyService(hash string) error { return Unsupported }
func UpgradeService(hash string) error  { return Unsupported }
func InspectLiveSystemProxy(expectedPort uint16) ProxyRecoverResult {
	return ProxyRecoverResult{Outcome: ProxyRecoverUnconfirmed}
}
func Preflight() error                                                      { return Unsupported }
func PhysicalDial(ctx context.Context, network, endpoint string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, endpoint)
}
