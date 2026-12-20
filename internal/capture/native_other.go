//go:build !darwin || !cgo

package capture

import (
	"context"
	"net"
	"time"
)

type SystemProxyLease interface {
	Done() <-chan struct{}
	Changed() bool
	Close() error
}

func Request(hash string, ticket []byte) (Device, error)          { return nil, Unsupported }
func RequestSystemProxy(hash string, port uint16) (SystemProxyLease, error) { return nil, Unsupported }
func IdentifyService(hash string) error                                     { return Unsupported }
func Preflight() error                                                      { return Unsupported }
func PhysicalDial(ctx context.Context, network, endpoint string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, endpoint)
}
