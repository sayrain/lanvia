//go:build darwin && cgo

package capture

/*
#include <stdlib.h>
#include "peer_darwin.h"
*/
import "C"

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"lanvia/internal/build"
)

type native struct {
	*os.File
	notify   *os.File
	name     string
	physical Physical
	mu       sync.Mutex
	peer     unsafe.Pointer
	lost     chan struct{}
}

func (d *native) Name() string          { return d.name }
func (d *native) Underlay() Physical    { return d.physical }
func (d *native) Lost() <-chan struct{} { return d.lost }
func (d *native) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.peer != nil {
		d.File.Close()
		d.notify.Close()
		C.lv_close(d.peer)
		d.peer = nil
	}
	return nil
}
func status(s C.int) error {
	switch s {
	case C.LV_OK:
		return nil
	case C.LV_PERMISSION:
		return Permission
	case C.LV_CONFLICT:
		return Conflict
	case C.LV_DNS:
		return Resolver
	case C.LV_LOST:
		return Lost
	default:
		return Unsupported
	}
}
func (d *native) Commit() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.peer == nil {
		return Lost
	}
	if e := status(C.lv_commit(d.peer)); e != nil {
		return e
	}
	// Accept no active state until the default DNS resolver and the four
	// unscoped split routes have been observed. Do not log resolver contents.
	t, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()
	for t.Err() == nil {
		cmd := exec.CommandContext(t, "/usr/sbin/scutil", "--dns")
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
		output, e := cmd.Output()
		if e == nil && defaultDNS(string(output)) {
			iface, e := net.InterfaceByName(d.name)
			if e != nil {
				return Lost
			}
			_, own, e := routes(iface.Index)
			if e != nil || len(own) != 4 {
				return Conflict
			}
			return nil
		}
		select {
		case <-d.lost:
			return Lost
		case <-t.Done():
			return Resolver
		case <-time.After(120 * time.Millisecond):
		}
	}
	return Resolver
}

func defaultDNS(report string) bool {
	main, _, _ := strings.Cut(report, "DNS configuration (for scoped queries)")
	for _, section := range strings.Split(main, "resolver #")[1:] {
		if len(section) == 0 {
			continue
		}
		used := false
		for _, line := range strings.Split(section, "\n") {
			field, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			switch key := strings.TrimSpace(field); {
			case key == "domain" && strings.TrimSpace(value) != "":
				return false
			case strings.HasPrefix(key, "nameserver["):
				switch strings.TrimSpace(value) {
				case "198.18.0.1", "fd7a:6c61:6e76:6961::1":
					used = true
				default:
					return false
				}
			}
		}
		return used
	}
	return false
}

func bindPhysical(ctx context.Context, index int, network string, ap netip.AddrPort) (net.Conn, error) {
	iface, e := net.InterfaceByIndex(index)
	if e != nil || !physicalName.MatchString(iface.Name) || iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
		return nil, Lost
	}
	dialer := net.Dialer{Timeout: 8 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) {
			if ap.Addr().Is4() {
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
			} else {
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
			}
		}); e != nil {
			return e
		}
		return err
	}}
	return dialer.DialContext(ctx, network, ap.String())
}

var physicalName = regexp.MustCompile("^en[0-9]+$")
var splitPrefixes = []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"}

func prefixOf(r *route.RouteMessage) (netip.Prefix, bool) {
	if r.Flags&unix.RTF_UP == 0 || r.Flags&(unix.RTF_IFSCOPE|unix.RTF_MULTICAST|unix.RTF_BROADCAST|unix.RTF_LLINFO|unix.RTF_WASCLONED) != 0 ||
		len(r.Addrs) <= unix.RTAX_DST {
		return netip.Prefix{}, false
	}
	var a netip.Addr
	switch address := r.Addrs[unix.RTAX_DST].(type) {
	case *route.Inet4Addr:
		a = netip.AddrFrom4(address.IP)
	case *route.Inet6Addr:
		a = netip.AddrFrom16(address.IP)
	default:
		return netip.Prefix{}, false
	}
	bits := a.BitLen()
	if r.Flags&unix.RTF_HOST == 0 {
		var mask net.IPMask
		if len(r.Addrs) > unix.RTAX_NETMASK {
			switch m := r.Addrs[unix.RTAX_NETMASK].(type) {
			case *route.Inet4Addr:
				mask = m.IP[:]
			case *route.Inet6Addr:
				mask = m.IP[:]
			}
		}
		n, size := mask.Size()
		if size != bits || n == 0 {
			return netip.Prefix{}, false
		}
		bits = n
	}
	if bits > 1 && (!a.IsGlobalUnicast() || a.Is4In6()) {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, bits).Masked(), true
}

// No routing socket is opened for writing. Ignore link-local neighbor cache
// entries and scoped routes; retain every more-specific unscoped exception.
func routes(own int) ([]netip.Prefix, map[string]bool, error) {
	raw, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, nil, Conflict
	}
	list, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return nil, nil, Conflict
	}
	routes := []netip.Prefix{}
	observed := map[string]bool{}
	for _, message := range list {
		r, ok := message.(*route.RouteMessage)
		if !ok {
			continue
		}
		p, ok := prefixOf(r)
		if !ok {
			continue
		}
		if r.Index == own && own != 0 {
			if slices.Contains(splitPrefixes, p.String()) {
				observed[p.String()] = true
			}
			continue
		}
		if p.Bits() <= 1 || Synthetic(p.Addr()) {
			return nil, nil, Conflict
		}
		if iface, e := net.InterfaceByIndex(r.Index); e == nil && (strings.HasPrefix(iface.Name, "utun") || strings.HasPrefix(iface.Name, "tun")) {
			return nil, nil, Conflict
		}
		routes = append(routes, p)
	}
	return routes, observed, nil
}

// Request is only used after the app has obtained a one-operation authorization.
// The service name is embedded by the builder. The caller supplies a digest,
// never a path, a signing expression or an XPC address.
func Request(hash string, ticket []byte) (Device, error) {
	decoded, e := hex.DecodeString(hash)
	if e != nil || len(decoded) != 20 || len(ticket) != C.LV_AUTH_BYTES || build.BundleID == "" {
		return nil, Permission
	}
	local, _, e := routes(0)
	if e != nil {
		return nil, e
	}
	label := build.BundleID + ".network"
	service := C.CString(label)
	req := C.CString(`identifier "` + label + `" and cdhash H"` + hash + `"`)
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(req))
	var connection C.lv_link
	result := C.lv_open(&connection, service, req, unsafe.Pointer(&ticket[0]))
	clear(ticket)
	if err := status(result); err != nil {
		return nil, err
	}
	d := &native{File: os.NewFile(uintptr(connection.device), "packet-interface"), name: C.GoString(&connection.name[0]),
		peer: connection.client, physical: Physical{V4: int(connection.v4), V6: int(connection.v6), Local: local, Bind: bindPhysical},
		notify: os.NewFile(uintptr(connection.wake), "lease"), lost: make(chan struct{})}
	for i := 0; i < int(connection.count); i++ {
		a, e := netip.ParseAddr(C.GoString(&connection.dns[i][0]))
		if e != nil {
			d.Close()
			return nil, Resolver
		}
		d.physical.DNS = append(d.physical.DNS, a)
	}
	go func() {
		var b [1]byte
		d.notify.Read(b[:])
		close(d.lost)
	}()
	return d, nil
}
