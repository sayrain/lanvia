//go:build darwin && cgo

package capture

/*
#cgo darwin LDFLAGS: -framework SystemConfiguration -framework CoreFoundation
#include <stdlib.h>
#include "peer_darwin.h"
#include "routes_darwin.h"
*/
import "C"

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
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
	changes  chan struct{}
	revision atomic.Uint64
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
		return noResolvers
	case C.LV_IDENTITY:
		return identity
	case C.LV_PATH:
		return physicalPath
	case C.LV_INTERFACE:
		return interfaceSetup
	case C.LV_INSTALL_ROUTE:
		return routeWrite
	case C.LV_INSTALL_DNS:
		return dnsPublish
	case C.LV_BUSY:
		return leaseBusy
	case C.LV_RECOVERY:
		return ProxyRecovery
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
	// Check before changing anything, and again with the real split in
	// place. A virtual default DNS and a complete split alone do not prove
	// that IP_BOUND_IF can still use a physical default.
	if _, e := routes(0, d.physical); e != nil {
		return e
	}
	if e := status(C.lv_commit(d.peer)); e != nil {
		return e
	}
	_, err := d.verify(context.Background(), d.physical)
	return err
}

func (d *native) verify(ctx context.Context, p Physical) ([]netip.Prefix, error) {
	t, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	var failure error = dnsVerify
	for t.Err() == nil {
		cmd := exec.CommandContext(t, "/usr/sbin/scutil", "--dns")
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
		output, e := cmd.Output()
		failure = dnsVerify
		if e == nil && defaultDNS(string(output)) {
			iface, err := net.InterfaceByName(d.name)
			if err != nil {
				return nil, Lost
			}
			local, err := routes(iface.Index, p)
			if err == nil {
				return local, nil
			}
			if !errors.Is(err, incompleteRoutes) && !errors.Is(err, physicalPath) {
				return nil, err
			}
			failure = err
		}
		select {
		case <-d.lost:
			return nil, Lost
		case <-t.Done():
			return nil, failure
		case <-time.After(120 * time.Millisecond):
		}
	}
	return nil, failure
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
var splitPrefixes = func() []string {
	prefixes := make([]string, C.LV_ROUTE_COUNT)
	for i := range prefixes {
		prefixes[i] = C.GoString(C.lv_route_prefix(C.uint(i)))
	}
	return prefixes
}()

// networkRequirement 构造 XPC 对端代码签名要求：证书签名构建时锚定证书叶指纹，ad hoc 构建时锚定精确 CDHash。
func networkRequirement(label, hash string) string {
	if len(build.CertLeaf) == 40 {
		return `identifier "` + label + `" and certificate leaf = H"` + build.CertLeaf + `"`
	}
	return `identifier "` + label + `" and cdhash H"` + hash + `"`
}

// Request 在后台网络服务就绪后直接经强签名 XPC 申请虚拟网卡，并校验服务端协议代次。
func Request(hash string) (Device, error) {
	decoded, e := hex.DecodeString(hash)
	if e != nil || len(decoded) != 20 || build.BundleID == "" {
		return nil, Permission
	}
	local, e := routes(0, Physical{})
	if e != nil {
		return nil, e
	}
	label := build.BundleID + ".network"
	service := C.CString(label)
	req := C.CString(networkRequirement(label, hash))
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(req))
	var connection C.lv_link
	var proto C.uint
	result := C.lv_open(&connection, service, req, &proto)
	if err := status(result); err != nil {
		if result == C.LV_UNSUPPORTED && proto < C.LV_PROTO_REV {
			return nil, serviceOutdated
		}
		if err == Lost {
			return nil, serviceDown
		}
		return nil, err
	}
	d := &native{File: os.NewFile(uintptr(connection.device), "packet-interface"), name: C.GoString(&connection.name[0]),
		peer: connection.client, changes: make(chan struct{}, 1),
		notify: os.NewFile(uintptr(connection.wake), "lease"), lost: make(chan struct{})}
	d.physical, e = d.decodePath(&connection, 0)
	if e != nil {
		d.Close()
		return nil, e
	}
	d.physical.Local = local
	go d.watchPath()
	return d, nil
}

// SystemProxyLease 表示由特权网络服务托管的免密系统代理租约。
type SystemProxyLease interface {
	Done() <-chan struct{}
	Recovery() <-chan struct{}
	Changed() bool
	RecoveryFailed() bool
	Restored() bool
	Outcome() ProxyRecoverOutcome
	Close() error
}

// DecodeRecoverOutcome 将 C 层 lv_recover_outcome 常量映射为 Go 侧明确恢复语义。
func DecodeRecoverOutcome(code uint32) ProxyRecoverOutcome {
	switch code {
	case C.LV_RECOVER_RESTORED:
		return ProxyRecoverRestored
	case C.LV_RECOVER_NO_RECORD_CLEAN:
		return ProxyRecoverNoRecordClean
	case C.LV_RECOVER_NO_RECORD_RESIDUAL:
		return ProxyRecoverResidual
	case C.LV_RECOVER_EXTERNAL_CHANGED:
		return ProxyRecoverExternalChanged
	default:
		return ProxyRecoverUnconfirmed
	}
}

type nativeProxyLease struct {
	mu             sync.Mutex
	active         bool
	restoreFn      func() (C.int, C.uint)
	dropFn         func()
	notify         *os.File
	done           chan struct{}
	recoveryCh     chan struct{}
	changed        atomic.Bool
	recoveryFailed atomic.Bool
	restored       atomic.Bool
	outcome        atomic.Uint32
}

func newNativeProxyLease(notify *os.File, restoreFn func() (C.int, C.uint), dropFn func()) *nativeProxyLease {
	l := &nativeProxyLease{
		active:     true,
		restoreFn:  restoreFn,
		dropFn:     dropFn,
		notify:     notify,
		done:       make(chan struct{}),
		recoveryCh: make(chan struct{}, 1),
	}
	go l.watchEvents()
	return l
}

// NewPipeProxyLease 使用与生产 RequestSystemProxy 相同的事件管道读取与 Close 状态机，
// 供跨语言 XPC 集成测试在不提升权限的前提下直接驱动真实 nativeProxyLease 逻辑。
func NewPipeProxyLease(notify *os.File, restore func() (int, uint32), drop func()) SystemProxyLease {
	return newNativeProxyLease(notify, func() (C.int, C.uint) {
		if restore == nil {
			return C.LV_OK, C.LV_RECOVER_RESTORED
		}
		st, out := restore()
		return C.int(st), C.uint(out)
	}, drop)
}

func (l *nativeProxyLease) watchEvents() {
	defer close(l.done)
	var b [1]byte
	for {
		n, err := l.notify.Read(b[:])
		if n == 1 {
			switch b[0] {
			case 2:
				l.changed.Store(true)
			case 3:
				l.recoveryFailed.Store(true)
				select {
				case l.recoveryCh <- struct{}{}:
				default:
				}
				// 不提前退出循环：继续等待后台自动恢复成功后推送的字节 4（proxyRestored）。
			case 4:
				l.outcome.Store(C.LV_RECOVER_RESTORED)
				l.restored.Store(true)
				l.recoveryFailed.Store(false)
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (l *nativeProxyLease) dropLocked() {
	if !l.active {
		return
	}
	l.active = false
	if l.notify != nil {
		_ = l.notify.Close()
	}
	if l.dropFn != nil {
		l.dropFn()
	}
}

func (l *nativeProxyLease) Done() <-chan struct{}     { return l.done }
func (l *nativeProxyLease) Recovery() <-chan struct{} { return l.recoveryCh }
func (l *nativeProxyLease) Changed() bool             { return l.changed.Load() }
func (l *nativeProxyLease) RecoveryFailed() bool      { return l.recoveryFailed.Load() }
func (l *nativeProxyLease) Restored() bool            { return l.restored.Load() }
func (l *nativeProxyLease) Outcome() ProxyRecoverOutcome {
	return DecodeRecoverOutcome(l.outcome.Load())
}
func (l *nativeProxyLease) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.restored.Load() {
		l.outcome.Store(C.LV_RECOVER_RESTORED)
		l.dropLocked()
		l.recoveryFailed.Store(false)
		return nil
	}
	if !l.active {
		if l.recoveryFailed.Load() {
			return ProxyRecovery
		}
		return nil
	}
	// 先显式请求恢复；仅当返回 LV_RECOVERY 时保留 XPC 通道供后续安全重试及接收后台自动恢复完成的通知。
	st, outcome := l.restoreFn()
	if st == C.LV_RECOVERY {
		l.recoveryFailed.Store(true)
		return ProxyRecovery
	}
	if st == C.LV_OK {
		// LV_OK 仅代表请求送达，绝不把缺少 outcome（旧版服务）或 clean/external/residual/unconfirmed 一律误判为 restored。
		l.outcome.Store(uint32(outcome))
		switch outcome {
		case C.LV_RECOVER_RESTORED:
			l.recoveryFailed.Store(false)
			l.restored.Store(true)
		case C.LV_RECOVER_EXTERNAL_CHANGED:
			l.changed.Store(true)
			l.recoveryFailed.Store(false)
			l.restored.Store(false)
		case C.LV_RECOVER_NO_RECORD_CLEAN:
			l.recoveryFailed.Store(false)
			l.restored.Store(false)
		default:
			l.restored.Store(false)
		}
		l.dropLocked()
		return nil
	}
	// 若返回 LV_LOST / LV_PERMISSION，先短暂等待事件管道排空（最多 150ms），
	// 仅当服务端明确送达 proxyRestored 通知（或第三方变更后的正常断链）才确认为恢复完成，绝不盲目把错误当成功。
	if st == C.LV_LOST || st == C.LV_PERMISSION {
		select {
		case <-l.done:
		case <-time.After(150 * time.Millisecond):
		}
	}
	l.dropLocked()
	if l.restored.Load() {
		l.outcome.Store(C.LV_RECOVER_RESTORED)
		l.recoveryFailed.Store(false)
		return nil
	}
	if l.changed.Load() && st == C.LV_LOST {
		l.outcome.Store(C.LV_RECOVER_EXTERNAL_CHANGED)
		return nil
	}
	if l.recoveryFailed.Load() {
		return ProxyRecovery
	}
	return status(st)
}

func RequestSystemProxy(hash string, port uint16) (SystemProxyLease, error) {
	decoded, e := hex.DecodeString(hash)
	if e != nil || len(decoded) != 20 || port < 1024 || build.BundleID == "" {
		return nil, Permission
	}
	label := build.BundleID + ".network"
	service := C.CString(label)
	req := C.CString(networkRequirement(label, hash))
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(req))
	var link C.lv_proxy_link
	var proto C.uint
	result := C.lv_proxy_open(&link, service, req, C.uint(port), &proto)
	if err := status(result); err != nil {
		if result == C.LV_UNSUPPORTED && proto < C.LV_PROTO_REV {
			return nil, serviceOutdated
		}
		if err == Lost {
			return nil, serviceDown
		}
		return nil, err
	}
	peer := link.client
	return newNativeProxyLease(
		os.NewFile(uintptr(link.wake), "proxy-lease"),
		func() (C.int, C.uint) {
			var outcome C.uint
			st := C.lv_proxy_restore(peer, &outcome)
			return st, outcome
		},
		func() {
			C.lv_proxy_drop(peer)
		},
	), nil
}

// RecoverSystemProxy 向已签名校验的后台网络服务权威查询或触发待恢复系统代理记录的清理。
// 严格返回后台真实核查结果：区分恢复成功、无记录且已清理、无记录但存在残留、外部已修改与无法确认。
func RecoverSystemProxy(hash string, expectedPort uint16) (ProxyRecoverResult, error) {
	decoded, e := hex.DecodeString(hash)
	if e != nil || len(decoded) != 20 || build.BundleID == "" {
		return ProxyRecoverResult{Outcome: ProxyRecoverUnconfirmed}, Permission
	}
	label := build.BundleID + ".network"
	service := C.CString(label)
	req := C.CString(networkRequirement(label, hash))
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(req))
	var outcome C.uint
	var residualPort C.uint
	result := C.lv_proxy_recover(service, req, C.uint(expectedPort), &outcome, &residualPort)
	err := status(result)
	if err == Lost {
		return ProxyRecoverResult{Outcome: ProxyRecoverUnconfirmed}, serviceDown
	}
	if err != nil {
		return ProxyRecoverResult{Outcome: ProxyRecoverUnconfirmed}, err
	}
	return ProxyRecoverResult{
		Outcome:      DecodeRecoverOutcome(uint32(outcome)),
		ResidualPort: uint16(residualPort),
	}, nil
}

// IdentifyService 只读验证已登记的后台网络服务是否存活、签名匹配且协议代次兼容。
// 绝不创建虚拟网卡、不改路由或系统代理，也不触发系统密码弹窗。
func IdentifyService(hash string) error {
	decoded, e := hex.DecodeString(hash)
	if e != nil || len(decoded) != 20 || build.BundleID == "" {
		return Permission
	}
	label := build.BundleID + ".network"
	service := C.CString(label)
	req := C.CString(networkRequirement(label, hash))
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(req))
	var proto C.uint
	var helperBuild C.uint
	result := C.lv_identify(service, req, &proto, &helperBuild)
	if result == C.LV_OK || result == C.LV_BUSY {
		if proto < C.LV_PROTO_REV {
			return serviceOutdated
		}
		if result == C.LV_BUSY {
			return leaseBusy
		}
		return nil
	}
	err := status(result)
	if err == Lost {
		return serviceDown
	}
	return err
}

// UpgradeService 请求已支持协议代次 >= 2 的后台网络服务执行五重强验签防降级自更新。
func UpgradeService(hash string) error {
	decoded, e := hex.DecodeString(hash)
	if e != nil || len(decoded) != 20 || build.BundleID == "" {
		return Permission
	}
	label := build.BundleID + ".network"
	service := C.CString(label)
	req := C.CString(networkRequirement(label, hash))
	defer C.free(unsafe.Pointer(service))
	defer C.free(unsafe.Pointer(req))
	result := C.lv_upgrade(service, req)
	err := status(result)
	if err == Lost {
		return serviceDown
	}
	return err
}

// InspectLiveSystemProxy 只读检查当前系统运行态代理配置（含 __SCOPED__），用于在旧服务协议不兼容或失联时安全脱困。
func InspectLiveSystemProxy(expectedPort uint16) ProxyRecoverResult {
	var outcome C.uint
	var residualPort C.uint
	C.lv_inspect_live_proxy(C.uint(expectedPort), &outcome, &residualPort)
	return ProxyRecoverResult{
		Outcome:      DecodeRecoverOutcome(uint32(outcome)),
		ResidualPort: uint16(residualPort),
	}
}

// primaryPhysicalIndices 从系统路由表读取默认 IPv4/IPv6 对应的物理网卡索引，用于企业 VPN 预绑定物理出口。
func primaryPhysicalIndices() (v4, v6 int) {
	raw, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return 0, 0
	}
	list, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return 0, 0
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0, 0
	}
	names := make(map[int]string, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0 && physicalName.MatchString(iface.Name) {
			names[iface.Index] = iface.Name
		}
	}
	for _, m := range list {
		r, ok := m.(*route.RouteMessage)
		if !ok || r.Flags&unix.RTF_IFSCOPE != 0 || r.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 {
			continue
		}
		p, ok := routeNetwork(r)
		if !ok || p.Bits() != 0 || names[r.Index] == "" {
			continue
		}
		if p.Addr().Is4() && v4 == 0 {
			v4 = r.Index
		} else if p.Addr().Is6() && v6 == 0 {
			v6 = r.Index
		}
	}
	return v4, v6
}

// PhysicalDial 将企业 VPN 网关连接预绑定至当前物理网卡（IP_BOUND_IF），使已连 VPN 后开启 TUN 不会发生隧道回环。
// 对回环地址（本地测试网关）或无物理默认路由时平滑回退至默认拨号器。
func PhysicalDial(ctx context.Context, network, endpoint string) (net.Conn, error) {
	plain := (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return plain(ctx, network, endpoint)
	}
	v4, v6 := primaryPhysicalIndices()
	if v4 == 0 && v6 == 0 {
		return plain(ctx, network, endpoint)
	}
	var ips []netip.Addr
	if a, e := netip.ParseAddr(host); e == nil {
		ips = []netip.Addr{a.Unmap()}
	} else {
		resolved, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if e != nil || len(resolved) == 0 {
			return plain(ctx, network, endpoint)
		}
		ips = resolved
	}
	port, e := net.LookupPort(network, portStr)
	if e != nil || port <= 0 || port > 65535 {
		return plain(ctx, network, endpoint)
	}
	candidates := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.IsLoopback() || !ip.IsGlobalUnicast() {
			return plain(ctx, network, endpoint)
		}
		if (ip.Is4() && v4 > 0) || (!ip.Is4() && v6 > 0) {
			candidates = append(candidates, ip)
		}
	}
	if len(candidates) > 0 {
		conn, _, dialErr := dialHappy(ctx, candidates, func(c context.Context, ip netip.Addr) (net.Conn, error) {
			idx := v6
			proto := network
			if ip.Is4() {
				idx = v4
				if proto == "tcp" || proto == "udp" {
					proto += "4"
				}
			} else if proto == "tcp" || proto == "udp" {
				proto += "6"
			}
			return bindPhysical(c, idx, proto, netip.AddrPortFrom(ip, uint16(port)))
		})
		if dialErr == nil && conn != nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return plain(ctx, network, endpoint)
}

// No IPC, authorization or network traffic. Repeat this check in Request and
// Commit because the route table may change during the authorization dialog.
func Preflight() error {
	_, err := routes(0, Physical{})
	return err
}

func (d *native) decodePath(link *C.lv_link, rev uint64) (Physical, error) {
	p := Physical{revision: rev, V4: int(link.v4), V6: int(link.v6)}
	for i := 0; i < int(link.count); i++ {
		a, err := netip.ParseAddr(C.GoString(&link.dns[i][0]))
		if err == nil {
			p.DNS = append(p.DNS, a)
		}
	}
	if err := p.resolverError(); err != nil {
		return Physical{}, err
	}
	// An in-flight plan cannot open a new socket on a stale network.
	p.Bind = func(ctx context.Context, index int, network string, ep netip.AddrPort) (net.Conn, error) {
		if rev != d.revision.Load() {
			return nil, pathChanged
		}
		select {
		case <-d.lost:
			return nil, Lost
		default:
		}
		conn, err := bindPhysical(ctx, index, network, ep)
		if err == nil && rev != d.revision.Load() {
			conn.Close()
			return nil, pathChanged
		}
		return conn, err
	}
	return p, nil
}
func (d *native) watchPath() {
	defer close(d.lost)
	var b [1]byte
	for {
		if n, err := d.notify.Read(b[:]); err != nil || n != 1 || b[0] != 1 {
			return
		}
		d.revision.Add(1)
		select {
		case d.changes <- struct{}{}:
		default:
		}
	}
}
func (d *native) Changes() <-chan struct{} { return d.changes }

// Keep the original, authenticated lease. A path read does not create an
// interface or write routes. Wait only for incomplete SystemConfiguration
// snapshots; identity, routing conflict and ownership failures are terminal.
func (d *native) Refresh(ctx context.Context) (Physical, error) {
	var failure error = pathChanged
	for {
		select {
		case <-ctx.Done():
			return Physical{}, failure
		case <-d.lost:
			return Physical{}, Lost
		case <-time.After(200 * time.Millisecond):
		}
		// A wake or an unreachable error may already have initiated this
		// refresh. Consume any edge covered by the snapshot about to be read.
		select {
		case <-d.changes:
		default:
		}
		rev := d.revision.Load()
		var link C.lv_link
		d.mu.Lock()
		if d.peer == nil {
			d.mu.Unlock()
			return Physical{}, Lost
		}
		err := status(C.lv_refresh(d.peer, &link))
		d.mu.Unlock()
		if err == physicalPath || err == noResolvers {
			failure = err
			continue
		}
		if err != nil {
			return Physical{}, err
		}
		p, err := d.decodePath(&link, rev)
		if err != nil {
			failure = err
			continue
		}
		p.Local, err = d.verify(ctx, p)
		if errors.Is(err, physicalPath) || errors.Is(err, dnsVerify) || errors.Is(err, incompleteRoutes) {
			failure = err
			continue
		}
		if err != nil {
			return Physical{}, err
		}
		if ctx.Err() == nil && d.revision.Load() == rev {
			return p, nil
		}
	}
}
