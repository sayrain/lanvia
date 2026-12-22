//go:build darwin && cgo

package proxybridge

/*
#cgo LDFLAGS: -framework CoreFoundation
#include <stdbool.h>
#include <stdint.h>
#include "../../helper/Contract.h"

void *lv_bridge_new(void);
void lv_bridge_free(void *ptr);
int lv_bridge_open_lease(void *ptr, uint16_t port, int *readFdOut, void **clientOut);
int lv_bridge_restore_lease(void *clientPtr, unsigned *outcomeOut);
void lv_bridge_drop_lease(void *clientPtr);
int lv_bridge_recover(void *ptr, uint16_t expectedPort, unsigned *outcomeOut, unsigned *residualPortOut);
void lv_bridge_set_faults(void *ptr, bool failLock, bool failCommit, bool failApply, bool failRead);
void lv_bridge_set_live_read_fail(void *ptr, bool failLiveRead);
void lv_bridge_set_legacy_missing_outcome(void *ptr, bool missing);
int lv_bridge_last_restore_status(void *ptr);
void lv_bridge_tamper_http_disable(void *ptr);
void lv_bridge_set_pac(void *ptr);
void lv_bridge_clear_system_proxy(void *ptr);
void lv_bridge_trigger_network_changed(void *ptr);
int lv_bridge_trigger_retry_tick(void *ptr);
void lv_bridge_simulate_abrupt_disconnect(void *ptr);
void lv_bridge_simulate_service_restart(void *ptr);
void lv_bridge_simulate_service_restart_keep_peer(void *ptr);
bool lv_bridge_system_points_to(void *ptr, uint16_t port);
bool lv_bridge_system_committed_points_to(void *ptr, uint16_t port);
bool lv_bridge_system_live_points_to(void *ptr, uint16_t port);
bool lv_bridge_system_has_pac(void *ptr);
*/
import "C"

import (
	"os"
	"unsafe"

	"lanvia/internal/capture"
)

// Bridge 封装进程内真实匿名 XPC 服务端与客户端，用于无特权跨语言集成测试。
type Bridge struct {
	ptr unsafe.Pointer
}

func New() *Bridge {
	ptr := C.lv_bridge_new()
	if ptr == nil {
		panic("lv_bridge_new failed")
	}
	return &Bridge{ptr: ptr}
}

func (b *Bridge) Close() {
	if b.ptr != nil {
		C.lv_bridge_free(b.ptr)
		b.ptr = nil
	}
}

func mapStatus(st C.int) error {
	switch st {
	case C.LV_OK:
		return nil
	case C.LV_RECOVERY:
		return capture.ProxyRecovery
	case C.LV_CONFLICT, C.LV_BUSY:
		return capture.Conflict
	case C.LV_PERMISSION, C.LV_IDENTITY:
		return capture.Permission
	case C.LV_LOST:
		return capture.Lost
	default:
		return capture.Unsupported
	}
}

func (b *Bridge) OpenLease(_ string, port uint16) (capture.SystemProxyLease, error) {
	var readFd C.int
	var client unsafe.Pointer
	st := C.lv_bridge_open_lease(b.ptr, C.uint16_t(port), &readFd, &client)
	if err := mapStatus(st); err != nil {
		return nil, err
	}
	return capture.NewPipeProxyLease(
		os.NewFile(uintptr(readFd), "proxy-bridge-lease"),
		func() (int, uint32) {
			var outcome C.uint
			rst := C.lv_bridge_restore_lease(client, &outcome)
			return int(rst), uint32(outcome)
		},
		func() {
			C.lv_bridge_drop_lease(client)
		},
	), nil
}

func (b *Bridge) Recover(_ string, expectedPort uint16) (capture.ProxyRecoverResult, error) {
	var outcome C.uint
	var residualPort C.uint
	st := C.lv_bridge_recover(b.ptr, C.uint16_t(expectedPort), &outcome, &residualPort)
	if err := mapStatus(st); err != nil {
		return capture.ProxyRecoverResult{Outcome: capture.ProxyRecoverUnconfirmed}, err
	}
	return capture.ProxyRecoverResult{
		Outcome:      capture.DecodeRecoverOutcome(uint32(outcome)),
		ResidualPort: uint16(residualPort),
	}, nil
}

func (b *Bridge) SetFaults(failLock, failCommit, failApply, failRead bool) {
	C.lv_bridge_set_faults(b.ptr, C.bool(failLock), C.bool(failCommit), C.bool(failApply), C.bool(failRead))
}

func (b *Bridge) SetLiveReadFail(fail bool) {
	C.lv_bridge_set_live_read_fail(b.ptr, C.bool(fail))
}

func (b *Bridge) SetLegacyMissingOutcome(missing bool) {
	C.lv_bridge_set_legacy_missing_outcome(b.ptr, C.bool(missing))
}

func (b *Bridge) LastRestoreStatus() int {
	return int(C.lv_bridge_last_restore_status(b.ptr))
}

func (b *Bridge) TamperHTTPDisable() {
	C.lv_bridge_tamper_http_disable(b.ptr)
}

func (b *Bridge) SetPAC() {
	C.lv_bridge_set_pac(b.ptr)
}

func (b *Bridge) ClearSystemProxy() {
	C.lv_bridge_clear_system_proxy(b.ptr)
}

func (b *Bridge) TriggerNetworkChanged() {
	C.lv_bridge_trigger_network_changed(b.ptr)
}

func (b *Bridge) TriggerRetryTick() error {
	return mapStatus(C.lv_bridge_trigger_retry_tick(b.ptr))
}

func (b *Bridge) SimulateAbruptDisconnect() {
	C.lv_bridge_simulate_abrupt_disconnect(b.ptr)
}

func (b *Bridge) SimulateServiceRestart() {
	C.lv_bridge_simulate_service_restart(b.ptr)
}

func (b *Bridge) SimulateServiceRestartKeepPeer() {
	C.lv_bridge_simulate_service_restart_keep_peer(b.ptr)
}

func (b *Bridge) SystemPointsTo(port uint16) bool {
	return bool(C.lv_bridge_system_points_to(b.ptr, C.uint16_t(port)))
}

func (b *Bridge) SystemCommittedPointsTo(port uint16) bool {
	return bool(C.lv_bridge_system_committed_points_to(b.ptr, C.uint16_t(port)))
}

func (b *Bridge) SystemLivePointsTo(port uint16) bool {
	return bool(C.lv_bridge_system_live_points_to(b.ptr, C.uint16_t(port)))
}

func (b *Bridge) SystemHasPAC() bool {
	return bool(C.lv_bridge_system_has_pac(b.ptr))
}
