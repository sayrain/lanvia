package capture

import "errors"

// Keep the reason that is safe to display separate from any OS error. The
// category remains available to callers that only care about rollback.
type fault struct {
	code  string
	cause error
}

func (e *fault) Error() string { return e.code }
func (e *fault) Unwrap() error { return e.cause }

var (
	otherTunnel      = &fault{"tun_other_tunnel", Conflict}
	routeRead        = &fault{"tun_route_read", Conflict}
	routeWrite       = &fault{"tun_route_install", Conflict}
	incompleteRoutes = &fault{"tun_route_verify", Conflict}
	physicalPath     = &fault{"tun_no_path", Uplink}
	noResolvers      = &fault{"tun_dns_missing", Resolver}
	virtualResolvers = &fault{"tun_dns_virtual", Resolver}
	scopedResolvers  = &fault{"tun_dns_scope", Resolver}
	dnsPublish       = &fault{"tun_dns_install", Resolver}
	dnsVerify        = &fault{"tun_dns_verify", Resolver}
	interfaceSetup   = &fault{"tun_interface", Unsupported}
	identity         = &fault{"tun_identity", Permission}
	serviceDown      = &fault{"tun_service_down", Lost}
	serviceOutdated  = &fault{"tun_outdated", Unsupported}
	pathChanged      = &fault{"tun_path_changed", Lost}
	leaseBusy        = &fault{"tun_service_busy", Conflict}
	stackSetup       = &fault{"tun_stack", Unsupported}
	ProxyRecovery    = &fault{"proxy_recovery", Conflict}
)

// FailureCode never includes input, IPs or raw system messages.
func FailureCode(err error) string {
	var detail *fault
	if errors.As(err, &detail) {
		return detail.code
	}
	return ""
}

// ProxyRecoverOutcome 描述系统代理恢复或无记录核查的真实结果，避免将“无记录”误报为“已恢复”。
type ProxyRecoverOutcome string

const (
	ProxyRecoverUnconfirmed     ProxyRecoverOutcome = "unconfirmed"
	ProxyRecoverRestored        ProxyRecoverOutcome = "restored"
	ProxyRecoverNoRecordClean   ProxyRecoverOutcome = "clean"
	ProxyRecoverResidual        ProxyRecoverOutcome = "residual"
	ProxyRecoverExternalChanged ProxyRecoverOutcome = "external"
)

type ProxyRecoverResult struct {
	Outcome      ProxyRecoverOutcome `json:"outcome"`
	ResidualPort uint16              `json:"port,omitempty"`
}
