import Foundation
import Security
import ServiceManagement

/// The authorization is externalized only for the private pipe. No commands,
/// user names, passwords or paths are sent to the privileged service.
final class TunnelGrant {
    enum Failure:Error {case cancelled}
    let ref: AuthorizationRef
    init() throws {
        var ref: AuthorizationRef?
        guard AuthorizationCreate(nil,nil,[],&ref)==errAuthorizationSuccess, let ref else {throw Vault.Issue.access}
        self.ref = ref
    }
    deinit { AuthorizationFree(ref,[]) }

    func request() throws -> Data {
        let granted = "system.preferences.network".withCString { name in
            var right = AuthorizationItem(name:name,valueLength:0,value:nil,flags:0)
            return withUnsafeMutablePointer(to:&right) { item in
                var rights = AuthorizationRights(count:1,items:item)
                return AuthorizationCopyRights(ref,&rights,nil,[.interactionAllowed,.extendRights],nil)
            }
        }
        if granted==errAuthorizationCanceled {throw Failure.cancelled}
        guard granted==errAuthorizationSuccess else { throw Vault.Issue.access }
        var form=AuthorizationExternalForm()
        guard AuthorizationMakeExternalForm(ref,&form)==errAuthorizationSuccess else { throw Vault.Issue.access }
        defer { withUnsafeMutableBytes(of:&form) { _ = $0.initializeMemory(as:UInt8.self,repeating:0) } }
        return withUnsafeBytes(of:&form){Data($0)}
    }
}

@MainActor
extension Core {
    var tun: Bool { !state.string("tun").isEmpty }
    var tunChanging: Bool { requestingTunnel || state.bool("tunChanging") }
    var tunnelIssue: String { Message.text(tunnelFailure) }
    var tunnelBlocker:String? {NetworkSetup.tunnelBlocker(phase,jobs:!busyJobs.isEmpty)}
    var tunnelHelp:String {tunnelBlocker ?? "通过虚拟网卡接管 TCP 和 UDP。可与系统代理同时使用，需要允许网络服务。"}
    var tunnelProgress:String {
        if state.bool("tunRefreshing") {return "更新网络中"}
        if !tunnelStep.isEmpty {return tunnelStep}
        return state.bool("tunChanging") ? "启动中":""
    }
    var serviceSummary:String {
        if canRepairService {
            return tunnelFailure=="tun_identity"
                ? "后台网络服务与当前版本签名不匹配，会影响 TUN 与系统代理免密切换。请点「修复服务…」重新关联。"
                : "后台网络服务没有响应，会影响 TUN 与系统代理免密切换。可稍后重试或点「修复服务…」。"
        }
        return NetworkSetup.summary(serviceState)
    }
    var canRepairService:Bool {
        serviceState=="enabled" && NetworkSetup.repairable(tunnelFailure) && !tun && !tunChanging && !state.bool("sysProxy") && !proxyChanging
    }
    func reportTunnelFailure(_ code:String) {
        tunnelFailure=code
        issue=Message.text(code)
    }
    func clearTunnelFailure() {
        if !tunnelFailure.isEmpty && issue==tunnelIssue {issue=""}
        tunnelFailure=""
    }
    private var service: SMAppService { .daemon(plistName:Brand.value("LanviaHelper")+".plist") }
    /// 判断应用包内是否完整包含后台网络服务清单与通过签名校验的可执行文件，且不在只读镜像或随机隔离路径中运行。
    private var hasBundledService: Bool {
        let appURL = Bundle.main.bundleURL
        let path = appURL.path
        if path.contains("/AppTranslocation/") || path.hasPrefix("/Volumes/") { return false }
        let plist = appURL.appendingPathComponent("Contents/Library/LaunchDaemons/\(Brand.value("LanviaHelper")).plist")
        guard FileManager.default.isReadableFile(atPath: plist.path) else { return false }
        return (try? Component.network.verifiedURL()) != nil
    }

    func openLoginItems() {
        SMAppService.openSystemSettingsLoginItems()
    }

    // 主动只读检查后台服务注册状态与 XPC 签名/存活，不修改任何网络或代理配置。
    func refreshService() {
        inspectService(probeHealth: true, manual: true)
        if serviceState != "enabled" {
            notice = serviceSummary
        }
    }

    // Reuse a single session authorization. The first call prompts; later calls
    // (TUN or system proxy) reuse the granted reference without another dialog.
    func networkAuthorization() throws -> String {
        if networkGrant == nil { networkGrant = try TunnelGrant() }
        guard let grant = networkGrant else { throw Vault.Issue.access }
        var data = try grant.request()
        let token = data.base64EncodedString()
        data.resetBytes(in:0..<data.count)
        return token
    }

    func inspectService(probeHealth: Bool = false, manual: Bool = false) {
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        serviceState = "absent"
        #else
        let previous=serviceState
        switch service.status {
        case .enabled: serviceState = "enabled"
        case .requiresApproval: serviceState = "approval"
        case .notRegistered: serviceState = "absent"
        case .notFound:
            // macOS 首次安装且尚未 register() 时，backgroundtaskmanagementd 会返回 BTM record not found（status 3）。
            // 只要包内 LaunchDaemons 清单与签名组件完整且位于正常目录，即按「未注册（可点击设置服务）」处理。
            serviceState = hasBundledService ? "absent" : "missing"
        @unknown default: serviceState = hasBundledService ? "absent" : "unknown"
        }
        if serviceState=="enabled" && ["absent","approval"].contains(previous) {
            if issue==NetworkSetup.summary(previous) {issue=""}
            notice="后台网络服务已就绪，TUN 与系统代理均可免密切换。"
        }
        if probeHealth && serviceState=="enabled" {
            probeServiceHealth(manual: manual)
        }
        #endif
    }

    /// 经只读 XPC（LV_IDENTIFY）探测已登记的后台网络服务是否在线且与当前应用版本签名一致。
    func probeServiceHealth(manual: Bool = false) {
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        guard ready, serviceState == "enabled", !networkServiceChanging, !tunChanging, !proxyChanging else {
            if manual { notice = serviceSummary }
            return
        }
        if tun || state.bool("sysProxy") {
            if NetworkSetup.repairable(tunnelFailure) { clearTunnelFailure() }
            if manual { notice = serviceSummary }
            return
        }
        guard (try? Component.network.verifiedURL()) != nil else {
            if manual { issue = "网络组件签名校验失败，请重新安装完整的 Lanvia 应用。" }
            return
        }
        send("serviceCheck", ["digest": Component.network.digest]) { [weak self] reply in
            guard let self else { return }
            let code = reply.string("error")
            if code.isEmpty {
                if NetworkSetup.repairable(self.tunnelFailure) {
                    self.clearTunnelFailure()
                }
                if manual { self.notice = self.serviceSummary }
            } else if NetworkSetup.repairable(code) {
                self.tunnelFailure = code
                if self.issue.isEmpty || manual || self.issue == Message.text("tun_identity") || self.issue == Message.text("tun_service_down") {
                    self.issue = Message.text(code)
                }
            } else if manual {
                self.notice = self.serviceSummary
            }
            self.updated?()
        }
        #endif
    }

    /// 自动更新重启站稳后仅执行只读健康探测，绝不擅自卸载已登记的后台服务。
    /// 若确实检测到旧版签名失配，将通过顶部横幅与设置页引导用户按需一键修复；固定证书版升级后可无缝免修通过。
    func onApplicationUpdated() {
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        inspectService(probeHealth: true)
        #endif
    }

    // Check system state at the moment of the action. Neither launch, wake
    // nor path refresh registers or unregisters a daemon.
    func manageNetworkService(register:Bool,repair:Bool=false) {
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        issue=Message.text("tun_unavailable")
        #else
        guard !tunChanging,!tun,!state.bool("sysProxy"),!proxyChanging,!networkServiceChanging else {
            issue="请先关闭正在使用的 TUN 或系统代理，再调整后台网络服务。"
            return
        }
        inspectService()
        if repair && serviceState != "enabled" {
            notice=serviceSummary
            return
        }
        if register && !repair && serviceState != "absent" {
            if serviceState=="approval" {openLoginItems()}
            notice=serviceSummary
            return
        }
        if !register && !["enabled","approval"].contains(serviceState) {notice=serviceSummary;return}
        if register {
            do { _ = try Component.network.verifiedURL() }
            catch {issue="网络组件签名校验失败，请重新安装完整的 Lanvia 应用。";return}
        }
        clearMessages()
        networkServiceChanging=true
        let daemon=service
        Task { @MainActor in
            defer {networkServiceChanging=false}
            do {
                // 等待 launchd / backgroundtaskmanagementd 完成注销与状态同步，再重新登记。
                if repair || !register {
                    try await daemon.unregister()
                    if register {
                        try? await Task.sleep(for: .milliseconds(350))
                    }
                }
                if register {try daemon.register()}
                inspectService()
                if register && serviceState=="approval" {openLoginItems()}
                if !register || serviceState=="enabled" {clearTunnelFailure()}
                if repair && serviceState=="enabled" {
                    notice = "后台网络服务已重新关联，TUN 与系统代理现已恢复免密切换。"
                    probeServiceHealth()
                } else {
                    notice = register ? serviceSummary:"已移除后台网络服务。系统代理仍可独立开启。"
                }
            } catch {
                inspectService()
                let error=error as NSError
                let needsApproval = (error.domain == SMAppServiceErrorDomain && error.code == Int(kSMErrorLaunchDeniedByUser))
                    || (error.domain == NSPOSIXErrorDomain && error.code == Int(EPERM))
                if register && (serviceState=="approval" || needsApproval) {
                    if serviceState == "absent" { serviceState = "approval" }
                    notice=NetworkSetup.summary("approval")
                    openLoginItems()
                } else if register && serviceState=="enabled" && error.domain==SMAppServiceErrorDomain && error.code==Int(kSMErrorAlreadyRegistered) {
                    clearTunnelFailure()
                    notice=serviceSummary
                } else if !register && serviceState=="absent" {
                    notice="网络服务已移除。"
                } else {
                    issue=NetworkSetup.error(error,register:register)
                }
            }
        }
        #endif
    }

    func toggleTunnel(_ enabled:Bool,navigation:Navigation?=nil) {
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        issue = Message.text("tun_unavailable")
        #else
        guard ready,!tunChanging,!proxyChanging,!networkServiceChanging else {issue=Message.text("busy");return}
        guard enabled != tun else {return}
        if let message=tunnelBlocker {issue=message;return}
        clearMessages()
        clearTunnelFailure()
        requestingTunnel=true
        if !enabled {
            tunnelStep="关闭中"
            send("tun", ["on":false]) { [weak self] _ in self?.finishTunnelRequest() }
            return
        }
        tunnelStep="检查路由"
        send("tunPreflight") { [weak self] reply in
            guard let self,self.requestingTunnel else {return}
            if let code=reply["error"] as? String {
                if code.hasPrefix("tun_") {self.reportTunnelFailure(code)}
                self.finishTunnelRequest()
                return
            }
            self.inspectService()
            guard self.serviceState=="enabled" else {
                self.finishTunnelRequest()
                self.notice = self.serviceState == "absent"
                    ? "首次使用 TUN 请先点击「设置服务…」，并在系统设置允许一次后台运行。"
                    : self.serviceSummary
                navigation?.settingsSearch="TUN"
                navigation?.show(.settings)
                return
            }
            guard (try? Component.network.verifiedURL()) != nil else {
                self.finishTunnelRequest()
                self.issue="Lanvia 网络组件没有通过签名校验。请重新安装完整应用。"
                return
            }
            // 服务已在 macOS 登录项中完成一次批准，直接经强签名 XPC 启动 TUN，无需重复弹出系统授权密码框。
            self.tunnelStep="启动中"
            self.send("tun",["on":true,"digest":Component.network.digest]) { [weak self] r in
                if let code=r["error"] as? String,code.hasPrefix("tun_"){self?.reportTunnelFailure(code)}
                self?.finishTunnelRequest()
            }
        }
        #endif
    }

    private func finishTunnelRequest() {
        requestingTunnel=false
        tunnelStep=""
    }
}

enum NetworkSetup {
    static let connectedHint="VPN 已连接，尚未接管流量。点击开启 TUN 或系统代理即可接管公司与应用流量。"
    static func tunnelBlocker(_ phase:VPNPhase,jobs:Bool)->String? {
        switch phase {
        case .connecting,.otp:return "企业 VPN 正在认证。请等认证完成后再切换 TUN。"
        case .connected,.off,.error:return nil
        }
    }
    static func summary(_ state:String)->String {
        switch state {
        case "enabled":return "后台网络服务已就绪。TUN 与系统代理均支持免密秒切。"
        case "absent":return "开启 TUN 时需设置一次后台网络服务，设置后系统代理也可免密切换；未设置时系统代理仍可独立开启。"
        case "approval":return "已提交后台网络服务申请。请到「系统设置 → 通用 → 登录项与扩展」允许 Lanvia 在后台运行。"
        case "missing":return "未找到后台网络服务文件。请从「应用程序」打开完整的 Lanvia。"
        default:return "暂时无法读取服务状态，请点「重新检查」。"
        }
    }
    static func repairable(_ code:String)->Bool {["tun_identity","tun_service_down"].contains(code)}
    static func error(_ e:NSError,register:Bool)->String {
        let action=register ? "设置":"移除"
        if e.domain == NSPOSIXErrorDomain {
            switch e.code {
            case Int(EPERM):
                return register ? summary("approval") : "系统暂不允许移除后台网络服务，请到「系统设置 → 通用 → 登录项与扩展」关闭 Lanvia 后重试。"
            case Int(ENOENT):
                return register ? summary("missing") : "后台网络服务已移除。"
            default: break
            }
        }
        if e.domain==SMAppServiceErrorDomain {
            switch e.code {
            case Int(kSMErrorLaunchDeniedByUser):return summary("approval")
            case Int(kSMErrorAlreadyRegistered):return "macOS 已登记服务。请重新检查后台运行权限。"
            case Int(kSMErrorInvalidSignature),Int(kSMErrorToolNotValid):return "网络服务签名无效。请从「应用程序」打开完整的 Lanvia。"
            case Int(kSMErrorInvalidPlist),Int(kSMErrorJobPlistNotFound):return summary("missing")
            case Int(kSMErrorAuthorizationFailure):return "系统未授权"+action+"服务。请确认管理员权限。"
            default:break
            }
        }
        return "macOS 未能"+action+"网络服务（错误 "+String(e.code)+"）。请重新检查服务状态。"
    }
}
