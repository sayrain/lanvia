import Foundation
import Security
import ServiceManagement

/// The authorization is externalized only for the private pipe. No commands,
/// user names, passwords or paths are sent to the privileged service.
private final class TunnelGrant {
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
    var tunnelIssue: String { Message.text(state.string("tunFailure")) }
    private var service: SMAppService { .daemon(plistName:Brand.value("LanviaHelper")+".plist") }

    func inspectService() {
        #if LANVIA_QA
        serviceState = "absent"
        #else
        switch service.status {
        case .enabled: serviceState = "enabled"
        case .requiresApproval: serviceState = "approval"
        case .notRegistered: serviceState = "absent"
        case .notFound: serviceState = "missing"
        @unknown default: serviceState = "unknown"
        }
        #endif
    }

    // Called only by explicit confirmation of a service install or removal.
    // Installation alone never activates a tunnel.
    func manageNetworkService(register:Bool) {
        #if LANVIA_QA
        issue = Message.text("tun_unavailable")
        #else
        guard !tunChanging, !tun else {issue = Message.text("busy");return}
        do {
            if register {
                _ = try Component.network.verifiedURL()
                try service.register()
            } else {
                try service.unregister()
            }
            inspectService()
            notice = serviceState == "approval" ? "请在系统设置的登录项与扩展中允许 Lanvia 后台服务。" :
                (register ? "网络服务注册请求已完成，请检查系统授权状态。" : "已取消注册 Lanvia 网络服务。")
        } catch {
            inspectService()
            issue = Message.text("tun_unavailable")
        }
        #endif
    }

    func setTunnel(_ enabled:Bool) {
        #if LANVIA_QA
        issue = Message.text("tun_unavailable")
        #else
        guard ready, !isBusy, !tunChanging, state.object("running").isEmpty else {
            issue = "请先断开企业 VPN，并等更新、测速或诊断完成后再切换 TUN。"
            return
        }
        if !enabled {
            if tun { send("tun", ["on":false]) }
            return
        }
        if tun {return}
        inspectService()
        guard serviceState == "enabled", (try? Component.network.verifiedURL()) != nil else {
            issue = Message.text("tun_unavailable")
            return
        }
        requestingTunnel = true
        DispatchQueue.global(qos:.userInitiated).async { [weak self] in
            do {
                let grant = try TunnelGrant()
                var data = try grant.request()
                let token = data.base64EncodedString()
                data.resetBytes(in:0..<data.count)
                DispatchQueue.main.async {
                    guard let self else {return}
                    guard self.ready, !self.isBusy else { self.requestingTunnel=false; return }
                    self.send("tun",["on":true,"digest":Component.network.digest,"authorization":token]) { [weak self,grant] _ in
                        withExtendedLifetime(grant) { self?.requestingTunnel=false }
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self?.requestingTunnel = false
                    self?.issue = Message.text("tun_permission")
                }
            }
        }
        #endif
    }
}
