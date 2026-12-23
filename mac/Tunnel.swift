import AppKit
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

/// 管理标准系统级 LaunchDaemon（/Library/LaunchDaemons + /Library/PrivilegedHelperTools）。
/// 彻底摆脱 macOS SMAppService BTM 的历史 ad hoc cdhash 缓存死锁，同时保持 root:wheel 0755 不可被非特权用户篡改的安全边界。
enum SystemDaemon {
    enum Outcome: Sendable {
        case succeeded
        case cancelled
        case failed(String)
    }

    static var label: String { Brand.value("LanviaHelper") }
    static var helperURL: URL { URL(fileURLWithPath: "/Library/PrivilegedHelperTools/\(label)") }
    static var plistURL: URL { URL(fileURLWithPath: "/Library/LaunchDaemons/\(label).plist") }

    private static func validLabel(_ value: String) -> Bool {
        !value.isEmpty && value.count < 160 && value.range(of: #"^[A-Za-z0-9.-]+$"#, options: .regularExpression) != nil
    }

    private static func validPath(_ path: String) -> Bool {
        !path.isEmpty && !path.contains("'") && !path.contains("\n") && !path.contains("\r") && !path.contains("\0")
    }

    /// 检查系统级 LaunchDaemon 的两个关键文件是否已作为普通文件安装在 /Library。
    static var filesInstalled: Bool {
        let fm = FileManager.default
        for url in [helperURL, plistURL] {
            var st = stat()
            guard lstat(url.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, fm.isReadableFile(atPath: url.path) else {
                return false
            }
        }
        return true
    }

    /// 只读检查 launchd system 域中该服务是否已注册加载（零弹窗、不改系统状态）。
    static func isLoadedInLaunchd() -> Bool {
        guard validLabel(label) else { return false }
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        task.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C"]
        task.arguments = ["print", "system/\(label)"]
        task.standardOutput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        task.standardInput = FileHandle.nullDevice
        do {
            try task.run()
            task.waitUntilExit()
            return task.terminationReason == .exit && task.terminationStatus == 0
        } catch {
            return false
        }
    }

    /// 检查已安装的系统级 LaunchDaemon plist 是否缺少 AssociatedBundleIdentifiers（补齐后系统设置「后台 App 活动」才能关联显示 Lanvia 图标）。
    static var needsMetadataRefresh: Bool {
        guard filesInstalled,
              let data = try? Data(contentsOf: plistURL),
              let doc = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
        else { return false }
        let associated = doc["AssociatedBundleIdentifiers"] as? [String] ?? []
        return !associated.contains(Brand.bundleID)
    }

    /// 构造标准系统 LaunchDaemon plist（指向 root:wheel 0755 的 /Library/PrivilegedHelperTools/<label>，并关联主应用 Bundle ID 以正确显示后台图标）。
    private static func plistData(label: String) throws -> Data {
        let doc: [String: Any] = [
            "Label": label,
            "Program": "/Library/PrivilegedHelperTools/\(label)",
            "AssociatedBundleIdentifiers": [Brand.bundleID],
            "MachServices": [label: true],
            "RunAtLoad": false,
            "KeepAlive": false
        ]
        return try PropertyListSerialization.data(fromPropertyList: doc, format: .xml, options: 0)
    }

    /// 通过原生 osascript 管理员授权对话框执行固定 shell 命令，不经过任何外部脚本或字符串插值转义风险。
    private static func runPrivileged(_ command: String) -> Outcome {
        let task = Process()
        let errPipe = Pipe()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        task.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "en_US.UTF-8"]
        task.arguments = [
            "-e", "on run argv",
            "-e", "do shell script (item 1 of argv) with administrator privileges",
            "-e", "end run",
            "--", command
        ]
        task.standardOutput = FileHandle.nullDevice
        task.standardError = errPipe
        task.standardInput = FileHandle.nullDevice
        do {
            try task.run()
            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            if task.terminationReason == .exit && task.terminationStatus == 0 {
                return .succeeded
            }
            let detail = String(data: errData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if detail.contains("(-128)") || detail.localizedCaseInsensitiveContains("User canceled") {
                return .cancelled
            }
            let summary = detail.isEmpty ? "退出状态 \(task.terminationStatus)" : detail
            return .failed(summary)
        } catch {
            return .failed(error.localizedDescription)
        }
    }

    /// 将已通过强签名校验的包内 lanvia-network 安装到 /Library/PrivilegedHelperTools 与 /Library/LaunchDaemons 并引导启动。
    static func install(verifiedBinary: URL) -> Outcome {
        let serviceLabel = label
        guard validLabel(serviceLabel), validPath(verifiedBinary.path) else {
            return .failed("无效的服务标识或组件路径。")
        }
        let tempPlist = FileManager.default.temporaryDirectory
            .resolvingSymlinksInPath()
            .appendingPathComponent("lanvia-daemon-\(UUID().uuidString).plist")
        guard validPath(tempPlist.path) else {
            return .failed("临时路径不可用。")
        }
        do {
            let data = try plistData(label: serviceLabel)
            try data.write(to: tempPlist, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: tempPlist.path)
        } catch {
            try? FileManager.default.removeItem(at: tempPlist)
            return .failed("无法生成后台服务配置文件。")
        }
        defer { try? FileManager.default.removeItem(at: tempPlist) }

        let targetBin = "/Library/PrivilegedHelperTools/\(serviceLabel)"
        let targetPlist = "/Library/LaunchDaemons/\(serviceLabel).plist"
        let cmd = [
            "/bin/mkdir -p /Library/PrivilegedHelperTools /Library/LaunchDaemons",
            "(/bin/launchctl bootout 'system/\(serviceLabel)' >/dev/null 2>&1 || true)",
            "/usr/bin/install -m 0755 -o root -g wheel '\(verifiedBinary.path)' '\(targetBin)'",
            "/usr/bin/install -m 0644 -o root -g wheel '\(tempPlist.path)' '\(targetPlist)'",
            "/bin/launchctl enable 'system/\(serviceLabel)'",
            "(/bin/launchctl bootstrap system '\(targetPlist)' || (/bin/sleep 0.5 && /bin/launchctl bootstrap system '\(targetPlist)'))"
        ].joined(separator: " && ")
        return runPrivileged(cmd)
    }

    /// 停用并移除 /Library 下的系统级 LaunchDaemon 与守护程序（绝不触碰任何用户配置、订阅或钥匙串凭据）。
    static func uninstall() -> Outcome {
        let serviceLabel = label
        guard validLabel(serviceLabel) else {
            return .failed("无效的服务标识。")
        }
        let targetBin = "/Library/PrivilegedHelperTools/\(serviceLabel)"
        let targetPlist = "/Library/LaunchDaemons/\(serviceLabel).plist"
        let cmd = [
            "(/bin/launchctl bootout 'system/\(serviceLabel)' >/dev/null 2>&1 || true)",
            "/bin/rm -f '\(targetPlist)' '\(targetBin)'"
        ].joined(separator: " && ")
        return runPrivileged(cmd)
    }
}

@MainActor
extension Core {
    var tun: Bool { !state.string("tun").isEmpty }
    var tunChanging: Bool { requestingTunnel || state.bool("tunChanging") }
    var tunnelIssue: String { Message.text(tunnelFailure) }
    var tunnelBlocker:String? {NetworkSetup.tunnelBlocker(phase,jobs:!busyJobs.isEmpty)}
    var tunnelHelp:String {tunnelBlocker ?? "通过虚拟网卡接管 TCP 和 UDP。可与系统代理同时使用，需要安装一次后台网络服务。"}
    var tunnelProgress:String {
        if state.bool("tunRefreshing") {return "更新网络中"}
        if !tunnelStep.isEmpty {return tunnelStep}
        return state.bool("tunChanging") ? "启动中":""
    }
    var serviceSummary:String {
        if canRepairService {
            return tunnelFailure=="tun_identity"
                ? "后台网络服务与当前版本签名不匹配，会影响 TUN 与系统代理免密切换。请点「修复服务…」更新系统服务。"
                : "后台网络服务没有响应，会影响 TUN 与系统代理免密切换。可稍后重试或点「修复服务…」。"
        }
        if serviceState == "enabled" && serviceNeedsMetadataRefresh {
            return "后台网络服务已就绪。点「更新服务信息…」可补齐系统设置「后台 App 活动」中的 Lanvia 图标。"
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
    /// 判断应用包内是否完整包含通过签名校验的网络服务可执行文件，且不在只读镜像或随机隔离路径中运行。
    private var hasBundledService: Bool {
        let appURL = Bundle.main.bundleURL
        let path = appURL.path
        if path.contains("/AppTranslocation/") || path.hasPrefix("/Volumes/") { return false }
        return (try? Component.network.verifiedURL()) != nil
    }

    func openLoginItems() {
        SMAppService.openSystemSettingsLoginItems()
    }

    // 主动只读检查后台服务安装状态与 XPC 签名/存活，不修改任何网络或代理配置。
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
        serviceNeedsMetadataRefresh = false
        #else
        let previous = serviceState
        if SystemDaemon.filesInstalled {
            if SystemDaemon.isLoadedInLaunchd() {
                serviceState = "enabled"
            } else {
                // 文件已安装但 launchd 未加载（例如被手动 bootout），标记为 enabled + 可修复状态引导一键重拉。
                serviceState = "enabled"
                if tunnelFailure.isEmpty { tunnelFailure = "tun_service_down" }
            }
            serviceNeedsMetadataRefresh = SystemDaemon.needsMetadataRefresh
        } else {
            serviceState = hasBundledService ? "absent" : "missing"
            serviceNeedsMetadataRefresh = false
        }
        if serviceState == "enabled" && ["absent", "approval"].contains(previous) {
            if issue == NetworkSetup.summary(previous) { issue = "" }
            notice = "后台网络服务已就绪，TUN 与系统代理均可免密切换。"
        }
        if probeHealth && serviceState == "enabled" {
            probeServiceHealth(manual: manual)
        }
        #endif
    }

    /// 经只读 XPC（LV_IDENTIFY）探测已安装的后台网络服务是否在线且与当前应用版本证书签名一致。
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

    /// 自动更新重启站稳后仅执行只读健康探测，绝不擅自卸载已安装的后台服务。
    func onApplicationUpdated() {
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        inspectService(probeHealth: true)
        #endif
    }

    // 由用户显式确认后安装、修复或移除标准系统级 LaunchDaemon；启动、唤醒或网络切换绝不擅自改动系统服务。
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
            // 若当前未检测到启用态但用户点了修复，也允许直接走全新安装，避免卡在无效状态。
        }
        if register && !repair && serviceState == "enabled" && !canRepairService {
            notice = serviceSummary
            return
        }
        if !register && !SystemDaemon.filesInstalled {
            notice = "后台网络服务尚未安装。"
            return
        }
        var verifiedBinary: URL?
        if register {
            do { verifiedBinary = try Component.network.verifiedURL() }
            catch { issue = "网络组件签名校验失败，请重新安装完整的 Lanvia 应用。"; return }
        }
        clearMessages()
        networkServiceChanging = true
        NSApp.activate(ignoringOtherApps: true)
        Task { @MainActor in
            defer { networkServiceChanging = false }
            let outcome: SystemDaemon.Outcome
            if register, let binary = verifiedBinary {
                outcome = await Task.detached(priority: .userInitiated) {
                    SystemDaemon.install(verifiedBinary: binary)
                }.value
            } else {
                outcome = await Task.detached(priority: .userInitiated) {
                    SystemDaemon.uninstall()
                }.value
            }
            switch outcome {
            case .succeeded:
                clearTunnelFailure()
                inspectService()
                if register && serviceState == "enabled" {
                    notice = repair
                        ? "后台网络服务已更新并重新加载，TUN 与系统代理现已恢复免密切换。"
                        : "后台网络服务已安装就绪，TUN 与系统代理现已支持免密秒切。"
                    probeServiceHealth()
                } else if !register {
                    notice = "已移除后台网络服务（你的订阅、规则与 VPN 凭据均已保留）。系统代理仍可独立开启。"
                } else {
                    issue = "服务文件已写入，但 launchd 尚未激活。请点击「重新检查」或重试。"
                }
            case .cancelled:
                inspectService()
            case .failed(let detail):
                inspectService()
                let action = register ? "安装" : "移除"
                issue = "未能\(action)后台网络服务（\(detail)）。请确认管理员权限后重试。"
            }
            updated?()
        }
        #endif
    }

    func toggleTunnel(_ enabled:Bool,navigation:Navigation?=nil, onStarted: ((Bool) -> Void)? = nil) {
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        #if LANVIA_QA
        if enabled, let qaStartTunnel, let onStarted { qaStartTunnel(onStarted); return }
        #endif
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
                    ? "首次使用 TUN 请先点击「设置服务…」，输入一次管理员密码完成安装后即可长期免密使用。"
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
            // 系统级 LaunchDaemon 已就绪，直接经固定证书强签名 XPC 启动 TUN，无需重复弹出系统授权密码框。
            self.tunnelStep="启动中"
            self.send("tun",["on":true,"digest":Component.network.digest]) { [weak self] r in
                if let code=r["error"] as? String,code.hasPrefix("tun_"){self?.reportTunnelFailure(code)}
                self?.finishTunnelRequest()
                onStarted?(r["error"] == nil)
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
        case "absent":return "开启 TUN 需安装一次系统级后台网络服务（需管理员授权一次），安装后 TUN 与系统代理均可免密切换；未安装时系统代理仍可独立开启。"
        case "approval":return "已提交后台网络服务申请。请到「系统设置 → 通用 → 登录项与扩展」允许 Lanvia 在后台运行。"
        case "missing":return "未找到后台网络服务文件。请从「应用程序」打开完整的 Lanvia。"
        default:return "暂时无法读取服务状态，请点「重新检查」。"
        }
    }
    static func repairable(_ code:String)->Bool {["tun_identity","tun_service_down"].contains(code)}
}
