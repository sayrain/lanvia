import AppKit
import CryptoKit
import Foundation
import Security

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
/// root 提权后不经用户可写临时文件，先写入 root 私有 staging 并二次严格代码签名校验，再原子替换加载，根除 TOCTOU。
enum SystemDaemon {
    enum Outcome: Sendable {
        case succeeded
        case cancelled
        case failed(String)
    }

    struct Snapshot: Sendable {
        let filesInstalled: Bool
        let loaded: Bool
        let binaryMatches: Bool
        let needsMetadataRefresh: Bool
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

    private static func validRequirement(_ req: String) -> Bool {
        !req.isEmpty && !req.contains("'") && !req.contains("\n") && !req.contains("\r") && !req.contains("\0")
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

    private static func sha256(of url: URL) -> Data? {
        var st = stat()
        guard lstat(url.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_size > 0, st.st_size <= 32 * 1024 * 1024 else {
            return nil
        }
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { return nil }
        return Data(SHA256.hash(data: data))
    }

    /// 只读比对 /Library/PrivilegedHelperTools 下已安装的后台服务与当前应用包内组件字节摘要是否一致。
    static func binaryMatchesBundled(_ bundled: URL? = nil) -> Bool {
        guard filesInstalled else { return false }
        guard let src = bundled ?? (try? Component.network.verifiedURL()),
              let installedHash = sha256(of: helperURL),
              let bundledHash = sha256(of: src) else {
            return false
        }
        return installedHash == bundledHash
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

    /// 检查已安装的系统级 LaunchDaemon plist 是否缺少 AssociatedBundleIdentifiers。
    static var needsMetadataRefresh: Bool {
        guard filesInstalled,
              let data = try? Data(contentsOf: plistURL),
              let doc = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
        else { return false }
        let associated = doc["AssociatedBundleIdentifiers"] as? [String] ?? []
        return !associated.contains(Brand.bundleID)
    }

    /// 后台线程一次性采集系统服务只读快照，避免主线程同步阻塞调用 launchctl print。
    static func readSnapshot(bundled: URL?) -> Snapshot {
        let installed = filesInstalled
        guard installed else {
            return Snapshot(filesInstalled: false, loaded: false, binaryMatches: false, needsMetadataRefresh: false)
        }
        let loaded = isLoadedInLaunchd()
        let matches = binaryMatchesBundled(bundled)
        let metadata = needsMetadataRefresh
        return Snapshot(filesInstalled: true, loaded: loaded, binaryMatches: matches, needsMetadataRefresh: metadata)
    }

    /// 构造纯 ASCII 安全 plist 文本（仅含经严格正则校验的 label 与 bundleID，供 root heredoc 直接落盘，消除用户态临时文件 TOCTOU）。
    private static func plistXML(label: String, bundleID: String) -> String {
        """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key>
            <string>\(label)</string>
            <key>Program</key>
            <string>/Library/PrivilegedHelperTools/\(label)</string>
            <key>AssociatedBundleIdentifiers</key>
            <array>
                <string>\(bundleID)</string>
            </array>
            <key>MachServices</key>
            <dict>
                <key>\(label)</key>
                <true/>
            </dict>
            <key>RunAtLoad</key>
            <false/>
            <key>KeepAlive</key>
            <false/>
        </dict>
        </plist>
        """
    }

    /// 通过原生 osascript 管理员授权对话框执行固定 shell 命令。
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

    /// 在 root 上下文先安装二进制至仅 root 可写 staging 并执行 codesign 二次强验签，通过后再原子覆盖并写入 plist、加载 launchd。
    static func install(verifiedBinary: URL, strictRequirement: String) -> Outcome {
        let serviceLabel = label
        let bundleID = Brand.bundleID
        guard validLabel(serviceLabel), validLabel(bundleID),
              validPath(verifiedBinary.path), validRequirement(strictRequirement) else {
            return .failed("无效的服务标识、组件路径或签名约束。")
        }

        let targetBin = "/Library/PrivilegedHelperTools/\(serviceLabel)"
        let stagingBin = "/Library/PrivilegedHelperTools/\(serviceLabel).install.staging"
        let targetPlist = "/Library/LaunchDaemons/\(serviceLabel).plist"
        let stagingPlist = "/Library/LaunchDaemons/\(serviceLabel).plist.staging"
        let xml = plistXML(label: serviceLabel, bundleID: bundleID)

        let cmd = """
        set -e
        /bin/mkdir -p /Library/PrivilegedHelperTools /Library/LaunchDaemons
        /bin/rm -f '\(stagingBin)' '\(stagingPlist)'
        /usr/bin/install -m 0700 -o root -g wheel '\(verifiedBinary.path)' '\(stagingBin)'
        if ! /usr/bin/codesign --verify --strict -R='\(strictRequirement)' '\(stagingBin)' >/dev/null 2>&1; then
            /bin/rm -f '\(stagingBin)'
            echo '后台组件二次代码签名校验失败' >&2
            exit 42
        fi
        /bin/chmod 0755 '\(stagingBin)'
        /bin/cat <<'LANVIA_DAEMON_PLIST_EOF' > '\(stagingPlist)'
        \(xml)
        LANVIA_DAEMON_PLIST_EOF
        /usr/sbin/chown root:wheel '\(stagingPlist)'
        /bin/chmod 0644 '\(stagingPlist)'
        (/bin/launchctl bootout 'system/\(serviceLabel)' >/dev/null 2>&1 || true)
        /bin/mv -f '\(stagingBin)' '\(targetBin)'
        /bin/mv -f '\(stagingPlist)' '\(targetPlist)'
        /bin/launchctl enable 'system/\(serviceLabel)'
        (/bin/launchctl bootstrap system '\(targetPlist)' || (/bin/sleep 0.5 && /bin/launchctl bootstrap system '\(targetPlist)'))
        """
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
    var tunRefreshing: Bool { tun && state.bool("tunRefreshing") }
    // Path recovery may last until the network returns. Keep explicit stop actions available.
    var canToggleTunnel: Bool {
        ready && wifiPause == nil && !shuttingDown && !proxyChanging && !recovery && !networkServiceChanging &&
        !requestingTunnel && (!tunChanging || tunRefreshing)
    }
    var canToggleNetwork: Bool { canToggleTunnel && !tunChanging }
    var canToggleSystemProxy: Bool { canToggleNetwork || (canToggleTunnel && systemProxy && !needsProxyRecovery) }
    var tunnelIssue: String { Message.text(tunnelFailure) }
    var tunnelBlocker:String? {tunRefreshing ? nil : NetworkSetup.tunnelBlocker(phase,jobs:!busyJobs.isEmpty)}
    var tunnelHelp:String {
        if tunRefreshing { return "TUN 仍开启，网络恢复后会自动重试。可随时关闭 TUN，或选择「登录 Wi-Fi」手动暂停。" }
        return tunnelBlocker ?? "通过虚拟网卡接管全部应用 TCP/UDP 流量。可与系统代理独立并行使用。"
    }
    var tunnelProgress:String {
        if !tunnelStep.isEmpty {return tunnelStep}
        if tunRefreshing {return "等待网络恢复"}
        return state.bool("tunChanging") ? "启动中":""
    }
    var serviceOutdated: Bool {
        serviceState == "enabled" && (tunnelFailure == "tun_outdated" || tunnelFailure == "tun_identity")
    }
    var serviceSummary:String {
        if canRepairService {
            if tunnelFailure == "tun_outdated" {
                return "已安装的后台网络服务版本过旧，与当前 Lanvia 协议不兼容。请点「更新服务…」同步更新。"
            }
            if tunnelFailure == "tun_identity" {
                return "后台网络服务与当前版本签名不匹配，会影响 TUN 与系统代理免密切换。请点「更新服务…」重新同步。"
            }
            return "后台网络服务暂时没有响应，会影响 TUN 与系统代理免密切换。可稍后重试或点「修复服务…」。"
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

    // 主动只读检查后台服务安装状态、摘要一致性与 XPC 协议代次，不修改任何网络或代理配置。
    func refreshService() {
        inspectService(probeHealth: true, manual: true)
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

    /// 异步只读探测后台网络服务安装状态、launchd 加载态及二进制摘要匹配性，绝不阻塞主线程 UI。
    func inspectService(probeHealth: Bool = false, manual: Bool = false) {
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        serviceState = "absent"
        serviceNeedsMetadataRefresh = false
        #else
        serviceInspectGeneration &+= 1
        let gen = serviceInspectGeneration
        let bundled = hasBundledService ? (try? Component.network.verifiedURL()) : nil
        Task.detached(priority: .userInitiated) {
            let snap = SystemDaemon.readSnapshot(bundled: bundled)
            await MainActor.run { [weak self] in
                guard let self, self.serviceInspectGeneration == gen else { return }
                self.applyServiceSnapshot(snap, hasBundled: bundled != nil, probeHealth: probeHealth, manual: manual)
            }
        }
        #endif
    }

    private func applyServiceSnapshot(_ snap: SystemDaemon.Snapshot, hasBundled: Bool, probeHealth: Bool, manual: Bool) {
        let previous = serviceState
        if snap.filesInstalled {
            serviceState = "enabled"
            serviceNeedsMetadataRefresh = snap.needsMetadataRefresh
            if !snap.loaded {
                if tunnelFailure.isEmpty || tunnelFailure == "tun_outdated" {
                    tunnelFailure = "tun_service_down"
                }
            } else if !snap.binaryMatches {
                tunnelFailure = "tun_outdated"
            } else if tunnelFailure == "tun_service_down" {
                clearTunnelFailure()
            }
        } else {
            serviceState = hasBundled ? "absent" : "missing"
            serviceNeedsMetadataRefresh = false
            if NetworkSetup.repairable(tunnelFailure) {
                clearTunnelFailure()
            }
        }

        // 仅在文件已安装、launchd 已加载且二进制摘要与包内一致时才允许提示「已就绪」。
        let healthyLocally = snap.filesInstalled && snap.loaded && snap.binaryMatches && !NetworkSetup.repairable(tunnelFailure)
        if healthyLocally && previous == "absent" {
            if issue == NetworkSetup.summary(previous) { issue = "" }
            notice = "后台网络服务已就绪，TUN 与系统代理均可免密切换。"
        }

        if serviceState == "enabled" && !snap.binaryMatches && snap.loaded {
            // 新版主程序首次发现已安装服务字节不一致：优先静默走受控五重验签自更新（0.13.0+ 支持），
            // 旧版服务不认识 LV_UPGRADE 时优雅保持 tun_outdated 并引导一键授权更新。
            if !attemptedAutoServiceUpgrade && !manual {
                attemptSilentServiceUpgrade()
                updated?()
                return
            }
            if manual {
                issue = serviceSummary
            }
            updated?()
            return
        }

        if probeHealth && serviceState == "enabled" {
            probeServiceHealth(manual: manual)
        } else if manual {
            if serviceState != "enabled" {
                notice = serviceSummary
            } else if canRepairService {
                issue = serviceSummary
            } else {
                notice = serviceSummary
            }
        }
        updated?()
    }

    /// 尝试经已安装的 0.13.0+ 后台网络服务执行受控五重强验签防降级自更新（零密码弹窗）。
    /// 若运行中服务为 0.12.x 旧版或校验不适用，静默回退至 tun_outdated 引导用户点「更新服务…」。
    private func attemptSilentServiceUpgrade() {
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        guard ready, serviceState == "enabled", !networkServiceChanging, !tun, !tunChanging,
              !state.bool("sysProxy"), !proxyChanging, !needsProxyRecovery else { return }
        guard (try? Component.network.verifiedURL()) != nil else { return }
        attemptedAutoServiceUpgrade = true
        networkServiceChanging = true
        send("serviceUpgrade", ["digest": Component.network.digest]) { [weak self] reply in
            guard let self else { return }
            self.networkServiceChanging = false
            let code = reply.string("error")
            if code.isEmpty {
                // 自更新已原子替换并令旧进程退场，稍等 launchd 按需切至新版后再做一次完整健康核验。
                self.clearTunnelFailure()
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) { [weak self] in
                    guard let self else { return }
                    self.notice = "后台网络服务已自动同步更新。"
                    self.inspectService(probeHealth: true, manual: false)
                }
            } else {
                // 旧版服务不支持 LV_UPGRADE 或未启用证书签名：保持明确 tun_outdated 状态，绝不伪报就绪。
                self.tunnelFailure = "tun_outdated"
                if self.issue.isEmpty {
                    self.issue = Message.text("tun_outdated")
                }
                self.updated?()
            }
        }
        #endif
    }

    /// 经只读 XPC（LV_IDENTIFY）探测已安装的后台网络服务是否在线、签名匹配且协议代次兼容。
    func probeServiceHealth(manual: Bool = false) {
        guard ready, serviceState == "enabled", !networkServiceChanging, !tunChanging, !proxyChanging else {
            if manual { notice = serviceSummary }
            return
        }
        if tun || state.bool("sysProxy") {
            if NetworkSetup.repairable(tunnelFailure) { clearTunnelFailure() }
            if manual { notice = serviceSummary }
            return
        }
        #if LANVIA_QA
        qaServiceCheck?()
        #elseif !LANVIA_UPDATE_TEST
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
                if self.issue.isEmpty || manual || NetworkSetup.repairable(self.tunnelFailure) {
                    self.issue = Message.text(code)
                }
            } else if code == "tun_service_busy" {
                if manual { self.notice = Message.text(code) }
            } else if manual {
                self.notice = self.serviceSummary
            }
            self.updated?()
        }
        #endif
    }

    /// 自动更新重启站稳后执行只读快照 + 协议代次/摘要检查，必要时静默触发受控自更新。
    func onApplicationUpdated() {
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        attemptedAutoServiceUpgrade = false
        inspectService(probeHealth: true)
        #endif
    }

    // The setup sheet stays open on failure. Settings has no completion
    // callback and shows failures in the main window.
    private func serviceChangeFailed(_ message: String, onReady: ((Bool) -> Void)?) {
        if sheetActive && onReady != nil { sheetIssue = message }
        else { issue = message }
        onReady?(false)
    }

    // 由用户显式确认后安装、更新、修复或移除标准系统级 LaunchDaemon；启动、唤醒或网络切换绝不擅自弹窗。
    func manageNetworkService(register: Bool, repair: Bool = false, onReady: ((Bool) -> Void)? = nil) {
        if sheetActive && onReady != nil { sheetIssue = "" }
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        serviceChangeFailed(Message.text("tun_unavailable"), onReady: onReady)
        #else
        guard !tunChanging, !tun, !state.bool("sysProxy"), !proxyChanging, !networkServiceChanging else {
            serviceChangeFailed("请先关闭正在使用的 TUN 或系统代理，再调整后台网络服务。", onReady: onReady)
            return
        }
        if register && !repair && serviceState == "enabled" && !canRepairService && !serviceNeedsMetadataRefresh {
            notice = serviceSummary
            onReady?(true)
            return
        }
        if !register && !SystemDaemon.filesInstalled {
            notice = "后台网络服务尚未安装。"
            onReady?(false)
            return
        }
        var verifiedBinary: URL?
        var strictReq = ""
        if register {
            do {
                let url = try Component.network.verifiedURL()
                strictReq = try Component.network.strictRequirement(for: url)
                verifiedBinary = url
            } catch {
                serviceChangeFailed("网络组件签名校验失败，请重新安装完整的 Lanvia 应用。", onReady: onReady)
                return
            }
        }
        clearMessages()
        networkServiceChanging = true
        NSApp.activate(ignoringOtherApps: true)
        Task { @MainActor in
            let outcome: SystemDaemon.Outcome
            if register, let binary = verifiedBinary {
                outcome = await Task.detached(priority: .userInitiated) {
                    SystemDaemon.install(verifiedBinary: binary, strictRequirement: strictReq)
                }.value
            } else {
                outcome = await Task.detached(priority: .userInitiated) {
                    SystemDaemon.uninstall()
                }.value
            }
            switch outcome {
            case .succeeded:
                let bundled = try? Component.network.verifiedURL()
                let snap = await Task.detached(priority: .userInitiated) {
                    SystemDaemon.readSnapshot(bundled: bundled)
                }.value
                finishServiceChange(snap, hasBundled: bundled != nil, register: register, repair: repair, onReady: onReady)
            case .cancelled:
                networkServiceChanging = false
                inspectService()
                onReady?(false)
            case .failed(let detail):
                networkServiceChanging = false
                inspectService()
                let action = register ? "安装" : "移除"
                serviceChangeFailed("未能\(action)后台网络服务（\(detail)）。请确认管理员权限后重试。", onReady: onReady)
            }
            updated?()
        }
        #endif
    }

    func finishServiceChange(_ snap: SystemDaemon.Snapshot, hasBundled: Bool, register: Bool, repair: Bool,
                             onReady: ((Bool) -> Void)?) {
        clearTunnelFailure()
        applyServiceSnapshot(snap, hasBundled: hasBundled, probeHealth: false, manual: false)
        // Keep the busy guard through the snapshot, then release it before
        // probing or synchronously starting TUN from the setup sheet.
        networkServiceChanging = false
        if !register {
            notice = "已移除后台网络服务（你的订阅、规则与 VPN 凭据均已保留）。系统代理仍可独立开启。"
            onReady?(true)
        } else if hasBundled && snap.filesInstalled && snap.loaded && snap.binaryMatches {
            notice = repair
                ? "后台网络服务已同步更新，TUN 与系统代理现已就绪。"
                : "后台网络服务已安装就绪，TUN 与系统代理现已支持免密切换。"
            probeServiceHealth()
            onReady?(true)
        } else {
            serviceChangeFailed("服务安装后检查未通过。请重试或前往设置重新检查。", onReady: onReady)
        }
    }

    func toggleTunnel(_ enabled:Bool,navigation:Navigation?=nil, onStarted: ((Bool) -> Void)? = nil) {
        guard canToggleTunnel else {issue=Message.text("busy");return}
        guard enabled != tun else {return}
        if let message=tunnelBlocker {issue=message;return}
        if !enabled {
            clearMessages()
            clearTunnelFailure()
            requestingTunnel=true
            tunnelStep="关闭中"
            send("tun", ["on":false]) { [weak self] _ in self?.finishTunnelRequest() }
            return
        }
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        #if LANVIA_QA
        if enabled, let qaStartTunnel { qaStartTunnel(onStarted ?? { _ in }); return }
        #endif
        issue = Message.text("tun_unavailable")
        #else
        clearMessages()
        // 首次开启 TUN 且后台服务未安装或版本过旧时，直接在当前页面弹出原生引导 Sheet，无需跳去设置页再返回。
        if serviceState == "absent" || serviceOutdated {
            if let navigation {
                navigation.present(.tunSetup)
            } else {
                notice = serviceOutdated
                    ? "后台网络服务版本过旧，请先更新服务后再开启 TUN。"
                    : "首次开启 TUN 需先安装一次后台网络服务，完成后即可免密秒切。"
            }
            onStarted?(false)
            return
        }
        clearTunnelFailure()
        requestingTunnel=true
        tunnelStep="检查路由"
        send("tunPreflight") { [weak self] reply in
            guard let self,self.requestingTunnel,!self.shuttingDown else {return}
            if let code=reply["error"] as? String {
                if code.hasPrefix("tun_") {self.reportTunnelFailure(code)}
                self.finishTunnelRequest()
                onStarted?(false)
                return
            }
            guard self.serviceState=="enabled" else {
                self.finishTunnelRequest()
                if self.serviceState == "absent", let navigation {
                    navigation.present(.tunSetup)
                } else {
                    self.notice = self.serviceSummary
                }
                onStarted?(false)
                return
            }
            guard (try? Component.network.verifiedURL()) != nil else {
                self.finishTunnelRequest()
                self.issue="Lanvia 网络组件没有通过签名校验。请重新安装完整应用。"
                onStarted?(false)
                return
            }
            self.tunnelStep="启动中"
            self.send("tun",["on":true,"digest":Component.network.digest]) { [weak self] r in
                if let code=r["error"] as? String,code.hasPrefix("tun_"){
                    self?.reportTunnelFailure(code)
                    if code == "tun_outdated", let navigation {
                        navigation.present(.tunSetup)
                    }
                }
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
    static let connectedHint="VPN 已连接，尚未接管流量。开启 TUN 或系统代理即可接管公司与应用流量。"
    static func tunnelBlocker(_ phase:VPNPhase,jobs:Bool)->String? {
        switch phase {
        case .connecting,.otp:return "企业 VPN 正在认证。请等认证完成后再切换 TUN。"
        case .connected,.off,.error:return nil
        }
    }
    static func summary(_ state:String)->String {
        switch state {
        case "enabled":return "后台网络服务已就绪，TUN 与系统代理均支持免密切换。"
        case "absent":return "开启 TUN 需安装一次系统级后台网络服务（需管理员授权一次），安装后 TUN 与系统代理均可免密切换；未安装时系统代理仍可独立开启。"
        case "missing":return "未找到后台网络服务文件。请从「应用程序」打开完整的 Lanvia。"
        default:return "正在检查后台网络服务状态…"
        }
    }
    static func repairable(_ code:String)->Bool {
        ["tun_identity","tun_service_down","tun_outdated","tun_unavailable"].contains(code)
    }
}
