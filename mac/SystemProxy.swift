import Foundation
import CryptoKit
import Darwin
import SystemConfiguration

/// Lives exactly as long as the unprivileged guard's pipe. The owner waits for
/// restoration before shutting down the local listener.
@MainActor
final class ProxyControl {
    private let task = Process()
    private let requests = Pipe()
    private let events = Pipe()
    private var released = false
    private var terminal: String?
    private let receive: (String, Bool) -> Void

    init(_ receive: @escaping (String, Bool) -> Void) { self.receive = receive }

    func start(port: Int, recovery: Bool, authorization: String, masterKey: String) throws {
        try start(action: recovery ? "recover" : "enable", port: port, authorization: authorization, masterKey: masterKey)
    }

    func start(action: String, port: Int, authorization: String, masterKey: String) throws {
        #if LANVIA_QA
        // The QA application never launches a network settings process.
        throw Vault.Issue.access
        #else
        guard let data = Data(base64Encoded:masterKey) else { throw Vault.Issue.access }
        let secret = HKDF<SHA256>.deriveKey(inputKeyMaterial:SymmetricKey(data:data),
            info:Data("Lanvia proxy journal key v1".utf8),outputByteCount:32)
        let key = secret.withUnsafeBytes { Data($0).base64EncodedString() }
        var line = try JSONSerialization.data(withJSONObject:[
            "op":action,"port":port,"api":Brand.api,"key":key,
            "authorization":authorization
        ] as Fields)
        line.append(10)
        task.executableURL = try Component.proxy.verifiedURL()
        task.arguments = ["--stdio"]
        task.environment = ["HOME":NSHomeDirectory(), "PATH":"/usr/bin:/bin:/usr/sbin:/sbin"]
        task.standardInput = requests
        task.standardOutput = events
        task.standardError = FileHandle.nullDevice
        try task.run()
        let stream = events.fileHandleForReading
        DispatchQueue.global(qos:.utility).async { [self] in
            var buffer = Data()
            loop: while true {
                let block = stream.availableData
                if block.isEmpty { break }
                buffer.append(block)
                if buffer.count > 256 { break }
                while let i = buffer.firstIndex(of:10) {
                    guard let code = String(data:buffer.prefix(upTo:i),encoding:.utf8) else {break loop}
                    DispatchQueue.main.async { self.handle(code) }
                    buffer.removeSubrange(...i)
                }
            }
            DispatchQueue.main.async { self.receive(self.terminal ?? "transport",true) }
        }
        do { try requests.fileHandleForWriting.write(contentsOf:line) }
        catch { release() }
        line.resetBytes(in:0..<line.count)
        #endif
    }
    func release() {
        guard !released else { return }
        released = true
        try? requests.fileHandleForWriting.close()
    }
    private func handle(_ code: String) {
        guard terminal == nil else { return }
        if code == "on" { receive(code,false) }
        else { terminal = code }
    }
}

@MainActor
extension Core {
    func reportProxyFailure(_ code: String) {
        if code == "proxy_recovery" || code == "proxy_journal" || (hasRecovery && proxyGuard == nil) {
            setIssue(proxyRecoveryMessage, kind: .proxyRecovery)
        } else if ["proxy_interrupted", "proxy_transport", "proxy_failed", "proxy_inactive"].contains(code) {
            setIssue(Message.text(code), kind: .proxyInterrupted)
        } else {
            issue = Message.text(code)
        }
    }

    private var liveProxySettings: Fields? {
        #if LANVIA_QA
        return qaLiveProxies?()
        #elseif LANVIA_UPDATE_TEST
        return nil
        #else
        return SCDynamicStoreCopyProxies(nil) as? Fields
        #endif
    }

    // clean 返回 off 也可能只是偏好设置里已没有匹配项。仍需确认实际生效的全局和分接口代理。
    private func verifyHistoricalCleanup(port: Int) -> Bool {
        guard let current = liveProxySettings else { return false }
        var settings = [current]
        if let scoped = current["__SCOPED__"] {
            guard let interfaces = scoped as? [String: Fields] else { return false }
            settings += interfaces.values
        }
        for entry in settings {
            for mode in ["HTTP", "HTTPS", "SOCKS"] where entry.number(mode + "Enable") != 0 &&
                entry.string(mode + "Proxy") == "127.0.0.1" && entry.number(mode + "Port") == port {
                return false
            }
        }
        return true
    }

    /// 只读复核当前系统生效代理是否已解除（全局与 __SCOPED__ 均不指向本机 127.0.0.1 无认证本地代理端口），
    /// 供旧后台服务异常恢复态下的显式重启更新自救入口复核使用，绝不修改任何第三方或用户代理设置。
    func systemProxyClearForRestart() -> Bool {
        guard let current = liveProxySettings else { return false }
        var settings = [current]
        if let scoped = current["__SCOPED__"] {
            guard let interfaces = scoped as? [String: Fields] else { return false }
            settings += interfaces.values
        }
        let knownPorts = Set([proxyPort, staleProxyPort, serviceResidualPort, preferences.number("port")].filter { (1024...65535).contains($0) })
        for entry in settings {
            for mode in ["HTTP", "HTTPS", "SOCKS"] where entry.number(mode + "Enable") != 0 {
                let host = entry.string(mode + "Proxy")
                let port = entry.number(mode + "Port")
                guard host == "127.0.0.1", (1024...65535).contains(port) else { continue }
                if knownPorts.isEmpty || knownPorts.contains(port) || entry.string(mode + "User").isEmpty {
                    return false
                }
            }
        }
        return true
    }

    /// 统一主窗口顶栏、快捷控制中心与原生菜单的系统代理点击行为：
    /// 处于待恢复或确认残留态时直接执行恢复或跳转清理，不再误走「开启系统代理」路径。
    func handleSystemProxyControl(enable: Bool, navigation: Navigation? = nil) {
        if canCleanStaleProxy {
            if let navigation {
                navigation.settingsSearch = "恢复系统代理"
                navigation.show(.settings)
            } else {
                setIssue(restartBlockMessage, kind: .staleProxy)
            }
            return
        }
        if needsProxyRecovery {
            setSystemProxy(false, recover: true)
            return
        }
        setSystemProxy(enable)
    }

    var staleProxyMessage: String {
        staleProxyPort > 0
            ? "检测到本机残留的失效系统代理（127.0.0.1:\(staleProxyPort)，当前无人监听），可能导致系统断网。请点「清理代理残留…」恢复。"
            : ""
    }

    /// 只读探测系统当前主代理是否指向本机 127.0.0.1:<port> 且该端口无人监听（常见于旧版被强杀或重装后残留）。
    func detectStaleLocalProxy() {
        // 后台服务已权威确认的 proxy_residual 端口绝不被普通本机探测清空。
        let confirmedResidual = serviceResidualPort
        if confirmedResidual > 0 {
            if staleProxyPort != confirmedResidual { staleProxyPort = confirmedResidual }
            return
        }
        guard !systemProxy, !state.bool("sysProxy"), proxyGuard == nil, !proxyChanging, !needsProxyRecovery else {
            if staleProxyPort != 0 { staleProxyPort = 0 }
            return
        }
        guard let raw = liveProxySettings else { return }
        if raw.number("ProxyAutoConfigEnable") != 0 || raw.number("ProxyAutoDiscoveryEnable") != 0 {
            clearIssue(of: .staleProxy)
            if staleProxyPort != 0 { staleProxyPort = 0 }
            return
        }
        var foundPort = 0
        for mode in ["HTTP", "HTTPS", "SOCKS"] {
            if raw.number(mode + "Enable") == 1,
               raw.string(mode + "Proxy") == "127.0.0.1",
               raw.string(mode + "User").isEmpty {
                let p = raw.number(mode + "Port")
                if (1024...65535).contains(p) {
                    if foundPort == 0 { foundPort = p }
                    else if foundPort != p { foundPort = 0; break }
                }
            }
        }
        guard foundPort > 0 else {
            if staleProxyPort != 0 && verifyHistoricalCleanup(port: staleProxyPort) {
                staleProxyPort = 0
                clearIssue(of: .staleProxy)
            }
            return
        }
        let port = foundPort
        // 在后台检测端口是否 ECONNREFUSED，不阻塞主线程 UI。
        Task.detached(priority: .utility) {
            let dead = Self.isLocalPortUnreachable(port)
            await MainActor.run { [weak self] in
                guard let self else { return }
                let confirmed = self.serviceResidualPort
                if confirmed > 0 {
                    if self.staleProxyPort != confirmed { self.staleProxyPort = confirmed }
                    return
                }
                guard self.ready, self.wifiPause == nil, !self.systemProxy, !self.state.bool("sysProxy"),
                      self.proxyGuard == nil, !self.proxyChanging, !self.needsProxyRecovery else { return }
                if dead {
                    guard !self.verifyHistoricalCleanup(port: port) else { return }
                    self.staleProxyPort = port
                    if self.issue.isEmpty {
                        self.setIssue(self.staleProxyMessage, kind: .staleProxy)
                    }
                } else if self.staleProxyPort != 0 {
                    self.clearIssue(of: .staleProxy)
                    self.staleProxyPort = 0
                }
                self.updated?()
            }
        }
    }

    private nonisolated static func isLocalPortUnreachable(_ port: Int) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if res == 0 { return false }
        if errno == ECONNREFUSED { return true }
        if errno != EINPROGRESS { return false }
        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pr = poll(&pfd, 1, 250)
        guard pr > 0 else { return false }
        var soErr: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 else { return false }
        return soErr == ECONNREFUSED
    }

    private func finishProxyAction() {
        proxyChanging = false
        updated?()
        let completion = proxyReleased
        proxyReleased = nil
        completion?()
    }

    /// 清理失败或复核仍未解除时，仅对原先由 Lanvia 保活的本地监听按原端口精确恢复，绝不为原本无人监听的历史残留误启监听。
    private func restoreKeepaliveIfNeeded(
        hadKeepalive: Bool,
        port: Int,
        keepResidualPort: Int,
        issueKind: IssueKind,
        restoredIssue: String,
        unavailableIssue: String,
        noKeepaliveIssue: String
    ) {
        guard hadKeepalive, (1024...65535).contains(port) else {
            staleProxyPort = keepResidualPort
            setIssue(noKeepaliveIssue, kind: issueKind)
            finishProxyAction()
            return
        }
        send("proxy", ["on": true, "port": port]) { [weak self] frame in
            guard let self else { return }
            self.staleProxyPort = keepResidualPort
            if frame["error"] == nil, frame.number("data") == port {
                self.setIssue(restoredIssue, kind: issueKind)
            } else {
                self.setIssue(unavailableIssue, kind: issueKind)
            }
            self.finishProxyAction()
        }
    }

    /// 清理检测到的本机系统代理残留；若当前存在 Lanvia 保活监听，则先授权后停监听，清理失败或复核未解除时按原端口精确恢复监听防断网。
    func cleanStaleProxy() {
        #if LANVIA_UPDATE_TEST
        return
        #else
        let targetPort = staleProxyPort
        guard ready, canCleanStaleProxy, (1024...65535).contains(targetPort), proxyGuard == nil, !state.bool("sysProxy") else {
            return
        }
        let wasServiceRecovery = hasServiceProxyRecovery
        let hadKeepalive = state.string("sysProxyFailure") == "proxy_residual" && proxyPort == targetPort
        persist { [weak self] in
            guard let self, self.ready, self.proxyGuard == nil, self.canCleanStaleProxy,
                  self.staleProxyPort == targetPort, self.hasServiceProxyRecovery == wasServiceRecovery else { return }
            self.proxyChanging = true
            self.notice = ""
            let token: String
            do {
                #if LANVIA_QA
                if let qaAuth = self.qaAuthorizeClean {
                    token = try qaAuth()
                } else {
                    throw Vault.Issue.access
                }
                #else
                token = try self.networkAuthorization()
                #endif
            } catch {
                self.setIssue(Message.text("proxy_permission"), kind: .staleProxy)
                self.finishProxyAction()
                return
            }
            let handleCleanerDone: (String) -> Void = { [weak self] code in
                guard let self else { return }
                self.proxyGuard = nil
                if code == "off" {
                    if wasServiceRecovery {
                        // 后台服务残留必须经 LV_PROXY_RECOVER 权威复核持久化与运行态，绝不在复核前提前宣告网络已恢复或清空端口。
                        self.retryServiceProxyRestore(afterCleanPort: targetPort, restoreKeepalive: hadKeepalive)
                        return
                    }
                    guard self.verifyHistoricalCleanup(port: targetPort) else {
                        self.staleProxyPort = targetPort
                        self.setIssue("尚未确认系统代理已解除。请检查「系统设置 → 网络 → 代理」中指向 127.0.0.1:\(targetPort) 的设置，然后重试。", kind: .staleProxy)
                        self.finishProxyAction()
                        return
                    }
                    self.clearIssue(of: .staleProxy)
                    self.clearIssue(of: .proxyRecovery)
                    self.staleProxyPort = 0
                    self.notice = "已清理失效的系统代理残留。"
                    self.finishProxyAction()
                    return
                }
                let reason = Message.text("proxy_" + code)
                self.restoreKeepaliveIfNeeded(
                    hadKeepalive: hadKeepalive,
                    port: targetPort,
                    keepResidualPort: targetPort,
                    issueKind: .staleProxy,
                    restoredIssue: "\(reason) 已恢复本地监听（127.0.0.1:\(targetPort)）防止断网，可重试清理或在系统设置手动关闭代理。",
                    unavailableIssue: "\(reason) 且原监听端口 127.0.0.1:\(targetPort) 已被占用无法恢复（可能影响当前联网），请在系统设置手动关闭代理后点「重试恢复…」。",
                    noKeepaliveIssue: reason
                )
            }
            let runCleaner: () -> Void = { [weak self] in
                guard let self else { return }
                #if LANVIA_QA
                if let qaCleaner = self.qaRunCleaner {
                    qaCleaner(targetPort, handleCleanerDone)
                    return
                }
                handleCleanerDone("failed")
                #else
                let cleaner = ProxyControl { [weak self] code, done in
                    guard self != nil, done else { return }
                    handleCleanerDone(code)
                }
                do {
                    let master = try self.cachedMasterKey()
                    try cleaner.start(action: "clean", port: targetPort, authorization: token, masterKey: master)
                    self.proxyGuard = cleaner
                } catch {
                    let reason = Message.text(error is Vault.Issue ? "keychain" : "proxy_component")
                    self.restoreKeepaliveIfNeeded(
                        hadKeepalive: hadKeepalive,
                        port: targetPort,
                        keepResidualPort: targetPort,
                        issueKind: .staleProxy,
                        restoredIssue: "\(reason) 已恢复本地监听（127.0.0.1:\(targetPort)）防止断网，可重试清理或在系统设置手动关闭代理。",
                        unavailableIssue: "\(reason) 且原监听端口 127.0.0.1:\(targetPort) 已被占用无法恢复（可能影响当前联网），请在系统设置手动关闭代理后点「重试恢复…」。",
                        noKeepaliveIssue: reason
                    )
                }
                #endif
            }
            if hadKeepalive {
                // 为防断网而保活的本机监听在用户明确授权清理残留前先停止，使 ProxyGuard 可安全校验端口已释放并清理；
                // 必须核实停止监听本身执行成功，失败时立即中止并保持原监听不变。
                self.send("proxy", ["on": false]) { [weak self] frame in
                    guard let self else { return }
                    if let errCode = frame["error"] as? String {
                        self.setIssue("\(Message.text(errCode)) 已保留本地监听（127.0.0.1:\(targetPort)）防止断网，请稍后重试。", kind: .staleProxy)
                        self.finishProxyAction()
                        return
                    }
                    runCleaner()
                }
            } else {
                runCleaner()
            }
        }
        #endif
    }

    var hasRecovery: Bool {
        #if LANVIA_QA
        qaHasProxyJournal
        #else
        FileManager.default.fileExists(atPath:Brand.data.appendingPathComponent("proxy-recovery.lv").path)
        #endif
    }
    func setSystemProxy(_ enabled:Bool, recover:Bool = false) {
        guard ready, !proxyChanging, !enabled || !networkServiceChanging,
              !tunChanging || (tunRefreshing && !requestingTunnel && !enabled && !recover) else {
            issue = Message.text("busy")
            return
        }
        if !enabled && !recover {
            if state.bool("sysProxy") || state.bool("sysProxyChanging") || state.bool("sysProxyRecovery") {
                retryServiceProxyRestore()
                return
            }
            releaseProxy()
            return
        }
        if recover {
            if state.bool("sysProxyRecovery") {
                retryServiceProxyRestore()
                return
            }
            guard proxyGuard == nil, !state.bool("sysProxy"), hasRecovery else { return }
            startProxyViaGuard(recover: true)
            return
        }
        guard proxyGuard == nil, !state.bool("sysProxy") else {return}
        if hasServiceProxyRecovery {
            setIssue(proxyRecoveryMessage, kind: serviceResidualPort > 0 ? .staleProxy : .proxyRecovery)
            return
        }
        if hasRecovery {setIssue(proxyRecoveryMessage, kind: .proxyRecovery);return}
        // 自动接管也不能覆盖尚未确认清理的历史代理。
        if staleProxyPort > 0 {
            setIssue(staleProxyMessage, kind: .staleProxy)
            return
        }
        #if LANVIA_QA
        if let qaStartProxy { qaStartProxy(); return }
        #endif
        // 系统代理不依赖后台网络服务：仅当服务已就绪时优先复用以实现免密切换；
        // 若服务因版本升级签名不匹配或无响应而失败，记录可修复状态并回退独立 ProxyGuard，同时明确提示并引导一键修复服务。
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        if !recover {
            if serviceState == "enabled" && NetworkSetup.repairable(tunnelFailure) {
                clearMessages()
                startProxyViaGuard(recover: false, degradedReason: tunnelFailure)
                return
            }
            if serviceState == "enabled", (try? Component.network.verifiedURL()) != nil {
                clearMessages()
                proxyChanging = true
                send("sysProxy", ["on": true, "digest": Component.network.digest]) { [weak self] frame in
                    guard let self else {return}
                    self.proxyChanging = false
                    if let code = frame["error"] as? String {
                        if NetworkSetup.repairable(code) {
                            self.tunnelFailure = code
                            self.issue = ""
                            self.startProxyViaGuard(recover: false, degradedReason: code)
                            return
                        }
                        if code == "proxy_failed" {
                            self.issue = ""
                            self.startProxyViaGuard(recover: false)
                            return
                        }
                        self.reportProxyFailure(code)
                    } else {
                        if self.staleProxyPort != 0 {
                            self.clearIssue(of: .staleProxy)
                            self.staleProxyPort = 0
                        }
                        if NetworkSetup.repairable(self.tunnelFailure) {
                            self.clearTunnelFailure()
                        }
                    }
                    self.updated?()
                }
                return
            }
        }
        #endif
        startProxyViaGuard(recover: recover)
    }

    /// 依据后台网络服务返回的真实恢复结果更新用户提示与残留入口，绝不将“无记录”或“未确认”误报为“已恢复”。
    func applyServiceProxyRestoreResult(_ data: Fields, wasRecovering: Bool) {
        let outcome = data.string("outcome")
        let residualPort = data.number("port")
        switch outcome {
        case "restored":
            clearIssue(of: .proxyRecovery)
            if staleProxyPort != 0 {
                clearIssue(of: .staleProxy)
                staleProxyPort = 0
            }
            if !hasRecovery {
                notice = "已恢复 Lanvia 接管前的系统代理设置。"
            }
        case "clean":
            clearIssue(of: .proxyRecovery)
            if staleProxyPort != 0 {
                clearIssue(of: .staleProxy)
                staleProxyPort = 0
            }
            if wasRecovering && !hasRecovery {
                notice = "后台网络服务已无待恢复记录，当前系统代理未指向 Lanvia。"
            }
        case "external":
            clearIssue(of: .proxyRecovery)
            if staleProxyPort != 0 {
                clearIssue(of: .staleProxy)
                staleProxyPort = 0
            }
            notice = "系统代理已由其他应用或系统设置更改，Lanvia 未覆盖当前代理设置。"
        case "residual":
            if (1024...65535).contains(residualPort) {
                staleProxyPort = residualPort
                setIssue(
                    Self.proxyRecoveryText(serviceRecovery: true, hasJournal: hasRecovery, liveProxy: proxy, failureCode: "proxy_residual", residualPort: residualPort),
                    kind: .staleProxy
                )
            } else {
                setIssue(
                    Self.proxyRecoveryText(serviceRecovery: true, hasJournal: hasRecovery, liveProxy: proxy, failureCode: "proxy_residual"),
                    kind: .proxyRecovery
                )
            }
        default:
            staleProxyPort = 0
            setIssue(
                Self.proxyRecoveryText(serviceRecovery: true, hasJournal: hasRecovery, liveProxy: proxy, failureCode: "proxy_unconfirmed"),
                kind: .proxyRecovery
            )
        }
    }

    private func retryServiceProxyRestore(afterCleanPort: Int = 0, restoreKeepalive: Bool = false) {
        let wasRecovering = hasServiceProxyRecovery || afterCleanPort > 0
        proxyChanging = true
        var args: Fields = ["on": false]
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        if !Component.network.digest.isEmpty {
            args["digest"] = Component.network.digest
        }
        #endif
        let handleRestoreResponse: (Fields) -> Void = { [weak self] frame in
            guard let self else { return }
            if afterCleanPort > 0 {
                if let code = frame["error"] as? String {
                    // 回复可能早于新状态帧。不能沿用上次残留端口或临时停监听时的文案。
                    let base = "清理后未能确认系统代理状态。"
                    self.restoreKeepaliveIfNeeded(
                        hadKeepalive: restoreKeepalive,
                        port: afterCleanPort,
                        keepResidualPort: 0,
                        issueKind: .proxyRecovery,
                        restoredIssue: "\(base) 已恢复本地监听（127.0.0.1:\(afterCleanPort)）防止断网，请点「重试恢复…」或检查系统代理设置。",
                        unavailableIssue: "\(base) 且原监听端口 127.0.0.1:\(afterCleanPort) 已被占用无法恢复（可能影响当前联网），请检查系统代理设置后点「重试恢复…」。",
                        noKeepaliveIssue: "\(base) \(Message.text(code))"
                    )
                    return
                }
                let data = frame.object("data")
                let outcome = data.string("outcome")
                switch outcome {
                case "clean", "restored":
                    self.clearIssue(of: .proxyRecovery)
                    self.clearIssue(of: .staleProxy)
                    self.staleProxyPort = 0
                    if !self.hasRecovery {
                        self.notice = "已清理失效的系统代理残留。"
                    }
                    self.finishProxyAction()
                case "external":
                    self.clearIssue(of: .proxyRecovery)
                    self.clearIssue(of: .staleProxy)
                    self.staleProxyPort = 0
                    self.notice = "系统代理已由其他应用或系统设置更改，Lanvia 未覆盖当前代理设置。"
                    self.finishProxyAction()
                case "residual":
                    let reported = data.number("port")
                    let residualPort = (1024...65535).contains(reported) ? reported : afterCleanPort
                    self.restoreKeepaliveIfNeeded(
                        hadKeepalive: restoreKeepalive,
                        port: afterCleanPort,
                        keepResidualPort: residualPort,
                        issueKind: .staleProxy,
                        restoredIssue: "系统代理运行态仍指向 127.0.0.1:\(residualPort)（未能自动清除），已恢复本地监听防止断网。请在「系统设置 → 网络 → 代理」手动关闭后点「重试恢复…」。",
                        unavailableIssue: "系统代理运行态仍指向 127.0.0.1:\(residualPort)（未能自动清除），且原监听端口 127.0.0.1:\(afterCleanPort) 已被占用无法恢复（可能影响当前联网）。请在系统设置手动关闭代理后点「重试恢复…」。",
                        noKeepaliveIssue: Self.proxyRecoveryText(serviceRecovery: true, hasJournal: self.hasRecovery, liveProxy: self.proxy, failureCode: "proxy_residual", residualPort: residualPort)
                    )
                default:
                    self.restoreKeepaliveIfNeeded(
                        hadKeepalive: restoreKeepalive,
                        port: afterCleanPort,
                        keepResidualPort: 0,
                        issueKind: .proxyRecovery,
                        restoredIssue: "清理后暂无法确认系统代理是否已解除，已恢复本地监听（127.0.0.1:\(afterCleanPort)）防止断网。请点「重试恢复…」再次核查或检查系统网络代理设置。",
                        unavailableIssue: "清理后暂无法确认系统代理是否已解除，且原监听端口 127.0.0.1:\(afterCleanPort) 已被占用无法恢复（可能影响当前联网）。请点「重试恢复…」再次核查或检查系统网络代理设置。",
                        noKeepaliveIssue: Self.proxyRecoveryText(serviceRecovery: true, hasJournal: self.hasRecovery, liveProxy: self.proxy, failureCode: "proxy_unconfirmed")
                    )
                }
                return
            }
            self.proxyChanging = false
            if let code = frame["error"] as? String {
                self.setIssue("\(Message.text(code)) 请重试恢复系统代理。", kind: .proxyRecovery)
            } else {
                self.applyServiceProxyRestoreResult(frame.object("data"), wasRecovering: wasRecovering)
            }
            self.updated?()
        }
        #if LANVIA_QA
        if let override = qaServiceRestoreOverride {
            override(args, handleRestoreResponse)
            return
        }
        #endif
        send("sysProxy", args, then: handleRestoreResponse)
    }

    private func startProxyViaGuard(recover: Bool, degradedReason: String = "") {
        persist { [weak self] in
            guard let self, self.ready, self.proxyGuard == nil, !self.proxyChanging, !self.tunChanging else {return}
            self.proxyChanging=true
            if !recover {
                // 始终向内核确认并获取当前真实活跃的本地代理端口，杜绝降级时把已关闭的过期端口写入系统代理。
                self.send("proxy",["on":true]) { [weak self] frame in
                    guard let self else {return}
                    guard frame["error"]==nil else {self.proxyChanging=false;return}
                    self.enableGuard(port:frame.number("data"),recover:false,degradedReason:degradedReason)
                }
            } else {
                let port=Int(self.proxy.split(separator:":").last ?? "0") ?? 0
                self.enableGuard(port:port,recover:true,degradedReason:degradedReason)
            }
        }
    }

    private func stopListenerIfReleased() {
        guard ready, !hasRecovery, !hasServiceProxyRecovery, proxyGuard==nil else {return}
        send("proxy",["on":false])
    }

    private func enableGuard(port:Int, recover:Bool, degradedReason: String = "") {
        guard ready, proxyGuard==nil, recover || (1024...65535).contains(port) else {
            proxyChanging=false
            stopListenerIfReleased()
            return
        }
        let token: String
        do { token = try networkAuthorization() }
        catch {
            proxyChanging=false
            stopListenerIfReleased()
            if NetworkSetup.repairable(degradedReason) {
                tunnelFailure = degradedReason
                issue = Message.text(degradedReason)
            } else {
                issue = Message.text("proxy_permission")
            }
            return
        }
        let guardProcess = ProxyControl { [weak self] code, done in
            guard let self else {return}
            self.systemProxy = code == "on" && !done
            self.proxyChanging = false
            if code == "on" && !done {
                self.clearIssue(of: .proxyInterrupted)
                self.clearIssue(of: .staleProxy)
                if self.staleProxyPort != 0 { self.staleProxyPort = 0 }
                if NetworkSetup.repairable(degradedReason) {
                    self.tunnelFailure = degradedReason
                    self.notice = degradedReason == "tun_outdated"
                        ? "已临时启用独立系统代理。后台网络服务版本过旧，点「更新服务…」后可恢复免密切换与 TUN。"
                        : "已临时启用独立系统代理。后台网络服务需要同步更新，点「更新服务…」后可恢复免密切换与 TUN。"
                }
            }
            if done {
                self.proxyGuard = nil
                self.proxyGuardSawListener = false
                self.stopListenerIfReleased()
                if code == "none" {
                    self.clearIssue(of: .proxyRecovery)
                    self.notice = "未发现待恢复的系统代理日志，未改动系统代理设置。"
                    self.detectStaleLocalProxy()
                } else if code != "off" {
                    if NetworkSetup.repairable(degradedReason) {
                        self.tunnelFailure = degradedReason
                        self.issue = Message.text(degradedReason)
                    } else {
                        self.reportProxyFailure("proxy_"+code)
                    }
                } else if recover {
                    self.clearIssue(of: .proxyRecovery)
                    self.notice = "已恢复 Lanvia 接管前的系统代理设置。"
                }
            }
            self.updated?()
            if done {
                let completion = self.proxyReleased
                self.proxyReleased = nil
                completion?()
            }
        }
        do {
            let master = try cachedMasterKey()
            self.proxyGuardSawListener = !self.proxy.isEmpty
            try guardProcess.start(port:port,recovery:recover,authorization:token,masterKey:master)
            self.proxyGuard = guardProcess
            self.proxyChanging = true
        } catch {
            self.proxyChanging=false
            self.stopListenerIfReleased()
            if NetworkSetup.repairable(degradedReason) {
                self.tunnelFailure = degradedReason
                self.issue = Message.text(degradedReason)
            } else {
                self.reportProxyFailure(error is Vault.Issue ? "keychain":"proxy_component")
            }
        }
    }

    func releaseProxy(then: (() -> Void)? = nil) {
        guard let control = proxyGuard else { then?(); return }
        if let then {
            let previous = proxyReleased
            proxyReleased = { previous?(); then() }
        }
        proxyChanging = true
        control.release()
    }
}
