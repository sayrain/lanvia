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
    var staleProxyMessage: String {
        staleProxyPort > 0
            ? "检测到本机残留的失效系统代理（127.0.0.1:\(staleProxyPort)，当前无人监听），可能导致系统断网。请点「清理代理残留…」恢复。"
            : ""
    }

    /// 只读探测系统当前主代理是否指向本机 127.0.0.1:<port> 且该端口无人监听（常见于旧版被强杀或重装后残留）。
    func detectStaleLocalProxy() {
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        guard !systemProxy, !state.bool("sysProxy"), proxyGuard == nil, !proxyChanging, !hasRecovery else {
            if staleProxyPort != 0 { staleProxyPort = 0 }
            return
        }
        guard let raw = SCDynamicStoreCopyProxies(nil) as? Fields else {
            if staleProxyPort != 0 { staleProxyPort = 0 }
            return
        }
        if raw.number("ProxyAutoConfigEnable") != 0 || raw.number("ProxyAutoDiscoveryEnable") != 0 {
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
            if staleProxyPort != 0 { staleProxyPort = 0 }
            return
        }
        // 在后台检测端口是否 ECONNREFUSED，不阻塞主线程 UI。
        Task.detached(priority: .utility) {
            let dead = Self.isLocalPortUnreachable(foundPort)
            await MainActor.run { [weak self] in
                guard let self else { return }
                guard !self.systemProxy, !self.state.bool("sysProxy"), self.proxyGuard == nil, !self.hasRecovery else {
                    self.staleProxyPort = 0
                    return
                }
                if dead {
                    self.staleProxyPort = foundPort
                    if self.issue.isEmpty {
                        self.issue = self.staleProxyMessage
                    }
                } else if self.staleProxyPort != 0 {
                    if self.issue == self.staleProxyMessage { self.issue = "" }
                    self.staleProxyPort = 0
                }
                self.updated?()
            }
        }
        #endif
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

    /// 清理检测到无人监听的本机系统代理残留。
    func cleanStaleProxy() {
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        let targetPort = staleProxyPort
        guard ready, targetPort > 0, !proxyChanging, !tunChanging, proxyGuard == nil, !state.bool("sysProxy") else {
            return
        }
        persist { [weak self] in
            guard let self, self.ready, self.proxyGuard == nil, !self.proxyChanging else { return }
            self.proxyChanging = true
            let token: String
            do { token = try self.networkAuthorization() }
            catch {
                self.proxyChanging = false
                self.issue = Message.text("proxy_permission")
                return
            }
            let cleaner = ProxyControl { [weak self] code, done in
                guard let self, done else { return }
                self.proxyGuard = nil
                self.proxyChanging = false
                if code == "off" {
                    if self.issue == self.staleProxyMessage { self.issue = "" }
                    self.staleProxyPort = 0
                    self.notice = "已清理失效的系统代理残留，网络已恢复。"
                } else {
                    self.issue = Message.text("proxy_" + code)
                }
                self.updated?()
            }
            do {
                let master = try self.cachedMasterKey()
                try cleaner.start(action: "clean", port: targetPort, authorization: token, masterKey: master)
                self.proxyGuard = cleaner
            } catch {
                self.proxyChanging = false
                self.issue = Message.text(error is Vault.Issue ? "keychain" : "proxy_failed")
            }
        }
        #endif
    }

    var hasRecovery: Bool {
        #if LANVIA_QA
        false
        #else
        FileManager.default.fileExists(atPath:Brand.data.appendingPathComponent("proxy-recovery.lv").path)
        #endif
    }
    func setSystemProxy(_ enabled:Bool, recover:Bool = false) {
        guard ready, !proxyChanging, !tunChanging else { issue = Message.text("busy"); return }
        if !enabled && !recover {
            if state.bool("sysProxy") {
                proxyViaService = true
                proxyChanging = true
                send("sysProxy", ["on": false]) { [weak self] _ in
                    self?.proxyViaService = false
                    self?.proxyChanging = false
                    self?.updated?()
                }
                return
            }
            releaseProxy()
            return
        }
        guard proxyGuard == nil, !state.bool("sysProxy") else {return}
        if !recover && hasRecovery {issue = Message.text("proxy_recovery");return}
        if recover && !hasRecovery {return}
        // 系统代理不依赖后台网络服务：仅当服务已就绪时优先复用以实现免密切换；
        // 若服务因版本升级签名不匹配或无响应而失败，记录可修复状态并回退独立 ProxyGuard，同时明确提示并引导一键修复服务。
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        if !recover {
            inspectService()
            if serviceState == "enabled", (try? Component.network.verifiedURL()) != nil {
                clearMessages()
                proxyViaService = true
                proxyChanging = true
                send("sysProxy", ["on": true, "digest": Component.network.digest]) { [weak self] frame in
                    guard let self else {return}
                    self.proxyViaService = false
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
                        self.issue = Message.text(code)
                    } else {
                        if self.staleProxyPort != 0 { self.staleProxyPort = 0 }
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

    private func startProxyViaGuard(recover: Bool, degradedReason: String = "") {
        persist { [weak self] in
            guard let self, self.ready, self.proxyGuard == nil, !self.proxyChanging, !self.tunChanging else {return}
            self.proxyViaService = false
            self.proxyChanging=true
            if !recover && self.proxy.isEmpty {
                self.send("proxy",["on":true]) { [weak self] frame in
                    guard let self else {return}
                    guard frame["error"]==nil else {self.proxyChanging=false;return}
                    self.enableGuard(port:frame.number("data"),recover:false,degradedReason:degradedReason)
                }
            } else {
                let port=Int(self.proxy.split(separator:":").last ?? "0") ?? 0
                self.enableGuard(port:port,recover:recover,degradedReason:degradedReason)
            }
        }
    }

    private func stopListenerIfReleased() {
        guard ready, !hasRecovery, proxyGuard==nil else {return}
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
                if self.staleProxyPort != 0 { self.staleProxyPort = 0 }
                if NetworkSetup.repairable(degradedReason) {
                    self.tunnelFailure = degradedReason
                    self.notice = "已临时启用独立系统代理。后台网络服务与当前版本不匹配，点「修复服务…」后可恢复免密切换与 TUN。"
                }
            }
            if done {
                self.proxyGuard = nil
                self.proxyGuardSawListener = false
                self.stopListenerIfReleased()
                if code != "off" {
                    if NetworkSetup.repairable(degradedReason) {
                        self.tunnelFailure = degradedReason
                        self.issue = Message.text(degradedReason)
                    } else {
                        self.issue = Message.text("proxy_"+code)
                    }
                }
                if code == "off" && recover { self.notice = "已恢复 Lanvia 接管前的系统代理设置。" }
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
                self.issue=Message.text(error is Vault.Issue ? "keychain":"proxy_failed")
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
