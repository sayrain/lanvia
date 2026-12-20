import Foundation
import CryptoKit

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
        #if LANVIA_QA
        // The QA application never launches a network settings process.
        throw Vault.Issue.access
        #else
        guard let data = Data(base64Encoded:masterKey) else { throw Vault.Issue.access }
        let secret = HKDF<SHA256>.deriveKey(inputKeyMaterial:SymmetricKey(data:data),
            info:Data("Lanvia proxy journal key v1".utf8),outputByteCount:32)
        let key = secret.withUnsafeBytes { Data($0).base64EncodedString() }
        var line = try JSONSerialization.data(withJSONObject:[
            "op":recovery ? "recover" : "enable","port":port,"api":Brand.api,"key":key,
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
                    } else if NetworkSetup.repairable(self.tunnelFailure) {
                        self.clearTunnelFailure()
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
            if code == "on" && !done && NetworkSetup.repairable(degradedReason) {
                self.tunnelFailure = degradedReason
                self.notice = "已临时启用独立系统代理。后台网络服务与当前版本不匹配，点「修复服务…」后可恢复免密切换与 TUN。"
            }
            if done {
                self.proxyGuard = nil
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
