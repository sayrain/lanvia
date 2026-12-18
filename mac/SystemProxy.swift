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

    func start(port: Int, recovery: Bool) throws {
        #if LANVIA_QA
        // The QA application never launches a network settings process.
        throw Vault.Issue.access
        #else
        let master = try Vault.master(create:false)
        guard let data = Data(base64Encoded:master) else { throw Vault.Issue.access }
        let secret = HKDF<SHA256>.deriveKey(inputKeyMaterial:SymmetricKey(data:data),
            info:Data("Lanvia proxy journal key v1".utf8),outputByteCount:32)
        let key = secret.withUnsafeBytes { Data($0).base64EncodedString() }
        var line = try JSONSerialization.data(withJSONObject:[
            "op":recovery ? "recover" : "enable","port":port,"api":Brand.api,"key":key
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
        guard ready, !proxyChanging else { issue = Message.text("busy"); return }
        if !enabled && !recover {
            releaseProxy()
            return
        }
        guard proxyGuard == nil else {return}
        if !recover && hasRecovery {issue = Message.text("proxy_recovery");return}
        if recover && !hasRecovery {return}
        persist { [weak self] in
            guard let self, self.ready, self.proxyGuard == nil, !self.proxyChanging else {return}
            self.proxyChanging=true
            if !recover && self.proxy.isEmpty {
                self.send("proxy",["on":true]) { [weak self] frame in
                    guard let self else {return}
                    guard frame["error"]==nil else {self.proxyChanging=false;return}
                    self.enableGuard(port:frame.number("data"),recover:false)
                }
            } else {
                let port=Int(self.proxy.split(separator:":").last ?? "0") ?? 0
                self.enableGuard(port:port,recover:recover)
            }
        }
    }

    private func stopListenerIfReleased() {
        guard ready, !hasRecovery, proxyGuard==nil else {return}
        send("proxy",["on":false])
    }

    private func enableGuard(port:Int, recover:Bool) {
        guard ready, proxyGuard==nil, recover || (1024...65535).contains(port) else {
            proxyChanging=false
            stopListenerIfReleased()
            return
        }
        let guardProcess = ProxyControl { [weak self] code, done in
            guard let self else {return}
            self.systemProxy = code == "on" && !done
            self.proxyChanging = false
            if done {
                self.proxyGuard = nil
                self.stopListenerIfReleased()
                if code != "off" { self.issue = Message.text("proxy_"+code) }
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
            try guardProcess.start(port:port,recovery:recover)
            self.proxyGuard = guardProcess
            self.proxyChanging = true
        } catch {
            self.proxyChanging=false
            self.stopListenerIfReleased()
            self.issue=Message.text(error is Vault.Issue ? "keychain":"proxy_failed")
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
