import AppKit
import Combine
import CryptoKit
import Foundation
import Security

typealias Fields = [String: Any]

// The raw frame is never logged. These helpers keep optional JSON fields
// from becoming a source of stale defaults in the menu or the main window.
extension Dictionary where Key == String, Value == Any {
    func string(_ key: String) -> String { self[key] as? String ?? "" }
    func bool(_ key: String) -> Bool { self[key] as? Bool ?? false }
    func number(_ key: String) -> Int { (self[key] as? NSNumber)?.intValue ?? 0 }
    func object(_ key: String) -> Fields { self[key] as? Fields ?? [:] }
    func rows(_ key: String) -> [Fields] { self[key] as? [Fields] ?? [] }
    func strings(_ key: String) -> [String] { self[key] as? [String] ?? [] }
}

enum Vault {
    enum Issue: Error { case access }
    #if LANVIA_QA
    private static var fixture: [String:Data] = [:]
    static func get(_ account:String) throws -> Data? { fixture[account] }
    static func remove(_ account:String) throws { fixture.removeValue(forKey:account) }
    static func save(_ data:Data,account:String) throws { fixture[account]=data }
    static func master(create:Bool) throws -> String { throw Issue.access }
    #else
    static func query(_ account: String) -> Fields {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: Brand.keychain,
         kSecAttrAccount as String: account,
         kSecAttrSynchronizable as String: false]
    }
    static func get(_ account: String) throws -> Data? {
        var request = query(account)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let result = SecItemCopyMatching(request as CFDictionary, &item)
        if result == errSecItemNotFound { return nil }
        guard result == errSecSuccess, let data = item as? Data else { throw Issue.access }
        return data
    }
    static func save(_ data: Data, account: String) throws {
        let q = query(account)
        let attrs = [kSecValueData as String: data] as Fields
        var details = q.merging(attrs) { _, new in new }
        details[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        var status = SecItemAdd(details as CFDictionary, nil)
        if status == errSecDuplicateItem {
            status = SecItemUpdate(q as CFDictionary, attrs as CFDictionary)
        }
        guard status == errSecSuccess else { throw Issue.access }
    }
    static func remove(_ account: String) throws {
        let result = SecItemDelete(query(account) as CFDictionary)
        if result != errSecSuccess && result != errSecItemNotFound { throw Issue.access }
    }
    static func master(create: Bool) throws -> String {
        let name = "config-v1"
        if let data = try get(name), data.count == 32 { return data.base64EncodedString() }
        guard create else { throw Issue.access }
        let key = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        // Do not replace a concurrently created or previously unreadable key.
        var request = query(name)
        request[kSecValueData as String] = key
        request[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let result = SecItemAdd(request as CFDictionary, nil)
        if result == errSecDuplicateItem { return try master(create: false) }
        guard result == errSecSuccess else { throw Issue.access }
        return key.base64EncodedString()
    }
    #endif
    static func account(_ profile: Fields, username: String) -> String {
        // Authentication material is scoped to the exact gateway, CA, identity and profile.
        var properties = [profile.string("type"), profile.string("gateway"), profile.string("ca"), username]
        if profile.string("type") == "wireguard" { properties += [profile.string("publicKey"),profile.string("address")] }
        let material = properties.joined(separator:"\u{0}")
        return "vpn." + profile.string("id") + "." + SHA256.hash(data: Data(material.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

enum Message {
    static func text(_ key: String) -> String {
        switch key {
        case "": return ""
        case "invalid": return "请核对网关、账号和认证方式。网关只支持 HTTPS。"
        case "busy": return "另一个连接或操作正在进行，请等待完成或先断开。"
        case "password": return "账号或密码未通过验证，请检查后重试。"
        case "certificate": return "证书不受信任、已过期或主机名不匹配。连接已停止，请核对网关和企业 CA。"
        case "tls": return "网关加密方式不兼容。需要 TLS 1.2 或更高版本及受支持的密钥，已停止连接。"
        case "protocol": return "网关返回了无法识别的数据，连接已停止。请核对网关及客户端兼容性。"
        case "network": return "网关连接中断。请检查网络，恢复后手动重新连接。"
        case "otp": return "动态口令不正确。请使用令牌当前显示的新口令。"
        case "stale": return "配置已更改或验证已结束，请核对网关后重新连接。"
        case "reused": return "这条口令已使用，请等待令牌刷新后重新输入。"
        case "expired": return "VPN 会话已过期，请重新认证。"
        case "timeout": return "验证超时，请重新连接。"
        case "unsupported": return "网关要求的验证方式尚不支持，未继续提交凭据。"
        case "denied": return "网关资源或授权范围不符合保护要求。请向管理员核对下发的地址和端口。"
        case "blocked": return "访问被保护规则阻断。请检查公司网络范围和 VPN 会话。"
        case "refused": return "网关暂未分配隧道，请确认其他设备是否仍在连接。"
        case "dns": return "企业 DNS 不可用，已阻止向其他解析器回退。"
        case "tun_conflict": return "TUN 与已有路由、虚拟地址或公司网段重叠。请检查其他隧道和内网范围。"
        case "tun_resolver": return "无法确认 TUN 独立 DNS 或原网络的解析器，已停止启用。"
        case "tun_lost": return "网络路径或辅助服务已变化。TUN 已停止，请检查网络后手动重试。"
        case "tun_permission": return "系统授权或组件身份校验未通过，未启用 TUN。"
        case "tun_unavailable": return "网络服务不可用。请检查应用位置、签名、服务注册和系统设置中的后台授权。"
        case "proxy_permission": return "系统未授权修改网络偏好设置。请确认权限后重试。"
        case "proxy_inactive": return "当前网络服务不可用或存在多个主服务。已保留系统设置。"
        case "proxy_conflict": return "当前服务已有代理或自动配置。请先在原应用中关闭，再交由 Lanvia 管理。"
        case "proxy_recovery", "proxy_journal": return "有待恢复的代理设置。请在设置中检查并恢复上次由 Lanvia 接管的项目。"
        case "proxy_changed": return "网络或系统代理已变化。Lanvia 已停止接管，保留其他应用的修改。"
        case "proxy_failed", "proxy_transport": return "系统代理组件未正常完成。请检查签名和待恢复设置。"
        case "port": return "端口不可用，请更改监听端口。"
        case "loop": return "连接将形成代理回环，已阻止。"
        case "unavailable": return "出口或本地端口不可用，请检查选择及占用情况。"
        case "invalid_config", "invalid rule": return "配置无效，原配置仍然生效。请核对规则、网段和必填项。"
        case "no_supported_nodes": return "配置中没有可安全导入的节点，当前订阅保持不变。"
        case "invalid_feed", "unsafe_feed": return "订阅不兼容或含有不安全设置，请检查格式、地址和证书。"
        case "selected_removed": return "新版订阅会移除已选出口，已保留原版。请在订阅中选择「更换来源」预览变化。"
        case "feed_fake_ip": return "订阅域名解析为虚拟地址。请检查当前代理的系统代理设置，或将此域名加入 Fake-IP 例外，再重新粘贴获取。"
        case "feed_redirect": return "服务商返回了跳转，未转发订阅密钥。请稍后重试，或从服务商复制最新的直达链接。"
        case "feed_limited": return "订阅请求过于频繁。请稍后重试。"
        case "feed_denied": return "服务商拒绝了请求。请检查订阅是否有效，或重新复制订阅链接。"
        case "fetch_failed": return "订阅获取失败，请检查 HTTPS 地址和网络。已保留原配置。"
        case "vault_locked": return "无法解锁本地配置，请检查钥匙串和文件权限。原文件已保留。"
        case "review_recovery": return "当前配置损坏，已读取上一版。请核对公司范围并保存，核对前暂停联网。"
        case "backup_password": return "请为加密备份使用至少 12 个字符的独立密码。"
        case "backup_invalid": return "备份无法解密。请核对密码、版本和文件完整性，原配置保持不变。"
        case "no_backup": return "还没有可以恢复的本地版本。"
        case "preview_expired": return "预览已失效，请重新读取所选文件。"
        case "keychain": return "无法访问 Lanvia 钥匙串项目。请检查钥匙串是否已解锁。"
        case "core": return "内核不可用。请重新打开应用并检查签名和同版本组件。"
        case "read": return "无法读取所选文件，请检查大小、编码和权限。"
        case "save": return "保存失败，请检查可用空间和目标权限。"
        default: return "操作未完成，请检查输入和当前连接状态。"
        }
    }
}

private final class Wire {
    let input = Pipe()
    let output = Pipe()
    let writeQueue = DispatchQueue(label: "Lanvia.pipe.write")
    private var buffer = Data()
    func send(_ frame: Fields) {
        guard var data = try? JSONSerialization.data(withJSONObject: frame) else { return }
        data.append(10)
        let block = data
        writeQueue.async { [input] in
            try? input.fileHandleForWriting.write(contentsOf: block)
        }
    }
    func receive(_ callback: @escaping (Fields) -> Void) {
        let stream = output.fileHandleForReading
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            while true {
                let chunk = stream.availableData
                if chunk.isEmpty { break }
                buffer.append(chunk)
                while let i = buffer.firstIndex(of: 10) {
                    let frame = buffer.prefix(upTo: i)
                    guard let obj = try? JSONSerialization.jsonObject(with: frame) as? Fields else { return }
                    callback(obj)
                    buffer.removeSubrange(...i)
                }
                if buffer.count > 64 * 1024 * 1024 { try? stream.close(); break }
            }
        }
    }
    func finish() {
        writeQueue.async { [input] in try? input.fileHandleForWriting.close() }
    }
}

// Keep frequent samples independent from configuration and authentication.
// Only views displaying counters should redraw for a traffic event.
@MainActor
final class TrafficData: ObservableObject {
    @Published fileprivate(set) var snapshot: Fields = [:]
}

@MainActor
final class Core: ObservableObject {
    @Published private(set) var state: Fields = [:]
    let meter = TrafficData()
    let zoom = WindowZoom()
    let updates = ApplicationUpdater()
    private(set) var traffic: Fields {
        get { meter.snapshot }
        set { meter.snapshot = newValue }
    }
    private(set) var index = Directory()
    private(set) var samples: [SpeedSample] = []
    private(set) var revision = 0
    @Published var notice = ""
    @Published var issue = ""
    @Published var ready = false
    @Published var systemProxy = false
    @Published var proxyChanging = false
    var proxyGuard: ProxyControl?
    var proxyReleased: (() -> Void)?
    @Published var requestingTunnel = false
    @Published var hotkeyActive = false
    @Published var alertStatus = "unknown"
    @Published var loginStatus = "unknown"
    @Published var serviceState = "unknown"
    private let wire = Wire()
    private let process = Process()
    #if LANVIA_QA
    var qaChild:pid_t { process.processIdentifier }
    var qaDenyStorage=false
    #endif
    private var completions: [String: (Fields) -> Void] = [:]
    private var stopping = false
    private var completion: (() -> Void)?
    var updated: (() -> Void)?
    var changedTraffic: (() -> Void)?
    var firstState: (() -> Void)?
    var config: Fields { state.object("config") }
    var preferences: Fields { config.object("preferences") }
    var policy: Fields { config.object("policy") }
    var profiles: [Fields] { index.profiles }
    var vpn: Fields { state.object("vpn") }
    var phase: VPNPhase { VPNPhase(rawValue: vpn.string("phase")) ?? .off }
    var key: MenuKey { MenuKey(phase: phase, tun: tun, system: systemProxy) }
    var current: Fields { profiles.first { $0.string("id") == config.string("current") } ?? profiles.first ?? [:] }
    var activeProfile: Fields { profiles.first { $0.string("id") == vpn.string("profile") } ?? current }
    var proxy: String { state.string("proxy") }
    var nodes: [Fields] { index.nodes }
    var groups: [Fields] { index.groups }
    var feeds: [Fields] { index.feeds }
    var isBusy: Bool { [.connected,.connecting,.otp].contains(phase) }
    var selected: String { policy.string("selected") }
    var readyToRestart:Bool {
        ready && !stopping && completions.isEmpty && !recovery && !hasRecovery &&
        !isBusy && busyJobs.isEmpty && !tun && !tunChanging && !systemProxy &&
        !proxyChanging && proxyGuard==nil && proxy.isEmpty && traffic.number("active")==0
    }
    var lastError: String { Message.text(vpn.string("failure")) }

    func name(_ id: String) -> String {
        switch id {
        case "": return "未选择"
        case "DIRECT": return "直连"
        case "REJECT": return "阻断"
        case "VPN": return "企业 VPN"
        case "SELECTED": return "当前策略"
        default: return index.entries[id]?.string("name") ?? "不可用"
        }
    }
    func launch() {
        guard let binary = try? Component.core.verifiedURL() else {issue=Message.text("core");updates.failedToStart();return}
        process.executableURL = binary
        process.arguments = ["--stdio"]
        #if LANVIA_QA
        process.environment = ["HOME": Bundle.main.bundleURL.deletingLastPathComponent().path, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG":"en_US.UTF-8"]
        #else
        process.environment = ["HOME": NSHomeDirectory(), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG":"en_US.UTF-8"]
        #endif
        process.standardInput = wire.input
        process.standardOutput = wire.output
        process.standardError = FileHandle.nullDevice
        process.terminationHandler = { [weak self] _ in
            Task { @MainActor in self?.ended() }
        }
        do {
            try process.run()
            wire.receive { [weak self] frame in
                DispatchQueue.main.async { self?.receive(frame) }
            }
        } catch {issue=Message.text("core");updates.failedToStart()}
    }
    private func ended() {
        if !ready && !stopping {updates.failedToStart()}
        releaseProxy()
        ready = false
        index = Directory()
        samples.removeAll()
        traffic = [:]
        state = [:]
        completions.removeAll()
        requestingTunnel = false
        proxyChanging = false
        if !stopping { issue = Message.text("core"); updated?() }
        completion?()
        completion = nil
    }
    func stop(_ done: @escaping () -> Void) {
        if proxyGuard != nil {
            releaseProxy { [weak self] in self?.stop(done) }
            return
        }
        guard process.isRunning else { done(); return }
        stopping = true
        completion = done
        send("quit")
        wire.finish()
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
            if let self, self.process.isRunning { self.process.terminate() }
        }
    }
    func send(_ op: String, _ data: Fields = [:], then: ((Fields) -> Void)? = nil) {
        guard process.isRunning else { issue = Message.text("core"); return }
        if op == "proxy", !data.bool("on"), proxyGuard != nil {
            releaseProxy { [weak self] in
                guard let self, !self.hasRecovery else {return}
                self.send(op,data,then:then)
            }
            return
        }
        var request = data
        request["op"] = op
        request["api"] = Brand.api
        if let then {
            let ticket = UUID().uuidString
            completions[ticket] = then
            request["ticket"] = ticket
        }
        wire.send(request)
    }
    func persist(onFailure: ((Fields)->Void)? = nil, _ perform: @escaping () -> Void) {
        #if LANVIA_QA
        if qaDenyStorage {
            issue=Message.text("keychain")
            onFailure?(["error":"keychain"])
            return
        }
        perform()
        #else
        guard !state.bool("persistent") else { perform(); return }
        do {
            let key = try Vault.master(create: true)
            send("persist", ["key":key]) { result in
                if result["error"] == nil {perform()} else {onFailure?(result)}
            }
        } catch {
            issue = Message.text("keychain")
            onFailure?(["error":"keychain"])
        }
        #endif
    }
    func watch(live:Bool,detail:Bool=false,query:Fields=[:]){
        if ready{send("watch",["live":live,"detail":detail,"query":query])}
    }

    private func receive(_ f: Fields) {
        guard !stopping else { return }
        switch f.string("event") {
        case "hello":
            guard f.string("version") == Brand.version, f.string("api") == Brand.api else {
                issue = Message.text("core"); process.terminate(); return
            }
            #if LANVIA_QA
            send("initialize")
            #else
            do {
                var args: Fields = [:]
                if ["settings.lv","previous.lv"].contains(where: { FileManager.default.fileExists(atPath: Brand.data.appendingPathComponent($0).path) }) {
                    args["key"] = try Vault.master(create:false)
                }
                send("initialize",args)
            } catch { issue = Message.text("keychain") }
            #endif
        case "state":
            let first = !ready
            if !f.string("tunFailure").isEmpty && f.string("tunFailure") != state.string("tunFailure") {
                issue = Message.text(f.string("tunFailure"))
            }
            index = Directory(f)
            revision &+= 1
            state = f
            if !ready { ready = true }
            if first {
                if hasRecovery { issue = Message.text("proxy_recovery") }
                if f.bool("recovered") { issue = Message.text("review_recovery") }
                firstState?()
            }
            if proxy.isEmpty && proxyGuard != nil && !proxyChanging { releaseProxy() }
            updated?()
        case "traffic":
            let next = f.object("data")
            let sample = SpeedSample(next)
            if let last=samples.last, last.at >= sample.at {
                if last.at > sample.at { samples.removeAll() } else { samples.removeLast() }
            }
            samples.append(sample)
            samples.removeAll { $0.at < sample.at - 60 }
            traffic = next
            changedTraffic?()
        case "response":
            if !f.string("error").isEmpty { issue = Message.text(f.string("error")) }
            let handler = completions.removeValue(forKey:f.string("ticket"))
            handler?(f)
        default: break
        }
    }
}
