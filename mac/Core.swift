import AppKit
import Combine
import CryptoKit
import Darwin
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
    private static let lock = NSLock()
    private static let masterAccount = "config-v1"
    private static let credentialsSalt = Data("Lanvia-vault-v1".utf8)
    private static let credentialsAAD = Data("Lanvia credentials v1".utf8)
    private static let maxCredentialsFileBytes = 4 * 1024 * 1024

    private static var keyFileURL: URL { Brand.data.appendingPathComponent("vault.key") }
    private static var credentialsFileURL: URL { Brand.data.appendingPathComponent("credentials.lv") }

    private static var hasLegacyEncryptedFiles: Bool {
        ["settings.lv", "previous.lv", "traffic.lv", "proxy-recovery.lv"].contains {
            FileManager.default.fileExists(atPath: Brand.data.appendingPathComponent($0).path)
        }
    }

    private static func isPrivate(_ st: stat, directory: Bool) -> Bool {
        guard st.st_uid == geteuid(), (st.st_mode & 0o077) == 0 else { return false }
        if directory { return (st.st_mode & S_IFMT) == S_IFDIR }
        return (st.st_mode & S_IFMT) == S_IFREG && st.st_nlink == 1
    }

    private static func ensurePrivateDirectory() throws {
        let dir = Brand.data
        var st = stat()
        if lstat(dir.path, &st) != 0 {
            guard errno == ENOENT else { throw Issue.access }
            do {
                try FileManager.default.createDirectory(at: dir.deletingLastPathComponent(), withIntermediateDirectories: true)
            } catch {
                throw Issue.access
            }
            if mkdir(dir.path, 0o700) != 0 && errno != EEXIST {
                throw Issue.access
            }
            guard lstat(dir.path, &st) == 0 else { throw Issue.access }
        }
        guard isPrivate(st, directory: true) else { throw Issue.access }
    }

    private static func readPrivateFile(_ url: URL, maxBytes: Int) throws -> Data? {
        var st = stat()
        if lstat(url.path, &st) != 0 {
            if errno == ENOENT { return nil }
            throw Issue.access
        }
        guard isPrivate(st, directory: false), st.st_size >= 0, st.st_size <= off_t(maxBytes) else {
            throw Issue.access
        }
        let fd = open(url.path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
        guard fd >= 0 else { throw Issue.access }
        defer { close(fd) }
        var actual = stat()
        guard fstat(fd, &actual) == 0,
              isPrivate(actual, directory: false),
              actual.st_dev == st.st_dev,
              actual.st_ino == st.st_ino,
              actual.st_size >= 0,
              actual.st_size <= off_t(maxBytes) else {
            throw Issue.access
        }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(fd, &buffer, buffer.count)
            if n > 0 {
                if data.count + n > maxBytes { throw Issue.access }
                data.append(contentsOf: buffer[0..<n])
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                throw Issue.access
            }
        }
        return data
    }

    private static func writePrivateFile(_ data: Data, to url: URL) throws {
        try ensurePrivateDirectory()
        let tempURL = Brand.data.appendingPathComponent(".vault-tmp-\(UUID().uuidString)")
        let fd = open(tempURL.path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw Issue.access }
        var closed = false
        let cleanup: () -> Void = {
            if !closed { close(fd); closed = true }
            unlink(tempURL.path)
        }
        do {
            try data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < raw.count {
                    let n = write(fd, base.advanced(by: written), raw.count - written)
                    if n > 0 {
                        written += n
                    } else if n < 0 && errno == EINTR {
                        continue
                    } else {
                        throw Issue.access
                    }
                }
            }
            guard fchmod(fd, 0o600) == 0, fsync(fd) == 0, close(fd) == 0 else {
                closed = true
                throw Issue.access
            }
            closed = true
            guard rename(tempURL.path, url.path) == 0 else { throw Issue.access }
        } catch {
            cleanup()
            throw error
        }
    }

    private static func legacyQuery(_ account: String) -> Fields {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: Brand.keychain,
         kSecAttrAccount as String: account,
         kSecAttrSynchronizable as String: false]
    }

    /// 仅查询旧钥匙串非机密元数据，确认是否存在历史遗留项（不请求密文，绝不触发系统钥匙串弹窗）。
    private static func legacyKeychainExists(_ account: String) -> Bool {
        var request = legacyQuery(account)
        request[kSecReturnAttributes as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        return SecItemCopyMatching(request as CFDictionary, nil) == errSecSuccess
    }

    private static func legacyKeychainGet(_ account: String) throws -> Data? {
        var request = legacyQuery(account)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let result = SecItemCopyMatching(request as CFDictionary, &item)
        if result == errSecItemNotFound { return nil }
        guard result == errSecSuccess, let data = item as? Data else { throw Issue.access }
        return data
    }

    private static func legacyKeychainDeleteIfExists(_ account: String) {
        guard legacyKeychainExists(account) else { return }
        _ = SecItemDelete(legacyQuery(account) as CFDictionary)
    }

    private static func deriveCredentialsKey(master: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: master),
            salt: credentialsSalt,
            info: credentialsAAD,
            outputByteCount: 32
        )
    }

    private static func readCredentialsStoreLocked(master: Data) throws -> [String: String] {
        guard let combined = try readPrivateFile(credentialsFileURL, maxBytes: maxCredentialsFileBytes) else {
            return [:]
        }
        guard let box = try? AES.GCM.SealedBox(combined: combined),
              let plaintext = try? AES.GCM.open(box, using: deriveCredentialsKey(master: master), authenticating: credentialsAAD),
              let map = try? JSONDecoder().decode([String: String].self, from: plaintext) else {
            throw Issue.access
        }
        return map
    }

    private static func writeCredentialsStoreLocked(_ map: [String: String], master: Data) throws {
        if map.isEmpty {
            if unlink(credentialsFileURL.path) != 0 && errno != ENOENT {
                throw Issue.access
            }
            return
        }
        guard let plaintext = try? JSONEncoder().encode(map),
              let sealed = try? AES.GCM.seal(plaintext, using: deriveCredentialsKey(master: master), authenticating: credentialsAAD),
              let combined = sealed.combined else {
            throw Issue.access
        }
        try writePrivateFile(combined, to: credentialsFileURL)
    }

    /// 优先从本机 0600 私有密钥文件读取 32 字节主密钥（零钥匙串弹窗）；
    /// 仅当旧版加密配置已存在且尚未迁移时，一次性从旧钥匙串读取并落盘到 vault.key。
    private static func masterKeyDataLocked(create: Bool) throws -> Data {
        if let local = try readPrivateFile(keyFileURL, maxBytes: 64) {
            guard local.count == 32 else { throw Issue.access }
            return local
        }
        let hasExistingData = hasLegacyEncryptedFiles
        if (!create || hasExistingData) && legacyKeychainExists(masterAccount) {
            guard let migrated = try legacyKeychainGet(masterAccount), migrated.count == 32 else {
                throw Issue.access
            }
            try writePrivateFile(migrated, to: keyFileURL)
            return migrated
        }
        guard create && !hasExistingData else { throw Issue.access }
        let key = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        try writePrivateFile(key, to: keyFileURL)
        return key
    }

    static func get(_ account: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        if let localKey = try readPrivateFile(keyFileURL, maxBytes: 64) {
            guard localKey.count == 32 else { throw Issue.access }
            let map = try readCredentialsStoreLocked(master: localKey)
            if let encoded = map[account] {
                guard let decoded = Data(base64Encoded: encoded) else { throw Issue.access }
                return decoded
            }
        }
        // 仅当旧钥匙串确实存在该 VPN 凭据元数据时，才做一次性读取并平滑迁入本机加密凭据库。
        guard legacyKeychainExists(account) else { return nil }
        guard let legacy = try legacyKeychainGet(account) else { return nil }
        let master = try masterKeyDataLocked(create: true)
        var map = try readCredentialsStoreLocked(master: master)
        map[account] = legacy.base64EncodedString()
        try writeCredentialsStoreLocked(map, master: master)
        legacyKeychainDeleteIfExists(account)
        return legacy
    }

    static func save(_ data: Data, account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        let master = try masterKeyDataLocked(create: true)
        var map = try readCredentialsStoreLocked(master: master)
        map[account] = data.base64EncodedString()
        try writeCredentialsStoreLocked(map, master: master)
        legacyKeychainDeleteIfExists(account)
    }

    static func remove(_ account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        if let localKey = try readPrivateFile(keyFileURL, maxBytes: 64) {
            guard localKey.count == 32 else { throw Issue.access }
            var map = try readCredentialsStoreLocked(master: localKey)
            if map.removeValue(forKey: account) != nil {
                try writeCredentialsStoreLocked(map, master: localKey)
            }
        }
        legacyKeychainDeleteIfExists(account)
    }

    static func master(create: Bool) throws -> String {
        lock.lock()
        defer { lock.unlock() }
        return try masterKeyDataLocked(create: create).base64EncodedString()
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
    static func codeInput(_ key:String,delivered:Bool)->String {
        switch key {
        case "invalid":return delivered ? "请检查验证码格式，再输入一次。":"请检查口令格式，再输入一次。"
        case "reused":return delivered ? "此验证码已使用。请使用本次收到的新验证码。":"这条口令已使用，请等待令牌刷新后重新输入。"
        default:return text(key)
        }
    }
    static func vpnFailure(_ state:Fields) -> String {
        let key=state.string("failure")
        if key=="message_code" && state.string("phase")=="otp" {return "验证码未通过，请核对本次收到的验证码。"}
        if key=="reused" && state.string("phase")=="otp" {return codeInput(key,delivered:state.string("codeKind")=="message")}
        let issue=state.object("authIssue")
        guard key=="unsupported",!issue.isEmpty else {return text(key)}
        let stage=["start":"提交账号前","password":"提交账号密码后","token":"提交动态口令后","message":"提交验证码后"][issue.string("stage")] ?? "登录时"
        let service=issue.string("service")
        let types=["captcha":"图形验证码","auth/cert":"证书认证","auth/email":"邮箱验证","auth/mail":"邮件验证",
                   "auth/radius":"RADIUS","auth/psw":"密码验证","auth/sso":"单点登录","auth/challenge":"交互验证",
                   "auth/smsCheckCode":"手机号验证","auth/token":"手机令牌","auth/sms":"消息验证码","auth/none":"无后续验证"]
        let number=issue.string("number")
        var kind=types[service] ?? (service=="unspecified" && number=="0" ? "证书认证":"未知验证方式")
        if (1...2).contains(number.utf8.count) && number.utf8.allSatisfy({(48...57).contains($0)}) {
            kind+="（类型 \(number)）"
        }
        if service=="auth/token" && number=="2" || service=="auth/sms" && number=="7" {
            return "\(stage)，网关返回的验证方式不一致，已停止。请向管理员核对\(kind)。"
        }
        return "\(stage)，网关要求\(kind)。当前流程不支持，已停止。请向管理员确认验证方式。"
    }
    static func text(_ key: String) -> String {
        switch key {
        case "": return ""
        case "invalid": return "请核对网关、账号和认证方式。网关只支持 HTTPS。"
        case "busy": return "另一个连接或操作正在进行，请等待完成或先断开。"
        case "password": return "账号或密码未通过验证，请检查后重试。"
        case "certificate": return "证书不受信任、已过期或主机名不匹配。连接已停止，请核对网关和企业 CA。"
        case "tls": return "网关加密方式不兼容（默认要求 TLS 1.2 及以上）。若为旧版深信服网关，可在「编辑」中勾选「兼容旧版网关数据隧道（TLS 1.1）」后重试。"
        case "protocol": return "网关返回了无法识别的数据，连接已停止。请核对网关及客户端兼容性。"
        case "network": return "网关连接中断。请检查网络，恢复后手动重新连接。"
        case "otp": return "动态口令不正确。请使用令牌当前显示的新口令。"
        case "message_code": return "验证码未通过，本次验证已结束。请重新连接并使用新验证码。"
        case "message_expired": return "验证码已过期。请重新连接，使用本次登录收到的新验证码。"
        case "resend_limited": return "验证码发送过于频繁，请稍候再试。"
        case "resend_failed": return "网关未能重新发送验证码，请稍候再试或重新连接。"
        case "stale": return "配置已更改或验证已结束，请核对网关后重新连接。"
        case "reused": return "这组验证信息已使用，请使用新的口令或验证码。"
        case "expired": return "VPN 会话已过期，请重新认证。"
        case "timeout": return "验证超时，请重新连接。"
        case "unsupported": return "网关要求的验证方式尚不支持，未继续提交凭据。"
        case "denied": return "网关资源或授权范围不符合保护要求。请向管理员核对下发的地址和端口。"
        case "blocked": return "访问被保护规则阻断。请检查公司网络范围和 VPN 会话。"
        case "refused": return "网关暂未分配隧道，请确认其他设备是否仍在连接。"
        case "dns": return "企业 DNS 不可用，已阻止向其他解析器回退。"
        case "tun_other_tunnel": return "另一条隧道正在接管路由，Lanvia 的 TUN 已关闭。请先在原客户端关闭 TUN，再重试。"
        case "tun_route_read": return "无法读取系统路由表，已停止接管。请稍后重试。"
        case "tun_route_install": return "macOS 未能添加 TUN 路由，已撤回本次设置。请检查其他隧道。"
        case "tun_route_verify": return "TUN 路由未全部生效，已撤回接管。请检查是否有其他网络工具正在修改路由。"
        case "tun_no_path": return "未找到可用的物理网卡和默认路由。等 Wi-Fi 或有线网络就绪后再试。"
        case "tun_conflict": return "TUN 与现有路由、虚拟地址或受保护的公司网段重叠。请核对内网配置和其他隧道。"
        case "tun_uplink": return "原网络的出口不可达。TUN 已停止，请确认当前网络能正常连接后再试。"
        case "tun_dns_missing": return "当前网卡没有可用的 DNS 服务器。请在系统网络设置中核对 DNS 后重试。"
        case "tun_dns_virtual": return "当前 DNS 只剩本机或虚拟地址。请检查其他代理的 DNS 接管，再开启 TUN。"
        case "tun_dns_scope": return "DNS 地址与当前网卡或 IP 协议不匹配。请核对该网卡的 IPv4 和 IPv6 DNS 设置。"
        case "tun_dns_install": return "macOS 未接受临时 DNS 配置。TUN 已停止，请检查其他 DNS 工具。"
        case "tun_dns_verify": return "系统默认 DNS 没有切换到 Lanvia，已撤回 TUN。请检查其他 DNS 或 VPN 配置。"
        case "tun_resolver": return "当前网卡没有可用的 DNS。请检查系统网络设置中的 DNS 后重试。"
        case "tun_interface": return "macOS 未能建立虚拟网卡。请确认没有其他程序占用相同的隧道地址。"
        case "tun_stack": return "虚拟网卡的数据处理组件未能启动。请在日志诊断中查看本次错误。"
        case "tun_lost": return "网络服务连接已中断，TUN 已关闭。请稍后重新开启 TUN。"
        case "tun_path_changed": return "当前网络路径未能恢复。TUN 已停止，网络稳定后可重新开启。"
        case "tun_permission": return "macOS 未允许本次网络设置更改。请重新开启 TUN 并完成系统授权。"
        case "tun_identity": return "后台网络服务与当前版本签名不匹配，会影响 TUN 与系统代理免密切换。请点「修复服务…」重新关联。"
        case "tun_service_down": return "已登记的后台网络服务没有响应，会影响 TUN 与系统代理免密切换。可稍后重试或点「修复服务…」。"
        case "tun_service_busy": return "网络服务仍被另一个 Lanvia 会话使用。请等原会话结束后重试。"
        case "tun_unavailable": return "此版本无法使用 TUN 网络组件。请检查应用是否完整。"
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
        case "vault_locked": return "无法解锁本地加密配置，请检查应用数据目录权限与本机密钥文件。原文件已保留。"
        case "review_recovery": return "当前配置损坏，已读取上一版。请核对公司范围并保存，核对前暂停联网。"
        case "backup_password": return "请为加密备份使用至少 12 个字符的独立密码。"
        case "backup_invalid": return "备份无法解密。请核对密码、版本和文件完整性，原配置保持不变。"
        case "no_backup": return "还没有可以恢复的本地版本。"
        case "preview_expired": return "预览已失效，请重新读取所选文件。"
        case "keychain": return "无法访问 Lanvia 本机加密存储（或旧版钥匙串迁移项）。请检查目录权限与钥匙串解锁状态。"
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
    var lastProbeWarning = ""
    @Published var notice = ""
    @Published var issue = ""
    @Published var ready = false
    @Published var systemProxy = false
    @Published var proxyChanging = false
    @Published var staleProxyPort = 0
    @Published var certificateTrusted = true
    @Published var certificateInstalling = false
    var certificatePromptShown = false
    var proxyViaService = false
    var proxyGuardSawListener = false
    var proxyGuard: ProxyControl?
    var proxyReleased: (() -> Void)?
    @Published var requestingTunnel = false
    @Published var tunnelStep = ""
    @Published var networkServiceChanging = false
    @Published var tunnelFailure = ""
    @Published var hotkeyActive = false
    @Published var alertStatus = "unknown"
    @Published var loginStatus = "unknown"
    @Published var serviceState = "unknown"
    @Published var serviceNeedsMetadataRefresh = false
    // 单次会话复用系统网络偏好授权，供未安装系统级后台网络服务时的系统代理兜底路径使用。
    var networkGrant: TunnelGrant?
    private var cachedMaster: String?
    private let wire = Wire()
    private let process = Process()
    #if LANVIA_QA
    var qaChild:pid_t { process.processIdentifier }
    var qaDenyStorage=false
    #endif
    private var completions: [String: (Fields) -> Void] = [:]
    private var draining = false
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
    var awaitingMessage:Bool {phase == .otp && vpn.string("codeKind")=="message"}
    var phaseLabel:String {awaitingMessage ? "等待验证码":phase.label}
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
        ready && !stopping && !draining && !certificateInstalling && completions.isEmpty && !recovery && !hasRecovery &&
        !isBusy && busyJobs.isEmpty && !tun && !tunChanging && !systemProxy &&
        !proxyChanging && !state.bool("sysProxy") && !state.bool("sysProxyChanging") &&
        proxyGuard==nil && proxy.isEmpty && traffic.number("active")==0
    }
    var lastError: String { Message.vpnFailure(vpn) }

    func name(_ id: String) -> String {
        switch id {
        case "": return "未选择"
        case "DIRECT": return "直连"
        case "REJECT": return "阻断"
        case "VPN": return "企业 VPN"
        case "SELECTED": return "默认出口"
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
        cachedMaster = nil
        ready = false
        index = Directory()
        samples.removeAll()
        traffic = [:]
        state = [:]
        completions.removeAll()
        requestingTunnel = false
        proxyChanging = false
        proxyViaService = false
        systemProxy = false
        if !stopping { issue = Message.text("core"); updated?() }
        completion?()
        completion = nil
    }
    func stop(_ done: @escaping () -> Void) {
        if proxyGuard != nil {
            releaseProxy { [weak self] in self?.stop(done) }
            return
        }
        guard process.isRunning else { cachedMaster = nil; done(); return }
        // 退出前强保证先通过 XPC 显式释放由后台服务托管的系统代理与 TUN，等待归还完成（最多 3.5 秒）后再关闭内核。
        if !draining && !stopping && (state.bool("sysProxy") || tun) {
            draining = true
            let needProxy = state.bool("sysProxy")
            let needTun = tun
            var pending = (needProxy ? 1 : 0) + (needTun ? 1 : 0)
            var finished = false
            let proceed = { [weak self] in
                guard !finished else { return }
                finished = true
                self?.finishStop(done)
            }
            let tick: (Fields) -> Void = { _ in
                pending -= 1
                if pending <= 0 { proceed() }
            }
            if needProxy { send("sysProxy", ["on": false], then: tick) }
            if needTun { send("tun", ["on": false], then: tick) }
            DispatchQueue.main.asyncAfter(deadline: .now() + 3.5) { proceed() }
            return
        }
        finishStop(done)
    }
    private func finishStop(_ done: @escaping () -> Void) {
        draining = false
        cachedMaster = nil
        guard process.isRunning else { done(); return }
        if stopping { return }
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
    func cachedMasterKey() throws -> String {
        if let cachedMaster { return cachedMaster }
        let key = try Vault.master(create: false)
        cachedMaster = key
        return key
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
            let key = try cachedMaster ?? Vault.master(create: true)
            cachedMaster = key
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
                    let key = try Vault.master(create:false)
                    cachedMaster = key
                    args["key"] = key
                }
                send("initialize",args)
            } catch { issue = Message.text("keychain") }
            #endif
        case "state":
            let previousPhase = phase
            let first = !ready
            if !f.string("tunFailure").isEmpty && f.string("tunFailure") != state.string("tunFailure") {
                reportTunnelFailure(f.string("tunFailure"))
            } else if !f.string("tun").isEmpty && !f.bool("tunChanging") {
                clearTunnelFailure()
            }
            if !f.string("sysProxyFailure").isEmpty && f.string("sysProxyFailure") != state.string("sysProxyFailure") {
                issue = Message.text(f.string("sysProxyFailure"))
            }
            if proxyGuard == nil {
                systemProxy = f.bool("sysProxy")
                if proxyViaService && !f.bool("sysProxyChanging") && proxyChanging {
                    proxyViaService = false
                    proxyChanging = false
                }
            }
            index = Directory(f)
            revision &+= 1
            state = f
            if !ready { ready = true }
            if first {
                if hasRecovery { issue = Message.text("proxy_recovery") }
                if f.bool("recovered") { issue = Message.text("review_recovery") }
                inspectService(probeHealth: true)
                firstState?()
            }
            if !proxy.isEmpty { proxyGuardSawListener = true }
            if proxy.isEmpty && proxyGuard != nil && !proxyChanging && proxyGuardSawListener { releaseProxy() }
            // 当用户启用「连上 VPN 自动开启网络接管」时，优先使用已就绪且健康的免密 TUN，否则开启系统代理。
            if !first && previousPhase != .connected && phase == .connected &&
                preferences.bool("autoTakeover") && !networkActive && canToggleNetwork {
                if serviceState == "enabled" && !canRepairService {
                    toggleTunnel(true)
                } else {
                    setSystemProxy(true)
                }
            }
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
            // 验证码输入、重发、后台服务健康探测及系统代理自动降级类错误由各自回调处理，不覆盖主窗口全局错误条。
            let op = f.string("op")
            if !f.string("error").isEmpty && op != "code" && op != "resendCode" && op != "sysProxy" && op != "serviceCheck" {
                issue = Message.text(f.string("error"))
            }
            let handler = completions.removeValue(forKey:f.string("ticket"))
            handler?(f)
        default: break
        }
    }
}
