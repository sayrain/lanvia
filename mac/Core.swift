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
    enum ReplaceOutcome: Equatable {
        case saved
        case savedLegacyCleanupFailed
    }
    enum CredentialSaveContext: Equatable {
        case sameAccountPassword
        case switchedAccountPassword
        case wireGuardPrivateKey
    }

    /// 本机 0600 加密凭据文件存储核心：生产环境与隔离测试共用同一份 AES-256-GCM 原子落盘与旧钥匙串清理分离逻辑。
    struct FileStore {
        let directory: URL
        let removeLegacyPrefix: (String) throws -> Void
        let removeLegacyAccount: (String) throws -> Void
        let legacyMasterKey: () throws -> Data?
        let legacyMasterExists: () -> Bool

        private static let credentialsSalt = Data("Lanvia-vault-v1".utf8)
        private static let credentialsAAD = Data("Lanvia credentials v1".utf8)
        private static let maxCredentialsFileBytes = 4 * 1024 * 1024

        var keyFileURL: URL { directory.appendingPathComponent("vault.key") }
        var credentialsFileURL: URL { directory.appendingPathComponent("credentials.lv") }

        private var hasLegacyEncryptedFiles: Bool {
            ["settings.lv", "previous.lv", "traffic.lv", "proxy-recovery.lv"].contains {
                FileManager.default.fileExists(atPath: directory.appendingPathComponent($0).path)
            }
        }

        private static func isPrivate(_ st: stat, directory: Bool) -> Bool {
            guard st.st_uid == geteuid(), (st.st_mode & 0o077) == 0 else { return false }
            if directory { return (st.st_mode & S_IFMT) == S_IFDIR }
            return (st.st_mode & S_IFMT) == S_IFREG && st.st_nlink == 1
        }

        private func ensurePrivateDirectory() throws {
            let dir = directory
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
            guard Self.isPrivate(st, directory: true) else { throw Issue.access }
        }

        func readPrivateFile(_ url: URL, maxBytes: Int) throws -> Data? {
            var st = stat()
            if lstat(url.path, &st) != 0 {
                if errno == ENOENT { return nil }
                throw Issue.access
            }
            guard Self.isPrivate(st, directory: false), st.st_size >= 0, st.st_size <= off_t(maxBytes) else {
                throw Issue.access
            }
            let fd = open(url.path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW)
            guard fd >= 0 else { throw Issue.access }
            defer { close(fd) }
            var actual = stat()
            guard fstat(fd, &actual) == 0,
                  Self.isPrivate(actual, directory: false),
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

        private func writePrivateFile(_ data: Data, to url: URL) throws {
            try ensurePrivateDirectory()
            let tempURL = directory.appendingPathComponent(".vault-tmp-\(UUID().uuidString)")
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
                guard fchmod(fd, 0o600) == 0, fsync(fd) == 0 else {
                    throw Issue.access
                }
                closed = true
                guard close(fd) == 0 else { throw Issue.access }
                guard rename(tempURL.path, url.path) == 0 else { throw Issue.access }
            } catch {
                cleanup()
                throw error
            }
        }

        private static func deriveCredentialsKey(master: Data) -> SymmetricKey {
            HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: master),
                salt: credentialsSalt,
                info: credentialsAAD,
                outputByteCount: 32
            )
        }

        func readCredentialsStore(master: Data) throws -> [String: String] {
            guard let combined = try readPrivateFile(credentialsFileURL, maxBytes: Self.maxCredentialsFileBytes) else {
                return [:]
            }
            guard let box = try? AES.GCM.SealedBox(combined: combined),
                  let plaintext = try? AES.GCM.open(box, using: Self.deriveCredentialsKey(master: master), authenticating: Self.credentialsAAD),
                  let map = try? JSONDecoder().decode([String: String].self, from: plaintext) else {
                throw Issue.access
            }
            return map
        }

        func writeCredentialsStore(_ map: [String: String], master: Data) throws {
            if map.isEmpty {
                if unlink(credentialsFileURL.path) != 0 && errno != ENOENT {
                    throw Issue.access
                }
                return
            }
            guard let plaintext = try? JSONEncoder().encode(map),
                  let sealed = try? AES.GCM.seal(plaintext, using: Self.deriveCredentialsKey(master: master), authenticating: Self.credentialsAAD),
                  let combined = sealed.combined else {
                throw Issue.access
            }
            try writePrivateFile(combined, to: credentialsFileURL)
        }

        func masterKeyData(create: Bool) throws -> Data {
            if let local = try readPrivateFile(keyFileURL, maxBytes: 64) {
                guard local.count == 32 else { throw Issue.access }
                return local
            }
            let hasExistingData = hasLegacyEncryptedFiles
            if (!create || hasExistingData) && legacyMasterExists() {
                guard let migrated = try legacyMasterKey(), migrated.count == 32 else {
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

        func getLocal(_ account: String) throws -> Data? {
            guard let localKey = try readPrivateFile(keyFileURL, maxBytes: 64) else { return nil }
            guard localKey.count == 32 else { throw Issue.access }
            let map = try readCredentialsStore(master: localKey)
            guard let encoded = map[account] else { return nil }
            guard let decoded = Data(base64Encoded: encoded) else { throw Issue.access }
            return decoded
        }

        /// 原子替换同一配置下的全部历史凭据：
        /// - 本地加密文件写入失败直接抛出 Issue.access，原凭据文件完好无损；
        /// - 本地加密文件确认落盘后再清理旧版钥匙串同配置残留；若清理失败返回 .savedLegacyCleanupFailed，绝不误报为写入失败。
        @discardableResult
        func replace(profileID: String, account: String, data: Data) throws -> ReplaceOutcome {
            let master = try masterKeyData(create: true)
            var map = try readCredentialsStore(master: master)
            if !profileID.isEmpty {
                let prefix = "vpn.\(profileID)."
                map = map.filter { !$0.key.hasPrefix(prefix) }
            }
            map[account] = data.base64EncodedString()
            try writeCredentialsStore(map, master: master)
            do {
                if !profileID.isEmpty {
                    try removeLegacyPrefix("vpn.\(profileID).")
                } else {
                    try removeLegacyAccount(account)
                }
                return .saved
            } catch {
                return .savedLegacyCleanupFailed
            }
        }
    }

    #if LANVIA_QA
    private static var fixture: [String:Data] = [:]
    static var qaFailNextWrite = false
    static var qaFailNextLegacyCleanup = false
    static func qaResetFaults() {
        qaFailNextWrite = false
        qaFailNextLegacyCleanup = false
    }
    static func get(_ account:String) throws -> Data? { fixture[account] }
    static func remove(_ account:String) throws { fixture.removeValue(forKey:account) }
    static func removeAll(profileID:String) throws {
        guard !profileID.isEmpty else { return }
        let prefix = "vpn.\(profileID)."
        for key in fixture.keys where key.hasPrefix(prefix) {
            fixture.removeValue(forKey: key)
        }
    }
    static func save(_ data:Data,account:String) throws {
        if qaFailNextWrite {
            qaFailNextWrite = false
            throw Issue.access
        }
        fixture[account]=data
    }
    /// 原子替换指定配置的全部凭据：写入失败时抛出异常且不破坏既有凭据；写入成功但旧钥匙串清理失败时返回明确结果。
    @discardableResult
    static func replace(profileID:String, account:String, data:Data) throws -> ReplaceOutcome {
        if qaFailNextWrite {
            qaFailNextWrite = false
            throw Issue.access
        }
        var next = fixture
        if !profileID.isEmpty {
            let prefix = "vpn.\(profileID)."
            for key in next.keys where key.hasPrefix(prefix) {
                next.removeValue(forKey: key)
            }
        }
        next[account] = data
        fixture = next
        if qaFailNextLegacyCleanup {
            qaFailNextLegacyCleanup = false
            return .savedLegacyCleanupFailed
        }
        return .saved
    }
    static func master(create:Bool) throws -> String { throw Issue.access }
    #else
    private static let lock = NSLock()
    private static let masterAccount = "config-v1"

    private static var liveStore: FileStore {
        FileStore(
            directory: Brand.data,
            removeLegacyPrefix: { try legacyKeychainDeleteAll(prefix: $0) },
            removeLegacyAccount: { try legacyKeychainDeleteIfExists($0) },
            legacyMasterKey: { try legacyKeychainGet(masterAccount) },
            legacyMasterExists: { legacyKeychainExists(masterAccount) }
        )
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

    private static func legacyKeychainDeleteIfExists(_ account: String) throws {
        guard legacyKeychainExists(account) else { return }
        let status = SecItemDelete(legacyQuery(account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw Issue.access
        }
    }

    /// 仅枚举旧钥匙串元数据属性并按前缀清除同配置的全部遗留项（不请求密文，绝不触发钥匙串密码弹窗）。
    private static func legacyKeychainDeleteAll(prefix: String) throws {
        let query: Fields = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Brand.keychain,
            kSecAttrSynchronizable as String: false,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return }
        guard status == errSecSuccess else { throw Issue.access }
        let rows = result as? [[String: Any]] ?? []
        for row in rows {
            guard let account = row[kSecAttrAccount as String] as? String, account.hasPrefix(prefix) else { continue }
            let del = SecItemDelete(legacyQuery(account) as CFDictionary)
            guard del == errSecSuccess || del == errSecItemNotFound else { throw Issue.access }
        }
    }

    static func get(_ account: String) throws -> Data? {
        lock.lock()
        defer { lock.unlock() }
        let store = liveStore
        if let local = try store.getLocal(account) {
            return local
        }
        // 仅当旧钥匙串确实存在该 VPN 凭据元数据时，才做一次性读取并平滑迁入本机加密凭据库。
        guard legacyKeychainExists(account) else { return nil }
        guard let legacy = try legacyKeychainGet(account) else { return nil }
        let master = try store.masterKeyData(create: true)
        var map = try store.readCredentialsStore(master: master)
        map[account] = legacy.base64EncodedString()
        try store.writeCredentialsStore(map, master: master)
        try? legacyKeychainDeleteIfExists(account)
        return legacy
    }

    static func save(_ data: Data, account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        let store = liveStore
        let master = try store.masterKeyData(create: true)
        var map = try store.readCredentialsStore(master: master)
        map[account] = data.base64EncodedString()
        try store.writeCredentialsStore(map, master: master)
        try legacyKeychainDeleteIfExists(account)
    }

    /// 原子替换同一配置下的全部历史凭据：写入失败时原凭据文件完好无损；新凭据确认落盘后再清理旧版钥匙串同配置残留。
    @discardableResult
    static func replace(profileID: String, account: String, data: Data) throws -> ReplaceOutcome {
        lock.lock()
        defer { lock.unlock() }
        return try liveStore.replace(profileID: profileID, account: account, data: data)
    }

    static func remove(_ account: String) throws {
        lock.lock()
        defer { lock.unlock() }
        let store = liveStore
        if let localKey = try store.readPrivateFile(store.keyFileURL, maxBytes: 64) {
            guard localKey.count == 32 else { throw Issue.access }
            var map = try store.readCredentialsStore(master: localKey)
            if map.removeValue(forKey: account) != nil {
                try store.writeCredentialsStore(map, master: localKey)
            }
        }
        try legacyKeychainDeleteIfExists(account)
    }

    /// 按配置 ID 彻底清理本机加密库与旧版钥匙串中的全部历史凭据，杜绝切换账号或改网关后遗留静默凭据。
    static func removeAll(profileID: String) throws {
        guard !profileID.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        let store = liveStore
        let prefix = "vpn.\(profileID)."
        if let localKey = try store.readPrivateFile(store.keyFileURL, maxBytes: 64) {
            guard localKey.count == 32 else { throw Issue.access }
            var map = try store.readCredentialsStore(master: localKey)
            let before = map.count
            map = map.filter { !$0.key.hasPrefix(prefix) }
            if map.count != before {
                try store.writeCredentialsStore(map, master: localKey)
            }
        }
        try legacyKeychainDeleteAll(prefix: prefix)
    }

    static func master(create: Bool) throws -> String {
        lock.lock()
        defer { lock.unlock() }
        return try liveStore.masterKeyData(create: create).base64EncodedString()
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
        case "tun_identity": return "后台网络服务与当前版本签名不匹配，会影响 TUN 与系统代理免密切换。请点「更新服务…」重新同步。"
        case "tun_outdated": return "后台网络服务与当前应用版本不匹配，请在设置中点「更新服务…」。"
        case "tun_service_down": return "已登记的后台网络服务没有响应，会影响 TUN 与系统代理免密切换。可稍后重试或点「修复服务…」。"
        case "tun_service_busy": return "网络服务仍被另一个 Lanvia 会话使用。请等原会话结束后重试。"
        case "tun_unavailable": return "此版本无法使用 TUN 网络组件。请检查应用是否完整。"
        case "proxy_permission": return "系统未授权修改网络偏好设置。请确认权限后重试。"
        case "proxy_inactive": return "当前网络服务不可用或存在多个主服务。已保留系统设置。"
        case "proxy_conflict": return "当前服务已有代理或自动配置。请先在原应用中关闭，再交由 Lanvia 管理。"
        case "proxy_recovery", "proxy_journal": return "系统代理恢复尚未完成。请再次关闭系统代理或在「设置」中点击「重试恢复…」。"
        case "proxy_residual": return "后台网络服务已无待恢复记录，但当前系统代理仍指向本机端口（未自动覆盖）。请点「清理代理残留…」或核对系统网络代理设置。"
        case "proxy_unconfirmed": return "后台网络服务已无待恢复记录，暂无法确认当前系统代理是否已恢复。请点「重试恢复…」再次核查或核对系统网络代理设置。"
        case "proxy_changed": return "系统代理设置已变化。Lanvia 已停止管理系统代理，保留其他应用的修改。"
        case "proxy_component": return "无法启动系统代理组件。请检查应用是否完整，必要时重新安装。"
        case "proxy_cancelled": return "本次系统代理开启请求已取消。"
        case "proxy_interrupted": return "系统代理连接已中断。请先确认网络可用，再重新开启系统代理。"
        case "proxy_failed", "proxy_transport": return "系统代理操作未完成。请检查网络连接后重试。"
        case "port": return "端口不可用，请更改监听端口。"
        case "loop": return "连接将形成代理回环，已阻止。"
        case "unavailable": return "出口或本地端口不可用，请检查选择及占用情况。"
        case "invalid_config", "invalid rule": return "配置无效，原配置仍然生效。请核对规则、网段和必填项。"
        case "no_supported_nodes": return "配置中没有可安全导入的节点，当前订阅保持不变。"
        case "invalid_feed", "unsafe_feed": return "订阅不兼容或含有不安全设置，请检查格式、地址和证书。"
        case "selected_removed": return "新版订阅会移除已选出口，已保留原版。请在订阅中选择「更换来源」预览变化。"
        case "tls_downgrade": return "新版订阅请求扩大跳过证书验证的范围，已保留原配置。可在订阅菜单选择「启用严格验证」后重试，或在「更换来源」中预览。"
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
    func receive(_ callback: @escaping (Fields) -> Void, onBroken: @escaping () -> Void) {
        let stream = output.fileHandleForReading
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            var broken = false
            while true {
                let chunk = stream.availableData
                if chunk.isEmpty { break }
                buffer.append(chunk)
                while let i = buffer.firstIndex(of: 10) {
                    let frame = buffer.prefix(upTo: i)
                    guard let obj = try? JSONSerialization.jsonObject(with: frame) as? Fields else {
                        broken = true
                        try? stream.close()
                        break
                    }
                    callback(obj)
                    buffer.removeSubrange(...i)
                }
                if broken { break }
                if buffer.count > 64 * 1024 * 1024 {
                    broken = true
                    try? stream.close()
                    break
                }
            }
            if broken { onBroken() }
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
    enum IssueKind: Equatable {
        case none
        case proxyRecovery
        case staleProxy
        case proxyInterrupted
    }
    enum NoticeTone: Equatable {
        case success
        case warning
        case info
    }
    private var explicitNoticeTone = false
    @Published var notice = "" {
        didSet {
            if !notice.isEmpty {
                if !explicitNoticeTone {
                    let warnWords = ["失败", "未能", "未开启", "请先", "不可用", "尚未", "仍在", "拒绝", "受阻", "被占用", "无法", "取消"]
                    noticeTone = warnWords.contains(where: { notice.contains($0) }) ? .warning : .success
                }
                noticeToken &+= 1
            }
            explicitNoticeTone = false
        }
    }
    @Published private(set) var noticeTone: NoticeTone = .success
    @Published private(set) var noticeToken = 0
    private(set) var feedRefreshNoticeToken: Int?
    func showNotice(_ text: String, tone: NoticeTone = .success) {
        explicitNoticeTone = true
        noticeTone = tone
        notice = text
    }
    func dismissNotice() { notice = "" }
    @Published var issue = "" {
        didSet { issueKind = .none }
    }
    private(set) var issueKind: IssueKind = .none
    /// 当前模态表单（Sheet）专属错误提示，与主窗口全局系统告警 core.issue 严格隔离。
    @Published var sheetIssue = ""
    var sheetActive = false
    @Published var ready = false
    @Published var systemProxy = false
    @Published var wifiPause: WiFiPause?
    @Published var proxyChanging = false
    @Published var staleProxyPort = 0
    @Published var certificateTrusted = true
    @Published var certificateInstalling = false
    var certificatePromptShown = false
    var proxyGuardSawListener = false
    var proxyGuard: ProxyControl?
    var proxyReleased: (() -> Void)?

    func setIssue(_ text: String, kind: IssueKind = .none) {
        issue = text
        issueKind = text.isEmpty ? .none : kind
    }

    func clearIssue(of kind: IssueKind) {
        if issueKind == kind { issue = "" }
    }

    /// 统一处理凭据原子替换结果：严格区分新凭据写入失败（保留原凭据）与新凭据已生效但旧版钥匙串清理失败。
    @discardableResult
    func saveCredential(profileID: String, account: String, data: Data, context: Vault.CredentialSaveContext) -> Vault.ReplaceOutcome? {
        do {
            let outcome = try Vault.replace(profileID: profileID, account: account, data: data)
            if outcome == .savedLegacyCleanupFailed {
                switch context {
                case .sameAccountPassword:
                    issue = "新密码已保存到本机加密存储，可正常使用；但旧版钥匙串中的历史记录清理失败（无需重输密码，可在系统「钥匙串访问」中手动删除旧项）。"
                case .switchedAccountPassword:
                    issue = "新账号与新密码已保存到本机加密存储，可正常使用；但旧版钥匙串中的历史记录清理失败（无需重输密码，可在系统「钥匙串访问」中手动删除旧项）。"
                case .wireGuardPrivateKey:
                    issue = "配置与本机私钥已保存到本机加密存储，可正常使用；但旧版钥匙串中的历史记录清理失败（无需重输私钥，可在系统「钥匙串访问」中手动删除旧项）。"
                }
            }
            return outcome
        } catch {
            switch context {
            case .sameAccountPassword:
                issue = "新密码写入本机加密存储失败，已保留原有已存密码。请检查应用数据目录权限后重试。"
            case .switchedAccountPassword:
                issue = "新账号已保存，但新密码写入本机加密存储失败（原凭据未破坏）。请检查应用数据目录权限后重试，或下次连接时重新输入密码。"
            case .wireGuardPrivateKey:
                issue = "配置已保存，但本机私钥写入失败（原凭据未破坏），请在连接时手动输入私钥或检查存储权限。"
            }
            return nil
        }
    }
    @Published var requestingTunnel = false
    @Published var tunnelStep = ""
    @Published var networkServiceChanging = false
    @Published var tunnelFailure = ""
    @Published var hotkeyActive = false
    @Published var alertStatus = "unknown"
    @Published var loginStatus = "unknown"
    @Published var serviceState = "unknown"
    @Published var serviceNeedsMetadataRefresh = false
    @Published var leakCheck: Fields = [:]
    @Published var leakChecking = false
    @Published var hideLeakIP = false
    var leakCheckEpoch = 0
    var leakCheckReportEpoch = 0
    private(set) var coreInstanceID = 0
    private var lastObservedLocalDNS: Fields = [:]
    var serviceInspectGeneration = 0
    var attemptedAutoServiceUpgrade = false
    // 单次会话复用系统网络偏好授权，供未安装系统级后台网络服务时的系统代理兜底路径使用。
    var networkGrant: TunnelGrant?
    private var cachedMaster: String?
    private var wire = Wire()
    private var process = Process()
    #if LANVIA_QA
    var qaChild:pid_t { process.processIdentifier }
    var qaDenyStorage=false
    var qaDropConnectingStates=false
    var qaDroppedConnectingCount=0
    var qaAfterResponse: ((Fields) -> Void)?
    var qaAuthorizeClean: (() throws -> String)?
    var qaRunCleaner: ((Int, @escaping (String) -> Void) -> Void)?
    var qaLiveProxies: (() -> Fields?)?
    var qaHasProxyJournal = false
    var qaServiceRestoreOverride: ((Fields, @escaping (Fields) -> Void) -> Void)?
    var qaLeakCheckOverride: ((@escaping (Fields) -> Void) -> Void)?
    var qaStartProxy: (() -> Void)?
    var qaServiceSnapshot: (() -> SystemDaemon.Snapshot)?
    var qaServiceRequest: ((String) async -> String)?
    var qaServiceInstall: (() -> SystemDaemon.Outcome)?
    var qaStartTunnel: ((@escaping (Bool) -> Void) -> Void)?
    var qaOverlayState: ((inout Fields) -> Void)?
    func qaReceive(_ frame: Fields) { receive(frame) }
    #endif
    private var completions: [String: (Fields) -> Void] = [:]
    private var draining = false
    private var stopping = false
    var shuttingDown: Bool { draining || stopping }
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
    var vpnMatchesSelectedProfile: Bool {
        let pid = vpn.string("profile")
        return pid.isEmpty || pid == activeProfile.id
    }
    var effectivePhase: VPNPhase { (isBusy || vpnMatchesSelectedProfile) ? phase : .off }
    var vpnAnyVerified: Bool { vpn.bool("verified") && vpnMatchesSelectedProfile }
    var vpnVerified: Bool {
        guard vpnAnyVerified else { return false }
        if activeProfile.string("type") == "wireguard" { return true }
        let testedUser = vpn.string("verifiedUser").clean
        if testedUser.isEmpty { return true }
        return testedUser == activeProfile.string("username").clean
    }
    var vpnTemporaryVerifiedUser: String {
        guard vpnAnyVerified, activeProfile.string("type") == "easyconnect" else { return "" }
        let testedUser = vpn.string("verifiedUser").clean
        guard !testedUser.isEmpty, testedUser != activeProfile.string("username").clean else { return "" }
        return testedUser
    }
    var phaseLabel:String {awaitingMessage ? "等待验证码":effectivePhase.label}
    var key: MenuKey { MenuKey(phase: effectivePhase, tun: tun, system: systemProxy) }
    var current: Fields { profiles.first { $0.string("id") == config.string("current") } ?? profiles.first ?? [:] }
    var activeProfile: Fields {
        isBusy ? (profiles.first { $0.string("id") == vpn.string("profile") } ?? current) : current
    }
    var proxy: String { state.string("proxy") }
    var proxyPort: Int { Int(proxy.split(separator: ":").last ?? "") ?? 0 }
    var serviceResidualPort: Int {
        guard state.bool("sysProxyRecovery"), state.string("sysProxyFailure") == "proxy_residual" else { return 0 }
        let port = state.number("sysProxyResidualPort")
        return (1024...65535).contains(port) ? port : 0
    }
    var hasLiveResidualListener: Bool { staleProxyPort > 0 && proxyPort == staleProxyPort }
    var cleanStaleProxyConfirmationText: String {
        guard staleProxyPort > 0 else {
            return "清理网卡上指向无人监听本机端口的系统代理残留？仅清除该失效代理设置。"
        }
        if hasLiveResidualListener {
            return "系统代理仍指向 Lanvia 本地保活端口（127.0.0.1:\(staleProxyPort)）。继续清理将先暂停该本地监听，仅移除指向该端口的系统代理设置；若清理未完成将自动恢复该端口监听以防断网。"
        }
        return "检查指向 127.0.0.1:\(staleProxyPort) 的系统代理？仅在确认端口无人监听后才会清理，其他应用正在使用的端口会保留。"
    }
    var nodes: [Fields] { index.nodes }
    var groups: [Fields] { index.groups }
    var feeds: [Fields] { index.feeds }
    var isBusy: Bool { [.connected,.connecting,.otp].contains(phase) }
    var selected: String { policy.string("selected") }
    var hasServiceProxyRecovery: Bool { state.bool("sysProxyRecovery") }
    // A live stand-alone guard owns its journal until its final pipe event.
    // Only a journal left behind after the guard exits needs recovery.
    var needsProxyRecovery: Bool { hasServiceProxyRecovery || (proxyGuard == nil && hasRecovery) }
    var canRetryProxyRecovery: Bool { needsProxyRecovery && !proxyChanging && !tunChanging }
    var canCleanStaleProxy: Bool {
        staleProxyPort > 0 && !systemProxy && !hasRecovery &&
        (!hasServiceProxyRecovery || state.string("sysProxyFailure") == "proxy_residual") &&
        !proxyChanging && !tunChanging
    }
    static func proxyRecoveryText(
        serviceRecovery: Bool, hasJournal: Bool, liveProxy: String, failureCode: String = "", residualPort: Int = 0
    ) -> String {
        if serviceRecovery {
            if failureCode == "proxy_residual" {
                let target = (1024...65535).contains(residualPort) ? "127.0.0.1:\(residualPort)" : "本机端口"
                if !liveProxy.isEmpty {
                    return "后台网络服务已无待恢复记录，但当前系统代理仍指向 \(target)（已保留本地监听防止断网，未自动覆盖）。请点「清理代理残留…」，或在系统设置关闭代理后点「重试恢复…」。"
                }
                return "后台网络服务已无待恢复记录，但当前系统代理仍指向 \(target)（本地监听已停止，可能影响当前联网，未自动覆盖）。请立即点「清理代理残留…」或核对系统网络代理设置。"
            }
            if failureCode == "proxy_unconfirmed" {
                if !liveProxy.isEmpty {
                    return "后台网络服务已无待恢复记录，暂无法确认当前系统代理是否已恢复（已保留本地监听防止断网）。请点「重试恢复…」再次核查或核对系统网络代理设置。"
                }
                return "后台网络服务已无待恢复记录，暂无法确认当前系统代理是否已恢复（可能影响当前联网）。请点「重试恢复…」再次核查或核对系统网络代理设置。"
            }
            if !liveProxy.isEmpty {
                return "系统代理恢复尚未完成，已保留本地监听（\(liveProxy)）以防断网。请再次关闭系统代理或在「设置」点击「重试恢复…」。"
            }
            return "系统代理恢复尚未完成，本地监听已停止（可能影响当前联网）。请立即在「设置」点击「重试恢复…」或核对系统网络代理设置。"
        }
        if hasJournal {
            if !liveProxy.isEmpty {
                return "发现未完成的系统代理恢复日志，已保留本地监听（\(liveProxy)）。请前往「设置」点击「重试恢复…」。"
            }
            return "发现上次未完成的系统代理恢复日志（本地监听未运行）。请立即前往「设置」点击「重试恢复…」。"
        }
        return Message.text("proxy_recovery")
    }
    var proxyRecoveryMessage: String {
        Self.proxyRecoveryText(
            serviceRecovery: hasServiceProxyRecovery,
            hasJournal: hasRecovery,
            liveProxy: proxy,
            failureCode: state.string("sysProxyFailure"),
            residualPort: state.number("sysProxyResidualPort")
        )
    }
    private var hasActiveManagedTraffic: Bool {
        // 全部接管通路与本地监听均已关闭时，关窗后台停采遗留的陈旧 active 计数不应阻塞后续自动更新。
        guard tun || systemProxy || state.bool("sysProxy") || !proxy.isEmpty || isBusy else { return false }
        return traffic.number("active") > 0
    }
    // 普通检查与手动重启共用，历史端口可能没有恢复日志。
    private var restartPrerequisitesMet: Bool {
        ready && wifiPause == nil && !stopping && !draining && !certificateInstalling && !networkServiceChanging &&
        completions.isEmpty && !recovery && !hasRecovery &&
        !isBusy && busyJobs.isEmpty && !tun && !tunChanging && !systemProxy &&
        !proxyChanging && !state.bool("sysProxy") && !state.bool("sysProxyChanging") &&
        proxyGuard == nil && proxy.isEmpty && !hasActiveManagedTraffic &&
        staleProxyPort == 0 && serviceResidualPort == 0
    }
    var readyToRestart: Bool { restartPrerequisitesMet && !hasServiceProxyRecovery }
    // 仅旧服务无法确认恢复时，可在用户主动重启前只读核查系统代理。
    var readyToRestartExplicit: Bool {
        guard restartPrerequisitesMet else { return false }
        if !hasServiceProxyRecovery { return true }
        return serviceOutdated && state.string("sysProxyFailure") != "proxy_residual" && systemProxyClearForRestart()
    }
    var restartBlockMessage: String {
        if canCleanStaleProxy {
            return "系统代理仍指向本机端口，请先在「设置」的「恢复系统代理」中检查并清理残留。"
        }
        if needsProxyRecovery || staleProxyPort > 0 || serviceResidualPort > 0 {
            return "请先在「设置」中检查并恢复系统代理，再重启更新。"
        }
        var actions = [String]()
        if systemProxy || state.bool("sysProxy") { actions.append("关闭系统代理") }
        if tun { actions.append("关闭 TUN") }
        if isBusy { actions.append(phase == .connected ? "断开企业 VPN" : "取消企业 VPN 连接") }
        if !actions.isEmpty {
            return "请先" + actions.joined(separator: "、") + "，再重启更新。"
        }
        if !proxy.isEmpty { return "本地代理仍在监听，请先停止监听再重启更新。" }
        if !busyJobs.isEmpty { return "请等待当前后台任务完成后再重启更新。" }
        return "请先完成当前操作，再重启更新。"
    }
    var lastError: String { (isBusy || vpnMatchesSelectedProfile) ? Message.vpnFailure(vpn) : "" }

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
        coreInstanceID &+= 1
        guard let binary = try? Component.core.verifiedURL() else {launchFailed();return}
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
        process.terminationHandler = { [weak self] child in
            Task { @MainActor in
                guard let self, self.process === child else { return }
                self.ended()
            }
        }
        do {
            try process.run()
            wire.receive({ [weak self, weak child = process] frame in
                DispatchQueue.main.async {
                    guard let self, self.process === child else { return }
                    self.receive(frame)
                }
            }, onBroken: { [weak self, weak child = process] in
                DispatchQueue.main.async {
                    guard let self, let child, self.process === child else { return }
                    if child.isRunning { child.terminate() }
                    else { self.ended() }
                }
            })
        } catch { launchFailed() }
    }
    private func launchFailed() {
        issue = Message.text("core")
        wifiPause?.phase = .waiting
        updates.failedToStart()
        updated?()
    }
    func relaunchAfterWiFi() {
        guard wifiPause?.phase == .starting, !process.isRunning else { return }
        stopping = false
        process = Process()
        wire = Wire()
        launch()
    }
    private func ended() {
        if !ready && !stopping {updates.failedToStart()}
        invalidateLeakCheck()
        releaseProxy()
        cachedMaster = nil
        ready = false
        let paused = stopping && wifiPause?.phase == .releasing
        if !paused {
            index = Directory()
            state = [:]
        }
        samples.removeAll()
        traffic = [:]
        serviceInspectGeneration &+= 1
        let pendingCompletions = completions
        completions.removeAll()
        for handler in pendingCompletions.values {
            handler(["error": "core"])
        }
        requestingTunnel = false
        tunnelStep = ""
        networkServiceChanging = false
        staleProxyPort = 0
        proxyChanging = false
        systemProxy = false
        if !stopping {
            if wifiPause?.phase == .starting {
                wifiPause?.phase = .waiting
                if issue.isEmpty { issue = Message.text("core") }
            } else {
                // An unexpected exit is not proof that the system proxy was released.
                wifiPause = nil
                issue = Message.text("core")
            }
            updated?()
        }
        let finished = completion
        completion = nil
        finished?()
    }
    func stop(_ done: @escaping () -> Void) {
        if stopping, process.isRunning {
            let previous = completion
            completion = { previous?(); done() }
            return
        }
        if proxyGuard != nil {
            releaseProxy { [weak self] in self?.stop(done) }
            return
        }
        guard process.isRunning else { cachedMaster = nil; done(); return }
        // 退出前强保证先通过 XPC 显式释放由后台服务托管的系统代理（含在途开启与待恢复）与 TUN，等待归还完成（最多 3.5 秒）后再关闭内核。
        if !draining && !stopping && (state.bool("sysProxy") || state.bool("sysProxyChanging") || state.bool("sysProxyRecovery") || tun) {
            draining = true
            let needProxy = state.bool("sysProxy") || state.bool("sysProxyChanging") || state.bool("sysProxyRecovery")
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
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak child = process] in
            if let child, child.isRunning { child.terminate() }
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
    func serviceRequest(_ op: String) async -> String {
        #if LANVIA_QA
        return await qaServiceRequest?(op) ?? "tun_unavailable"
        #elseif LANVIA_UPDATE_TEST
        return "tun_unavailable"
        #else
        guard ready, process.isRunning, !shuttingDown else { return "core" }
        return await withCheckedContinuation { reply in
            send(op, ["digest": Component.network.digest]) { reply.resume(returning: $0.string("error")) }
        }
        #endif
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
            } catch {
                issue = Message.text("keychain")
                if wifiPause?.phase == .starting { wire.finish() }
            }
            #endif
        case "state":
            #if LANVIA_QA
            var f = f
            qaOverlayState?(&f)
            if qaDropConnectingStates && f.object("vpn").string("phase") == "connecting" {
                qaDroppedConnectingCount += 1
                return
            }
            #endif
            let previousPhase = phase
            let first = !ready
            if !f.string("tunFailure").isEmpty && f.string("tunFailure") != state.string("tunFailure") {
                reportTunnelFailure(f.string("tunFailure"))
            } else if !f.string("tun").isEmpty && !f.bool("tunChanging") {
                clearTunnelFailure()
            }
            let nextProxyFailure = f.string("sysProxyFailure")
            let prevProxyFailure = state.string("sysProxyFailure")
            let nextServiceRecovery = f.bool("sysProxyRecovery")
            let prevServiceRecovery = state.bool("sysProxyRecovery")
            let nextResidualPort = f.number("sysProxyResidualPort")
            if nextServiceRecovery {
                let residual = nextProxyFailure == "proxy_residual" && (1024...65535).contains(nextResidualPort)
                let port = residual ? nextResidualPort : 0
                if staleProxyPort != port { staleProxyPort = port }
                if !prevServiceRecovery || nextProxyFailure != prevProxyFailure || serviceResidualPort != staleProxyPort {
                    setIssue(
                        Self.proxyRecoveryText(serviceRecovery: true, hasJournal: hasRecovery, liveProxy: f.string("proxy"), failureCode: nextProxyFailure, residualPort: staleProxyPort),
                        kind: residual ? .staleProxy : .proxyRecovery
                    )
                }
            } else if !nextProxyFailure.isEmpty && nextProxyFailure != prevProxyFailure {
                reportProxyFailure(nextProxyFailure)
            }
            if proxyGuard == nil {
                systemProxy = f.bool("sysProxy")
            }
            if !nextServiceRecovery && !hasRecovery {
                if systemProxy || (nextProxyFailure.isEmpty && !prevProxyFailure.isEmpty) {
                    clearIssue(of: .proxyInterrupted)
                }
                clearIssue(of: .proxyRecovery)
                if prevServiceRecovery || prevProxyFailure == "proxy_residual" {
                    clearIssue(of: .staleProxy)
                    staleProxyPort = 0
                }
            }
            let previousRoute = leakChecking || !leakCheck.isEmpty ? leakCheckCurrentRoute : nil
            let exitChanged = f.number("exitRevision") != state.number("exitRevision") ||
                (f.bool("tunRefreshing") && !state.bool("tunRefreshing"))
            index = Directory(f)
            revision &+= 1
            let nextLocalDNS = f.rows("projections").first(where: { $0.string("example") == "lan" })?.object("localDNS") ?? [:]
            let dnsChanged = !(nextLocalDNS as NSDictionary).isEqual(to: lastObservedLocalDNS)
            lastObservedLocalDNS = nextLocalDNS
            state = f
            if !first && (exitChanged || dnsChanged || (previousRoute != nil && previousRoute != leakCheckCurrentRoute)) {
                invalidateLeakCheck()
            }
            if !ready { ready = true }
            if first {
                if needsProxyRecovery && !nextServiceRecovery { setIssue(proxyRecoveryMessage, kind: .proxyRecovery) }
                if f.bool("recovered") { issue = Message.text("review_recovery") }
                firstState?()
                if wifiPause?.phase == .starting { restoreAfterWiFi() }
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
            if op == "initialize", !f.string("error").isEmpty, wifiPause?.phase == .starting { wire.finish() }
            let error = f.string("error")
            // A batch can commit successful feeds and still return fetch_failed.
            let batch = f.object("data")
            if op == "refreshAll", error.isEmpty || error == "fetch_failed",
               let success = batch["success"] as? Int, let failed = batch["failed"] as? Int,
               let skipped = batch["skipped"] as? Int, error.isEmpty || failed > 0 {
                showNotice("订阅更新 · 成功 \(success)，失败 \(failed)，跳过 \(skipped)", tone: failed > 0 ? .warning : .success)
                feedRefreshNoticeToken = noticeToken
            } else if !error.isEmpty && op != "code" && op != "resendCode" && op != "sysProxy" && op != "serviceCheck" && op != "serviceUpgrade" && op != "wifiCheck" {
                let text = Message.text(error)
                if sheetActive {
                    sheetIssue = text
                } else {
                    issue = text
                }
            }
            let handler = completions.removeValue(forKey:f.string("ticket"))
            handler?(f)
            #if LANVIA_QA
            qaAfterResponse?(f)
            #endif
        default: break
        }
    }
}
