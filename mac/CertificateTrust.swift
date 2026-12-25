import AppKit
import CryptoKit
import Foundation
import Security

/// 管理 Lanvia 本地代码签名证书的只读信任检测与首次原生授权安装。
/// 仅使用 Info.plist 中内嵌的公开公钥 DER 与固定 SHA-1 指纹，绝不触碰任何私钥或跳过系统授权。
enum CertificateTrust {
    enum InstallOutcome: Sendable {
        case installed
        case cancelled
        case failed(String)
    }

    static var fingerprint: String {
        let value = (Bundle.main.object(forInfoDictionaryKey: "LanviaCodeSigningFingerprint") as? String ?? "").lowercased()
        guard value.utf8.count == 40, value.allSatisfy({ $0.isHexDigit && !$0.isUppercase }) else { return "" }
        return value
    }

    static var certificateDER: Data? {
        let expected = fingerprint
        guard !expected.isEmpty,
              let encoded = Bundle.main.object(forInfoDictionaryKey: "LanviaCodeSigningCert") as? String,
              let der = Data(base64Encoded: encoded), !der.isEmpty, der.count <= 8192 else {
            return nil
        }
        let actual = sha1Hex(der)
        guard actual == expected else { return nil }
        return der
    }

    static var available: Bool {
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        return false
        #else
        return certificateDER != nil
        #endif
    }

    static func sha1Hex(_ data: Data) -> String {
        Insecure.SHA1.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// 只读检查系统管理员信任域是否已将 Lanvia 代码签名公钥设为受信任根（不弹窗、不改配置）。
    static func isTrusted() -> Bool {
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        return true
        #else
        let expected = fingerprint
        guard !expected.isEmpty else { return true }
        var certsRef: CFArray?
        let status = SecTrustSettingsCopyCertificates(.admin, &certsRef)
        guard status == errSecSuccess, let certs = certsRef as? [SecCertificate] else { return false }
        for cert in certs {
            let data = SecCertificateCopyData(cert) as Data
            guard sha1Hex(data) == expected else { continue }
            var settingsRef: CFArray?
            let s = SecTrustSettingsCopyTrustSettings(cert, .admin, &settingsRef)
            guard s == errSecSuccess else { continue }
            let entries = (settingsRef as? [[String: Any]]) ?? []
            // Apple Security 文档：空数组表示无条件信任该证书。
            if entries.isEmpty { return true }
            var sawDeny = false
            var sawTrust = false
            for entry in entries {
                // 若条目限定了策略，仅认可适用于代码签名（kSecPolicyAppleCodeSigning）的信任项。
                if let rawPolicy = entry[kSecTrustSettingsPolicy as String] {
                    let cfPolicy = rawPolicy as CFTypeRef
                    guard CFGetTypeID(cfPolicy) == SecPolicyGetTypeID() else { continue }
                    let secPolicy = unsafeBitCast(cfPolicy, to: SecPolicy.self)
                    let props = SecPolicyCopyProperties(secPolicy) as? [String: Any] ?? [:]
                    guard (props[kSecPolicyOid as String] as? String) == (kSecPolicyAppleCodeSigning as String) else {
                        continue
                    }
                }
                let raw = (entry[kSecTrustSettingsResult as String] as? NSNumber)?.uint32Value
                let result = raw.flatMap(SecTrustSettingsResult.init(rawValue:)) ?? .trustRoot
                if result == .deny {
                    sawDeny = true
                } else if result == .trustRoot || result == .trustAsRoot {
                    sawTrust = true
                }
            }
            if sawTrust && !sawDeny { return true }
        }
        return false
        #endif
    }

    /// 将经过 SHA-1 严格核验的公开代码签名证书写入管理员信任域，仅限定 codeSign 策略（绝不信任 TLS/SSL 网站）。
    /// 经系统 `security add-trusted-cert` 以管理员身份写入：macOS 27 上 hardened-runtime 应用直接调用
    /// `SecTrustSettingsSetTrustSettings(.admin)` 即便授权成功仍返回 errSecMissingEntitlement(-34018)，
    /// 故改由 osascript 管理员授权（`with administrator privileges`）驱动 security 工具落盘，绕开该限制。
    static func install() -> InstallOutcome {
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        return .installed
        #else
        guard let der = certificateDER else {
            return .failed("未找到完整的应用签名证书数据，请重新安装 Lanvia。")
        }
        // 公开证书写入用户私有临时目录的随机 PEM 文件（0600），供 root 侧 security 读取；落盘后按指纹复核，杜绝静默错信。
        let base64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        let pem = "-----BEGIN CERTIFICATE-----\n" + base64 + "-----END CERTIFICATE-----\n"
        let tempURL = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("lanvia-cert-\(UUID().uuidString).pem")
        guard FileManager.default.createFile(atPath: tempURL.path, contents: Data(pem.utf8),
                                             attributes: [.posixPermissions: 0o600]) else {
            return .failed("无法准备签名证书文件，请重试。")
        }
        defer { try? FileManager.default.removeItem(at: tempURL) }
        let quoted = tempURL.path.replacingOccurrences(of: "'", with: "'\\''")
        let command = "/usr/bin/security add-trusted-cert -d -r trustRoot -p codeSign "
            + "-k /Library/Keychains/System.keychain '\(quoted)'"
        switch SystemDaemon.runPrivileged(command) {
        case .succeeded:
            return isTrusted() ? .installed : .failed("系统信任库尚未生效该签名证书，请稍后重试。")
        case .cancelled:
            return .cancelled
        case .failed(let detail):
            return .failed("未能写入系统信任库（\(detail)），请确认管理员权限后重试。")
        }
        #endif
    }
}

@MainActor
extension Core {
    var certificatePromptMessage: String {
        "安装一次 Lanvia 签名证书后，后续升级将保持固定应用身份，后台网络服务免重复授权。"
    }

    func inspectCertificateTrust() {
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        certificateTrusted = true
        #else
        guard CertificateTrust.available else {
            certificateTrusted = true
            return
        }
        let trusted = CertificateTrust.isTrusted()
        certificateTrusted = trusted
        if trusted {
            if notice == certificatePromptMessage { notice = "" }
        } else if !certificatePromptShown && issue.isEmpty && notice.isEmpty && staleProxyPort == 0 && !canRepairService && !hasRecovery {
            certificatePromptShown = true
            notice = certificatePromptMessage
        }
        #endif
    }

    func installCodeSigningCertificate() {
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        guard !certificateInstalling else { return }
        certificateInstalling = true
        clearMessages()
        NSApp.activate(ignoringOtherApps: true)
        Task.detached(priority: .userInitiated) {
            let outcome = CertificateTrust.install()
            await MainActor.run { [weak self] in
                guard let self else { return }
                self.certificateInstalling = false
                switch outcome {
                case .installed:
                    self.certificateTrusted = true
                    self.notice = "已安装 Lanvia 代码签名证书。下次升级至证书签名版及后续更新将免重复授权。"
                case .cancelled:
                    self.certificateTrusted = CertificateTrust.isTrusted()
                case .failed(let message):
                    self.certificateTrusted = CertificateTrust.isTrusted()
                    self.issue = message
                }
                self.updated?()
            }
        }
        #endif
    }
}
