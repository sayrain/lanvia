#if !LANVIA_CERT_UNIT_TEST
import AppKit
#endif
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

    /// 将经过指纹核验的公开 DER 证书编码为严格符合 RFC 7468 的纯 ASCII PEM（每行 64 字符，尾行独立换行）。
    static func pemString(from der: Data) -> String? {
        guard !der.isEmpty, der.count <= 8192 else { return nil }
        let base64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            .trimmingCharacters(in: .newlines)
        guard !base64.isEmpty,
              base64.utf8.allSatisfy({ b in
                  (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) ||
                  (b >= 0x30 && b <= 0x39) || b == 0x2B || b == 0x2F || b == 0x3D || b == 0x0A
              }) else {
            return nil
        }
        return "-----BEGIN CERTIFICATE-----\n" + base64 + "\n-----END CERTIFICATE-----\n"
    }

    /// 构造仅在 root 私有临时目录（0700）内经 heredoc 落盘并写入系统信任库的 shell 命令，
    /// 彻底消除用户可写临时文件到管理员授权完成之间的 TOCTOU 替换窗口，退出时由 trap 自动清理。
    static func privilegedInstallScript(pem: String) -> String? {
        guard pem.hasPrefix("-----BEGIN CERTIFICATE-----\n"),
              pem.hasSuffix("\n-----END CERTIFICATE-----\n"),
              !pem.contains("LANVIA_CERT_PEM_EOF"),
              pem.utf8.allSatisfy({ b in (b >= 0x20 && b <= 0x7E) || b == 0x0A }) else {
            return nil
        }
        let body = String(pem.dropLast())
        return """
        set -e
        umask 077
        work=$(/usr/bin/mktemp -d /private/tmp/lanvia-cert.XXXXXX)
        trap '[ -n "$work" ] && /bin/rm -rf "$work"' EXIT INT TERM
        /bin/cat <<'LANVIA_CERT_PEM_EOF' > "$work/cert.pem"
        \(body)
        LANVIA_CERT_PEM_EOF
        /usr/bin/security add-trusted-cert -d -r trustRoot -p codeSign -k /Library/Keychains/System.keychain "$work/cert.pem"
        """
    }

    #if !LANVIA_CERT_UNIT_TEST
    /// 将经过 SHA-1 严格核验的公开代码签名证书写入管理员信任域，仅限定 codeSign 策略（绝不信任 TLS/SSL 网站）。
    /// 经系统 `security add-trusted-cert` 以管理员身份写入：macOS 27 上 hardened-runtime 应用直接调用
    /// `SecTrustSettingsSetTrustSettings(.admin)` 即便授权成功仍返回 errSecMissingEntitlement(-34018)，
    /// 故改由 osascript 管理员授权（`with administrator privileges`）驱动 security 工具在 root 私有临时目录落盘，绕开该限制并根除用户态 TOCTOU。
    static func install() -> InstallOutcome {
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        return .installed
        #else
        guard let der = certificateDER else {
            return .failed("未找到完整的应用签名证书数据，请重新安装 Lanvia。")
        }
        // 授权前先复核系统信任库，若已在外部信任则直接返回，避免多余管理员弹窗。
        if isTrusted() {
            return .installed
        }
        guard let pem = pemString(from: der),
              let command = privilegedInstallScript(pem: pem) else {
            return .failed("无法准备签名证书数据，请重新安装 Lanvia。")
        }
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
    #endif
}

#if !LANVIA_CERT_UNIT_TEST
@MainActor
extension Core {
    var certificatePromptMessage: String {
        "可在设置中安装签名证书，供 macOS 验证 Lanvia 身份。首次安装后台网络服务需另行授权。"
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
                    self.notice = "已安装 Lanvia 代码签名证书。安装或修复后台网络服务时，macOS 可能另行请求授权。"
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
#endif
