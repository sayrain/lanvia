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
    /// 直接调用 Apple 原生 Security.framework API 弹出系统 Touch ID / 管理员密码框，避免子进程无 GUI 会话被拦截。
    static func install() -> InstallOutcome {
        #if LANVIA_QA || LANVIA_UPDATE_TEST
        return .installed
        #else
        guard let der = certificateDER,
              let cert = SecCertificateCreateWithData(nil, der as CFData) else {
            return .failed("未找到完整的应用签名证书数据，请重新安装 Lanvia。")
        }
        guard let policy = SecPolicyCreateWithProperties(kSecPolicyAppleCodeSigning, nil) else {
            return .failed("无法构造代码签名信任策略。")
        }
        // 先将公开证书添加到当前用户默认钥匙串（已存在则忽略），便于系统与「钥匙串访问」直接关联信任项。
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: cert
        ]
        _ = SecItemAdd(addQuery as CFDictionary, nil)

        let trustEntry: [String: Any] = [
            kSecTrustSettingsPolicy as String: policy,
            kSecTrustSettingsResult as String: NSNumber(value: SecTrustSettingsResult.trustRoot.rawValue)
        ]
        let status = SecTrustSettingsSetTrustSettings(cert, .admin, [trustEntry] as CFArray)
        if status == errSecUserCanceled || status == errAuthorizationCanceled {
            return .cancelled
        }
        if status != errSecSuccess {
            let detail = (SecCopyErrorMessageString(status, nil) as String?) ?? "错误 \(status)"
            return .failed("未能写入系统信任库（\(detail)），请确认管理员权限后重试。")
        }
        return isTrusted() ? .installed : .failed("系统信任库尚未生效该签名证书，请稍后重试。")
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
