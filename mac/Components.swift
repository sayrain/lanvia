import Foundation
import Security

// The sealed Info.plist binds each child to this build. No PATH lookup,
// executable supplied by a configuration, or cross-app discovery is supported.
enum Component: String {
    case core, proxy, network, update

    var identifier: String {
        let base = Brand.value("LanviaHelper").dropLast(".network".count)
        return base + "." + rawValue
    }

    var digest: String {
        let values = Bundle.main.object(forInfoDictionaryKey:"LanviaCodeHashes") as? [String:String]
        return values?[rawValue] ?? ""
    }

    /// 构造严格代码签名要求：证书签名构建同时锚定证书叶指纹与精确 CDHash，ad hoc 构建锚定精确 CDHash。
    func strictRequirement(for url: URL) throws -> String {
        guard digest.utf8.count == 40, digest.allSatisfy({ $0.isHexDigit }) else {
            throw CocoaError(.executableNotLoadable)
        }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else {
            throw CocoaError(.executableNotLoadable)
        }
        var infoCF: CFDictionary?
        if SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
           let info = infoCF as? [String: Any],
           let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate], !certs.isEmpty {
            let fp = (Bundle.main.object(forInfoDictionaryKey: "LanviaCodeSigningFingerprint") as? String ?? "").lowercased()
            guard fp.utf8.count == 40, fp.allSatisfy({ $0.isHexDigit && !$0.isUppercase }) else {
                throw CocoaError(.executableNotLoadable)
            }
            return "identifier \"\(identifier)\" and certificate leaf = H\"\(fp)\" and cdhash H\"\(digest)\""
        }
        return "identifier \"\(identifier)\" and cdhash H\"\(digest)\""
    }

    func verifiedURL() throws -> URL {
        let file: String
        switch self {
        case .core: file = Brand.core
        case .proxy: file = Brand.value("LanviaGuard")
        case .network: file = Brand.value("LanviaNetwork")
        case .update: file = Brand.value("LanviaUpdater")
        }
        let directory = Bundle.main.bundleURL.appendingPathComponent(self == .core ? "Contents/MacOS" : "Contents/Helpers")
        let url = directory.appendingPathComponent(file)
        guard url.deletingLastPathComponent().standardizedFileURL.path == directory.standardizedFileURL.path,
              !file.contains("/"), !file.isEmpty,
              (try url.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey])).isRegularFile == true,
              url.resolvingSymlinksInPath().path == Bundle.main.bundleURL.resolvingSymlinksInPath().appendingPathComponent(self == .core ? "Contents/MacOS" : "Contents/Helpers").appendingPathComponent(file).path else {
            throw CocoaError(.executableNotLoadable)
        }
        guard matchesCode(at: url, bundled: url) else { throw CocoaError(.executableNotLoadable) }
        return url
    }

    // Derive the requirement from the trusted bundle, never from the installed
    // copy. Re-signing can change CMS bytes without changing the CodeDirectory.
    func matchesCode(at candidate: URL, bundled: URL) -> Bool {
        guard let text = try? strictRequirement(for: bundled),
              let values = try? candidate.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
              values.isRegularFile == true, values.isSymbolicLink == false else { return false }
        var code: SecStaticCode?
        var requirement: SecRequirement?
        guard SecStaticCodeCreateWithPath(candidate as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return false }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate)
        return SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess
    }
}
