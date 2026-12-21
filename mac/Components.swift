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
              url.resolvingSymlinksInPath().path == Bundle.main.bundleURL.resolvingSymlinksInPath().appendingPathComponent(self == .core ? "Contents/MacOS" : "Contents/Helpers").appendingPathComponent(file).path,
              digest.utf8.count == 40, digest.allSatisfy({$0.isHexDigit}) else { throw CocoaError(.executableNotLoadable) }

        var code: SecStaticCode?
        var requirement: SecRequirement?
        var text = "identifier \"\(identifier)\" and cdhash H\"\(digest)\""
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else {
            throw CocoaError(.executableNotLoadable)
        }
        // 若子组件为证书签名，同时锚定 Info.plist 中声明的固定叶证书指纹。
        var infoCF: CFDictionary?
        if SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
           let info = infoCF as? [String: Any],
           let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate], !certs.isEmpty {
            let fp = (Bundle.main.object(forInfoDictionaryKey: "LanviaCodeSigningFingerprint") as? String ?? "").lowercased()
            guard fp.utf8.count == 40, fp.allSatisfy({ $0.isHexDigit && !$0.isUppercase }) else {
                throw CocoaError(.executableNotLoadable)
            }
            text = "identifier \"\(identifier)\" and certificate leaf = H\"\(fp)\" and cdhash H\"\(digest)\""
        }
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let requirement, SecStaticCodeCheckValidity(code, [], requirement) == errSecSuccess else {
            throw CocoaError(.executableNotLoadable)
        }
        return url
    }
}
