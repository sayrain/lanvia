import Foundation
import Darwin

/// 严格解析并验证单对端 WireGuard .conf 配置（与 Go 内核 internal/vpn/wireguard.go 保持语法与语义对齐）：
/// 1. 仅接受单一 [Interface] 与单一 [Peer]，明确拒绝多对端配置、重复单值字段与不支持的 PresharedKey；
/// 2. 严格校验 Endpoint（域名/IPv4/[IPv6]+合法端口）、PublicKey/PrivateKey（44 位标准 Base64 32 字节非零）、
///    Address（合法单播 IP 及前缀范围、每地址族至多 1 个）、AllowedIPs（合法 CIDR、规范网络位、自动过滤 /0 默认路由、地址族一致）与 DNS（合法单播 IP 且落于允许网段内）；
/// 3. 解析或校验任一步失败时原子报错，不污染当前表单状态；提供 WireGuardFormState 供 UI 与回归测试共用。
enum WireGuardImport {
    struct Parsed: Equatable {
        let endpoint: String
        let publicKey: String
        let privateKey: String
        let addresses: [String]
        let dns: [String]
        let allowed: [String]
        let keepalive: Int
        let filteredDefaultRoute: Bool
        let ignoredFields: [String]
    }

    enum ParseError: Error, Equatable {
        case missingInterface
        case multipleInterfaces
        case missingPeer
        case multiplePeers
        case unknownSection(String)
        case invalidLine
        case unsupportedPresharedKey
        case missingRequiredFields
        case invalidEndpoint
        case invalidPublicKey
        case invalidPrivateKey
        case invalidAddress(String)
        case duplicateAddressFamily
        case invalidAllowedIP(String)
        case addressFamilyMismatch(String)
        case invalidDNS(String)
        case dnsOutsideAllowed(String)
        case duplicateField(String)
        case invalidKeepalive

        var message: String {
            switch self {
            case .missingInterface:
                return "配置缺少 [Interface] 段，未修改当前表单。"
            case .multipleInterfaces:
                return "配置包含多个 [Interface] 段，已拒绝导入。"
            case .missingPeer:
                return "配置缺少 [Peer] 段，未修改当前表单。"
            case .multiplePeers:
                return "当前仅支持单对端 WireGuard 配置，检测到多个 [Peer]，已拒绝导入以避免路由混用。"
            case .unknownSection(let name):
                return "配置包含不支持的区块 \(name)，未修改当前表单。"
            case .invalidLine:
                return "配置中存在无法解析的配置行，未修改当前表单。"
            case .unsupportedPresharedKey:
                return "当前版本暂不支持 WireGuard PresharedKey（预共享密钥），已拒绝导入，请勿静默忽略。"
            case .missingRequiredFields:
                return "未识别到完整的对端地址（Endpoint）与对端公钥（PublicKey），未修改当前表单。"
            case .invalidEndpoint:
                return "对端地址（Endpoint）格式无效（须为合法域名、IPv4 或 [IPv6] 加 1–65535 端口），未修改当前表单。"
            case .invalidPublicKey:
                return "对端公钥（PublicKey）格式无效（须为标准 44 位 Base64 编码的 32 字节非零 WireGuard 密钥），未修改当前表单。"
            case .invalidPrivateKey:
                return "本机私钥（PrivateKey）格式无效（须为标准 44 位 Base64 编码的 32 字节非零 WireGuard 密钥），未修改当前表单。"
            case .invalidAddress(let raw):
                return "本机隧道地址（Address）无效：\(raw)（须为合法单播 IPv4/IPv6 及有效前缀长度），未修改当前表单。"
            case .duplicateAddressFamily:
                return "本机隧道地址（Address）同地址族存在多个地址（IPv4 与 IPv6 各最多一个），未修改当前表单。"
            case .invalidAllowedIP(let raw):
                return "允许网段（AllowedIPs）无效：\(raw)（须为规范网络地址 CIDR，例如 10.20.0.0/16），未修改当前表单。"
            case .addressFamilyMismatch(let raw):
                return "允许网段 \(raw) 的地址族与本机隧道地址（Address）不匹配，未修改当前表单。"
            case .invalidDNS(let raw):
                return "企业 DNS 无效：\(raw)（须为合法单播 IPv4 或 IPv6 地址），未修改当前表单。"
            case .dnsOutsideAllowed(let raw):
                return "企业 DNS \(raw) 不在允许网段（AllowedIPs）范围内，未修改当前表单。"
            case .duplicateField(let name):
                return "配置包含重复的单值字段 \(name)，已拒绝导入，未修改当前表单。"
            case .invalidKeepalive:
                return "PersistentKeepalive 必须为 0 或 15 至 600 秒的整数，未修改当前表单。"
            }
        }
    }

    private struct IPAddress: Equatable {
        let isV4: Bool
        let bytes: [UInt8] // 4 bytes for IPv4, 16 bytes for IPv6
        let canonical: String

        static func parse(_ raw: String) -> IPAddress? {
            let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !s.isEmpty, !s.contains("%"), !s.contains("/"), !s.contains(" "), !s.contains("\t") else { return nil }
            var v4 = in_addr()
            if s.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
                var rawBytes = [UInt8](repeating: 0, count: 4)
                withUnsafeBytes(of: &v4) { rawBytes = Array($0) }
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                guard inet_ntop(AF_INET, &v4, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else { return nil }
                return IPAddress(isV4: true, bytes: rawBytes, canonical: String(cString: buf))
            }
            var v6 = in6_addr()
            if s.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
                var rawBytes = [UInt8](repeating: 0, count: 16)
                withUnsafeBytes(of: &v6) { rawBytes = Array($0) }
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                guard inet_ntop(AF_INET6, &v6, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
                return IPAddress(isV4: false, bytes: rawBytes, canonical: String(cString: buf))
            }
            return nil
        }

        var isAllZero: Bool { bytes.allSatisfy { $0 == 0 } }

        var isV4InV6: Bool {
            guard !isV4 else { return false }
            return bytes[0..<10].allSatisfy { $0 == 0 } && bytes[10] == 0xff && bytes[11] == 0xff
        }

        /// 与 Go netip.Addr.IsGlobalUnicast() && !IsLoopback() && !Is4In6() 严格对齐。
        var isGlobalUnicast: Bool {
            if isAllZero || isV4InV6 { return false }
            if isV4 {
                if bytes[0] == 127 { return false } // 127.0.0.0/8 loopback
                if bytes[0] == 169 && bytes[1] == 254 { return false } // 169.254.0.0/16 link-local
                if (bytes[0] & 0xf0) == 0xe0 { return false } // 224.0.0.0/4 multicast
                if bytes == [255, 255, 255, 255] { return false } // limited broadcast
                return true
            } else {
                // ::1 loopback
                if bytes[0..<15].allSatisfy({ $0 == 0 }) && bytes[15] == 1 { return false }
                // ff00::/8 multicast
                if bytes[0] == 0xff { return false }
                // fe80::/10 link-local unicast
                if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 { return false }
                // 2000::/3 or fc00::/7 (ULA) 等均满足 Go IsGlobalUnicast（Go IsGlobalUnicast 排除未指定、回环、组播、链路本地、接口本地）
                return true
            }
        }
    }

    private struct CIDR: Equatable {
        let addr: IPAddress
        let bits: Int

        static func parse(_ raw: String) -> CIDR? {
            let parts = raw.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2 else { return nil }
            let hostPart = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines)
            let bitsPart = String(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !bitsPart.isEmpty, bitsPart.unicodeScalars.allSatisfy({ (48...57).contains($0.value) }),
                  let bits = Int(bitsPart), let addr = IPAddress.parse(hostPart) else { return nil }
            let maxBits = addr.isV4 ? 32 : 128
            guard (0...maxBits).contains(bits) else { return nil }
            return CIDR(addr: addr, bits: bits)
        }

        /// 判断前缀主机位是否全为 0（等价于 Go netip.Prefix.Masked() == prefix）。
        var isCanonicalNetwork: Bool {
            let totalBits = addr.isV4 ? 32 : 128
            if bits == totalBits { return true }
            let fullBytes = bits / 8
            let remBits = bits % 8
            if remBits > 0 {
                let mask: UInt8 = 0xff >> remBits
                if (addr.bytes[fullBytes] & mask) != 0 { return false }
            }
            let start = remBits > 0 ? fullBytes + 1 : fullBytes
            for i in start..<addr.bytes.count {
                if addr.bytes[i] != 0 { return false }
            }
            return true
        }

        func contains(_ ip: IPAddress) -> Bool {
            guard ip.isV4 == addr.isV4 else { return false }
            let fullBytes = bits / 8
            let remBits = bits % 8
            for i in 0..<fullBytes {
                if ip.bytes[i] != addr.bytes[i] { return false }
            }
            if remBits > 0 {
                let mask: UInt8 = 0xff << (8 - remBits)
                if (ip.bytes[fullBytes] & mask) != (addr.bytes[fullBytes] & mask) { return false }
            }
            return true
        }

        var canonical: String { "\(addr.canonical)/\(bits)" }
    }

    /// 严格校验标准 WireGuard Curve25519 公钥/私钥（与 Go 内核 wireKey 完全等价）：
    /// 必须为 44 字符标准 Base64、无多余填充位/空白、解码恰好 32 字节且非全零。
    static func isValidKey(_ value: String) -> Bool {
        guard value.utf8.count == 44,
              let decoded = Data(base64Encoded: value),
              decoded.count == 32,
              decoded.base64EncodedString() == value,
              decoded.contains(where: { $0 != 0 }) else {
            return false
        }
        return true
    }

    /// 严格校验 WireGuard Endpoint（域名:端口、IPv4:端口 或 [IPv6]:端口，端口 1..65535）。
    static func isValidEndpoint(_ value: String) -> Bool {
        let s = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, s == value else { return false }
        let forbidden = CharacterSet(charactersIn: "/#%?\n\r \t")
        guard s.rangeOfCharacter(from: forbidden) == nil else { return false }

        let host: String
        let portStr: String
        if s.hasPrefix("[") {
            guard let close = s.firstIndex(of: "]") else { return false }
            let after = s.index(after: close)
            guard after < s.endIndex, s[after] == ":" else { return false }
            host = String(s[s.index(after: s.startIndex)..<close])
            portStr = String(s[s.index(after: after)...])
            guard let ip = IPAddress.parse(host), !ip.isV4 else { return false }
        } else {
            guard let colon = s.lastIndex(of: ":"), s.firstIndex(of: ":") == colon else { return false }
            host = String(s[..<colon])
            portStr = String(s[s.index(after: colon)...])
            guard !host.isEmpty else { return false }
            if let ip = IPAddress.parse(host) {
                guard ip.isV4 else { return false }
            } else {
                guard isValidHostname(host) else { return false }
            }
        }
        guard !portStr.isEmpty, portStr.unicodeScalars.allSatisfy({ (48...57).contains($0.value) }),
              let port = Int(portStr), (1...65535).contains(port) else {
            return false
        }
        return true
    }

    private static func isValidHostname(_ raw: String) -> Bool {
        let s = raw.hasSuffix(".") ? String(raw.dropLast()) : raw
        guard !s.isEmpty, s.utf8.count <= 253 else { return false }
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return false }
        var allNumeric = true
        for label in labels {
            guard (1...63).contains(label.utf8.count) else { return false }
            guard let first = label.unicodeScalars.first, let last = label.unicodeScalars.last,
                  first != "-", last != "-" else { return false }
            for ch in label.unicodeScalars {
                let v = ch.value
                let isDigit = (48...57).contains(v)
                let isAlpha = (65...90).contains(v) || (97...122).contains(v)
                guard isDigit || isAlpha || v == 45 else { return false }
                if !isDigit { allNumeric = false }
            }
        }
        return !allNumeric
    }

    private static func splitItems(_ value: String) -> [String] {
        value.components(separatedBy: CharacterSet(charactersIn: ",，;；\n"))
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private static func appendUnique(_ target: inout [String], _ item: String) {
        if !target.contains(item) {
            target.append(item)
        }
    }

    static func parse(_ text: String) throws -> Parsed {
        var section = ""
        var interfaceCount = 0
        var peerCount = 0

        var endpoint = ""
        var publicKey = ""
        var privateKey = ""
        var sawPrivateKey = false
        var sawPublicKey = false
        var sawEndpoint = false
        var sawKeepalive = false
        var addresses: [IPAddress] = []
        var dnsIPs: [IPAddress] = []
        var allowedCIDRs: [CIDR] = []
        var keepalive = 0
        var filteredDefaultRoute = false
        var ignoredFields: [String] = []

        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }

            if line.hasPrefix("[") && line.hasSuffix("]") {
                let lower = line.lowercased()
                if lower == "[interface]" {
                    interfaceCount += 1
                    if interfaceCount > 1 { throw ParseError.multipleInterfaces }
                    section = lower
                } else if lower == "[peer]" {
                    peerCount += 1
                    if peerCount > 1 { throw ParseError.multiplePeers }
                    section = lower
                } else {
                    throw ParseError.unknownSection(line)
                }
                continue
            }

            guard let eq = line.firstIndex(of: "=") else {
                throw ParseError.invalidLine
            }
            let rawKey = String(line[..<eq]).trimmingCharacters(in: .whitespacesAndNewlines)
            let key = rawKey.lowercased()
            let value = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespacesAndNewlines)
            if key.isEmpty { throw ParseError.invalidLine }

            if section == "[interface]" {
                switch key {
                case "privatekey":
                    if sawPrivateKey { throw ParseError.duplicateField(rawKey) }
                    sawPrivateKey = true
                    if !value.isEmpty {
                        guard isValidKey(value) else { throw ParseError.invalidPrivateKey }
                    }
                    privateKey = value
                case "address":
                    for item in splitItems(value) {
                        let parsedIP: IPAddress
                        if item.contains("/") {
                            guard let cidr = CIDR.parse(item), cidr.bits >= 1, cidr.addr.isGlobalUnicast else {
                                throw ParseError.invalidAddress(item)
                            }
                            parsedIP = cidr.addr
                        } else {
                            guard let ip = IPAddress.parse(item), ip.isGlobalUnicast else {
                                throw ParseError.invalidAddress(item)
                            }
                            parsedIP = ip
                        }
                        if addresses.contains(where: { $0.isV4 == parsedIP.isV4 }) {
                            throw ParseError.duplicateAddressFamily
                        }
                        addresses.append(parsedIP)
                    }
                case "dns":
                    for item in splitItems(value) {
                        guard let ip = IPAddress.parse(item), ip.isGlobalUnicast else {
                            throw ParseError.invalidDNS(item)
                        }
                        if !dnsIPs.contains(ip) {
                            dnsIPs.append(ip)
                        }
                    }
                default:
                    appendUnique(&ignoredFields, rawKey)
                }
            } else if section == "[peer]" {
                switch key {
                case "publickey":
                    if sawPublicKey { throw ParseError.duplicateField(rawKey) }
                    sawPublicKey = true
                    guard isValidKey(value) else { throw ParseError.invalidPublicKey }
                    publicKey = value
                case "endpoint":
                    if sawEndpoint { throw ParseError.duplicateField(rawKey) }
                    sawEndpoint = true
                    guard isValidEndpoint(value) else { throw ParseError.invalidEndpoint }
                    endpoint = value
                case "presharedkey":
                    if !value.isEmpty {
                        throw ParseError.unsupportedPresharedKey
                    }
                case "persistentkeepalive":
                    if sawKeepalive { throw ParseError.duplicateField(rawKey) }
                    sawKeepalive = true
                    if value.isEmpty || value.lowercased() == "off" {
                        keepalive = 0
                    } else if let n = Int(value), n == 0 || (15...600).contains(n) {
                        keepalive = n
                    } else {
                        throw ParseError.invalidKeepalive
                    }
                case "allowedips":
                    for rawCIDR in splitItems(value) {
                        guard let cidr = CIDR.parse(rawCIDR), cidr.isCanonicalNetwork else {
                            throw ParseError.invalidAllowedIP(rawCIDR)
                        }
                        if cidr.bits == 0 {
                            // 仅 0.0.0.0/0 或 ::/0（isCanonicalNetwork 已确保全零）按默认路由安全过滤。
                            filteredDefaultRoute = true
                        } else {
                            guard cidr.addr.isGlobalUnicast else {
                                throw ParseError.invalidAllowedIP(rawCIDR)
                            }
                            if !allowedCIDRs.contains(cidr) {
                                allowedCIDRs.append(cidr)
                            }
                        }
                    }
                default:
                    appendUnique(&ignoredFields, rawKey)
                }
            } else {
                throw ParseError.invalidLine
            }
        }

        if interfaceCount == 0 { throw ParseError.missingInterface }
        if peerCount == 0 { throw ParseError.missingPeer }
        guard !endpoint.isEmpty && !publicKey.isEmpty else {
            throw ParseError.missingRequiredFields
        }

        // 校验 AllowedIPs 地址族与已配置本机隧道 Address 的一致性。
        if !addresses.isEmpty {
            let hasV4 = addresses.contains(where: { $0.isV4 })
            let hasV6 = addresses.contains(where: { !$0.isV4 })
            for cidr in allowedCIDRs {
                if (cidr.addr.isV4 && !hasV4) || (!cidr.addr.isV4 && !hasV6) {
                    throw ParseError.addressFamilyMismatch(cidr.canonical)
                }
            }
        }

        // 当非默认 AllowedIPs 非空时，校验 DNS 必须位于允许网段内（与 Go 内核 cfg.permits 一致）。
        if !allowedCIDRs.isEmpty {
            for dns in dnsIPs {
                guard allowedCIDRs.contains(where: { $0.contains(dns) }) else {
                    throw ParseError.dnsOutsideAllowed(dns.canonical)
                }
            }
        }

        return Parsed(
            endpoint: endpoint,
            publicKey: publicKey,
            privateKey: privateKey,
            addresses: addresses.map(\.canonical),
            dns: dnsIPs.map(\.canonical),
            allowed: allowedCIDRs.map(\.canonical),
            keepalive: keepalive,
            filteredDefaultRoute: filteredDefaultRoute,
            ignoredFields: ignoredFields
        )
    }
}

/// 原子 WireGuard 编辑表单状态：确保非法导入绝不污染任何已有表单字段或已解析私钥，
/// 连续导入新合法配置时则全量覆写全部字段杜绝旧私钥/DNS/地址/保活/网段残留。
struct WireGuardFormState: Equatable {
    var name: String = ""
    var gateway: String = ""
    var publicKey: String = ""
    var address: String = ""
    var dns: String = ""
    var allowed: String = ""
    var keepalive: String = "0"
    var importedPrivateKey: String = ""
    var saveImportedKey: Bool = true
    var importNote: String = ""

    /// 成功时原子替换全部配置字段并返回提示文本；失败时抛出错误且本结构体保持原样完全不变。
    @discardableResult
    mutating func applyImport(_ text: String) throws -> String {
        let parsed = try WireGuardImport.parse(text)
        var next = self
        if next.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            next.name = "企业 WireGuard"
        }
        next.gateway = parsed.endpoint
        next.publicKey = parsed.publicKey
        next.address = parsed.addresses.joined(separator: ", ")
        next.dns = parsed.dns.joined(separator: ", ")
        next.keepalive = String(parsed.keepalive)
        next.allowed = parsed.allowed.joined(separator: "\n")
        next.importedPrivateKey = parsed.privateKey
        next.saveImportedKey = !parsed.privateKey.isEmpty
        var notes: [String] = []
        if parsed.filteredDefaultRoute {
            if parsed.allowed.isEmpty {
                notes.append("已剔除默认路由（0.0.0.0/0 或 ::/0），请手动填写公司内网 CIDR 后再保存。")
            } else {
                notes.append("已自动忽略默认路由（0.0.0.0/0 或 ::/0），请确认「允许网段」仅包含公司内网 CIDR。")
            }
        }
        if !parsed.ignoredFields.isEmpty {
            notes.append("以下未采用字段已忽略：\(parsed.ignoredFields.joined(separator: "、"))。")
        }
        if notes.isEmpty {
            notes.append("已从 WireGuard 配置完整覆写全部字段，请核对后保存。")
        }
        next.importNote = notes.joined(separator: " ")
        self = next
        return next.importNote
    }
}
