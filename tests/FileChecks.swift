import Foundation
import Security

@main
struct FileChecks {
    static func main() throws {
        let fm=FileManager.default
        let folder=fm.temporaryDirectory.appendingPathComponent("lanvia-file-"+UUID().uuidString)
        try fm.createDirectory(at:folder,withIntermediateDirectories:false)
        defer {try? fm.removeItem(at:folder)}
        let file=folder.appendingPathComponent("fixture.txt")
        let link=folder.appendingPathComponent("link.txt")
        let text=String(repeating:"测试 sample\n",count:12000)
        try PrivateFile.write(text,to:file)
        let copy=try PrivateFile.read(file,limit:text.utf8.count)
        precondition(copy==text)
        precondition((try? PrivateFile.read(file,limit:text.utf8.count-1))==nil)
        let attributes=try fm.attributesOfItem(atPath:file.path)
        precondition((attributes[.posixPermissions] as? NSNumber)?.intValue==0o600)
        try fm.createSymbolicLink(at:link,withDestinationURL:file)
        precondition((try? PrivateFile.read(link,limit:1000000))==nil)
        precondition((try? PrivateFile.write("changed",to:link))==nil)
        let again=try PrivateFile.read(file,limit:text.utf8.count)
        precondition(again==text)
        try PrivateFile.write("replacement",to:file)
        let next=try PrivateFile.read(file,limit:64)
        precondition(next=="replacement")
        checkWireGuardImport()
        try checkCertificateTrustScript()
        print("File import, WireGuard parser, certificate PEM/script and 0600 export · size bound, symlink refusal, TOCTOU-free script and replacement passed")
    }

    static func checkCertificateTrustScript() throws {
        // 1. 验证 brand.json 中真实证书经 pemString 编码后严格符合 RFC 7468（尾行独立换行），且可被 SecItemImport 与 openssl 双向解析。
        let brandData = try Data(contentsOf: URL(fileURLWithPath: "brand.json"))
        let brand = try JSONSerialization.jsonObject(with: brandData) as! [String: Any]
        let expectedFP = (brand["codeSigningFingerprint"] as! String).lowercased()
        let der = Data(base64Encoded: brand["codeSigningCert"] as! String)!
        precondition(CertificateTrust.sha1Hex(der) == expectedFP)

        guard let pem = CertificateTrust.pemString(from: der) else {
            fatalError("valid certificate DER rejected by pemString")
        }
        precondition(pem.hasPrefix("-----BEGIN CERTIFICATE-----\n"))
        precondition(pem.hasSuffix("\n-----END CERTIFICATE-----\n"))
        let pemLines = pem.split(separator: "\n", omittingEmptySubsequences: false)
        precondition(pemLines.first == "-----BEGIN CERTIFICATE-----")
        precondition(pemLines.dropLast().last == "-----END CERTIFICATE-----")
        precondition(pemLines.last == "")
        for line in pemLines.dropFirst().dropLast(2) {
            precondition(!line.isEmpty && line.count <= 64)
        }
        precondition(CertificateTrust.pemString(from: Data()) == nil)
        precondition(CertificateTrust.pemString(from: Data(repeating: 0, count: 8193)) == nil)

        var format = SecExternalFormat.formatUnknown
        var itemType = SecExternalItemType.itemTypeUnknown
        var imported: CFArray?
        let status = SecItemImport(Data(pem.utf8) as CFData, nil, &format, &itemType, [], nil, nil, &imported)
        precondition(status == errSecSuccess)
        let certs = imported as? [SecCertificate] ?? []
        precondition(certs.count == 1 && (SecCertificateCopyData(certs[0]) as Data) == der)

        // 2. 验证特权安装脚本拒绝非法 PEM，且正常脚本仅在 root 私有临时目录落盘、不含任何用户临时目录路径。
        precondition(CertificateTrust.privilegedInstallScript(pem: "-----BEGIN CERTIFICATE-----\nAAA-----END CERTIFICATE-----\n") == nil)
        precondition(CertificateTrust.privilegedInstallScript(pem: "-----BEGIN CERTIFICATE-----\nLANVIA_CERT_PEM_EOF\n-----END CERTIFICATE-----\n") == nil)
        precondition(CertificateTrust.privilegedInstallScript(pem: "-----BEGIN CERTIFICATE-----\n\r\n-----END CERTIFICATE-----\n") == nil)

        guard let script = CertificateTrust.privilegedInstallScript(pem: pem) else {
            fatalError("valid PEM rejected by privilegedInstallScript")
        }
        precondition(script.contains("umask 077"))
        precondition(script.contains("mktemp -d /private/tmp/lanvia-cert.XXXXXX"))
        precondition(script.contains("trap '[ -n \"$work\" ] && /bin/rm -rf \"$work\"' EXIT INT TERM"))
        let securityLine = "/usr/bin/security add-trusted-cert -d -r trustRoot -p codeSign -k /Library/Keychains/System.keychain \"$work/cert.pem\""
        precondition(script.contains(securityLine))
        precondition(!script.contains("/var/folders/") && !script.contains("/Users/"))

        // 3. 在真实 /bin/sh 中将末尾 security 替换为只读 openssl 指纹校验，端到端验证 heredoc 落盘与 trap 退出清理。
        let fm = FileManager.default
        let probeFile = fm.temporaryDirectory.appendingPathComponent("lanvia-cert-probe-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: probeFile) }
        let quotedProbe = probeFile.path.replacingOccurrences(of: "'", with: "'\\''")
        let dryRunScript = script.replacingOccurrences(
            of: securityLine,
            with: "printf '%s' \"$work\" > '\(quotedProbe)' && /usr/bin/openssl x509 -in \"$work/cert.pem\" -noout -fingerprint -sha1"
        )
        let proc = Process()
        let outPipe = Pipe()
        proc.executableURL = URL(fileURLWithPath: "/bin/sh")
        proc.arguments = ["-c", dryRunScript]
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.nullDevice
        try proc.run()
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        precondition(proc.terminationReason == .exit && proc.terminationStatus == 0)
        let outText = String(data: outData, encoding: .utf8) ?? ""
        let parsedFP = outText.split(separator: "=").last?
            .replacingOccurrences(of: ":", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        precondition(parsedFP == expectedFP, "openssl parsed fingerprint mismatch: \(outText)")
        let usedWorkDir = try String(contentsOf: probeFile, encoding: .utf8)
        precondition(usedWorkDir.hasPrefix("/private/tmp/lanvia-cert."))
        precondition(!fm.fileExists(atPath: usedWorkDir), "trap failed to clean up temporary certificate directory")
    }

    static func checkWireGuardImport() {
        let validPriv = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        let validPubA = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
        let validPubB = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
        let validPubC = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ="
        let allZeroKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

        // 1. 标准单 Peer 配置：过滤默认路由（含 0::/0 变形）、合并多行、保留未知字段提醒。
        let first = """
        [Interface]
        PrivateKey = \(validPriv)
        Address = 10.10.0.2/32
        Address = fd00:10::2/128
        DNS = 10.10.0.53, 10.10.0.54
        MTU = 1380
        PostUp = echo ignored

        [Peer]
        PublicKey = \(validPubA)
        Endpoint = vpn-a.example.test:51820
        AllowedIPs = 0.0.0.0/0, 0::/0, 10.10.0.0/16
        AllowedIPs = 172.16.0.0/12
        PersistentKeepalive = 25
        """
        guard let parsedA = try? WireGuardImport.parse(first) else { fatalError("valid single-peer WireGuard config rejected") }
        precondition(parsedA.endpoint == "vpn-a.example.test:51820")
        precondition(parsedA.publicKey == validPubA)
        precondition(parsedA.privateKey == validPriv)
        precondition(parsedA.addresses == ["10.10.0.2", "fd00:10::2"])
        precondition(parsedA.dns == ["10.10.0.53", "10.10.0.54"])
        precondition(parsedA.allowed == ["10.10.0.0/16", "172.16.0.0/12"])
        precondition(parsedA.keepalive == 25)
        precondition(parsedA.filteredDefaultRoute)
        precondition(parsedA.ignoredFields.contains("MTU") && parsedA.ignoredFields.contains("PostUp"))

        // 2. 连续导入第二份仅含默认路由、无私钥、无 DNS、无保活的配置：所有缺省字段必须明确清零/为空，绝不残留上一份数据。
        let second = """
        [Interface]
        Address = 10.20.0.5/24

        [Peer]
        PublicKey = \(validPubB)
        Endpoint = vpn-b.example.test:51820
        AllowedIPs = 0.0.0.0/0, ::/0
        """
        guard let parsedB = try? WireGuardImport.parse(second) else { fatalError("second valid WireGuard config rejected") }
        precondition(parsedB.privateKey.isEmpty)
        precondition(parsedB.dns.isEmpty)
        precondition(parsedB.keepalive == 0)
        precondition(parsedB.allowed.isEmpty && parsedB.filteredDefaultRoute)

        // 3. 明确拒绝多 Peer 配置（避免多个对端的 AllowedIPs 合并到最后一个 Peer）。
        let multiPeer = """
        [Interface]
        Address = 10.10.0.2/32
        [Peer]
        PublicKey = \(validPubA)
        Endpoint = vpn-1.example.test:51820
        AllowedIPs = 10.1.0.0/16
        [Peer]
        PublicKey = \(validPubB)
        Endpoint = vpn-2.example.test:51820
        AllowedIPs = 10.2.0.0/16
        """
        do {
            _ = try WireGuardImport.parse(multiPeer)
            fatalError("multi-peer config must be rejected")
        } catch let err as WireGuardImport.ParseError {
            precondition(err == .multiplePeers)
        } catch {
            fatalError("unexpected error: \(error)")
        }

        // 4. 明确拒绝含 PresharedKey 的配置（不支持时绝不静默忽略）。
        let withPSK = """
        [Interface]
        Address = 10.10.0.2/32
        [Peer]
        PublicKey = \(validPubA)
        PresharedKey = \(validPubC)
        Endpoint = vpn-1.example.test:51820
        AllowedIPs = 10.1.0.0/16
        """
        do {
            _ = try WireGuardImport.parse(withPSK)
            fatalError("PresharedKey config must be rejected")
        } catch let err as WireGuardImport.ParseError {
            precondition(err == .unsupportedPresharedKey)
        } catch {
            fatalError("unexpected error: \(error)")
        }

        // 5. 回归验证 P2-03：严格拒绝非法私钥、全零密钥、非规范 Base64 填充、非法公钥与重复单值字段。
        for badPriv in ["not-a-valid-key", allZeroKey, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQF=", String(repeating: "A", count: 43)] {
            let badConf = """
            [Interface]
            PrivateKey = \(badPriv)
            Address = 10.10.0.2/32
            [Peer]
            PublicKey = \(validPubA)
            Endpoint = vpn-1.example.test:51820
            AllowedIPs = 10.1.0.0/16
            """
            do {
                _ = try WireGuardImport.parse(badConf)
                fatalError("invalid PrivateKey \(badPriv) must be rejected")
            } catch let err as WireGuardImport.ParseError {
                precondition(err == .invalidPrivateKey, "expected invalidPrivateKey, got \(err)")
            } catch {
                fatalError("unexpected error: \(error)")
            }
        }
        for badPub in ["short", allZeroKey, "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgJ="] {
            let badConf = """
            [Interface]
            Address = 10.10.0.2/32
            [Peer]
            PublicKey = \(badPub)
            Endpoint = vpn-1.example.test:51820
            AllowedIPs = 10.1.0.0/16
            """
            do {
                _ = try WireGuardImport.parse(badConf)
                fatalError("invalid PublicKey \(badPub) must be rejected")
            } catch let err as WireGuardImport.ParseError {
                precondition(err == .invalidPublicKey, "expected invalidPublicKey, got \(err)")
            } catch {
                fatalError("unexpected error: \(error)")
            }
        }
        let dupKeyConf = """
        [Interface]
        PrivateKey = \(validPriv)
        PrivateKey = \(validPubC)
        Address = 10.10.0.2/32
        [Peer]
        PublicKey = \(validPubA)
        Endpoint = vpn-1.example.test:51820
        AllowedIPs = 10.1.0.0/16
        """
        do {
            _ = try WireGuardImport.parse(dupKeyConf)
            fatalError("duplicate PrivateKey must be rejected")
        } catch let err as WireGuardImport.ParseError {
            precondition(err == .duplicateField("PrivateKey"))
        } catch {
            fatalError("unexpected error: \(error)")
        }
        precondition(WireGuardImport.isValidKey(validPriv) && !WireGuardImport.isValidKey(allZeroKey))

        // 6. 回归验证 P2-05 & TEST-07：非法 Address/前缀、Endpoint、AllowedIPs、DNS、地址族不匹配及表单原子保持。
        var form = WireGuardFormState()
        _ = try! form.applyImport(first)
        let savedSnapshot = form
        precondition(form.gateway == "vpn-a.example.test:51820" && form.importedPrivateKey == validPriv && form.dns == "10.10.0.53, 10.10.0.54")

        let invalidSamples: [(String, WireGuardImport.ParseError)] = [
            // 非法 Address 前缀 /999 不得被静默截断为 10.0.0.2
            ("""
            [Interface]
            Address = 10.0.0.2/999
            [Peer]
            PublicKey = \(validPubB)
            Endpoint = vpn-bad.example.test:51820
            AllowedIPs = 10.0.0.0/16
            """, .invalidAddress("10.0.0.2/999")),
            // 重复同地址族 Address
            ("""
            [Interface]
            Address = 10.0.0.2/32, 10.0.0.3/32
            [Peer]
            PublicKey = \(validPubB)
            Endpoint = vpn-bad.example.test:51820
            AllowedIPs = 10.0.0.0/16
            """, .duplicateAddressFamily),
            // 缺少合法端口的 Endpoint
            ("""
            [Interface]
            Address = 10.0.0.2/32
            [Peer]
            PublicKey = \(validPubB)
            Endpoint = no-port
            AllowedIPs = 10.0.0.0/16
            """, .invalidEndpoint),
            // 越界端口 Endpoint
            ("""
            [Interface]
            Address = 10.0.0.2/32
            [Peer]
            PublicKey = \(validPubB)
            Endpoint = vpn-bad.example.test:70000
            AllowedIPs = 10.0.0.0/16
            """, .invalidEndpoint),
            // 非法 AllowedIPs
            ("""
            [Interface]
            Address = 10.0.0.2/32
            [Peer]
            PublicKey = \(validPubB)
            Endpoint = vpn-bad.example.test:51820
            AllowedIPs = broken
            """, .invalidAllowedIP("broken")),
            // 主机位非零的非规范 CIDR
            ("""
            [Interface]
            Address = 10.0.0.2/32
            [Peer]
            PublicKey = \(validPubB)
            Endpoint = vpn-bad.example.test:51820
            AllowedIPs = 10.0.0.5/24
            """, .invalidAllowedIP("10.0.0.5/24")),
            // 地址族不匹配（仅 IPv4 Address 配 IPv6 AllowedIPs）
            ("""
            [Interface]
            Address = 10.0.0.2/32
            [Peer]
            PublicKey = \(validPubB)
            Endpoint = vpn-bad.example.test:51820
            AllowedIPs = fd00:10::/64
            """, .addressFamilyMismatch("fd00:10::/64")),
            // 非法 DNS 域名
            ("""
            [Interface]
            Address = 10.0.0.2/32
            DNS = invalid-dns
            [Peer]
            PublicKey = \(validPubB)
            Endpoint = vpn-bad.example.test:51820
            AllowedIPs = 10.0.0.0/16
            """, .invalidDNS("invalid-dns")),
            // DNS 超出 AllowedIPs 范围
            ("""
            [Interface]
            Address = 10.0.0.2/32
            DNS = 192.168.1.53
            [Peer]
            PublicKey = \(validPubB)
            Endpoint = vpn-bad.example.test:51820
            AllowedIPs = 10.0.0.0/16
            """, .dnsOutsideAllowed("192.168.1.53")),
        ]
        for (badText, expectedErr) in invalidSamples {
            do {
                try form.applyImport(badText)
                fatalError("invalid WireGuard config unexpectedly succeeded; expected \(expectedErr)")
            } catch let err as WireGuardImport.ParseError {
                precondition(err == expectedErr, "expected \(expectedErr), got \(err)")
            } catch {
                fatalError("unexpected error: \(error)")
            }
            // 关键断言：非法导入绝不得污染或清空原有有效编辑表单及已解析私钥！
            precondition(form == savedSnapshot, "invalid WireGuard import corrupted existing form state")
        }

        // 合法带方括号 IPv6 Endpoint 配置验证，以及连续导入无私钥配置 B 时彻底清空 A 的私钥、DNS 与保活间隔。
        let ipv6Endpoint = """
        [Interface]
        Address = fd00:20::2/128
        DNS = fd00:20::53
        [Peer]
        PublicKey = \(validPubC)
        Endpoint = [2001:db8::1]:51820
        AllowedIPs = fd00:20::/64
        """
        _ = try! form.applyImport(ipv6Endpoint)
        precondition(form.gateway == "[2001:db8::1]:51820" && form.importedPrivateKey.isEmpty && !form.saveImportedKey,
                     "second WireGuard import leaked previous private key")
        _ = try! form.applyImport(second)
        precondition(form.gateway == "vpn-b.example.test:51820" && form.importedPrivateKey.isEmpty && form.dns.isEmpty && form.keepalive == "0" && form.allowed.isEmpty,
                     "consecutive WireGuard import leaked stale private key, DNS, keepalive or allowed IPs")
    }
}
