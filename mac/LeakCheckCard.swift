import SwiftUI

/// 总览页「出口与防泄漏体检」卡片：
/// - 严守零后台静默外联原则：未触发前仅基于当前策略展示本地零外联预判；
/// - 用户点击「开始检测」后经 Go 内核并发实测真实出口 IP、DNS 出口反射、IPv6 与 RFC 5389 STUN (WebRTC UDP)；
/// - 默认紧凑展示四项核心状态，点击任意格可展开查看实测明细与可操作建议。
struct LeakCheckCard: View {
    var compact = false
    @EnvironmentObject var core: Core
    @EnvironmentObject var nav: Navigation
    @ViewState private var expandedKey = ""

    private struct MetricTile: Identifiable {
        let id: String
        let title: String
        let icon: String
        let badge: String
        let value: String
        let subtitle: String
        let detail: String
        let color: Color
        let suggestTUN: Bool
    }

    var body: some View {
        let report = core.leakCheck
        let hasReport = !report.isEmpty
        let stale = core.leakCheckStale
        let tiles = buildTiles(report: report, hasReport: hasReport)
        let overallColor = headerAccent(tiles: tiles, hasReport: hasReport, stale: stale)
        let exitIPObj = report.object("exitIP")
        let displayedIP = exitIPObj.string("proxyIP").isEmpty ? exitIPObj.string("directIP") : exitIPObj.string("proxyIP")

        VStack(alignment: .leading, spacing: compact ? 8 : 10) {
            // 卡片头部：图标 + 标题 + 副状态 + 隐私隐藏/复制 + 一键检测按钮
            HStack(spacing: 10) {
                IconBadge(
                    symbol: "checkmark.shield",
                    color: overallColor,
                    size: compact ? 26 : 28,
                    iconSize: compact ? 12 : 13,
                    cornerRadius: 8,
                    active: hasReport && !stale
                )
                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 7) {
                        Text("出口与防泄漏检测")
                            .font(TypeScale.emphasis.font)
                            .foregroundStyle(Ink.primary)
                            .lineLimit(1)
                        if stale {
                            Text("配置已变更")
                                .font(TypeScale.badge.font)
                                .foregroundStyle(Ink.amber)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(Ink.amber.opacity(0.12), in: Capsule())
                        }
                    }
                    Text(headerSubtitle(report: report, hasReport: hasReport, stale: stale))
                        .font(TypeScale.caption.font)
                        .foregroundStyle(Ink.soft)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                Spacer(minLength: 8)
                if !displayedIP.isEmpty {
                    IconButton(core.hideLeakIP ? "eye" : "eye.slash", core.hideLeakIP ? "显示完整 IP" : "隐藏完整 IP") {
                        core.hideLeakIP.toggle()
                    }
                    IconButton("doc.on.doc", "复制实测出口 IP") {
                        core.copyLeakExitIP()
                    }
                }
                if core.leakChecking {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("检测中…").font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                    }
                    .padding(.horizontal, 8)
                } else {
                    Button(hasReport ? "重新检测" : "开始检测") {
                        core.runLeakCheck()
                    }
                    .buttonStyle(ActionButtonStyle())
                    .disabled(!core.ready || core.recovery)
                    .help("按需实测当前节点的公网出口 IP、DNS、IPv6 与 WebRTC STUN 状态（平时零后台请求）")
                }
            }

            // 四项核心指标网格：标准宽度 4 列横排，紧凑窗口自动 2×2 不挤字
            let cols = compact
                ? [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)]
                : [GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8),
                   GridItem(.flexible(), spacing: 8), GridItem(.flexible(), spacing: 8)]
            LazyVGrid(columns: cols, spacing: 8) {
                ForEach(tiles) { tile in
                    tileView(tile, selected: expandedKey == tile.id)
                }
            }

            // 点选任意格后展开单行清晰解释与可操作建议（如引导开启 TUN）
            if let active = tiles.first(where: { $0.id == expandedKey }) {
                HStack(alignment: .center, spacing: 10) {
                    Image(systemName: "info.circle")
                        .font(.system(size: 12))
                        .foregroundStyle(active.color)
                    Text(active.detail)
                        .font(TypeScale.caption.font)
                        .foregroundStyle(Ink.primary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 6)
                    if active.suggestTUN && !core.tun && core.canToggleNetwork {
                        Button("开启 TUN…") {
                            if core.serviceState == "absent" || core.serviceOutdated {
                                nav.edit(.tunSetup)
                            } else {
                                core.toggleTunnel(true, navigation: nav)
                            }
                        }
                        .buttonStyle(ActionButtonStyle())
                    }
                    Button {
                        expandedKey = ""
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 10, weight: .medium))
                            .foregroundStyle(Ink.soft)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("收起说明")
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(active.color.opacity(0.07), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(active.color.opacity(0.22), lineWidth: 0.75))
            }
        }
        .cardSurface(fill: Ink.page, border: Ink.stroke, cornerRadius: 12, padding: compact ? 12 : 14, elevated: true)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("leak-check-card")
    }

    private func tileView(_ tile: MetricTile, selected: Bool) -> some View {
        Button {
            withAnimation(.easeInOut(duration: 0.14)) {
                expandedKey = selected ? "" : tile.id
            }
        } label: {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 5) {
                    Image(systemName: tile.icon)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(tile.color)
                        .frame(width: 13)
                    Text(tile.title)
                        .font(TypeScale.caption.font)
                        .foregroundStyle(Ink.soft)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    Text(tile.badge)
                        .font(TypeScale.badge.font)
                        .foregroundStyle(tile.color)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(tile.color.opacity(0.11), in: Capsule())
                        .lineLimit(1)
                }
                Text(tile.value)
                    .font(TypeScale.name.font)
                    .foregroundStyle(Ink.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(tile.subtitle)
                    .font(TypeScale.caption.font)
                    .foregroundStyle(Ink.soft)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(selected ? tile.color.opacity(0.08) : Ink.subtle, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(selected ? tile.color.opacity(0.36) : Ink.stroke.opacity(0.75), lineWidth: selected ? 1 : 0.75)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(tile.detail)
    }

    private func headerSubtitle(report: Fields, hasReport: Bool, stale: Bool) -> String {
        if core.leakChecking {
            return "正在经当前策略实测出口 IP、DNS 反射、IPv6 与 WebRTC STUN…"
        }
        if hasReport {
            let node = report.string("nodeName")
            let ms = report.number("elapsedMs")
            let target = report.bool("directOnly") ? "本机直连" : (node.isEmpty ? "当前节点" : "节点「\(RegionFlag.cleanTitle(node))」")
            let suffix = stale ? " · 切换配置后请重新检测" : " · 耗时 \(ms) ms · 点击指标查看明细"
            return "\(target)\(suffix)"
        }
        let targetNode = currentTargetNodeName()
        if core.mode == "direct" || targetNode.isEmpty {
            return "零后台外联 · 点击「开始检测」实测当前出口 IP、DNS、IPv6 与 WebRTC"
        }
        return "零后台外联 · 点击「开始检测」实测「\(RegionFlag.cleanTitle(targetNode))」出口与防泄漏状态"
    }

    private func headerAccent(tiles: [MetricTile], hasReport: Bool, stale: Bool) -> Color {
        if stale { return Ink.amber }
        if !hasReport { return core.tun ? Ink.teal : (core.systemProxy ? Ink.blue : Ink.soft) }
        if tiles.contains(where: { $0.color == Ink.bad }) { return Ink.bad }
        if tiles.contains(where: { $0.color == Ink.amber }) { return Ink.amber }
        return Ink.teal
    }

    private func buildTiles(report: Fields, hasReport: Bool) -> [MetricTile] {
        if hasReport {
            return [
                liveExitTile(report.object("exitIP"), report: report),
                liveDNSTile(report.object("dns")),
                liveIPv6Tile(report.object("ipv6")),
                liveWebRTCTile(report.object("webrtc"))
            ]
        }
        return [
            previewExitTile(),
            previewDNSTile(),
            previewIPv6Tile(),
            previewWebRTCTile()
        ]
    }

    // MARK: - 零外联本地策略预估态（打开主界面不发起任何外网请求）

    private func previewExitTile() -> MetricTile {
        let node = currentTargetNodeName()
        let direct = core.mode == "direct" || node.isEmpty
        let value = direct ? "未选代理节点" : decoratedNodeLabel(node)
        let sub = core.networkActive ? "点击开始检测获取出口 IP" : "尚未接管 · 可先测节点出口"
        return MetricTile(
            id: "ip",
            title: "出口 IP",
            icon: AppSymbol.international,
            badge: "待检测",
            value: value,
            subtitle: sub,
            detail: "遵循零后台外联原则，Lanvia 不会自动查询第三方 IP 服务。点击「开始检测」后经当前节点向 Cloudflare 边缘诊断接口实测公网出口 IP 与归属地区。",
            color: Ink.soft,
            suggestTUN: false
        )
    }

    private func previewDNSTile() -> MetricTile {
        if core.mode == "direct" || currentTargetNodeName().isEmpty {
            return MetricTile(
                id: "dns", title: "DNS", icon: "server.rack", badge: "本地解析",
                value: "物理网络 DNS", subtitle: "当前未启用代理分流",
                detail: "当前处于直连模式或未配置代理节点，所有域名由系统当前物理网络 DNS 解析。",
                color: Ink.soft, suggestTUN: false
            )
        }
        if core.tun {
            return MetricTile(
                id: "dns", title: "DNS", icon: "server.rack", badge: "策略已隔离",
                value: "TUN Fake-IP", subtitle: "公网域名经节点隔离",
                detail: "TUN 已开启并通过 Fake-IP 隔离公网 DNS，物理网卡 DNS 仅用于局域网与国内直连。点击「开始检测」可实测出口 DNS 反射验证。",
                color: Ink.teal, suggestTUN: false
            )
        }
        if core.systemProxy {
            return MetricTile(
                id: "dns", title: "DNS", icon: "server.rack", badge: "仅代理应用",
                value: "节点远端解析", subtitle: "未走代理应用仍用本地 DNS",
                detail: "系统代理下，支持代理的应用会将域名交由节点解析；但绕过系统代理的应用或浏览器内置 DoH 仍可能访问本地 DNS。开启 TUN 可实现全局 DNS 防泄漏。",
                color: Ink.blue, suggestTUN: true
            )
        }
        return MetricTile(
            id: "dns", title: "DNS", icon: "server.rack", badge: "未接管",
            value: "开启接管后生效", subtitle: "推荐使用 TUN 防泄漏",
            detail: "当前尚未开启系统代理或 TUN 接管，本机域名仍走系统默认 DNS。点击「开始检测」可先验证选中节点的出口 DNS 隧道连通性。",
            color: Ink.soft, suggestTUN: true
        )
    }

    private func previewIPv6Tile() -> MetricTile {
        let enabled = core.preferences.bool("proxyIPv6")
        if enabled {
            return MetricTile(
                id: "ipv6", title: "IPv6", icon: "network", badge: "已开双栈",
                value: "允许代理 IPv6", subtitle: "按设置启用双栈出口",
                detail: "你已在设置中手动启用「代理启用 IPv6」。点击「开始检测」可实测节点 IPv6 出口地址。",
                color: Ink.blue, suggestTUN: false
            )
        }
        return MetricTile(
            id: "ipv6", title: "IPv6", icon: "network", badge: core.tun ? "已锁定 IPv4" : "策略锁定",
            value: "代理固定 IPv4", subtitle: "防双栈出口漂移与泄漏",
            detail: "Lanvia 默认锁定经代理节点的 IPv4 出口，防止机场 IPv6 随机池造成出口 IP 漂移或泄漏。点击「开始检测」可同时检查本机是否存在直连公网 IPv6。",
            color: core.tun ? Ink.teal : Ink.soft, suggestTUN: core.systemProxy && !core.tun
        )
    }

    private func previewWebRTCTile() -> MetricTile {
        let nodeID = core.leakCheckCurrentNodeID
        let nodeUDP = core.index.entries[nodeID]?.bool("udp") ?? false
        if core.mode == "direct" || nodeID.isEmpty {
            return MetricTile(
                id: "webrtc", title: "WebRTC", icon: "antenna.radiowaves.left.and.right", badge: "直连",
                value: "未走代理", subtitle: "UDP 走当前物理网络",
                detail: "当前未走代理节点。点击「开始检测」可探测本机物理网络对公网 STUN 服务器的直连可达性。",
                color: Ink.soft, suggestTUN: false
            )
        }
        if core.tun {
            return MetricTile(
                id: "webrtc", title: "WebRTC", icon: "antenna.radiowaves.left.and.right", badge: "TUN 接管",
                value: nodeUDP ? "UDP 经节点转发" : "UDP 阻断不回退",
                subtitle: "公网 STUN 已由系统层防护",
                detail: "TUN 已接管系统层 UDP；即使节点不支持 UDP，Lanvia 也严禁静默滑落直连，不会暴露本机公网 IP。点击「开始检测」可实测 RFC 5389 STUN 反射 IP。",
                color: Ink.teal, suggestTUN: false
            )
        }
        if core.systemProxy {
            return MetricTile(
                id: "webrtc", title: "WebRTC", icon: "antenna.radiowaves.left.and.right", badge: "建议开 TUN",
                value: "系统代理不管 UDP", subtitle: "浏览器 WebRTC 可能绕过",
                detail: "HTTP/SOCKS 系统代理无法拦截浏览器的 WebRTC UDP STUN 探测，可能暴露真实公网 IP。建议开启 TUN 接管或在浏览器中限制 WebRTC。",
                color: Ink.amber, suggestTUN: true
            )
        }
        return MetricTile(
            id: "webrtc", title: "WebRTC", icon: "antenna.radiowaves.left.and.right", badge: "待检测",
            value: nodeUDP ? "节点声明支持 UDP" : "节点未开启 UDP",
            subtitle: "开启 TUN 可防公网泄漏",
            detail: "点击「开始检测」可经选中节点实测 RFC 5389 STUN UDP 转发能力，并检测本机直连 STUN 是否存在绕过风险。",
            color: Ink.soft, suggestTUN: true
        )
    }

    // MARK: - 实测结果渲染态

    private func liveExitTile(_ obj: Fields, report: Fields) -> MetricTile {
        let status = obj.string("status")
        let proxyIP = obj.string("proxyIP")
        let directIP = obj.string("directIP")
        let proxyLoc = obj.string("proxyLoc")
        let directLoc = obj.string("directLoc")
        let latency = obj.number("latencyMs")
        let ip = proxyIP.isEmpty ? directIP : proxyIP
        let loc = proxyIP.isEmpty ? directLoc : proxyLoc
        let shownIP = ip.isEmpty ? "不可达" : formatIP(ip)
        let locLabel = regionText(loc)
        let sub: String
        if !locLabel.isEmpty && latency > 0 && !proxyIP.isEmpty {
            sub = "\(locLabel) · \(latency) ms"
        } else if !locLabel.isEmpty {
            sub = locLabel
        } else {
            sub = obj.string("summary")
        }
        var detail = obj.string("summary")
        if !proxyIP.isEmpty {
            detail += " 代理出口：\(formatIP(proxyIP))\(locLabel.isEmpty ? "" : "（\(locLabel)）")"
        }
        if !directIP.isEmpty {
            let dLoc = regionText(directLoc)
            detail += "；本机直连：\(formatIP(directIP))\(dLoc.isEmpty ? "" : "（\(dLoc)）")"
        }
        return MetricTile(
            id: "ip",
            title: "出口 IP",
            icon: AppSymbol.international,
            badge: obj.string("label").isEmpty ? "已检测" : obj.string("label"),
            value: shownIP,
            subtitle: sub,
            detail: detail,
            color: statusColor(status),
            suggestTUN: status == "ready"
        )
    }

    private func liveDNSTile(_ obj: Fields) -> MetricTile {
        let status = obj.string("status")
        let proxyDNS = obj.string("proxyDNS")
        let directDNS = obj.string("directDNS")
        let method = obj.string("method")
        let mLabel = method == "doh" ? "经代理 DoH" : (method == "tcp" ? "经代理 TCP 53" : "节点隧道解析")
        let value = proxyDNS.isEmpty
            ? (status == "direct" ? (directDNS.isEmpty ? "物理网络 DNS" : formatIP(directDNS)) : mLabel)
            : formatIP(proxyDNS)
        let sub = proxyDNS.isEmpty ? obj.string("summary") : "\(mLabel) · 无本地回退"
        var detail = obj.string("summary")
        if !proxyDNS.isEmpty { detail += " 代理出口 DNS：\(formatIP(proxyDNS))（\(mLabel)）" }
        if !directDNS.isEmpty { detail += "；本地物理 DNS 出口：\(formatIP(directDNS))" }
        return MetricTile(
            id: "dns",
            title: "DNS",
            icon: "server.rack",
            badge: obj.string("label").isEmpty ? "已检测" : obj.string("label"),
            value: value,
            subtitle: sub,
            detail: detail,
            color: statusColor(status),
            suggestTUN: status == "partial" || status == "ready"
        )
    }

    private func liveIPv6Tile(_ obj: Fields) -> MetricTile {
        let status = obj.string("status")
        let proxyV6 = obj.string("proxyIPv6")
        let directV6 = obj.string("directIPv6")
        let value: String
        if !proxyV6.isEmpty {
            value = formatIP(proxyV6)
        } else if status == "warning" && !directV6.isEmpty {
            value = formatIP(directV6)
        } else if obj.bool("enabled") {
            value = "节点仅 IPv4"
        } else {
            value = "锁定 IPv4 出口"
        }
        var detail = obj.string("summary")
        if !proxyV6.isEmpty { detail += " 代理 IPv6：\(formatIP(proxyV6))" }
        if !directV6.isEmpty { detail += " 本机直连 IPv6：\(formatIP(directV6))" }
        return MetricTile(
            id: "ipv6",
            title: "IPv6",
            icon: "network",
            badge: obj.string("label").isEmpty ? "已检测" : obj.string("label"),
            value: value,
            subtitle: obj.string("summary"),
            detail: detail,
            color: statusColor(status),
            suggestTUN: status == "warning"
        )
    }

    private func liveWebRTCTile(_ obj: Fields) -> MetricTile {
        let status = obj.string("status")
        let proxyStun = obj.string("proxyStunIP")
        let directStun = obj.string("directStunIP")
        let value: String
        if !proxyStun.isEmpty {
            value = "UDP · \(formatIP(proxyStun))"
        } else if status == "warning" && !directStun.isEmpty {
            value = "直连可暴露 \(formatIP(directStun))"
        } else if status == "safe" {
            value = "UDP 已阻断不回退"
        } else if status == "direct" {
            value = directStun.isEmpty ? "直连网络" : formatIP(directStun)
        } else {
            value = obj.bool("nodeUDP") ? "STUN 未响应" : "节点未开 UDP"
        }
        var detail = obj.string("summary")
        if !proxyStun.isEmpty { detail += " 代理 STUN 反射：\(formatIP(proxyStun))" }
        if !directStun.isEmpty { detail += "；物理网卡直连 STUN：\(formatIP(directStun))" }
        return MetricTile(
            id: "webrtc",
            title: "WebRTC",
            icon: "antenna.radiowaves.left.and.right",
            badge: obj.string("label").isEmpty ? "已检测" : obj.string("label"),
            value: value,
            subtitle: obj.string("summary"),
            detail: detail,
            color: statusColor(status),
            suggestTUN: status == "warning" || status == "partial" || status == "ready"
        )
    }

    // MARK: - 格式化辅助

    private func statusColor(_ status: String) -> Color {
        switch status {
        case "safe": return Ink.teal
        case "enabled", "ready": return Ink.blue
        case "partial", "warning": return Ink.amber
        case "leak", "error": return Ink.bad
        default: return Ink.soft
        }
    }

    private func formatIP(_ raw: String) -> String {
        guard core.hideLeakIP else { return raw }
        return LeakCheckFormatter.maskIP(raw)
    }

    private func regionText(_ code: String) -> String {
        LeakCheckFormatter.regionLabel(code)
    }

    private func currentTargetNodeName() -> String {
        let id = core.leakCheckCurrentNodeID
        guard !id.isEmpty else { return "" }
        return core.name(id)
    }

    private func decoratedNodeLabel(_ raw: String) -> String {
        let entry = core.index.entries[core.leakCheckCurrentNodeID] ?? [:]
        if let flag = RegionFlag.flag(region: entry.string("region"), name: raw) {
            return "\(flag) \(RegionFlag.cleanTitle(raw))"
        }
        return RegionFlag.cleanTitle(raw)
    }
}

enum LeakCheckFormatter {
    /// 隐私遮蔽 IPv4 与 IPv6 地址（保留首尾段便于核对归属，遮盖中段防止录屏或截图泄密）。
    static func maskIP(_ raw: String) -> String {
        let ip = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ip.isEmpty else { return "" }
        if ip.contains(":") {
            let parts = ip.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count >= 3 else { return "••••" }
            let head = parts.prefix(2).joined(separator: ":")
            let tail = parts.last.map(String.init) ?? ""
            return tail.isEmpty ? "\(head):••••" : "\(head):••••:\(tail)"
        }
        let octets = ip.split(separator: ".")
        guard octets.count == 4 else { return "••••" }
        return "\(octets[0]).\(octets[1]).•••.\(octets[3])"
    }

    /// 将两位 ISO 国家/地区码映射为「国旗 + 中文地区名」。
    static func regionLabel(_ isoCode: String) -> String {
        let code = isoCode.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard code.count == 2 else { return "" }
        let flag = RegionFlag.flag(region: code, name: "") ?? ""
        let localized = Locale(identifier: "zh_Hans").localizedString(forRegionCode: code) ?? code
        return flag.isEmpty ? localized : "\(flag) \(localized)"
    }
}

@MainActor extension Core {
    /// 与内核 runLeakCheck 一致，计算当前「国外网站」路由命中的首选代理节点 ID。
    var leakCheckCurrentNodeID: String {
        guard mode != "direct" else { return "" }
        guard let intl = state.rows("projections").first(where: { $0.string("example") == "international" }) else {
            return ""
        }
        for id in intl.strings("candidates") {
            if index.entries[id] != nil && groupID(id).isEmpty {
                return id
            }
        }
        return ""
    }

    /// 检测快照生成后若用户切换了节点、模式、接管开关或 IPv6 策略，自动派生过期标志，无需手写清理。
    var leakCheckStale: Bool {
        guard !leakCheck.isEmpty else { return false }
        return leakCheck.string("mode") != mode ||
            leakCheck.string("nodeID") != leakCheckCurrentNodeID ||
            leakCheck.bool("tun") != tun ||
            leakCheck.bool("systemProxy") != systemProxy ||
            leakCheck.bool("proxyIPv6") != preferences.bool("proxyIPv6")
    }

    func runLeakCheck() {
        guard ready, !recovery, !leakChecking else { return }
        leakChecking = true
        send("leakCheck") { [weak self] r in
            guard let self else { return }
            self.leakChecking = false
            if let code = r["error"] as? String {
                if code != "busy" { self.issue = Message.text(code) }
                return
            }
            let data = r.object("data")
            if !data.isEmpty {
                self.leakCheck = data
            }
        }
    }

    func copyLeakExitIP(using writer: ClipboardWriter = SystemClipboard()) {
        let exit = leakCheck.object("exitIP")
        let ip = exit.string("proxyIP").isEmpty ? exit.string("directIP") : exit.string("proxyIP")
        guard !ip.isEmpty else { return }
        if writer.write(ip) {
            notice = "已复制实测出口 IP：\(hideLeakIP ? LeakCheckFormatter.maskIP(ip) : ip)"
        } else {
            issue = "写入剪贴板失败，请重试。"
        }
    }
}
