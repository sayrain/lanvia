import SwiftUI

/// 总览始终显示四项检测。只有用户发起时才按示例的首选出口探测。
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
        var compactMeta: String = ""
    }

    var body: some View {
        let report = core.leakCheck
        let hasReport = !report.isEmpty
        let stale = core.leakCheckStale
        let tiles = buildTiles(report: report, hasReport: hasReport)
        let overallColor = headerAccent(tiles: tiles, hasReport: hasReport, stale: stale)
        let copyable = core.leakCopyableExitIP

        VStack(alignment: .leading, spacing: compact ? 5 : 8) {
            // 卡片头部：图标 + 标题 + 直连对照透明说明 + 隐私隐藏/复制 + 按需检测按钮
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
                if hasReport && core.leakHasVisibleIP {
                    IconButton(core.hideLeakIP ? "eye" : "eye.slash", core.hideLeakIP ? "显示完整 IP" : "隐藏完整 IP") {
                        core.hideLeakIP.toggle()
                    }
                }
                if let copyable {
                    IconButton("doc.on.doc", copyable.isDirect ? "复制直连出口 IP" : "复制实测代理出口 IP") {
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
                    .help("按「国外网站」首选出口检测。代理节点会与本机直连对照，直连时只测本机。企业 VPN、规则阻断或无出口时不发送探测。")
                }
            }

            // The four summaries fit the minimum window. A shorter window
            // keeps one row and exposes the extra context on hover or click.
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: 4)) {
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
        .cardSurface(fill: Ink.page, border: Ink.stroke, cornerRadius: 12, padding: compact ? 8 : 11, elevated: true)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("leak-check-card")
    }

    private func tileView(_ tile: MetricTile, selected: Bool) -> some View {
        Button {
            withAnimation(.easeInOut(duration: 0.14)) {
                expandedKey = selected ? "" : tile.id
            }
        } label: {
            VStack(alignment: .leading, spacing: compact ? 2 : 4) {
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
                HStack(alignment: .firstTextBaseline, spacing: 5) {
                    Text(tile.value)
                        .font(TypeScale.name.font)
                        .foregroundStyle(Ink.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if compact && !tile.compactMeta.isEmpty {
                        Text(tile.compactMeta)
                            .font(TypeScale.caption.font)
                            .foregroundStyle(Ink.soft)
                            .lineLimit(1)
                            .layoutPriority(1)
                    }
                }
                if !compact {
                    Text(tile.subtitle)
                        .font(TypeScale.caption.font)
                        .foregroundStyle(Ink.soft)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, compact ? 7 : 10)
            .padding(.vertical, compact ? 5 : 8)
            .background(selected ? tile.color.opacity(0.08) : Ink.subtle, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(selected ? tile.color.opacity(0.36) : Ink.stroke.opacity(0.75), lineWidth: selected ? 1 : 0.75)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(compact ? tile.subtitle + "\n" + tile.detail : tile.detail)
        .accessibilityHint(compact ? tile.subtitle : "")
    }

    private func headerSubtitle(report: Fields, hasReport: Bool, stale: Bool) -> String {
        if core.leakChecking {
            return "正在检测首选出口…"
        }
        if hasReport {
            let route = report.string("routeOutcome")
            let node = report.string("nodeName")
            let ms = report.number("elapsedMs")
            let target: String
            switch route {
            case "direct": target = "首选本机直连"
            case "reject": target = "规则阻断 · 未发送探测"
            case "vpn": target = "首选企业 VPN · 未发送探测"
            case "unavailable": target = "当前无可用出口"
            default: target = node.isEmpty ? "首选代理节点" : "首选节点「\(RegionFlag.cleanTitle(node))」"
            }
            let suffix = stale ? " · 配置已变化，请重新检测" : " · 耗时 \(ms) ms · 点击指标查看明细"
            return "\(target)\(suffix)"
        }
        switch core.leakCheckCurrentRoute {
        case .direct:
            return "测试目标首选直连 · 点击检测仅探测本机网络"
        case .reject:
            return "测试目标被规则阻断 · 不发送探测"
        case .vpn:
            return "测试目标首选企业 VPN · 不发送探测"
        case .unavailable:
            return "无可用出口 · 请检查订阅与出口设置"
        case .proxy(let id):
            let name = RegionFlag.cleanTitle(core.name(id))
            return "点击检测会将首选节点「\(name)」与本机直连对照"
        }
    }

    private func headerAccent(tiles: [MetricTile], hasReport: Bool, stale: Bool) -> Color {
        if stale { return Ink.amber }
        if !hasReport { return core.tun ? Ink.blue : Ink.soft }
        if tiles.contains(where: { $0.color == Ink.bad }) { return Ink.bad }
        if tiles.contains(where: { $0.color == Ink.amber }) { return Ink.amber }
        if tiles.contains(where: { $0.color == Ink.soft }) { return Ink.soft }
        if tiles.contains(where: { $0.color == Ink.teal }) { return Ink.teal }
        return Ink.blue
    }

    private func buildTiles(report: Fields, hasReport: Bool) -> [MetricTile] {
        if hasReport {
            let vpn = report.string("routeOutcome") == "vpn"
            return [
                liveExitTile(report.object("exitIP"), report: report),
                vpn ? vpnMetric("dns", "DNS", "server.rack") : liveDNSTile(report.object("dns")),
                vpn ? vpnMetric("ipv6", "IPv6", "network") : liveIPv6Tile(report.object("ipv6")),
                vpn ? vpnMetric("webrtc", "WebRTC", "antenna.radiowaves.left.and.right") : liveWebRTCTile(report.object("webrtc"))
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
        switch core.leakCheckCurrentRoute {
        case .direct:
            return MetricTile(
                id: "ip", title: "出口 IP", icon: AppSymbol.international, badge: "策略直连",
                value: "本机直连", subtitle: "测试目标首选直连",
                detail: "当前策略首位为直连（DIRECT）。点击「开始检测」将通过本机物理网络向公共诊断服务探测直连出口 IP。",
                color: Ink.soft, suggestTUN: false
            )
        case .reject:
            return MetricTile(
                id: "ip", title: "出口 IP", icon: AppSymbol.international, badge: "规则阻断",
                value: "已阻断（REJECT）", subtitle: "测试目标不会经代理发出",
                detail: "当前策略首选项为 REJECT，正常转发会直接拒绝该目标连接，检测不会跳过 REJECT 测试后续节点。",
                color: Ink.amber, suggestTUN: false
            )
        case .vpn:
            return MetricTile(
                id: "ip", title: "出口 IP", icon: AppSymbol.vpn, badge: "企业 VPN",
                value: "走企业 VPN", subtitle: "由企业隧道承接",
                detail: "当前测试目标命中企业 VPN 隧道策略，不经订阅代理节点。",
                color: Ink.indigo, suggestTUN: false
            )
        case .unavailable:
            return MetricTile(
                id: "ip", title: "出口 IP", icon: AppSymbol.international, badge: "无可用出口",
                value: "出口不可用", subtitle: "请检查订阅与全局出口",
                detail: "当前模式或策略组下没有可用代理出口，实际转发将返回不可用。",
                color: Ink.amber, suggestTUN: false
            )
        case .proxy(let id):
            let name = core.name(id)
            return MetricTile(
                id: "ip", title: "出口 IP", icon: AppSymbol.international, badge: "待检测",
                value: decoratedNodeLabel(id: id, raw: name),
                subtitle: core.networkActive ? "点击检测对比节点与直连 IP" : "尚未接管 · 可先测节点出口",
                detail: "遵循零后台外联原则。点击「开始检测」后，将同时经所选代理节点与本机物理网络直连对照，核验出口 IP 与归属地区（直连对照会让诊断服务看到本机物理出口 IP）。",
                color: Ink.soft, suggestTUN: false
            )
        }
    }

    private func vpnMetric(_ id: String, _ title: String, _ icon: String) -> MetricTile {
        MetricTile(
            id: id, title: title, icon: icon, badge: "企业 VPN",
            value: "未探测", subtitle: "测试目标首选企业 VPN",
            detail: "当前测试目标首选企业 VPN，未向公共诊断服务发送探测。",
            color: Ink.indigo, suggestTUN: false
        )
    }

    private func previewDNSTile() -> MetricTile {
        switch core.leakCheckCurrentRoute {
        case .direct:
            return MetricTile(
                id: "dns", title: "DNS", icon: "server.rack", badge: "本地解析",
                value: "物理网络 DNS", subtitle: "测试目标首选直连",
                detail: "本次只探测本机网络使用的 DNS。",
                color: Ink.soft, suggestTUN: false
            )
        case .reject:
            return MetricTile(
                id: "dns", title: "DNS", icon: "server.rack", badge: "规则阻断",
                value: "连接将被阻断", subtitle: "命中 REJECT 规则",
                detail: "当前策略首选项为 REJECT，测试目标连接将被阻断。",
                color: Ink.amber, suggestTUN: false
            )
        case .vpn:
            return vpnMetric("dns", "DNS", "server.rack")
        case .unavailable:
            return MetricTile(
                id: "dns", title: "DNS", icon: "server.rack", badge: "未验证",
                value: "无可用出口", subtitle: "请先选择有效出口",
                detail: "当前策略下无可用代理出口。",
                color: Ink.soft, suggestTUN: false
            )
        case .proxy:
            if core.tun {
                return MetricTile(
                    id: "dns", title: "DNS", icon: "server.rack", badge: "已配置",
                    value: "TUN Fake-IP", subtitle: "点击检测实测出口 DNS",
                    detail: "已配置 TUN Fake-IP 隔离公网 DNS（仅配置状态，尚未实测）。点击「开始检测」将同时经节点隧道与本地物理 DNS 发起反射对照。",
                    color: Ink.blue, suggestTUN: false
                )
            }
            if core.systemProxy {
                return MetricTile(
                    id: "dns", title: "DNS", icon: "server.rack", badge: "仅代理应用",
                    value: "节点远端解析", subtitle: "未走代理应用仍用本地 DNS",
                    detail: "系统代理下，支持代理的应用交由节点解析；绕过系统代理的程序或浏览器自带 DoH 仍可能访问本地 DNS。开启 TUN 可在系统层隔离公网 DNS。",
                    color: Ink.amber, suggestTUN: true
                )
            }
            return MetricTile(
                id: "dns", title: "DNS", icon: "server.rack", badge: "未接管",
                value: "开启接管后生效", subtitle: "推荐使用 TUN 防泄漏",
                detail: "当前尚未开启系统代理或 TUN 接管，本机域名仍走系统默认 DNS。点击「开始检测」可先验证选中节点的出口 DNS 隧道连通性。",
                color: Ink.soft, suggestTUN: true
            )
        }
    }

    private func previewIPv6Tile() -> MetricTile {
        switch core.leakCheckCurrentRoute {
        case .direct:
            return MetricTile(
                id: "ipv6", title: "IPv6", icon: "network", badge: "直连",
                value: "本机 IPv6", subtitle: "点击检测直连可达性",
                detail: "仅测试本机能否直接访问公网 IPv6 测试端点。",
                color: Ink.soft, suggestTUN: false
            )
        case .vpn:
            return vpnMetric("ipv6", "IPv6", "network")
        case .reject, .unavailable:
            return MetricTile(
                id: "ipv6", title: "IPv6", icon: "network", badge: "未探测",
                value: core.leakCheckCurrentRoute == .reject ? "规则阻断" : "无可用出口",
                subtitle: "不发送探测", detail: "测试目标不可用，未执行 IPv6 检测。",
                color: Ink.amber, suggestTUN: false
            )
        case .proxy: break
        }
        let enabled = core.preferences.bool("proxyIPv6")
        if enabled {
            return MetricTile(
                id: "ipv6", title: "IPv6", icon: "network", badge: "已开双栈",
                value: "允许代理 IPv6", subtitle: "按设置启用双栈出口",
                detail: "你已在设置中手动启用「代理启用 IPv6」。点击「开始检测」可实测节点 IPv6 出口是否可达。",
                color: Ink.blue, suggestTUN: false
            )
        }
        return MetricTile(
            id: "ipv6", title: "IPv6", icon: "network", badge: core.tun ? "已配置" : "策略锁定",
            value: "代理固定 IPv4", subtitle: "防双栈出口漂移与泄漏",
            detail: "Lanvia 默认锁定经代理节点的 IPv4 出口。点击「开始检测」可实测本机物理网络是否存在直连公网 IPv6。",
            color: core.tun ? Ink.blue : Ink.soft, suggestTUN: core.systemProxy && !core.tun
        )
    }

    private func previewWebRTCTile() -> MetricTile {
        switch core.leakCheckCurrentRoute {
        case .direct:
            return MetricTile(
                id: "webrtc", title: "WebRTC", icon: "antenna.radiowaves.left.and.right", badge: "直连",
                value: "本机物理网络", subtitle: "UDP 走当前直连",
                detail: "本次只探测本机网络对公网 STUN 服务器的直连可达性。",
                color: Ink.soft, suggestTUN: false
            )
        case .reject:
            return MetricTile(
                id: "webrtc", title: "WebRTC", icon: "antenna.radiowaves.left.and.right", badge: "规则阻断",
                value: "连接将被阻断", subtitle: "命中 REJECT 规则",
                detail: "当前策略首选项为 REJECT，测试目标连接将被阻断。",
                color: Ink.amber, suggestTUN: false
            )
        case .vpn:
            return vpnMetric("webrtc", "WebRTC", "antenna.radiowaves.left.and.right")
        case .unavailable:
            return MetricTile(
                id: "webrtc", title: "WebRTC", icon: "antenna.radiowaves.left.and.right", badge: "未验证",
                value: "无可用出口", subtitle: "请先选择有效出口",
                detail: "当前策略下无可用代理出口。",
                color: Ink.soft, suggestTUN: false
            )
        case .proxy(let nodeID):
            let nodeUDP = core.index.entries[nodeID]?.bool("udp") ?? false
            if core.tun {
                return MetricTile(
                    id: "webrtc", title: "WebRTC", icon: "antenna.radiowaves.left.and.right", badge: "已配置",
                    value: nodeUDP ? "TUN 接管 UDP" : "节点未开 UDP",
                    subtitle: "点击检测实测 STUN 反射",
                    detail: "已配置 TUN 接管系统层 UDP 且禁止静默回退直连（尚未实测；浏览器本地 mDNS 候选仍受浏览器策略控制）。点击「开始检测」实测 RFC 5389 STUN 反射地址。",
                    color: Ink.blue, suggestTUN: false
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
                subtitle: "开启 TUN 可接管系统 UDP",
                detail: "点击「开始检测」将同时经选中节点与物理直连探测 RFC 5389 STUN UDP 反射状态。",
                color: Ink.soft, suggestTUN: true
            )
        }
    }

    // MARK: - 实测结果渲染态

    private func liveExitTile(_ obj: Fields, report: Fields) -> MetricTile {
        let route = report.string("routeOutcome")
        let status = obj.string("status")
        let proxyIP = obj.string("proxyIP")
        let directIP = obj.string("directIP")
        let proxyLoc = obj.string("proxyLoc")
        let directLoc = obj.string("directLoc")
        let latency = obj.number("latencyMs")

        let title = route == "direct" ? "直连出口" : (route == "proxy" ? "代理出口" : "出口 IP")
        let value: String
        let sub: String
        switch route {
        case "reject":
            value = "已阻断（REJECT）"
            sub = "测试目标被规则拒绝"
        case "unavailable":
            value = "无可用出口"
            sub = "请检查订阅与出口设置"
        case "vpn":
            value = "企业 VPN 隧道"
            sub = "不经订阅代理节点"
        case "direct":
            value = directIP.isEmpty ? "检测失败" : formatIP(directIP)
            let dLoc = regionText(directLoc)
            sub = dLoc.isEmpty ? obj.string("summary") : "本机直连 · \(dLoc)"
        default:
            // 代理策略下：代理检测失败时绝不回落展示本机直连 IP！
            if proxyIP.isEmpty {
                value = "代理不可达"
                sub = directIP.isEmpty ? "节点连接失败或超时" : "节点失败（直连对照见详情）"
            } else {
                value = formatIP(proxyIP)
                let pLoc = regionText(proxyLoc)
                if !pLoc.isEmpty && latency > 0 {
                    sub = "\(pLoc) · \(latency) ms"
                } else if !pLoc.isEmpty {
                    sub = pLoc
                } else {
                    sub = obj.string("summary")
                }
            }
        }

        var detail = obj.string("summary")
        if !proxyIP.isEmpty {
            let pLoc = regionText(proxyLoc)
            detail += " 代理出口：\(formatIP(proxyIP))\(pLoc.isEmpty ? "" : "（\(pLoc)）")"
        }
        if !directIP.isEmpty {
            let dLoc = regionText(directLoc)
            detail += "；本机直连对照：\(formatIP(directIP))\(dLoc.isEmpty ? "" : "（\(dLoc)）")"
        }
        let compactMeta: String = {
            switch route {
            case "direct":
                return directIP.isEmpty ? "" : regionText(directLoc)
            case "proxy", "":
                guard !proxyIP.isEmpty else { return "" }
                let flag = RegionFlag.flag(region: proxyLoc, name: "") ?? ""
                if !flag.isEmpty && latency > 0 { return "\(flag) \(latency)ms" }
                if !flag.isEmpty { return regionText(proxyLoc) }
                return latency > 0 ? "\(latency)ms" : ""
            default:
                return ""
            }
        }()
        return MetricTile(
            id: "ip",
            title: title,
            icon: route == "vpn" ? AppSymbol.vpn : AppSymbol.international,
            badge: obj.string("label").isEmpty ? "已检测" : obj.string("label"),
            value: value,
            subtitle: sub,
            detail: detail,
            color: statusColor(status),
            suggestTUN: status == "ready",
            compactMeta: compactMeta
        )
    }

    private func liveDNSTile(_ obj: Fields) -> MetricTile {
        let status = obj.string("status")
        let proxyDNS = obj.string("proxyDNS")
        let directDNS = obj.string("directDNS")
        let method = obj.string("method")
        let mLabel = method == "doh" ? "经代理 DoH" : (method == "tcp" ? "经代理 TCP 53" : "代理反射未响应")
        let value: String
        switch status {
        case "blocked": value = "已阻断（REJECT）"
        case "error": value = "检测失败"
        case "unverified": value = proxyDNS.isEmpty ? "出口 DNS 未响应" : formatIP(proxyDNS)
        case "direct": value = directDNS.isEmpty ? "物理网络 DNS" : formatIP(directDNS)
        default: value = proxyDNS.isEmpty ? mLabel : formatIP(proxyDNS)
        }
        let sub = proxyDNS.isEmpty ? obj.string("summary") : "\(mLabel)"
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
        if status == "blocked" {
            value = "已阻断（REJECT）"
        } else if status == "error" {
            value = "无可用出口"
        } else if !proxyV6.isEmpty {
            value = formatIP(proxyV6)
        } else if status == "warning" && !directV6.isEmpty {
            value = formatIP(directV6)
        } else if status == "unverified" {
            value = obj.bool("enabled") ? "IPv6 不可达" : "直连 IPv6 未连通"
        } else if status == "direct" {
            value = directV6.isEmpty ? "未连通 IPv6" : formatIP(directV6)
        } else {
            value = "策略锁定 IPv4"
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
        if status == "blocked" {
            value = "已阻断（REJECT）"
        } else if status == "error" {
            value = "无可用出口"
        } else if status == "warning" && !directStun.isEmpty {
            value = "直连暴露 \(formatIP(directStun))"
        } else if !proxyStun.isEmpty {
            value = "UDP · \(formatIP(proxyStun))"
        } else if status == "configured" {
            value = "节点未开 UDP"
        } else if status == "unverified" {
            value = obj.bool("nodeUDP") ? "STUN 无响应" : "系统代理不管 UDP"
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
            suggestTUN: status == "warning" || status == "partial" || status == "ready" || (status == "unverified" && core.systemProxy && !core.tun)
        )
    }

    // MARK: - 格式化辅助

    private func statusColor(_ status: String) -> Color {
        switch status {
        case "safe": return Ink.teal
        case "configured", "enabled", "ready": return Ink.blue
        case "partial", "warning", "blocked": return Ink.amber
        case "leak", "error": return Ink.bad
        default: return Ink.soft // unverified / direct 使用中性色，不冒充绿色安全
        }
    }

    private func formatIP(_ raw: String) -> String {
        guard core.hideLeakIP else { return raw }
        return LeakCheckFormatter.maskIP(raw)
    }

    private func regionText(_ code: String) -> String {
        LeakCheckFormatter.regionLabel(code)
    }

    private func decoratedNodeLabel(id: String, raw: String) -> String {
        let entry = core.index.entries[id] ?? [:]
        if let flag = RegionFlag.flag(region: entry.string("region"), name: raw) {
            return "\(flag) \(RegionFlag.cleanTitle(raw))"
        }
        return RegionFlag.cleanTitle(raw)
    }
}

enum LeakCheckRoute: Equatable {
    case proxy(String)
    case direct
    case reject
    case vpn
    case unavailable

    var wireValue: String {
        switch self {
        case .proxy: return "proxy"
        case .direct: return "direct"
        case .reject: return "reject"
        case .vpn: return "vpn"
        case .unavailable: return "unavailable"
        }
    }

    var nodeID: String {
        if case .proxy(let id) = self { return id }
        return ""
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
    /// 使用内核对示例目标的首选路由，直连模式也可能先匹配企业授权。
    var leakCheckCurrentRoute: LeakCheckRoute {
        guard let intl = state.rows("projections").first(where: { $0.string("example") == "international" }),
              let first = intl.strings("candidates").first, !first.isEmpty else {
            return .unavailable
        }
        switch first {
        case "DIRECT": return .direct
        case "REJECT": return .reject
        case "VPN": return .vpn
        default:
            if index.entries[first] != nil && groupID(first).isEmpty {
                return .proxy(first)
            }
            return .unavailable
        }
    }

    var leakCheckCurrentNodeID: String { leakCheckCurrentRoute.nodeID }

    /// 当前防泄漏报告中是否存在任意可打码展示的公网/出口 IP（与是否可复制严格解耦，过期或代理失败时仍允许一键隐藏）。
    var leakHasVisibleIP: Bool {
        guard !leakCheck.isEmpty else { return false }
        let exit = leakCheck.object("exitIP")
        let dns = leakCheck.object("dns")
        let ipv6 = leakCheck.object("ipv6")
        let webrtc = leakCheck.object("webrtc")
        return [
            exit.string("proxyIP"), exit.string("directIP"),
            dns.string("proxyDNS"), dns.string("directDNS"),
            ipv6.string("proxyIPv6"), ipv6.string("directIPv6"),
            webrtc.string("proxyStunIP"), webrtc.string("directStunIP")
        ].contains { !$0.isEmpty }
    }

    /// 明确区分代理出口与直连出口：
    /// - 代理路由模式下仅在代理出口检测成功时返回代理 IP，代理失败绝不回落到本机直连 IP；
    /// - 仅在实际策略为 direct 时才允许复制直连出口 IP 并清晰标注。
    var leakCopyableExitIP: (ip: String, isDirect: Bool)? {
        guard !leakCheck.isEmpty, !leakCheckStale else { return nil }
        let route = leakCheck.string("routeOutcome")
        let exit = leakCheck.object("exitIP")
        switch route {
        case "direct":
            let ip = exit.string("directIP")
            return ip.isEmpty ? nil : (ip, true)
        case "proxy", "":
            let ip = exit.string("proxyIP")
            return ip.isEmpty ? nil : (ip, false)
        default:
            return nil
        }
    }

    /// 检测快照生成后若用户切换了节点、路由、模式、接管开关、IPv6 策略或网络环境，自动派生过期标志。
    var leakCheckStale: Bool {
        guard !leakCheck.isEmpty else { return false }
        let currentRoute = leakCheckCurrentRoute
        let reportRoute = leakCheck.string("routeOutcome")
        let routeMismatch = !reportRoute.isEmpty && reportRoute != currentRoute.wireValue
        return leakCheckReportEpoch != leakCheckEpoch ||
            routeMismatch ||
            leakCheck.string("mode") != mode ||
            leakCheck.string("nodeID") != currentRoute.nodeID ||
            leakCheck.bool("tun") != tun ||
            leakCheck.bool("systemProxy") != systemProxy ||
            leakCheck.bool("proxyIPv6") != preferences.bool("proxyIPv6")
    }

    /// 物理网络切换、唤醒或本地网卡 DNS 变化时清空旧检测结论并递增代次，阻断在途旧结果回填。
    func invalidateLeakCheck(clear: Bool = true) {
        leakCheckEpoch &+= 1
        if clear && !leakCheck.isEmpty {
            leakCheck = [:]
        }
    }

    func runLeakCheck() {
        guard ready, !recovery, !leakChecking else { return }
        leakChecking = true
        let startEpoch = leakCheckEpoch
        let startMode = mode
        let startRoute = leakCheckCurrentRoute
        let startTun = tun
        let startSysProxy = systemProxy
        let startIPv6 = preferences.bool("proxyIPv6")
        let finish: (Fields) -> Void = { [weak self] r in
            guard let self else { return }
            self.leakChecking = false
            // 检测期间网络、模式、路由、节点或开关已变化时，直接丢弃旧异步结果，不得覆盖新状态。
            guard self.leakCheckEpoch == startEpoch,
                  self.mode == startMode,
                  self.leakCheckCurrentRoute == startRoute,
                  self.tun == startTun,
                  self.systemProxy == startSysProxy,
                  self.preferences.bool("proxyIPv6") == startIPv6 else {
                return
            }
            if let code = r["error"] as? String {
                if code != "busy" { self.issue = Message.text(code) }
                return
            }
            let data = r.object("data")
            if !data.isEmpty {
                self.leakCheckReportEpoch = startEpoch
                self.leakCheck = data
            }
        }
        #if LANVIA_QA
        if let override = qaLeakCheckOverride {
            override(finish)
            return
        }
        #endif
        send("leakCheck", ["on": systemProxy], then: finish)
    }

    func copyLeakExitIP(using writer: ClipboardWriter = SystemClipboard()) {
        guard let target = leakCopyableExitIP else { return }
        if writer.write(target.ip) {
            let shown = hideLeakIP ? LeakCheckFormatter.maskIP(target.ip) : target.ip
            let kind = target.isDirect ? "直连出口 IP" : "实测代理出口 IP"
            notice = "已复制\(kind)：\(shown)"
        } else {
            issue = "写入剪贴板失败，请重试。"
        }
    }
}
