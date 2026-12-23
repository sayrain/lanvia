import SwiftUI

/// 总览始终显示四项检测。只有用户发起时才按示例的首选出口探测。
struct LeakCheckCard: View {
    var compact = false
    var tight = false
    @EnvironmentObject var core: Core
    @EnvironmentObject var nav: Navigation
    @ViewState private var expandedKey = ""

    struct MetricTile: Identifiable {
        let id: String
        let title: String
        let icon: String
        let badge: String
        let value: String
        let subtitle: String
        let detail: String
        let color: Color
        let suggestTUN: Bool
        var flag = ""
        var country = ""
    }

    var body: some View {
        let report = core.leakCheck
        let hasReport = !report.isEmpty
        let stale = core.leakCheckStale
        let tiles = buildTiles(report: report, hasReport: hasReport)
        let overallColor = headerAccent(tiles: tiles, hasReport: hasReport, stale: stale)
        let copyable = core.leakCopyableExitIP

        VStack(alignment: .leading, spacing: tight ? 4 : compact ? 5 : 8) {
            // 卡片头部：图标 + 标题 + 直连对照透明说明 + 隐私隐藏/复制 + 按需检测按钮
            HStack(spacing: 10) {
                IconBadge(
                    symbol: overallColor == Ink.amber || overallColor == Ink.bad ? "exclamationmark.shield" : "checkmark.shield",
                    color: overallColor,
                    size: compact ? 26 : 32,
                    iconSize: compact ? 12 : 16,
                    cornerRadius: 8,
                    active: hasReport && !stale
                )
                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 7) {
                        Text("出口与防泄漏检测")
                            .font(TypeScale.section.font)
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

            // 实测结果在窄窗口里也保留地区和对照说明。
            LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: 4)) {
                ForEach(tiles) { tile in
                    tileView(tile, selected: expandedKey == tile.id)
                }
            }

            // 点选任意格后展开单行清晰解释与可操作建议（如引导开启 TUN）
            if let active = tiles.first(where: { $0.id == expandedKey }) {
                HStack(alignment: .center, spacing: 10) {
                    Image(systemName: active.color == Ink.amber || active.color == Ink.bad ? "exclamationmark.triangle" : "info.circle")
                        .font(.system(size: 12))
                        .foregroundStyle(active.color)
                    Text(active.detail)
                        .font(TypeScale.note.font)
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
        .cardSurface(fill: Ink.page, border: Ink.stroke, cornerRadius: 12, padding: tight ? 5 : compact ? 8 : 11, elevated: true)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("leak-check-card")
    }

    private func tileHeading(_ tile: MetricTile, icon: Bool) -> some View {
        let narrow = compact || !icon
        return HStack(spacing: narrow ? 3 : 5) {
            if icon {
                Image(systemName: tile.icon)
                    .font(.system(size: compact ? 11 : 12, weight: .medium))
                    .frame(width: compact ? 13 : 15)
            }
            Text(tile.title)
                .font(narrow ? TypeScale.note.font : TypeScale.name.font)
            Spacer(minLength: 2)
            Text(tile.badge)
                .font(TypeScale.badge.font)
                .foregroundStyle(tile.color)
                .padding(.horizontal, narrow ? 5 : 7)
                .frame(height: compact ? 16 : 20)
                .background(tile.color.opacity(0.10), in: Capsule())
                .layoutPriority(1)
        }
        .foregroundStyle(Ink.soft)
    }

    private func tileView(_ tile: MetricTile, selected: Bool) -> some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        let measured = !tile.country.isEmpty
        return Button {
            withAnimation(.easeInOut(duration: 0.14)) {
                expandedKey = selected ? "" : tile.id
            }
        } label: {
            VStack(alignment: .leading, spacing: tight ? 1 : compact ? 2 : 4) {
                ViewThatFits(in: .horizontal) {
                    tileHeading(tile, icon: true)
                    tileHeading(tile, icon: false)
                }
                HStack(spacing: 5) {
                    if !tile.flag.isEmpty {
                        Text(tile.flag).font(.system(size: compact ? 14 : 16))
                    }
                    Text(tile.value)
                        .font(measured ? (compact ? TypeScale.emphasis.font : TypeScale.section.font) : TypeScale.name.font)
                        .foregroundStyle(Ink.primary)
                        .truncationMode(.middle)
                }
                .frame(height: compact ? 16 : 21)
                .padding(.top, compact ? 0 : 3)
                if !compact || !core.leakCheck.isEmpty {
                    HStack(spacing: 0) {
                        if measured {
                            Text(tile.country)
                            Spacer(minLength: 3)
                        }
                        Text(tile.subtitle)
                    }
                    .font(compact ? TypeScale.caption.font : TypeScale.note.font)
                    .foregroundStyle(Ink.soft)
                    .frame(height: compact ? 14 : 16)
                }
            }
            .lineLimit(1)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, compact ? 7 : 10)
            .padding(.vertical, tight ? 3 : compact ? 4 : 9)
            .background(selected ? tile.color.opacity(0.07) : Ink.subtle, in: shape)
            .overlay(shape.strokeBorder(selected ? tile.color.opacity(0.55) : Ink.stroke.opacity(0.75), lineWidth: selected ? 1 : 0.75))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help([tile.country, tile.subtitle, tile.detail].filter { !$0.isEmpty }.joined(separator: "\n"))
        .accessibilityHint(tile.detail)
        .accessibilityIdentifier("leak-metric-" + tile.id)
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
            let duration = ms >= 1000 ? String(format: "%.1f 秒", Double(ms) / 1000) : "\(ms) ms"
            let suffix = stale ? " · 请重新检测" : " · 耗时 \(duration) · 点击卡片查看详情"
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
            return Self.liveTiles(report, hideIP: core.hideLeakIP, stale: core.leakCheckStale)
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

    private static func vpnMetric(_ id: String, _ title: String, _ icon: String) -> MetricTile {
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
            return Self.vpnMetric("dns", "DNS", "server.rack")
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
            return Self.vpnMetric("ipv6", "IPv6", "network")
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
            return Self.vpnMetric("webrtc", "WebRTC", "antenna.radiowaves.left.and.right")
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

    /// 每一项都从同一侧取地址和地区，不从节点名称或其他检测项猜测。
    static func liveTiles(_ report: Fields, hideIP: Bool, stale: Bool) -> [MetricTile] {
        let route = report.string("routeOutcome")
        let directOnly = route == "direct"
        let exitTitle = directOnly ? "直连出口" : (route == "proxy" ? "代理出口" : "出口 IP")
        func displayIP(_ ip: String) -> String {
            hideIP ? LeakCheckFormatter.maskIP(ip) : ip
        }

        func metric(_ id: String, _ title: String, _ icon: String, _ suffix: String) -> MetricTile {
            if route == "vpn" && id != "ip" { return vpnMetric(id, title, icon) }
            let section = report.object(id == "ip" ? "exitIP" : id)
            let status = section.string("status")
            let label = section.string("label")
            let proxy = section.string("proxy" + suffix)
            let direct = section.string("direct" + suffix)
            // 仅系统代理的风险提示指向直连探测。代理失败时不把对照地址当成代理结果。
            let directRisk = status == "warning" && (id == "webrtc" || (id == "ipv6" && !section.bool("enabled")))
            let useDirect = directOnly || directRisk
            let skipped = route == "vpn" || route == "reject" || route == "unavailable"
            let ip = skipped ? "" : (useDirect ? direct : proxy)
            let location = LeakCheckFormatter.region(section.string(useDirect ? "directLoc" : "proxyLoc"))
            let method = section.string("method") == "doh" ? "DoH" : "TCP 53"
            let provider = section.string("provider")
            let value: String
            let note: String
            if !ip.isEmpty {
                value = displayIP(ip)
                if directRisk {
                    note = id == "webrtc" ? "直连 UDP 可达" : "直连 IPv6 可达"
                } else if directOnly {
                    note = id == "dns" ? "本机 DNS" : "本机直连"
                } else if id == "ip" {
                    let ms = section.number("latencyMs")
                    note = ms > 0 ? "\(ms) ms" : "代理出口"
                } else if id == "dns" {
                    note = provider.isEmpty ? method : provider
                } else if status == "ready" {
                    note = "仅测节点"
                } else if direct.isEmpty {
                    note = "缺少直连对照"
                } else if ip == direct {
                    note = "与直连 IP 相同"
                } else if status == "unverified" {
                    note = "无法直接比较"
                } else {
                    note = "与直连 IP 不同"
                }
            } else if skipped {
                value = route == "vpn" ? "企业 VPN 隧道" : (route == "reject" ? "已阻断" : "无可用出口")
                note = "未发送探测"
            } else if id == "ipv6" && !directOnly && !section.bool("enabled") {
                value = "仅使用 IPv4"
                note = "未启用代理 IPv6"
            } else if id == "webrtc" && !directOnly && !section.bool("nodeUDP") {
                value = "节点未开启 UDP"
                note = "未测得 UDP 出口"
            } else {
                switch id {
                case "dns": value = "DNS 未响应"
                case "ipv6": value = "未测得 IPv6"
                case "webrtc": value = "STUN 未响应"
                default: value = directOnly ? "直连不可达" : "代理不可达"
                }
                note = !directOnly && !direct.isEmpty ? "仅有直连对照" : "请稍后重试"
            }

            var detail = stale ? "配置已变化，请重新检测。以下为上次检测记录。" : section.string("summary")
            var addresses: [String] = []
            func addAddress(_ side: String, _ address: String, _ code: String) {
                let region = LeakCheckFormatter.regionLabel(code)
                addresses.append("\(side) \(displayIP(address))" + (region.isEmpty ? "" : "（\(region)）"))
            }
            if !skipped && !directOnly && id == "dns" && !proxy.isEmpty {
                detail += " 查询服务 \(provider.isEmpty ? method : "\(provider) · \(method)")。"
            }
            if !skipped && !directOnly && !proxy.isEmpty && proxy == direct {
                // 相同的 IPv4 已完整呈现在卡片上，长 IPv6 在说明中展开一次。
                if proxy.contains(":") { addAddress("代理与直连", proxy, section.string("proxyLoc")) }
            } else if !skipped {
                if !directOnly && !proxy.isEmpty { addAddress("代理", proxy, section.string("proxyLoc")) }
                if !direct.isEmpty {
                    addAddress(directOnly ? "直连" : "直连对照", direct, section.string("directLoc"))
                }
            }
            if !addresses.isEmpty { detail += "\n" + addresses.joined(separator: "    ") }
            let recommendTUN = status == "ready" || status == "partial" || directRisk ||
                (id == "webrtc" && status == "unverified" && report.bool("systemProxy"))
            return MetricTile(
                id: id, title: title, icon: icon,
                badge: stale ? "已过期" : (label.isEmpty ? "无法确认" : label),
                value: value, subtitle: note, detail: detail,
                color: stale ? Ink.soft : statusColor(status), suggestTUN: !stale && recommendTUN,
                flag: ip.isEmpty ? "" : location.flag,
                country: ip.isEmpty ? "" : (location.name.isEmpty ? "地区未知" : location.name)
            )
        }
        return [
            metric("ip", exitTitle, route == "vpn" ? AppSymbol.vpn : AppSymbol.international, "IP"),
            metric("dns", "DNS", "server.rack", "DNS"),
            metric("ipv6", "IPv6", "network", "IPv6"),
            metric("webrtc", "WebRTC", "antenna.radiowaves.left.and.right", "StunIP")
        ]
    }

    private static func statusColor(_ status: String) -> Color {
        switch status {
        case "safe": return Ink.teal
        case "partial", "warning", "blocked", "leak": return Ink.amber
        case "error": return Ink.bad
        default: return Ink.soft
        }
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

    static func region(_ isoCode: String) -> (flag: String, name: String) {
        let code = isoCode.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard code != "ZZ", code != "XX", let flag = RegionFlag.countryFlag(code) else { return ("", "") }
        let localized = Locale(identifier: "zh_Hans").localizedString(forRegionCode: code) ?? code
        return (flag, localized)
    }

    static func regionLabel(_ isoCode: String) -> String {
        let result = region(isoCode)
        return result.name.isEmpty ? "" : "\(result.flag) \(result.name)"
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
