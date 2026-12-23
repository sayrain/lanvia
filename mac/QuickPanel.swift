import AppKit
import SwiftUI

@MainActor extension Core {
    func refreshFeeds() {
        send("refreshAll") { [weak self] result in
            guard result["error"]==nil else {return}
            let data=result.object("data")
            self?.notice="订阅更新完成，成功 \(data.number("success"))，失败 \(data.number("failed"))，跳过 \(data.number("skipped"))。"
        }
    }
    var canRefresh:Bool { feeds.contains{$0.bool("remote") && $0.bool("enabled") && !busyJobs.bool($0.id)} }
    func setMode(_ value:String){ persist { [weak self] in self?.send("mode",["mode":value]) } }
    var canToggleNetwork:Bool {ready && wifiPause == nil && !proxyChanging && !tunChanging && !recovery && !networkServiceChanging}
}

/// 菜单栏控制中心风格（macOS Control Center）磨砂弹出面板，支持与全应用同步 80%–150% 等比例缩放。
@MainActor final class StatusPopover: NSObject, NSPopoverDelegate {
    private let core: Core
    private let navigation: Navigation
    let popover = NSPopover()
    private var controller: NSHostingController<AnyView>?
    var tracking: ((Bool) -> Void)?
    private(set) var isOpen = false
    private let logicalWidth: CGFloat = 360

    init(core: Core, navigation: Navigation) {
        self.core = core
        self.navigation = navigation
        super.init()
        popover.behavior = .transient
        // A Wi-Fi login action can move focus to the main window immediately.
        // Finish dismissal before switching windows or reopening the panel.
        popover.animates = false
        popover.delegate = self
    }

    func toggle(relativeTo button: NSStatusBarButton) {
        if popover.isShown {
            close()
            return
        }
        let view = StatusPopoverView(close: { [weak self] in self?.close() })
            .frame(width: logicalWidth)
            .scaledInterface(core.zoom)
            .font(TypeScale.body.font)
            .foregroundStyle(Ink.primary)
            .environmentObject(core)
            .environmentObject(core.meter)
            .environmentObject(navigation)
        let host = NSHostingController(rootView: AnyView(view))
        controller = host
        popover.contentViewController = host
        rescale()
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        popover.contentViewController?.view.window?.makeKey()
    }

    func close() {
        if popover.isShown { popover.performClose(nil) }
    }

    func rescale() {
        guard let view = controller?.view else { return }
        view.layoutSubtreeIfNeeded()
        let fit = view.fittingSize
        let scale = core.zoom.factor
        let screen = (view.window?.screen ?? NSScreen.main)?.visibleFrame.size ?? NSSize(width: 1280, height: 800)
        let width = min(screen.width - 24, ceil(logicalWidth * scale))
        let height = min(screen.height - 48, max(ceil(320 * scale), ceil(fit.height)))
        popover.contentSize = NSSize(width: width, height: height)
    }

    func popoverWillShow(_ notification: Notification) {
        isOpen = true
        tracking?(true)
    }

    func popoverDidClose(_ notification: Notification) {
        isOpen = false
        controller = nil
        popover.contentViewController = nil
        tracking?(false)
    }
}

private struct StatusPopoverView: View {
    @EnvironmentObject var core: Core
    @EnvironmentObject var meter: TrafficData
    @EnvironmentObject var nav: Navigation
    let close: () -> Void

    private var primaryGroup: Fields {
        let id = core.firstNodeGroup
        return core.groups.first { $0.id == id } ?? [:]
    }

    var body: some View {
        if let pause = core.wifiPause {
            WiFiPauseView(pause: pause)
        } else {
            controls
        }
    }

    @ViewBuilder private var controls: some View {
        let rate = meter.snapshot.object("rate")
        let down = Format.value(rate.number("down"))
        let up = Format.value(rate.number("up"))
        let left = Quota(core.primaryFeed).left
        let vpnConnected = core.phase == .connected
        let profile = core.activeProfile
        let vpnIP = core.vpn.string("address")

        VStack(alignment: .leading, spacing: 12) {
            // 顶部极简去框化头部：叠岚图标 + 状态点 + 等宽实时速率
            HStack(alignment: .center, spacing: 8) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable().interpolation(.high).frame(width: 24, height: 24)
                VStack(alignment: .leading, spacing: 1) {
                    Text(Brand.name).font(TypeScale.emphasis.font).foregroundStyle(Ink.primary)
                    HStack(spacing: 5) {
                        Circle().fill(core.networkActive ? Ink.teal : Ink.soft.opacity(0.55)).frame(width: 6, height: 6)
                        Text(core.networkActive ? "已接管" : "待命").font(TypeScale.caption.font)
                            .foregroundStyle(core.networkActive ? Ink.teal : Ink.soft)
                    }
                }
                Spacer(minLength: 4)
                HStack(spacing: 10) {
                    Text("↓ \(down.amount) \(down.unit)/s").foregroundStyle(Ink.blue)
                    Text("↑ \(up.amount) \(up.unit)/s").foregroundStyle(Ink.teal)
                }.font(TypeScale.caption.font).lineLimit(1)
            }
            .padding(.horizontal, 2)

            // 系统代理 & TUN 双控制中心大圆角磨砂磁贴
            HStack(spacing: 10) {
                controlTile(
                    icon: "globe",
                    title: "系统代理",
                    subtitle: core.proxyChanging ? "切换中…" : (core.systemProxy ? (core.proxy.isEmpty ? "已开启" : core.proxy) : (core.canRepairService ? "需修复免密" : "待命")),
                    active: core.systemProxy,
                    accent: Ink.blue,
                    busy: core.proxyChanging,
                    disabled: !core.canToggleNetwork
                ) {
                    core.setSystemProxy(!core.systemProxy)
                }
                controlTile(
                    icon: "bolt.shield.fill",
                    title: "TUN 代理",
                    subtitle: core.tunChanging ? (core.tunnelProgress.isEmpty ? "切换中…" : core.tunnelProgress) : (core.tun ? "全局接管中" : (core.serviceState == "enabled" ? (core.canRepairService ? "需修复服务" : "免密就绪") : "待命")),
                    active: core.tun,
                    accent: Ink.teal,
                    busy: core.tunChanging,
                    disabled: !core.canToggleNetwork
                ) {
                    core.toggleTunnel(!core.tun, navigation: nav)
                }
            }

            // 全宽企业 VPN 控制中心圆角模块卡（安全靛紫语义）
            HStack(spacing: 10) {
                Image(systemName: vpnConnected ? "lock.shield.fill" : "building.2")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(vpnConnected ? .white : Ink.soft)
                    .frame(width: 34, height: 34)
                    .background(vpnConnected ? Ink.indigo : Ink.stroke.opacity(0.8), in: Circle())
                VStack(alignment: .leading, spacing: 2) {
                    Text(profile.isEmpty ? "企业 VPN" : profile.label)
                        .font(TypeScale.emphasis.font).foregroundStyle(Ink.primary).lineLimit(1).truncationMode(.middle)
                    Text(profile.isEmpty ? "点击添加公司 VPN" : (vpnConnected && !vpnIP.isEmpty ? "已连接 · \(vpnIP)" : core.phaseLabel))
                        .font(TypeScale.caption.font)
                        .foregroundStyle(vpnConnected ? Ink.indigo : core.effectivePhase == .error ? Ink.amber : Ink.soft)
                        .lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 4)
                VPNAction(profile: profile, compact: true)
            }
            .padding(.horizontal, 12).padding(.vertical, 10)
            .background(vpnConnected ? Ink.indigo.opacity(0.11) : Ink.page.opacity(0.86), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(vpnConnected ? Ink.indigo.opacity(0.40) : Ink.stroke.opacity(0.65), lineWidth: 1))
            .shadow(color: Color.black.opacity(0.05), radius: 3, x: 0, y: 1)

            // 定制 Apple Control Center 级浮起三段模式滑块
            if core.ready {
                HStack(spacing: 3) {
                    ForEach([("rule", "规则"), ("global", "全局"), ("direct", "直连")], id: \.0) { value, label in
                        let selected = core.mode == value
                        Button { core.setMode(value) } label: {
                            Text(label)
                                .font(selected ? TypeScale.emphasis.font : TypeScale.name.font)
                                .foregroundStyle(selected ? Ink.primary : Ink.soft)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 6)
                                .background(selected ? Ink.page : .clear, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                                .shadow(color: selected ? Color.black.opacity(0.08) : .clear, radius: 2, x: 0, y: 1)
                                .contentShape(Rectangle())
                        }.buttonStyle(.plain)
                    }
                }
                .padding(3)
                .background(Ink.stroke.opacity(0.45), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }

            // 主力策略组带国旗图标的快捷出口卡片
            if core.ready && !core.nodes.isEmpty && core.mode != "direct" && !primaryGroup.isEmpty {
                let g = primaryGroup
                let selected = core.groupValue(g)
                let members = g.strings("members")
                VStack(alignment: .leading, spacing: 9) {
                    HStack(spacing: 6) {
                        Text(g.label).font(TypeScale.emphasis.font).foregroundStyle(Ink.primary).lineLimit(1)
                        if let left {
                            Text("余 " + Format.size(left)).font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                        }
                        Spacer(minLength: 4)
                        let probe = core.probeChoice
                        if !probe.isEmpty {
                            let latColor = core.latencyColor(probe)
                            Button { core.probe([probe]) } label: {
                                HStack(spacing: 3) {
                                    Image(systemName: "bolt.fill").font(.system(size: 9, weight: .semibold))
                                    Text(core.latency(probe)).font(TypeScale.caption.font)
                                }
                                .foregroundStyle(latColor)
                                .padding(.horizontal, 7).padding(.vertical, 3)
                                .background(latColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                            }.buttonStyle(.plain).disabled(core.busyJobs.bool(probe)).help("单测当前出口节点延迟")
                        }
                        Button { close(); nav.selectedGroup = g.id; nav.show(.proxy) } label: {
                            HStack(spacing: 2) {
                                Text("全部")
                                Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold))
                            }.font(TypeScale.caption.font).foregroundStyle(Ink.blue)
                        }.buttonStyle(.plain)
                    }
                    if g.string("kind") == "select" {
                        let shown = Array(members.prefix(24))
                        let rows = (shown.count + 1) / 2
                        let grid = LazyVGrid(columns: [GridItem(.flexible(), spacing: 7), GridItem(.flexible(), spacing: 7)], spacing: 7) {
                            ForEach(shown, id: \.self) { id in
                                let chosen = id == selected
                                let entry = core.index.entries[id] ?? [:]
                                let rawName = core.name(id)
                                let isNode = core.index.entries[id] != nil && core.groupID(id).isEmpty
                                let displayName = isNode ? RegionFlag.cleanTitle(rawName) : rawName
                                Button { core.choose(id, in: g.id) } label: {
                                    HStack(spacing: 5) {
                                        if isNode {
                                            RegionFlagView(region: entry.string("region"), name: rawName, size: 13, fallbackSymbol: "globe", fallbackColor: chosen ? .white : Ink.soft)
                                        }
                                        Text(displayName).font(TypeScale.caption.font)
                                            .foregroundStyle(chosen ? .white : Ink.primary)
                                            .lineLimit(1).truncationMode(.tail)
                                        Spacer(minLength: 2)
                                        if isNode {
                                            Text(core.latency(id)).font(.system(size: 10, weight: .medium).monospacedDigit())
                                                .foregroundStyle(chosen ? Color.white.opacity(0.92) : core.latencyColor(id)).lineLimit(1)
                                        }
                                    }
                                    .padding(.horizontal, 9).padding(.vertical, 7)
                                    .background(chosen ? Ink.blueFill : Ink.subtle.opacity(0.9), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                                    .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(chosen ? Ink.blueFill : Ink.stroke.opacity(0.65), lineWidth: 1))
                                    .contentShape(Rectangle())
                                }.buttonStyle(.plain).help(rawName)
                            }
                        }
                        if rows > 3 {
                            ScrollView { grid.padding(.trailing, 2) }.frame(height: 118)
                        } else {
                            grid
                        }
                    }
                }
                .padding(.horizontal, 12).padding(.vertical, 11)
                .background(Ink.page.opacity(0.88), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(Ink.stroke.opacity(0.65), lineWidth: 1))
                .shadow(color: Color.black.opacity(0.05), radius: 3, x: 0, y: 1)
            }

            let problem = !core.issue.isEmpty ? core.issue : (core.canRepairService ? core.tunnelIssue : (core.effectivePhase == .error ? core.lastError : core.notice))
            let warn = !core.issue.isEmpty || core.canRepairService || core.effectivePhase == .error
            if !problem.isEmpty {
                Button {
                    close()
                    if core.canRepairService || problem.contains("TUN") || problem.contains("网络服务") || problem.contains("修复服务") {
                        nav.settingsSearch = "TUN"
                        nav.show(.settings)
                    } else if core.needsProxyRecovery || core.staleProxyPort > 0 {
                        nav.settingsSearch = "恢复系统代理"
                        nav.show(.settings)
                    } else {
                        nav.show(.overview)
                    }
                } label: {
                    HStack(spacing: 6) {
                        Hint(problem, warn)
                        if core.canRepairService {
                            Text("去修复")
                                .font(TypeScale.caption.font).foregroundStyle(Ink.blue)
                                .fixedSize()
                        }
                    }
                }.buttonStyle(.plain)
            }

            Hairline()

            // 底部极简通透工具栏（左侧含一键浅/深外观切换、终端代理、刷新订阅）
            HStack(spacing: 4) {
                AppearanceQuickToggle(style: .icon)
                Button { core.copyShellProxy() } label: {
                    Image(systemName: "terminal").font(.system(size: 12, weight: .medium))
                }.buttonStyle(GhostButtonStyle(compact: true)).help("复制终端代理命令（⇧⌘C）").disabled(!core.ready)
                Button { core.refreshFeeds() } label: {
                    Image(systemName: "arrow.clockwise").font(.system(size: 12, weight: .medium))
                }.buttonStyle(GhostButtonStyle(compact: true)).help("更新全部订阅").disabled(!core.canRefresh)
                Button { close(); nav.requestWiFiLogin() } label: {
                    Image(systemName: "wifi.exclamationmark")
                }.buttonStyle(GhostButtonStyle(compact: true)).help("登录 Wi-Fi…")
                    .accessibilityLabel("登录 Wi-Fi…").disabled(!core.canPauseForWiFi)
                Spacer(minLength: 4)
                Button { close(); nav.show(nav.page) } label: {
                    Text("主窗口")
                }.buttonStyle(GhostButtonStyle(compact: true))
                Button { close(); nav.settingsSearch = ""; nav.show(.settings) } label: {
                    Text("设置")
                }.buttonStyle(GhostButtonStyle(compact: true))
                Button(role: .destructive) { close(); nav.quit?() } label: {
                    Text("退出")
                }.buttonStyle(GhostButtonStyle(compact: true))
            }
        }
        .padding(15)
        .buttonStyle(ActionButtonStyle())
        .background {
            ZStack {
                VisualEffectView(material: .popover, blendingMode: .behindWindow)
                Ink.canvas.opacity(0.28)
            }
        }
    }

    private func controlTile(icon: String, title: String, subtitle: String, active: Bool, accent: Color, busy: Bool, disabled: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 9) {
                Group {
                    if busy {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: icon).font(.system(size: 15, weight: .semibold))
                            .foregroundStyle(active ? .white : Ink.soft)
                    }
                }
                .frame(width: 34, height: 34)
                .background(active ? accent : Ink.stroke.opacity(0.8), in: Circle())
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(TypeScale.emphasis.font).foregroundStyle(Ink.primary).lineLimit(1)
                    Text(subtitle).font(TypeScale.caption.font).foregroundStyle(active ? accent : Ink.soft).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 0)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 11).padding(.vertical, 10)
            .background(active ? accent.opacity(0.14) : Ink.page.opacity(0.88), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(active ? accent.opacity(0.45) : Ink.stroke.opacity(0.65), lineWidth: 1))
            .shadow(color: Color.black.opacity(0.05), radius: 3, x: 0, y: 1)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .opacity(disabled ? 0.55 : 1)
    }
}

/// macOS 旗舰级原生菜单栏（AppKit NSMenu）：
/// 100% 交由系统负责毛玻璃、锚定、聚焦、子菜单级联与键盘导航；
/// 融合统一 SF Symbols 模板图标、macOS 14+ 原生分组小标题、国旗节点与延迟胶囊。
@MainActor final class StatusMenu:NSObject,NSMenuDelegate {
    let menu=NSMenu(title:Brand.name)
    private let core:Core
    private let navigation:Navigation
    private let metrics=NSView(frame:NSRect(x:0,y:0,width:296,height:54))
    private let dot=NSView(frame:NSRect(x:14,y:33,width:7,height:7))
    private let statusLabel=NSTextField(labelWithString:"")
    private let rateLabel=NSTextField(labelWithString:"")
    private let todayLabel=NSTextField(labelWithString:"")
    private let quotaLabel=NSTextField(labelWithString:"")
    var tracking:((Bool)->Void)?
    private(set) var isOpen=false

    init(core:Core,navigation:Navigation) {
        self.core=core
        self.navigation=navigation
        super.init()
        menu.autoenablesItems=false
        menu.delegate=self
        menu.minimumWidth=metrics.frame.width
        menu.font=TypeScale.body.native

        dot.wantsLayer=true
        dot.layer?.cornerRadius=3.5
        metrics.addSubview(dot)

        statusLabel.frame=NSRect(x:27,y:28,width:118,height:17)
        statusLabel.font=TypeScale.emphasis.native
        statusLabel.textColor = .labelColor
        statusLabel.lineBreakMode = .byTruncatingTail

        rateLabel.frame=NSRect(x:146,y:28,width:136,height:17)
        rateLabel.font=TypeScale.caption.native
        rateLabel.alignment = .right
        rateLabel.lineBreakMode = .byTruncatingHead

        todayLabel.frame=NSRect(x:14,y:8,width:136,height:16)
        todayLabel.font=TypeScale.caption.native
        todayLabel.textColor = .secondaryLabelColor
        todayLabel.lineBreakMode = .byTruncatingTail

        quotaLabel.frame=NSRect(x:152,y:8,width:130,height:16)
        quotaLabel.font=TypeScale.caption.native
        quotaLabel.textColor = .secondaryLabelColor
        quotaLabel.alignment = .right
        quotaLabel.lineBreakMode = .byTruncatingHead

        for v in [statusLabel,rateLabel,todayLabel,quotaLabel] { metrics.addSubview(v) }
    }

    func updateMetrics() {
        let snapshot=core.traffic
        let speeds=snapshot.object("rate")
        let left=Quota(core.primaryFeed).left
        let active=core.networkActive
        let vpnOn=core.phase == .connected

        dot.layer?.backgroundColor=(active ? NSColor.systemTeal : vpnOn ? NSColor.systemIndigo : NSColor.tertiaryLabelColor).cgColor
        var stateText = active ? "已接管 · \(Format.kind(core.mode))" : "待命"
        if vpnOn { stateText += " · VPN" }
        statusLabel.stringValue = core.wifiPause?.status ?? stateText

        let downStr = "↓ \(Format.size(speeds.number("down")))/s"
        let upStr = "↑ \(Format.size(speeds.number("up")))/s"
        let rateAttr = NSMutableAttributedString(string: downStr, attributes: [
            .font: TypeScale.caption.native,
            .foregroundColor: NSColor.systemBlue
        ])
        rateAttr.append(NSAttributedString(string: "   ", attributes: [.font: TypeScale.caption.native]))
        rateAttr.append(NSAttributedString(string: upStr, attributes: [
            .font: TypeScale.caption.native,
            .foregroundColor: NSColor.systemTeal
        ]))
        rateLabel.attributedStringValue = rateAttr
        rateLabel.setAccessibilityLabel("下载 \(Format.size(speeds.number("down")))/s，上传 \(Format.size(speeds.number("up")))/s")

        todayLabel.stringValue = "今日 \(Format.size(snapshot.object("today").bytes))"
        quotaLabel.stringValue = left == nil ? "暂无套餐用量" : "剩余 \(Format.size(left!))"
    }

    func menuWillOpen(_ menu:NSMenu) {
        isOpen=true
        tracking?(true)
    }
    func menuDidClose(_ menu:NSMenu) {
        isOpen=false
        tracking?(false)
    }
    private typealias Action = @MainActor ()->Void
    @objc private func performEntry(_ sender:NSMenuItem) {
        guard let action=sender.representedObject as? Action else {return}
        action()
    }

    private func symbol(_ name:String)->NSImage? {
        guard !name.isEmpty,
              let img = NSImage(systemSymbolName: name, accessibilityDescription: nil) else { return nil }
        let cfg = NSImage.SymbolConfiguration(pointSize: 13, weight: .medium)
        let styled = img.withSymbolConfiguration(cfg) ?? img
        styled.isTemplate = true
        return styled
    }

    private func section(_ title:String) {
        if #available(macOS 14.0, *) {
            menu.addItem(.sectionHeader(title: title))
        } else {
            menu.addItem(.separator())
        }
    }

    /// 格式化单个节点/出口的展示名称：真实节点自动前置国旗图标并去除冗余前缀。
    private func displayExit(_ id:String)->String {
        let raw = core.name(id)
        let entry = core.index.entries[id] ?? [:]
        let isNode = core.index.entries[id] != nil && core.groupID(id).isEmpty
        if isNode, let flag = RegionFlag.flag(region: entry.string("region"), name: raw) {
            return "\(flag) \(RegionFlag.cleanTitle(raw))"
        }
        return raw
    }

    /// 构造「主标题 + 全角空格 + 柔和副值」的原生双色标题，同时保留完整纯文本 title 兼容系统搜索与测试。
    private func pairAttributed(_ lead:String,_ detail:String)->NSAttributedString {
        let attr = NSMutableAttributedString(string: lead, attributes: [
            .font: TypeScale.body.native,
            .foregroundColor: NSColor.labelColor
        ])
        attr.append(NSAttributedString(string: "　"+detail, attributes: [
            .font: TypeScale.note.native,
            .foregroundColor: NSColor.secondaryLabelColor
        ]))
        return attr
    }

    @discardableResult private func add(_ title:String,to parent:NSMenu?=nil,icon:String?=nil,check:Bool=false,
                        enabled:Bool=true,key:String="",badge:String?=nil,_ action:@escaping Action)->NSMenuItem {
        let label=title.split(whereSeparator:\.isNewline).joined(separator:" ")
        let short=label.count>34 ? String(label.prefix(33))+"…":label
        let row=(parent ?? menu).addItem(withTitle:short,action:#selector(performEntry(_:)),keyEquivalent:key)
        row.target=self
        row.representedObject=action
        row.state=check ? .on:.off
        row.isEnabled=enabled
        if let icon, let img = symbol(icon) {
            row.image = img
            if #available(macOS 27.0, *) { row.preferredImageVisibility = .visible }
        }
        if #available(macOS 14.0, *), let badge, !badge.isEmpty {
            row.badge = NSMenuItemBadge(string: badge)
        }
        if label != short {row.toolTip=label}
        return row
    }

    private func submenu(_ title:String,icon:String?=nil,detail:String?=nil)->NSMenu {
        let branch=NSMenu(title:title)
        branch.autoenablesItems=false
        branch.font=menu.font
        let full = detail.map { title+"　"+$0 } ?? title
        let item=add(full,icon:icon){}
        if let detail { item.attributedTitle = pairAttributed(title, detail) }
        item.submenu=branch
        return branch
    }

    func menuNeedsUpdate(_ menu:NSMenu) {
        guard menu===self.menu,!isOpen else {return}
        let c=core,nav=navigation
        menu.removeAllItems()
        updateMetrics()
        let header=NSMenuItem()
        header.view=metrics
        menu.addItem(header)
        menu.addItem(.separator())

        if let pause = c.wifiPause {
            section(pause.title)
            if pause.phase == .waiting {
                add("打开 Wi-Fi 登录页",icon:"wifi.exclamationmark"){c.openWiFiLogin()}
                add(pause.resumeTitle,icon:"arrow.clockwise"){c.resumeAfterWiFi(restore:true)}
                if pause.tunnel || pause.systemProxy {
                    add("保持断开，返回 Lanvia"){c.resumeAfterWiFi(restore:false)}
                }
            }
            menu.addItem(.separator())
            add("打开主窗口",icon:"macwindow"){nav.show(.overview)}
            add("退出 Lanvia",icon:"power",key:"q"){nav.quit?()}
            return
        }
        section("代理与出口")
        if c.needsProxyRecovery && !c.systemProxy {
            add("重试恢复系统代理…",icon:"arrow.counterclockwise",enabled:c.canToggleNetwork){c.setSystemProxy(false,recover:true)}
        } else {
            add(c.hasServiceProxyRecovery ? "系统代理（待恢复）":"系统代理",icon:"globe",check:c.systemProxy,enabled:c.canToggleNetwork){
                if c.hasServiceProxyRecovery { c.setSystemProxy(false,recover:true) }
                else { c.setSystemProxy(!c.systemProxy) }
            }
        }
        add(c.tunnelProgress.isEmpty ? "TUN":"TUN · "+c.tunnelProgress,icon:"bolt.shield",check:c.tun,enabled:c.canToggleNetwork){c.toggleTunnel(!c.tun,navigation:nav)}.toolTip=c.tunnelHelp
        if c.ready {policy()}

        menu.addItem(.separator())
        section("企业 VPN")
        vpn()

        let problem = !c.issue.isEmpty ? c.issue : (c.canRepairService ? c.tunnelIssue : (c.effectivePhase == .error ? c.lastError:c.notice))
        if !problem.isEmpty {
            menu.addItem(.separator())
            let info=add(c.canRepairService ? "修复后台网络服务（影响 TUN 与系统代理）…":problem,
                         icon:c.issue.isEmpty && !c.canRepairService && c.effectivePhase != .error ? "info.circle":"exclamationmark.triangle"){
                if c.canRepairService {
                    nav.settingsSearch="TUN"
                    nav.show(.settings)
                } else if c.needsProxyRecovery || c.staleProxyPort > 0 {
                    nav.settingsSearch="恢复系统代理"
                    nav.show(.settings)
                } else {
                    nav.show(.overview)
                }
            }
            info.toolTip=problem
        }

        menu.addItem(.separator())
        section("常用工具")
        add("登录 Wi-Fi…",icon:"wifi.exclamationmark",enabled:c.canPauseForWiFi){nav.requestWiFiLogin()}
        add("复制终端代理命令",icon:"terminal",enabled:c.ready){c.copyShellProxy()}
        add("更新订阅",icon:"arrow.clockwise",enabled:c.canRefresh){c.refreshFeeds()}
        let probe=c.probeChoice
        if !probe.isEmpty {
            let lat = c.latency(probe)
            let latBadge = (lat == "未测速" || lat == "测速中") ? nil : lat
            add("测速 · "+displayExit(probe),icon:"bolt",enabled:!c.busyJobs.bool(probe),badge:latBadge){c.probe([probe])}
        }
        add("网络诊断…",icon:"stethoscope",enabled:c.ready){nav.test(online:true)}
        let curLook = c.preferences.string("appearance").isEmpty ? "system" : c.preferences.string("appearance")
        let lookNames = ["system":"跟随系统","light":"浅色","dark":"深色"]
        let looks = submenu("外观",icon:"circle.lefthalf.filled",detail:lookNames[curLook] ?? "跟随系统")
        for (val, label, ico) in [("system","跟随系统","desktopcomputer"),("light","浅色","sun.max"),("dark","深色","moon")] {
            add(label,to:looks,icon:ico,check:curLook==val,enabled:c.ready){c.setPreference("appearance",val)}
        }

        menu.addItem(.separator())
        add("打开主窗口",icon:"macwindow"){nav.show(nav.page)}
        add("设置…",icon:"gearshape",key:","){nav.settingsSearch="";nav.show(.settings)}
        add("退出 Lanvia",icon:"power",key:"q"){nav.quit?()}
    }

    private func policy() {
        let c=core,nav=navigation
        let modes=submenu("代理模式",icon:"arrow.triangle.branch",detail:Format.kind(c.mode))
        for (kind, ico) in [("rule","checklist"),("global","globe"),("direct","arrow.right")] {
            add(Format.kind(kind),to:modes,icon:ico,check:c.mode==kind){c.setMode(kind)}
        }
        guard !c.nodes.isEmpty else {
            add(c.feeds.isEmpty ? "导入订阅…":"管理订阅…",icon:"tray.and.arrow.down"){
                nav.show(.subscriptions)
                if c.feeds.isEmpty {nav.edit(.feed)}
            }
            return
        }
        if c.usesSelection {
            let choices=submenu(c.selectionLabel,icon:"point.3.connected.trianglepath.dotted",detail:displayExit(c.selected))
            for group in c.groups.prefix(24) {
                add(group.label,to:choices,icon:"square.stack.3d.up",check:c.selected==group.id){c.choose(group.id)}
            }
            if !c.groups.isEmpty {choices.addItem(.separator())}
            for node in c.nodes.prefix(24) {
                let lat = c.latency(node.id)
                let latBadge = (lat == "未测速" || lat == "测速中") ? nil : lat
                add(displayExit(node.id),to:choices,check:c.selected==node.id,badge:latBadge){c.choose(node.id)}
            }
        }
        if c.mode != "direct" {
            for group in c.groups.prefix(3) {
                let path=c.groupPath(group.id)
                let selected=c.groupValue(group)
                let leaf = path.last.map { displayExit($0) } ?? "不可用"
                let members=submenu(group.label,icon:"point.3.connected.trianglepath.dotted",detail:leaf)
                if group.string("kind")=="select" {
                    for id in group.strings("members").prefix(40) {
                        let isNode = c.index.entries[id] != nil && c.groupID(id).isEmpty
                        let lat = isNode ? c.latency(id) : ""
                        let latBadge = (isNode && lat != "未测速" && lat != "测速中") ? lat : nil
                        add(displayExit(id),to:members,check:id==selected,badge:latBadge){c.choose(id,in:group.id)}
                    }
                } else {
                    add(Format.kind(group.string("kind"))+" · "+c.pathLabel(Array(path.dropFirst())),to:members,enabled:false){}
                }
                if !members.items.isEmpty {members.addItem(.separator())}
                add("查看组员…",to:members,icon:"square.grid.2x2"){nav.selectedGroup=group.id;nav.show(.proxy)}
            }
        }
        add("全部节点与策略…",icon:"square.grid.2x2"){nav.selectedGroup=c.firstNodeGroup;nav.show(.proxy)}
    }

    private func vpn() {
        let c=core,nav=navigation
        let profile=c.activeProfile
        let label=profile.isEmpty ? "企业 VPN":"企业 VPN · "+profile.label
        let ok=c.ready && !c.tunChanging && !c.recovery
        let vpnIcon = c.phase == .connected ? "lock.shield.fill" : "building.2"
        if c.profiles.count>1 && !c.isBusy {
            let profiles=submenu(label,icon:vpnIcon,detail:c.phaseLabel)
            for p in c.profiles {add(p.label,to:profiles,check:p.id==profile.id){c.send("current",["id":p.id])}}
            profiles.addItem(.separator())
            add("管理企业 VPN…",to:profiles,icon:"slider.horizontal.3"){nav.show(.vpn)}
        } else if !profile.isEmpty {
            let ip = c.phase == .connected ? c.vpn.string("address") : ""
            let sub = ip.isEmpty ? c.phaseLabel : "已连接 · \(ip)"
            let row = add(label+"　"+sub,icon:vpnIcon){nav.show(.vpn)}
            row.attributedTitle = pairAttributed(label, sub)
        }
        switch c.effectivePhase {
        case .connected:
            add("断开企业 VPN",icon:"xmark.shield",enabled:ok){c.send("disconnect")}
            add("重新认证…",icon:"person.badge.key",enabled:ok){nav.signIn(c.activeProfile,"reconnect")}
        case .otp:
            add(c.awaitingMessage ? "输入验证码…":"输入动态口令…",icon:"key.viewfinder",enabled:ok){nav.enterCode?()}
            add("取消连接",icon:"xmark.circle"){c.send("disconnect")}
        case .connecting:
            add("取消连接",icon:"xmark.circle"){c.send("disconnect")}
        case .error,.off:
            add(profile.isEmpty ? "添加企业 VPN…":c.effectivePhase == .error ? "重新连接企业 VPN…":"连接企业 VPN…",
                icon:profile.isEmpty ? "plus.circle":"lock.shield",enabled:ok){
                nav.signIn(profile)
            }
        }
    }
}
