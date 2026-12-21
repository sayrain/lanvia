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
    var canToggleNetwork:Bool {ready && !proxyChanging && !tunChanging && !recovery && !networkServiceChanging}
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
        popover.animates = true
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
        let id = core.firstGroup
        return core.groups.first { $0.id == id } ?? [:]
    }

    var body: some View {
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
                        .foregroundStyle(vpnConnected ? Ink.indigo : core.phase == .error ? Ink.amber : Ink.soft)
                        .lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 4)
                VPNAction(profile: profile, compact: true)
            }
            .padding(.horizontal, 12).padding(.vertical, 10)
            .background(vpnConnected ? Ink.indigo.opacity(0.09) : Ink.page.opacity(0.82), in: RoundedRectangle(cornerRadius: 13, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 13, style: .continuous).strokeBorder(vpnConnected ? Ink.indigo.opacity(0.40) : Ink.stroke.opacity(0.75), lineWidth: 1))

            // 代理模式分段胶囊
            if core.ready {
                Picker("代理模式", selection: Binding(get: { core.mode }, set: { core.setMode($0) })) {
                    Text("规则").tag("rule")
                    Text("全局").tag("global")
                    Text("直连").tag("direct")
                }.pickerStyle(.segmented).labelsHidden()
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
                                    .background(chosen ? Ink.blue : Ink.subtle.opacity(0.9), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                                    .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(chosen ? Ink.blue : Ink.stroke.opacity(0.65), lineWidth: 1))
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
                .padding(.horizontal, 12).padding(.vertical, 10)
                .background(Ink.page.opacity(0.84), in: RoundedRectangle(cornerRadius: 13, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 13, style: .continuous).strokeBorder(Ink.stroke.opacity(0.75), lineWidth: 1))
            }

            let problem = !core.issue.isEmpty ? core.issue : (core.canRepairService ? core.tunnelIssue : (core.phase == .error ? core.lastError : core.notice))
            let warn = !core.issue.isEmpty || core.canRepairService || core.phase == .error
            if !problem.isEmpty {
                Button {
                    close()
                    if core.canRepairService || problem.contains("TUN") || problem.contains("网络服务") || problem.contains("修复服务") {
                        nav.settingsSearch = "TUN"
                        nav.show(.settings)
                    } else if core.hasRecovery && !core.systemProxy {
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
                Ink.canvas.opacity(0.72)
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
            .background(active ? accent.opacity(0.12) : Ink.page.opacity(0.84), in: RoundedRectangle(cornerRadius: 13, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 13, style: .continuous).strokeBorder(active ? accent.opacity(0.45) : Ink.stroke.opacity(0.75), lineWidth: 1))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .opacity(disabled ? 0.55 : 1)
    }
}

/// Leave anchoring, focus, vibrancy, submenus, dismissal and keyboard
/// navigation to AppKit. Only the read-only rate summary uses a custom view.
@MainActor final class StatusMenu:NSObject,NSMenuDelegate {
    let menu=NSMenu(title:Brand.name)
    private let core:Core
    private let navigation:Navigation
    private let metrics=NSView(frame:NSRect(x:0,y:0,width:272,height:48))
    private let rate=NSTextField(labelWithString:"")
    private let total=NSTextField(labelWithString:"")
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
        for (label,y,style) in [(rate,24,TypeScale.name),(total,4,TypeScale.note)] {
            label.frame=NSRect(x:18,y:y,width:238,height:19)
            label.lineBreakMode = .byTruncatingTail
            label.autoresizingMask=[.width]
            label.font=style.native
            label.textColor=label===rate ? .labelColor:.secondaryLabelColor
            metrics.addSubview(label)
        }
    }
    func updateMetrics() {
        let snapshot=core.traffic
        let speeds=snapshot.object("rate")
        let left=Quota(core.primaryFeed).left
        rate.stringValue="↓ "+Format.size(speeds.number("down"))+"/s      ↑ "+Format.size(speeds.number("up"))+"/s"
        rate.setAccessibilityLabel("下载 "+Format.size(speeds.number("down"))+"/s，上传 "+Format.size(speeds.number("up"))+"/s")
        total.stringValue="今日 "+Format.size(snapshot.object("today").bytes)+"     "+(left==nil ? "暂无套餐用量":"剩余 "+Format.size(left))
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
    @discardableResult private func add(_ title:String,to parent:NSMenu?=nil,check:Bool=false,
                        enabled:Bool=true,key:String="",_ action:@escaping Action)->NSMenuItem {
        let label=title.split(whereSeparator:\.isNewline).joined(separator:" ")
        let short=label.count>26 ? String(label.prefix(25))+"…":label
        let row=(parent ?? menu).addItem(withTitle:short,action:#selector(performEntry(_:)),keyEquivalent:key)
        row.target=self
        row.representedObject=action
        row.state=check ? .on:.off
        row.isEnabled=enabled
        if label != short {row.toolTip=label}
        return row
    }
    private func submenu(_ title:String)->NSMenu {
        let branch=NSMenu(title:title)
        branch.autoenablesItems=false
        branch.font=menu.font
        let item=add(title){}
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
        add("系统代理",check:c.systemProxy,enabled:c.canToggleNetwork){c.setSystemProxy(!c.systemProxy)}
        add(c.tunnelProgress.isEmpty ? "TUN":"TUN · "+c.tunnelProgress,check:c.tun,enabled:c.canToggleNetwork){c.toggleTunnel(!c.tun,navigation:nav)}.toolTip=c.tunnelHelp
        if c.ready {policy()}
        menu.addItem(.separator())
        vpn()
        let problem = !c.issue.isEmpty ? c.issue : (c.canRepairService ? c.tunnelIssue : (c.phase == .error ? c.lastError:c.notice))
        if !problem.isEmpty {
            let info=add(c.canRepairService ? "修复后台网络服务（影响 TUN 与系统代理）…":problem){
                if c.canRepairService {
                    nav.settingsSearch="TUN"
                    nav.show(.settings)
                } else {
                    nav.show(.overview)
                }
            }
            info.toolTip=problem
            info.image=NSImage(systemSymbolName:c.issue.isEmpty && !c.canRepairService && c.phase != .error ? "info.circle":"exclamationmark.triangle",accessibilityDescription:nil)
        }
        menu.addItem(.separator())
        add("复制终端代理命令",enabled:c.ready){c.copyShellProxy()}
        add("更新订阅",enabled:c.canRefresh){c.refreshFeeds()}
        let probe=c.probeChoice
        if !probe.isEmpty {
            add("测速 · "+c.name(probe),enabled:!c.busyJobs.bool(probe)){c.probe([probe])}
        }
        add("网络诊断…",enabled:c.ready){nav.test(online:true)}
        let curLook = c.preferences.string("appearance").isEmpty ? "system" : c.preferences.string("appearance")
        let looks = submenu("外观")
        for (val, label) in [("system","跟随系统"),("light","浅色"),("dark","深色")] {
            add(label,to:looks,check:curLook==val,enabled:c.ready){c.setPreference("appearance",val)}
        }
        menu.addItem(.separator())
        add("打开主窗口"){nav.show(nav.page)}
        add("设置…",key:","){nav.settingsSearch="";nav.show(.settings)}
        add("退出 Lanvia",key:"q"){nav.quit?()}
    }
    private func policy() {
        let c=core,nav=navigation
        let modes=submenu("代理模式　"+Format.kind(c.mode))
        for kind in ["rule","global","direct"] {
            add(Format.kind(kind),to:modes,check:c.mode==kind){c.setMode(kind)}
        }
        guard !c.nodes.isEmpty else {
            add(c.feeds.isEmpty ? "导入订阅…":"管理订阅…"){
                nav.show(.subscriptions)
                if c.feeds.isEmpty {nav.edit(.feed)}
            }
            return
        }
        if c.usesSelection {
            let choices=submenu(c.selectionLabel+"　"+c.name(c.selected))
            for group in c.groups.prefix(24) {
                add(group.label,to:choices,check:c.selected==group.id){c.choose(group.id)}
            }
            if !c.groups.isEmpty {choices.addItem(.separator())}
            for node in c.nodes.prefix(24) {
                let flag = RegionFlag.flag(region:node.string("region"),name:node.label)
                let label = flag.map { $0 + " " + RegionFlag.cleanTitle(node.label) } ?? node.label
                add(label,to:choices,check:c.selected==node.id){c.choose(node.id)}
            }
        }
        if c.mode != "direct" {
            for group in c.groups.prefix(3) {
                let path=c.groupPath(group.id)
                let selected=c.groupValue(group)
                let label=group.label+"　"+(path.last.map{c.name($0)} ?? "不可用")
                let members=submenu(label)
                if group.string("kind")=="select" {
                    for id in group.strings("members").prefix(40) {
                        let raw = c.name(id)
                        let entry = c.index.entries[id] ?? [:]
                        let isNode = c.index.entries[id] != nil && c.groupID(id).isEmpty
                        let display = isNode ? (RegionFlag.flag(region:entry.string("region"),name:raw).map { $0 + " " + RegionFlag.cleanTitle(raw) } ?? raw) : raw
                        add(display,to:members,check:id==selected){c.choose(id,in:group.id)}
                    }
                } else {
                    add(Format.kind(group.string("kind"))+" · "+c.pathLabel(Array(path.dropFirst())),to:members,enabled:false){}
                }
                if !members.items.isEmpty {members.addItem(.separator())}
                add("查看组员…",to:members){nav.selectedGroup=group.id;nav.show(.proxy)}
            }
        }
        add("全部节点与策略…"){nav.selectedGroup=c.firstGroup;nav.show(.proxy)}
    }
    private func vpn() {
        let c=core,nav=navigation
        let profile=c.activeProfile
        let label=profile.isEmpty ? "企业 VPN":"企业 VPN · "+profile.label
        let ok=c.ready && !c.tunChanging && !c.recovery
        if c.profiles.count>1 && !c.isBusy {
            let profiles=submenu(label)
            for p in c.profiles {add(p.label,to:profiles,check:p.id==profile.id){c.send("current",["id":p.id])}}
            profiles.addItem(.separator())
            add("管理企业 VPN…",to:profiles){nav.show(.vpn)}
        } else if !profile.isEmpty {
            add(label+" · "+c.phaseLabel){nav.show(.vpn)}
        }
        switch c.phase {
        case .connected:
            add("断开企业 VPN",enabled:ok){c.send("disconnect")}
            add("重新认证…",enabled:ok){nav.signIn(c.activeProfile,"reconnect")}
        case .otp:
            add(c.awaitingMessage ? "输入验证码…":"输入动态口令…",enabled:ok){nav.enterCode?()}
            add("取消连接"){c.send("disconnect")}
        case .connecting: add("取消连接"){c.send("disconnect")}
        case .error,.off:
            add(profile.isEmpty ? "添加企业 VPN…":c.phase == .error ? "重新连接企业 VPN…":"连接企业 VPN…",enabled:ok){
                nav.signIn(c.current)
            }
        }
    }
}
