import AppKit
import SwiftUI

@MainActor extension Core {
    func refreshFeeds() {
        guard canRefresh else {return}
        send("refreshAll")
    }
    var canRefresh:Bool { !tunChanging && feeds.contains{$0.bool("remote") && $0.bool("enabled") && !busyJobs.bool($0.id)} }
    func setMode(_ value:String){
        guard !tunChanging else {return}
        persist { [weak self] in self?.send("mode",["mode":value]) }
    }
    var proxyRecoveryLabel: String? {
        if canCleanStaleProxy { return "待清理" }
        return needsProxyRecovery ? "待恢复" : nil
    }
}

/// 菜单栏控制中心风格（macOS Control Center）磨砂弹出面板，支持全应用同步缩放与内容变动自适应高度。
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
        popover.animates = false
        popover.delegate = self
    }

    func toggle(relativeTo button: NSStatusBarButton) {
        if popover.isShown {
            close()
            return
        }
        let view = StatusPopoverView(
            updates: core.updates,
            close: { [weak self] in self?.close() },
            onResize: { [weak self] in
                DispatchQueue.main.async { self?.rescale() }
            }
        )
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
        let height = min(screen.height - 48, max(ceil(280 * scale), ceil(fit.height)))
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
    @ObservedObject var updates: ApplicationUpdater
    let close: () -> Void
    let onResize: () -> Void

    private var primaryGroup: Fields {
        let id = core.firstNodeGroup
        return core.groups.first { $0.id == id } ?? [:]
    }

    private var layoutFingerprint: String {
        "\(core.mode)-\(core.wifiPause != nil)-\(core.canRepairService)-\(updates.hasReadyUpdate)-\(core.canCleanStaleProxy)-\(core.needsProxyRecovery)-\(core.staleProxyPort)-\(core.nodes.count)-\(primaryGroup.id)-\(!core.notice.isEmpty)"
    }

    var body: some View {
        Group {
            if let pause = core.wifiPause {
                WiFiPauseView(pause: pause)
            } else {
                controls
            }
        }
        .onChange(of: layoutFingerprint) { _, _ in onResize() }
    }

    @ViewBuilder private var controls: some View {
        let rate = meter.snapshot.object("rate")
        let down = Format.value(rate.number("down"))
        let up = Format.value(rate.number("up"))
        let left = Quota(core.primaryFeed).left
        let activeColor = core.tunRefreshing ? Ink.amber : core.networkActive ? Ink.teal : Ink.soft
        let vpnConnected = core.phase == .connected
        let profile = core.activeProfile
        let vpnIP = core.vpn.string("address")

        VStack(alignment: .leading, spacing: 11) {
            // 顶部极简头部：应用图标 + 状态点 + 等宽实时速率
            HStack(alignment: .center, spacing: 8) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable().interpolation(.high).frame(width: 24, height: 24)
                VStack(alignment: .leading, spacing: 1) {
                    Text(Brand.name).font(TypeScale.emphasis.font).foregroundStyle(Ink.primary)
                    HStack(spacing: 5) {
                        Circle().fill(activeColor).frame(width: 6, height: 6)
                        Text(core.tunRefreshing ? core.tunnelProgress : core.networkActive ? "已接管 · \(Format.kind(core.mode))模式" : "待命")
                            .font(TypeScale.caption.font)
                            .foregroundStyle(activeColor)
                    }
                }
                Spacer(minLength: 4)
                HStack(spacing: 10) {
                    Text("↓ \(down.amount) \(down.unit)/s").foregroundStyle(Ink.blue)
                    Text("↑ \(up.amount) \(up.unit)/s").foregroundStyle(Ink.teal)
                }.font(TypeScale.caption.font).lineLimit(1)
            }
            .padding(.horizontal, 2)

            // 醒目行动条：新版就绪或后台服务需同步更新
            if updates.hasReadyUpdate {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.up.circle.fill").font(.system(size: 13)).foregroundStyle(Ink.blue)
                    Text(updates.busy ? updates.status : "Lanvia \(updates.readyVersion) 已就绪")
                        .font(TypeScale.note.font).foregroundStyle(Ink.primary)
                    Spacer(minLength: 4)
                    Button("重启更新") { close(); updates.installNow() }
                        .buttonStyle(PrimaryButtonStyle(compact: true))
                        .disabled(!updates.canRequestRestart)
                }
                .padding(.horizontal, 11).padding(.vertical, 8)
                .background(Ink.blue.opacity(0.09), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Ink.blue.opacity(0.24), lineWidth: 1))
            } else if core.canRepairService {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 12)).foregroundStyle(Ink.amber)
                    Text(core.serviceOutdated ? "后台服务需更新" : "后台服务需修复")
                        .font(TypeScale.note.font).foregroundStyle(Ink.amber).lineLimit(1)
                    Spacer(minLength: 4)
                    Button(core.serviceOutdated ? "更新服务…" : "修复服务…") {
                        close()
                        nav.settingsSearch = ""
                        nav.show(.settings)
                    }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                }
                .padding(.horizontal, 11).padding(.vertical, 8)
                .background(Ink.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Ink.amber.opacity(0.26), lineWidth: 1))
            } else if core.canCleanStaleProxy {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 12)).foregroundStyle(Ink.amber)
                    Text("系统代理存在残留").font(TypeScale.note.font).foregroundStyle(Ink.amber).lineLimit(1)
                    Spacer(minLength: 4)
                    Button("清理残留…") {
                        close()
                        nav.settingsSearch = "恢复系统代理"
                        nav.show(.settings)
                    }
                    .buttonStyle(PrimaryButtonStyle(compact: true))
                }
                .padding(.horizontal, 11).padding(.vertical, 8)
                .background(Ink.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Ink.amber.opacity(0.26), lineWidth: 1))
            } else if core.needsProxyRecovery && !core.systemProxy {
                HStack(spacing: 8) {
                    Image(systemName: "arrow.counterclockwise").font(.system(size: 12, weight: .semibold)).foregroundStyle(Ink.amber)
                    Text("系统代理恢复未完成").font(TypeScale.note.font).foregroundStyle(Ink.amber).lineLimit(1)
                    Spacer(minLength: 4)
                    Button("重试恢复") { core.setSystemProxy(false, recover: true) }
                        .buttonStyle(PrimaryButtonStyle(compact: true))
                        .disabled(!core.canToggleNetwork)
                }
                .padding(.horizontal, 11).padding(.vertical, 8)
                .background(Ink.amber.opacity(0.09), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Ink.amber.opacity(0.26), lineWidth: 1))
            }

            // 系统代理 & TUN 双控制中心磁贴（统一使用 AppSymbol + 柔浅通透底托）
            HStack(spacing: 10) {
                controlTile(
                    icon: AppSymbol.systemProxy,
                    title: "系统代理",
                    subtitle: core.proxyChanging ? "切换中…" : (core.proxyRecoveryLabel ?? (core.systemProxy ? "已开启" : "未开启")),
                    active: core.systemProxy,
                    accent: Ink.blue,
                    busy: core.proxyChanging,
                    disabled: !core.canToggleSystemProxy
                ) {
                    if core.canCleanStaleProxy { close() }
                    core.handleSystemProxyControl(enable: !core.systemProxy, navigation: nav)
                }
                controlTile(
                    icon: core.tun ? AppSymbol.tunActive : AppSymbol.tun,
                    title: "TUN 接管",
                    subtitle: core.tunChanging ? (core.tunnelProgress.isEmpty ? "切换中…" : core.tunnelProgress) : (core.tun ? "已开启" : (core.canRepairService ? "需更新服务" : "未开启")),
                    active: core.tun,
                    accent: core.tunRefreshing ? Ink.amber : Ink.teal,
                    busy: core.tunChanging && !core.tunRefreshing,
                    disabled: !core.canToggleTunnel
                ) {
                    if !core.tun && (core.serviceState == "absent" || core.serviceOutdated) {
                        close()
                        nav.show(.overview)
                        nav.edit(.tunSetup)
                    } else {
                        core.toggleTunnel(!core.tun, navigation: nav)
                    }
                }.help(core.tunnelHelp)
            }

            // 全宽企业 VPN 控制中心模块卡（与侧边栏/总览/VPN 页严格统一使用 AppSymbol.vpn）
            HStack(spacing: 10) {
                IconBadge(
                    symbol: vpnConnected ? AppSymbol.vpnActive : AppSymbol.vpn,
                    color: vpnConnected ? Ink.indigo : Ink.soft,
                    size: 34,
                    iconSize: 15,
                    cornerRadius: 10,
                    active: vpnConnected
                )
                VStack(alignment: .leading, spacing: 2) {
                    Text(profile.isEmpty ? "企业 VPN" : profile.label)
                        .font(TypeScale.emphasis.font).foregroundStyle(Ink.primary).lineLimit(1).truncationMode(.middle)
                    Text(profile.isEmpty ? "添加公司 VPN 配置" : (vpnConnected && !vpnIP.isEmpty ? "已连接 · \(vpnIP)" : core.phaseLabel))
                        .font(TypeScale.caption.font)
                        .foregroundStyle(vpnConnected ? Ink.indigo : core.effectivePhase == .error ? Ink.amber : Ink.soft)
                        .lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 4)
                VPNAction(profile: profile, compact: true)
            }
            .padding(.horizontal, 12).padding(.vertical, 10)
            .background(vpnConnected ? Ink.indigo.opacity(0.08) : Ink.page.opacity(0.88), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(vpnConnected ? Ink.indigo.opacity(0.36) : Ink.stroke.opacity(0.70), lineWidth: 1))

            // 代理模式三段滑块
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
                .disabled(core.tunChanging)
                .padding(3)
                .background(Ink.stroke.opacity(0.45), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }

            // 快捷出口选择卡片（支持规则模式策略组、自动组当前节点、全局模式直切出口）
            if core.ready && !core.nodes.isEmpty && core.mode != "direct" {
                exitPickerCard(left: left)
            }

            // 非服务类异常简短提示
            let problem = !core.issue.isEmpty && !core.canRepairService ? core.issue : (core.effectivePhase == .error ? core.lastError : "")
            if !problem.isEmpty {
                Button {
                    close()
                    if core.needsProxyRecovery || core.staleProxyPort > 0 {
                        nav.settingsSearch = ""
                        nav.show(.settings)
                    } else {
                        nav.show(.overview)
                    }
                } label: {
                    Hint(problem, true)
                }.buttonStyle(.plain)
            }

            // 主窗口关闭时的操作即时反馈（复制终端命令、更新订阅、测速等）
            if !core.notice.isEmpty {
                let warn = core.noticeTone == .warning
                HStack(spacing: 6) {
                    Image(systemName: warn ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(warn ? Ink.amber : Ink.teal)
                    Text(core.notice)
                        .font(TypeScale.caption.font)
                        .foregroundStyle(Ink.primary)
                        .lineLimit(2)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Button { core.dismissNotice() } label: {
                        Image(systemName: "xmark").font(.system(size: 9, weight: .semibold)).foregroundStyle(Ink.soft)
                    }.buttonStyle(.plain).accessibilityLabel("关闭提示")
                }
                .padding(.horizontal, 10).padding(.vertical, 6)
                .background((warn ? Ink.amber : Ink.teal).opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }

            Hairline()

            // 底部极简通透工具栏（纯矢量 SF Symbols 与顶栏严格一致）
            HStack(spacing: 4) {
                Button { core.copyShellProxy() } label: {
                    Image(systemName: AppSymbol.terminal).font(.system(size: 12, weight: .medium))
                }.buttonStyle(GhostButtonStyle(compact: true)).disabled(!core.canCopyShellProxy)
                    .help(core.shellProxyHelp).accessibilityLabel(core.shellProxyTitle)
                Button { core.refreshFeeds() } label: {
                    Image(systemName: AppSymbol.refresh).font(.system(size: 12, weight: .medium))
                }.buttonStyle(GhostButtonStyle(compact: true)).help("更新全部订阅").disabled(!core.canRefresh)
                Button { close(); nav.requestWiFiLogin() } label: {
                    Image(systemName: AppSymbol.wifi).font(.system(size: 12, weight: .medium))
                }.buttonStyle(GhostButtonStyle(compact: true)).help("登录 Wi-Fi（暂停接管）")
                    .accessibilityLabel("登录 Wi-Fi").disabled(!core.canPauseForWiFi)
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
        .padding(14)
        .buttonStyle(ActionButtonStyle())
        .background {
            ZStack {
                VisualEffectView(material: .popover, blendingMode: .behindWindow)
                Ink.canvas.opacity(0.28)
            }
        }
    }

    @ViewBuilder private func exitPickerCard(left: Int?) -> some View {
        let isGlobal = core.mode == "global"
        let g = primaryGroup
        let title = isGlobal ? "全局出口" : (g.isEmpty ? "节点选择" : g.label)
        let isSelect = isGlobal || g.string("kind") == "select"
        let selected = isGlobal ? core.selected : core.groupValue(g)
        let memberIDs: [String] = isGlobal ? (core.groups.map(\.id) + core.nodes.map(\.id)) : g.strings("members")
        let probe = core.probeChoice

        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 6) {
                Text(title).font(TypeScale.emphasis.font).foregroundStyle(Ink.primary).lineLimit(1)
                if let left {
                    Text("余 " + Format.size(left)).font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                }
                Spacer(minLength: 4)
                if !probe.isEmpty {
                    let latColor = core.latencyColor(probe)
                    Button { core.probe([probe]) } label: {
                        HStack(spacing: 3) {
                            Image(systemName: AppSymbol.probe).font(.system(size: 10, weight: .semibold))
                            Text(core.latency(probe)).font(TypeScale.caption.font)
                        }
                        .foregroundStyle(latColor)
                        .padding(.horizontal, 7).padding(.vertical, 3)
                        .background(latColor.opacity(0.11), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    }.buttonStyle(.plain).disabled(core.tunChanging || core.busyJobs.bool(probe)).help("测速当前出口节点")
                }
                Button { close(); nav.selectedGroup = g.id; nav.show(.proxy) } label: {
                    HStack(spacing: 2) {
                        Text("全部")
                        Image(systemName: "chevron.right").font(.system(size: 9, weight: .semibold))
                    }.font(TypeScale.caption.font).foregroundStyle(Ink.blue)
                }.buttonStyle(.plain)
            }
            if isSelect && !memberIDs.isEmpty {
                let slice = QuickExitOptions.menuSlice(all: memberIDs, selected: selected, limit: 18)
                let shown = slice.items
                let rows = (shown.count + 1) / 2
                let grid = LazyVGrid(columns: [GridItem(.flexible(), spacing: 7), GridItem(.flexible(), spacing: 7)], spacing: 7) {
                    ForEach(shown, id: \.self) { id in
                        let chosen = id == selected
                        let entry = core.index.entries[id] ?? [:]
                        let rawName = core.name(id)
                        let isNode = core.index.entries[id] != nil && core.groupID(id).isEmpty
                        let displayName = isNode ? RegionFlag.cleanTitle(rawName) : rawName
                        Button {
                            if isGlobal { core.choose(id) } else { core.choose(id, in: g.id) }
                        } label: {
                            HStack(spacing: 5) {
                                if isNode {
                                    RegionFlagView(region: entry.string("region"), name: rawName, size: 13, fallbackSymbol: AppSymbol.international, fallbackColor: chosen ? .white : Ink.soft)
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
                        }.buttonStyle(.plain).disabled(core.tunChanging).help(rawName)
                    }
                }
                if rows > 3 {
                    ScrollView { grid.padding(.trailing, 2) }.frame(height: 118)
                } else {
                    grid
                }
            } else if !g.isEmpty {
                let path = core.groupPath(g.id)
                let leaf = path.last ?? ""
                HStack(spacing: 6) {
                    Text(Format.kind(g.string("kind"))).font(TypeScale.caption.font).foregroundStyle(Ink.teal)
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(Ink.teal.opacity(0.11), in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                    Text(leaf.isEmpty ? "暂无可用出口" : RegionFlag.cleanTitle(core.name(leaf)))
                        .font(TypeScale.note.font).foregroundStyle(Ink.primary).lineLimit(1).truncationMode(.middle)
                    Spacer()
                    if !leaf.isEmpty {
                        Text(core.latency(leaf)).font(TypeScale.caption.font).foregroundStyle(core.latencyColor(leaf))
                    }
                }
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 11)
        .background(Ink.page.opacity(0.88), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Ink.stroke.opacity(0.70), lineWidth: 1))
    }

    private func controlTile(icon: String, title: String, subtitle: String, active: Bool, accent: Color, busy: Bool, disabled: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 9) {
                Group {
                    if busy {
                        ProgressView().controlSize(.small).frame(width: 34, height: 34)
                    } else {
                        IconBadge(symbol: icon, color: active ? accent : Ink.soft, size: 34, iconSize: 15, cornerRadius: 10, active: active)
                    }
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(TypeScale.emphasis.font).foregroundStyle(Ink.primary).lineLimit(1)
                    Text(subtitle).font(TypeScale.caption.font).foregroundStyle(active ? accent : Ink.soft).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 0)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 11).padding(.vertical, 10)
            .background(active ? accent.opacity(0.10) : Ink.page.opacity(0.88), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(active ? accent.opacity(0.38) : Ink.stroke.opacity(0.70), lineWidth: 1))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .opacity(disabled ? 0.55 : 1)
    }
}

/// macOS 原生菜单栏（AppKit NSMenu）：
/// 严格对齐全应用 AppSymbol 统一图标体系，精简层级至清晰 14 项，杜绝超长节点撑宽与重复前缀。
@MainActor final class StatusMenu:NSObject,NSMenuDelegate {
    let menu=NSMenu(title:Brand.name)
    private let core:Core
    private let navigation:Navigation
    private let metrics=NSView(frame:NSRect(x:0,y:0,width:288,height:52))
    private let dot=NSView(frame:NSRect(x:14,y:32,width:7,height:7))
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

        statusLabel.frame=NSRect(x:27,y:27,width:118,height:17)
        statusLabel.font=TypeScale.emphasis.native
        statusLabel.textColor = .labelColor
        statusLabel.lineBreakMode = .byTruncatingTail

        rateLabel.frame=NSRect(x:144,y:27,width:130,height:17)
        rateLabel.font=TypeScale.caption.native
        rateLabel.alignment = .right
        rateLabel.lineBreakMode = .byTruncatingHead

        todayLabel.frame=NSRect(x:14,y:7,width:130,height:16)
        todayLabel.font=TypeScale.caption.native
        todayLabel.textColor = .secondaryLabelColor
        todayLabel.lineBreakMode = .byTruncatingTail

        quotaLabel.frame=NSRect(x:146,y:7,width:128,height:16)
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

        dot.layer?.backgroundColor=(core.tunRefreshing ? NSColor.systemOrange : active ? NSColor.systemTeal : vpnOn ? NSColor.systemIndigo : NSColor.tertiaryLabelColor).cgColor
        var stateText = active ? (core.tun && core.systemProxy ? "TUN · 代理" : core.tun ? "TUN 已接管" : "代理已接管") : "待命"
        if let waiting = core.tunnelWaitLabel { stateText = waiting }
        if vpnOn && !active { stateText = "VPN 已连接" }
        statusLabel.stringValue = core.wifiPause?.status ?? stateText

        let downStr = "↓ \(Format.size(speeds.number("down")))/s"
        let upStr = "↑ \(Format.size(speeds.number("up")))/s"
        let rateAttr = NSMutableAttributedString(string: downStr, attributes: [
            .font: TypeScale.caption.native,
            .foregroundColor: NSColor.systemBlue
        ])
        rateAttr.append(NSAttributedString(string: "  ", attributes: [.font: TypeScale.caption.native]))
        rateAttr.append(NSAttributedString(string: upStr, attributes: [
            .font: TypeScale.caption.native,
            .foregroundColor: NSColor.systemTeal
        ]))
        rateLabel.attributedStringValue = rateAttr
        rateLabel.setAccessibilityLabel("下载 \(Format.size(speeds.number("down")))/s，上传 \(Format.size(speeds.number("up")))/s")

        todayLabel.stringValue = "今日 \(Format.size(snapshot.object("today").bytes))"
        quotaLabel.stringValue = left == nil ? "" : "剩余 \(Format.size(left!))"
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
        let cfg = NSImage.SymbolConfiguration(pointSize: 13, weight: .regular)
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

    private func trim(_ text: String, max: Int) -> String {
        guard text.count > max else { return text }
        return String(text.prefix(max - 1)) + "…"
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

    /// 构造「主标题 + 全角空格 + 限长柔和副值」的原生双色标题，防止超长节点名撑宽整个菜单。
    private func pairAttributed(_ lead:String,_ detail:String)->NSAttributedString {
        let shortLead = trim(lead, max: 18)
        let shortDetail = trim(detail, max: 18)
        let attr = NSMutableAttributedString(string: shortLead, attributes: [
            .font: TypeScale.body.native,
            .foregroundColor: NSColor.labelColor
        ])
        attr.append(NSAttributedString(string: "　"+shortDetail, attributes: [
            .font: TypeScale.note.native,
            .foregroundColor: NSColor.secondaryLabelColor
        ]))
        return attr
    }

    @discardableResult private func add(_ title:String,to parent:NSMenu?=nil,icon:String?=nil,check:Bool=false,
                        enabled:Bool=true,key:String="",badge:String?=nil,_ action:@escaping Action)->NSMenuItem {
        let label=title.split(whereSeparator:\.isNewline).joined(separator:" ")
        let short=trim(label, max: 30)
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

    private func submenu(_ title:String,to parent:NSMenu?=nil,icon:String?=nil,detail:String?=nil)->NSMenu {
        let branch=NSMenu(title:title)
        branch.autoenablesItems=false
        branch.font=menu.font
        let full = detail.map { trim(title, max: 18)+"　"+trim($0, max: 18) } ?? trim(title, max: 26)
        let item=add(full,to:parent,icon:icon){}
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
                if pause.problem == .offline {
                    add(pause.resumeTitle,icon:AppSymbol.refresh){c.resumeAfterWiFi(restore:true)}
                    add("打开 Wi-Fi 登录页",icon:AppSymbol.wifi){c.openWiFiLogin()}
                } else {
                    add("打开 Wi-Fi 登录页",icon:AppSymbol.wifi){c.openWiFiLogin()}
                    add(pause.resumeTitle,icon:AppSymbol.refresh){c.resumeAfterWiFi(restore:true)}
                }
                if pause.tunnel || pause.systemProxy {
                    add("保持断开，返回 Lanvia"){c.resumeAfterWiFi(restore:false)}
                }
            }
            menu.addItem(.separator())
            add("打开主窗口",icon:"macwindow"){nav.show(.overview)}
            add("退出 Lanvia",icon:"power",key:"q"){nav.quit?()}
            return
        }

        // 顶部醒目待办短动作（新版更新 / 后台服务更新 / 系统代理残留）
        if c.updates.hasReadyUpdate {
            let label = c.updates.busy ? c.updates.status : "更新至 \(c.updates.readyVersion) 并重启…"
            add(label, icon:"arrow.up.circle", enabled:c.updates.canRequestRestart){c.updates.installNow()}
            menu.addItem(.separator())
        } else if c.canRepairService {
            let shortTitle = c.serviceOutdated ? "后台服务需同步更新…" : "修复后台网络服务…"
            let row = add(shortTitle,icon:"exclamationmark.triangle"){
                nav.settingsSearch = ""
                nav.show(.settings)
            }
            row.toolTip = c.serviceSummary
            menu.addItem(.separator())
        } else if c.canCleanStaleProxy {
            let row = add("清理系统代理残留…",icon:"exclamationmark.triangle"){
                nav.settingsSearch = "恢复系统代理"
                nav.show(.settings)
            }
            row.toolTip = c.cleanStaleProxyConfirmationText
            menu.addItem(.separator())
        } else if c.needsProxyRecovery && !c.systemProxy {
            let row = add("恢复系统代理…",icon:"arrow.counterclockwise",enabled:c.canToggleNetwork){
                c.setSystemProxy(false,recover:true)
            }
            row.toolTip = c.proxyRecoveryMessage
            menu.addItem(.separator())
        }

        section("代理与出口")
        let proxyTitle = c.proxyRecoveryLabel.map { "系统代理（\($0)）" } ?? "系统代理"
        add(proxyTitle,icon:AppSymbol.systemProxy,check:c.systemProxy,enabled:c.canToggleSystemProxy){
            c.handleSystemProxyControl(enable: !c.systemProxy, navigation: nav)
        }
        let enableTunnel = !c.tun
        add(c.tunnelProgress.isEmpty ? "TUN 接管":"TUN · "+c.tunnelProgress,icon:AppSymbol.tun,check:c.tun,enabled:c.canToggleTunnel){
            c.toggleTunnel(enableTunnel,navigation:nav)
        }.toolTip=c.tunnelHelp
        if c.ready {policy()}

        menu.addItem(.separator())
        section("企业 VPN")
        vpn()

        menu.addItem(.separator())
        section("常用工具")
        add(c.shellProxyTitle,icon:AppSymbol.terminal,enabled:c.canCopyShellProxy){c.copyShellProxy()}.toolTip = c.shellProxyHelp
        add("更新订阅",icon:AppSymbol.refresh,enabled:c.canRefresh){c.refreshFeeds()}
        if c.feedRefreshNoticeToken == c.noticeToken && !c.notice.isEmpty {
            add(c.notice, icon:c.noticeTone == .warning ? "exclamationmark.triangle" : "checkmark.circle", enabled:false) {}
        }
        add("登录 Wi-Fi…",icon:AppSymbol.wifi,enabled:c.canPauseForWiFi){nav.requestWiFiLogin()}
        let more = submenu("更多工具",icon:"ellipsis.circle")
        let probe=c.probeChoice
        if !probe.isEmpty {
            let lat = c.latency(probe)
            let latBadge = (lat == "未测速" || lat == "测速中") ? nil : lat
            add("测速当前节点 · "+trim(displayExit(probe), max: 14),to:more,icon:AppSymbol.probe,enabled:!c.tunChanging && !c.busyJobs.bool(probe),badge:latBadge){c.probe([probe])}
        }
        add("网络诊断与匹配测试…",to:more,icon:AppSymbol.diagnostics,enabled:c.ready){nav.test(online:true)}

        menu.addItem(.separator())
        add("打开主窗口",icon:"macwindow"){nav.show(nav.page)}
        add("设置…",icon:AppSymbol.settings,key:","){nav.settingsSearch="";nav.show(.settings)}
        add("退出 Lanvia",icon:"power",key:"q"){nav.quit?()}
    }

    private func policy() {
        let c=core,nav=navigation
        let modes=submenu("代理模式",icon:AppSymbol.rules,detail:Format.kind(c.mode))
        for (kind, ico) in [("rule","checklist"),("global",AppSymbol.international),("direct",AppSymbol.domestic)] {
            add(Format.kind(kind),to:modes,icon:ico,check:c.mode==kind,enabled:!c.tunChanging){c.setMode(kind)}
        }
        guard !c.nodes.isEmpty else {
            add(c.feeds.isEmpty ? "导入订阅…":"管理订阅…",icon:AppSymbol.subscription){
                nav.show(.subscriptions)
                if c.feeds.isEmpty {nav.edit(.feed)}
            }
            return
        }
        if c.mode == "direct" { return }
        if c.mode == "global" || c.usesSelection {
            let choices=submenu(c.selectionLabel,icon:AppSymbol.international,detail:displayExit(c.selected))
            let groupSlice = QuickExitOptions.menuSlice(all: c.groups.map(\.id), selected: c.selected, limit: 24)
            let nodeSlice = QuickExitOptions.menuSlice(all: c.nodes.map(\.id), selected: c.selected, limit: 24)
            for gid in groupSlice.items {
                add(c.name(gid),to:choices,icon:AppSymbol.subscription,check:c.selected==gid,enabled:!c.tunChanging){c.choose(gid)}
            }
            if !groupSlice.items.isEmpty {choices.addItem(.separator())}
            for nid in nodeSlice.items {
                let lat = c.latency(nid)
                let latBadge = (lat == "未测速" || lat == "测速中") ? nil : lat
                add(displayExit(nid),to:choices,check:c.selected==nid,enabled:!c.tunChanging,badge:latBadge){c.choose(nid)}
            }
            if c.mode == "global" { return }
        }

        // 规则模式：最多平铺 2 个核心手动选择策略组，其余与自动组收纳进「更多策略组」，保持菜单克制精炼。
        let selectGroups = c.groups.filter { $0.string("kind") == "select" }
        let primaryGroups = Array(selectGroups.prefix(2))
        let primaryIDs = Set(primaryGroups.map(\.id))
        let extraGroups = c.groups.filter { !primaryIDs.contains($0.id) }

        for group in primaryGroups {
            populateGroupSubmenu(group, in: menu)
        }
        if !extraGroups.isEmpty {
            let overflow = submenu("更多策略组 (\(extraGroups.count))",icon:AppSymbol.overview)
            for group in extraGroups.prefix(24) {
                populateGroupSubmenu(group, in: overflow)
            }
            overflow.addItem(.separator())
            add("查看全部节点与策略…",to:overflow,icon:AppSymbol.international){nav.selectedGroup=c.firstNodeGroup;nav.show(.proxy)}
        }
    }

    private func populateGroupSubmenu(_ group: Fields, in parent: NSMenu) {
        let c = core, nav = navigation
        let path = c.groupPath(group.id)
        let selected = c.groupValue(group)
        let leaf = path.last.map { displayExit($0) } ?? "不可用"
        let members = submenu(group.label, to: parent, icon: AppSymbol.international, detail: leaf)
        let nodeIDs = group.strings("members").filter { c.index.entries[$0] != nil && c.groupID($0).isEmpty }
        if !nodeIDs.isEmpty {
            add("测速本组节点", to: members, icon: AppSymbol.probe, enabled: !c.tunChanging && c.busyJobs.isEmpty) {
                c.probe(nodeIDs)
            }
            members.addItem(.separator())
        }
        if group.string("kind") == "select" {
            let slice = QuickExitOptions.menuSlice(all: group.strings("members"), selected: selected, limit: 36)
            for id in slice.items {
                let isNode = c.index.entries[id] != nil && c.groupID(id).isEmpty
                let lat = isNode ? c.latency(id) : ""
                let latBadge = (isNode && lat != "未测速" && lat != "测速中") ? lat : nil
                add(displayExit(id), to: members, check: id == selected, enabled: !c.tunChanging, badge: latBadge) { c.choose(id, in: group.id) }
            }
        } else {
            add(Format.kind(group.string("kind")) + " · " + c.pathLabel(Array(path.dropFirst())), to: members, enabled: false) {}
        }
        if !members.items.isEmpty { members.addItem(.separator()) }
        add("在主窗口查看全部节点…", to: members, icon: "arrow.up.forward.square") {
            nav.selectedGroup = group.id
            nav.show(.proxy)
        }
    }

    private func vpn() {
        let c=core,nav=navigation
        let profile=c.activeProfile
        let title=profile.isEmpty ? "尚未配置" : profile.label
        let ok=c.ready && !c.tunChanging && !c.recovery
        let vpnIcon = c.phase == .connected ? AppSymbol.vpnActive : AppSymbol.vpn
        if c.profiles.count>1 && !c.isBusy {
            let profiles=submenu(title,icon:vpnIcon,detail:c.phaseLabel)
            for p in c.profiles {add(p.label,to:profiles,check:p.id==profile.id,enabled:ok){c.send("current",["id":p.id])}}
            profiles.addItem(.separator())
            add("管理配置…",to:profiles,icon:AppSymbol.vpn){nav.show(.vpn)}
        } else if !profile.isEmpty {
            let ip = c.phase == .connected ? c.vpn.string("address") : ""
            let sub = ip.isEmpty ? c.phaseLabel : ip
            let row = add(title+"　"+sub,icon:vpnIcon,check:c.phase == .connected){nav.show(.vpn)}
            row.attributedTitle = pairAttributed(title, sub)
        }
        switch c.effectivePhase {
        case .connected:
            add("重新认证…",icon:"person.badge.key",enabled:ok){nav.signIn(c.activeProfile,"reconnect")}
            add("断开连接",icon:"xmark.circle",enabled:ok || c.tunRefreshing){c.send("disconnect")}
        case .otp:
            add(c.awaitingMessage ? "输入验证码…":"输入动态口令…",icon:"key.viewfinder",enabled:ok){nav.enterCode?()}
            add("取消连接",icon:"xmark.circle"){c.send("disconnect")}
        case .connecting:
            add("取消连接",icon:"xmark.circle"){c.send("disconnect")}
        case .error:
            add(profile.isEmpty ? "添加配置…" : "重新连接…",
                icon: profile.isEmpty ? "plus.circle" : AppSymbol.vpn, enabled: ok) {
                nav.signIn(profile)
            }
            add("断开连接", icon: "xmark.circle", enabled: c.ready) { c.send("disconnect") }
        case .off:
            add(profile.isEmpty ? "添加配置…" : "连接…",
                icon: profile.isEmpty ? "plus.circle" : AppSymbol.vpn, enabled: ok) {
                nav.signIn(profile)
            }
        }
    }
}
