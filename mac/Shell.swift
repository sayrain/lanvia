import SwiftUI
import AppKit

private struct ActiveConnections:View {
    @EnvironmentObject var meter:TrafficData
    var badge=false
    var body:some View {
        let count=meter.snapshot.number("active")
        if badge {
            if count>0 {Pill(String(count))}
        } else {
            StatusMark("\(count) 个活跃连接",count>0 ? Ink.teal:Ink.soft)
        }
    }
}

private struct CloseConnectionsButton:View {
    @EnvironmentObject var meter:TrafficData
    @EnvironmentObject var nav:Navigation
    var body:some View {
        Button("全部断开", role: .destructive) { nav.closeConnectionsPrompt = true }
            .disabled(meter.snapshot.number("active") == 0)
    }
}

private struct SidebarRow:View {
    @EnvironmentObject var nav:Navigation
    @EnvironmentObject var core:Core
    let page:Page
    @ViewState private var hover=false
    var body:some View {
        let active = page.isActivity ? nav.page.isActivity : nav.page == page
        let title = page.isActivity ? "网络活动" : page.label
        let symbol = page.isActivity ? "waveform.path.ecg" : page.icon
        Button {
            if page.isActivity {
                if !nav.page.isActivity { nav.page = .connections }
            } else {
                nav.page = page
            }
        } label:{
            HStack(spacing:10) {
                Image(systemName:symbol).font(.system(size:14,weight:active ? .medium:.regular))
                    .frame(width:20).foregroundStyle(active ? Ink.blue:Ink.soft)
                Text(title).font(active ? TypeScale.emphasis.font:TypeScale.name.font)
                    .foregroundStyle(active ? Ink.blue:Ink.primary)
                Spacer(minLength:0)
                if page.isActivity {ActiveConnections(badge:true)}
                if page == .vpn {
                    if core.phase == .connected {
                        Circle().fill(Ink.indigo).frame(width:7,height:7).accessibilityLabel("已连接")
                    } else if core.effectivePhase == .error || core.phase == .otp {
                        Image(systemName:core.phase == .otp ? "key":"exclamationmark.circle")
                            .font(.system(size:12)).foregroundStyle(Ink.amber).accessibilityLabel(core.phaseLabel)
                    }
                }
            }.padding(.horizontal,11).frame(height:36)
            .background(active ? Ink.active : hover ? Ink.stroke.opacity(0.55):.clear,in:RoundedRectangle(cornerRadius:8,style:.continuous))
            .contentShape(Rectangle())
        }.buttonStyle(.plain).onHover{hover=$0}
            .accessibilityAddTraits(active ? [.isSelected]:[]).accessibilityIdentifier("page."+page.rawValue)
    }
}
private struct SidebarRate:View {
    @EnvironmentObject var meter:TrafficData
    var body:some View {
        let rate=meter.snapshot.object("rate")
        let down=Format.value(rate.number("down"),decimals:0)
        let up=Format.value(rate.number("up"),decimals:0)
        HStack(spacing:8) {
            Text("↓ \(down.amount)\(down.unit)/s").foregroundStyle(Ink.blue)
            Spacer(minLength:2)
            Text("↑ \(up.amount)\(up.unit)/s").foregroundStyle(Ink.teal)
        }.font(TypeScale.caption.font).lineLimit(1)
    }
}
struct Sidebar:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    var body:some View {
        VStack(alignment:.leading,spacing:3) {
            HStack(spacing:9) {
                Image(nsImage:NSApp.applicationIconImage).resizable().interpolation(.high).frame(width:34,height:34)
                VStack(alignment:.leading,spacing:1) {
                    Text(Brand.name).font(TypeScale.brand.font)
                    Text(connectionLabel)
                        .font(TypeScale.caption.font).foregroundStyle(statusColor)
                }
            }.padding(.leading,6).padding(.top,44).padding(.bottom,18).accessibilityElement(children:.combine)
            ForEach(Page.primarySidebar) {SidebarRow(page:$0)}
            Spacer(minLength:4)
            SidebarRow(page:.settings)
            Hairline().padding(.horizontal,8).padding(.vertical,9)
            VStack(alignment:.leading,spacing:6) {
                HStack(spacing:7) {
                    Circle().fill(statusColor).frame(width:7,height:7)
                    Text(status).font(TypeScale.note.font).foregroundStyle(Ink.primary).lineLimit(1)
                    Spacer(minLength:0)
                    if core.phase == .connected {
                        Image(systemName:AppSymbol.vpnActive).font(.system(size:11)).foregroundStyle(Ink.indigo).help("企业 VPN 已连接")
                    }
                }
                SidebarRate()
            }.padding(.horizontal,10).padding(.vertical,9)
                .background(Ink.page.opacity(0.85),in:RoundedRectangle(cornerRadius:10,style:.continuous))
                .overlay(RoundedRectangle(cornerRadius:10,style:.continuous).strokeBorder(Ink.stroke.opacity(0.9),lineWidth:1))
                .padding(.bottom,14)
        }.padding(.horizontal,12).frame(width:194)
            .background {
                ZStack {
                    VisualEffectView(material:.sidebar,blendingMode:.behindWindow)
                    Ink.side.opacity(0.72)
                }
            }
    }
    private var connectionLabel: String {
        if let pause = core.wifiPause { return pause.status }
        if let waiting = core.tunnelWaitLabel { return waiting }
        if core.tun { return core.systemProxy ? "TUN · 系统代理" : "TUN 接管中" }
        return core.systemProxy ? "系统代理中" : "待命"
    }
    var status:String {
        if let pause = core.wifiPause {return pause.status}
        if !core.ready {return core.issue.isEmpty ? "正在启动":"内核不可用"}
        if core.recovery {return "待核对配置"}
        if let waiting = core.tunnelWaitLabel { return waiting }
        if !core.networkActive {return "未接管流量"}
        return Format.kind(core.mode)+"模式"
    }
    var statusColor:Color {
        if core.recovery || !core.ready || core.tunRefreshing {return Ink.amber}
        return core.networkActive ? Ink.teal:Ink.soft.opacity(0.55)
    }
}

// Present on the frontmost sheet when one is open. Dismissing the editor
// would clear its input and discard any pending import before confirmation.
private struct WiFiLoginConfirmation: ViewModifier {
    @EnvironmentObject var core: Core
    @EnvironmentObject var nav: Navigation
    let inSheet: Bool

    func body(content: Content) -> some View {
        let presented = Binding(
            get: { nav.confirmWiFiLogin && (nav.editor != nil) == inSheet },
            set: { nav.confirmWiFiLogin = $0 }
        )
        content.alert("暂停 Lanvia 并打开 Wi-Fi 登录页？", isPresented: presented) {
            Button("取消", role: .cancel) {}
            Button("暂停并登录") { nav.proceedWithWiFiLogin(core) }
                .disabled(!core.canPauseForWiFi)
        } message: {
            let warning = inSheet || nav.unsavedPort ? "当前未保存的输入将丢失。" : ""
            Text(warning + "将断开企业 VPN、系统代理和 TUN。暂停期间，其他应用可能直接联网。登录后请手动恢复，企业 VPN 需重新连接。")
        }
    }
}

struct RootView:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    var body:some View {
        HStack(spacing:0) {
            Sidebar().disabled(core.wifiPause != nil)
            Separator()
            VStack(alignment:.leading,spacing:0) {
                HStack(spacing:10) {
                    Text(nav.page.isActivity ? "网络活动" : nav.page.label).font(TypeScale.title.font).accessibilityAddTraits(.isHeader)
                    if nav.page.isActivity {
                        Picker("网络活动",selection:Binding(get:{nav.page},set:{nav.page=$0})) {
                            ForEach(Page.activityTabs) {tab in Text(tab.shortLabel).tag(tab)}
                        }.pickerStyle(.segmented).labelsHidden().frame(width:248).padding(.leading,6)
                    }
                    Spacer()
                    header.font(TypeScale.body.font).disabled(!core.ready || core.wifiPause != nil)
                }.padding(.horizontal,24).frame(height:60).background(Ink.page)
                Hairline()
                ZStack(alignment:.bottom) {
                    VStack(alignment:.leading,spacing:nav.page == .overview ? 8 : 14) {
                        IssueStrip(updates: core.updates)
                        if let pause = core.wifiPause {
                            WiFiPauseView(pause: pause)
                                .frame(maxWidth:.infinity,maxHeight:.infinity)
                        } else if !core.ready {
                            if core.issue.isEmpty { ProgressView("正在启动内核").frame(maxWidth:.infinity,maxHeight:.infinity) }
                            else {EmptyState("exclamationmark.shield","未启动网络服务",core.issue)}
                        } else {
                            content.frame(maxWidth:.infinity,maxHeight:.infinity,alignment:.topLeading)
                        }
                    }.padding(.horizontal,24)
                        .padding(.top,nav.page == .overview ? 6 : 18)
                        .padding(.bottom,nav.page == .overview ? 10 : 15)
                    NoticeToast().padding(.bottom,14)
                }
            }.background(Ink.canvas).buttonStyle(ActionButtonStyle())
        }.font(TypeScale.body.font).foregroundStyle(Ink.primary).ignoresSafeArea()
        .modifier(WiFiLoginConfirmation(inSheet: false))
        .sheet(item:$nav.editor,onDismiss:{
            if core.ready {core.send("discard")}
            core.sheetIssue = ""
            nav.dismiss()
        }) { editor in
            sheet(editor).scaledInterface(core.zoom).font(TypeScale.body.font).foregroundStyle(Ink.primary)
                .modifier(WiFiLoginConfirmation(inSheet: true)).environmentObject(core).environmentObject(nav)
        }
    }
    @ViewBuilder var header:some View {
        switch nav.page {
        case .overview:
            ModePicker()
            NetworkSwitches()
            HStack(spacing:4) {
                IconButton(core.wifiPause != nil ? AppSymbol.wifiAlert : AppSymbol.wifi, "登录 Wi-Fi（暂停接管）"){nav.requestWiFiLogin()}
                    .disabled(!core.canPauseForWiFi)
                IconButton(AppSymbol.terminal,core.shellProxyHelp){core.copyShellProxy()}
                    .disabled(!core.canCopyShellProxy)
            }
        case .proxy:
            ModePicker()
            if !core.nodes.isEmpty {
                Button { nav.proxyProbeSignal &+= 1 } label: {
                    Label("一键测速", systemImage: AppSymbol.probe)
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(core.tunChanging || !core.busyJobs.isEmpty)
                Picker("视图样式", selection: $nav.proxyGrid) {
                    Image(systemName: "square.grid.2x2").tag(true).help("卡片网格")
                    Image(systemName: "list.bullet").tag(false).help("列表视图")
                }.pickerStyle(.segmented).labelsHidden().frame(width: 68)
            }
        case .subscriptions:
            Button("全部更新"){core.refreshFeeds()}.disabled(!core.canRefresh)
            Button {nav.edit(.feed)} label:{Label("导入订阅",systemImage:"plus")}.buttonStyle(PrimaryButtonStyle())
        case .vpn:
            Button {nav.edit(.profile)} label:{Label("添加配置",systemImage:"plus")}.buttonStyle(PrimaryButtonStyle())
        case .rules:
            Button("导入规则…"){nav.edit(.routing)}
            Button("匹配测试"){nav.test()}
            Button {nav.edit(.rule)} label:{Label("添加规则",systemImage:"plus")}.buttonStyle(PrimaryButtonStyle())
        case .connections:
            CloseConnectionsButton()
        case .stats:
            EmptyView()
        case .logs:
            Button("本机诊断…"){nav.test(online:true)}
            Button("导出脱敏日志…"){core.exportLogs()}
        case .settings:
            FinderField("搜索设置…",$nav.settingsSearch).frame(width:210)
            Button("快捷键"){nav.edit(.shortcuts)}
            Button("关于 Lanvia"){nav.showAbout?()}
        }
    }
    @ViewBuilder var content:some View {
        switch nav.page {
        case .overview: Overview()
        case .proxy: ProxyPage()
        case .subscriptions: SubscriptionPage()
        case .vpn: VPNPage()
        case .rules: RulesPage()
        case .connections: ConnectionsPage()
        case .stats: StatsPage()
        case .logs: LogsPage()
        case .settings: SettingsPage()
        }
    }
    @ViewBuilder func sheet(_ editor:Editor)->some View {
        switch editor {
        case .profile: ProfileEditor(core:core,original:nav.original,close:nav.dismiss)
        case .company: CompanyEditor(core:core,close:nav.dismiss)
        case .lan: LANEditor()
        case .feed: ImportEditor(core:core,original:nav.original,close:nav.dismiss)
        case .subscription: SubscriptionEditor(feed:nav.original)
        case .certificates: CertificateEditor(feed:nav.original)
        case .conflicts: ConflictEditor(original:nav.original)
        case .routing: RoutingEditor()
        case .rule: RuleEditor(original:nav.original)
        case .match,.diagnostics: MatchEditor(original:nav.original,diagnostics:editor == .diagnostics)
        case .backup,.restore,.subscriptionExport: BackupEditor(kind:editor)
        case .shortcuts: Shortcuts()
        case .help: LocalHelp()
        case .tunSetup: TUNSetupSheet()
        }
    }
}

struct ModePicker:View {
    @EnvironmentObject var core:Core
    var body:some View {
        Picker("代理模式",selection:Binding(get:{core.mode},set:{core.setMode($0)})) {
            Text("规则").tag("rule")
            Text("全局").tag("global")
            Text("直连").tag("direct")
        }.pickerStyle(.segmented).labelsHidden().frame(width:180).disabled(core.tunChanging)
    }
}
