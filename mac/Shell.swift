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

private struct SidebarRow:View {
    @EnvironmentObject var nav:Navigation
    @EnvironmentObject var core:Core
    let page:Page
    @ViewState private var hover=false
    var body:some View {
        let active=nav.page==page
        Button {
            nav.page=page
        } label:{
            HStack(spacing:11) {
                Image(systemName:page.icon).font(.system(size:15,weight:.regular))
                    .frame(width:20).foregroundStyle(active ? Ink.blue:Ink.soft)
                Text(page.label).font(active ? TypeScale.emphasis.font:TypeScale.name.font)
                    .foregroundStyle(active ? Ink.blue:Ink.primary)
                Spacer(minLength:0)
                if page == .connections {ActiveConnections(badge:true)}
                if page == .vpn {
                    if core.phase == .connected {
                        Image(systemName:"lock.fill").font(.system(size:11)).foregroundStyle(Ink.teal).accessibilityLabel("已连接")
                    } else if core.phase == .error || core.phase == .otp {
                        Image(systemName:core.phase == .otp ? "key":"exclamationmark.circle")
                            .font(.system(size:13)).foregroundStyle(Ink.amber).accessibilityLabel(core.phase.label)
                    }
                }
            }.padding(.horizontal,11).frame(height:38)
            .background(active ? Ink.active : hover ? Ink.stroke.opacity(0.64):.clear,in:RoundedRectangle(cornerRadius:9))
            .contentShape(Rectangle())
        }.buttonStyle(.plain).onHover{hover=$0}
            .accessibilityAddTraits(active ? [.isSelected]:[]).accessibilityIdentifier("page."+page.rawValue)
    }
}
struct Sidebar:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    var body:some View {
        VStack(alignment:.leading,spacing:2) {
            HStack(spacing:9) {
                Image(nsImage:NSApp.applicationIconImage).resizable().interpolation(.high).frame(width:38,height:38)
                Text(Brand.name).font(TypeScale.brand.font)
            }.padding(.leading,6).padding(.top,46).padding(.bottom,20).accessibilityElement(children:.combine)
            SidebarRow(page:.overview)
            caption("配置")
            ForEach([Page.proxy,.subscriptions,.vpn,.rules]) {SidebarRow(page:$0)}
            caption("观察")
            ForEach([Page.connections,.stats,.logs]) {SidebarRow(page:$0)}
            Spacer(minLength:4)
            SidebarRow(page:.settings)
            Hairline().padding(.horizontal,9).padding(.vertical,10)
            HStack(spacing:7) {
                Circle().fill(statusColor).frame(width:7,height:7)
                Text(status).font(TypeScale.note.font).foregroundStyle(Ink.soft).lineLimit(1)
            }.padding(.horizontal,10).padding(.bottom,18)
        }.padding(.horizontal,12).frame(width:185).background(Ink.side)
    }
    func caption(_ title:String)->some View {
        Text(title).font(TypeScale.badge.font).foregroundStyle(Ink.soft)
            .padding(.top,14).padding(.leading,12).padding(.bottom,4)
    }
    var status:String {
        if !core.ready {return core.issue.isEmpty ? "正在启动":"内核不可用"}
        if core.recovery {return "待核对配置"}
        if !core.networkActive {return "未接管流量"}
        return core.key.mode
    }
    var statusColor:Color {
        if core.recovery || !core.ready {return Ink.amber}
        return core.networkActive ? Ink.teal:Ink.soft.opacity(0.55)
    }
}

struct RootView:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    var body:some View {
        HStack(spacing:0) {
            Sidebar()
            Separator()
            VStack(alignment:.leading,spacing:0) {
                HStack(spacing:10) {
                    Text(nav.page.label).font(TypeScale.title.font).accessibilityAddTraits(.isHeader)
                    Spacer()
                    header.font(TypeScale.body.font).disabled(!core.ready)
                }.padding(.horizontal,24).frame(height:64)
                Hairline()
                VStack(alignment:.leading,spacing:14) {
                    IssueStrip()
                    if !core.ready {
                        if core.issue.isEmpty { ProgressView("正在启动内核").frame(maxWidth:.infinity,maxHeight:.infinity) }
                        else {EmptyState("exclamationmark.shield","未启动网络服务",core.issue)}
                    } else {
                        content.frame(maxWidth:.infinity,maxHeight:.infinity,alignment:.topLeading)
                    }
                }.padding(.horizontal,24).padding(.top,18).padding(.bottom,15)
            }.background(Ink.page).buttonStyle(ActionButtonStyle())
        }.font(TypeScale.body.font).foregroundStyle(Ink.primary).ignoresSafeArea()
        .sheet(item:$nav.editor,onDismiss:{
            if core.ready {core.send("discard")}
            nav.dismiss()
        }) { editor in
            sheet(editor).scaledInterface(core.zoom).font(TypeScale.body.font).foregroundStyle(Ink.primary).environmentObject(core).environmentObject(nav)
        }
    }
    @ViewBuilder var header:some View {
        switch nav.page {
        case .overview: NetworkSwitches()
        case .proxy: ModePicker()
        case .subscriptions:
            Button("全部更新"){core.refreshFeeds()}.disabled(!core.canRefresh)
            Button {nav.edit(.feed)} label:{Label("导入订阅",systemImage:"plus")}.buttonStyle(.borderedProminent)
        case .vpn:
            Button("公司网络范围…"){nav.edit(.company)}
            Button {nav.edit(.profile)} label:{Label("添加配置",systemImage:"plus")}.buttonStyle(.borderedProminent)
        case .rules:
            Button("导入规则…"){nav.edit(.routing)}
            Button("匹配测试"){nav.test()}
            Button {nav.edit(.rule)} label:{Label("添加规则",systemImage:"plus")}.buttonStyle(.borderedProminent)
        case .connections:
            ActiveConnections()
        case .stats: Text("按应用有效载荷计量").font(TypeScale.note.font).foregroundStyle(Ink.soft)
        case .logs:
            Button("本机诊断…"){nav.test(online:true)}
            Button("导出脱敏日志…"){core.exportLogs()}
        case .settings:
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
        case .feed: ImportEditor(core:core,original:nav.original,close:nav.dismiss)
        case .subscription: SubscriptionEditor(feed:nav.original)
        case .routing: RoutingEditor()
        case .rule: RuleEditor(original:nav.original)
        case .match,.diagnostics: MatchEditor(original:nav.original,diagnostics:editor == .diagnostics)
        case .backup,.restore,.subscriptionExport: BackupEditor(kind:editor)
        case .shortcuts: Shortcuts()
        case .help: LocalHelp()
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
        }.pickerStyle(.segmented).labelsHidden().frame(width:180)
    }
}
