import SwiftUI
import AppKit

private struct Setting<Content:View>:View {
    let title:String
    let note:String
    let showDivider:Bool
    let control:Content
    @EnvironmentObject var nav:Navigation
    init(_ title:String,_ note:String,divider:Bool=true,@ViewBuilder control:()->Content) {
        self.title=title;self.note=note;self.showDivider=divider;self.control=control()
    }
    var body:some View {
        let filter=nav.settingsSearch.clean
        if filter.isEmpty || (title+" "+note).localizedCaseInsensitiveContains(filter) {
            VStack(spacing:0) {
                HStack(spacing:20) {
                    VStack(alignment:.leading,spacing:3) {
                        Text(title).font(TypeScale.name.font)
                        if !note.isEmpty {Text(note).font(TypeScale.note.font).lineSpacing(2).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)}
                    }.frame(maxWidth:.infinity,alignment:.leading)
                    control.fixedSize()
                }.padding(.vertical,11)
                if showDivider || !filter.isEmpty { Hairline().opacity(0.65) }
            }
        }
    }
}

private enum Confirmation:String,Identifiable {
    case register,repair,metadata,unregister,previous,undo,history,clear,trim,proxy,cleanStale
    var id:String {rawValue}
    var description:String {
        switch self {
        case .register:return "安装 Lanvia 后台网络服务？首次安装需要管理员授权。完成后可直接开关 TUN 和系统代理，不会自动开启接管。"
        case .repair:return "检查后台网络服务？仅在确实需要更新或修复时请求管理员授权。订阅、规则与 VPN 凭据会保留。"
        case .metadata:return "在系统设置的「后台 App 活动」中补齐 Lanvia 图标？更新服务信息需要管理员授权，不影响现有功能。"
        case .unregister:return "移除 Lanvia 的后台网络服务？将停用并删除系统守护进程（不会删除你的配置、订阅或 VPN 凭据）。下次使用 TUN 需重新安装。"
        case .previous:return "回到上一次保存的本机配置？当前配置将成为上一版。"
        case .undo:return "撤销上一次配置修改？流量记录、登录项和已清理的凭据无法撤销。"
        case .history:return "停用统计存储并清除已保存与当前的流量记录？以后仅在本次运行中统计。"
        case .clear:return "清除所有流量历史、累计统计与内存事件日志？"
        case .trim:return "缩小保留范围会移除超过限制的统计维度、早期数据或日志。继续更改？"
        case .proxy:return "仅恢复上次由 Lanvia 修改且保持不变的系统代理字段？"
        case .cleanStale:return "清理网卡上指向无人监听本机端口的系统代理残留？仅清除该失效代理设置。"
        }
    }
    var action:String {
        switch self{
        case .register:return "设置服务"
        case .repair:return "修复服务"
        case .metadata:return "更新服务信息"
        case .unregister:return "移除服务"
        case .history:return "停用并清除"
        case .clear:return "确认清除"
        case .previous,.proxy:return "恢复设置"
        case .cleanStale:return "清理残留"
        case .undo:return "撤销修改"
        case .trim:return "应用更改"
        }
    }
}

private struct UpdateSettings:View {
    @ObservedObject var updates:ApplicationUpdater
    var body:some View {
        Setting("应用更新 · "+Brand.version,updates.status) {
            if updates.busy {
                HStack {
                    ProgressView().controlSize(.small)
                    Button(updates.preparingRestart ? "取消重启" : "取消"){updates.cancel()}.disabled(updates.handingOff)
                }
            } else if updates.hasReadyUpdate {
                HStack(spacing:8) {
                    Button("重新检查"){updates.check(manual:true)}.disabled(!updates.supported)
                    Button("立即重启更新"){updates.installNow()}.buttonStyle(PrimaryButtonStyle())
                }
            } else {
                Button("检查更新"){updates.check(manual:true)}.disabled(!updates.supported)
            }
        }
        Setting("启动时自动检查更新","打开时从 GitHub 检查并下载校验新版本，就绪后由你确认重启更新。") {
            Toggle("启动时自动检查更新",isOn:Binding(get:{updates.enabled},set:{updates.setEnabled($0)}))
                .labelsHidden().selectStyle().disabled(!updates.supported || updates.preparingRestart || updates.handingOff)
        }
    }
}

private struct ZoomSettingRow:View {
    @ObservedObject var zoom:WindowZoom
    let disabled:Bool
    var body:some View {
        Setting("界面缩放","主窗口、所有弹窗、独立认证窗与菜单栏面板同步等比例缩放（⌘+ / ⌘− / ⌘0）。"){
            let steps=zoom.availableSteps
            Picker("界面缩放",selection:Binding(get:{zoom.percent},set:{zoom.setLevel($0)})){
                ForEach(steps,id:\.self) { level in
                    Text("\(level)%").tag(level)
                }
            }.pickerStyle(.segmented).labelsHidden().disabled(disabled)
        }
    }
}

struct SettingsPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var meter:TrafficData
    @EnvironmentObject var nav:Navigation
    @ViewState private var prompt:Confirmation?
    @ViewState private var stagedKey=""
    @ViewState private var staged=""
    @ViewState private var port=""
    @ViewState private var customPort=false
    @ViewState private var showRetentionAdvanced=false
    var prefs:Fields {core.preferences}
    var locked:Bool {core.isBusy || !core.busyJobs.isEmpty || core.tunChanging}
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            if nav.settingsSearch.clean.isEmpty {
                actionableBanner
            }
            ScrollView {
                VStack(alignment:.leading,spacing:16) {
                    if nav.settingsSearch.clean.isEmpty {
                        sectionCard("通用与外观") { general }
                        sectionCard("网络接管与防泄漏") { network }
                        sectionCard("流量与隐私") { storage }
                        sectionCard("配置与维护") { backups }
                    } else if searchMatchesAny {
                        VStack(alignment:.leading,spacing:0) {
                            general
                            network
                            storage
                            backups
                        }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:16,elevated:true)
                        LinkButton("显示全部设置"){nav.settingsSearch=""}.padding(.vertical,4)
                    } else {
                        EmptyState("magnifyingglass","没有匹配的设置","请尝试更短或不同的关键词。","显示全部设置"){nav.settingsSearch=""}
                            .frame(minHeight:220)
                    }
                }.padding(.bottom,18)
            }.id(nav.settingsSearch)
        }
        .onAppear{
            let currentPort = prefs.number("port")
            customPort = currentPort > 0
            port = currentPort > 0 ? String(currentPort) : "7890"
            inspect()
            nav.observe(.settings,["section":"stats","period":"today"])
        }
        .onChange(of:prefs.number("port")){ _, currentPort in
            customPort = currentPort > 0
            port = currentPort > 0 ? String(currentPort) : "7890"
            nav.unsavedPort = false
        }
        .onChange(of:port){ _, _ in
            nav.unsavedPort = customPort && Int(port.clean) != prefs.number("port")
        }
        .onDisappear{nav.unsavedPort=false}
        .confirmationDialog(prompt == .cleanStale ? core.cleanStaleProxyConfirmationText : (prompt?.description ?? "确认修改？"),isPresented:Binding(get:{prompt != nil},set:{if !$0 {prompt=nil}}),titleVisibility:.visible,presenting:prompt){value in
            Button(value == .repair && core.serviceOutdated ? "更新服务" : value.action,
                   role:[.register,.repair,.metadata,.proxy,.cleanStale].contains(value) ? nil:.destructive){perform(value)}
            Button("取消",role:.cancel){}
        }
    }
    /// 仅在真正存在需要用户介入的系统状态（后台服务需同步更新/修复、或签名证书待信任）时展示醒目引导卡，健康状态下保持页面克制清爽。
    @ViewBuilder private var actionableBanner:some View {
        let needsServiceAction = core.canRepairService
        let needsCertAction = CertificateTrust.available && !core.certificateTrusted
        if needsServiceAction {
            HStack(spacing:12) {
                IconBadge(symbol:AppSymbol.tun,color:Ink.amber,size:34,iconSize:15,cornerRadius:9,active:true)
                VStack(alignment:.leading,spacing:2) {
                    Text(core.serviceOutdated ? "后台网络服务需同步更新" : "后台网络服务需修复")
                        .font(TypeScale.emphasis.font).foregroundStyle(Ink.amber)
                    Text(core.serviceSummary).font(TypeScale.note.font).foregroundStyle(Ink.soft)
                        .fixedSize(horizontal:false,vertical:true)
                }
                Spacer(minLength:8)
                Button(core.serviceOutdated ? "更新服务…" : "修复服务…"){ prompt = .repair }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(core.networkServiceChanging || core.tunChanging || core.proxyChanging)
            }.cardSurface(fill:Ink.amber.opacity(0.06),border:Ink.amber.opacity(0.32),cornerRadius:12,padding:13,elevated:false)
        } else if needsCertAction {
            HStack(spacing:12) {
                IconBadge(symbol:"checkmark.shield",color:Ink.blue,size:34,iconSize:15,cornerRadius:9,active:true)
                VStack(alignment:.leading,spacing:2) {
                    Text("让 macOS 验证 Lanvia 的签名").font(TypeScale.emphasis.font).foregroundStyle(Ink.primary)
                    Text("安装证书需要管理员授权，仅用于验证代码签名。首次安装后台网络服务需另行授权。")
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft)
                }
                Spacer(minLength:8)
                Button("安装证书…"){ core.installCodeSigningCertificate() }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(core.certificateInstalling)
            }.cardSurface(fill:Ink.blue.opacity(0.06),border:Ink.blue.opacity(0.28),cornerRadius:12,padding:13,elevated:false)
        }
    }
    @ViewBuilder private func sectionCard<Content:View>(_ title:String, @ViewBuilder content:()->Content)->some View {
        VStack(alignment:.leading,spacing:7) {
            GroupTitle(title).padding(.leading,4)
            VStack(alignment:.leading,spacing:0) { content() }
                .cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:16,elevated:true)
        }
    }
    @ViewBuilder var general:some View {
        UpdateSettings(updates:core.updates)
        if CertificateTrust.available {
            Setting("应用签名证书",core.certificateTrusted
                    ? "本机已信任 Lanvia 的代码签名证书。升级时会复用匹配的后台服务，首次安装或修复服务时可能需要管理员授权。"
                    : "经管理员授权后，macOS 将信任此证书的代码签名。首次安装后台网络服务需另行授权。") {
                HStack(spacing:12) {
                    if core.certificateInstalling {
                        ProgressView().controlSize(.small)
                    } else if core.certificateTrusted {
                        StatusMark("已信任",Ink.teal)
                    } else {
                        Button("安装签名证书…"){core.installCodeSigningCertificate()}.buttonStyle(PrimaryButtonStyle())
                    }
                }
            }
        }
        Setting("外观","切换主窗口和弹窗的主题。菜单栏遵循 macOS 外观。"){
            Picker("外观",selection:Binding(get:{prefs.string("appearance").isEmpty ? "system":prefs.string("appearance")},set:{core.setPreference("appearance",$0)})){
                Text("跟随系统").tag("system")
                Text("浅色").tag("light")
                Text("深色").tag("dark")
            }.pickerStyle(.segmented).labelsHidden()
        }
        ZoomSettingRow(zoom:core.zoom,disabled:!core.ready || core.recovery)
        Setting("菜单栏样式","默认使用 macOS 原生菜单（支持系统图标、国旗节点、延迟与快捷键）；也可切换为磨砂控制中心面板。"){
            Picker("菜单栏样式",selection:Binding(get:{prefs.bool("popoverMenu")},set:{core.setPreference("popoverMenu",$0)})){
                Text("原生菜单").tag(false)
                Text("控制中心").tag(true)
            }.pickerStyle(.segmented).labelsHidden().disabled(prefs.bool("hideMenu"))
        }
        Setting("登录时启动","启动时不自动接管网络或登录 VPN。"+(core.loginStatus=="missing" ? "请从应用程序目录启动后检查。":"登录项"+Format.service(core.loginStatus)+"。")) {
            Toggle("登录时启动",isOn:Binding(get:{["enabled","approval"].contains(core.loginStatus)},set:{core.setLogin($0)})).labelsHidden().selectStyle()
        }
        Setting("隐藏 Dock 图标","开启后，打开主窗口时也隐藏程序坞图标。"){toggle("hideDock").disabled(prefs.bool("hideMenu"))}
        Setting("显示菜单栏图标","关闭主窗口后，菜单栏图标始终显示，代理继续运行。"){toggle("hideMenu",inverted:true).disabled(prefs.bool("hideDock"))}
        Setting("显示实时网速","在菜单栏显示每秒下载和上传，隐藏窗口后仍每秒采样。"){toggle("showRate").disabled(prefs.bool("hideMenu"))}
        Setting("显示 VPN 状态文字","在菜单栏图标旁显示连接状态。"){toggle("showVPN").disabled(prefs.bool("hideMenu"))}
        Setting("全局快捷键","⌃⌥⌘L 打开主窗口。"+(core.hotkeyActive ? "当前可用。":prefs.bool("hotkey") ? "注册失败，请检查冲突。":"默认关闭。")){toggle("hotkey")}
        Setting("本机通知","Wi-Fi 自动暂停、VPN 或 TUN 中断、到期前 7 天或套餐剩余不超过 10% 时提醒。"+(prefs.bool("alerts") ? "通知权限"+Format.service(core.alertStatus)+"。":"通知已关闭。"),divider:false) {
            Toggle("允许本机提醒",isOn:Binding(get:{prefs.bool("alerts")},set:{core.setAlerts($0)})).labelsHidden().selectStyle()
        }
    }
    @ViewBuilder var network:some View {
        Setting("后台网络服务（TUN / 系统代理）",core.serviceSummary){
            let serviceBusy = core.tun || core.tunChanging || core.state.bool("sysProxy") || core.proxyChanging
            HStack(spacing:12) {
                if core.networkServiceChanging {ProgressView().controlSize(.small)}
                else {
                    switch core.serviceState {
                    case "absent":Button("安装服务…"){prompt = .register}.buttonStyle(PrimaryButtonStyle())
                    case "enabled":
                        if core.canRepairService {
                            Button(core.serviceOutdated ? "更新服务…" : "修复服务…"){prompt = .repair}.buttonStyle(PrimaryButtonStyle())
                        } else {
                            StatusMark(core.serviceStatus, NetworkSetup.repairable(core.tunnelFailure) || core.tunnelFailure == "tun_service_busy" ? Ink.amber : Ink.teal)
                            if core.serviceNeedsMetadataRefresh {
                                Button("更新服务信息…"){prompt = .metadata}.disabled(serviceBusy)
                            }
                        }
                    default: EmptyView()
                    }
                    LinkButton("重新检查"){core.refreshService()}
                    if core.serviceState == "enabled" {
                        Menu {
                            Button("同步更新 / 修复服务…"){prompt = .repair}
                                .disabled(serviceBusy)
                            Button("移除网络服务…",role:.destructive){prompt = .unregister}
                                .disabled(serviceBusy)
                        } label:{Image(systemName:"ellipsis.circle")}.menuStyle(.borderlessButton)
                            .menuIndicator(.hidden).fixedSize().accessibilityLabel("后台网络服务选项")
                    }
                }
            }.disabled(core.tunChanging || core.proxyChanging)
        }
        if !core.tunnelIssue.isEmpty {
            Setting("上次后台服务异常",core.tunnelIssue) {
                LinkButton("查看诊断"){nav.test(online:true)}
            }
        }
        Setting("连接企业 VPN 时自动开启接管","VPN 连接成功后若未开启接管，优先免密启用已就绪的 TUN，否则启用系统代理。"){
            toggle("autoTakeover")
        }
        Setting("Wi-Fi 登录或断网时自动暂停","TUN 开启时不检测、不自动暂停，断网后会等待网络恢复。仅使用 VPN 或代理时直连 Apple 和 Microsoft 核对网络，连续异常会暂停接管，其他应用可能直接联网。"){
            toggle("disableWiFiCheck",inverted:true)
        }
        Setting("代理启用 IPv6","默认关闭（锁定经代理节点固定 IPv4 出口），可防止机场 IPv6 随机池导致出口 IP 频繁漂移触发风控。不影响局域网、国内直连与企业 VPN。"){
            toggle("proxyIPv6")
        }
        Setting("节点测速方式","首跳握手仅测量节点连接耗时；HTTP 204 通过节点隧道实测端到端真延迟。"){
            Picker("测速方式",selection:Binding(get:{prefs.string("probeMode")=="url-test" ? "url-test":"first-hop"},set:{core.setPreference("probeMode",$0)})){
                Text("首跳握手").tag("first-hop")
                Text("HTTP 204").tag("url-test")
            }.pickerStyle(.segmented).labelsHidden()
        }
        Setting("本地代理端口",
                customPort
                    ? "自定义固定端口（1024–65535）。当前" + (core.proxy.isEmpty ? "未监听。" : "监听 \(core.proxy)，下次开启生效。")
                    : "自动分配端口（优先 7890，占用时自动顺延）。当前" + (core.proxy.isEmpty ? "未监听。" : "监听 \(core.proxy)。")) {
            HStack(spacing:8) {
                Picker("端口模式", selection: Binding(get: { customPort }, set: { next in
                    customPort = next
                    if !next {
                        nav.unsavedPort = false
                        if prefs.number("port") != 0 {
                            core.setPreference("port", 0) { r in
                                if r["error"] == nil { core.notice = "已切换为自动端口（优先 7890）。" }
                            }
                        }
                    } else {
                        if Int(port.clean) == nil || Int(port.clean) == 0 { port = "7890" }
                        nav.unsavedPort = Int(port.clean) != prefs.number("port")
                    }
                })) {
                    Text("自动 (7890)").tag(false)
                    Text("自定义").tag(true)
                }.pickerStyle(.segmented).labelsHidden().frame(width:160)
                if customPort {
                    let parsed = Int(port.clean)
                    let validPort = parsed.map { (1024...65535).contains($0) } ?? false
                    TextField("7890",text:$port).frame(width:72)
                    Button("保存"){
                        if let n=parsed, (1024...65535).contains(n) {
                            port = String(n)
                            core.setPreference("port",n){r in
                                if r["error"]==nil {core.notice="已保存固定端口 \(n)，下次开启系统代理时生效。"}
                            }
                        } else {core.showNotice(Message.text("port"),tone:.warning)}
                    }.disabled(parsed==prefs.number("port") || !validPort)
                }
            }
        }
        if core.needsProxyRecovery || (core.staleProxyPort > 0 && !core.systemProxy) || !nav.settingsSearch.clean.isEmpty {
            Setting("恢复系统代理",
                    core.hasServiceProxyRecovery ? core.proxyRecoveryMessage
                    : core.hasRecovery && !core.systemProxy ? core.proxyRecoveryMessage
                    : core.staleProxyPort > 0 && !core.systemProxy ? "检测到失效的本机代理残留（127.0.0.1:\(core.staleProxyPort)，无人监听）。"
                    : "当前无待恢复记录，退出时会自动还原系统代理。"){
                if core.hasServiceProxyRecovery {
                    if core.canCleanStaleProxy {
                        HStack(spacing:8) {
                            Button("清理残留…"){prompt = .cleanStale}.buttonStyle(PrimaryButtonStyle()).disabled(!core.canCleanStaleProxy)
                            Button("重试恢复…"){prompt = .proxy}.disabled(!core.canRetryProxyRecovery)
                        }
                    } else {
                        Button("重试恢复…"){prompt = .proxy}.buttonStyle(PrimaryButtonStyle()).disabled(!core.canRetryProxyRecovery)
                    }
                } else if core.staleProxyPort > 0 && !core.hasRecovery && !core.systemProxy {
                    Button("清理残留…"){prompt = .cleanStale}.buttonStyle(PrimaryButtonStyle()).disabled(!core.canCleanStaleProxy)
                } else {
                    Button("重试恢复…"){prompt = .proxy}.disabled(core.systemProxy || !core.canRetryProxyRecovery)
                }
            }
        }
        Setting("公司网络范围","手动范围由各企业 VPN 共用。网关下发的规则仅在本次连接期间生效。",divider:false){
            Button("编辑范围…"){nav.edit(.company)}
        }
    }
    @ViewBuilder var storage:some View {
        let retentionSummary = "保留 \(prefs.number("days")) 天 · 预算 \(prefs.number("space")) MB · 日志 \(prefs.number("logs")) 条"
        Setting("保存流量统计","默认存储加密的日汇总及累计值，不保存连接明细。当前使用 "+Format.size(meter.snapshot.number("historySize"))+"。"){
            Toggle("保存历史",isOn:Binding(get:{prefs.bool("history")},set:{if $0 {core.setPreference("history",true)} else {prompt = .history}})).labelsHidden().selectStyle()
        }
        Setting("统计范围","默认保留应用、节点、订阅和出口。缩小范围后会移除对应分项。") {
            Options("统计范围",binding("scope"),[("all","全部维度"),("exits","仅出口和总量"),("summary","仅总量")],162)
        }
        if nav.settingsSearch.clean.isEmpty {
            CollapsibleSection("高级与保留设置", summary: retentionSummary, isExpanded: $showRetentionAdvanced) {
                retentionControls
            }.padding(.vertical, 8)
            Hairline().opacity(0.65)
        } else {
            retentionControls
        }
        Setting("清理流量与日志","同时清除本机累计统计。此操作不可撤销。",divider:false){
            Button("清除记录…",role:.destructive){prompt = .clear}
        }
    }
    @ViewBuilder private var retentionControls:some View {
        Setting("统计保留时间","默认 31 天。按本地自然日滚动，累计总量单独保存。"){
            numberOptions("days",[1,7,14,31,90,180,366]," 天")
        }
        Setting("统计文件预算","默认 8 MB。达到预算后优先移除早期日期的明细。"){
            numberOptions("space",[1,2,4,8,16,32]," MB")
        }
        Setting("内存日志条数","默认保留最近 500 条事件摘要，选 0 停止记录。",divider:!nav.settingsSearch.clean.isEmpty){
            numberOptions("logs",[0,100,500,1000,2000,5000]," 条")
        }
    }
    @ViewBuilder var backups:some View {
        Setting("备份与恢复","默认导出不含凭据的文件。加密备份可以包含订阅及节点密钥。"){
            HStack {
                Button("备份…"){nav.edit(.backup)}
                Button("从文件恢复…"){nav.edit(.restore)}.disabled(locked)
            }
        }
        Setting("回滚配置","只能回滚已保存的配置。请先断开 VPN 并等待正在执行的任务完成。"){
            HStack {
                if !core.state.string("undoStrict").isEmpty {CertificateUndoButton()}
                else {Button("撤销修改…"){prompt = .undo}.disabled(locked || !core.state.bool("canUndo"))}
                Button("恢复上一版…"){prompt = .previous}.disabled(locked || !core.state.bool("persistent"))
            }
        }
        Setting("Lanvia "+Brand.version,"Apple Silicon · 不收集遥测，不自动上传日志。",divider:false){
            HStack {
                Button("诊断…"){nav.test(online:true)}
                Button("开源声明"){if let url=Bundle.main.url(forResource:"ThirdPartyNotices",withExtension:"txt"){NSWorkspace.shared.open(url)}}
                Button("关于"){nav.showAbout?()}
            }
        }
    }
    private var searchMatchesAny:Bool {
        let q = nav.settingsSearch.clean
        guard !q.isEmpty else { return true }
        var entries: [String] = [
            "应用更新 \(Brand.version) \(core.updates.status)",
            "启动时自动检查更新 打开时从 GitHub 检查并下载校验新版本",
            "外观 切换主窗口和弹窗的主题 跟随系统 浅色 深色",
            "界面缩放 主窗口 弹窗 独立认证窗 菜单栏面板 等比例缩放",
            "菜单栏样式 原生菜单 控制中心 图标 国旗 延迟 快捷键",
            "登录时启动 开机 登录项",
            "隐藏 Dock 图标 程序坞",
            "显示菜单栏图标 关闭主窗口 代理继续运行",
            "显示实时网速 下载 上传",
            "显示 VPN 状态文字 连接状态",
            "全局快捷键 打开主窗口",
            "本机通知 Wi-Fi 暂停 VPN TUN 到期 提醒",
            "后台网络服务 TUN 系统代理 \(core.serviceSummary)",
            "连接企业 VPN 时自动开启接管 免密 TUN 系统代理",
            "Wi-Fi 登录或断网时自动暂停 Apple Microsoft",
            "代理启用 IPv6 固定 IPv4 风控",
            "节点测速方式 首跳握手 HTTP 204 端到端",
            "本地代理端口 7890 自定义 固定端口 监听",
            "恢复系统代理 清理残留 重试恢复 \(core.proxyRecoveryMessage)",
            "公司网络范围 企业 VPN 网关下发",
            "保存流量统计 加密 日汇总 累计值 历史",
            "统计范围 应用 节点 订阅 出口 总量",
            "统计保留时间 31 天 自然日",
            "统计文件预算 8 MB",
            "内存日志条数 500 条 事件摘要",
            "清理流量与日志 清除记录 累计统计",
            "备份与恢复 导出 凭据 加密备份",
            "回滚配置 撤销修改 恢复上一版",
            "Lanvia \(Brand.version) 诊断 开源声明 关于 遥测"
        ]
        if CertificateTrust.available { entries.append("应用签名证书 代码签名证书 macOS 信任 管理员授权 升级") }
        if !core.tunnelIssue.isEmpty { entries.append("上次后台服务异常 \(core.tunnelIssue)") }
        return entries.contains { $0.localizedCaseInsensitiveContains(q) }
    }
    func inspect(){core.inspectLogin();core.inspectService(probeHealth:true);core.inspectCertificateTrust();core.detectStaleLocalProxy();Task{await core.inspectAlerts()}}
    func binding(_ key:String)->Binding<String>{
        Binding(get:{key=="scope" ? prefs.string(key):String(prefs.number(key))},set:{v in
            let ranks=["all":2,"exits":1,"summary":0]
            let less=key=="scope" ? (ranks[v] ?? 0)<(ranks[prefs.string(key)] ?? 0):(Int(v) ?? 0)<prefs.number(key)
            if less {stagedKey=key;staged=v;prompt = .trim}
            else {commit(key,v)}
        })
    }
    func commit(_ key:String,_ v:String){
        if key=="scope" {core.setPreference(key,v)}
        else if let number=Int(v) {core.setPreference(key,number)}
    }
    func toggle(_ name:String,inverted:Bool=false)->some View {
        Toggle(name,isOn:Binding(get:{prefs.bool(name) != inverted},set:{core.setPreference(name,$0 != inverted)})).labelsHidden().selectStyle()
    }
    func numberOptions(_ key:String,_ all:[Int],_ unit:String)->some View {
        let numbers=Set(all+[prefs.number(key)]).sorted()
        return Options("保留限制",binding(key),numbers.map{(String($0),String($0)+unit)},125)
    }
    private func perform(_ value:Confirmation){
        switch value {
        case .register:core.manageNetworkService(register:true)
        case .repair:core.manageNetworkService(register:true,repair:true)
        case .metadata:core.manageNetworkService(register:true,repair:true,refreshMetadata:true)
        case .unregister:core.manageNetworkService(register:false)
        case .previous:core.send("previous")
        case .undo:core.send("undo")
        case .history:core.setPreference("history",false)
        case .trim:commit(stagedKey,staged)
        case .clear:core.send("clear",["on":true])
        case .proxy:core.setSystemProxy(false,recover:true)
        case .cleanStale:core.cleanStaleProxy()
        }
    }
}
struct Shortcuts:View {
    @EnvironmentObject var nav:Navigation
    var body:some View {
        VStack(alignment:.leading,spacing:16) {
            EditorHeader(icon:"keyboard",title:"键盘快捷键",subtitle:"也可以在「前往」菜单中切换页面。")
            KeyValue("⌘1 到 ⌘9","按「前往」菜单快速切换各页面")
            KeyValue("⇧⌘C","复制终端代理命令，自动端口需先开启系统代理")
            KeyValue("⌘F","搜索当前页")
            KeyValue("⌘,","打开设置")
            KeyValue("⌘+ / ⌘−","全应用等比放大或缩小（80%–150%）")
            KeyValue("⌘0","恢复 100%，也可在设置或「窗口」菜单选择比例")
            KeyValue("⌘W","关闭窗口，在后台继续运行")
            KeyValue("⌘Q","退出并自动释放网络接管")
            KeyValue("⌃⌥⌘L","打开主窗口，需在设置中启用")
            KeyValue("⏎ / Esc","提交或取消口令验证")
            HStack {Spacer();Button("完成"){nav.dismiss()}.keyboardShortcut(.cancelAction)}
        }.formLayout()
    }
}


struct LocalHelp:View {
    @EnvironmentObject var nav:Navigation
    var body:some View {
        VStack(alignment:.leading,spacing:15) {
            EditorHeader(icon:"questionmark.circle",title:"Lanvia 使用帮助",subtitle:"版本 "+Brand.version+" · Apple Silicon")
            KeyValue("接管流量","启用后台网络服务后，系统代理与 TUN 均支持免密秒切且可独立或同时开启。外出连上公司 VPN 时也支持随时热切 TUN 不掉线。")
            KeyValue("四路协同","总览直观展示国外网站、国内网站、局域网与公司网络（企业 VPN）四路状态，支持在卡片内直接切换国外出口或连断公司 VPN。")
            KeyValue("菜单栏快捷控制","点击菜单栏图标展开 macOS 原生菜单，一键切换系统代理、TUN、模式、带国旗图标的节点出口与企业 VPN；也可在设置中切为磨砂控制中心面板。")
            KeyValue("全应用等比缩放","支持 80%–150% 六档等比例缩放（⌘+ / ⌘− / ⌘0），主窗口、全部弹窗、独立认证窗与菜单栏面板同步缩放。")
            KeyValue("问题反馈","在「网络活动 → 日志诊断」查看事件并导出脱敏日志。Lanvia 不收集遥测，不会自动上传。")
            HStack {
                Button("查看日志"){nav.dismiss();nav.show(.logs)}
                Spacer()
                Button("完成"){nav.dismiss()}.keyboardShortcut(.cancelAction)
            }
        }.formLayout()
    }
}
