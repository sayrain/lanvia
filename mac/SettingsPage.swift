import SwiftUI
import AppKit

private struct Setting<Content:View>:View {
    let title:String
    let note:String
    let control:Content
    @EnvironmentObject var nav:Navigation
    init(_ title:String,_ note:String,@ViewBuilder control:()->Content) {
        self.title=title;self.note=note;self.control=control()
    }
    var body:some View {
        let filter=nav.settingsSearch.clean
        if filter.isEmpty || (title+" "+note).localizedCaseInsensitiveContains(filter) {
            HStack(spacing:20) {
                VStack(alignment:.leading,spacing:3) {
                    Text(title).font(TypeScale.name.font)
                    if !note.isEmpty {Text(note).font(TypeScale.note.font).lineSpacing(2).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)}
                }.frame(maxWidth:.infinity,alignment:.leading)
                control.fixedSize()
            }.padding(.vertical,11)
            Hairline()
        }
    }
}

private enum Confirmation:String,Identifiable {
    case register,unregister,previous,undo,history,learned,clear,trim,proxy
    var id:String {rawValue}
    var description:String {
        switch self {
        case .register:return "注册 Lanvia 的特权网络服务？只在手动开启 TUN 时请求管理虚拟网卡、路由与 DNS。"
        case .unregister:return "移除 Lanvia 的网络服务注册？下次使用 TUN 需要重新授权。"
        case .previous:return "回到上一次保存的本机配置？当前配置将成为上一版。"
        case .undo:return "撤销上一次配置修改？流量记录、登录项和已清理的凭据无法撤销。"
        case .history:return "停用统计存储并清除已保存与当前的流量记录？以后仅在本次运行中统计。"
        case .clear:return "清除所有流量历史、累计统计与内存事件日志？"
        case .learned:return "从当前配置移除曾由网关下发的范围？下次登录时重新获取，手动规则不变。"
        case .trim:return "缩小保留范围会移除超过限制的统计维度、早期数据或日志。继续更改？"
        case .proxy:return "仅恢复上次由 Lanvia 修改且保持不变的系统代理字段？"
        }
    }
    var action:String {
        switch self{
        case .register:return "注册服务"
        case .unregister:return "取消注册"
        case .history:return "停用并清除"
        case .clear,.learned:return "确认清除"
        case .previous,.proxy:return "恢复设置"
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
                    Button("取消"){updates.cancel()}.disabled(updates.handingOff)
                }
            } else {
                Button("检查并更新"){updates.check(manual:true)}.disabled(!updates.supported)
            }
        }
        Setting("启动时自动更新","打开时从 GitHub 检查应用更新。验证通过后自动安装并重启，有连接或编辑时暂缓。") {
            Toggle("启动时自动更新",isOn:Binding(get:{updates.enabled},set:{updates.setEnabled($0)}))
                .labelsHidden().selectStyle().disabled(!updates.supported || updates.handingOff)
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
    var prefs:Fields {core.preferences}
    var locked:Bool {core.isBusy || !core.busyJobs.isEmpty || core.tunChanging}
    var body:some View {
        VStack(alignment:.leading,spacing:8) {
            HStack {
                FinderField("搜索设置，例如 TUN、统计、快捷键",$nav.settingsSearch)
                Spacer()
                Text(core.state.bool("persistent") ? "本机加密存储":"未保存任何配置").font(TypeScale.note.font).foregroundStyle(Ink.soft)
            }
            ScrollView {
                VStack(alignment:.leading,spacing:0) {
                    general
                    network
                    storage
                    backups
                    if !nav.settingsSearch.clean.isEmpty {
                        LinkButton("显示全部设置"){nav.settingsSearch=""}.padding(.vertical,12)
                    }
                }.padding(.bottom,14)
            }.id(nav.settingsSearch)
        }
        .onAppear{port=String(prefs.number("port"));inspect();nav.observe(.settings,["section":"stats","period":"today"])}
        .onChange(of:prefs.number("port")){port=String(prefs.number("port"));nav.unsavedPort=false}
        .onChange(of:port){nav.unsavedPort=Int(port) != prefs.number("port")}
        .onDisappear{nav.unsavedPort=false}
        .confirmationDialog(prompt?.description ?? "确认修改？",isPresented:Binding(get:{prompt != nil},set:{if !$0 {prompt=nil}}),titleVisibility:.visible,presenting:prompt){value in
            Button(value.action,role:value == .register || value == .proxy ? nil:.destructive){perform(value)}
            Button("取消",role:.cancel){}
        }
    }
    @ViewBuilder func heading(_ title:String)->some View {
        if nav.settingsSearch.clean.isEmpty {
            GroupTitle(title).padding(.top,20).padding(.bottom,4)
        }
    }
    @ViewBuilder var general:some View {
        heading("通用")
        UpdateSettings(updates:core.updates)
        Setting("外观","切换主窗口和弹窗的主题。菜单栏遵循 macOS 外观。"){
            Picker("外观",selection:Binding(get:{prefs.string("appearance").isEmpty ? "system":prefs.string("appearance")},set:{core.setPreference("appearance",$0)})){
                Text("跟随系统").tag("system")
                Text("浅色").tag("light")
                Text("深色").tag("dark")
            }.pickerStyle(.segmented).labelsHidden()
        }
        Setting("登录时启动","启动时不自动接管网络或登录 VPN。"+(core.loginStatus=="missing" ? "请从应用程序目录启动后检查。":"登录项"+Format.service(core.loginStatus)+"。")) {
            Toggle("登录时启动",isOn:Binding(get:{["enabled","approval"].contains(core.loginStatus)},set:{core.setLogin($0)})).labelsHidden().selectStyle()
        }
        Setting("隐藏 Dock 图标","开启后，打开主窗口时也隐藏程序坞图标。"){toggle("hideDock").disabled(prefs.bool("hideMenu"))}
        Setting("显示菜单栏图标","关闭主窗口后，菜单栏图标始终显示，代理继续运行。"){toggle("hideMenu",inverted:true).disabled(prefs.bool("hideDock"))}
        Setting("显示实时网速","在菜单栏显示每秒下载和上传，隐藏窗口后仍每秒采样。"){toggle("showRate").disabled(prefs.bool("hideMenu"))}
        Setting("显示 VPN 状态文字","在菜单栏图标旁显示连接状态。"){toggle("showVPN").disabled(prefs.bool("hideMenu"))}
        Setting("全局快捷键","⌃⌥⌘L 打开主窗口。"+(core.hotkeyActive ? "当前可用。":prefs.bool("hotkey") ? "注册失败，请检查冲突。":"默认关闭。")){toggle("hotkey")}
        Setting("本机通知","VPN 或 TUN 中断、到期前 7 天或套餐剩余不超过 10% 时提醒。"+Format.service(core.alertStatus)) {
            Toggle("允许本机提醒",isOn:Binding(get:{prefs.bool("alerts")},set:{core.setAlerts($0)})).labelsHidden().selectStyle()
        }
    }
    @ViewBuilder var network:some View {
        heading("网络接管")
        Setting("TUN 网络服务","状态 · "+Format.service(core.serviceState)+"。启用 TUN 需要系统授权。请先退出其他 TUN，注册本身不会接管流量。"){
            HStack {
                IconButton("arrow.clockwise","重新检查"){inspect()}
                if ["enabled","approval"].contains(core.serviceState) {
                    Button("取消注册…"){prompt = .unregister}.disabled(core.tun || core.tunChanging)
                } else {
                    Button("注册网络服务…"){prompt = .register}.disabled(core.tun || core.tunChanging)
                }
            }
        }
        Setting("系统代理转发端口","默认 0 自动分配。可指定 1024–65535。当前"+(core.proxy.isEmpty ? "未监听。":"监听 "+core.proxy+"，下次开启时生效。")){
            HStack {
                TextField("0",text:$port).frame(width:84)
                Button("保存"){
                    if let n=Int(port), n==0 || (1024...65535).contains(n) {
                        core.setPreference("port",n){r in
                            if r["error"]==nil {core.notice="已保存端口，下次开启系统代理时使用。"}
                        }
                    } else {core.issue=Message.text("port")}
                }.disabled(Int(port)==prefs.number("port"))
            }
        }
        Setting("恢复系统代理",core.hasRecovery && !core.systemProxy ? "发现上次未完成的恢复记录。":"退出时仅恢复 Lanvia 接管的字段。"){
            Button("检查并恢复…"){prompt = .proxy}.disabled(core.systemProxy || !core.hasRecovery || core.proxyChanging)
        }
        Setting("公司网络范围","VPN 连接后优先，其余时间遵循规则。历史授权 \(core.state.number("learnedCount")) 条。"){
            HStack {
                Button("清除历史授权…",role:.destructive){prompt = .learned}.disabled(locked || core.state.number("learnedCount")==0)
                Button("编辑范围…"){nav.edit(.company)}
            }
        }
    }
    @ViewBuilder var storage:some View {
        heading("流量与隐私")
        Setting("保存流量统计","默认存储加密的日汇总及累计值，不保存连接明细。当前使用 "+Format.size(meter.snapshot.number("historySize"))+"。"){
            Toggle("保存历史",isOn:Binding(get:{prefs.bool("history")},set:{if $0 {core.setPreference("history",true)} else {prompt = .history}})).labelsHidden().selectStyle()
        }
        Setting("统计范围","默认保留应用、节点、订阅和出口。缩小范围后会移除对应分项。") {
            Options("统计范围",binding("scope"),[("all","全部维度"),("exits","仅出口和总量"),("summary","仅总量")],162)
        }
        Setting("统计保留时间","默认 31 天。按本地自然日滚动，累计总量单独保存。"){
            numberOptions("days",[1,7,14,31,90,180,366]," 天")
        }
        Setting("统计文件预算","默认 8 MB。达到预算后优先移除早期日期的明细。"){
            numberOptions("space",[1,2,4,8,16,32]," MB")
        }
        Setting("内存日志条数","默认保留最近 500 条事件摘要，选 0 停止记录。"){
            numberOptions("logs",[0,100,500,1000,2000,5000]," 条")
        }
        Setting("清理流量与日志","同时清除本机累计统计。此操作不可撤销。"){
            Button("清除记录…",role:.destructive){prompt = .clear}
        }
    }
    @ViewBuilder var backups:some View {
        heading("配置与维护")
        Setting("备份与恢复","默认导出不含凭据的文件。加密备份可以包含订阅及节点密钥。"){
            HStack {
                Button("备份…"){nav.edit(.backup)}
                Button("从文件恢复…"){nav.edit(.restore)}.disabled(locked)
            }
        }
        Setting("回滚配置","只能回滚已保存的配置。请先断开 VPN 并等待正在执行的任务完成。"){
            HStack {
                Button("撤销修改…"){prompt = .undo}.disabled(locked || !core.state.bool("canUndo"))
                Button("恢复上一版…"){prompt = .previous}.disabled(locked || !core.state.bool("persistent"))
            }
        }
        Setting("Lanvia "+Brand.version,"Apple Silicon · 不收集遥测，不自动上传日志。"){
            HStack {
                Button("诊断…"){nav.test(online:true)}
                Button("开源声明"){if let url=Bundle.main.url(forResource:"ThirdPartyNotices",withExtension:"txt"){NSWorkspace.shared.open(url)}}
                Button("关于"){nav.showAbout?()}
            }
        }
    }
    func inspect(){core.inspectLogin();core.inspectService();Task{await core.inspectAlerts()}}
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
        case .unregister:core.manageNetworkService(register:false)
        case .previous:core.send("previous")
        case .undo:core.send("undo")
        case .history:core.setPreference("history",false)
        case .trim:commit(stagedKey,staged)
        case .clear:core.send("clear",["on":true])
        case .learned:core.send("clearLearned")
        case .proxy:core.setSystemProxy(false,recover:true)
        }
    }
}
struct Shortcuts:View {
    @EnvironmentObject var nav:Navigation
    var body:some View {
        VStack(alignment:.leading,spacing:16) {
            EditorHeader(icon:"keyboard",title:"键盘快捷键",subtitle:"也可以在「前往」菜单中切换页面。")
            KeyValue("⌘1 到 ⌘9","按侧栏顺序打开页面")
            KeyValue("⌘F","搜索当前页")
            KeyValue("⌘,","打开设置")
            KeyValue("⌘+ / ⌘−","等比放大或缩小界面")
            KeyValue("⌘0","恢复 100%，也可从「窗口」菜单选择比例")
            KeyValue("⌘W","关闭窗口，在后台继续运行")
            KeyValue("⌘Q","退出并释放网络接管")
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
            KeyValue("接管流量","在「订阅」导入配置。支持系统代理的应用可用系统代理，SSH 等应用可用 TUN。请先关闭其他软件的网络接管。")
            KeyValue("分流预览","总览按示例地址预计出口。点击「查域名或 IP」测试自己的地址，点击「实际连接」核对正在使用的节点。")
            KeyValue("公司网络","在「企业 VPN」配置网关和公司范围。连接后匹配的目标走 VPN，断开后按普通规则处理，可能经过订阅节点。")
            KeyValue("动态口令","网关要求时再输入手机上的口令。回车提交，Esc 取消。测试后正式连接请等待新口令。")
            KeyValue("应用更新","将应用放在可写的「应用程序」目录。启动时自动检查，有新版且空闲时安装并重启。可在「设置」中关闭。")
            KeyValue("调整大小","在「窗口」菜单选择缩放比例，⌘0 恢复实际大小。")
            Hairline()
            KeyValue("问题反馈","在「日志诊断」查看事件并导出脱敏日志。反馈前请核对内容，仅提供版本、复现步骤和错误码。Lanvia 不会自动上传。")
            HStack {
                Button("查看日志"){nav.dismiss();nav.show(.logs)}
                Spacer()
                Button("完成"){nav.dismiss()}.keyboardShortcut(.cancelAction)
            }
        }.formLayout()
    }
}
