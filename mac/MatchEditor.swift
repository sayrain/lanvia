import SwiftUI

struct MatchEditor:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    var original:Fields
    var diagnostics:Bool
    @ViewState private var host=""
    @ViewState private var port="443"
    @ViewState private var process=""
    @ViewState private var network="tcp"
    @ViewState private var answer:Fields=[:]
    @ViewState private var trace:Fields=[:]
    @ViewState private var busy=false
    @ViewState private var confirm=false
    @ViewState private var sequence=0
    init(original:Fields,diagnostics:Bool){
        self.original=original
        self.diagnostics=diagnostics
        _host=ViewState(initialValue:original.string("host").isEmpty ? original.string("ip"):original.string("host"))
        _process=ViewState(initialValue:original.string("process"))
        _port=ViewState(initialValue:String(original.known("port") ?? 443))
        _network=ViewState(initialValue:original.string("network")=="udp" ? "udp":"tcp")
    }
    private var valid:Bool {
        !host.clean.isEmpty && !host.contains("://") && !host.contains("/") && !host.contains("@") && (1...65535).contains(Int(port) ?? 0)
    }
    var body:some View {
        VStack(alignment:.leading,spacing:15) {
            EditorHeader(icon:diagnostics ? "stethoscope":"arrow.triangle.branch",title:diagnostics ? "本机网络诊断":"规则匹配测试",
                         subtitle:"输入目标域名或 IP。预判只查当前规则，不发起 DNS 或网络请求。")
            if diagnostics {system}
            HStack {
                TextField("域名或 IP，不含路径",text:$host)
                TextField("端口",text:$port).frame(width:65)
                Picker("协议",selection:$network) {Text("TCP").tag("tcp");Text("UDP").tag("udp")}
                    .pickerStyle(.segmented).labelsHidden().frame(width:112)
            }.disabled(busy)
            HStack {
                TextField("应用进程名（可选）",text:$process).disabled(busy)
                Button("离线预判"){evaluate(false)}.buttonStyle(.borderedProminent).disabled(!valid || busy).keyboardShortcut(.defaultAction)
            }
            if !answer.isEmpty {
                Hairline()
                result
            }
            if !core.issue.isEmpty {Hint(core.issue,true)}
            HStack {
                if busy {ProgressView().controlSize(.small);Text("正在验证…").foregroundStyle(Ink.soft)}
                Spacer()
                Button("关闭"){nav.dismiss()}.keyboardShortcut(.cancelAction)
                if diagnostics || !answer.isEmpty {
                    Button("联网验证…"){confirm=true}.disabled(!valid || busy || core.recovery)
                }
            }
        }.formLayout()
        .onAppear{
            core.issue=""
            core.inspectService()
            if valid {evaluate(false)}
        }
        .onChange(of:[host,process,port,network]){if !busy {sequence+=1;trace=[:];answer=[:]}}
        .confirmationDialog("按当前规则解析并尝试连接 \(host.clean) 的 \(network.uppercased()) \(port) 端口？",isPresented:$confirm,titleVisibility:.visible){
            Button("仅验证此目标"){evaluate(true)}
            Button("取消",role:.cancel){}
        } message:{Text("DNS 或订阅节点可能收到目标名称。只验证连接过程，不提交应用账号、HTTP 内容或数据库查询。")}
    }
    var system:some View {
        VStack(alignment:.leading,spacing:8) {
            KeyValue("系统代理",core.systemProxy ? "已接管 · "+core.proxy:core.hasRecovery ? "上次接管待恢复":"Lanvia 未接管")
            KeyValue("TUN",core.tun ? core.state.string("tun")+" · IPv4 / IPv6 · Fake-IP":core.serviceState=="enabled" ? "服务已授权，未开启":"未开启 · "+Format.service(core.serviceState))
            KeyValue("企业 VPN",core.phase.label+(core.phase == .connected ? " · DNS "+core.vpn.strings("dns").joined(separator:"、"):""))
            if !core.tunnelIssue.isEmpty { Hint(core.tunnelIssue,true) }
        }.padding(12).background(Ink.subtle,in:RoundedRectangle(cornerRadius:9))
    }
    @ViewBuilder var result:some View {
        let actual=trace.object("decision")
        let d=actual.string("rule").isEmpty ? answer:actual
        let index=d.number("order")
        let dns=trace.string("method").isEmpty ? d.string("dns"):trace.string("method")
        let selected=answer.strings("candidates").first ?? ""
        let ids=trace.strings("ips")
        let exit=trace.string("exit")
        VStack(alignment:.leading,spacing:9) {
            KeyValue("命中规则",(index>0 ? "#\(index)  ":"")+d.string("rule")+" · "+core.sourceName(d.string("source")))
            KeyValue("策略目标",core.name(d.string("target")))
            if exit.isEmpty {KeyValue("预计出口",selected.isEmpty ? "无可用出口":core.name(selected))}
            else {KeyValue("实际出口",core.exitName(trace)+" · "+Format.kind(exit))}
            KeyValue("解析方式",["node":"交给节点","system":core.tun ? "原网络的 DNS":"系统 DNS","blocked":"已阻断","enterprise":"企业 DNS"][dns] ?? "未知")
            if !ids.isEmpty {KeyValue("本机得到的 IP",ids.prefix(5).joined(separator:"、"))}
            if trace.bool("lookupFailed") {Hint("解析未成功，请检查解析器和网络。",true)}
            if d.bool("needsIP") {Hint("还有依赖 IP 的规则。实际连接时将先解析地址，再决定最终去向。")}
            if !trace.string("confirmation").isEmpty {
                let label=["tcp":"TCP 握手已完成。","proxy":"代理已确认目标连接。","transport":"转发通道已建立，协议未确认目标可达。"][trace.string("confirmation")] ?? ""
                StatusMark(label,trace.string("confirmation")=="transport" ? Ink.amber:Ink.teal)
            }
        }
    }
    func evaluate(_ online:Bool){
        guard valid else {return}
        let d:Fields=["host":host.clean,"port":Int(port) ?? 0,"network":network,"process":process.clean]
        core.issue="";trace=[:];busy=online
        sequence+=1
        let id=sequence
        core.send("diagnose",["destination":d,"on":online]) {r in
            busy=false
            guard id==sequence else {return}
            answer=r.object("data").object("decision")
            trace=r.object("data").object("trace")
        }
    }
}
extension Format {
    static func service(_ code:String)->String {
        ["enabled":"已授权","absent":"未注册","approval":"待系统批准","missing":"未找到服务","denied":"系统未允许"][code] ?? "尚未检查"
    }
}
