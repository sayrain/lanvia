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
    private var checkup:[RoutePreview] {
        diagnostics ? core.state.rows("projections").map { RoutePreview($0, core: core) } : []
    }
    init(original:Fields,diagnostics:Bool){
        self.original=original
        self.diagnostics=diagnostics
        _host=ViewState(initialValue:original.string("host").isEmpty ? original.string("ip"):original.string("host"))
        let initialProcess = original.string("processPath").isEmpty ? original.string("process") : original.string("processPath")
        _process=ViewState(initialValue:initialProcess)
        _port=ViewState(initialValue:String(original.known("port") ?? 443))
        _network=ViewState(initialValue:original.string("network")=="udp" ? "udp":"tcp")
    }
    private var parsedPort:Int? { Int(port.clean) }
    private var looksLikeURL:Bool {
        let raw = host.clean
        return raw.contains("://") || raw.contains("/") || raw.contains("@")
    }
    private var valid:Bool {
        !host.clean.isEmpty && !looksLikeURL && (1...65535).contains(parsedPort ?? 0)
    }
    private func extractHostFromURL() {
        let raw = host.clean
        let candidate = raw.contains("://") ? raw : "https://\(raw)"
        guard let url = URL(string: candidate), let h = url.host, !h.isEmpty else { return }
        host = h
        if let p = url.port, (1...65535).contains(p) {
            port = String(p)
        } else if raw.lowercased().hasPrefix("http://") {
            port = "80"
        } else if raw.lowercased().hasPrefix("https://") {
            port = "443"
        }
    }
    var body:some View {
        VStack(alignment:.leading,spacing:15) {
            EditorHeader(icon:diagnostics ? AppSymbol.diagnostics : AppSymbol.rules,title:diagnostics ? "本机网络诊断":"规则匹配测试",
                         subtitle:diagnostics ? "自动汇总本机接管、后台服务与四路分流体检；也可在下方测试任意目标。":"输入目标域名或 IP。预判只查当前规则，不发起 DNS 或网络请求。")
            if diagnostics {system}
            HStack {
                TextField("域名或 IP，不含路径",text:$host)
                TextField("端口",text:$port).frame(width:65)
                Picker("协议",selection:$network) {Text("TCP").tag("tcp");Text("UDP").tag("udp")}
                    .pickerStyle(.segmented).labelsHidden().frame(width:112)
            }.disabled(busy)
            HStack {
                TextField("应用进程名或完整路径（可选）",text:$process).disabled(busy)
                Button("离线预判"){evaluate(false)}.buttonStyle(PrimaryButtonStyle()).disabled(!valid || busy).keyboardShortcut(.defaultAction)
            }
            if looksLikeURL {
                HStack(spacing:8) {
                    Hint("请填写纯域名或 IP（不含协议和路径）。",true)
                    LinkButton("提取主机"){extractHostFromURL()}.fixedSize()
                }
            } else if !port.clean.isEmpty && !(1...65535).contains(parsedPort ?? 0) {
                Hint("端口请填写 1 至 65535 之间的整数。",true)
            }
            if !answer.isEmpty {
                Hairline()
                result
            }
            if !core.sheetIssue.isEmpty {Hint(core.sheetIssue,true)}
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
            core.sheetIssue=""
            core.inspectService(probeHealth: diagnostics)
            if valid {evaluate(false)}
        }
        .onChange(of:[host,process,port,network]){if !busy {sequence+=1;trace=[:];answer=[:]}}
        .confirmationDialog("按当前规则解析并尝试连接 \(host.clean) 的 \(network.uppercased()) \(port.clean) 端口？",isPresented:$confirm,titleVisibility:.visible){
            Button("仅验证此目标"){evaluate(true)}
            Button("取消",role:.cancel){}
        } message:{Text("DNS 或订阅节点可能收到目标名称。只验证连接过程，不提交应用账号、HTTP 内容或数据库查询。")}
    }
    var system:some View {
        VStack(alignment:.leading,spacing:8) {
            HStack {
                GroupTitle("本机四路体检")
                Spacer()
                LinkButton("刷新体检"){
                    core.inspectService(probeHealth: true)
                    core.detectStaleLocalProxy()
                }
            }
            KeyValue("后台服务",core.serviceOutdated ? "版本过旧（需同步更新）" : (core.canRepairService ? "需修复" : (core.serviceState == "enabled" ? "已就绪 · 协议兼容" : "未安装")))
            KeyValue("系统代理",core.hasServiceProxyRecovery ? (core.proxy.isEmpty ? "待恢复（监听已停）" : "待恢复 · "+core.proxy) : core.systemProxy ? "已接管 · "+core.proxy : core.hasRecovery ? "上次接管待恢复" : "Lanvia 未接管")
            KeyValue("TUN",core.tun ? core.state.string("tun")+(core.preferences.bool("proxyIPv6") ? " · IPv4 / IPv6 · Fake-IP":" · 代理固定 IPv4 · Fake-IP"):"未开启")
            KeyValue("企业 VPN",core.phaseLabel+(core.phase == .connected ? " · DNS "+core.vpn.strings("dns").joined(separator:"、"):""))
            if !checkup.isEmpty {
                Hairline().padding(.vertical,2)
                ForEach(checkup.indices,id:\.self) { i in
                    let item = checkup[i]
                    HStack(spacing:8) {
                        Text(item.title).font(TypeScale.note.font).foregroundStyle(Ink.soft).frame(width:92,alignment:.leading)
                        Text(item.host).font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Text(item.output + " · " + item.detail).font(TypeScale.note.font).foregroundStyle(item.color).lineLimit(1)
                    }
                }
            }
            if !core.tunnelIssue.isEmpty { Hint(core.tunnelIssue+"（"+core.tunnelFailure+"）",true) }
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
            let path=answer.strings("path")
            if trace.isEmpty && path.count>1 {
                KeyValue("策略路径",core.pathLabel(path))
            } else {
                KeyValue("策略目标",core.name(d.string("target")))
            }
            if !exit.isEmpty {
                KeyValue("实际出口",trace.string("node").isEmpty ? core.exitName(trace):core.exitName(trace)+" · "+Format.kind(exit))
            } else if !trace.isEmpty {
                KeyValue("连接结果",d.string("target")=="REJECT" ? "已阻断":"连接未建立")
            } else {
                KeyValue(answer.strings("candidates").count>1 ? "首选出口":"预判出口",selected.isEmpty ? "无可用出口":core.name(selected))
            }
            KeyValue("解析方式",["node":"交给节点","system":core.tun ? "原网络的 DNS":"系统 DNS","lan":"为此域名指定的内网 DNS","blocked":"已阻断","enterprise":"企业 DNS"][dns] ?? "未知")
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
        let cleanedProcess = process.clean
        var d:Fields=["host":host.clean,"port":parsedPort ?? 0,"network":network]
        if cleanedProcess.hasPrefix("/") {
            let trimmed = cleanedProcess.count > 1 ? cleanedProcess.trimmingCharacters(in: CharacterSet(charactersIn: "/")) : ""
            let normalizedPath = trimmed.isEmpty ? cleanedProcess : "/" + trimmed
            d["processPath"] = normalizedPath
            // 同步提取进程名（若原始连接已携带且未改动则沿用原名），确保 PROCESS-NAME 与 PROCESS-PATH 优先级和真实转发完全一致。
            if normalizedPath == original.string("processPath") && !original.string("process").isEmpty {
                d["process"] = original.string("process")
            } else {
                let base = URL(fileURLWithPath: normalizedPath).lastPathComponent
                if !base.isEmpty && base != "/" {
                    d["process"] = base
                }
            }
        } else if !cleanedProcess.isEmpty {
            d["process"] = cleanedProcess
        }
        core.sheetIssue="";trace=[:];busy=online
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
        ["enabled":"已授权","absent":"未开启","approval":"待系统批准","missing":"未找到服务","denied":"系统未允许"][code] ?? "尚未检查"
    }
}
