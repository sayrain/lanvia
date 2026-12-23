import SwiftUI

struct LANEditor:View {
    private struct Resolver:Identifiable {
        let id=UUID()
        var domain=""
        var servers=""
        var isEmpty:Bool {domain.clean.isEmpty && servers.clean.isEmpty}
        var fields:Fields {["domain":domain.clean,"servers":servers.lines]}
    }
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    @ViewState private var enabled=false
    @ViewState private var target=""
    @ViewState private var useDNS=false
    @ViewState private var shortNames=false
    @ViewState private var networks=""
    @ViewState private var domains=""
    @ViewState private var bypass=""
    @ViewState private var resolvers:[Resolver]=[]
    @ViewState private var generation=0
    @ViewState private var pending=false
    @ViewState private var showDNSAdvanced=false
    private var incomplete:Bool {
        resolvers.contains{!$0.isEmpty && ($0.domain.clean.isEmpty || $0.servers.lines.isEmpty)}
    }
    private var advancedSummary:String {
        let dnsCount = resolvers.filter { !$0.isEmpty }.count
        let bypassCount = bypass.lines.count
        if dnsCount == 0 && bypassCount == 0 { return "按需配置内网专用 DNS 或 TUN Fake-IP 旁路" }
        return "专用 DNS \(dnsCount) 条 · 旁路 \(bypassCount) 条"
    }
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            EditorHeader(icon:AppSymbol.lan,title:"局域网与内网配置",subtitle:"本机独立保存，更换或更新订阅不会改动这些设置。",accent:Ink.slateFill)
            HStack(spacing:12) {
                Toggle("启用局域网识别",isOn:$enabled).selectStyle()
                Spacer()
                Text("匹配后").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                Options("局域网出口",$target,[("DIRECT","直连"),("REJECT","阻断")],94).disabled(!enabled)
            }.cardSurface(fill:Ink.subtle.opacity(0.65),border:Ink.stroke,cornerRadius:11,padding:12,elevated:false)
            if enabled {
                VStack(alignment:.leading,spacing:11) {
                    HStack(alignment:.top,spacing:14) {
                        VStack(alignment:.leading,spacing:6) {
                            Text("内网 IP 或 CIDR 网段").font(TypeScale.name.font)
                            NetworkLines(text:$networks,height:96).accessibilityLabel("局域网网段")
                        }
                        VStack(alignment:.leading,spacing:6) {
                            Text("内网域名后缀").font(TypeScale.name.font)
                            NetworkLines(text:$domains,height:96).accessibilityLabel("内网域名后缀")
                        }
                    }
                    Toggle("识别短主机名（例如 printer）",isOn:$shortNames)
                    Toggle("自动识别当前网卡的 DNS 服务器和搜索域",isOn:$useDNS)
                }.cardSurface(fill:Ink.subtle.opacity(0.65),border:Ink.stroke,cornerRadius:11,padding:13,elevated:false)

                CollapsibleSection("域名专用 DNS 与 Fake-IP 旁路",summary:advancedSummary,isExpanded:$showDNSAdvanced) {
                    HStack {
                        GroupTitle("域名专用 DNS")
                        Spacer()
                        LinkButton("添加"){resolvers.append(Resolver())}.disabled(resolvers.count>=128)
                    }
                    if !resolvers.isEmpty {
                        ForEach($resolvers) { $item in
                            HStack(spacing:9) {
                                TextField("域名后缀",text:$item.domain).frame(maxWidth:158)
                                TextField("内网 DNS 地址，多个用逗号分隔",text:$item.servers)
                                IconButton("minus.circle","移除此域的专用 DNS"){let id=item.id;resolvers.removeAll{$0.id==id}}
                            }
                        }
                    }
                    Hint(target=="REJECT" ? "对已接管的匹配连接执行阻断。已有本地例外和连接中的企业 VPN 仍按各自配置处理。":"指定后，该域名及其子域名会加入内网范围，只使用所填的私有 DNS 地址。留空列表时沿用当前网络的解析方式。")
                    Hairline().opacity(0.7)
                    VStack(alignment:.leading,spacing:6) {
                        GroupTitle("Fake-IP 真实解析旁路","TUN 模式下跳过 Fake-IP，直接返回真实 IP")
                        NetworkLines(text:$bypass,height:64).accessibilityLabel("Fake-IP 旁路域名")
                        Text("已内置 Apple/Windows 联网探测与核心校时旁路。支持 *.lan、+.example.com 等通配。")
                            .font(TypeScale.caption.font).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)
                    }
                }
            } else {
                Hint("已停用局域网识别。未由企业 VPN 接管的目标按普通分流规则处理，可能经订阅节点。",true)
            }
            if incomplete {
                Hint(enabled ? "请补全域名和 DNS 地址，或移除未填完的行。":"请先勾选「启用局域网识别」，补全或移除未填完的专用 DNS。",true)
            }
            if !core.sheetIssue.isEmpty { Hint(core.sheetIssue,true) }
            HStack {
                LinkButton("恢复默认值"){load(core.state.object("lanDefaults"))}
                Spacer()
                Button("取消"){nav.dismiss()}.keyboardShortcut(.cancelAction)
                Button("保存并生效"){save()}.buttonStyle(PrimaryButtonStyle()).keyboardShortcut(.defaultAction).disabled(pending || incomplete)
            }
        }.formLayout().onAppear {
            core.sheetIssue=""
            generation=core.state.number("generation")
            load(core.policy.object("lan"))
        }
    }
    private func load(_ data:Fields) {
        enabled=data.bool("enabled")
        target=data.string("target")
        useDNS=data.bool("useDNS")
        shortNames=data.bool("shortNames")
        networks=data.strings("networks").joined(separator:"\n")
        domains=data.strings("domains").joined(separator:"\n")
        bypass=data.strings("bypass").joined(separator:"\n")
        resolvers=data.rows("resolvers").map {Resolver(domain:$0.string("domain"),servers:$0.strings("servers").joined(separator:", "))}
    }
    private func save() {
        let data:Fields=["enabled":enabled,"target":target,"useDNS":useDNS,"shortNames":shortNames,
                         "networks":networks.lines,"domains":domains.lines,"bypass":bypass.lines,"resolvers":resolvers.filter{!$0.isEmpty}.map(\.fields)]
        pending=true
        core.persist(onFailure:{_ in pending=false}) {
            core.send("lan",["generation":generation,"lan":data]) { reply in
                pending=false
                if reply["error"]==nil {core.notice="已保存局域网配置。";nav.dismiss()}
                else if reply.string("error")=="invalid rule" {
                    core.sheetIssue="请检查域名、IP 和网段。每个专用域只填一行，DNS 必须是私有 IP。"
                }
            }
        }
    }
}
