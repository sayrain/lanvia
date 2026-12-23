import SwiftUI

struct ExitPicker:View {
    @EnvironmentObject var core:Core
    @Binding var selected:String
    private func nodeDisplay(_ entry: Fields) -> String {
        let f = RegionFlag.flag(region: entry.string("region"), name: entry.label)
        let base = f.map { $0 + " " + RegionFlag.cleanTitle(entry.label) } ?? entry.label
        let feed = core.name(entry.string("feed"))
        return feed.isEmpty ? base : "\(base) · \(feed)"
    }
    var body:some View {
        let item=core.index.entries[selected]
        let isNode = item != nil && core.groupID(selected).isEmpty
        let value: String = {
            if let item { return isNode ? nodeDisplay(item) : item.label + " · " + core.name(item.string("feed")) }
            return core.name(selected)
        }()
        Menu {
            Picker("内置出口", selection: $selected) {
                ForEach(["SELECTED","DIRECT","REJECT","VPN"],id:\.self){key in Text(core.name(key)).tag(key)}
            }.pickerStyle(.inline).labelsHidden()
            if !core.groups.isEmpty {
                Divider()
                Picker("策略组", selection: $selected) {
                    ForEach(core.groups,id:\.id){g in
                        Text(g.label+" · "+core.name(g.string("feed"))).tag(g.id)
                    }
                }.pickerStyle(.inline).labelsHidden()
            }
            if !core.nodes.isEmpty {
                Divider()
                if core.nodes.count > 12 && core.feeds.count > 0 {
                    ForEach(core.feeds.filter { $0.bool("enabled") }, id: \.id) { feed in
                        let feedNodes = core.index.enabledNodes[feed.id] ?? []
                        if !feedNodes.isEmpty {
                            Menu(feed.label + "（\(feedNodes.count)）") {
                                Picker(feed.label, selection: $selected) {
                                    ForEach(feedNodes, id: \.id) { n in
                                        let f = RegionFlag.flag(region: n.string("region"), name: n.label)
                                        Text(f.map { $0 + " " + RegionFlag.cleanTitle(n.label) } ?? n.label).tag(n.id)
                                    }
                                }.pickerStyle(.inline).labelsHidden()
                            }
                        }
                    }
                } else {
                    Picker("节点", selection: $selected) {
                        ForEach(core.nodes,id:\.id){n in
                            Text(nodeDisplay(n)).tag(n.id)
                        }
                    }.pickerStyle(.inline).labelsHidden()
                }
            }
        } label: { ChoiceLabel(value) }
        .choiceStyle()
        .accessibilityLabel("规则目标")
        .accessibilityValue(value)
    }
}
struct RuleEditor:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    var original:Fields
    @ViewState private var kind="DOMAIN-SUFFIX"
    @ViewState private var value=""
    @ViewState private var target="DIRECT"
    @ViewState private var noResolve=false
    @ViewState private var enabled=true
    @ViewState private var position="1"
    @ViewState private var generation=0
    @ViewState private var pending=false
    @ViewState private var showAdvanced=false
    private var isNew:Bool {original.isEmpty || original.bool("quick")}
    private var isIP:Bool {kind.hasPrefix("IP") || kind=="GEOIP"}
    private var count:Int {core.state.number("localCount")+(isNew ? 1:0)}
    private var geographic:Bool {kind=="GEOSITE" || kind=="GEOIP"}
    private var previewLine:String {
        let subject:String = {
            if kind == "MATCH" { return "其余未命中流量" }
            if geographic { return "内置中国大陆 \(kind == "GEOSITE" ? "域名" : "IP")" }
            if kind == "NETWORK" { return (value == "udp" ? "UDP" : "TCP") + " 协议流量" }
            let cleanVal = value.clean.isEmpty ? placeholder : value.clean
            if kind == "DOMAIN-SUFFIX" { return "*.\(cleanVal)" }
            return cleanVal
        }()
        return "命中 \(subject) 时 → 经「\(core.name(target))」处理"
    }
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            EditorHeader(icon:"slider.horizontal.3",title:isNew ? "添加本地规则":"编辑本地规则",subtitle:"优先于订阅规则匹配，保存后立即生效。")
            Grid(alignment:.leading,horizontalSpacing:14,verticalSpacing:12) {
                GridRow {
                    Text("匹配方式").foregroundStyle(Ink.soft)
                    Options("匹配条件",$kind,[
                        ("DOMAIN-SUFFIX","域名后缀（推荐）"),
                        ("DOMAIN","完整域名"),
                        ("DOMAIN-KEYWORD","域名关键字"),
                        ("IP-CIDR","IP 或 CIDR 网段"),
                        ("IP-RANGE","IP 范围"),
                        ("DST-PORT","目标端口 / 范围"),
                        ("NETWORK","传输协议（TCP/UDP）"),
                        ("PROCESS-NAME","应用进程名"),
                        ("PROCESS-PATH","应用进程路径"),
                        ("GEOSITE","国内域名库"),
                        ("GEOIP","国内 IP 库"),
                        ("MATCH","匹配所有其余流量")
                    ])
                }
                if kind != "MATCH" {
                    GridRow {
                        Text("匹配内容").foregroundStyle(Ink.soft)
                        if geographic {Text("CN · 内置离线数据").foregroundStyle(Ink.soft)}
                        else if kind == "NETWORK" {
                            Picker("协议",selection:Binding(get:{value=="udp" ? "udp":"tcp"},set:{value=$0})) {
                                Text("TCP").tag("tcp")
                                Text("UDP").tag("udp")
                            }.pickerStyle(.segmented).labelsHidden().frame(width:140)
                        }
                        else { TextField(placeholder,text:$value) }
                    }
                }
                GridRow {
                    Text("目标出口").foregroundStyle(Ink.soft)
                    ExitPicker(selected:$target)
                }
            }.cardSurface(fill:Ink.subtle.opacity(0.65),border:Ink.stroke,cornerRadius:11,padding:13,elevated:false)

            // 直观自然语言规则预览胶囊
            HStack(spacing:7) {
                Image(systemName:"arrow.triangle.branch").font(.system(size:11,weight:.medium)).foregroundStyle(Ink.blue)
                Text(previewLine).font(TypeScale.note.font).foregroundStyle(Ink.blue).lineLimit(1).truncationMode(.middle)
                Spacer(minLength:0)
            }
            .padding(.horizontal,11).padding(.vertical,8)
            .background(Ink.blue.opacity(0.08),in:RoundedRectangle(cornerRadius:8,style:.continuous))

            let parsedPos = Int(position.clean)
            let validPos = parsedPos.map { (1...max(1,count)).contains($0) } ?? false
            CollapsibleSection("优先级与高级选项",summary:(validPos ? "优先级 #\(position.clean)" : "优先级需为 1–\(max(1,count))") + " · \(enabled ? "已启用" : "已停用")\(isIP && noResolve ? " · no-resolve" : "")",isExpanded:$showAdvanced) {
                Grid(alignment:.leading,horizontalSpacing:14,verticalSpacing:11) {
                    if isIP { GridRow { Text("域名解析").foregroundStyle(Ink.soft);Toggle("仅匹配已知 IP（no-resolve）",isOn:$noResolve) } }
                    GridRow {
                        Text("本地优先级").foregroundStyle(Ink.soft)
                        HStack {
                            TextField("1",text:$position).frame(width:76)
                            Text("1 到 \(count) · 越小越优先").font(TypeScale.note.font).foregroundStyle(validPos ? Ink.soft : Ink.amber)
                            Spacer()
                            LinkButton("置顶"){position="1"}
                            LinkButton("置底"){position=String(count)}
                        }
                    }
                    GridRow {Text("规则状态").foregroundStyle(Ink.soft);Toggle("启用此规则",isOn:$enabled)}
                }
            }
            if !validPos {Hint("本地优先级请填写 1 到 \(max(1,count)) 之间的整数。",true)}
            if target=="VPN" {Hint("这条规则明确指定企业 VPN。断开时会阻断。希望断开后按原规则处理，请改在「公司网络范围」添加。",true)}
            if kind=="MATCH" {Hint("生效后，后面的普通规则将无法命中。",true)}
            if target=="SELECTED" && core.selected.isEmpty {Hint("还没有选择默认出口，命中后将阻断。",true)}
            FormEnd("保存并生效",disabled:pending || !validPos || (!geographic && kind != "MATCH" && kind != "NETWORK" && value.clean.isEmpty)) {save()}
        }.formLayout()
        .onChange(of: kind) { oldKind, nextKind in
            if oldKind == "NETWORK" && nextKind != "NETWORK" && (value == "tcp" || value == "udp") { value = "" }
            else if (oldKind == "GEOSITE" || oldKind == "GEOIP") && nextKind != "GEOSITE" && nextKind != "GEOIP" && value == "CN" { value = "" }
        }
        .onAppear {
            core.sheetIssue=""
            generation=core.state.number("generation")
            if !original.isEmpty {
                kind=original.string("kind")
                if ["IP","IP-CIDR6"].contains(kind){kind="IP-CIDR"}
                value=original.string("value")
                noResolve=original.bool("noResolve")
                enabled = !original.bool("disabled")
                target=original.string("target")
                let idx = original.number("index")
                position=String(idx > 0 ? idx : 1)
            }
        }
    }
    var placeholder:String {
        switch kind {
        case "PROCESS-NAME":return "Terminal"
        case "PROCESS-PATH":return "/Applications/Xcode.app/Contents/MacOS/xcodebuild"
        case "DST-PORT":return "22 或 8000-8080"
        case "IP-CIDR":return "10.20.0.0/16 或单个 IP"
        case "IP-RANGE":return "10.20.0.1~10.20.0.99"
        case "DOMAIN-KEYWORD":return "关键字"
        default:return "example.test"
        }
    }
    func save(){
        let normalizedValue = geographic ? "CN" : (kind == "MATCH" ? "" : (kind == "NETWORK" ? (value == "udp" ? "udp" : "tcp") : value.clean))
        let rule:Fields=["kind":kind,"value":normalizedValue,"target":target,"disabled":!enabled,"noResolve":isIP && noResolve]
        core.persist {
            pending=true
            core.send("editRule",["generation":generation,"id":isNew ? "":original.id,"name":"save","position":Int(position.clean) ?? 0,"rules":[rule]]){ r in
                pending=false
                if r["error"]==nil {nav.dismiss();nav.rulesSource="local";core.notice="已保存本地规则。"}
            }
        }
    }
}
struct RoutingEditor:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    @ViewState private var preview:Fields=[:]
    @ViewState private var mapping=[String:String]()
    @ViewState private var replace=false
    @ViewState private var working=false
    @ViewState private var confirm=false
    var body:some View {
        VStack(alignment:.leading,spacing:15) {
            EditorHeader(icon:"list.bullet.rectangle",title:"从 Clash 导入规则",subtitle:"仅保存你选定文件里的规则。节点、密钥、控制器和系统设置均不导入。")
            if preview.isEmpty {
                Hint("请选取带有 rules 的 YAML 文件。需要同时导入节点和策略组，可到订阅页导入完整配置。")
                Button("选择文件…",action:load).disabled(working)
            } else {
                HStack {
                    GroupTitle("可导入 \(preview.number("count")) 条")
                    if preview.number("skipped")>0 {Pill("跳过 \(preview.number("skipped")) 条",Ink.amber)}
                    Spacer()
                    LinkButton("重新选择",action:load).disabled(working)
                }
                if !preview.strings("exits").isEmpty {
                    Text("将原策略组映射到 Lanvia 出口").font(TypeScale.name.font)
                    ScrollView {
                        LazyVStack(spacing:9) {
                            ForEach(preview.strings("exits"),id:\.self){g in
                                HStack {
                                    Text(g).cell().help(g)
                                    Image(systemName:"arrow.right").foregroundStyle(Ink.soft)
                                    ExitPicker(selected:Binding(get:{mapping[g] ?? "SELECTED"},set:{mapping[g]=$0})).frame(width:248)
                                }
                            }
                        }
                    }.frame(height:min(204,CGFloat(preview.strings("exits").count)*35))
                    Hint("优先匹配同名策略组，否则参考文件中的首选项。不会读取其他应用的实时选择。")
                }
                if core.state.number("localCount")>0 {
                    Picker("导入方式",selection:$replace) {
                        Text("追加到本地规则末尾").tag(false)
                        Text("替换全部本地规则").tag(true)
                    }.pickerStyle(.radioGroup)
                }
                if preview.bool("hasMatch") {Hint("文件含有 MATCH。它会优先于订阅规则匹配剩余流量。",true)}
                if core.selected.isEmpty && mapping.values.contains("SELECTED") {Hint("当前还没有默认出口。命中该出口将阻断，请先导入节点或指定其他出口。",true)}
                if !preview.strings("issues").isEmpty {
                    ScrollView {Text(preview.strings("issues").joined(separator:"\n")).foregroundStyle(Ink.amber).frame(maxWidth:.infinity,alignment:.leading)}.frame(height:70)
                }
            }
            FormEnd("导入兼容规则",disabled:working || preview.isEmpty) {
                if replace {confirm=true} else {apply()}
            }
        }.formLayout()
        .onAppear{core.sheetIssue=""}
        .confirmationDialog("替换现有的 \(core.state.number("localCount")) 条本地规则？",isPresented:$confirm,titleVisibility:.visible) {
            Button("替换本地规则",role:.destructive){apply()}
            Button("取消",role:.cancel){}
        }
    }
    func load(){
        do {
            guard let content=try LocalFile.read(limit:6*1024*1024) else {return}
            preview=[:];mapping=[:];working=true;core.sheetIssue=""
            core.send("previewRules",["text":content]){ r in
                working=false
                preview=r.object("data")
                for exit in preview.strings("exits"){
                    let groups=core.groups.filter{$0.label==exit && !$0.strings("members").isEmpty}
                    mapping[exit]=groups.count==1 ? groups[0].id:preview.object("defaults").string(exit)
                }
            }
        } catch {core.sheetIssue=Message.text("read")}
    }
    func apply(){
        core.persist {
            working=true
            core.send("applyRules",["id":preview.string("token"),"on":replace,"mapping":mapping]){r in
                working=false
                if r["error"]==nil {
                    nav.rulesSource="local"
                    core.notice="已按原顺序导入 \(preview.number("count")) 条规则。可用匹配测试核对出口。"
                    nav.dismiss()
                }
            }
        }
    }
}
