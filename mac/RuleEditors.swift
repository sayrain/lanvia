import SwiftUI

struct ExitPicker:View {
    @EnvironmentObject var core:Core
    @Binding var selected:String
    var body:some View {
        let item=core.index.entries[selected]
        let value=item.map{$0.label+" · "+core.name($0.string("feed"))} ?? core.name(selected)
        ChoiceMenu("规则目标",selection:$selected,value:value) {
            ForEach(["SELECTED","DIRECT","REJECT","VPN"],id:\.self){key in Text(core.name(key)).tag(key)}
            if !core.groups.isEmpty {
                Divider()
                ForEach(core.groups,id:\.id){g in
                    Text(g.label+" · "+core.name(g.string("feed"))).tag(g.id)
                }
            }
            if !core.nodes.isEmpty {
                Divider()
                ForEach(core.nodes,id:\.id){n in
                    Text(n.label+" · "+core.name(n.string("feed"))).tag(n.id)
                }
            }
        }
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
    private var isIP:Bool {kind.hasPrefix("IP") || kind=="GEOIP"}
    private var count:Int {core.state.number("localCount")+(original.isEmpty ? 1:0)}
    private var geographic:Bool {kind=="GEOSITE" || kind=="GEOIP"}
    var body:some View {
        VStack(alignment:.leading,spacing:16) {
            EditorHeader(icon:"slider.horizontal.3",title:original.isEmpty ? "添加本地规则":"编辑本地规则",subtitle:"按位置从上到下匹配。本地规则位于订阅规则之前。")
            Grid(alignment:.leading,horizontalSpacing:16,verticalSpacing:13) {
                GridRow {
                    Text("条件")
                    Options("匹配条件",$kind,[("DOMAIN-SUFFIX","域名后缀"),("DOMAIN","完整域名"),("DOMAIN-KEYWORD","域名关键字"),("IP-CIDR","IP 或 CIDR"),("IP-RANGE","IP 范围"),("PROCESS-NAME","应用进程"),("GEOSITE","国内域名库"),("GEOIP","国内 IP 库"),("MATCH","匹配所有其余流量")])
                }
                if kind != "MATCH" {
                    GridRow {
                        Text("匹配值")
                        if geographic {Text("CN · 内置离线数据").foregroundStyle(Ink.soft)}
                        else { TextField(placeholder,text:$value) }
                    }
                }
                if isIP { GridRow { Text("域名解析");Toggle("仅匹配已知 IP（no-resolve）",isOn:$noResolve) } }
                GridRow {
                    Text("出口")
                    ExitPicker(selected:$target)
                }
                GridRow {
                    Text("本地优先级")
                    HStack {
                        TextField("1",text:$position).frame(width:82)
                        Text("1 到 \(count) · 越小越优先").foregroundStyle(Ink.soft)
                        Spacer()
                        LinkButton("置顶"){position="1"}
                        LinkButton("置底"){position=String(count)}
                    }
                }
                GridRow {Text("状态");Toggle("启用此规则",isOn:$enabled)}
            }
            if target=="VPN" {Hint("这条规则明确指定企业 VPN。断开时会阻断。希望断开后按原规则处理，请改在「公司网络范围」添加。",true)}
            if kind=="MATCH" {Hint("生效后，后面的普通规则将无法命中。",true)}
            if target=="SELECTED" && core.selected.isEmpty {Hint("还没有选择默认策略，命中后将阻断。",true)}
            FormEnd("保存并生效",disabled:pending || !(1...max(1,count)).contains(Int(position) ?? 0) || !geographic && kind != "MATCH" && value.clean.isEmpty) {save()}
        }.formLayout()
        .onAppear {
            core.issue=""
            generation=core.state.number("generation")
            if !original.isEmpty {
                kind=original.string("kind")
                if ["IP","IP-CIDR6"].contains(kind){kind="IP-CIDR"}
                value=original.string("value")
                noResolve=original.bool("noResolve")
                enabled = !original.bool("disabled")
                target=original.string("target")
                position=String(original.number("index"))
            }
        }
    }
    var placeholder:String {
        switch kind {
        case "PROCESS-NAME":return "Terminal"
        case "IP-CIDR":return "10.20.0.0/16 或单个 IP"
        case "IP-RANGE":return "10.20.0.1~10.20.0.99"
        case "DOMAIN-KEYWORD":return "关键字"
        default:return "example.test"
        }
    }
    func save(){
        let rule:Fields=["kind":kind,"value":geographic ? "CN":kind=="MATCH" ? "":value.clean,"target":target,"disabled":!enabled,"noResolve":isIP && noResolve]
        core.persist {
            pending=true
            core.send("editRule",["generation":generation,"id":original.id,"name":"save","position":Int(position) ?? 0,"rules":[rule]]){ r in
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
                if core.selected.isEmpty && mapping.values.contains("SELECTED") {Hint("当前还没有默认策略。命中该出口将阻断，请先导入节点或指定其他出口。",true)}
                if !preview.strings("issues").isEmpty {
                    ScrollView {Text(preview.strings("issues").joined(separator:"\n")).foregroundStyle(Ink.amber).frame(maxWidth:.infinity,alignment:.leading)}.frame(height:70)
                }
            }
            FormEnd("导入兼容规则",disabled:working || preview.isEmpty) {
                if replace {confirm=true} else {apply()}
            }
        }.formLayout()
        .onAppear{core.issue=""}
        .confirmationDialog("替换现有的 \(core.state.number("localCount")) 条本地规则？",isPresented:$confirm,titleVisibility:.visible) {
            Button("替换本地规则",role:.destructive){apply()}
        }
    }
    func load(){
        do {
            guard let content=try LocalFile.read(limit:6*1024*1024) else {return}
            preview=[:];mapping=[:];working=true;core.issue=""
            core.send("previewRules",["text":content]){ r in
                working=false
                preview=r.object("data")
                for exit in preview.strings("exits"){
                    let groups=core.groups.filter{$0.label==exit && !$0.strings("members").isEmpty}
                    mapping[exit]=groups.count==1 ? groups[0].id:preview.object("defaults").string(exit)
                }
            }
        } catch {core.issue=Message.text("read")}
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
