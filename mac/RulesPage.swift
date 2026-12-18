import SwiftUI

struct RulesPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    @ViewState private var search=""
    @ViewState private var warning=false
    @ViewState private var offset=0
    @ViewState private var result:Fields=[:]
    @ViewState private var request=0
    @ViewState private var remove:Fields=[:]
    private let limit=80
    var items:[Fields] {result.rows("rows")}
    var body:some View {
        VStack(alignment:.leading,spacing:13) {
            HStack(spacing:12) {
                Picker("来源",selection:$nav.rulesSource) {
                    Text("全部").tag("")
                    Text("本地").tag("local")
                    Text("订阅").tag("subscription")
                    Text("公司").tag("company")
                    Text("网关").tag("gateway")
                    Text("系统").tag("system")
                }.labelsHidden().pickerStyle(.segmented).frame(maxWidth:396)
                Spacer(minLength:2)
                FinderField("搜索条件、目标或策略组",$search)
            }
            HStack {
                Text(core.mode=="rule" ? "VPN 已连接时公司范围优先，其余按顺序首条命中。" : "当前使用"+Format.kind(core.mode)+"模式，本地和订阅规则暂不参与匹配。")
                    .font(TypeScale.note.font).foregroundStyle(Ink.soft)
                Spacer()
                if result.number("conflicts")>0 || warning {
                    Toggle("仅看冲突 \(result.number("conflicts"))",isOn:$warning).toggleStyle(.checkbox)
                        .font(TypeScale.note.font).foregroundStyle(Ink.amber)
                        .help("重复条件、更宽的后缀或网段、提前出现的 MATCH 可能使后续规则失效")
                }
            }
            HeaderLine {
                Text("顺序").cell(44)
                Text("来源").cell(93)
                Text("条件与匹配值").cell()
                Text("目标").cell(126)
                Text("状态与编辑").cell(148,.trailing)
            }
            if items.isEmpty {
                empty
            } else {
                ScrollView {
                    LazyVStack(spacing:2) {
                        ForEach(items.indices,id:\.self) {i in
                            row(items[i])
                            Hairline()
                        }
                    }
                }.id(offset)
            }
            HStack {
                if core.state.bool("canUndo") {
                    Button("撤销上次配置修改"){core.send("undo")}.disabled(core.isBusy || !core.busyJobs.isEmpty)
                }
                if nav.rulesSource=="company" || nav.rulesSource=="gateway" {LinkButton("公司网络范围…"){nav.edit(.company)}}
                Spacer()
                PageBar(start:offset,count:limit,total:result.number("count")){offset=$0;fetch()}
            }
        }.onAppear{fetch()}
        .onChange(of:core.revision){fetch()}
        .onChange(of:nav.rulesSource){offset=0;fetch()}
        .onChange(of:warning){offset=0;fetch()}
        .onChange(of:search){offset=0;fetch(delayed:true)}
        .confirmationDialog("删除这条本地规则？",isPresented:Binding(get:{!remove.isEmpty},set:{if !$0 {remove=[:]}}),titleVisibility:.visible) {
            Button("删除规则",role:.destructive){edit(remove,"delete")}
        } message: {Text(remove.string("kind")+" "+remove.string("value"))}
    }
    @ViewBuilder var empty:some View {
        if !search.isEmpty || warning {
            EmptyState("magnifyingglass","没有匹配的规则","试试更短的名称或显示全部来源。","清除筛选"){search="";warning=false;nav.rulesSource=""}
        } else if nav.rulesSource=="subscription" {
            EmptyState("tray","暂无订阅规则","启用含有 rules 的订阅，保留其中的先后顺序。","管理订阅"){nav.page = .subscriptions}
        } else if nav.rulesSource=="gateway" || nav.rulesSource=="company" {
            EmptyState("building.2","尚无公司网络范围","手动添加的范围与本次网关授权只在 VPN 已连接时生效。","管理公司范围…"){nav.edit(.company)}
        } else {
            EmptyState("slider.horizontal.3","暂无本地规则","可以添加一条规则，或从 Clash 配置中只导入规则。","添加规则…"){nav.edit(.rule)}
        }
    }
    func row(_ r:Fields)->some View {
        let local=r.string("group")=="local"
        let index=r.number("index")
        let enabled = !r.bool("disabled")
        let group=r.string("group")
        let source=["system":"系统","company":"公司范围","local":"本地","gateway":"网关授权"][group] ?? core.rowName(r.string("source"))
        let category=r.string("kind")+(r.bool("noResolve") ? " · no-resolve":"")
        let grants=r.object("resource")
        let covered=r.number("covered")
        let extra = grants.isEmpty ? "" : " · "+grants.string("protocol").uppercased()+" \(grants.number("from"))–\(grants.number("to"))"
        return HStack(spacing:12) {
            Text(enabled ? String(r.number("order")):"—").foregroundStyle(Ink.soft).cell(44)
            Text(source).cell(93).help(source)
            NameDetail(r.string("value").isEmpty ? "其余目标":r.string("value"),category+extra,enabled ? Ink.primary:Ink.soft).cell()
            Text(core.name(r.string("target"))).cell(126).help(core.name(r.string("target")))
            HStack(spacing:6) {
                Spacer(minLength:0)
                if covered>0 {
                    Pill("被 #\(covered) 覆盖",Ink.amber).help("条件已被第 \(covered) 条规则覆盖")
                } else if r.bool("inactive") {
                    Pill(["company","gateway"].contains(group) ? "未连接或未授权":"暂未生效")
                }
                if local {
                    Toggle("启用规则",isOn:Binding(get:{enabled},set:{edit(r,"toggle",on:$0)})).labelsHidden().selectStyle()
                    Menu {
                        Button("编辑…"){nav.edit(.rule,r)}
                        Button("置顶"){edit(r,"move",position:1)}.disabled(index<=1)
                        Button("上移"){edit(r,"move",position:index-1)}.disabled(index<=1)
                        Button("下移"){edit(r,"move",position:index+1)}.disabled(index>=result.number("local"))
                        Button("移至末尾"){edit(r,"move",position:result.number("local"))}
                        Divider()
                        Button("删除…",role:.destructive){remove=r}
                    } label:{Image(systemName:"ellipsis.circle")}.menuStyle(.borderlessButton).fixedSize().help("编辑优先级或删除规则")
                } else if covered==0 && !r.bool("inactive") {
                    Pill("生效中",Ink.teal)
                }
            }.frame(width:148)
        }.rowsStyle()
        .onTapGesture(count:2){if local {nav.edit(.rule,r)}}
        .contextMenu {
            if local {
                Button("编辑…"){nav.edit(.rule,r)}
                Button("置顶"){edit(r,"move",position:1)}.disabled(index==1)
                Button("删除…",role:.destructive){remove=r}
            } else if group=="company" || group=="gateway" {
                Button("公司网络范围…"){nav.edit(.company)}
            } else if group=="subscription" {
                Button("查看订阅"){nav.selectedFeed=r.string("source");nav.page = .subscriptions}
            }
            Button("匹配测试…"){nav.test(Format.example(r))}
        }
    }
    func fetch(delayed:Bool=false){
        request &+= 1
        let serial=request
        DispatchQueue.main.asyncAfter(deadline:.now()+(delayed ? 0.16:0)) {
            guard request==serial,nav.page == .rules else {return}
            let q:Fields=["offset":offset,"limit":limit,"search":String(search.clean.prefix(110)),"group":nav.rulesSource,"level":warning ? "warning":""]
            core.send("rulePage",["query":q]) { r in
                guard serial==request, r["error"]==nil else {return}
                result=r.object("data")
                if offset>0 && offset>=result.number("count"){offset=0;fetch()}
            }
        }
    }
    func edit(_ r:Fields,_ op:String,position:Int=0,on:Bool=false) {
        core.persist {
            core.send("editRule",["id":r.id,"generation":result.number("generation"),"name":op,"on":on,"position":position])
        }
    }
}

extension Format {
    static func example(_ r:Fields)->Fields {
        let v=r.string("value")
        switch r.string("kind") {
        case "PROCESS-NAME":return ["process":v]
        case "DOMAIN","DOMAIN-SUFFIX":return ["host":v]
        case "IP","IP-CIDR","IP-CIDR6","IP-RANGE":
            return ["host":String(v.prefix(while:{$0 != "/" && $0 != "~"}))]
        default:return [:]
        }
    }
}
