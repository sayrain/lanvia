import SwiftUI

struct RulesPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    @ViewState private var search=""
    @ViewState private var warning=false
    @ViewState private var offset=0
    @ViewState private var expanded=0
    @ViewState private var result:Fields=[:]
    @ViewState private var request=0
    @ViewState private var remove:Fields=[:]
    private let limit=80
    var items:[Fields] {result.rows("rows")}
    var reviewWidth:CGFloat {result.number("local")>0 && ["","local"].contains(nav.rulesSource) ? 202:154}
    var explanation:String {
        if core.mode != "rule" {return "当前使用"+Format.kind(core.mode)+"模式，本地和订阅规则暂不参与匹配。"}
        if ["company","gateway"].contains(nav.rulesSource) {return "公司范围随 VPN 连接生效，网关授权以本次连接为准。"}
        return "按顺序匹配。实际出口以活跃连接为准。"
    }
    var body:some View {
        VStack(alignment:.leading,spacing:12) {
            // 顶部可视化优先级流向条：与内核 policy.MatchSession 实际执行顺序保持严格一致。
            VStack(alignment:.leading,spacing:6) {
                HStack(spacing:6) {
                    if core.mode == "rule" {
                        flowStage("1. 公司 VPN", tag: "company", color: Ink.indigo)
                        Image(systemName:"arrow.right").font(.system(size:9,weight:.semibold)).foregroundStyle(Ink.soft.opacity(0.6))
                        flowStage("2. 本地规则", tag: "local", color: Ink.blue)
                        Image(systemName:"arrow.right").font(.system(size:9,weight:.semibold)).foregroundStyle(Ink.soft.opacity(0.6))
                        flowStage("3. 局域网", tag: "system", color: Ink.soft)
                        Image(systemName:"arrow.right").font(.system(size:9,weight:.semibold)).foregroundStyle(Ink.soft.opacity(0.6))
                        flowStage("4. 订阅规则", tag: "subscription", color: Ink.soft)
                        Image(systemName:"arrow.right").font(.system(size:9,weight:.semibold)).foregroundStyle(Ink.soft.opacity(0.6))
                        flowStage("5. 兜底匹配", tag: "", color: Ink.soft)
                    } else {
                        flowStage("1. 公司 VPN", tag: "company", color: Ink.indigo)
                        Image(systemName:"arrow.right").font(.system(size:9,weight:.semibold)).foregroundStyle(Ink.soft.opacity(0.6))
                        flowStage("2. 局域网", tag: "system", color: Ink.soft)
                        Image(systemName:"arrow.right").font(.system(size:9,weight:.semibold)).foregroundStyle(Ink.soft.opacity(0.6))
                        flowStage("3. \(Format.kind(core.mode))模式", tag: "", color: Ink.blue)
                    }
                    Spacer(minLength:0)
                }
                Text(explanation)
                    .font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1)
            }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:12,elevated:true)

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
                FinderField("搜索 #编号、条件或策略组",$search)
            }
            if core.state.number("exceptionCount")>0 || result.number("conflicts")>0 || warning {
                HStack {
                    Spacer()
                    if core.state.number("exceptionCount")>0 {
                        LinkButton("本地例外 \(core.state.number("exceptionCount"))…"){nav.edit(.conflicts,["active":true])}
                    }
                    if result.number("conflicts")>0 {
                        LinkButton("处理策略冲突…"){
                            nav.edit(.conflicts,["group":nav.rulesSource,"search":String(search.clean.prefix(110))])
                        }.accessibilityIdentifier("review-conflicts")
                    }
                    if result.number("conflicts")>0 || warning {
                        Toggle("仅看策略冲突 \(result.number("conflicts"))",isOn:$warning).toggleStyle(.checkbox)
                            .font(TypeScale.note.font).foregroundStyle(result.number("conflicts")>0 ? Ink.amber:Ink.soft)
                            .help("完整覆盖且当前 TCP 首选出口不同才提示。同一出口不计冲突，待解析的结果需在连接中确认。")
                    }
                }
            }
            VStack(alignment:.leading,spacing:6) {
                HeaderLine {
                    Text("顺序").cell(44)
                    Text("来源").cell(84)
                    Text("条件与匹配值").cell()
                    Text("规则目标").cell(132)
                    Text("命中与出口 · 预判").cell(reviewWidth,.trailing)
                }
                if items.isEmpty {
                    empty
                } else {
                    ScrollViewReader {reader in
                        ScrollView {
                            LazyVStack(spacing:2) {
                                ForEach(items.indices,id:\.self) {i in
                                    let r=items[i]
                                    let order=r.number("order")
                                    VStack(spacing:0) {
                                        row(r)
                                        if order>0 && expanded==order && !r.object("hit").isEmpty {
                                            RuleHitDetail(row:r)
                                        }
                                        Hairline().opacity(0.65)
                                    }.id(i)
                                }
                            }
                        }.id(offset)
                        .onChange(of:expanded){
                            if expanded>0,let index=items.firstIndex(where:{$0.number("order")==expanded}) {
                                DispatchQueue.main.async{reader.scrollTo(index)}
                            }
                        }
                    }
                }
            }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:10,elevated:true)
            HStack {
                if !core.state.string("undoStrict").isEmpty {CertificateUndoButton()}
                else if core.state.bool("canUndo") {
                    Button("撤销上次配置修改"){core.send("undo")}.disabled(core.isBusy || !core.busyJobs.isEmpty)
                }
                if nav.rulesSource=="company" || nav.rulesSource=="gateway" {LinkButton("公司网络范围…"){nav.edit(.company)}}
                Spacer()
                PageBar(start:offset,count:limit,total:result.number("count")){expanded=0;offset=$0;fetch()}
            }
        }.onAppear{fetch()}
        .onChange(of:core.revision){expanded=0;fetch()}
        .onChange(of:nav.rulesSource){expanded=0;offset=0;fetch()}
        .onChange(of:warning){expanded=0;offset=0;fetch()}
        .onChange(of:search){expanded=0;offset=0;fetch(delayed:true)}
        .confirmationDialog("删除这条本地规则？",isPresented:Binding(get:{!remove.isEmpty},set:{if !$0 {remove=[:]}}),titleVisibility:.visible) {
            Button("删除规则",role:.destructive){edit(remove,"delete")}
        } message: {Text(remove.string("kind")+" "+remove.string("value"))}
    }
    @ViewBuilder var empty:some View {
        if warning && search.isEmpty {
            EmptyState("checkmark.circle","当前筛选下没有策略冲突","重复规则和指向相同出口的规则不会触发提示。","显示全部规则"){warning=false;nav.rulesSource=""}
        } else if !search.isEmpty {
            EmptyState("magnifyingglass","没有匹配的规则","试试更短的名称或显示全部来源。","清除筛选"){search="";warning=false;nav.rulesSource=""}
        } else if nav.rulesSource=="subscription" {
            EmptyState("tray","暂无订阅规则","启用含有 rules 的订阅，保留其中的先后顺序。","管理订阅"){nav.page = .subscriptions}
        } else if nav.rulesSource=="gateway" || nav.rulesSource=="company" {
            EmptyState("building.2","尚无公司网络范围","手动添加的范围与本次网关授权只在 VPN 已连接时生效。","管理公司范围…"){nav.edit(.company)}
        } else {
            EmptyState("slider.horizontal.3","暂无本地规则","可以添加一条规则，或从 Clash 配置中只导入规则。","添加规则…"){nav.edit(.rule)}
        }
    }
    private func flowStage(_ label:String, tag:String, color:Color)->some View {
        let selected = !tag.isEmpty && nav.rulesSource == tag
        return Button {
            nav.rulesSource = selected ? "" : tag
        } label: {
            Text(label).font(TypeScale.caption.font)
                .foregroundStyle(selected ? .white : color)
                .padding(.horizontal,8).padding(.vertical,4)
                .background(selected ? color : color.opacity(0.10),in:RoundedRectangle(cornerRadius:6,style:.continuous))
                .contentShape(Rectangle())
        }.buttonStyle(.plain)
    }

    func row(_ r:Fields)->some View {
        let local=r.string("group")=="local"
        let index=r.number("index")
        let enabled = !r.bool("disabled")
        let group=r.string("group")
        let source=["system":"系统","company":"公司范围","local":"本地","gateway":"网关授权"][group] ?? core.rowName(r.string("source"))
        let sourceColor:Color = group=="local" ? Ink.blue : (group=="company" || group=="gateway") ? Ink.indigo : Ink.soft
        let target=r.string("target")
        let resolved=target=="SELECTED" ? core.selected:target
        let routeGroup=core.groupID(resolved)
        let kindMap=["DOMAIN-SUFFIX":"域名后缀","DOMAIN":"完整域名","DOMAIN-KEYWORD":"域名关键字","IP-CIDR":"IP 网段","IP-CIDR6":"IPv6 网段","IP-RANGE":"IP 范围","PROCESS-NAME":"应用进程","PROCESS-PATH":"进程路径","DST-PORT":"目标端口","NETWORK":"传输协议","GEOSITE":"国内域名库","GEOIP":"国内 IP 库","LAN":"局域网","MATCH":"兜底 MATCH"]
        let category=(kindMap[r.string("kind")] ?? r.string("kind"))+(r.bool("noResolve") ? " · no-resolve":"")
        let grants=r.object("resource")
        let hit=r.object("hit")
        let order=r.number("order")
        let extra = grants.isEmpty ? "" : " · "+grants.string("protocol").uppercased()+" \(grants.number("from"))–\(grants.number("to"))"
        return HStack(spacing:12) {
            Text(enabled && r.number("order")>0 ? String(r.number("order")):"—").foregroundStyle(Ink.soft).cell(44)
            Pill(source, sourceColor).frame(width:84,alignment:.leading).help(source)
            HStack(spacing:7) {
                Text(r.string("value").isEmpty ? "其余目标":r.string("value"))
                    .font(TypeScale.name.font).foregroundStyle(enabled ? Ink.primary:Ink.soft)
                    .lineLimit(1).truncationMode(.middle)
                Text(category+extra)
                    .font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                    .padding(.horizontal,6).padding(.vertical,2)
                    .background(Ink.subtle,in:RoundedRectangle(cornerRadius:5,style:.continuous))
                    .lineLimit(1)
            }.cell().help((r.string("value").isEmpty ? "其余目标":r.string("value")) + " · " + category + extra)
            if !routeGroup.isEmpty {
                let path=core.groupPath(routeGroup)
                let leaf = path.last ?? ""
                let leafEntry = core.index.entries[leaf] ?? [:]
                let rawDetail = leaf.isEmpty ? "暂无可用出口" : core.name(leaf)
                let flag = leaf.isEmpty ? nil : RegionFlag.flag(region:leafEntry.string("region"),name:rawDetail)
                let detail = flag.map { $0 + " " + RegionFlag.cleanTitle(rawDetail) } ?? rawDetail
                Button {nav.inspectPolicy(group:routeGroup)} label:{
                    NameDetail(core.name(routeGroup),hit.strings("path").last==path.last && !hit.bool("needsIP") ? "":detail,Ink.blue)
                }.buttonStyle(.plain).cell(132).help(core.pathLabel(path))
            } else {
                let name=target=="SELECTED" && !resolved.isEmpty ? core.name(resolved):core.name(target)
                let exitColor:Color = target=="DIRECT" ? Ink.teal : target=="VPN" ? Ink.indigo : target=="REJECT" ? Ink.bad : Ink.blue
                Pill(name, exitColor).frame(width:132,alignment:.leading).help(name)
            }
            HStack(spacing:6) {
                Spacer(minLength:0)
                if !hit.isEmpty {
                    RuleHitButton(hit:hit,conflict:r.bool("conflict"),exception:!r.string("exception").isEmpty,open:order==expanded){
                        expanded=order==expanded ? 0:order
                    }
                } else if r.bool("inactive") {
                    Pill(["company","gateway"].contains(group) ? "未连接或未授权":"暂未生效")
                } else if !enabled {
                    Pill("已停用")
                } else if r.string("kind")=="LAN" {
                    LinkButton("配置…"){nav.edit(.lan)}
                } else {
                    Button("匹配测试…"){nav.test(Format.example(r))}
                        .buttonStyle(.plain).font(TypeScale.note.font).foregroundStyle(Ink.blue)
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
                }
            }.frame(width:reviewWidth)
        }.rowsStyle(order>0 && expanded==order)
        .onTapGesture(count:2){if local {nav.edit(.rule,r)} else if r.string("kind")=="LAN"{nav.edit(.lan)}}
        .contextMenu {
            if local {
                Button("编辑…"){nav.edit(.rule,r)}
                Button("置顶"){edit(r,"move",position:1)}.disabled(index==1)
                Button("删除…",role:.destructive){remove=r}
            } else if r.string("kind")=="LAN" {
                Button("配置局域网…"){nav.edit(.lan)}
            } else if group=="company" || group=="gateway" {
                Button("公司网络范围…"){nav.edit(.company)}
            } else if group=="subscription" {
                Button("查看订阅"){nav.selectedFeed=r.string("source");nav.page = .subscriptions}
            }
            Button("匹配测试…"){nav.test(Format.example(r))}
            let n=hit.isEmpty ? order:hit.number("order")
            if n>0 && !r.bool("inactive") {
                Button("查看命中 #\(n) 的活跃连接"){nav.showRuleConnections(n,hit:hit)}
            }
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
                if offset>0 && offset>=result.number("count"){expanded=0;offset=0;fetch()}
            }
        }
    }
    func edit(_ r:Fields,_ op:String,position:Int=0,on:Bool=false) {
        core.persist {
            core.send("editRule",["id":r.id,"generation":result.number("generation"),"name":op,"on":on,"position":position])
        }
    }
}

private struct RuleHitButton:View {
    @EnvironmentObject var core:Core
    let hit:Fields
    let conflict,exception,open:Bool
    let action:()->Void

    var body:some View {
        let n=hit.number("order")
        let label=hit.string("host").isEmpty ? "较早规则":"命中"
        let title=(conflict ? "冲突 · ":(exception ? "本地例外 · ":""))+(n>0 ? "\(label) #\(n)":hit.string("rule"))
        let leaf=hit.strings("path").last.map{core.name($0)} ?? "暂无可用出口"
        let value=hit.bool("needsIP") ? "待解析 IP":(hit.bool("automatic") ? "首选 "+leaf:leaf)
        let help=title+"  "+hit.string("rule")+"\n"+core.pathLabel(hit.strings("path"))
        let toggle=open ? "收起详情":"展开详情"
        let accessibility="\(title)，\(value)，\(toggle)"
        return Button(action:action) {
            HStack(spacing:7) {
                VStack(alignment:.trailing,spacing:3) {
                    Text(title).font(TypeScale.action.font).foregroundStyle(conflict ? Ink.amber:Ink.soft)
                    Text(value).font(TypeScale.note.font).foregroundStyle(Ink.primary)
                }.lineLimit(1).truncationMode(.middle)
                Image(systemName:open ? "chevron.down":"chevron.right")
                    .font(.system(size:10,weight:.medium)).foregroundStyle(Ink.soft).frame(width:10)
            }.contentShape(Rectangle())
        }.buttonStyle(.plain).help(help).accessibilityLabel(accessibility)
    }
}

private struct RuleHitDetail:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    let row:Fields
    var hit:Fields {row.object("hit")}
    var body:some View {
        let n=hit.number("order")
        let host=hit.string("host")
        let path=hit.strings("path")
        let group=core.groupID(hit.string("target"))
        let condition=(n>0 ? "#\(n)  ":"")+hit.string("rule")+" · "+core.sourceName(hit.string("source"))
        VStack(alignment:.leading,spacing:7) {
            KeyValue(host.isEmpty ? "覆盖条件":"命中规则",condition)
            KeyValue(hit.bool("needsIP") ? "暂定出口":"预判出口",core.pathLabel(path))
            if n != row.number("order") {
                KeyValue("本条目标",core.pathLabel(hit.strings("requested")))
            }
            if row.bool("conflict") {
                Text(row.string("group")=="subscription" && hit.string("source")==row.string("source") ?
                     "同一订阅内，较早规则完整覆盖本条，当前 TCP 首选出口不同。":"已有其他规则完整覆盖本条，当前 TCP 首选出口不同。")
                    .foregroundStyle(Ink.amber)
            } else if !row.string("exception").isEmpty {
                Text("本机已选择这条例外。订阅中的原始顺序保持不变。").foregroundStyle(Ink.teal)
            }
            if hit.bool("needsIP") {
                Text("还有依赖 IP 的规则，解析后可能改走其他出口。").foregroundStyle(Ink.soft)
            } else if hit.bool("automatic") {
                Text("显示当前首选节点，连接失败时可能切换到其他成员。").foregroundStyle(Ink.soft)
            }
            HStack(spacing:14) {
                Text(host.isEmpty ? "需指定目标才能验证命中":host+" · TCP 443").lineLimit(1).truncationMode(.middle).foregroundStyle(Ink.soft).help(host)
                Spacer(minLength:4)
                if !group.isEmpty {LinkButton("查看策略"){nav.inspectPolicy(group:group)}}
                LinkButton("匹配测试…"){nav.test(Format.example(row))}
                if n>0 {
                    LinkButton("查看 #\(n) 活跃连接",arrow:true){nav.showRuleConnections(n,hit:hit)}
                }
            }
        }.font(TypeScale.note.font).padding(.horizontal,14).padding(.vertical,10)
            .background(Ink.subtle,in:RoundedRectangle(cornerRadius:7))
    }
}

extension Format {
    static func example(_ r:Fields)->Fields {
        let host=r.object("hit").string("host")
        if !host.isEmpty {return ["host":host]}
        let v=r.string("value")
        switch r.string("kind") {
        case "PROCESS-NAME":return ["process":v]
        case "PROCESS-PATH":return ["processPath":v]
        case "DOMAIN","DOMAIN-SUFFIX":return ["host":v]
        case "IP","IP-CIDR","IP-CIDR6","IP-RANGE":
            return ["host":String(v.prefix(while:{$0 != "/" && $0 != "~"}))]
        default:return [:]
        }
    }
}
