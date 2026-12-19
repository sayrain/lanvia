import SwiftUI

struct ProxyPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var meter:TrafficData
    @EnvironmentObject var nav:Navigation
    @ViewState private var search=""
    @ViewState private var source=""
    @ViewState private var kind=""
    @ViewState private var region=""
    @ViewState private var availability=""
    @ViewState private var order=""
    @ViewState private var stars=false
    @ViewState private var gridView=true
    @ViewState private var offset=0
    @ViewState private var candidates:[Fields]=[]
    @ViewState private var confirm=false
    private let limit=72
    var group:Fields {core.groups.first{$0.id==nav.selectedGroup} ?? [:]}
    var member:String {core.groupValue(group)}
    var filters:[String] {[nav.selectedGroup,search,source,kind,region,availability,order,String(stars)]}
    var noWork:Bool {core.busyJobs.isEmpty}
    var body:some View {
        if core.nodes.isEmpty {
            EmptyState("point.3.connected.trianglepath.dotted","还没有可用的代理节点","导入含有节点的 Clash 配置。订阅中的手选、延迟优选和故障转移策略组会一起出现。","管理订阅"){nav.page = .subscriptions}
        } else {
            VStack(alignment:.leading,spacing:12) {
                choices
                filtersBar
                if !gridView {
                    HeaderLine {
                        Text("").cell(23)
                        Text("节点或策略组").cell()
                        Text("协议").cell(103)
                        Text("地区").cell(67)
                        Text("延迟").cell(82,.trailing)
                        Text("今日流量").cell(86,.trailing)
                        Text("操作").cell(71,.trailing)
                    }
                }
                if candidates.isEmpty {
                    EmptyState("magnifyingglass","没有匹配的成员","可放宽筛选，或查看其他策略组。","清除筛选"){reset()}
                } else {
                    ScrollView {
                        if gridView {
                            LazyVGrid(columns:[GridItem(.adaptive(minimum:208,maximum:300),spacing:10)],spacing:10) {
                                ForEach(candidates.dropFirst(offset).prefix(limit),id:\.id) {row in
                                    memberCard(row)
                                }
                            }.padding(.vertical,2)
                        } else {
                            LazyVStack(spacing:1){
                                ForEach(candidates.dropFirst(offset).prefix(limit),id:\.id) {row in
                                    memberRow(row)
                                }
                            }
                        }
                    }.id("\(offset)-\(gridView)")
                }
                HStack {
                    Text(core.preferences.string("probeMode")=="url-test" ? "当前为 HTTP 204 端到端真延迟测速，点击延迟即可单测。":"点击延迟测速，悬停查看失败原因和建议。可在设置切换 204 测速。")
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft).lineLimit(1)
                    Spacer(minLength:0)
                    Button {confirm=true} label:{Label("批量测速…",systemImage:"bolt.fill")}.disabled(!noWork || batchIDs.isEmpty)
                    PageBar(start:offset,count:limit,total:candidates.count){offset=$0}
                }
            }
            .onAppear {
                if !nav.pendingNode.isEmpty {
                    search=core.name(nav.pendingNode);nav.pendingNode=""
                } else if nav.selectedGroup.isEmpty {nav.selectedGroup=core.firstGroup}
                compute()
            }
            .onChange(of:nav.selectedGroup){reset()}
            .onChange(of:filters){offset=0;compute()}
            .onChange(of:core.revision){compute()}
            .confirmationDialog("测试筛选结果中的 \(batchIDs.count) 个节点？",isPresented:$confirm,titleVisibility:.visible) {
                Button("开始测速"){core.probe(batchIDs)}.disabled(batchIDs.isEmpty)
                Button("取消",role:.cancel){}
            } message:{Text(core.preferences.string("probeMode")=="url-test" ? "将通过节点隧道请求 204 连通性测速，最多同时测试 6 个。":"仅与所选节点建立首跳连接，最多同时测试 6 个，不访问测速网站。")}
        }
    }
    var choices:some View {
        let path=core.groupPath(group.id)
        let examples=core.examples(using:group.id)
        let other=core.fallback
        let otherGroup=core.groupID(other.string("target"))
        let label=core.pathLabel(other.strings("path"))
        return VStack(alignment:.leading,spacing:9) {
            HStack(spacing:10) {
                GroupTitle("策略组")
                ChoiceMenu("策略组",selection:$nav.selectedGroup,value:group.isEmpty ? "全部节点":group.label+" · "+core.name(group.string("feed"))) {
                    Text("全部节点").tag("")
                    ForEach(core.groups,id:\.id) {g in Text(g.label+" · "+core.name(g.string("feed"))).tag(g.id) }
                }.frame(minWidth:128,maxWidth:263).help("查看该组的成员。各组单独选择，切换列表不会修改规则。")
                if !group.isEmpty {Pill(Format.kind(group.string("kind")),Ink.blue)}
                Spacer(minLength:0)
                if !group.isEmpty && core.usesSelection && group.id != core.selected {
                    LinkButton("用作"+core.selectionLabel){core.choose(group.id)}
                }
                LinkButton("分流规则",arrow:true){nav.rulesSource="";nav.page = .rules}
                Picker("视图样式",selection:$gridView) {
                    Image(systemName:"square.grid.2x2").tag(true).help("卡片网格")
                    Image(systemName:"list.bullet").tag(false).help("列表视图")
                }.pickerStyle(.segmented).labelsHidden().frame(width:68)
            }
            if !group.isEmpty {
                HStack(spacing:10) {
                    Text(group.string("kind")=="select" ? "本组选择":"首选路径").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    let pathText=core.pathLabel(Array(path.dropFirst()))
                    Text(pathText).font(TypeScale.name.font).foregroundStyle(path.isEmpty ? Ink.amber:Ink.primary)
                        .lineLimit(1).truncationMode(.middle).help(pathText)
                    if let node=path.last,core.index.entries[node] != nil {
                        Pill(core.latency(node),core.latencyColor(node))
                    }
                    Spacer(minLength:0)
                    if core.mode=="direct" {
                        Text("直连模式下保留选择").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    } else if !examples.isEmpty {
                        Text("关联预览 · "+examples).font(TypeScale.note.font).lineLimit(1).foregroundStyle(Ink.soft).help(examples)
                    }
                }
            } else {
                Hint(core.usesSelection ? "可单独设置"+core.selectionLabel+"，各策略组保留原选择。":"在这里查看和测速。需要更换节点时，请在对应的手选组中选择。")
            }
            if core.mode=="direct" {
                Hint("普通流量直连。局域网配置和已连接的公司 VPN 范围仍生效。")
            } else {
                HStack(spacing:10) {
                    Text(core.fallbackLabel).font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    Text(label).font(TypeScale.note.font).lineLimit(1).truncationMode(.middle).help(label)
                    Spacer(minLength:0)
                    if !otherGroup.isEmpty && otherGroup != group.id {
                        LinkButton("查看该组"){nav.selectedGroup=otherGroup}
                    } else if group.string("kind")=="select" {
                        Text("点击卡片立即切换本组出口").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    } else if !group.isEmpty {
                        Text("连接失败时按顺序尝试其他成员").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    }
                }
            }
        }.cardSurface(fill:Ink.subtle,border:Ink.stroke,cornerRadius:11,padding:12)
    }
    var filtersBar:some View {
        HStack(spacing:8) {
            FinderField("搜索节点",$search)
            Toggle(isOn:$stars) {
                Image(systemName:stars ? "star.fill":"star").font(.system(size:13,weight:.medium))
                    .foregroundStyle(stars ? Ink.amber:Ink.soft)
                    .frame(width:28,height:28)
                    .background(stars ? Ink.amber.opacity(0.12) : Ink.page,in:RoundedRectangle(cornerRadius:7,style:.continuous))
                    .overlay(RoundedRectangle(cornerRadius:7,style:.continuous).strokeBorder(stars ? Ink.amber.opacity(0.55) : Ink.soft.opacity(0.3),lineWidth:1))
                    .contentShape(Rectangle())
            }.toggleStyle(.button).buttonStyle(.plain).help("仅收藏").accessibilityLabel("仅收藏")
            Options("订阅",$source,[("","所有订阅")]+core.feeds.filter{$0.bool("enabled")}.map{($0.id,$0.label)},108)
            Options("协议",$kind,[("","所有协议")]+Set(core.nodes.map{Format.transport($0)}).sorted().map{($0,$0)},102)
            Options("地区",$region,[("","地区")]+Set(core.nodes.map{$0.string("region")}).filter{!$0.isEmpty}.sorted().map{($0,$0)},80)
            Options("可用性",$availability,[("","状态"),("available","可达"),("failed","不可达"),("unknown","未测")],80)
            Options("排序",$order,[("","原顺序"),("name","按名称"),("latency","低延迟"),("region","按地区")],88)
        }
    }
    /// Clash 风格自适应节点卡片：点击卡片即可选择，右上角收藏，右下角延迟测速胶囊。
    func memberCard(_ r:Fields)->some View {
        let id=r.id
        let nested = !core.groupID(id).isEmpty
        let isNode = core.index.entries[id] != nil && !nested
        let starred=core.config.object("stars").bool(id)
        let selected=group.isEmpty ? core.usesSelection && core.selected==id : group.string("kind")=="select" && member==id
        let used = !group.isEmpty && core.groupPath(group.id).dropFirst().first==id
        let selectable = (group.isEmpty && core.usesSelection) || group.string("kind")=="select"
        let name=core.name(id)
        let isBusy=core.busyJobs.bool(id)
        let health=core.index.health.object(id)
        let failure=health.string("error")
        let region=r.string("region")
        return VStack(alignment:.leading,spacing:8) {
            HStack(spacing:6) {
                if selected {
                    Image(systemName:"checkmark.circle.fill").font(.system(size:13)).foregroundStyle(Ink.blue)
                } else if used {
                    Image(systemName:"bolt.circle.fill").font(.system(size:13)).foregroundStyle(Ink.teal)
                } else if nested {
                    Image(systemName:"rectangle.3.group").font(.system(size:12)).foregroundStyle(Ink.blue)
                }
                Text(name).font(selected ? TypeScale.emphasis.font : TypeScale.name.font)
                    .foregroundStyle(selected ? Ink.blue : Ink.primary)
                    .lineLimit(1).truncationMode(.middle).help(name)
                Spacer(minLength:2)
                if isNode {
                    Button { core.send("star",["id":id,"on":!starred]) } label:{
                        Image(systemName:starred ? "star.fill":"star").font(.system(size:11))
                            .foregroundStyle(starred ? Ink.amber : Ink.soft.opacity(0.6))
                    }.buttonStyle(.plain).help(starred ? "取消收藏":"收藏")
                } else if nested {
                    Button { nav.selectedGroup=id } label:{
                        Image(systemName:"chevron.right").font(.system(size:11)).foregroundStyle(Ink.soft)
                    }.buttonStyle(.plain).help("查看组员")
                }
            }
            HStack(spacing:6) {
                if isNode {
                    Text(Format.transport(r)).font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1)
                    if r.bool("udp") {
                        Text("UDP").font(TypeScale.caption.font).foregroundStyle(Ink.teal)
                            .padding(.horizontal,4).padding(.vertical,1).background(Ink.teal.opacity(0.1),in:RoundedRectangle(cornerRadius:4))
                    }
                    if !region.isEmpty {
                        Text(region).font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1)
                    }
                } else if nested {
                    Text(Format.kind(r.string("kind"))+" · "+core.pathLabel(Array(core.groupPath(id).dropFirst())))
                        .font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1).truncationMode(.middle)
                } else {
                    Text("内置出口").font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                }
                Spacer(minLength:4)
                if isNode {
                    Button {core.probe([id])} label:{
                        Text(isBusy ? "测速中…":core.latency(id)).font(TypeScale.caption.font)
                            .foregroundStyle(isBusy ? Ink.soft:core.latencyColor(id))
                    }.buttonStyle(.plain).disabled(isBusy)
                        .help(failure.isEmpty ? "点击测速 · "+Format.date(health.known("checked")):ProbeReport.reason(failure).advice+" 点击重试。")
                }
            }
        }
        .frame(maxWidth:.infinity,alignment:.leading)
        .interactiveCard(selected:selected,accent:Ink.blue,cornerRadius:10,paddingH:11,paddingV:9)
        .onTapGesture {
            if selectable {
                core.choose(id, in: group.id)
            } else if nested {
                nav.selectedGroup = id
            }
        }
        .contextMenu { itemContextMenu(r, id: id, isNode: isNode, nested: nested, starred: starred, isBusy: isBusy) }
    }
    func memberRow(_ r:Fields)->some View {
        let id=r.id
        let nested = !core.groupID(id).isEmpty
        let isNode = core.index.entries[id] != nil && !nested
        let starred=core.config.object("stars").bool(id)
        let selected=group.isEmpty ? core.usesSelection && core.selected==id : group.string("kind")=="select" && member==id
        let used = !group.isEmpty && core.groupPath(group.id).dropFirst().first==id
        let name=core.name(id)
        let isBusy=core.busyJobs.bool(id)
        let health=core.index.health.object(id)
        let failure=health.string("error")
        let region=r.string("region")
        return HStack(spacing:12) {
            if isNode {
                IconButton(starred ? "star.fill":"star",starred ? "取消收藏":"收藏"){
                    core.send("star",["id":id,"on":!starred])
                }.foregroundStyle(starred ? Ink.amber:Ink.soft).cell(23)
            } else {
                Image(systemName:nested ? "rectangle.3.group":"arrow.right").foregroundStyle(Ink.soft).cell(23)
            }
            if nested {
                Button {nav.selectedGroup=id} label:{
                    HStack(spacing:6) {
                        NameDetail(name,core.pathLabel(Array(core.groupPath(id).dropFirst())),Ink.blue)
                        Image(systemName:"chevron.right").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    }.contentShape(Rectangle())
                }.buttonStyle(.plain).help("查看"+name+"的成员").cell()
            } else {
                NameDetail(name,r.string("feed").isEmpty ? "内置出口":core.name(r.string("feed")),used ? Ink.blue:Ink.primary).cell()
            }
            Text(isNode ? Format.transport(r) : nested ? Format.kind(r.string("kind")):"—").cell(103)
            Text(region.isEmpty ? "—":region).foregroundStyle(Ink.soft).cell(67)
            if isNode {
                Button {core.probe([id])} label:{
                    Text(isBusy ? "测速中…":core.latency(id)).foregroundStyle(isBusy ? Ink.soft:core.latencyColor(id))
                }.buttonStyle(.plain).disabled(isBusy).cell(82,.trailing)
                    .help(failure.isEmpty ? "点击测速 · "+Format.date(health.known("checked")):ProbeReport.reason(failure).advice+" 点击重试。")
            } else {Text("—").cell(82,.trailing)}
            Text(isNode && core.preferences.string("scope")=="all" ? Format.size(meter.snapshot.object("totals").object("node:"+id).bytes):"—")
                .cell(86,.trailing)
            Group {
                if selected {Pill("已选择",Ink.blue)}
                else if (group.isEmpty && core.usesSelection) || group.string("kind")=="select" {
                    Button(group.isEmpty ? (core.mode=="global" ? "设为全局":"设为默认"):"选择"){core.choose(id,in:group.id)}.font(TypeScale.action.font).controlSize(.regular)
                        .help(group.isEmpty ? "仅更改"+core.selectionLabel+"，不更改各组选择":"仅改变当前策略组的选择")
                } else if used {Pill("首选",Ink.teal)}
                else {Text("—").foregroundStyle(Ink.soft)}
            }.cell(71,.trailing)
        }.rowsStyle(selected)
        .contextMenu { itemContextMenu(r, id: id, isNode: isNode, nested: nested, starred: starred, isBusy: isBusy) }
    }
    @ViewBuilder private func itemContextMenu(_ r:Fields, id:String, isNode:Bool, nested:Bool, starred:Bool, isBusy:Bool)->some View {
        if group.string("kind")=="select" {Button("在此组选择"){core.choose(id,in:group.id)}}
        if core.usesSelection && (isNode || nested) {Button("设为"+core.selectionLabel){core.choose(id)}}
        if nested {Button("查看组员"){nav.selectedGroup=id;reset()}}
        if isNode {
            Button("测速"){core.probe([id])}.disabled(isBusy)
            Button(starred ? "取消收藏":"收藏"){core.send("star",["id":id,"on":!starred])}
            Button("查看订阅"){nav.selectedFeed=r.string("feed");nav.page = .subscriptions}
        }
    }
    var batchIDs:[String]{candidates.filter{ !$0.string("feed").isEmpty && $0.strings("members").isEmpty }.map(\.id)}
    func reset(){search="";source="";kind="";region="";availability="";order="";stars=false}
    func compute(){
        if !nav.selectedGroup.isEmpty && group.isEmpty {nav.selectedGroup=""}
        let base=group.isEmpty ? core.nodes:group.strings("members").map{core.index.entries[$0] ?? ["id":$0,"name":core.name($0)]}
        let favorites=core.config.object("stars")
        let health=core.index.health
        var next=base.filter {row in
            if stars && !favorites.bool(row.id) {return false}
            if !source.isEmpty && row.string("feed") != source {return false}
            if !kind.isEmpty && Format.transport(row) != kind {return false}
            if !region.isEmpty && row.string("region") != region {return false}
            if !row.includes(search,"name","region","kind") && !core.name(row.string("feed")).localizedCaseInsensitiveContains(search) {return false}
            let outcome=health.object(row.id)
            let status=outcome.isEmpty ? "unknown":outcome.string("error").isEmpty ? "available":"failed"
            return availability.isEmpty || status==availability
        }
        if order=="latency" {next.sort{(health.object($0.id).known("latency") ?? Int.max)<(health.object($1.id).known("latency") ?? Int.max)}}
        if order=="region" || order=="name" {next.sort{$0.string(order).localizedStandardCompare($1.string(order)) == .orderedAscending}}
        candidates=next
        if offset>=next.count {offset=0}
    }
}
