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
    @ViewState private var offset=0
    @ViewState private var candidates:[Fields]=[]
    @ViewState private var confirm=false
    @ViewState private var loaded=false
    private let limit=72
    var group:Fields {core.groups.first{$0.id==nav.selectedGroup} ?? [:]}
    var member:String {core.groupValue(group)}
    var filters:[String] {[nav.selectedGroup,search,source,kind,region,availability,order,String(stars)]}
    var noWork:Bool {core.busyJobs.isEmpty}
    var body:some View {
        if core.nodes.isEmpty {
            EmptyState("point.3.connected.trianglepath.dotted","还没有可用的代理节点","导入含有节点的 Clash 配置。订阅中的手选、延迟优选和故障转移策略组会一起出现。","管理订阅"){nav.page = .subscriptions}
        } else {
            VStack(alignment:.leading,spacing:13) {
                choices
                Hairline()
                filtersBar
                HeaderLine {
                    Text("").cell(23)
                    Text("节点或策略组").cell()
                    Text("协议").cell(103)
                    Text("地区").cell(67)
                    Text("延迟").cell(82,.trailing)
                    Text("今日流量").cell(86,.trailing)
                    Text("操作").cell(71,.trailing)
                }
                if candidates.isEmpty {
                    EmptyState("magnifyingglass","没有匹配的成员","可放宽筛选，或查看其他策略组。","清除筛选"){reset()}
                } else {
                    ScrollView {
                        LazyVStack(spacing:1){
                            ForEach(candidates.dropFirst(offset).prefix(limit),id:\.id) {row in
                                memberRow(row)
                            }
                        }
                    }.id(offset)
                }
                HStack {
                    Text("点击延迟测试首跳，测速会连接节点。").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    Spacer(minLength:0)
                    Button("批量测速…"){confirm=true}.disabled(!noWork || candidates.isEmpty)
                    PageBar(start:offset,count:limit,total:candidates.count){offset=$0}
                }
            }
            .onAppear {
                if !loaded && nav.selectedGroup.isEmpty {nav.selectedGroup=core.chosenGroup.id}
                loaded=true;compute()
            }
            .onChange(of:filters){offset=0;compute()}
            .onChange(of:core.revision){compute()}
            .confirmationDialog("测试筛选结果中的 \(batchIDs.count) 个节点？",isPresented:$confirm,titleVisibility:.visible) {
                Button("开始测速"){core.probe(batchIDs)}.disabled(batchIDs.isEmpty)
                Button("取消",role:.cancel){}
            } message:{Text("仅与所选节点建立首跳连接，最多同时测试 6 个，不访问测速网站。")}
        }
    }
    var choices:some View {
        VStack(alignment:.leading,spacing:11) {
            HStack(spacing:13) {
                GroupTitle("默认策略")
                Text(core.name(core.selected)).lineLimit(1).foregroundStyle(Ink.blue)
                Image(systemName:"arrow.right").foregroundStyle(Ink.soft)
                Text(core.exitLabel).lineLimit(1).font(TypeScale.name.font)
                if !core.effective.isEmpty && core.mode != "direct" {
                    Pill(core.latency(core.choice),Ink.teal)
                }
                Spacer(minLength:0)
                Menu {
                    ForEach(core.groups,id:\.id){g in
                        Button(g.label+" · "+core.name(g.string("feed"))){core.choose(g.id);nav.selectedGroup=g.id}
                    }
                    if !core.groups.isEmpty {Divider()}
                    Button("选择单个节点…"){nav.selectedGroup="";reset()}
                } label:{ChoiceLabel("切换默认策略")}
                .choiceStyle().frame(width:128)
            }
            HStack(spacing:10) {
                GroupTitle("查看分组")
                ChoiceMenu("策略组",selection:$nav.selectedGroup,value:group.isEmpty ? "全部节点":group.label+" · "+core.name(group.string("feed"))) {
                    Text("全部节点").tag("")
                    ForEach(core.groups,id:\.id) {g in Text(g.label+" · "+core.name(g.string("feed"))).tag(g.id) }
                }.frame(minWidth:128,maxWidth:263)
                if !group.isEmpty {
                    Pill(Format.kind(group.string("kind")))
                    let info=group.string("kind")=="select" ? core.name(member) : group.string("kind")=="url-test" ? "优先低延迟，失败时顺延":"按列表顺序尝试"
                    Text(info).lineLimit(1).foregroundStyle(Ink.soft)
                    Spacer(minLength:0)
                    if group.id != core.selected { LinkButton("设为默认"){core.choose(group.id)} }
                } else {Spacer()}
            }
            if core.mode=="rule" {Hint("命中规则指定的策略组时，按该组选择转发。默认策略用于未指定出口的流量。")}
            else if core.mode=="direct" {Hint("直连模式下保留策略选择。已连接的公司范围仍走 VPN。")}
            else {Hint("全局模式下，局域网保留直连，已连接的公司范围仍走 VPN。")}
        }
    }
    var filtersBar:some View {
        HStack(spacing:9) {
            FinderField("搜索节点",$search)
            Toggle(isOn:$stars) {
                Image(systemName:stars ? "star.fill":"star").foregroundStyle(stars ? Ink.amber:Ink.soft)
                    .frame(width:28,height:28).contentShape(Rectangle())
            }.toggleStyle(.button).buttonStyle(.plain).help("仅收藏").accessibilityLabel("仅收藏")
            Options("订阅",$source,[("","所有订阅")]+core.feeds.filter{$0.bool("enabled")}.map{($0.id,$0.label)},111)
            Options("协议",$kind,[("","所有协议")]+Set(core.nodes.map{Format.transport($0)}).sorted().map{($0,$0)},104)
            Options("地区",$region,[("","地区")]+Set(core.nodes.map{$0.string("region")}).filter{!$0.isEmpty}.sorted().map{($0,$0)},83)
            Options("可用性",$availability,[("","状态"),("available","可达"),("failed","不可达"),("unknown","未测")],82)
            Options("排序",$order,[("","原顺序"),("name","按名称"),("latency","低延迟"),("region","按地区")],91)
        }
    }
    func memberRow(_ r:Fields)->some View {
        let id=r.id
        let nested = !r.strings("members").isEmpty
        let isNode = core.index.entries[id] != nil && !nested
        let starred=core.config.object("stars").bool(id)
        let selected=group.isEmpty ? core.selected==id : group.string("kind")=="select" && member==id
        let used=core.choice==id && core.mode != "direct"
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
            NameDetail(name,r.string("feed").isEmpty ? "内置出口":core.name(r.string("feed")),used ? Ink.blue:Ink.primary).cell()
            Text(isNode ? Format.transport(r) : nested ? Format.kind(r.string("kind")):"—").cell(103)
            Text(region.isEmpty ? "—":region).foregroundStyle(Ink.soft).cell(67)
            if isNode {
                Button {core.probe([id])} label:{
                    Text(isBusy ? "测速中…":core.latency(id)).foregroundStyle(failure.isEmpty ? Ink.blue:Ink.amber)
                }.buttonStyle(.plain).disabled(isBusy).cell(82,.trailing)
                    .help(failure.isEmpty ? "首跳测试 · "+Format.date(health.known("checked")):failure=="invalid_node" ? "节点已变化或存在回环":"首跳连接失败，检查网络、端口或证书。点击重试")
            } else {Text("—").cell(82,.trailing)}
            Text(isNode && core.preferences.string("scope")=="all" ? Format.size(meter.snapshot.object("totals").object("node:"+id).bytes):"—")
                .cell(86,.trailing)
            Group {
                if selected {Pill("已选择",Ink.blue)}
                else if group.isEmpty || group.string("kind")=="select" {
                    Button(group.isEmpty ? "设默认":"选择"){core.choose(id,in:group.id)}.font(TypeScale.action.font).controlSize(.regular)
                } else if used {Pill("首选",Ink.teal)}
                else {Text("—").foregroundStyle(Ink.soft)}
            }.cell(71,.trailing)
        }.rowsStyle(selected)
        .contextMenu {
            if group.string("kind")=="select" {Button("在此组选择"){core.choose(id,in:group.id)}}
            if isNode || nested {Button("设为默认策略"){core.choose(id)}}
            if nested {Button("查看组员"){nav.selectedGroup=id;reset()}}
            if isNode {
                Button("测速"){core.probe([id])}.disabled(isBusy)
                Button(starred ? "取消收藏":"收藏"){core.send("star",["id":id,"on":!starred])}
                Button("查看订阅"){nav.selectedFeed=r.string("feed");nav.page = .subscriptions}
            }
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
