import SwiftUI

struct ProxyPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var meter:TrafficData
    @EnvironmentObject var nav:Navigation
    @ViewState private var search=""
    @ViewState private var source=""
    @ViewState private var kind=""
    @ViewState private var availability=""
    @ViewState private var order=""
    @ViewState private var stars=false
    @ViewState private var offset=0
    @ViewState private var candidates:[Fields]=[]
    private let limit=72
    var group:Fields {core.groups.first{$0.id==nav.selectedGroup} ?? [:]}
    var member:String {core.groupValue(group)}
    var filters:[String] {[nav.selectedGroup,search,source,kind,availability,order,String(stars)]}
    var noWork:Bool {core.busyJobs.isEmpty}
    var body:some View {
        if core.nodes.isEmpty {
            EmptyState(AppSymbol.international,"还没有可用的代理节点","导入含有节点的 Clash 配置。订阅中的手选、延迟优选和故障转移策略组会一起出现。","管理订阅"){nav.page = .subscriptions}
        } else {
            VStack(alignment:.leading,spacing:12) {
                if core.mode == "direct" {
                    Hint("当前为直连模式，代理策略暂不接管流量；你的策略组选择会完整保留。")
                }
                choices
                filtersBar
                if !nav.proxyGrid {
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
                        if nav.proxyGrid {
                            LazyVGrid(columns:[GridItem(.adaptive(minimum:214,maximum:306),spacing:11)],spacing:11) {
                                ForEach(candidates.dropFirst(offset).prefix(limit),id:\.id) {row in
                                    memberCard(row)
                                }
                            }.padding(.vertical,2)
                        } else {
                            LazyVStack(spacing:1){
                                ForEach(candidates.dropFirst(offset).prefix(limit),id:\.id) {row in
                                    memberRow(row)
                                }
                            }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:6,elevated:true)
                        }
                    }.id("\(offset)-\(nav.proxyGrid)")
                }
                HStack {
                    Menu {
                        Picker("测速方式", selection: Binding(get: { core.preferences.string("probeMode") == "url-test" ? "url-test" : "first-hop" }, set: { core.setPreference("probeMode", $0) })) {
                            Text("HTTP 204 端到端真延迟").tag("url-test")
                            Text("首跳握手延迟").tag("first-hop")
                        }.pickerStyle(.inline).labelsHidden()
                    } label: {
                        HStack(spacing: 4) {
                            Text("测速方式：\(core.preferences.string("probeMode") == "url-test" ? "端到端 204" : "首跳握手")")
                            Image(systemName: "chevron.down").font(.system(size: 9, weight: .semibold))
                        }
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    }
                    .menuStyle(.borderlessButton).fixedSize()
                    .help("点击切换测速方式；点击任意节点延迟胶囊可单独重测")
                    Spacer(minLength:0)
                    Text("共 \(candidates.count) 项").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    PageBar(start:offset,count:limit,total:candidates.count){offset=$0}
                }
            }
            .onAppear {
                if !nav.pendingNode.isEmpty {
                    search=core.name(nav.pendingNode);nav.pendingNode=""
                } else if nav.selectedGroup.isEmpty {nav.selectedGroup=core.firstNodeGroup}
                compute()
            }
            .onChange(of:nav.selectedGroup){search="";offset=0;compute()}
            .onChange(of:filters){offset=0;compute()}
            .onChange(of:core.revision){compute()}
            .onChange(of:nav.proxyProbeSignal) { _, _ in
                guard noWork, !batchIDs.isEmpty else { return }
                core.probe(batchIDs)
            }
        }
    }
    var choices:some View {
        let path=core.groupPath(group.id)
        let other=core.fallback
        let otherGroup=core.groupID(other.string("target"))
        return VStack(alignment:.leading,spacing:11) {
            // 横向可滚动策略组胶囊标签栏：1 秒直切策略组，彻底告别多层下拉与堆叠文字。
            ScrollView(.horizontal,showsIndicators:false) {
                HStack(spacing:8) {
                    ForEach(core.groups,id:\.id) { g in
                        let active = nav.selectedGroup == g.id
                        let currentLeaf = core.groupPath(g.id).last ?? ""
                        let leafEntry = core.index.entries[currentLeaf] ?? [:]
                        let leafName = currentLeaf.isEmpty ? "" : RegionFlag.cleanTitle(core.name(currentLeaf))
                        let leafFlag = currentLeaf.isEmpty ? nil : RegionFlag.flag(region:leafEntry.string("region"),name:core.name(currentLeaf))
                        Button { nav.selectedGroup = g.id } label: {
                            HStack(spacing:6) {
                                Text(g.label).font(active ? TypeScale.emphasis.font : TypeScale.name.font)
                                    .foregroundStyle(active ? .white : Ink.primary)
                                if !leafName.isEmpty {
                                    Text((leafFlag.map { $0 + " " } ?? "") + leafName)
                                        .font(TypeScale.caption.font)
                                        .foregroundStyle(active ? Color.white.opacity(0.92) : Ink.soft)
                                        .lineLimit(1)
                                        .padding(.horizontal,6).padding(.vertical,2)
                                        .background(active ? Color.white.opacity(0.20) : Ink.subtle,in:RoundedRectangle(cornerRadius:5,style:.continuous))
                                } else if g.string("kind") != "select" {
                                    Text(Format.kind(g.string("kind")))
                                        .font(TypeScale.caption.font)
                                        .foregroundStyle(active ? Color.white.opacity(0.92) : Ink.teal)
                                        .padding(.horizontal,6).padding(.vertical,2)
                                        .background(active ? Color.white.opacity(0.20) : Ink.teal.opacity(0.12),in:RoundedRectangle(cornerRadius:5,style:.continuous))
                                }
                            }
                            .padding(.horizontal,12).padding(.vertical,7)
                            .background(active ? Ink.blueFill : Ink.subtle,in:RoundedRectangle(cornerRadius:9,style:.continuous))
                            .overlay(RoundedRectangle(cornerRadius:9,style:.continuous).strokeBorder(active ? Ink.blueFill : Ink.stroke,lineWidth:1))
                            .contentShape(Rectangle())
                        }.buttonStyle(.plain).help(g.label + " · " + core.name(g.string("feed")))
                    }
                    let allActive = nav.selectedGroup.isEmpty
                    Button { nav.selectedGroup = "" } label: {
                        Text("全部节点").font(allActive ? TypeScale.emphasis.font : TypeScale.name.font)
                            .foregroundStyle(allActive ? .white : Ink.primary)
                            .padding(.horizontal,12).padding(.vertical,7)
                            .background(allActive ? Ink.blueFill : Ink.subtle,in:RoundedRectangle(cornerRadius:9,style:.continuous))
                            .overlay(RoundedRectangle(cornerRadius:9,style:.continuous).strokeBorder(allActive ? Ink.blueFill : Ink.stroke,lineWidth:1))
                            .contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }.padding(.vertical,1)
            }
            Hairline().opacity(0.65)
            HStack(spacing:10) {
                if !group.isEmpty {
                    let leaf = path.last ?? ""
                    let leafEntry = core.index.entries[leaf] ?? [:]
                    Text("当前生效").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    if !leaf.isEmpty && core.index.entries[leaf] != nil {
                        RegionFlagView(region:leafEntry.string("region"),name:core.name(leaf),size:14,fallbackSymbol:"")
                    }
                    let pathText = core.pathLabel(Array(path.dropFirst()))
                    Text(pathText).font(TypeScale.emphasis.font).foregroundStyle(path.isEmpty ? Ink.amber : Ink.primary)
                        .lineLimit(1).truncationMode(.middle).help(pathText)
                    if !leaf.isEmpty, core.index.entries[leaf] != nil {
                        Pill(core.latency(leaf), core.latencyColor(leaf))
                    }
                } else {
                    Text(core.mode == "direct" ? "直连模式下普通流量直连，各策略组保留原选择" : "查看或测速全部节点，切入对应策略组点击卡片即可切换出口")
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft).lineLimit(1)
                }
                Spacer(minLength:6)
                if !group.isEmpty && core.usesSelection && group.id != core.selected {
                    LinkButton("用作"+core.selectionLabel){core.choose(group.id)}.disabled(core.tunChanging)
                } else if !otherGroup.isEmpty && otherGroup != group.id && core.mode != "direct" {
                    LinkButton("查看兜底组"){nav.selectedGroup=otherGroup}
                }
            }
        }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:13,elevated:true)
    }
    var filtersBar:some View {
        HStack(spacing:8) {
            FinderField("搜索名称、地区或协议…",$search)
            Toggle(isOn:$stars) {
                HStack(spacing:4) {
                    Image(systemName:stars ? "star.fill":"star").font(.system(size:12,weight:.medium))
                        .foregroundStyle(stars ? Ink.amber : Ink.soft)
                    Text("仅收藏").font(TypeScale.note.font).foregroundStyle(stars ? Ink.primary : Ink.soft)
                }
                .padding(.horizontal,9).frame(minHeight:28)
                .background(stars ? Ink.amber.opacity(0.12) : Ink.page,in:RoundedRectangle(cornerRadius:7,style:.continuous))
                .overlay(RoundedRectangle(cornerRadius:7,style:.continuous).strokeBorder(stars ? Ink.amber.opacity(0.55) : Ink.stroke,lineWidth:1))
                .contentShape(Rectangle())
            }.toggleStyle(.button).buttonStyle(.plain).help("仅看收藏节点")
            Toggle(isOn:Binding(get:{availability=="available"},set:{availability = $0 ? "available" : ""})) {
                Text("仅可达").font(TypeScale.note.font).foregroundStyle(availability=="available" ? Ink.teal : Ink.soft)
                    .padding(.horizontal,9).frame(minHeight:28)
                    .background(availability=="available" ? Ink.teal.opacity(0.11) : Ink.page,in:RoundedRectangle(cornerRadius:7,style:.continuous))
                    .overlay(RoundedRectangle(cornerRadius:7,style:.continuous).strokeBorder(availability=="available" ? Ink.teal.opacity(0.5) : Ink.stroke,lineWidth:1))
                    .contentShape(Rectangle())
            }.toggleStyle(.button).buttonStyle(.plain).help("仅显示测速可达的节点")
            Spacer(minLength:0)
            if core.feeds.filter({$0.bool("enabled")}).count > 1 {
                Options("订阅",$source,[("","所有订阅")]+core.feeds.filter{$0.bool("enabled")}.map{($0.id,$0.label)},104)
            }
            Options("协议",$kind,[("","所有协议")]+Set(core.nodes.map{Format.transport($0)}).sorted().map{($0,$0)},98)
            Options("排序",$order,[("","原顺序"),("latency","按延迟"),("region","按地区"),("name","按名称")],88)
        }
    }
    /// 高颜值自适应节点卡片：带国旗/地区图标、选中态蓝边对勾、协议/UDP 胶囊与可点击测速延迟胶囊。
    func memberCard(_ r:Fields)->some View {
        let id=r.id
        let nested = !core.groupID(id).isEmpty
        let isNode = core.index.entries[id] != nil && !nested
        let starred=core.config.object("stars").bool(id)
        let selected=group.isEmpty ? core.usesSelection && core.selected==id : group.string("kind")=="select" && member==id
        let used = !group.isEmpty && core.groupPath(group.id).dropFirst().first==id
        let selectable = !core.tunChanging && ((group.isEmpty && core.usesSelection) || group.string("kind")=="select")
        let rawName=core.name(id)
        let displayName = isNode ? RegionFlag.cleanTitle(rawName) : rawName
        let isBusy=core.busyJobs.bool(id)
        let health=core.index.health.object(id)
        let failure=health.string("error")
        let region=r.string("region")
        let cardContent = VStack(alignment:.leading,spacing:10) {
            HStack(spacing:7) {
                if isNode {
                    RegionFlagView(region:region,name:rawName,size:15,fallbackSymbol:"globe",fallbackColor:selected ? Ink.blue : Ink.soft)
                } else if nested {
                    Image(systemName:"rectangle.3.group").font(.system(size:12)).foregroundStyle(Ink.blue)
                } else {
                    Image(systemName:"arrow.right.circle").font(.system(size:12)).foregroundStyle(Ink.teal)
                }
                Text(displayName).font(selected ? TypeScale.emphasis.font : TypeScale.name.font)
                    .foregroundStyle(selected ? Ink.blue : Ink.primary)
                    .lineLimit(1).truncationMode(.middle).help(rawName)
                if selected {
                    Image(systemName:"checkmark.circle.fill").font(.system(size:13)).foregroundStyle(Ink.blue)
                } else if used {
                    Image(systemName:"bolt.circle.fill").font(.system(size:13)).foregroundStyle(Ink.teal)
                }
                Spacer(minLength:2)
                if isNode {
                    Button { core.send("star",["id":id,"on":!starred]) } label:{
                        Image(systemName:starred ? "star.fill":"star").font(.system(size:11))
                            .foregroundStyle(starred ? Ink.amber : Ink.soft.opacity(0.45))
                    }.buttonStyle(.plain).help(starred ? "取消收藏":"收藏")
                } else if nested {
                    Button { nav.selectedGroup=id } label:{
                        Image(systemName:"chevron.right").font(.system(size:11)).foregroundStyle(Ink.soft)
                    }.buttonStyle(.plain).help("查看组员")
                }
            }
            HStack(spacing:5) {
                if isNode {
                    Text(Format.transport(r)).font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1)
                        .padding(.horizontal,5).padding(.vertical,2)
                        .background(Ink.subtle,in:RoundedRectangle(cornerRadius:4,style:.continuous))
                    if r.bool("udp") {
                        Text("UDP").font(TypeScale.caption.font).foregroundStyle(Ink.teal)
                            .padding(.horizontal,5).padding(.vertical,2)
                            .background(Ink.teal.opacity(0.11),in:RoundedRectangle(cornerRadius:4,style:.continuous))
                    }
                } else if nested {
                    Text(Format.kind(r.string("kind"))+" · "+core.pathLabel(Array(core.groupPath(id).dropFirst())))
                        .font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1).truncationMode(.middle)
                } else {
                    Text("内置出口").font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                }
                Spacer(minLength:4)
                if isNode {
                    let latColor = isBusy ? Ink.soft : core.latencyColor(id)
                    Button {core.probe([id])} label:{
                        Text(isBusy ? "测速中…":core.latency(id)).font(TypeScale.caption.font)
                            .foregroundStyle(latColor)
                            .padding(.horizontal,7).padding(.vertical,2)
                            .background(latColor.opacity(0.11),in:RoundedRectangle(cornerRadius:5,style:.continuous))
                    }.buttonStyle(.plain).disabled(isBusy || core.tunChanging)
                        .help(failure.isEmpty ? "点击测速 · "+Format.date(health.known("checked")):ProbeReport.reason(failure).advice+" 点击重试。")
                }
            }
        }
        return Group {
            if selectable || nested {
                cardContent
                    .frame(maxWidth:.infinity,alignment:.leading)
                    .interactiveCard(selected:selected,accent:Ink.blue,cornerRadius:11,paddingH:12,paddingV:11,baseFill:Ink.page)
                    .onTapGesture {
                        if selectable {
                            core.choose(id, in: group.id)
                        } else if nested {
                            nav.selectedGroup = id
                        }
                    }
            } else {
                cardContent
                    .frame(maxWidth:.infinity,alignment:.leading)
                    .cardSurface(fill:Ink.page,border:used ? Ink.teal.opacity(0.45) : Ink.stroke,cornerRadius:11,padding:11,elevated:false)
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
                HStack(spacing:7) {
                    if isNode {
                        RegionFlagView(region:region,name:name,size:14,fallbackSymbol:"globe",fallbackColor:used ? Ink.blue : Ink.soft)
                    }
                    NameDetail(isNode ? RegionFlag.cleanTitle(name) : name,r.string("feed").isEmpty ? "内置出口":core.name(r.string("feed")),used ? Ink.blue:Ink.primary)
                }.cell()
            }
            Text(isNode ? Format.transport(r) : nested ? Format.kind(r.string("kind")):"—").cell(103)
            Text(region.isEmpty ? "—":region).foregroundStyle(Ink.soft).cell(67)
            if isNode {
                Button {core.probe([id])} label:{
                    Text(isBusy ? "测速中…":core.latency(id)).foregroundStyle(isBusy ? Ink.soft:core.latencyColor(id))
                }.buttonStyle(.plain).disabled(isBusy || core.tunChanging).cell(82,.trailing)
                    .help(failure.isEmpty ? "点击测速 · "+Format.date(health.known("checked")):ProbeReport.reason(failure).advice+" 点击重试。")
            } else {Text("—").cell(82,.trailing)}
            Text(isNode && core.preferences.string("scope")=="all" ? Format.size(meter.snapshot.object("totals").object("node:"+id).bytes):"—")
                .cell(86,.trailing)
            Group {
                if selected {Pill("已选择",Ink.blue)}
                else if (group.isEmpty && core.usesSelection) || group.string("kind")=="select" {
                    Button(group.isEmpty ? (core.mode=="global" ? "设为全局":"设为默认"):"选择"){core.choose(id,in:group.id)}.disabled(core.tunChanging).font(TypeScale.action.font).controlSize(.regular)
                        .help(group.isEmpty ? "仅更改"+core.selectionLabel+"，不更改各组选择":"仅改变当前策略组的选择")
                } else if used {Pill("首选",Ink.teal)}
                else {Text("—").foregroundStyle(Ink.soft)}
            }.cell(71,.trailing)
        }.rowsStyle(selected)
        .contextMenu { itemContextMenu(r, id: id, isNode: isNode, nested: nested, starred: starred, isBusy: isBusy) }
    }
    @ViewBuilder private func itemContextMenu(_ r:Fields, id:String, isNode:Bool, nested:Bool, starred:Bool, isBusy:Bool)->some View {
        if group.string("kind")=="select" {Button("在此组选择"){core.choose(id,in:group.id)}.disabled(core.tunChanging)}
        if core.usesSelection && (isNode || nested) {Button("设为"+core.selectionLabel){core.choose(id)}.disabled(core.tunChanging)}
        if nested {Button("查看组员"){nav.selectedGroup=id;reset()}}
        if isNode {
            Button("测速"){core.probe([id])}.disabled(isBusy || core.tunChanging)
            Button(starred ? "取消收藏":"收藏"){core.send("star",["id":id,"on":!starred])}
            Button("查看订阅"){nav.selectedFeed=r.string("feed");nav.page = .subscriptions}
        }
    }
    var batchIDs:[String]{candidates.filter{ !$0.string("feed").isEmpty && $0.strings("members").isEmpty }.map(\.id)}
    func reset(){search="";source="";kind="";availability="";order="";stars=false}
    func compute(){
        if !nav.selectedGroup.isEmpty && group.isEmpty {nav.selectedGroup=""}
        let base=group.isEmpty ? core.nodes:group.strings("members").map{core.index.entries[$0] ?? ["id":$0,"name":core.name($0)]}
        let favorites=core.config.object("stars")
        let health=core.index.health
        var next=base.filter {row in
            if stars && !favorites.bool(row.id) {return false}
            if !source.isEmpty && row.string("feed") != source {return false}
            if !kind.isEmpty && Format.transport(row) != kind {return false}
            if !row.includes(search,"name","region","kind") && !Format.transport(row).localizedCaseInsensitiveContains(search) &&
                !core.name(row.string("feed")).localizedCaseInsensitiveContains(search) {return false}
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
