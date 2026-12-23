import SwiftUI

private struct CounterRow:Identifiable {
    let id:String
    let label:String
    let data:Fields
    var amount:Int {data.bytes}
}
struct StatsPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var meter:TrafficData
    @EnvironmentObject var nav:Navigation
    @ViewState private var period="today"
    @ViewState private var dimension="exit"
    @ViewState private var search=""
    @ViewState private var offset=0
    private let limit=60
    private let periods=["today","yesterday","week","month","total"]
    private var selection:Fields {meter.snapshot.object(period)}
    private var scope:String {core.preferences.string("scope")}
    private var rows:[CounterRow] {
        var result:[CounterRow]=[]
        let prefix=dimension+":"
        guard meter.snapshot.string("period")==period else {return []}
        for (key,value) in meter.snapshot.object("totals") where key.hasPrefix(prefix) {
            guard let data=value as? Fields else {continue}
            let id=String(key.dropFirst(prefix.count))
            let title=core.groupName(id,dimension)
            if search.isEmpty || title.localizedCaseInsensitiveContains(search) {
                result.append(CounterRow(id:id,label:title,data:data))
            }
        }
        return result.sorted{$0.amount==$1.amount ? $0.id<$1.id:$0.amount>$1.amount}
    }
    var body:some View {
        let stats=rows
        ScrollView {
            VStack(alignment:.leading,spacing:17) {
                HStack(spacing:12) {
                    ForEach(periods,id:\.self) {p in
                        Button {period=p} label:{
                            VStack(alignment:.leading,spacing:6) {
                                Text(Format.kind(p)).font(TypeScale.note.font).foregroundStyle(p==period ? Ink.blue:Ink.soft)
                                Text(Format.size(meter.snapshot.object(p).bytes)).font(TypeScale.metric.font).lineLimit(1)
                            }.frame(maxWidth:.infinity,alignment:.leading)
                                .interactiveCard(selected:p==period,accent:Ink.blue,cornerRadius:11,paddingH:13,paddingV:11,baseFill:Ink.page)
                        }.buttonStyle(.plain).accessibilityAddTraits(period==p ? .isSelected:[])
                    }
                }
                VStack(alignment:.leading,spacing:10) {
                    HStack {
                        GroupTitle("实时速率")
                        Spacer()
                        RateReadout(data:meter.snapshot,compact:true).frame(width:249)
                    }
                    RateGraph(samples:core.samples,height:117)
                }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:15,elevated:true)
                VStack(alignment:.leading,spacing:12) {
                    HStack(spacing:14) {
                        GroupTitle(Format.kind(period)+"流量")
                        Text("↓ "+Format.size(selection.number("down"))).foregroundStyle(Ink.blue)
                        Text("↑ "+Format.size(selection.number("up"))).foregroundStyle(Ink.teal)
                        Spacer()
                        Options("分组",$dimension,[("exit","按出口"),("app","按应用"),("node","按节点"),("feed","按订阅")],113)
                        FinderField("搜索分组",$search).frame(maxWidth:175)
                    }
                    if scope=="summary" || scope=="exits" && dimension != "exit" {
                        HStack {
                            Hint("当前统计范围未记录此维度。")
                            LinkButton("统计设置"){nav.settingsSearch="统计";nav.page = .settings}
                        }
                    } else if meter.snapshot.string("period") != period {
                        ProgressView("正在加载…").controlSize(.small)
                            .frame(maxWidth:.infinity,alignment:.center).padding(.vertical,20)
                    } else if stats.isEmpty {
                        Text(search.isEmpty ? "此时段暂无该维度的流量。":"没有匹配的分组。").foregroundStyle(Ink.soft)
                            .frame(maxWidth:.infinity,alignment:.center).padding(.vertical,20)
                    } else {
                        HeaderLine {
                            Text("分组").cell()
                            Text("占时段总量").cell(150)
                            Text("下载").cell(96,.trailing)
                            Text("上传").cell(96,.trailing)
                            Text("总计").cell(98,.trailing)
                        }
                        LazyVStack(spacing:2) {
                            ForEach(stats.dropFirst(offset).prefix(limit)){r in stat(r)}
                        }
                        if stats.count>limit {HStack{Spacer();PageBar(start:offset,count:limit,total:stats.count){offset=$0}}}
                    }
                }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:15,elevated:true)
                if meter.snapshot.bool("partial") && period=="total" {Hint("早期版本没有分项记录，累计分项只涵盖可用记录。",true)}
                Hint("仅统计经过 Lanvia 的应用数据。上下行各计一次，忽略隧道外层和保活。按本地自然日统计，已清理的日期不再计入分时段数据。")
            }.padding(.bottom,15)
        }
        .onAppear{observe()}
        .onChange(of:period){offset=0;observe()}
        .onChange(of:dimension){offset=0;search=""}
        .onChange(of:search){offset=0}
    }
    func observe(){nav.observe(.stats,["period":period])}
    private func stat(_ r:CounterRow)->some View {
        let fraction=min(1,Double(r.amount)/Double(max(1,selection.bytes)))
        let isNode = dimension == "node"
        let nodeEntry = isNode ? (core.index.entries[r.id] ?? [:]) : [:]
        return HStack(spacing:12){
            HStack(spacing: 6) {
                if isNode {
                    RegionFlagView(region: nodeEntry.string("region"), name: r.label, size: 13, fallbackSymbol: AppSymbol.international, fallbackColor: Ink.soft)
                }
                Text(isNode ? RegionFlag.cleanTitle(r.label) : r.label)
            }.cell().help(r.label)
            HStack {
                ProgressView(value:fraction).tint(Ink.blue)
                Text(Format.decimal(fraction*100)+"%").font(TypeScale.note.font).foregroundStyle(Ink.soft).frame(width:54,alignment:.trailing)
            }.cell(150)
            Text(Format.size(r.data.number("down"))).cell(96,.trailing)
            Text(Format.size(r.data.number("up"))).cell(96,.trailing)
            Text(Format.size(r.amount)).font(TypeScale.name.font).cell(98,.trailing)
        }.rowsStyle()
    }
}
