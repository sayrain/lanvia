import SwiftUI

struct BalanceView:View {
    let feed:Fields
    var body:some View {
        let quota=Quota(feed)
        let nodes=feed.number("nodes")
        let latestAt=feed.rows("history").first.map { Format.date($0.known("at"), short: true) } ?? ""
        VStack(alignment:.leading,spacing:9) {
            VStack(alignment:.leading,spacing:2) {
                Text(feed.label).help(feed.label).font(TypeScale.emphasis.font).lineLimit(1).truncationMode(.middle)
                Text("\(nodes) 个节点" + (latestAt.isEmpty ? "" : " · \(latestAt) 同步"))
                    .font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1)
            }
            if let portion=quota.fraction {
                ProgressView(value:portion).tint(quota.warning ? Ink.amber:Ink.blue)
                HStack(spacing:4) {
                    Text("余 \(Format.size(quota.left)) / \(Format.size(quota.total))")
                        .font(TypeScale.caption.font.monospacedDigit())
                        .foregroundStyle(quota.warning ? Ink.amber:Ink.primary)
                    Spacer(minLength:4)
                    if let days=quota.days {
                        Text(days < 1 ? "已到期" : "余 \(days) 天")
                            .font(TypeScale.caption.font).foregroundStyle(quota.warning ? Ink.amber:Ink.soft)
                    }
                }.lineLimit(1)
            } else if let days=quota.days {
                Text(days < 1 ? "订阅已到期" : "剩余 \(days) 天")
                    .font(TypeScale.note.font).foregroundStyle(quota.warning ? Ink.amber:Ink.soft)
            }
        }
    }
}

struct Overview:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var meter:TrafficData
    @EnvironmentObject var nav:Navigation
    var body:some View {
        GeometryReader { geometry in
            let compact = geometry.size.height < 620 || geometry.size.width < 760
            let showLeakCard = !core.nodes.isEmpty || core.networkActive || !core.leakCheck.isEmpty
            let graphHeight: CGFloat = compact ? 96 : (showLeakCard ? 114 : 148)
            ScrollView {
                VStack(alignment:.leading,spacing:compact ? 11 : 14) {
                    RouteSummary(compact:compact)
                    if showLeakCard {
                        LeakCheckCard(compact:compact)
                    }
                    HStack(alignment:.top,spacing:14) {
                        VStack(alignment:.leading,spacing:compact ? 8 : 12) {
                            HStack {
                                GroupTitle("实时速率")
                                Spacer()
                                LinkButton("流量统计",arrow:true){nav.page = .stats}
                            }
                            RateReadout(data:meter.snapshot)
                            RateGraph(samples:core.samples,height:graphHeight)
                        }
                        .frame(maxWidth:.infinity,alignment:.leading)
                        .cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:compact ? 13 : 16,elevated:true)

                        VStack(alignment:.leading,spacing:compact ? 10 : 14) {
                            HStack {
                                GroupTitle("当前订阅")
                                Spacer()
                                LinkButton("管理",arrow:true){nav.page = .subscriptions}
                            }
                            if core.primaryFeed.isEmpty {
                                VStack(alignment:.leading,spacing:8) {
                                    Text(core.feeds.isEmpty ? "尚未导入订阅":"订阅均未启用").font(TypeScale.name.font)
                                    Text("导入 Clash 订阅后，可在总览和节点页直接测速与切换出口。")
                                        .foregroundStyle(Ink.soft).font(TypeScale.note.font).fixedSize(horizontal:false,vertical:true)
                                    Button(core.feeds.isEmpty ? "导入订阅…":"选择订阅") {
                                        if core.feeds.isEmpty {nav.edit(.feed)} else {nav.page = .subscriptions}
                                    }
                                }
                            } else { BalanceView(feed:core.primaryFeed) }
                            Spacer(minLength:4)
                            Hairline()
                            HStack(spacing:12) {
                                Button {nav.page = .stats} label: {
                                    metric("今日流量",Format.size(meter.snapshot.object("today").bytes),Ink.primary)
                                }.buttonStyle(.plain)
                                Spacer()
                                Button {nav.page = .connections} label: {
                                    HStack(spacing:4) {
                                        metric("活跃连接",String(meter.snapshot.number("active")),Ink.blue)
                                        Image(systemName:"chevron.right").foregroundStyle(Ink.blue).font(.system(size:11))
                                    }
                                }.buttonStyle(.plain)
                            }
                        }
                        .frame(width:min(286,max(226,geometry.size.width*0.30)),alignment:.leading)
                        .cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:compact ? 13 : 16,elevated:true)
                    }.fixedSize(horizontal:false,vertical:true)
                }.padding(.bottom,compact ? 4 : 16)
            }
        }
    }
    func metric(_ title:String,_ value:String,_ color:Color)->some View {
        VStack(alignment:.leading,spacing:5){
            Text(title).font(TypeScale.note.font).foregroundStyle(Ink.soft)
            Text(value).font(TypeScale.metric.font).lineLimit(1).foregroundStyle(color)
        }
    }
}
