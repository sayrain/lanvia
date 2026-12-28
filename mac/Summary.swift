import SwiftUI

struct BalanceView:View {
    let feed:Fields
    var compact=false
    var body:some View {
        let quota=Quota(feed)
        let nodes=feed.number("nodes")
        let latestAt=feed.rows("history").first.map { Format.date($0.known("at"), short: true) } ?? ""
        VStack(alignment:.leading,spacing:compact ? 3 : 7) {
            let details="\(nodes) 个节点" + (latestAt.isEmpty ? "" : " · \(latestAt) 同步")
            let layout=compact ? AnyLayout(HStackLayout(spacing:6)) : AnyLayout(VStackLayout(alignment:.leading,spacing:2))
            layout {
                Text(feed.label).font(TypeScale.emphasis.font).lineLimit(1).truncationMode(.middle)
                Text(compact ? "\(nodes) 个节点" : details)
                    .font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1).layoutPriority(1)
            }.help(feed.label+"\n"+details)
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
        VStack(alignment:.leading,spacing:7) {
            if !core.lastError.isEmpty && core.effectivePhase == .error {
                HStack(alignment:.firstTextBaseline,spacing:8) {
                    Hint(core.lastError,true)
                    IconButton("xmark","清除连接异常状态"){core.send("disconnect")}.disabled(!core.ready)
                }
            }
            if core.phase == .connected && !core.networkActive {Hint(NetworkSetup.connectedHint,true)}
            cards
        }
    }
    private var cards:some View {
        GeometryReader { geometry in
            let compact = geometry.size.height < 650
            // A status banner can take another row at the minimum window size.
            let tight = geometry.size.height < 524
            let gap:CGFloat = tight ? 5 : compact ? 7 : 10
            let pad:CGFloat = tight ? 6 : compact ? 8 : 11
            ScrollView(.vertical) {
                VStack(alignment:.leading,spacing:gap) {
                    RouteSummary(compact:compact,pad:pad)
                    LeakCheckCard(compact:compact,tight:tight)
                    HStack(alignment:.top,spacing:12) {
                        VStack(alignment:.leading,spacing:compact ? 4 : 8) {
                            HStack {
                                GroupTitle("实时速率")
                                Spacer()
                                LinkButton("流量统计",arrow:true){nav.page = .stats}
                            }
                            RateReadout(data:meter.snapshot,compact:tight)
                            RateGraph(samples:core.samples,height:nil)
                        }
                        .frame(maxWidth:.infinity,maxHeight:.infinity,alignment:.topLeading)
                        .cardSurface(padding:pad,elevated:true)

                        VStack(alignment:.leading,spacing:compact ? 4 : 8) {
                            HStack {
                                GroupTitle("当前订阅")
                                Spacer()
                                LinkButton("管理",arrow:true){nav.page = .subscriptions}
                            }
                            if core.primaryFeed.isEmpty {
                                VStack(alignment:.leading,spacing:compact ? 4 : 8) {
                                    Text(core.feeds.isEmpty ? "尚未导入订阅":"订阅均未启用").font(TypeScale.name.font)
                                    Text("导入 Clash 订阅后，可在总览和节点页直接测速与切换出口。")
                                        .foregroundStyle(Ink.soft).font(TypeScale.note.font).fixedSize(horizontal:false,vertical:true)
                                    Button(core.feeds.isEmpty ? "导入订阅…":"选择订阅") {
                                        if core.feeds.isEmpty {nav.edit(.feed)} else {nav.page = .subscriptions}
                                    }
                                }
                            } else { BalanceView(feed:core.primaryFeed,compact:compact) }
                            Spacer(minLength:0)
                            Hairline()
                            HStack(spacing:12) {
                                Button {nav.page = .stats} label: {
                                    metric(tight ? "今日":"今日流量",Format.size(meter.snapshot.object("today").bytes),Ink.primary,inline:tight)
                                }.buttonStyle(.plain)
                                Spacer()
                                Button {nav.page = .connections} label: {
                                    HStack(spacing:4) {
                                        metric(tight ? "连接":"活跃连接",String(meter.snapshot.number("active")),Ink.blue,inline:tight)
                                        Image(systemName:"chevron.right").foregroundStyle(Ink.blue).font(.system(size:11))
                                    }
                                }.buttonStyle(.plain)
                            }
                        }
                        .frame(width:min(286,max(226,geometry.size.width*0.30)),alignment:.leading)
                        .frame(maxHeight:.infinity,alignment:.topLeading)
                        .cardSurface(padding:pad,elevated:true)
                    }
                }.frame(minHeight:min(geometry.size.height,820),alignment:.topLeading)
            }
            .scrollBounceBehavior(.basedOnSize,axes:[.horizontal,.vertical])
        }
    }
    func metric(_ title:String,_ value:String,_ color:Color,inline:Bool)->some View {
        let layout=inline ? AnyLayout(HStackLayout(spacing:4)) : AnyLayout(VStackLayout(alignment:.leading,spacing:5))
        return layout {
            Text(title).font(inline ? TypeScale.caption.font : TypeScale.note.font).foregroundStyle(Ink.soft).lineLimit(1)
            Text(value).font(inline ? TypeScale.emphasis.font : TypeScale.metric.font).lineLimit(1).foregroundStyle(color).layoutPriority(1)
        }
    }
}
