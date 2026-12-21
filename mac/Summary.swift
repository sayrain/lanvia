import SwiftUI

struct BalanceView:View {
    let feed:Fields
    var body:some View {
        let quota=Quota(feed)
        VStack(alignment:.leading,spacing:10) {
            HStack {
                Text(feed.label).help(feed.label).font(TypeScale.emphasis.font).lineLimit(1).truncationMode(.middle)
                Spacer()
                Pill("服务商数据",Ink.soft)
            }
            if let portion=quota.fraction {
                HStack(spacing:4) {
                    Text("剩余").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    Text(Format.size(quota.left)).font(TypeScale.emphasis.font).foregroundStyle(quota.warning ? Ink.amber:Ink.primary)
                    Text("/ "+Format.size(quota.total)).font(TypeScale.note.font).foregroundStyle(Ink.soft)
                }.lineLimit(1)
                ProgressView(value:portion).tint(quota.warning ? Ink.amber:Ink.blue)
            } else {
                Text("套餐余量暂无数据").font(TypeScale.note.font).foregroundStyle(Ink.soft)
            }
            Text(quota.expiry).font(TypeScale.note.font).foregroundStyle(quota.warning ? Ink.amber:Ink.soft)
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
            let graphHeight: CGFloat = compact ? 108 : 148
            ScrollView {
                VStack(alignment:.leading,spacing:compact ? 12 : 16) {
                    RouteSummary(compact:compact)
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
