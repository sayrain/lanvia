import SwiftUI

struct BalanceView:View {
    let feed:Fields
    var body:some View {
        let quota=Quota(feed)
        VStack(alignment:.leading,spacing:12) {
            HStack {
                Text(feed.label).help(feed.label).font(TypeScale.emphasis.font).lineLimit(1).truncationMode(.middle)
                Spacer()
                Text("服务商数据").font(TypeScale.note.font).foregroundStyle(Ink.soft)
            }
            if let portion=quota.fraction {
                HStack(spacing:4) {
                    Text("剩余")
                    Text(Format.size(quota.left)).font(TypeScale.emphasis.font)
                    Text("/ "+Format.size(quota.total)).foregroundStyle(Ink.soft)
                }.lineLimit(1)
                ProgressView(value:portion).tint(quota.warning ? Ink.amber:Ink.blue)
            } else {
                Text("套餐余量暂无数据").foregroundStyle(Ink.soft)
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
            let compact=geometry.size.height<600
            ScrollView {
                VStack(alignment:.leading,spacing:compact ? 13:21) {
                    RouteSummary(compact:compact)
                    Hairline()
                    HStack(alignment:.top,spacing:23) {
                        VStack(alignment:.leading,spacing:compact ? 10:15) {
                            HStack {
                                GroupTitle("实时速率")
                                Spacer()
                                LinkButton("流量统计",arrow:true){nav.page = .stats}
                            }
                            RateReadout(data:meter.snapshot)
                            RateGraph(samples:core.samples,height:compact ? max(78,min(126,geometry.size.height-410)):max(104,min(230,geometry.size.height-485)))
                        }
                        Separator()
                        VStack(alignment:.leading,spacing:compact ? 10:16) {
                            HStack {
                                GroupTitle("当前订阅")
                                Spacer()
                                LinkButton("管理",arrow:true){nav.page = .subscriptions}
                            }
                            if core.primaryFeed.isEmpty {
                                VStack(alignment:.leading,spacing:10) {
                                    Text(core.feeds.isEmpty ? "尚未导入订阅":"订阅均未启用").font(TypeScale.name.font)
                                    Text("导入前可以预览节点、策略组和规则。").foregroundStyle(Ink.soft).font(TypeScale.note.font).fixedSize(horizontal:false,vertical:true)
                                    Button(core.feeds.isEmpty ? "导入订阅…":"选择订阅") {
                                        if core.feeds.isEmpty {nav.edit(.feed)} else {nav.page = .subscriptions}
                                    }
                                }
                            } else { BalanceView(feed:core.primaryFeed) }
                            Spacer(minLength:0)
                            Hairline()
                            HStack {
                                Button {nav.page = .stats} label: {
                                    metric("今日流量",Format.size(meter.snapshot.object("today").bytes),Ink.primary)
                                }.buttonStyle(.plain)
                                Spacer()
                                Button {nav.page = .connections} label: {
                                    HStack {
                                        metric("活跃连接",String(meter.snapshot.number("active")),Ink.blue)
                                        Image(systemName:"chevron.right").foregroundStyle(Ink.blue).font(.system(size:11))
                                    }
                                }.buttonStyle(.plain)
                            }
                        }.frame(width:min(282,max(218,geometry.size.width*0.27)))
                    }.fixedSize(horizontal:false,vertical:true)
                }.padding(.bottom,compact ? 2:16)
            }
        }
    }
    func metric(_ title:String,_ value:String,_ color:Color)->some View {
        VStack(alignment:.leading,spacing:7){
            Text(title).font(TypeScale.note.font).foregroundStyle(Ink.soft)
            Text(value).font(TypeScale.metric.font).lineLimit(1).foregroundStyle(color)
        }
    }
}
