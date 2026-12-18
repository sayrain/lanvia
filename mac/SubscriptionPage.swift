import SwiftUI

struct SubscriptionPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    @ViewState private var search=""
    @ViewState private var removal:Fields=[:]
    var shown:[Fields] {core.feeds.filter{$0.includes(search,"name","source")}}
    var current:Fields {shown.first{$0.id==nav.selectedFeed} ?? shown.first ?? [:]}
    var body:some View {
        if core.feeds.isEmpty {
            VStack {
                EmptyState("tray.and.arrow.down","导入第一个订阅","选择本机的 Clash YAML 文件，或填入 HTTPS 订阅地址。预览兼容性并确认后再启用。","导入订阅…"){nav.edit(.feed)}
                LinkButton("从加密订阅文件恢复…"){nav.edit(.restore)}
            }
        } else {
            VStack(alignment:.leading,spacing:14) {
                HStack {
                    FinderField("搜索订阅或来源",$search)
                    Text("\(shown.count) 个订阅").foregroundStyle(Ink.soft)
                    Spacer()
                    LinkButton("恢复订阅文件…"){nav.edit(.restore)}
                    LinkButton("只导入规则…"){nav.edit(.routing)}
                }
                HeaderLine {
                    Text("订阅与来源").cell()
                    Text("可用 / 总数").cell(102)
                    Text("剩余 / 套餐").cell(117)
                    Text("到期").cell(90)
                    Text("启用").cell(49)
                    Text("操作").cell(58,.trailing)
                }
                if shown.isEmpty {
                    EmptyState("magnifyingglass","没有匹配的订阅","请检查名称或来源。","清除搜索"){search=""}
                } else {
                    ScrollView {
                        LazyVStack(spacing:3) {ForEach(shown,id:\.id) {feed in row(feed)} }
                    }.frame(minHeight:64,maxHeight:min(230,CGFloat(shown.count)*62))
                    Hairline()
                    ScrollView {detail(current).padding(.bottom,16)}.id(current.id)
                }
            }.confirmationDialog("删除订阅和相应的节点、策略组及订阅规则？",isPresented:Binding(get:{!removal.isEmpty},set:{if !$0 {removal=[:]}}),titleVisibility:.visible) {
                Button("删除订阅",role:.destructive){core.send("deleteFeed",["id":removal.id])}
                Button("取消",role:.cancel){}
            } message:{Text("不会删除原文件。引用该订阅出口的本地规则需要重新选择目标。")}
        }
    }
    func row(_ f:Fields)->some View {
        let q=Quota(f)
        let busy=core.busyJobs.bool(f.id)
        let selected=f.id==current.id
        let used=core.effective.string("feed")==f.id || core.chosenGroup.string("feed")==f.id
        let count=core.available(f.id)
        let error=f.rows("history").first?.string("result") ?? "ok"
        return HStack(spacing:12) {
            HStack(spacing:8) {
                NameDetail(f.label,f.string("source"))
                if error != "ok" {
                    Image(systemName:"exclamationmark.triangle").foregroundStyle(Ink.amber).help(Message.text(error))
                }
                if used {Pill("首选",Ink.blue).fixedSize()}
            }.cell()
            NameDetail(count,"共 \(f.number("nodes")) 个节点").cell(102)
            NameDetail(Format.size(q.left),q.total==nil ? "暂无套餐数据":"共 "+Format.size(q.total),q.warning ? Ink.amber:Ink.primary).cell(117)
            Text(q.days.map{$0>0 ? "余 \($0) 天":"已到期"} ?? "暂无数据").foregroundStyle(q.warning ? Ink.amber:Ink.soft).cell(90)
            Toggle("启用订阅",isOn:Binding(get:{f.bool("enabled")},set:{core.send("enableFeed",["id":f.id,"on":$0])})).labelsHidden().selectStyle().disabled(busy).cell(49)
            HStack(spacing:7) {
                if busy {ProgressView().controlSize(.small)}
                else if f.bool("remote") {IconButton("arrow.clockwise","更新订阅"){core.send("refresh",["id":f.id])}}
                else {IconButton("doc.badge.arrow.up","重新选择文件"){nav.edit(.feed,f)}}
                Menu {actions(f)} label:{Image(systemName:"ellipsis.circle")}.menuStyle(.borderlessButton).fixedSize().disabled(busy)
            }.cell(58,.trailing)
        }.rowsStyle(selected).onTapGesture{nav.selectedFeed=f.id}
            .contextMenu{actions(f)}
    }
    @ViewBuilder func actions(_ f:Fields)->some View {
        Button("编辑名称与更新…"){nav.edit(.subscription,f)}
        Button("更换来源并预览…"){nav.edit(.feed,f)}
        Button("复制为停用的副本"){core.send("copyFeed",["id":f.id]){r in if !r.string("data").isEmpty{nav.selectedFeed=r.string("data")}}}
        Button("导出订阅…"){nav.edit(.subscriptionExport,f)}
        Divider()
        Button("删除订阅…",role:.destructive){removal=f}
    }
    func detail(_ f:Fields)->some View {
        let q=Quota(f)
        let interval=f.number("interval")
        let remote=f.bool("remote")
        let history=f.rows("history")
        return VStack(alignment:.leading,spacing:16) {
            HStack {
                GroupTitle(f.label,"服务商数据").help(f.label)
                Spacer()
                LinkButton("编辑"){nav.edit(.subscription,f)}
                LinkButton("更换来源"){nav.edit(.feed,f)}
                LinkButton("导出"){nav.edit(.subscriptionExport,f)}
            }
            KeyValue("来源",f.string("source"))
            HStack(alignment:.top) {
                Pair("套餐总量",Format.size(q.total))
                Pair("已用流量",Format.size(q.used))
                Pair("剩余流量",Format.size(q.left),q.warning ? Ink.amber:Ink.teal)
                Pair("账户余额",q.balance.map{Format.decimal($0,2)} ?? "暂无数据")
            }
            if let fraction=q.fraction {ProgressView(value:fraction).tint(q.warning ? Ink.amber:Ink.blue).help("套餐剩余比例")}
            HStack(alignment:.top) {
                Pair("到期日期",Format.date(q.expires,time:false))
                Pair("下次重置",Format.date(q.reset))
                Pair("更新周期",remote ? interval==0 ? "手动":"每 \(interval) 小时":"本地文件")
                Pair("下次更新",f.number("next")>0 ? Format.date(f.known("next"),short:true):"未安排")
            }
            if f.number("skipped")>0 {
                DisclosureGroup("已跳过 \(f.number("skipped")) 个不兼容项"){
                    Text(f.strings("issues").joined(separator:"\n")).font(TypeScale.note.font).frame(maxWidth:.infinity,alignment:.leading)
                }.foregroundStyle(Ink.amber)
            }
            Hairline()
            GroupTitle("更新记录","最多保留 20 条")
            if history.isEmpty {Text("暂无更新记录").foregroundStyle(Ink.soft)}
            ForEach(history.indices,id:\.self) { i in
                let h=history[i]
                let ok=h.string("result")=="ok"
                HStack(spacing:14) {
                    Text(Format.date(h.known("at"))).foregroundStyle(Ink.soft)
                    StatusMark(ok ? "成功":"失败",ok ? Ink.teal:Ink.amber)
                    Text(ok ? "\(h.number("count")) 个节点":Message.text(h.string("result"))).fixedSize(horizontal:false,vertical:true)
                    Spacer()
                }
            }
        }
    }
}

struct SubscriptionEditor:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    var feed:Fields
    @ViewState private var name=""
    @ViewState private var update="0"
    var body:some View {
        VStack(alignment:.leading,spacing:16) {
            EditorHeader(icon:"tray",title:"编辑订阅",subtitle:feed.string("source"))
            TextField("订阅名称",text:$name)
            if feed.bool("remote"){
                HStack {Text("自动更新间隔");TextField("0",text:$update).frame(width:80);Text("小时")}
                Hint("填 0 关闭定时更新，或填 1 至 720。仅在订阅启用时访问原订阅地址。失败保留上一版。")
            }
            FormEnd("保存",disabled:name.clean.isEmpty || !(0...720).contains(Int(update) ?? -1)){
                core.send("editFeed",["id":feed.id,"name":name.clean,"interval":Int(update) ?? 0]){r in
                    if r["error"]==nil {nav.dismiss()}
                }
            }
        }.formLayout().onAppear{core.issue="";name=feed.label;update=String(feed.number("interval"))}
    }
}
