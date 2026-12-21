import SwiftUI
import UniformTypeIdentifiers

struct SubscriptionPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    @ViewState private var search=""
    @ViewState private var removal:Fields=[:]
    @ViewState private var dropTargeted=false
    var shown:[Fields] {core.feeds.filter{$0.includes(search,"name","source")}}
    var current:Fields {shown.first{$0.id==nav.selectedFeed} ?? shown.first ?? [:]}
    var body:some View {
        Group {
            if core.feeds.isEmpty {
                VStack(spacing:12) {
                    EmptyState("tray.and.arrow.down","导入第一个订阅","选择或直接拖入本机的 Clash YAML 文件，或填入 HTTPS 订阅地址。预览兼容性并确认后再启用。","导入订阅…"){nav.edit(.feed)}
                    LinkButton("从加密订阅文件恢复…"){nav.edit(.restore)}
                }.frame(maxWidth:.infinity,maxHeight:.infinity)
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
                        VStack(alignment:.leading,spacing:8) {
                            ScrollView {
                                LazyVStack(spacing:3) {ForEach(shown,id:\.id) {feed in row(feed)} }
                            }.frame(minHeight:60,maxHeight:min(210,CGFloat(shown.count)*58))
                            Button { nav.edit(.feed) } label: {
                                HStack(spacing:8) {
                                    Image(systemName:"tray.and.arrow.down").font(.system(size:12,weight:.medium)).foregroundStyle(Ink.blue)
                                    Text("拖入本地 Clash YAML 文件，或点击粘贴 HTTPS 订阅链接一键预览导入")
                                        .font(TypeScale.note.font).foregroundStyle(Ink.soft)
                                    Spacer(minLength:0)
                                }
                                .padding(.horizontal,12).padding(.vertical,8)
                                .background(Ink.subtle.opacity(0.7),in:RoundedRectangle(cornerRadius:8,style:.continuous))
                                .overlay(RoundedRectangle(cornerRadius:8,style:.continuous).strokeBorder(Ink.stroke,style:StrokeStyle(lineWidth:1,dash:[4,3])))
                                .contentShape(Rectangle())
                            }.buttonStyle(.plain)
                        }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:12,elevated:true)
                        ScrollViewReader { reader in
                            ScrollView {detail(current,reader).padding(.bottom,16)}
                        }.id(current.id)
                    }
                }
            }
        }
        .overlay {
            if dropTargeted {
                RoundedRectangle(cornerRadius:12,style:.continuous)
                    .fill(Ink.blue.opacity(0.06))
                    .overlay(
                        RoundedRectangle(cornerRadius:12,style:.continuous)
                            .strokeBorder(Ink.blue,style:StrokeStyle(lineWidth:1.8,dash:[6,4]))
                    )
                    .overlay(
                        Label("松开以预览并导入订阅文件",systemImage:"tray.and.arrow.down")
                            .font(TypeScale.emphasis.font).foregroundStyle(Ink.blue)
                            .padding(.horizontal,16).padding(.vertical,10)
                            .background(Ink.page.opacity(0.92),in:RoundedRectangle(cornerRadius:8,style:.continuous))
                    )
                    .allowsHitTesting(false)
            }
        }
        .confirmationDialog("删除订阅和相应的节点、策略组及订阅规则？",isPresented:Binding(get:{!removal.isEmpty},set:{if !$0 {removal=[:]}}),titleVisibility:.visible) {
            Button("删除订阅",role:.destructive){core.send("deleteFeed",["id":removal.id])}
            Button("取消",role:.cancel){}
        } message:{Text("不会删除原文件。引用该订阅出口的本地规则需要重新选择目标。")}
        .onDrop(of:[.fileURL],isTargeted:$dropTargeted) { providers in
            handleDrop(providers)
        }
    }
    private func handleDrop(_ providers:[NSItemProvider])->Bool {
        guard let provider=providers.first(where:{$0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier)}) else {return false}
        provider.loadItem(forTypeIdentifier:UTType.fileURL.identifier,options:nil) { item,_ in
            let url:URL?
            if let data=item as? Data { url=URL(dataRepresentation:data,relativeTo:nil) }
            else { url=item as? URL }
            guard let url else {return}
            Task { @MainActor in
                do {
                    let text=try PrivateFile.read(url,limit:6*1024*1024)
                    let name=url.deletingPathExtension().lastPathComponent
                    nav.edit(.feed,["droppedText":text,"droppedName":name.isEmpty ? "本地订阅":name])
                } catch { core.issue=Message.text("read") }
            }
        }
        return true
    }
    func row(_ f:Fields)->some View {
        let q=Quota(f)
        let busy=core.busyJobs.bool(f.id)
        let selected=f.id==current.id
        let used=core.primaryFeed.id==f.id && core.feeds.count>1
        let count=core.available(f.id)
        let error=f.rows("history").first?.string("result") ?? "ok"
        return HStack(spacing:12) {
            HStack(spacing:8) {
                NameDetail(f.label,f.string("source"))
                if error != "ok" {
                    Image(systemName:"exclamationmark.triangle").foregroundStyle(Ink.amber).help(Message.text(error))
                }
                if used {Pill("总览",Ink.blue).fixedSize().help("总览显示此订阅的用量，具体出口按规则分别选择。")}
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
    func detail(_ f:Fields,_ reader:ScrollViewProxy)->some View {
        let q=Quota(f)
        let interval=f.number("interval")
        let remote=f.bool("remote")
        let history=f.rows("history")
        return VStack(alignment:.leading,spacing:14) {
            VStack(alignment:.leading,spacing:14) {
                HStack {
                    GroupTitle(f.label,"套餐与更新").help(f.label)
                    Spacer()
                    LinkButton("编辑"){nav.edit(.subscription,f)}
                    LinkButton("更换来源"){nav.edit(.feed,f)}
                    LinkButton("导出"){nav.edit(.subscriptionExport,f)}
                }
                KeyValue("来源",f.string("source"))
                HStack(alignment:.top,spacing:10) {
                    Pair("套餐总量",Format.size(q.total)).cardSurface(fill:Ink.subtle,border:Ink.stroke.opacity(0.8),cornerRadius:9,padding:10,elevated:false)
                    Pair("已用流量",Format.size(q.used)).cardSurface(fill:Ink.subtle,border:Ink.stroke.opacity(0.8),cornerRadius:9,padding:10,elevated:false)
                    Pair("剩余流量",Format.size(q.left),q.warning ? Ink.amber:Ink.teal).cardSurface(fill:Ink.subtle,border:Ink.stroke.opacity(0.8),cornerRadius:9,padding:10,elevated:false)
                    Pair("账户余额",q.balance.map{Format.decimal($0,2)} ?? "暂无数据").cardSurface(fill:Ink.subtle,border:Ink.stroke.opacity(0.8),cornerRadius:9,padding:10,elevated:false)
                }
                if let fraction=q.fraction {ProgressView(value:fraction).tint(q.warning ? Ink.amber:Ink.blue).help("套餐剩余比例")}
                HStack(alignment:.top) {
                    Pair("到期日期",Format.date(q.expires,time:false))
                    Pair("下次重置",Format.date(q.reset))
                    Pair("更新周期",remote ? interval==0 ? "手动":"每 \(interval) 小时":"本地文件")
                    Pair("下次更新",f.number("next")>0 ? Format.date(f.known("next"),short:true):"未安排")
                }
            }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:15,elevated:true)
            if let summary=core.probeSummary(feedID:f.id),
               !core.issue.isEmpty || !core.notice.contains(summary) {
                Hint(summary,true).accessibilityIdentifier("subscription-probe-summary")
            }
            if f.number("skipped")>0 || !f.strings("issues").isEmpty || f.number("requestedSkip")>0 || f.bool("strictTLS") {
                SubscriptionCompatibility(feed:f) {
                    reader.scrollTo("subscription-compatibility",anchor:.top)
                }.id("subscription-compatibility")
            }
            VStack(alignment:.leading,spacing:10) {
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
            }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:15,elevated:true)
        }
    }
}

// Skipped counts individual entries. The core may combine many occurrences
// into one explanation, or only retain a total for an older subscription.
struct SubscriptionCompatibility:View {
    let feed:Fields
    let onExpand:()->Void
    @ViewState private var expanded=false
    @ViewState private var hovering=false

    init(feed:Fields,initiallyExpanded:Bool=false,onExpand:@escaping ()->Void) {
        self.feed=feed
        self.onExpand=onExpand
        _expanded=ViewState(initialValue:initiallyExpanded)
    }
    @EnvironmentObject var nav:Navigation
    var body:some View {
        let report=SubscriptionReview(feed)
        let skipped=report.skipped
        let warning=skipped>0 || (report.certificate != nil && !report.strict)
        let title="已导入 \(feed.number("nodes")) 个节点"
        let certificate=report.strict ? "严格验证已开启":(report.count>0 ? "\(report.count) 个节点跳过证书验证":"")
        let flags=[skipped>0 ? "未采用 \(skipped) 项":"",certificate].filter{!$0.isEmpty}
        let summary=flags.isEmpty ? (warning ? "证书待检查":"已识别设置"):flags.joined(separator:" · ")
        VStack(alignment:.leading,spacing:12) {
            Button {expanded.toggle()} label:{
                HStack(spacing:9) {
                    Image(systemName:warning ? "exclamationmark.triangle":"checkmark.shield").foregroundStyle(warning ? Ink.amber:Ink.teal)
                    Text(title).font(TypeScale.emphasis.font)
                    Text(summary).foregroundStyle(warning ? Ink.amber:Ink.teal)
                    Spacer(minLength:8)
                    Text(expanded ? "收起详情":"检查与处理").font(TypeScale.action.font).foregroundStyle(Ink.blue)
                    Image(systemName:expanded ? "chevron.up":"chevron.down")
                        .font(.system(size:11,weight:.medium)).foregroundStyle(Ink.blue)
                }.padding(.horizontal,14).padding(.vertical,11)
                    .frame(maxWidth:.infinity,alignment:.leading)
                    .background(hovering ? Ink.active.opacity(0.65) : Ink.page,in:RoundedRectangle(cornerRadius:11,style:.continuous))
                    .overlay(RoundedRectangle(cornerRadius:11,style:.continuous).strokeBorder(warning ? Ink.amber.opacity(0.45) : Ink.teal.opacity(0.35),lineWidth:1))
                    .contentShape(Rectangle())
            }.buttonStyle(.plain).onHover{hovering=$0}
                .accessibilityIdentifier("subscription-compatibility-toggle")
                .accessibilityLabel("兼容性详情，\(title)，\(summary)")
                .accessibilityValue(expanded ? "已展开":"已收起")
            if expanded {
                explanations.padding(.horizontal,12)
                    .accessibilityElement(children:.contain)
                    .accessibilityIdentifier("subscription-compatibility-details")
                    .onAppear(perform:onExpand)
            }
        }
    }
    private var explanations:some View {
        let report=SubscriptionReview(feed)
        return VStack(alignment:.leading,spacing:12) {
            let hasDroppedNodes = report.groups[.nodes] != nil || report.groups[.rules] != nil
            Hint(hasDroppedNodes
                 ? "部分节点或规则未被导入，可展开下方查看详情；dns / allow-lan / external-controller 等本机杂项被自动跳过属正常现象，无需处理。"
                 : "节点均已正常导入。下列未采用项是订阅自带的客户端设置（如本机 DNS、局域网共享、远程控制接口），Lanvia 为保护本机安全自动跳过，通常无需处理。")
            if let certificate=report.certificate {
                HStack(alignment:.firstTextBaseline,spacing:12) {
                    Text("证书验证").font(TypeScale.emphasis.font).frame(width:90,alignment:.leading)
                    VStack(alignment:.leading,spacing:4) {
                        Text(certificate).foregroundStyle(report.strict ? Ink.teal:Ink.amber)
                        if !report.strict && report.count>0 {
                            Text("多数商业中转订阅默认设置此项，保持现状即可正常使用；若节点使用正规证书且希望强校验，可点右侧启用严格验证（连不上可随时撤销）。")
                                .font(TypeScale.note.font).foregroundStyle(Ink.soft)
                        }
                    }.frame(maxWidth:.infinity,alignment:.leading)
                    if report.count>0 && !report.strict {
                        LinkButton("启用严格验证…"){nav.edit(.certificates,feed)}
                            .accessibilityIdentifier("strict-feed-tls")
                    }
                }
            }
            if report.skipped>0 {
                Text("按配置条目计数，相同原因合并显示。节点证书单独列出。")
                    .font(TypeScale.note.font).foregroundStyle(Ink.soft)
            }
            ForEach(SubscriptionReview.Section.allCases,id:\.self) {section in
                if let messages=report.groups[section] {
                    HStack(alignment:.firstTextBaseline,spacing:12) {
                        Text(section.rawValue).font(TypeScale.emphasis.font).frame(width:90,alignment:.leading)
                        VStack(alignment:.leading,spacing:4) {
                            Text(verbatim:messages.map(SubscriptionReview.display).joined(separator:"、"))
                                .textSelection(.enabled)
                            Text(section.note).font(TypeScale.note.font).foregroundStyle(Ink.soft)
                        }.frame(maxWidth:.infinity,alignment:.leading)
                        if section == .accepted {
                            HStack(spacing:12) {
                                if messages.contains("已应用订阅端口") {
                                    LinkButton("端口设置"){SubscriptionReview.Section.port.open(nav,feed:feed)}
                                }
                                if messages.contains("已应用订阅 mode") {
                                    LinkButton("代理与策略"){SubscriptionReview.Section.mode.open(nav,feed:feed)}
                                }
                            }
                        } else if let action=section.action {
                            LinkButton(action){section.open(nav,feed:feed)}
                        }
                    }
                }
            }
        }.lineSpacing(2).fixedSize(horizontal:false,vertical:true)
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
                HStack {
                    Text("自动更新间隔")
                    ChoiceMenu("自动更新间隔",selection:Binding(get:{Int(update) ?? 0},set:{update=String($0)}),value:(Int(update) ?? 0)==0 ? "关闭":"每 \(Int(update) ?? 0) 小时") {
                        Text("关闭（手动）").tag(0)
                        ForEach(Array(Set([1,6,12,24,72,168]+((Int(update) ?? 0)>0 ? [Int(update) ?? 0]:[]))).sorted(),id:\.self) { h in
                            Text("每 \(h) 小时").tag(h)
                        }
                    }.frame(width:140)
                    TextField("小时",text:$update).frame(width:64)
                    Text("小时")
                }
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
