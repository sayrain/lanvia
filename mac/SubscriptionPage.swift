import SwiftUI
import UniformTypeIdentifiers

struct SubscriptionPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    @ViewState private var search=""
    @ViewState private var removal:Fields=[:]
    @ViewState private var dropTargeted=false
    @ViewState private var showAllHistory=false
    var shown:[Fields] {core.feeds.filter{$0.includes(search,"name","source")}}
    var current:Fields {shown.first{$0.id==nav.selectedFeed} ?? shown.first ?? [:]}
    private var enabledCount:Int {core.feeds.filter{$0.bool("enabled")}.count}
    var body:some View {
        Group {
            if core.feeds.isEmpty {
                VStack(spacing:12) {
                    EmptyState("tray.and.arrow.down","导入第一个订阅","选择或直接拖入本机的 Clash YAML 文件，或填入 HTTPS 订阅地址。预览兼容性并确认后再启用。","导入订阅…"){nav.edit(.feed)}
                    LinkButton("从加密订阅文件恢复…"){nav.edit(.restore)}
                }.frame(maxWidth:.infinity,maxHeight:.infinity)
            } else {
                VStack(alignment:.leading,spacing:14) {
                    // 顶部轻量工具条（固定在滚动区外，避免筛选切换选中订阅时失焦或跳顶）
                    HStack(spacing:10) {
                        FinderField("搜索订阅或来源",$search)
                        Pill(core.feeds.count > 1 ? "\(core.feeds.count) 个订阅 · \(enabledCount) 个启用" : "已导入 \(core.feeds.count) 个订阅", enabledCount > 0 ? Ink.blue : Ink.soft)
                        if enabledCount > 1 {
                            Text("多个订阅同时启用中").font(TypeScale.caption.font).foregroundStyle(Ink.amber)
                        }
                        Spacer(minLength:4)
                        LinkButton("恢复订阅文件…"){nav.edit(.restore)}
                        LinkButton("只导入规则…"){nav.edit(.routing)}
                    }

                    ScrollViewReader { reader in
                        ScrollView {
                            VStack(alignment:.leading,spacing:14) {
                                if shown.isEmpty {
                                    EmptyState("magnifyingglass","没有匹配的订阅","请检查名称或来源。","清除搜索"){search=""}
                                        .frame(minHeight:180)
                                } else {
                                    // 多订阅 Bento 卡片网格 + 末尾「+ 导入新订阅」虚线卡
                                    LazyVGrid(columns:[GridItem(.flexible(),spacing:12),GridItem(.flexible(),spacing:12)],spacing:12) {
                                        ForEach(shown,id:\.id) { feed in
                                            feedCard(feed)
                                        }
                                        addFeedTile
                                    }

                                    // 当前选中订阅的精炼详情区
                                    detail(current,reader).id(current.id)
                                }
                            }.padding(.bottom,18)
                        }
                    }
                }
                .onChange(of: current.id) { _, _ in showAllHistory = false }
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

    /// 现代 macOS 订阅卡片（支持多订阅共存、一键互斥切换、内嵌套餐进度条，无冗余“暂无数据”）
    private func feedCard(_ f:Fields)->some View {
        let q=Quota(f)
        let busy=core.busyJobs.bool(f.id)
        let enabled=f.bool("enabled")
        let selected=f.id==current.id
        let remote=f.bool("remote")
        let isOnlyEnabled = enabled && enabledCount == 1
        let error=f.rows("history").first?.string("result") ?? "ok"
        let nodeCount=f.number("nodes")
        let availText=core.available(f.id)
        let interval=f.number("interval")
        let syncDesc = remote ? (interval == 0 ? "手动更新" : "每 \(interval) 小时同步") : "本地配置文件"
        return VStack(alignment:.leading,spacing:11) {
            // 顶部：语义图标徽章 + 订阅名/来源 + 状态胶囊/开关
            HStack(alignment:.center,spacing:10) {
                IconBadge(
                    symbol: remote ? AppSymbol.subscription : "doc.text",
                    color: enabled ? Ink.blue : Ink.soft,
                    size: 32,
                    iconSize: 15,
                    cornerRadius: 9,
                    active: enabled
                )
                VStack(alignment:.leading,spacing:2) {
                    HStack(spacing:5) {
                        Text(f.label).font(TypeScale.emphasis.font).foregroundStyle(Ink.primary).lineLimit(1).truncationMode(.tail)
                        if error != "ok" {
                            Image(systemName:"exclamationmark.triangle.fill").font(.system(size:11)).foregroundStyle(Ink.amber).help(Message.text(error))
                        }
                    }
                    Text(f.string("source")).font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength:4)
                Toggle("启用订阅",isOn:Binding(get:{enabled},set:{core.send("enableFeed",["id":f.id,"on":$0])}))
                    .labelsHidden().selectStyle().disabled(busy || core.tunChanging)
            }

            // 中部：有套餐数据时展示纤细进度条与余量，无套餐数据时展示干净真实的节点与同步信息
            if let total = q.total, let fraction = q.fraction {
                VStack(alignment:.leading,spacing:6) {
                    GeometryReader { geo in
                        ZStack(alignment:.leading) {
                            Capsule().fill(Ink.stroke.opacity(0.65))
                            Capsule().fill(q.warning ? Ink.amber : Ink.blueFill)
                                .frame(width:max(4, geo.size.width * CGFloat(max(0, min(1, fraction)))))
                        }
                    }.frame(height:5)
                    HStack(spacing:6) {
                        Text("余 \(Format.size(q.left)) / \(Format.size(total))")
                            .font(TypeScale.caption.font.monospacedDigit())
                            .foregroundStyle(q.warning ? Ink.amber : Ink.primary)
                        Spacer(minLength:4)
                        if let days = q.days {
                            Text(days > 0 ? "余 \(days) 天" : "已到期")
                                .font(TypeScale.caption.font).foregroundStyle(q.warning ? Ink.amber : Ink.soft)
                        }
                    }
                }
            } else {
                HStack(spacing:6) {
                    Text("\(nodeCount) 个节点")
                        .font(TypeScale.caption.font).foregroundStyle(Ink.primary)
                        .padding(.horizontal,7).padding(.vertical,2.5)
                        .background(Ink.subtle,in:RoundedRectangle(cornerRadius:5,style:.continuous))
                    Text(availText)
                        .font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                        .padding(.horizontal,7).padding(.vertical,2.5)
                        .background(Ink.subtle,in:RoundedRectangle(cornerRadius:5,style:.continuous))
                    Spacer(minLength:4)
                    Text(syncDesc).font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1)
                }
            }

            Hairline().opacity(0.55)

            // 底部：主状态/一键仅用此订阅 + 快捷操作
            HStack(spacing:8) {
                if core.feeds.count > 1 && !isOnlyEnabled {
                    Button {
                        core.send("enableFeed",["id":f.id,"on":true,"exclusive":true])
                        nav.selectedFeed = f.id
                    } label: {
                        Label("仅用此订阅",systemImage:"checkmark.circle")
                            .font(TypeScale.caption.font).foregroundStyle(Ink.blue)
                            .padding(.horizontal,8).padding(.vertical,3.5)
                            .background(Ink.blue.opacity(0.10),in:RoundedRectangle(cornerRadius:6,style:.continuous))
                    }.buttonStyle(.plain).disabled(busy || core.tunChanging).help("启用此订阅并自动停用其余订阅，避免多套机场规则冲突")
                } else if enabled {
                    HStack(spacing:4) {
                        Circle().fill(Ink.teal).frame(width:6,height:6)
                        Text(core.feeds.count > 1 ? "当前唯一生效" : "已启用 · \(nodeCount) 个节点")
                            .font(TypeScale.caption.font).foregroundStyle(Ink.teal)
                    }
                } else {
                    Text("已停用").font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                }
                Spacer(minLength:4)
                if busy {
                    ProgressView().controlSize(.small)
                } else if remote {
                    IconButton("arrow.clockwise","更新订阅"){core.send("refresh",["id":f.id])}.disabled(core.tunChanging)
                } else {
                    IconButton("doc.badge.arrow.up","重新选择文件"){nav.edit(.feed,f)}
                }
                Menu {actions(f)} label:{
                    Image(systemName:"ellipsis.circle").font(.system(size:14)).foregroundStyle(Ink.soft)
                }.menuStyle(.borderlessButton).fixedSize().disabled(busy)
            }
        }
        .frame(maxWidth:.infinity,minHeight:114,alignment:.topLeading)
        .cardSurface(
            fill: selected ? Ink.active.opacity(0.35) : Ink.page,
            border: selected ? Ink.blue.opacity(0.65) : Ink.stroke,
            cornerRadius: 12,
            padding: 14,
            lineWidth: selected ? 1.4 : 1,
            elevated: true
        )
        .contentShape(Rectangle())
        .onTapGesture { nav.selectedFeed = f.id }
        .contextMenu { actions(f) }
    }

    /// 网格末尾固定展示的虚线「+ 导入新订阅」卡片，直观传达多订阅共存与一键导入能力
    private var addFeedTile:some View {
        Button { nav.edit(.feed) } label: {
            VStack(spacing:8) {
                Image(systemName:"plus")
                    .font(.system(size:16,weight:.semibold))
                    .foregroundStyle(Ink.blue)
                    .frame(width:34,height:34)
                    .background(Ink.blue.opacity(0.10),in:RoundedRectangle(cornerRadius:10,style:.continuous))
                Text("导入新订阅").font(TypeScale.emphasis.font).foregroundStyle(Ink.primary)
                Text("支持添加备用订阅，粘贴 HTTPS 链接或直接拖入 .yaml 文件")
                    .font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                    .multilineTextAlignment(.center).lineLimit(2)
            }
            .frame(maxWidth:.infinity,minHeight:114,maxHeight:.infinity)
            .padding(14)
            .background(Ink.subtle.opacity(0.55),in:RoundedRectangle(cornerRadius:12,style:.continuous))
            .overlay(RoundedRectangle(cornerRadius:12,style:.continuous).strokeBorder(Ink.stroke,style:StrokeStyle(lineWidth:1.2,dash:[5,4])))
            .contentShape(Rectangle())
        }.buttonStyle(.plain)
    }

    @ViewBuilder func actions(_ f:Fields)->some View {
        if core.feeds.count > 1 && !(f.bool("enabled") && enabledCount == 1) {
            Button("仅启用此订阅（切换为主订阅）"){
                core.send("enableFeed",["id":f.id,"on":true,"exclusive":true])
                nav.selectedFeed = f.id
            }.disabled(core.tunChanging)
            Divider()
        }
        Button("编辑名称与更新…"){nav.edit(.subscription,f)}
        Button("更换来源并预览…"){nav.edit(.feed,f)}
        if !f.bool("strictTLS") {
            Button("启用严格验证…"){nav.edit(.certificates,f)}
        }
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
        let hasQuota = q.total != nil || q.used != nil || q.left != nil || q.expires != nil
        let latestAt = history.first.map { Format.date($0.known("at"), short: true) } ?? "尚未同步"
        return VStack(alignment:.leading,spacing:14) {
            VStack(alignment:.leading,spacing:14) {
                HStack(spacing:8) {
                    GroupTitle(f.label, hasQuota ? "套餐与同步" : "订阅概览").help(f.label)
                    Text(f.string("source"))
                        .font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                        .lineLimit(1).truncationMode(.middle)
                        .padding(.horizontal,8).padding(.vertical,3)
                        .background(Ink.subtle,in:RoundedRectangle(cornerRadius:6,style:.continuous))
                    Spacer(minLength:6)
                    LinkButton("编辑"){nav.edit(.subscription,f)}
                    LinkButton("更换来源"){nav.edit(.feed,f)}
                    LinkButton("导出"){nav.edit(.subscriptionExport,f)}
                }
                if hasQuota {
                    HStack(alignment:.top,spacing:10) {
                        quotaKPI("剩余流量",Format.size(q.left),q.warning ? Ink.amber:Ink.teal)
                        quotaKPI("已用流量",Format.size(q.used),Ink.primary)
                        quotaKPI("套餐总量",Format.size(q.total),Ink.primary)
                        quotaKPI("到期日期",Format.date(q.expires,time:false),q.warning ? Ink.amber:Ink.primary)
                    }
                    if let fraction=q.fraction {
                        GeometryReader { geo in
                            ZStack(alignment:.leading) {
                                Capsule().fill(Ink.stroke.opacity(0.65))
                                Capsule().fill(q.warning ? Ink.amber : Ink.blueFill)
                                    .frame(width:max(4, geo.size.width * CGFloat(max(0, min(1, fraction)))))
                            }
                        }.frame(height:6).help("套餐剩余比例")
                    }
                    HStack(spacing:16) {
                        metaItem("更新周期", remote ? (interval==0 ? "手动更新":"每 \(interval) 小时") : "本地文件")
                        if q.reset != nil { metaItem("下次重置", Format.date(q.reset)) }
                        if let bal = q.balance { metaItem("账户余额", Format.decimal(bal,2)) }
                        if f.number("next") > 0 { metaItem("下次更新", Format.date(f.known("next"), short: true)) }
                        Spacer(minLength:0)
                    }
                } else {
                    HStack(alignment:.top,spacing:10) {
                        quotaKPI("节点总数","\(f.number("nodes")) 个",Ink.primary)
                        quotaKPI("测速状态",core.available(f.id),Ink.blue)
                        quotaKPI("更新方式",remote ? (interval==0 ? "手动更新":"每 \(interval) 小时") : "本地文件",Ink.primary)
                        quotaKPI("最近同步",latestAt,Ink.teal)
                    }
                    HStack(spacing:6) {
                        Image(systemName:"info.circle").font(.system(size:11)).foregroundStyle(Ink.soft)
                        Text(remote ? "当前订阅地址未返回服务商流量余量信息，不影响节点连接与自动更新。" : "本地导入的 Clash 配置文件不含在线套餐余量，随时可点击「更换来源」覆盖或导入新订阅。")
                            .font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                    }
                }
            }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:15,elevated:true)
            if let summary=core.probeSummary(feedID:f.id),
               !core.issue.isEmpty || !core.notice.contains(summary) {
                Hint(summary,true).accessibilityIdentifier("subscription-probe-summary")
            }
            if history.first?.string("result")=="tls_downgrade" && !f.bool("strictTLS") {
                HStack {
                    Hint("新版订阅请求新的证书验证例外，已保留原配置。",true)
                    Spacer()
                    LinkButton("启用严格验证…"){nav.edit(.certificates,f)}
                        .disabled(core.busyJobs.bool(f.id))
                }
            }
            if f.number("skipped")>0 || !f.strings("issues").isEmpty || f.number("requestedSkip")>0 || f.bool("strictTLS") {
                SubscriptionCompatibility(feed:f) {
                    reader.scrollTo("subscription-compatibility",anchor:.top)
                }.id("subscription-compatibility")
            }
            VStack(alignment:.leading,spacing:10) {
                HStack {
                    GroupTitle("更新记录","最多保留 20 条")
                    Spacer()
                    Text("\(history.count) 条记录").font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                }
                if history.isEmpty {
                    Text("暂无更新记录").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                } else {
                    let visibleCount = showAllHistory ? history.count : min(3, history.count)
                    VStack(spacing:0) {
                        ForEach(0..<visibleCount,id:\.self) { i in
                            let h=history[i]
                            let ok=h.string("result")=="ok"
                            HStack(spacing:12) {
                                Text(Format.date(h.known("at"))).font(TypeScale.note.font.monospacedDigit()).foregroundStyle(Ink.soft)
                                StatusMark(ok ? "成功":"失败",ok ? Ink.teal:Ink.amber)
                                Text(ok ? "同步 \(h.number("count")) 个节点":Message.text(h.string("result")))
                                    .font(TypeScale.note.font).foregroundStyle(Ink.primary)
                                    .fixedSize(horizontal:false,vertical:true)
                                Spacer()
                            }.padding(.vertical,6)
                            if i < visibleCount - 1 { Hairline().opacity(0.45) }
                        }
                    }
                    if history.count > 3 {
                        Button { showAllHistory.toggle() } label: {
                            HStack(spacing: 4) {
                                Text(showAllHistory ? "收起同步记录" : "展开全部 \(history.count) 条记录")
                                Image(systemName: showAllHistory ? "chevron.up" : "chevron.down").font(.system(size: 10, weight: .semibold))
                            }
                            .font(TypeScale.note.font).foregroundStyle(Ink.blue)
                        }.buttonStyle(.plain).padding(.top, 2)
                    }
                }
            }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:15,elevated:true)
        }
    }
    private func metaItem(_ label:String,_ value:String)->some View {
        HStack(spacing:5) {
            Text(label).font(TypeScale.caption.font).foregroundStyle(Ink.soft)
            Text(value).font(TypeScale.note.font).foregroundStyle(Ink.primary)
        }
    }
    private func quotaKPI(_ title:String,_ value:String,_ color:Color)->some View {
        VStack(alignment:.leading,spacing:5) {
            Text(title).font(TypeScale.caption.font).foregroundStyle(Ink.soft)
            Text(value.isEmpty ? "—" : value).font(TypeScale.metric.font).foregroundStyle(color).lineLimit(1).minimumScaleFactor(0.78).truncationMode(.tail)
        }.frame(maxWidth:.infinity,alignment:.leading)
            .cardSurface(fill:Ink.subtle,border:Ink.stroke.opacity(0.75),cornerRadius:9,padding:11,elevated:false)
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
        let hasDroppedContent = report.groups[.nodes] != nil || report.groups[.rules] != nil
        let hasCertNotice = report.certificate != nil && !report.strict
        let warning = hasDroppedContent || hasCertNotice
        let title = hasDroppedContent || hasCertNotice ? "已导入 \(feed.number("nodes")) 个节点" : "导入说明"
        let certificate=report.strict ? "严格验证已开启":(report.count>0 ? "\(report.count) 个节点跳过证书验证":"")
        let flags=[skipped>0 ? (hasDroppedContent ? "未采用 \(skipped) 项" : "已自动忽略 \(skipped) 项本机杂项"):"",certificate].filter{!$0.isEmpty}
        let summary=flags.isEmpty ? (warning ? "证书待检查":"已识别设置"):flags.joined(separator:" · ")
        let accentColor: Color = warning ? Ink.amber : (report.strict ? Ink.teal : Ink.soft)
        VStack(alignment:.leading,spacing:12) {
            Button {expanded.toggle()} label:{
                HStack(spacing:9) {
                    Image(systemName:warning ? "exclamationmark.triangle":(report.strict ? "checkmark.shield" : "info.circle")).foregroundStyle(accentColor)
                    Text(title).font(warning ? TypeScale.emphasis.font : TypeScale.note.font).foregroundStyle(warning ? Ink.primary : Ink.soft)
                    Text(summary).font(TypeScale.note.font).foregroundStyle(warning ? Ink.amber : Ink.soft)
                    Spacer(minLength:8)
                    Text(expanded ? "收起":"查看").font(TypeScale.action.font).foregroundStyle(Ink.blue)
                    Image(systemName:expanded ? "chevron.up":"chevron.down")
                        .font(.system(size:11,weight:.medium)).foregroundStyle(Ink.blue)
                }.padding(.horizontal,12).padding(.vertical,warning ? 10 : 8)
                    .frame(maxWidth:.infinity,alignment:.leading)
                    .background(hovering ? Ink.active : (warning ? Ink.amber.opacity(0.08) : Ink.page),in:RoundedRectangle(cornerRadius:10,style:.continuous))
                    .overlay(RoundedRectangle(cornerRadius:10,style:.continuous).strokeBorder(warning ? Ink.amber.opacity(0.42) : Ink.stroke,lineWidth:1))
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
                            Text("跳过证书验证后将无法核验节点服务器身份，存在中间人风险；若节点使用正规证书，建议点右侧启用本机严格验证（连接异常时可随时撤销）。")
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
        let parsedInterval = Int(update.clean)
        let intervalValid = !feed.bool("remote") || (parsedInterval.map { (0...720).contains($0) } ?? false)
        let menuValue = (parsedInterval.flatMap { (0...720).contains($0) ? $0 : nil }) ?? 0
        VStack(alignment:.leading,spacing:16) {
            EditorHeader(icon:"tray",title:"编辑订阅",subtitle:feed.string("source"))
            TextField("订阅名称",text:$name)
            if feed.bool("remote"){
                HStack {
                    Text("自动更新间隔")
                    ChoiceMenu("自动更新间隔",selection:Binding(get:{menuValue},set:{update=String($0)}),value:menuValue==0 ? "关闭":"每 \(menuValue) 小时") {
                        Text("关闭（手动）").tag(0)
                        ForEach(Array(Set([1,6,12,24,72,168]+(menuValue>0 ? [menuValue]:[]))).sorted(),id:\.self) { h in
                            Text("每 \(h) 小时").tag(h)
                        }
                    }.frame(width:140)
                    TextField("小时",text:$update).frame(width:64)
                    Text("小时")
                }
                if !intervalValid {
                    Hint("自动更新间隔请填写 0（关闭）或 1 至 720 之间的整数。",true)
                } else {
                    Hint("填 0 关闭定时更新，或填 1 至 720。仅在订阅启用时访问原订阅地址。失败保留上一版。")
                }
            }
            FormEnd("保存",disabled:name.clean.isEmpty || !intervalValid){
                core.send("editFeed",["id":feed.id,"name":name.clean,"interval":parsedInterval ?? 0]){r in
                    if r["error"]==nil {core.notice="已保存订阅设置。";nav.dismiss()}
                }
            }
        }.formLayout().onAppear{core.sheetIssue="";name=feed.label;update=String(feed.number("interval"))}
    }
}
