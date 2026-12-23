import SwiftUI

// Import history mixes settings understood on first import with ignored keys.
// Preserve old records, but never describe an applied option as a failure.
struct SubscriptionReview {
    enum Section:String,CaseIterable {
        case accepted="已识别"
        case port="监听端口",mode="代理模式",dns="域名解析",logs="日志"
        case local="仅限本机",control="控制接口",tun="TUN"
        case settings="节点设置",nodes="未导入的节点",groups="策略组",rules="规则"
        case unsupported="其他设置",history="历史记录"

        init(_ message:String) {
            let label=message.prefix(while:{$0 != "（"})
            switch label {
            case "已应用订阅 mode","已应用订阅端口":self = .accepted
            case "已忽略 mixed-port","已忽略 port","已忽略 socks-port","已忽略 listeners":self = .port
            case "已忽略 mode":self = .mode
            case "已忽略 dns","已忽略 hosts":self = .dns
            case "已忽略 log-level":self = .logs
            case "已忽略 allow-lan":self = .local
            case "已忽略 external-controller","已忽略 external-controller-unix","已忽略 external-ui","已忽略 secret","已忽略 authentication":self = .control
            case "已忽略 tun":self = .tun
            default:
                if message.hasPrefix("节点 ") {self = message.contains("不支持、名称重复或不安全") ? .nodes:.settings}
                else if message.hasPrefix("策略组") || message.hasPrefix("已忽略策略组") {self = .groups}
                else if message.hasPrefix("规则 ") || message.contains("条规则") {self = .rules}
                else if message.hasPrefix("历史记录仅保留") {self = .history}
                else {self = .unsupported}
            }
        }

        var note:String {
            switch self {
            case .accepted:return "首次导入时采用。后续更新保留本机选择。"
            case .port:return "当前使用本机转发端口，可在设置中调整。"
            case .mode:return "当前模式由「代理与策略」控制。"
            case .dns:return "订阅不能改写本机 DNS。内网域名可以单独指定 DNS。"
            case .logs:return "仅保留脱敏事件摘要，可调整保留条数。"
            case .local:return "代理仅监听本机回环地址，不向局域网开放。"
            case .control:return "不启用订阅指定的控制接口，不保存控制密钥。"
            case .tun:return "仅由你手动开启，订阅不能修改系统路由。"
            case .settings:return "如需 UDP，请选择支持 UDP 的节点。"
            case .nodes:return "请向服务商索取兼容节点，再重新预览。"
            case .groups:return "可检查组成员和当前出口。测速需手动触发。"
            case .rules:return "核对可用的规则和出口，必要时添加本地规则。"
            case .history:return "重新预览来源可查看当前的兼容性明细。"
            case .unsupported:return "不支持的设置未生效。原值未保留，请核对服务商配置。"
            }
        }

        var action:String? {
            switch self {
            case .port:return "端口设置"
            case .mode,.groups,.settings:return "代理与策略"
            case .logs:return "日志设置"
            case .dns:return "内网 DNS…"
            case .tun:return "TUN 设置"
            case .rules:return "分流规则"
            case .history,.nodes,.unsupported:return "重新预览…"
            default:return nil
            }
        }

        @MainActor func open(_ nav:Navigation,feed:Fields) {
            switch self {
            case .port,.logs,.tun:
                nav.settingsSearch=self == .port ? "本地代理端口":(self == .logs ? "内存日志条数":"TUN")
                nav.show(.settings)
            case .mode,.groups,.settings:nav.show(.proxy)
            case .dns:nav.edit(.lan)
            case .rules:nav.rulesSource="subscription";nav.show(.rules)
            case .history,.nodes,.unsupported:nav.edit(.feed,feed)
            default:break
            }
        }
    }

    let count:Int
    let strict:Bool
    let skipped:Int
    let certificate:String?
    let lines:[String]
    let groups:[Section:[String]]

    init(_ feed:Fields) {
        count=feed.number("requestedSkip")
        strict=feed.bool("strictTLS")
        var records=[String]()
        var accepted=0
        for raw in feed.strings("issues") {
            let text=raw.clean
            if text.isEmpty || text.hasPrefix("已按订阅设置跳过") || text.hasPrefix("已保留证书验证") {continue}
            if Section(text) == .accepted {accepted+=1}
            records.append(text)
        }
        skipped=max(0,feed.number("skipped")-accepted)
        if records.isEmpty && skipped>0 {records.append("历史记录仅保留了 \(skipped) 项的总数。")}
        if strict {
            certificate=count>0 ? "已对 \(count) 个要求跳过校验的节点启用严格验证。":"这份订阅已启用严格验证。"
        } else if count>0 {
            certificate="有 \(count) 个节点按订阅设置跳过证书验证，无法确认服务器身份。"
        } else {
            // Older cores supplied a warning string without a parsed count.
            certificate=feed["requestedSkip"]==nil ? feed.strings("issues").first(where:{$0.hasPrefix("已按订阅设置跳过") || $0.hasPrefix("已保留证书验证")}):nil
        }
        let counts=Dictionary(grouping:records,by:{$0}).mapValues(\.count)
        var seen=Set<String>()
        lines=records.filter{seen.insert($0).inserted}.map{message in
            let n=counts[message] ?? 1
            return n>1 ? "\(message)（\(n) 项）":message
        }
        groups=Dictionary(grouping:lines,by:{Section($0)})
    }

    static func display(_ raw:String)->String {
        switch raw {
        case "已应用订阅 mode":return "代理模式（mode）"
        case "已应用订阅端口":return "代理端口"
        case "已忽略未支持的顶层配置":return "未知的顶层字段"
        default:return raw.hasPrefix("已忽略 ") ? String(raw.dropFirst(4)):raw
        }
    }
}

// A generic "undo" must not silently reinstate a provider's opt-out.
struct CertificateUndoButton:View {
    @EnvironmentObject var core:Core
    @ViewState private var choice:Fields=[:]
    var body:some View {
        let id=core.state.string("undoStrict")
        Button("撤销严格验证…") {
            let count=core.feeds.first{$0.id==id}?.number("requestedSkip") ?? 0
            choice=["id":id,"generation":core.state.number("generation"),"name":core.name(id),"count":count]
        }.disabled(id.isEmpty || core.isBusy || !core.busyJobs.isEmpty || core.tunChanging)
            .confirmationDialog("撤销这份订阅的严格验证？",isPresented:Binding(get:{!choice.isEmpty},set:{if !$0 {choice=[:]}}),
                titleVisibility:.visible,presenting:choice) {snapshot in
                Button("撤销严格验证",role:.destructive) {
                    core.send("undo",["id":snapshot.id,"on":true,"generation":snapshot.number("generation")])
                }
                Button("取消",role:.cancel){}
            } message:{snapshot in
                Text("「\(snapshot.string("name"))」将恢复使用订阅的证书设置。当前有 \(snapshot.number("count")) 个节点请求跳过校验，使用这些节点时无法确认服务器身份。")
            }
    }
}

struct CertificateEditor:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    let feed:Fields
    @ViewState private var names=[String]()
    @ViewState private var offset=0
    @ViewState private var generation=0
    @ViewState private var pending=false
    @ViewState private var loaded=false
    private let limit=50
    var count:Int {feed.number("requestedSkip")}
    var stale:Bool {generation != core.state.number("generation")}

    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            EditorHeader(icon:"checkmark.shield",title:"启用严格证书验证",subtitle:"仅对「\(feed.label)」生效，更新和更换来源后保留。")
            if count>0 {
                HStack {
                    GroupTitle("受影响的节点","\(count) 个")
                    Spacer()
                    if count>limit {PageBar(start:offset,count:limit,total:count){load($0)}.disabled(pending || stale)}
                }
                ScrollView {
                    LazyVStack(alignment:.leading,spacing:0) {
                        ForEach(names.indices,id:\.self){i in
                            HStack(spacing:10) {
                                Text(String(offset+i+1)).foregroundStyle(Ink.soft).cell(34,.trailing)
                                Text(verbatim:names[i]).cell().help(names[i])
                            }.padding(.vertical,5)
                        }
                    }.padding(.horizontal,10)
                }.id(offset).frame(height:min(162,CGFloat(count)*26+6)).background(Ink.subtle,in:RoundedRectangle(cornerRadius:6))
            } else {
                Text("当前没有跳过验证的节点。启用后，即使订阅更新要求跳过验证，仍会检查服务器证书。")
                    .fixedSize(horizontal:false,vertical:true)
            }
            Text("连接时将校验证书链和主机名。不会改动原订阅，也不会在此处连接节点。")
                .fixedSize(horizontal:false,vertical:true)
            Hint((count>0 ? "启用后，这些节点的现有连接将断开。":"")+"证书不受信任或主机名不匹配时会连接失败，不会自动跳过校验。",true)
            if stale {Hint("订阅或配置已变化，请关闭后重新检查。",true)}
            FormEnd("确认启用",disabled:pending || !loaded || stale || core.busyJobs.bool(feed.id)) {apply()}
        }.formLayout().onAppear {
            core.sheetIssue=""
            generation=core.state.number("generation")
            load(0)
        }
    }
    private func load(_ start:Int) {
        loaded=false
        names=[]
        pending=true
        core.send("reviewTLS",["id":feed.id,"generation":generation,"query":["offset":start,"limit":limit]]) {reply in
            pending=false
            let page=reply.object("data")
            guard reply["error"]==nil, page.number("generation")==generation,
                  page.number("count")==count, page.strings("names").count==min(limit,count-start) else {
                core.sheetIssue="受影响的节点有变化，请关闭后重新检查。"
                return
            }
            names=page.strings("names")
            offset=start
            loaded=true
        }
    }
    private func apply() {
        guard loaded,!stale,!pending else {return}
        pending=true
        core.persist(onFailure:{_ in pending=false}) {
            core.send("strictFeedTLS",["id":feed.id,"generation":generation,"on":true]){reply in
                pending=false
                if reply.string("error")=="stale" {core.sheetIssue="订阅有变化，请关闭后重新检查。";return}
                if reply["error"]==nil {
                    core.notice=feed.rows("history").first?.string("result")=="tls_downgrade"
                        ? "已启用严格验证，请再次点击「更新订阅」。" : "已启用严格验证。连接节点时会校验证书链和主机名。"
                    nav.dismiss()
                }
            }
        }
    }
}
