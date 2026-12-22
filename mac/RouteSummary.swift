import SwiftUI

/// Each preview is for a specific TCP destination, not a regional promise.
/// A rule's target may itself be a group that ultimately selects DIRECT.
@MainActor
struct RoutePreview {
    let example,title,icon,host,output,detail,reason,rule,symbol,group:String
    let color:Color
    let destination:Fields
    let candidate:String
    var isNode:Bool {symbol=="point.3.connected.trianglepath.dotted"}
    init(_ row:Fields,core:Core) {
        example=row.string("example")
        let meta=["international":("国外网站","globe"),"domestic":("国内网站","mappin.and.ellipse"),
                  "fallback":("其余流量","arrow.turn.down.right"),
                  "lan":("局域网","desktopcomputer"),"company":("公司网络","building.2")][example]
        title=meta?.0 ?? "目标"
        icon=meta?.1 ?? "network"
        let d=row.object("destination")
        destination=d
        let address=d.string("host").isEmpty ? d.string("ip"):d.string("host")
        host=example=="fallback" ? (row.string("rule")=="MATCH" ? "未命中前面的规则":"内置默认规则"):address
        candidate=row.strings("candidates").first ?? ""
        let target=row.string("target")
        let matched=row.string("rule")
        let node=core.index.entries[candidate] ?? [:]
        group=core.groupID(target)
        let provisional=row.bool("needsIP")
        let source=row.string("source")
        let origin=["local":"本地规则","system":"内置规则","company":"公司范围","gateway":"网关授权"][source] ?? "订阅规则"
        let normal=["LAN":"局域网配置","DOMESTIC CN":"国内直连","DEFAULT":"默认出口",
                    "DIRECT":"直连模式","GLOBAL":"全局模式","MATCH":"其余流量"][matched] ?? origin
        let chain=Array(row.strings("path").dropLast())
        let why=group.isEmpty ? normal:(chain.isEmpty ? core.name(group):core.pathLabel(chain))
        let parts=matched.split(separator:" ",maxSplits:1)
        let labels=["DOMAIN-SUFFIX":"域名后缀","DOMAIN":"域名","DOMAIN-KEYWORD":"关键词","IP-CIDR":"网段","IP-RANGE":"IP 范围","PROCESS-NAME":"进程","PROCESS-PATH":"进程路径","DST-PORT":"目标端口","NETWORK":"传输协议","GEOIP":"IP 地区"]
        let decoded=parts.count==2 ? (labels[String(parts[0])].map{$0+" "+parts[1]} ?? matched):matched
        let sub=provisional ? "解析 IP 后可能变化":matched=="MATCH" ? origin+" · MATCH":source=="system" ? "":decoded
        let prefix=provisional ? "预计":""
        if example=="international",candidate=="DIRECT",matched=="DEFAULT",core.nodes.isEmpty {
            reason=core.feeds.isEmpty ? "未导入订阅":"暂无可用节点"
            rule=provisional ? sub:""
        } else {
            reason=why
            rule=sub
        }
        switch candidate {
        case "DIRECT":
            output=prefix+"直连"; detail="使用当前网络"; symbol="arrow.right"; color=Ink.primary
        case "VPN":
            output=prefix+"走企业 VPN"; detail=core.activeProfile.label; symbol="lock.fill"; color=Ink.indigo
        case "REJECT":
            output=prefix+"阻断";detail="不建立连接";symbol="nosign";color=Ink.amber
        case "":
            output="出口不可用";detail="请检查策略";symbol="exclamationmark.circle";color=Ink.amber
        default:
            output=prefix+"走订阅节点";detail=node.label.isEmpty ? core.name(candidate):node.label
            symbol="point.3.connected.trianglepath.dotted";color=Ink.blue
        }
    }
}

/// 总览快捷出口选择器的列表窗口化、同名消歧与完整搜索辅助：
/// 1. 在菜单阈值内全量展示，避免 24/40 硬截断；
/// 2. 超大列表时确保当前正在使用的出口始终位于菜单内（永不丢失选中状态）；
/// 3. 多订阅出现同名节点或策略组时自动附带所属订阅名消歧，并通过搜索浮窗提供全量检索。
struct QuickExitItem: Equatable, Identifiable {
    let id: String
    let label: String
    let detail: String
    let searchText: String
}

enum QuickExitOptions {
    static let menuLimit = 80
    static func menuSlice(all: [String], selected: String, limit: Int = menuLimit) -> (items: [String], truncated: Bool) {
        guard all.count > limit else { return (all, false) }
        var head = Array(all.prefix(limit))
        if !selected.isEmpty && all.contains(selected) && !head.contains(selected) {
            head = [selected] + Array(all.prefix(max(0, limit - 1)))
        }
        return (head, true)
    }

    static func filter(items: [QuickExitItem], query: String) -> [QuickExitItem] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return items }
        return items.filter {
            $0.label.localizedCaseInsensitiveContains(q) ||
            $0.detail.localizedCaseInsensitiveContains(q) ||
            $0.searchText.localizedCaseInsensitiveContains(q)
        }
    }

    @MainActor
    static func buildItems(ids: [String], core: Core) -> [QuickExitItem] {
        var nameCounts: [String: Int] = [:]
        for id in ids {
            let n = core.name(id)
            nameCounts[n, default: 0] += 1
        }
        var feedNames: [String: String] = [:]
        for f in core.feeds {
            feedNames[f.id] = f.label
        }
        return ids.map { id in
            let entry = core.index.entries[id] ?? [:]
            let rawName = core.name(id)
            let base: String
            if let f = RegionFlag.flag(region: entry.string("region"), name: rawName) {
                base = "\(f) \(RegionFlag.cleanTitle(rawName))"
            } else {
                base = rawName
            }
            let feedName = feedNames[entry.string("feed")] ?? ""
            let duplicated = (nameCounts[rawName] ?? 0) > 1 && !feedName.isEmpty
            let label = duplicated ? "\(base) · \(feedName)" : base
            let kindDetail = core.groupID(id).isEmpty ? core.latency(id) : "策略组"
            let detail = (!feedName.isEmpty && !duplicated && core.feeds.count > 1) ? "\(feedName) · \(kindDetail)" : kindDetail
            return QuickExitItem(id: id, label: label, detail: detail, searchText: "\(rawName) \(feedName) \(entry.string("region"))")
        }
    }
}

struct RouteSummary:View {
    var compact=false
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    @ViewState private var exitSearchOpen=false
    var body:some View {
        let previews=core.state.rows("projections")
        let international = previews.first.map { RoutePreview($0, core: core) }
        let domestic = previews.dropFirst().first.map { RoutePreview($0, core: core) }
        let lan=previews.first{$0.string("example")=="lan"} ?? [:]
        let mode=Format.kind(core.mode)+"模式"
        let pad:CGFloat = compact ? 11 : 14
        VStack(alignment:.leading,spacing:compact ? 10 : 12) {
            HStack(spacing:12) {
                GroupTitle("四路网络协同",mode+(core.networkActive ? " · 正在接管流量":" · 尚未开启接管"))
                Spacer(minLength:0)
                LinkButton("匹配测试"){nav.test()}
                LinkButton("分流规则"){nav.rulesSource="";nav.page = .rules}
                LinkButton("实际连接",arrow:true){nav.connectionSearch="";nav.page = .connections}
            }
            // 2×2 四路 Bento 卡片矩阵：国外网站 / 国内网站 / 局域网 / 公司企业 VPN
            LazyVGrid(columns:[GridItem(.flexible(),spacing:12),GridItem(.flexible(),spacing:12)],spacing:12) {
                if let international {
                    bentoRouteCard(international, pad: pad, allowQuickSwitch: true)
                }
                if let domestic {
                    bentoRouteCard(domestic, pad: pad, allowQuickSwitch: false)
                }
                LANPreview(row:lan, pad: pad)
                CompanyPreview(pad: pad)
            }
            if core.mode=="rule" && !core.fallback.isEmpty {
                let row=RoutePreview(core.fallback.merging(["example":"fallback"]){_,new in new},core:core)
                HStack(spacing:10) {
                    Image(systemName:row.icon).font(.system(size:12,weight:.medium)).foregroundStyle(Ink.soft)
                    Text("其余流量").font(TypeScale.name.font)
                    Text(row.reason).font(TypeScale.note.font).foregroundStyle(Ink.soft).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength:6)
                    if row.isNode && !row.candidate.isEmpty {
                        let nodeEntry = core.index.entries[row.candidate] ?? [:]
                        RegionFlagView(region:nodeEntry.string("region"),name:row.detail,size:13,fallbackSymbol:row.symbol,fallbackColor:row.color)
                        Text(row.output+" · "+RegionFlag.cleanTitle(row.detail)).font(TypeScale.note.font).foregroundStyle(row.color).lineLimit(1).truncationMode(.middle)
                    } else {
                        Image(systemName:row.symbol).font(.system(size:11)).foregroundStyle(row.color==Ink.primary ? Ink.soft:row.color)
                        Text(row.output+" · "+row.detail).font(TypeScale.note.font).foregroundStyle(row.color).lineLimit(1).truncationMode(.middle)
                    }
                    LinkButton("查看规则"){nav.rulesSource="";nav.page = .rules}
                }.padding(.horizontal,14).padding(.vertical,9)
                    .background(Ink.page,in:RoundedRectangle(cornerRadius:10,style:.continuous))
                    .overlay(RoundedRectangle(cornerRadius:10,style:.continuous).strokeBorder(Ink.stroke,lineWidth:1))
            }
            if !core.lastError.isEmpty && core.effectivePhase == .error {Hint(core.lastError,true)}
            if core.phase == .connected && !core.networkActive {Hint(NetworkSetup.connectedHint,true)}
        }
    }

    @ViewBuilder private func bentoRouteCard(_ row:RoutePreview, pad:CGFloat, allowQuickSwitch:Bool)->some View {
        // 仅在真正命中 select 策略组时切换该组；直连模式不显示切换器；全局模式选具体节点时切换全局出口 core.selected，绝不误改无关策略组。
        let activeSelectGroup: Fields? = {
            guard allowQuickSwitch, core.mode != "direct", !row.group.isEmpty else { return nil }
            guard let g = core.groups.first(where: { $0.id == row.group }), g.string("kind") == "select" else { return nil }
            return g
        }()
        let useGlobalExitPicker = allowQuickSwitch && core.mode == "global" && activeSelectGroup == nil && (!core.groups.isEmpty || !core.nodes.isEmpty)
        let badgeFill: Color = row.example == "domestic" ? Ink.tealFill : Ink.blueFill
        let pillFill: Color = row.example == "domestic" ? Ink.tealFill : (row.isNode ? Ink.blueFill : Ink.slateFill)
        let selectedNode = core.index.entries[row.candidate] ?? [:]
        let selectedDisplay: String = {
            if let f = RegionFlag.flag(region: selectedNode.string("region"), name: row.detail) {
                return "\(f) \(RegionFlag.cleanTitle(row.detail))"
            }
            return row.detail
        }()
        VStack(alignment:.leading,spacing:10) {
            HStack(spacing:10) {
                Image(systemName:row.icon).font(.system(size:14,weight:.semibold))
                    .foregroundStyle(.white)
                    .frame(width:32,height:32)
                    .background(badgeFill,in:RoundedRectangle(cornerRadius:9,style:.continuous))
                VStack(alignment:.leading,spacing:2) {
                    Text(row.title).font(TypeScale.emphasis.font).lineLimit(1)
                    Text(row.host).font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength:4)
                if row.isNode && !row.candidate.isEmpty {
                    Pill(core.latency(row.candidate), core.latencyColor(row.candidate))
                } else {
                    Text(row.output).font(TypeScale.badge.font).foregroundStyle(.white)
                        .padding(.horizontal,9).padding(.vertical,3)
                        .background(pillFill,in:Capsule())
                }
            }
            Hairline().opacity(0.6)
            HStack(spacing:8) {
                if let g = activeSelectGroup {
                    let members = g.strings("members")
                    let allItems = QuickExitOptions.buildItems(ids: members, core: core)
                    let labelByID = Dictionary(uniqueKeysWithValues: allItems.map { ($0.id, $0.label) })
                    let currentChoice = core.groupValue(g)
                    let slice = QuickExitOptions.menuSlice(all: members, selected: currentChoice)
                    Menu {
                        Picker(g.label, selection: Binding(get: { currentChoice }, set: { core.choose($0, in: g.id) })) {
                            ForEach(slice.items, id: \.self) { id in
                                Text(labelByID[id] ?? exitOptionLabel(id)).tag(id)
                            }
                        }.pickerStyle(.inline).labelsHidden()
                        if slice.truncated || members.count > 20 {
                            Divider()
                            Button(slice.truncated ? "搜索或查看全部 \(members.count) 项…" : "按名称搜索成员…") {
                                exitSearchOpen = true
                            }
                        }
                    } label: { ChoiceLabel(selectedDisplay) }
                    .choiceStyle()
                    .accessibilityLabel(g.label).accessibilityValue(selectedDisplay)
                    .frame(maxWidth:.infinity)
                    .popover(isPresented: $exitSearchOpen, arrowEdge: .bottom) {
                        QuickExitSearchPopover(
                            title: g.label,
                            selectedID: currentChoice,
                            items: allItems,
                            onPick: { picked in
                                core.choose(picked, in: g.id)
                                exitSearchOpen = false
                            },
                            onOpenFull: {
                                exitSearchOpen = false
                                nav.inspectPolicy(group: g.id, node: row.candidate)
                            }
                        ).scaledInterface(core.zoom)
                    }
                } else if useGlobalExitPicker {
                    let allGroupIDs = core.groups.map(\.id)
                    let allNodeIDs = core.nodes.map(\.id)
                    let combined = allGroupIDs + allNodeIDs
                    let allItems = QuickExitOptions.buildItems(ids: combined, core: core)
                    let labelByID = Dictionary(uniqueKeysWithValues: allItems.map { ($0.id, $0.label) })
                    let groupSlice = QuickExitOptions.menuSlice(all: allGroupIDs, selected: core.selected, limit: 40)
                    let nodeSlice = QuickExitOptions.menuSlice(all: allNodeIDs, selected: core.selected, limit: QuickExitOptions.menuLimit)
                    let truncated = groupSlice.truncated || nodeSlice.truncated
                    Menu {
                        Picker(core.selectionLabel, selection: Binding(get: { core.selected }, set: { core.choose($0) })) {
                            ForEach(groupSlice.items, id: \.self) { gid in
                                Text(labelByID[gid] ?? core.name(gid)).tag(gid)
                            }
                            ForEach(nodeSlice.items, id: \.self) { nid in
                                Text(labelByID[nid] ?? exitOptionLabel(nid)).tag(nid)
                            }
                        }.pickerStyle(.inline).labelsHidden()
                        if truncated || combined.count > 20 {
                            Divider()
                            Button(truncated ? "搜索或查看全部 \(combined.count) 项…" : "按名称搜索出口…") {
                                exitSearchOpen = true
                            }
                        }
                    } label: { ChoiceLabel(selectedDisplay) }
                    .choiceStyle()
                    .accessibilityLabel(core.selectionLabel).accessibilityValue(selectedDisplay)
                    .frame(maxWidth:.infinity)
                    .popover(isPresented: $exitSearchOpen, arrowEdge: .bottom) {
                        QuickExitSearchPopover(
                            title: core.selectionLabel,
                            selectedID: core.selected,
                            items: allItems,
                            onPick: { picked in
                                core.choose(picked)
                                exitSearchOpen = false
                            },
                            onOpenFull: {
                                exitSearchOpen = false
                                nav.inspectPolicy(group: row.group, node: row.candidate)
                            }
                        ).scaledInterface(core.zoom)
                    }
                } else {
                    VStack(alignment:.leading,spacing:2) {
                        Text(row.output+" · "+row.detail).font(TypeScale.name.font).foregroundStyle(row.color).lineLimit(1).truncationMode(.middle)
                        Text(row.rule.isEmpty ? row.reason : row.reason+" · "+row.rule).font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1).truncationMode(.middle)
                    }.frame(maxWidth:.infinity,alignment:.leading)
                }
                action(row).fixedSize()
            }
        }
        .frame(maxWidth:.infinity,minHeight:compact ? 88 : 98,alignment:.topLeading)
        .cardSurface(fill:Ink.page,border:row.isNode ? Ink.blue.opacity(0.30) : Ink.stroke,cornerRadius:12,padding:pad,elevated:true)
        .contextMenu {
            if !row.destination.isEmpty {
                Button("查看 \(row.host) 的匹配规则"){nav.test(row.destination)}
                Button("筛选实际连接"){nav.connectionSearch=row.host;nav.page = .connections}
            }
            Button("查看分流规则"){nav.rulesSource="";nav.page = .rules}
        }
    }

    private func exitOptionLabel(_ id: String) -> String {
        let entry = core.index.entries[id] ?? [:]
        let rawName = core.name(id)
        if let f = RegionFlag.flag(region: entry.string("region"), name: rawName) {
            return "\(f) \(RegionFlag.cleanTitle(rawName))"
        }
        return rawName
    }

    @ViewBuilder func action(_ row:RoutePreview)->some View {
        if !row.group.isEmpty || row.isNode {
            LinkButton(row.group.isEmpty ? "节点":"策略"){
                nav.inspectPolicy(group:row.group,node:row.candidate)
            }
        } else if row.example=="international" && core.nodes.isEmpty && core.mode != "direct" {
            LinkButton(core.feeds.isEmpty ? "导入订阅":"管理订阅"){
                if core.feeds.isEmpty {nav.edit(.feed)} else {nav.page = .subscriptions}
            }
        } else {
            LinkButton("详情"){nav.test(row.destination)}
        }
    }
}

/// A scope describes configuration. Only the details present dry runs for
/// individual addresses, which may hit an explicit local rule or a VPN grant.
struct LANPreview:View {
    let row:Fields
    var pad:CGFloat = 14
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    @ViewState private var expanded=false
    var config:Fields {core.policy.object("lan")}
    var dns:Fields {row.object("localDNS")}
    var dnsSummary:String {
        if !config.bool("enabled") {return "不使用内网识别"}
        let count=config.rows("resolvers").count
        if count>0 {return "\(count) 条专用 DNS"}
        if !config.bool("useDNS") {return "手动指定范围"}
        let zones=Set(dns.strings("search")+dns.strings("domains")).count
        if zones>0 {return "已识别 \(zones) 个 DNS 域"}
        let countDNS=dns.strings("servers").count
        return countDNS>0 ? "已识别 \(countDNS) 个网卡 DNS":"未检测到网卡 DNS"
    }
    var body:some View {
        let blocked=config.string("target")=="REJECT"
        let covered=core.fallback.string("rule")=="MATCH" && core.fallback.string("source")=="local"
        let enabled=config.bool("enabled") && !covered
        let label=enabled ? (blocked ? "阻断":"本地直连"):(covered ? "本地覆盖":"已停用")
        let networks=config.strings("networks").count
        let domains=config.strings("domains").count
        VStack(alignment:.leading,spacing:10) {
            HStack(spacing:10) {
                Image(systemName:"desktopcomputer").font(.system(size:14,weight:.semibold)).foregroundStyle(.white)
                    .frame(width:32,height:32).background(Ink.slateFill,in:RoundedRectangle(cornerRadius:9,style:.continuous))
                VStack(alignment:.leading,spacing:2) {
                    Text("局域网 / 内网").font(TypeScale.emphasis.font).lineLimit(1)
                    Text("\(networks) 网段 · \(domains) 域名").font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1)
                }
                Spacer(minLength:4)
                Text(label).font(TypeScale.badge.font).foregroundStyle(.white)
                    .padding(.horizontal,9).padding(.vertical,3)
                    .background(enabled && blocked ? Ink.amber : Ink.slateFill,in:Capsule())
            }
            Hairline().opacity(0.6)
            HStack(spacing:8) {
                Text(dnsSummary).font(TypeScale.note.font).foregroundStyle(Ink.soft).lineLimit(1).truncationMode(.middle)
                Spacer(minLength:4)
                LinkButton("配置"){nav.edit(.lan)}
                LinkButton("详情"){expanded=true}
                    .popover(isPresented:$expanded,arrowEdge:.trailing) {
                        LANDetails(row:row,close:{expanded=false}).scaledInterface(core.zoom)
                            .environmentObject(core).environmentObject(nav)
                    }
            }
        }
        .frame(maxWidth:.infinity,minHeight:pad < 12 ? 88 : 98,alignment:.topLeading)
        .cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:pad,elevated:true)
    }
}

@MainActor struct CompanyScope {
    let title,detail,status,condition:String
    let active:Bool
    init(_ core:Core) {
        let connected=core.phase == .connected
        let manual=core.manualScopeCount
        let granted=connected ? core.state.number("activeGrants"):0
        active=connected && (manual+granted)>0
        title=manual>0 ? "手动配置 \(manual) 条":"公司域名与网段"
        if core.activeProfile.string("type")=="wireguard" {
            detail=connected ? "本次允许网段 \(granted) 条":"按配置的允许网段识别"
        } else {
            detail=connected ? "本次网关授权 \(granted) 条":"连接时获取网关授权"
        }
        if active {
            status="企业 VPN 已连接";condition="仅范围内走 VPN"
        } else if connected {
            status="暂无生效范围";condition="请检查网关授权或配置"
        } else {
            status=core.current.isEmpty ? "未配置 VPN":"VPN "+core.phaseLabel
            condition="公司规则暂未生效"
        }
    }
}

struct CompanyPreview:View {
    var pad:CGFloat = 14
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    var body:some View {
        let scope=CompanyScope(core)
        let connected = core.phase == .connected
        let vpnIP = core.vpn.string("address")
        let totalScope = core.manualScopeCount + (connected ? core.state.number("activeGrants") : 0)
        VStack(alignment:.leading,spacing:10) {
            HStack(spacing:10) {
                Image(systemName:connected ? "lock.shield.fill":"building.2").font(.system(size:14,weight:.semibold))
                    .foregroundStyle(.white)
                    .frame(width:32,height:32)
                    .background(connected ? Ink.indigoFill : Ink.indigoFill.opacity(0.78),in:RoundedRectangle(cornerRadius:9,style:.continuous))
                VStack(alignment:.leading,spacing:2) {
                    Text("公司网络").font(TypeScale.emphasis.font).lineLimit(1)
                    Text(core.activeProfile.label.isEmpty ? "企业 VPN" : core.activeProfile.label + (connected ? " · 已连接" : ""))
                        .font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength:4)
                if connected {
                    Text("已连接").font(TypeScale.badge.font).foregroundStyle(.white)
                        .padding(.horizontal,9).padding(.vertical,3)
                        .background(Ink.indigoFill,in:Capsule())
                } else {
                    Pill(scope.status, core.effectivePhase == .error ? Ink.amber : Ink.soft)
                }
            }
            Hairline().opacity(0.6)
            HStack(spacing:8) {
                Button {nav.edit(.company)} label:{
                    if connected && !vpnIP.isEmpty {
                        Text("虚拟 IP \(vpnIP) · \(totalScope) 条授权范围")
                            .font(TypeScale.note.font).foregroundStyle(Ink.primary).lineLimit(1).truncationMode(.middle)
                    } else {
                        VStack(alignment:.leading,spacing:1) {
                            Text(scope.title).font(TypeScale.note.font).foregroundStyle(Ink.indigo).lineLimit(1)
                            Text(scope.detail).font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1).truncationMode(.middle)
                        }
                    }
                }.buttonStyle(.plain).help("编辑公司网络范围。VPN 未连接时，目标按当前的局域网配置与分流规则处理。")
                    .frame(maxWidth:.infinity,alignment:.leading)
                VPNAction().fixedSize()
            }
        }
        .frame(maxWidth:.infinity,minHeight:pad < 12 ? 88 : 98,alignment:.topLeading)
        .cardSurface(
            fill: connected ? Ink.indigo.opacity(0.05) : Ink.page,
            border: connected ? Ink.indigo.opacity(0.60) : Ink.stroke,
            cornerRadius:12,
            padding:pad,
            lineWidth: connected ? 1.3 : 1,
            elevated: true
        )
        .contextMenu {
            Button("管理企业 VPN"){nav.page = .vpn}
            Button("编辑公司网络范围…"){nav.edit(.company)}
            Button("查看网关授权"){nav.rulesSource="gateway";nav.page = .rules}
            if core.phase == .connected {Button("重新认证…"){nav.signIn(core.activeProfile,"reconnect")}}
        }
    }
}

struct LANDetails:View {
    let row:Fields
    let close:()->Void
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    var config:Fields {core.policy.object("lan")}
    var dns:Fields {row.object("localDNS")}
    var body:some View {
        VStack(alignment:.leading,spacing:12) {
            HStack {
                GroupTitle("局域网识别")
                Spacer()
                LinkButton("编辑配置…"){close();nav.edit(.lan)}
            }
            if config.bool("enabled") {
                if config.bool("useDNS") {
                    setting("网卡 DNS",dns.strings("servers"),empty:"未检测到物理网卡的 DNS")
                    setting("搜索域",dns.strings("search")+dns.strings("domains"),empty:"未配置")
                }
                if !config.rows("resolvers").isEmpty {
                    setting("专用 DNS",config.rows("resolvers").map{$0.string("domain")+" → "+$0.strings("servers").joined(separator:", ")})
                }
                let names=config.strings("domains")+(config.bool("shortNames") ? ["短主机名"]:[])
                setting("内网域名",names)
                setting("IP 或网段",config.strings("networks"))
                if !config.strings("bypass").isEmpty {
                    setting("真实解析",config.strings("bypass"))
                }
                if !row.object("destination").isEmpty {
                    Hairline()
                    GroupTitle("匹配示例","仅预览，不发起 DNS 查询")
                    if !row.object("byName").isEmpty {example("内网域名",RoutePreview(row.object("byName"),core:core))}
                    example(row.object("destination").string("host").isEmpty ? "IP 地址":"内网域名",RoutePreview(row,core:core))
                }
            } else {
                Hint("局域网规则已停用。当前网络的 DNS 和搜索域不参与内网识别。")
            }
        }.padding(18).frame(width:396).fixedSize(horizontal:false,vertical:true)
            .font(TypeScale.body.font).foregroundStyle(Ink.primary)
    }
    func setting(_ title:String,_ values:[String],empty:String="未配置")->some View {
        let content=values.joined(separator:"、")
        return HStack(alignment:.firstTextBaseline,spacing:12) {
            Text(title).font(TypeScale.note.font).foregroundStyle(Ink.soft).frame(width:68,alignment:.leading)
            Text(content.isEmpty ? empty:content).lineLimit(3).textSelection(.enabled).help(content)
        }
    }
    func example(_ title:String,_ item:RoutePreview)->some View {
        HStack(spacing:10) {
            NameDetail(title,item.host).frame(maxWidth:.infinity,alignment:.leading)
            NameDetail(item.output,item.rule.isEmpty ? item.reason:item.rule,item.color).frame(width:138,alignment:.leading)
            LinkButton("详情"){close();nav.test(item.destination)}.accessibilityLabel("查看\(title)示例的匹配规则")
        }
    }
}
private struct QuickExitSearchPopover: View {
    let title: String
    let selectedID: String
    let items: [QuickExitItem]
    let onPick: (String) -> Void
    let onOpenFull: () -> Void
    @ViewState private var query = ""

    private var filtered: [QuickExitItem] {
        QuickExitOptions.filter(items: items, query: query)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                GroupTitle(title, "共 \(items.count) 项")
                Spacer()
                LinkButton("打开策略页", arrow: true) { onOpenFull() }
            }
            FinderField("搜索节点、地区或策略组", $query)
            if filtered.isEmpty {
                VStack(spacing: 8) {
                    Text("没有匹配的出口，请调整关键词。")
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    if !query.clean.isEmpty {
                        LinkButton("清空搜索") { query = "" }
                    }
                }
                .frame(maxWidth: .infinity, minHeight: 80)
            } else {
                ScrollView {
                    LazyVStack(spacing: 2) {
                        ForEach(filtered) { item in
                            let chosen = item.id == selectedID
                            Button { onPick(item.id) } label: {
                                HStack(spacing: 8) {
                                    Image(systemName: chosen ? "checkmark.circle.fill" : "circle")
                                        .font(.system(size: 12))
                                        .foregroundStyle(chosen ? Ink.blue : Ink.soft.opacity(0.45))
                                    Text(item.label).font(TypeScale.name.font).foregroundStyle(Ink.primary)
                                        .lineLimit(1).truncationMode(.middle)
                                    Spacer(minLength: 6)
                                    Text(item.detail).font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                                        .lineLimit(1)
                                }
                                .padding(.horizontal, 8).padding(.vertical, 6)
                                .background(chosen ? Ink.blue.opacity(0.10) : .clear, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                                .contentShape(Rectangle())
                            }.buttonStyle(.plain)
                            .accessibilityLabel(item.label)
                            .accessibilityValue(chosen ? "当前已选，\(item.detail)" : item.detail)
                        }
                    }
                }.frame(height: min(320, max(120, CGFloat(filtered.count) * 32)))
            }
        }
        .padding(14).frame(width: 340)
        .font(TypeScale.body.font).foregroundStyle(Ink.primary)
    }
}

private extension Dictionary where Key==String, Value==Any {
    var exampleKey:String {string("example")}
}
