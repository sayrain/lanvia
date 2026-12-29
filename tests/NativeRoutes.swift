import AppKit
import Darwin

// QA-only startup, no application delegate, status item, preferences, network
// service, system proxy or external traffic. The signed child uses a fresh HOME.
extension NativeChecks {
    static func offlineRoutes(authentication:Bool=false) {
        DispatchQueue.global().asyncAfter(deadline:.now()+50) {
            FileHandle.standardError.write(Data("Offline route test timed out\n".utf8))
            exit(1)
        }
        Task { @MainActor in
            let c=Core()
            var status:Int32=1
            do {
                try check(Brand.bundleID.range(of:#"^local\.lanvia\.qa\.u[0-9a-f]{32}$"#,options:.regularExpression) != nil,
                          "unexpected QA identity")
                c.launch()
                try await wait("offline core"){c.ready}
                if authentication { try await checkVerification(c) }
                else {
                    try verifyPhysicalDNS()
                    try await checkRouting(c)
                    try await checkReviews(c)
                    try checkRefreshNotices(c)
                    try await checkStaleProxyCleanAndSettingsEntry(c)
                    try await checkGuardJournalAndTunnelSetup(c)
                    try await checkWiFiPause(c)
                    try await checkUpgradeAndWiFiGuards(c)
                }
                try check(!c.tun && c.proxy.isEmpty && !c.systemProxy && !c.state.bool("persistent"),"fixture left isolation")
                status=0
            } catch {
                print("Offline route failure",error)
            }
            // No app delegate retains the core in this fixture. Keep it
            // alive until the subprocess termination callback is delivered.
            c.stop { [c] in
                guard !c.ready else {exit(1)}
                if status==0 {
                    print(authentication ? "Offline verification passed":"Offline · NSMenu, rule conflicts, nested group exits, MATCH, LAN, company, modes and service guidance passed")
                }
                exit(status)
            }
        }
    }

    private static func checkRefreshNotices(_ c: Core) throws {
        defer { c.clearMessages() }
        let menu = StatusMenu(core: c, navigation: Navigation())
        for (success, failed, skipped) in [(1, 1, 1), (0, 2, 0), (2, 0, 0)] {
            c.clearMessages()
            var response: Fields = ["event":"response", "op":"refreshAll",
                                    "data":["success":success, "failed":failed, "skipped":skipped]]
            if failed > 0 { response["error"] = "fetch_failed" }
            c.qaReceive(response)
            let counts = "成功 \(success)，失败 \(failed)，跳过 \(skipped)"
            try check(c.issue.isEmpty && c.notice.contains(counts) &&
                      c.noticeTone == (failed > 0 ? .warning : .success), "incorrect batch feedback: \(counts)")
            menu.menuNeedsUpdate(menu.menu)
            try check(menu.menu.item(withTitle:c.notice) != nil, "classic menu lost batch result")
        }
        c.clearMessages()
        c.qaReceive(["event":"response","op":"refreshAll","error":"busy"])
        try check(c.issue == Message.text("busy") && c.notice.isEmpty, "non-batch error suppressed")
        c.qaReceive(["event":"response","op":"refresh","error":"fetch_failed"])
        try check(c.issue == Message.text("fetch_failed"), "single subscription guidance changed")
    }

    private static func checkRouting(_ c:Core) async throws {
        let config="""
        proxies:
          - {name: Tokyo, type: socks5, server: 127.0.0.1, port: 4101}
          - {name: Osaka, type: http, server: 127.0.0.1, port: 4102}
        proxy-groups:
          - {name: 节点选择, type: select, proxies: [Tokyo, Osaka]}
          - {name: 全球直连, type: select, proxies: [DIRECT, 节点选择]}
          - {name: 漏网之鱼, type: select, proxies: [节点选择, DIRECT]}
        rules:
          - DOMAIN-SUFFIX,google.com,节点选择
          - DOMAIN-SUFFIX,baidu.com,全球直连
          - DOMAIN,www.google.com,节点选择
          - DOMAIN,dl.google.com,漏网之鱼
          - DOMAIN,dl.google.com,漏网之鱼
          - MATCH,漏网之鱼
        """
        let preview=try await reply(c,"previewFile",["name":"离线示例","text":config]).object("data")
        _=try await reply(c,"applyPreview",["id":preview.string("token")])
        try await wait("groups"){c.groups.count==3 && c.nodes.count==2}
        let pick=c.groups[0].id, final=c.groups[2].id, first=c.nodes[0].id, second=c.nodes[1].id
        let nav=Navigation(), menu=StatusMenu(core:c,navigation:nav)
        func select(_ group:String,_ name:String,_ checked:String) throws {
            menu.menuNeedsUpdate(menu.menu)
            let items=menu.menu.items
            try check(!items.contains{$0.title.hasPrefix("默认出口")},"unexpected default override")
            let overflowItems = items.first(where:{$0.title.hasPrefix("更多策略组")})?.submenu?.items ?? []
            let allGroupItems = items + overflowItems
            guard let list=allGroupItems.first(where:{$0.title.hasPrefix(group+"　")})?.submenu,
                  let next=list.items.first(where:{RegionFlag.cleanTitle($0.title)==name}),
                  let previous=list.items.first(where:{RegionFlag.cleanTitle($0.title)==checked}) else {throw Failure.check("menu "+group)}
            try check(previous.state == .on && next.state == .off,"stale menu choice")
            list.performActionForItem(at:list.index(of:next))
        }
        func inspect(_ host:String) async throws -> Fields {
            try await reply(c,"match",["destination":["host":host,"port":443,"network":"tcp"]]).object("data")
        }
        func conflicts() async throws -> Fields {
            try await reply(c,"rulePage",["query":["level":"warning","limit":80]]).object("data")
        }
        let equal=try await conflicts()
        try check(equal.number("conflicts")==0 && equal.rows("rows").isEmpty,"same exit should stay neutral")
        try check(c.fallback.strings("path")==[final,pick,first] && !c.usesSelection,"nested initial path")
        try select("漏网之鱼","直连","节点选择")
        try await wait("direct MATCH"){c.choice=="DIRECT"}
        try select("节点选择","Osaka","Tokyo")
        try await wait("independent member"){c.groupPath(pick)==[pick,second]}
        let google=try await inspect("www.google.com"), remaining=try await inspect("other.test")
        try check(google.strings("path")==[pick,second] && remaining.strings("path")==[final,"DIRECT"],"menu vs matcher")
        let changed=try await conflicts()
        guard let row=changed.rows("rows").first else {throw Failure.check("no conflict after switching group")}
        let hit=row.object("hit"), checkMatch=try await inspect(hit.string("host"))
        try check(changed.number("conflicts")==1 && changed.number("count")==1 && row.bool("conflict") && row.number("order")==6,"one distinct difference")
        try check(hit.number("order")==checkMatch.number("order") && hit.number("order")==3 &&
                  hit.string("rule")==checkMatch.string("rule") && hit.strings("path")==[pick,second] &&
                  hit.strings("requested")==[final,"DIRECT"] && Format.example(row).string("host")=="dl.google.com","review, rule test and menu must agree")
        nav.showRuleConnections(hit.number("order"),hit:hit)
        try check(nav.page == .connections && nav.query.string("search")=="#3" && nav.query.string("rule")==hit.string("rule") &&
                  nav.query.string("source")==hit.string("source"),"drill-down must match the same condition")
        nav.connectionSearch=""
        try check(nav.defaultQuery["rule"]==nil && nav.defaultQuery["source"]==nil,"editing search must release the condition")
        nav.page = .overview
        let examples=c.state.rows("projections")
        try check(RoutePreview(examples[0],core:c).detail=="Osaka" && RoutePreview(examples[1],core:c).output=="直连","overview vs groups")
        try check(remaining.number("order")==c.fallback.number("order") && c.choice=="DIRECT","catch-all")
        let rules=try await reply(c,"rulePage",["query":["limit":50]]).object("data").rows("rows")
        try check(rules.first{$0.string("kind")=="MATCH"}?.string("target")==final,"wrong displayed MATCH target")
        _=try await reply(c,"company",["domains":["corp.test"]])
        let away=try await inspect("git.corp.test")
        try check(!CompanyScope(c).active && away.string("target")==final,"offline company must use ordinary rules")
        _=try await reply(c,"localDNS",["localDNS":["search":["corp.test"]]])
        let inside=try await inspect("git.corp.test")
        try check(inside.string("rule")=="LAN" && inside.string("target")=="DIRECT","LAN scope")
        _=try await reply(c,"mode",["mode":"global"])
        _=try await reply(c,"choose",["selected":first])
        try await wait("global mode"){c.usesSelection && c.choice==first}
        _=try await reply(c,"mode",["mode":"rule"])
        try await wait("saved choices"){!c.usesSelection && c.choice=="DIRECT" && c.groupPath(pick)==[pick,second]}
        try select("漏网之鱼","节点选择","直连")
        try await wait("nested selection"){c.choice==second && c.fallback.strings("path")==[final,pick,second]}
        let restored=try await conflicts()
        try check(restored.number("conflicts")==0 && restored.rows("rows").isEmpty,"same nested choice after restore")
        try check(NetworkSetup.tunnelBlocker(.connected,jobs:false)==nil &&
                  NetworkSetup.tunnelBlocker(.otp,jobs:false)?.contains("认证")==true &&
                  NetworkSetup.tunnelBlocker(.connecting,jobs:false)?.contains("认证")==true &&
                  NetworkSetup.tunnelBlocker(.off,jobs:true)==nil &&
                  NetworkSetup.tunnelBlocker(.off,jobs:false)==nil,"TUN preconditions")
        try check(menu.menu.item(withTitle:"TUN 接管")?.toolTip==c.tunnelHelp,"TUN menu guidance")
        try check(NetworkSetup.repairable("tun_identity") && NetworkSetup.repairable("tun_outdated") && !NetworkSetup.repairable("tun_other_tunnel") && !NetworkSetup.repairable("tun_dns_scope"),"service repair guidance")
        try check(NetworkSetup.summary("absent").contains("管理员授权") && NetworkSetup.summary("missing").contains("应用程序"),"service status guidance")
        // A local numeric exception must not change the subscription's MATCH
        // choice or cause unrelated hostnames to resolve for this rule.
        try select("漏网之鱼","直连","节点选择")
        try await wait("direct numeric fallback"){c.choice=="DIRECT"}
        let before=try await inspect("1.1.1.1")
        try check(before.strings("path")==[final,"DIRECT"],"literal IP default")
        let ipRule:Fields=["kind":"IP-CIDR","value":"1.1.1.1/32","target":pick,"noResolve":true]
        let ipGen = c.state.number("generation")
        _=try await reply(c,"editRule",["name":"save","generation":ipGen,"position":1,"rules":[ipRule]])
        try await wait("ipRule generation advanced"){c.state.number("generation") != ipGen}
        let after=try await inspect("1.1.1.1"), other=try await inspect("1.1.1.2"), unrelated=try await inspect("other.test")
        try check(after.strings("path")==[pick,second] && other.strings("path")==[final,"DIRECT"] &&
                  unrelated.strings("path")==[final,"DIRECT"] && !unrelated.bool("needsIP") && c.choice=="DIRECT",
                  "numeric exception must be local and leave MATCH alone")

        // 回归验证 1：PROCESS-PATH 严格匹配完整路径，不同目录同名进程不得误匹配；
        // 且仅传 processPath 时能派生 process 命中高优先级 PROCESS-NAME（P2-02 回归验证）。
        let nameRule:Fields=["kind":"PROCESS-NAME","value":"curl-tool","target":"REJECT"]
        let pathRule:Fields=["kind":"PROCESS-PATH","value":"/Applications/Xcode.app/Contents/MacOS/xcodebuild","target":pick]
        let curlPathRule:Fields=["kind":"PROCESS-PATH","value":"/usr/local/bin/curl-tool","target":pick]
        for rule in [curlPathRule, pathRule, nameRule] {
            let gen = c.state.number("generation")
            _=try await reply(c,"editRule",["name":"save","generation":gen,"position":1,"rules":[rule]])
            try await wait("rule generation advanced"){c.state.number("generation") != gen}
        }
        let sameNameOnly=try await reply(c,"match",["destination":["host":"other.test","port":443,"network":"tcp","process":"xcodebuild"]]).object("data")
        let otherDir=try await reply(c,"match",["destination":["host":"other.test","port":443,"network":"tcp","process":"xcodebuild","processPath":"/tmp/xcodebuild"]]).object("data")
        let exactPath=try await reply(c,"match",["destination":["host":"other.test","port":443,"network":"tcp","process":"xcodebuild","processPath":"/Applications/Xcode.app/Contents/MacOS/xcodebuild"]]).object("data")
        let onlyPathHitsName=try await reply(c,"match",["destination":["host":"other.test","port":443,"network":"tcp","processPath":"/usr/local/bin/curl-tool"]]).object("data")
        try check(sameNameOnly.strings("path") != [pick,second] && otherDir.strings("path") != [pick,second] && exactPath.strings("path")==[pick,second],
                  "PROCESS-PATH must match exact executable path only")
        try check(onlyPathHitsName.string("target")=="REJECT","processPath-only match must honor higher-priority PROCESS-NAME")
        try check(Format.example(pathRule).string("processPath")=="/Applications/Xcode.app/Contents/MacOS/xcodebuild","Format.example missed processPath")

        // 回归验证 2：Vault.removeAll 彻底清除同配置下所有历史账号凭据。
        let profileA:Fields=["id":"p-audit","type":"easyconnect","gateway":"https://a.example.test:443","username":"alice"]
        let accAlice=Vault.account(profileA,username:"alice")
        let accBob=Vault.account(profileA,username:"bob")
        try Vault.save(Data("p1".utf8),account:accAlice)
        try Vault.save(Data("p2".utf8),account:accBob)
        try Vault.removeAll(profileID:"p-audit")
        try check((try Vault.get(accAlice)) == nil && (try Vault.get(accBob)) == nil,"Vault.removeAll left stale credentials")

        // 回归验证 3（TEST-03）：使用纯内存 ClipboardWriter 测试 copyShellProxy 全路径，绝不触碰 NSPasteboard.general。
        final class MemoryClipboard: ClipboardWriter {
            var writes: [String] = []
            var allowWrite = true
            func write(_ text: String) -> Bool {
                guard allowWrite else { return false }
                writes.append(text)
                return true
            }
        }
        let board = MemoryClipboard()
        let terminalMenu = StatusMenu(core:c,navigation:Navigation())
        func verifyCopyItem(enabled:Bool) throws {
            terminalMenu.menuNeedsUpdate(terminalMenu.menu)
            let item = terminalMenu.menu.items.first { $0.title.hasPrefix("复制终端代理命令") }
            try check(item?.isEnabled == enabled && (enabled || item?.title.contains("请先开启系统代理") == true),
                      "terminal proxy menu must reflect available port and explain disabled copy")
        }
        // (a) 自动端口且未开启监听：禁止写入剪贴板，不编造 7890。
        try verifyCopyItem(enabled:false)
        c.copyShellProxy(using: board)
        try check(board.writes.isEmpty && c.notice.contains("自动分配端口"),
                  "auto inactive port must not touch clipboard or fabricate 7890")
        // (b) 固定端口未开启监听：写入对应固定端口。
        _=try await reply(c,"preference",["name":"port","value":8899])
        try await wait("fixed port preference"){c.preferences.number("port")==8899}
        try verifyCopyItem(enabled:true)
        c.copyShellProxy(using: board)
        try check(board.writes.count == 1 && board.writes.last?.contains("127.0.0.1:8899") == true,
                  "fixed port copy must write configured port")
        // (c) 开启本地回环监听：复制的命令与实际监听端口 c.proxy 严格一致。
        _=try await reply(c,"preference",["name":"port","value":0])
        try await wait("restore auto port before listen"){c.preferences.number("port")==0}
        _=try await reply(c,"proxy",["on":true])
        try await wait("live proxy listener"){!c.proxy.isEmpty}
        let liveEndpoint = c.proxy
        try verifyCopyItem(enabled:true)
        c.copyShellProxy(using: board)
        try check(board.writes.count == 2 && board.writes.last == "export https_proxy=http://\(liveEndpoint) http_proxy=http://\(liveEndpoint) all_proxy=socks5://\(liveEndpoint)",
                  "active listener copy must match actual proxy endpoint \(liveEndpoint)")
        // (d) 剪贴板写入失败错误状态：不误报成功，写入明确 issue 提示。
        board.allowWrite = false
        c.issue = ""
        c.copyShellProxy(using: board)
        try check(board.writes.count == 2 && c.issue.contains("剪贴板"),
                  "clipboard write failure must surface error")
        board.allowWrite = true
        // (e) 切换监听端口变化后再次复制：命令同步更新为新端口，最后关闭监听恢复隔离环境。
        _=try await reply(c,"proxy",["on":false])
        try await wait("stop listener 1"){c.proxy.isEmpty}
        try verifyCopyItem(enabled:false)
        _=try await reply(c,"preference",["name":"port","value":18899])
        try await wait("new fixed port"){c.preferences.number("port")==18899}
        _=try await reply(c,"proxy",["on":true])
        try await wait("live proxy listener 2"){c.proxy == "127.0.0.1:18899"}
        c.copyShellProxy(using: board)
        try check(board.writes.last?.contains("127.0.0.1:18899") == true,
                  "changed listener port must be reflected in copied command")
        _=try await reply(c,"proxy",["on":false])
        try await wait("stop listener 2"){c.proxy.isEmpty}
        _=try await reply(c,"preference",["name":"port","value":0])
        try await wait("restore auto port final"){c.preferences.number("port")==0}

        // 回归验证 4（P3-01 / P3-02）：总览快捷出口大列表（120+ 节点、双订阅同名消歧、搜索、真实切换生效与订阅停用）。
        let sixty = (1...60).map { "node-\($0)" }
        let fullSlice = QuickExitOptions.menuSlice(all: sixty, selected: "node-55")
        try check(!fullSlice.truncated && fullSlice.items.count == 60 && fullSlice.items.contains("node-55"),
                  "60-item exit list must not be truncated")
        let hundred = (1...120).map { "node-\($0)" }
        let largeSlice = QuickExitOptions.menuSlice(all: hundred, selected: "node-115")
        try check(largeSlice.truncated && largeSlice.items.contains("node-115"),
                  "current selected exit beyond menuLimit must remain visible in quick menu")

        // 构造含 120 节点的双订阅真实配置（含同名节点 SharedEdge 与嵌套策略组），检验全链路原生状态与内核 match 一致性。
        var bulkProxies = ["  - {name: SharedEdge, type: http, server: 127.0.0.1, port: 4200}"]
        var bulkNames = ["SharedEdge"]
        for i in 1...119 {
            let name = String(format: "JP-Edge-%03d-LongNameForTruncationCheck", i)
            bulkProxies.append("  - {name: \(name), type: http, server: 127.0.0.1, port: \(4200 + i)}")
            bulkNames.append(name)
        }
        let bulkYAML = """
        proxies:
        \(bulkProxies.joined(separator: "\n"))
        proxy-groups:
          - {name: 嵌套出口, type: select, proxies: [主节点池, DIRECT]}
          - {name: 主节点池, type: select, proxies: [\(bulkNames.joined(separator: ", "))]}
        rules:
          - DOMAIN,bulk.example.test,嵌套出口
          - MATCH,主节点池
        """
        let bulkPreview = try await reply(c, "previewFile", ["name": "大列表订阅A", "text": bulkYAML]).object("data")
        _ = try await reply(c, "applyPreview", ["id": bulkPreview.string("token"), "exclusive": true])
        let dupYAML = """
        proxies:
          - {name: SharedEdge, type: http, server: 127.0.0.1, port: 4501}
        proxy-groups:
          - {name: 备用组, type: select, proxies: [SharedEdge]}
        """
        let dupPreview = try await reply(c, "previewFile", ["name": "同名订阅B", "text": dupYAML]).object("data")
        _ = try await reply(c, "applyPreview", ["id": dupPreview.string("token"), "exclusive": false])
        try await wait("bulk 120+ nodes loaded") { c.nodes.count >= 121 && c.feeds.count >= 3 }
        guard let poolGroup = c.groups.first(where: { $0.string("name") == "主节点池" }),
              let nestedGroup = c.groups.first(where: { $0.string("name") == "嵌套出口" }),
              let node115 = c.nodes.first(where: { $0.string("name") == "JP-Edge-115-LongNameForTruncationCheck" }) else {
            throw Failure.check("missing bulk pool group or 115th node")
        }
        let poolMembers = poolGroup.strings("members")
        try check(poolMembers.count == 120, "expected 120 members in poolGroup, got \(poolMembers.count)")
        // (a) 真实同名节点消歧：来自不同订阅的两个 SharedEdge 经 QuickExitOptions.buildItems 后必须带不同订阅名标签。
        let sharedIDs = c.nodes.filter { $0.string("name") == "SharedEdge" }.map(\.id)
        try check(sharedIDs.count == 2, "expected two SharedEdge nodes across feeds")
        let disambiguated = QuickExitOptions.buildItems(ids: sharedIDs, core: c)
        try check(disambiguated.count == 2 && disambiguated[0].label != disambiguated[1].label &&
                  disambiguated.contains(where: { $0.label.contains("大列表订阅A") }) &&
                  disambiguated.contains(where: { $0.label.contains("同名订阅B") }),
                  "duplicate node names across feeds must be disambiguated with feed label")
        // (b) 120 项搜索过滤（按名称、按订阅名、无结果与清空搜索）。
        let poolItems = QuickExitOptions.buildItems(ids: poolMembers, core: c)
        let hit115 = QuickExitOptions.filter(items: poolItems, query: "JP-Edge-115")
        try check(hit115.count == 1 && hit115[0].id == node115.id, "search must locate 115th node")
        try check(QuickExitOptions.filter(items: poolItems, query: "definitely-not-exist-xyz").isEmpty, "empty search result expected")
        try check(QuickExitOptions.filter(items: poolItems, query: "   ").count == 120, "clearing search must restore full 120 items")
        // (c) 真实通过 Core.choose 切换到第 115 项（超出 80 菜单阈值），验证内核 match 路径切换生效且 menuSlice 始终保留当前选中项。
        c.choose(node115.id, in: poolGroup.id)
        try await wait("115th node selected in poolGroup") { c.groupValue(poolGroup) == node115.id }
        let nestedMatch = try await inspect("bulk.example.test")
        try check(nestedMatch.strings("path") == [nestedGroup.id, poolGroup.id, node115.id],
                  "nested group match must route through selected 115th node")
        let postSlice = QuickExitOptions.menuSlice(all: poolMembers, selected: c.groupValue(poolGroup))
        try check(postSlice.truncated && postSlice.items.first == node115.id,
                  "selected 115th node must be pinned visible inside truncated quick menu")
        // (d) 全局模式选择第 115 项与直连模式保护（绝不误改策略组选择）。
        _ = try await reply(c, "mode", ["mode": "global"])
        _ = try await reply(c, "choose", ["selected": node115.id])
        try await wait("global mode 115th node") { c.mode == "global" && c.choice == node115.id }
        let globalItems = QuickExitOptions.buildItems(ids: c.groups.map(\.id) + c.nodes.map(\.id), core: c)
        let globalSlice = QuickExitOptions.menuSlice(all: globalItems.map(\.id), selected: c.selected)
        try check(globalSlice.items.contains(node115.id), "global quick menu must keep selected 115th node")
        _ = try await reply(c, "mode", ["mode": "direct"])
        try await wait("direct mode") { c.mode == "direct" }
        try check(c.groupValue(poolGroup) == node115.id, "switching to direct mode must not mutate poolGroup")
        _ = try await reply(c, "mode", ["mode": "rule"])
        try await wait("back to rule mode") { c.mode == "rule" }
        // (e) 停用大列表订阅后，该节点安全消失，不导致异常或卡死。
        if let bulkFeed = c.feeds.first(where: { $0.string("name") == "大列表订阅A" }) {
            _ = try await reply(c, "enableFeed", ["id": bulkFeed.id, "enabled": false])
            try await wait("bulk feed disabled") { !c.nodes.contains(where: { $0.id == node115.id }) }
        }
        if let dupFeed = c.feeds.first(where: { $0.string("name") == "同名订阅B" }) {
            _ = try await reply(c, "enableFeed", ["id": dupFeed.id, "enabled": false])
            try await wait("dup feed disabled") { !c.nodes.contains(where: { $0.string("name") == "SharedEdge" }) }
        }

        // 回归验证 FIX-02 & DESIGN-03：
        // 1. 业务提示清除与识别通过 IssueKind，不再依赖脆弱的中文前缀（如 hasPrefix("发现") 绝不误清普通提示）；
        // 2. applyServiceProxyRestoreResult 严格区分恢复成功、无记录已清理、无记录但存在残留、外部已修改与无法确认。
        c.issue = "发现配置文件包含额外注释"
        try check(c.issueKind == .none, "ordinary issue must keep issueKind == .none")
        c.clearIssue(of: .proxyRecovery)
        try check(c.issue == "发现配置文件包含额外注释",
                  "DESIGN-03 regression: clearing proxyRecovery must not drop unrelated message starting with 发现")
        // 自定义恢复文案也能按语义类别准确清除（证明不再硬编码耦合中文文案）。
        c.setIssue("自定义测试代理恢复提醒", kind: .proxyRecovery)
        try check(c.issueKind == .proxyRecovery, "setIssue must record .proxyRecovery kind")
        c.clearIssue(of: .proxyRecovery)
        try check(c.issue.isEmpty && c.issueKind == .none, "clearIssue(.proxyRecovery) must clear regardless of Chinese wording")

        // 恢复结果 1：真实恢复成功 -> 必须自动清除原有的系统代理恢复错误警告，并如实反馈已恢复。
        c.clearMessages()
        c.setIssue(Core.proxyRecoveryText(serviceRecovery: true, hasJournal: false, liveProxy: "127.0.0.1:7890"), kind: .proxyRecovery)
        try check(!c.issue.isEmpty && c.issueKind == .proxyRecovery, "expected active proxyRecovery issue before restore")
        c.applyServiceProxyRestoreResult(["outcome": "restored"], wasRecovering: true)
        try check(c.issue.isEmpty && c.issueKind == .none && c.notice.contains("已恢复 Lanvia 接管前的系统代理设置"),
                  "M05 regression: restored outcome must clear stale proxyRecovery warning and confirm restoration: issue=\(c.issue) notice=\(c.notice)")

        // 恢复结果 2：无记录且确认已清理（待恢复态 -> 清除旧警告并给中性提示，绝不说“已恢复接管前”；幂等重复 -> 静默无报错）。
        c.clearMessages()
        c.setIssue(Core.proxyRecoveryText(serviceRecovery: true, hasJournal: false, liveProxy: ""), kind: .proxyRecovery)
        c.applyServiceProxyRestoreResult(["outcome": "clean"], wasRecovering: true)
        try check(c.issue.isEmpty && c.issueKind == .none && c.notice.contains("无待恢复记录") && !c.notice.contains("已恢复 Lanvia 接管前"),
                  "clean without record must clear stale warning and use neutral wording: issue=\(c.issue) notice=\(c.notice)")
        c.clearMessages()
        c.applyServiceProxyRestoreResult(["outcome": "clean"], wasRecovering: false)
        try check(c.issue.isEmpty && c.notice.isEmpty,
                  "idempotent repeat restore with no pending recovery must stay quiet")

        // 恢复结果 3：无记录但模拟系统代理仍指向本机端口 -> 绝不提示恢复成功，设置 staleProxyPort 与清理入口！
        c.clearMessages()
        c.staleProxyPort = 0
        c.applyServiceProxyRestoreResult(["outcome": "residual", "port": 17890], wasRecovering: true)
        try check(c.staleProxyPort == 17890 && c.issueKind == .staleProxy &&
                  c.issue.contains("127.0.0.1:17890") && c.issue.contains("清理代理残留") &&
                  !c.notice.contains("已恢复"),
                  "FIX-02 regression: residual proxy must not report success and must expose cleanup entry: issue=\(c.issue) notice=\(c.notice)")
        // 清理完成后再收到 clean -> 自动清空 staleProxyPort 与 .staleProxy 告警。
        c.applyServiceProxyRestoreResult(["outcome": "clean"], wasRecovering: true)
        try check(c.staleProxyPort == 0 && c.issue.isEmpty && c.issueKind == .none,
                  "FIX-02 regression: clean after residual must clear staleProxyPort and warning: port=\(c.staleProxyPort) issue=\(c.issue)")

        // 恢复结果 4：用户或第三方修改了代理设置 -> 如实告知未覆盖。
        c.clearMessages()
        c.applyServiceProxyRestoreResult(["outcome": "external"], wasRecovering: true)
        try check(c.issue.isEmpty && c.notice.contains("未覆盖") && !c.notice.contains("已恢复 Lanvia 接管前"),
                  "external change must report untouched proxy: \(c.notice)")

        // 恢复结果 5：无法确认（含旧版服务缺少 outcome 字段）-> 展示 .proxyRecovery 告警并绝不误报恢复成功！
        c.clearMessages()
        c.applyServiceProxyRestoreResult(["outcome": "unconfirmed"], wasRecovering: true)
        try check(c.issueKind == .proxyRecovery && c.issue.contains("暂无法确认") && !c.notice.contains("已恢复"),
                  "FIX-02 regression: unconfirmed outcome must surface recovery issue and not report success: issue=\(c.issue) notice=\(c.notice)")
        c.clearMessages()
        c.applyServiceProxyRestoreResult([:], wasRecovering: true)
        try check(c.issueKind == .proxyRecovery && c.issue.contains("暂无法确认") && !c.notice.contains("已恢复"),
                  "B06 regression: missing outcome field must map to unconfirmed issue and never report restored: issue=\(c.issue) notice=\(c.notice)")
        c.clearMessages()

        // 校验本地监听运行与停止时的恢复文案区分（含 residual 与 unconfirmed）。
        let msgLive = Core.proxyRecoveryText(serviceRecovery: true, hasJournal: false, liveProxy: "127.0.0.1:7890")
        let msgDead = Core.proxyRecoveryText(serviceRecovery: true, hasJournal: false, liveProxy: "")
        let msgResidualLive = Core.proxyRecoveryText(serviceRecovery: true, hasJournal: false, liveProxy: "127.0.0.1:7890", failureCode: "proxy_residual", residualPort: 7890)
        let msgUnconfirmedLive = Core.proxyRecoveryText(serviceRecovery: true, hasJournal: false, liveProxy: "127.0.0.1:7890", failureCode: "proxy_unconfirmed")
        try check(msgLive.contains("127.0.0.1:7890") && msgDead.contains("已停止") &&
                  msgResidualLive.contains("127.0.0.1:7890") && msgResidualLive.contains("防止断网") &&
                  msgUnconfirmedLive.contains("暂无法确认") && msgUnconfirmedLive.contains("防止断网"),
                  "proxyRecoveryText must distinguish live vs stopped listener and residual/unconfirmed outcomes")

        // 回归验证 5：非 204 测速错误码 probe_status 具备明确提示。
        let probeStatus=ProbeReport.reason("probe_status")
        try check(probeStatus.label=="响应异常" && probeStatus.advice.contains("204"),"probe_status guidance missing")
    }

    private static func checkGuardJournalAndTunnelSetup(_ c: Core) async throws {
        let savedService = c.serviceState, savedFailure = c.tunnelFailure
        let savedSheet = c.sheetActive, savedSheetIssue = c.sheetIssue
        defer {
            c.proxyGuard = nil
            c.proxyChanging = false
            c.systemProxy = false
            c.qaHasProxyJournal = false
            c.networkServiceChanging = false
            c.serviceState = savedService
            c.tunnelFailure = savedFailure
            c.sheetActive = savedSheet
            c.sheetIssue = savedSheetIssue
            c.qaServiceSnapshot = nil
            c.qaServiceRequest = nil
            c.qaServiceInstall = nil
            c.attemptedAutoServiceUpgrade = false
            c.qaStartTunnel = nil
            c.clearMessages()
        }

        // A fresh control has a real release pipe but never starts a helper in QA.
        c.qaHasProxyJournal = true
        c.proxyGuard = ProxyControl { _, _ in }
        c.systemProxy = true
        try check(c.hasRecovery && !c.needsProxyRecovery && !c.canRetryProxyRecovery && c.canPauseForWiFi,
                  "an active stand-alone lease owns its journal and must allow Wi-Fi pause")
        try check(!c.readyToRestartExplicit, "a live guard must still block restart")
        let nav = Navigation(), menu = StatusMenu(core: c, navigation: nav)
        menu.menuNeedsUpdate(menu.menu)
        guard let item = menu.menu.item(withTitle: "系统代理"), item.isEnabled, item.state == .on,
              menu.menu.item(withTitle: "登录 Wi-Fi…")?.isEnabled == true else {
            throw Failure.check("live guard should expose normal proxy and Wi-Fi controls")
        }
        menu.menu.performActionForItem(at: menu.menu.index(of: item))
        try check(c.proxyChanging && !c.canPauseForWiFi, "turning off an active guard must start release")
        // Simulate a guard exiting without clearing its journal.
        c.proxyGuard = nil
        c.proxyChanging = false
        c.systemProxy = false
        try check(c.needsProxyRecovery && c.canRetryProxyRecovery && !c.canPauseForWiFi && !c.readyToRestartExplicit,
                  "an orphaned journal must block pause and restart")
        c.qaHasProxyJournal = false

        // Share the installation completion and startup guards with the setup sheet.
        c.sheetActive = true
        c.sheetIssue = "previous attempt"
        c.manageNetworkService(register: true) { _ in }
        try check(c.sheetIssue == Message.text("tun_unavailable") && c.issue.isEmpty,
                  "setup failures must be visible in the open sheet")
        typealias Snapshot = SystemDaemon.Snapshot
        let healthy = Snapshot(filesInstalled:true, loaded:true, binaryMatches:true, needsMetadataRefresh:false)
        let old = Snapshot(filesInstalled:true, loaded:true, binaryMatches:false, needsMetadataRefresh:false)
        let down = Snapshot(filesInstalled:true, loaded:false, binaryMatches:true, needsMetadataRefresh:false)
        let absent = Snapshot(filesInstalled:false, loaded:false, binaryMatches:false, needsMetadataRefresh:false)
        var snap = healthy
        var events: [String] = []
        c.qaServiceSnapshot = { snap }
        c.qaServiceRequest = { op in events.append(op); return "" }
        c.qaServiceInstall = { events.append("authorize"); return .succeeded }
        c.qaStartTunnel = { done in events.append("start"); done(true) }
        for (repair, after, expected) in [
            (false, healthy, ["authorize","serviceCheck","ready","start"]),
            (true, healthy, ["serviceCheck","ready","start"]),
            (false, down, ["authorize","failed"]),
            (true, old, ["authorize","failed"])
        ] {
            events = []
            snap = after
            c.serviceState = repair ? "enabled" : "absent"
            c.tunnelFailure = repair ? "tun_outdated" : ""
            c.manageNetworkService(register:true, repair:repair) { ok in
                events.append(ok ? "ready" : "failed")
                if ok { c.toggleTunnel(true) }
            }
            c.toggleTunnel(true)
            try check(events.isEmpty && c.issue == Message.text("busy"), "active install must block TUN")
            c.clearMessages()
            try await wait("service completion") { !c.networkServiceChanging }
            let success = after.failure.isEmpty
            try check(c.issue.isEmpty && c.sheetIssue.isEmpty == success &&
                      (!success || (c.serviceState == "enabled" && !c.serviceOutdated)) && events == expected,
                      "service verification, authorization or TUN ordering: \(events)")
        }
        c.sheetActive = false
        c.sheetIssue = ""
        snap = absent
        c.manageNetworkService(register:true)
        try await wait("service failure") { !c.networkServiceChanging }
        try check(!c.issue.isEmpty && c.sheetIssue.isEmpty, "settings must still show service errors")

        for (reply, after, responses, expected) in [
            ("tun_service_down", healthy, ["tun_service_down", ""], ""),
            ("", healthy, [""], ""),
            ("", healthy, ["tun_identity"], "tun_identity"),
            ("tun_unsupported", old, [], "tun_outdated"),
            ("", down, [], "tun_service_down")
        ] {
            c.clearMessages()
            c.attemptedAutoServiceUpgrade = false
            snap = old
            events = []
            var checks = responses
            var offeredRepair = false
            c.qaServiceRequest = { op in
                events.append(op)
                offeredRepair = offeredRepair || !c.networkServiceChanging || c.canRepairService ||
                    c.serviceOutdated || c.readyToRestartExplicit || c.notice.contains("已自动更新")
                if op == "serviceUpgrade" {
                    c.onApplicationUpdated()
                    snap = after
                    return reply
                }
                return checks.count > 1 ? checks.removeFirst() : checks.first ?? "unexpected"
            }
            c.inspectService(probeHealth:true)
            try await wait("service handoff") { !events.isEmpty && !c.networkServiceChanging }
            try check(!offeredRepair && events.filter{$0 == "serviceUpgrade"}.count == 1 &&
                      !events.contains("authorize") && c.tunnelFailure == expected &&
                      (c.canRepairService == !expected.isEmpty) && (c.notice.contains("已自动更新") == expected.isEmpty) &&
                      (expected.isEmpty ? c.issue.isEmpty : !c.issue.isEmpty),
                      "handoff mismatch \(reply), \(expected) vs \(c.tunnelFailure), \(events)")
            if after.failure.isEmpty {
                try check(events.filter{$0 == "serviceCheck"}.count == (expected.isEmpty ? responses.count : 3),
                          "service response was not verified or retries unbounded")
            } else {
                try check(!events.contains("serviceCheck"), "used an unverified service")
            }
        }

        snap = healthy
        c.clearMessages()
        events = []
        c.attemptedAutoServiceUpgrade = false
        c.qaServiceRequest = { op in events.append(op); return "" }
        c.onApplicationUpdated()
        try await wait("unchanged service check") { !events.isEmpty }
        try check(events == ["serviceCheck"] && c.tunnelFailure.isEmpty && !c.canRepairService,
                  "unchanged code was reinstalled or stale repair not cleared")
        snap = Snapshot(filesInstalled:true, loaded:true, binaryMatches:true, needsMetadataRefresh:true)
        events = []
        c.manageNetworkService(register:true, repair:true)
        try await wait("optional icon metadata") { !c.networkServiceChanging }
        try check(events == ["serviceCheck"] && c.serviceNeedsMetadataRefresh && !c.canRepairService,
                  "missing icon triggered authorization")
        events = []
        c.qaServiceInstall = { events.append("authorize"); snap = healthy; return .succeeded }
        c.manageNetworkService(register:true, repair:true, refreshMetadata:true)
        try await wait("explicit icon metadata") { !c.networkServiceChanging }
        try check(events == ["serviceCheck","authorize","serviceCheck"] && !c.serviceNeedsMetadataRefresh,
                  "explicit metadata action did not update the registration")
        events = []
        snap = old
        c.manageNetworkService(register:true, repair:true)
        try await wait("explicit service update") { !c.networkServiceChanging }
        try check(events == ["authorize","serviceCheck"] && c.tunnelFailure.isEmpty,
                  "real mismatch must require installation and validation")
        events = []
        c.qaServiceRequest = { op in events.append(op); return "tun_service_busy" }
        c.manageNetworkService(register:true, repair:true)
        try await wait("busy service") { !c.networkServiceChanging }
        try check(events == ["serviceCheck"] && c.issue == Message.text("tun_service_busy"),
                  "a busy service must not be reinstalled")
        print("Service handoff · verified code, lost reply, bounded retries, stale repair, first install and busy service passed")
    }

    // Real child processes and loopback listener. Only the link indications,
    // privileged grants and probe responses are replaced; QA never opens a browser.
    private static func checkWiFiPause(_ c: Core) async throws {
        let monitor = WiFiMonitor()
        defer {
            monitor.stop()
            c.qaOverlayState = nil
            c.qaAfterResponse = nil
            c.qaStartTunnel = nil
            c.qaStartProxy = nil
        }
        let port = try allocateFreeLocalPort()
        _ = try await reply(c, "proxy", ["on": true, "port": port])
        try await wait("Wi-Fi original listener") { c.proxyPort == port && isLocalPortListening(port) }
        let nav = Navigation(), menu = StatusMenu(core: c, navigation: nav)
        menu.menuNeedsUpdate(menu.menu)
        guard let login = menu.menu.item(withTitle: "登录 Wi-Fi…"), login.isEnabled else {
            throw Failure.check("missing Wi-Fi login action")
        }
        menu.menu.performActionForItem(at: menu.menu.index(of: login))
        try check(nav.confirmWiFiLogin && c.wifiPause == nil && isLocalPortListening(port),
                  "menu must ask before disconnecting")
        nav.confirmWiFiLogin = false
        nav.page = .subscriptions
        nav.edit(.feed, ["name":"draft"])
        let input = SubscriptionAddressField(frame: .zero)
        input.stringValue = "draft.example.test"
        nav.subscriptionInput = input
        menu.menu.performActionForItem(at: menu.menu.index(of: login))
        try check(nav.confirmWiFiLogin && nav.editor == .feed && nav.page == .subscriptions,
                  "Wi-Fi confirmation must leave the current sheet in place")
        nav.confirmWiFiLogin = false
        try check(nav.original.string("name") == "draft" && nav.subscriptionInput === input &&
                  input.stringValue == "draft.example.test" && c.wifiPause == nil && isLocalPortListening(port),
                  "cancelled Wi-Fi login discarded an editor draft or changed the network")
        nav.requestWiFiLogin()
        c.qaHasProxyJournal = true
        nav.proceedWithWiFiLogin(c)
        c.qaHasProxyJournal = false
        try check(nav.editor == .feed && nav.page == .subscriptions && c.wifiPause == nil,
                  "a blocked pause must not discard the draft")
        nav.requestWiFiLogin()
        nav.proceedWithWiFiLogin(c)
        try check(!nav.confirmWiFiLogin && nav.editor == nil && nav.page == .overview &&
                  input.stringValue.isEmpty && c.wifiPause?.problem == .manual,
                  "only confirmed Wi-Fi login should discard the draft and start a pause")
        try await wait("manual Wi-Fi login released core") { c.wifiPause?.phase == .waiting && !c.ready }
        c.resumeAfterWiFi(restore: false)
        try await wait("manual Wi-Fi login returned") { c.ready && c.wifiPause == nil }
        _ = try await reply(c, "proxy", ["on": true, "port": port])
        try await wait("listener after manual Wi-Fi login") { c.proxyPort == port && isLocalPortListening(port) }
        _ = try await reply(c, "preference", ["name":"alerts","value":true])
        var observed = [String]()
        c.qaAfterResponse = { observed.append($0.string("op")) }
        var probes = 0
        var response = "offline"
        monitor.qaProbe = { callback in probes += 1; callback(["data": response]) }
        _ = try await reply(c, "preference", ["name":"disableWiFiCheck","value":true])
        _ = try await reply(c, "snapshot")
        monitor.sync(c)
        monitor.qaTick()
        try check(probes == 0 && c.preferences.bool("disableWiFiCheck"), "opted-out Wi-Fi probe")
        _ = try await reply(c, "preference", ["name":"disableWiFiCheck","value":false])
        _ = try await reply(c, "snapshot")
        monitor.qaLink = .other
        monitor.sync(c)
        monitor.qaTick()
        try check(probes == 0, "Ethernet must not trigger Wi-Fi requests")
        monitor.qaLink = .wifi
        monitor.sync(c, changed: true)
        monitor.qaTick()
        response = "online"
        monitor.qaTick()
        try check(probes == 2 && c.wifiPause == nil && isLocalPortListening(port), "single missed probe disconnected traffic")
        var oldReply: ((Fields) -> Void)?
        monitor.qaProbe = { oldReply = $0 }
        monitor.qaTick()
        monitor.sync(c, changed: true)
        oldReply?(["data":"portal"])
        monitor.qaProbe = { $0(["data":"portal"]) }
        monitor.qaTick()
        try check(oldReply != nil && c.wifiPause == nil, "late response from prior network counted")
        monitor.stop()
        monitor.sync(c)
        monitor.qaTick()
        try check(c.wifiPause == nil, "first sample survived sleep")
        let oldPID = c.qaChild
        monitor.qaTick()
        try await wait("Wi-Fi portal released core") { c.wifiPause?.phase == .waiting && !c.ready }
        try check(c.wifiPause?.problem == .portal && c.proxy.isEmpty && !isLocalPortListening(port) &&
                  kill(oldPID, 0) == -1 && errno == ESRCH, "Wi-Fi login left core or proxy running")
        try check(observed.contains("disconnect") && observed.contains("proxy") && observed.contains("snapshot"),
                  "Wi-Fi login did not verify release: \(observed)")
        let alerts = LocalAlerts()
        alerts.sync(c)
        alerts.sync(c)
        try check(alerts.requests.count == 1 && alerts.requests[0].identifier == AlertKind.wifi.request().identifier,
                  "missing or duplicate Wi-Fi pause notification")
        alerts.stop()
        menu.menuNeedsUpdate(menu.menu)
        let labels = menu.menu.items.map(\.title)
        try check(labels.contains("打开 Wi-Fi 登录页") && labels.contains("返回 Lanvia") && !labels.contains("系统代理"),
                  "paused menu must offer login and avoid normal toggles")
        c.resumeAfterWiFi(restore: false)
        try await wait("Wi-Fi clean relaunch") { c.ready && c.wifiPause == nil && c.qaChild != oldPID }
        try check(!c.networkActive && c.proxy.isEmpty && !c.isBusy && c.issue.isEmpty, "restart activated traffic without consent")
        _ = try await reply(c,"snapshot")

        // A login gateway can drop one request and redirect the next while
        // Wi-Fi stays associated. Both observations mean no Internet access.
        for (first, second, expected) in [("offline", "portal", WiFiProblem.portal),
                                         ("portal", "offline", .portal), ("offline", "offline", .offline)] {
            _ = try await reply(c, "proxy", ["on": true, "port": port])
            try await wait("Wi-Fi associated listener") { c.proxyPort == port && isLocalPortListening(port) }
            monitor.sync(c, changed: true)
            response = first
            monitor.qaProbe = { $0(["data": response]) }
            monitor.qaTick()
            try check(c.wifiPause == nil, "single Wi-Fi response paused the core")
            response = second
            monitor.qaTick()
            try check(c.wifiPause?.problem == expected, "missed Wi-Fi pause for \(first) then \(second)")
            try await wait("Wi-Fi release while associated") { c.wifiPause?.phase == .waiting && !c.ready }
            try check(!isLocalPortListening(port), "login gateway still behind the proxy")
            c.resumeAfterWiFi(restore: false)
            try await wait("Wi-Fi return while associated") { c.ready && c.wifiPause == nil }
        }

        // A pending recovery must never be dropped simply to make login possible.
        _ = try await reply(c, "proxy", ["on": true, "port": port])
        try await wait("Wi-Fi residual listener") { c.proxyPort == port }
        c.qaOverlayState = { frame in
            frame["sysProxyRecovery"] = true
            frame["sysProxyFailure"] = "proxy_residual"
            frame["sysProxyResidualPort"] = port
        }
        _ = try await reply(c, "snapshot")
        c.qaServiceRestoreOverride = { _, done in
            done(["data": ["outcome": "residual", "port": port] as Fields])
        }
        let heldPID = c.qaChild
        c.pauseForWiFi(.manual)
        try await wait("Wi-Fi residual checked") { c.wifiPause?.phase != .releasing }
        try check(c.wifiPause == nil && c.ready && c.qaChild == heldPID && c.canCleanStaleProxy && c.issueKind == .staleProxy &&
                  isLocalPortListening(port), "unresolved system proxy lost its safety listener")
        c.qaServiceRestoreOverride = nil
        c.qaOverlayState = nil
        _ = try await reply(c, "proxy", ["on": false])
        _ = try await reply(c, "snapshot")

        // A late second probe must not pause the core while TUN starts.
        var changing = c.state
        changing["event"] = "state"
        changing["sysProxy"] = true
        c.qaReceive(changing)
        monitor.qaProbe = { $0(["data":"offline"]) }
        monitor.sync(c, changed: true)
        monitor.qaTick()
        oldReply = nil
        monitor.qaProbe = { oldReply = $0 }
        monitor.qaTick()
        c.requestingTunnel = true
        oldReply?(["data":"portal"])
        try check(oldReply != nil && c.wifiPause == nil && !c.canPauseForWiFi, "late probe released a starting tunnel")
        c.requestingTunnel = false
        changing["tunChanging"] = true
        c.qaReceive(changing)
        try check(!c.canToggleTunnel && !c.automaticWiFiPauseEnabled, "TUN startup must remain locked")

        // Use the real NSMenu stop action and isolated child, with only the TUN state simulated.
        changing["tun"] = "utun9"
        changing["tunRefreshing"] = true
        changing["vpn"] = ["phase":"otp"]
        c.qaReceive(changing)
        monitor.stop()
        monitor.sync(c, changed: true)
        c.pauseForWiFi(.portal)
        try check(c.tun && c.canToggleTunnel && c.canToggleSystemProxy && !c.canToggleNetwork &&
                  c.canPauseForWiFi && c.wifiPause == nil && !c.readyToRestart && c.qaChild == heldPID,
                  "refresh should allow explicit release only")
        menu.menuNeedsUpdate(menu.menu)
        guard let stop = menu.menu.item(withTitle: "TUN · 等待网络恢复"), stop.isEnabled, stop.state == .on,
              menu.menu.item(withTitle: "登录 Wi-Fi…")?.isEnabled == true else {
            throw Failure.check("missing TUN stop or manual login during refresh")
        }
        let modes = menu.menu.items.first { $0.title.hasPrefix("代理模式") }?.submenu?.items ?? []
        try check(modes.count == 3 && modes.allSatisfy { !$0.isEnabled } && !c.canRefresh,
                  "mode and refresh actions must wait for the physical path")
        var requestedProbe = false
        c.qaLeakCheckOverride = { finish in requestedProbe = true; finish(["error":"busy"]) }
        c.runLeakCheck()
        c.qaLeakCheckOverride = nil
        try check(!requestedProbe && !c.leakChecking, "leak check sent during TUN recovery")
        observed = []
        menu.menu.performActionForItem(at: menu.menu.index(of: stop))
        try check(c.requestingTunnel && !c.canToggleTunnel && c.tunnelProgress == "关闭中", "duplicate TUN stop allowed")
        _ = try await reply(c, "snapshot")
        try check(!c.tun && !c.tunChanging && c.qaChild == heldPID && observed.contains("tun") &&
                  !observed.contains("disconnect"), "manual TUN stop failed during refresh")
        menu.menuNeedsUpdate(menu.menu)
        try check(menu.menu.items.first { $0.title.hasPrefix("代理模式") }?.submenu?.items.first?.isEnabled == true,
                  "mode selection did not recover after TUN stopped")

        for (tun, proxy, interrupted, success, restore) in [
            (true, true, false, true, true), (true, false, false, true, true),
            (false, true, false, true, true), (true, false, true, true, true),
            (true, true, false, false, true), (true, true, false, true, false)
        ] {
            observed = []
            var frame = c.state
            frame["event"] = "state"
            frame["tun"] = tun ? "utun9" : ""
            frame["tunChanging"] = tun && proxy
            frame["tunRefreshing"] = tun && proxy
            frame["sysProxy"] = proxy
            frame["sysProxyFailure"] = interrupted ? "proxy_interrupted" : ""
            frame["vpn"] = ["phase":"otp"]
            c.qaReceive(frame)
            var starts = [String]()
            c.qaStartTunnel = { done in
                starts.append("tun")
                if success { c.qaOverlayState = { $0["tun"] = "utun9" } }
                done(success)
            }
            c.qaStartProxy = { starts.append("proxy") }
            probes = 0
            monitor.qaProbe = { probes += 1; $0(["data":"offline"]) }
            monitor.sync(c)
            monitor.qaTick()
            monitor.qaLink = .absent
            monitor.sync(c, changed: true)
            monitor.qaTick()
            try check(c.wifiPause == nil, "brief loss of physical route should be tolerated")
            monitor.qaTick()
            if tun {
                c.pauseForWiFi(.offline)
                try check(probes == 0 && c.wifiPause == nil && c.tun && c.ready && observed.isEmpty,
                          "automatic Wi-Fi pause or probing interrupted TUN")
                nav.requestWiFiLogin()
                nav.proceedWithWiFiLogin(c)
            }
            try await wait("Wi-Fi no path") { c.wifiPause?.phase == .waiting }
            try check(c.wifiPause?.problem == (tun ? .manual : .offline) && c.wifiPause?.vpn == true &&
                      !c.isBusy && !c.networkActive && !c.ready && starts.isEmpty &&
                      observed.contains("disconnect") && observed.contains("tun") == tun &&
                      observed.contains("sysProxy") == proxy, "incomplete network pause \(observed)")
            c.resumeAfterWiFi(restore: restore)
            try await wait("Wi-Fi resume") { c.ready && c.wifiPause == nil }
            _ = try await reply(c, "snapshot")
            var expected = [String]()
            if restore && tun { expected.append("tun") }
            if restore && (proxy || interrupted) && (!tun || success) { expected.append("proxy") }
            try check(starts == expected && !observed.contains("connect") && !observed.contains("code"),
                      "unexpected restore actions \(starts), want \(expected)")
            c.qaOverlayState = nil
            monitor.qaLink = .wifi
            _ = try await reply(c, "snapshot")
        }
        // The prior process has a five-second shutdown watchdog. It must
        // never terminate a subsequent child launched within the same window.
        let resumedPID = c.qaChild
        try await settle(5250)
        try check(c.ready && c.qaChild == resumedPID && kill(resumedPID, 0) == 0, "old shutdown timer terminated a new core")
        _ = try await reply(c, "snapshot")
        print("Offline · Wi-Fi login, offline pause, listener ownership, process exit and explicit resume passed")
    }

    // MARK: - 回归验证 T01 & T02（P1 清理失败防断网 + P2 进入设置页保留清理入口）
    private static func allocateFreeLocalPort() throws -> Int {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure.check("socket failed") }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else { throw Failure.check("bind(0) failed") }
        var assigned = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let got = withUnsafeMutablePointer(to: &assigned) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        guard got == 0 else { throw Failure.check("getsockname failed") }
        return Int(UInt16(bigEndian: assigned.sin_port))
    }

    private static func isLocalPortListening(_ port: Int) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let res = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return res == 0
    }

    private static func bindOccupyingSocket(port: Int) throws -> Int32 {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw Failure.check("occupy socket failed") }
        var yes: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 4) == 0 else {
            close(fd)
            throw Failure.check("occupy bind/listen failed on \(port)")
        }
        return fd
    }

    /// 通过真实签名内核 + 真实本地 TCP 监听 + 真实 Core.cleanStaleProxy / detectStaleLocalProxy / receive 验证 P1 与 P2。
    private static func checkStaleProxyCleanAndSettingsEntry(_ c: Core) async throws {
        defer {
            c.qaAuthorizeClean = nil
            c.qaRunCleaner = nil
            c.qaLiveProxies = nil
            c.qaServiceRestoreOverride = nil
            c.qaOverlayState = nil
            c.clearMessages()
            c.staleProxyPort = 0
        }

        func makeStateFrame(proxy: String, recovery: Bool, failure: String, residualPort: Int) -> Fields {
            var frame = c.state
            frame["event"] = "state"
            frame["proxy"] = proxy
            frame["sysProxy"] = false
            frame["sysProxyChanging"] = false
            frame["sysProxyRecovery"] = recovery
            frame["sysProxyFailure"] = failure
            frame["sysProxyResidualPort"] = residualPort
            return frame
        }

        // ── T02：进入设置页面、接收重复状态帧与重新激活应用后，保留正确的后台确认残留端口与清理入口 ──
        let t02Port = try allocateFreeLocalPort()
        _ = try await reply(c, "proxy", ["on": true, "port": t02Port])
        try await wait("T02 keepalive listener started") { c.proxyPort == t02Port && isLocalPortListening(t02Port) }

        let residualFrame = makeStateFrame(proxy: "127.0.0.1:\(t02Port)", recovery: true, failure: "proxy_residual", residualPort: t02Port)
        c.qaReceive(residualFrame)
        try check(c.staleProxyPort == t02Port && c.serviceResidualPort == t02Port && c.canCleanStaleProxy &&
                  c.issueKind == .staleProxy && c.hasLiveResidualListener,
                  "T02 initial residual entry invalid: port=\(c.staleProxyPort) canClean=\(c.canCleanStaleProxy) kind=\(c.issueKind)")
        let liveConfirm = c.cleanStaleProxyConfirmationText
        try check(liveConfirm.contains("127.0.0.1:\(t02Port)") && liveConfirm.contains("保活") && !liveConfirm.contains("无人监听"),
                  "T02 live listener confirmation must not say 无人监听: \(liveConfirm)")

        // 模拟进入设置页面触发 inspect() -> detectStaleLocalProxy()，再接收相同状态帧，再模拟重新激活应用。
        c.detectStaleLocalProxy()
        try check(c.staleProxyPort == t02Port && c.canCleanStaleProxy && c.issueKind == .staleProxy,
                  "T02/M04 regression: detectStaleLocalProxy cleared service-confirmed residual port: port=\(c.staleProxyPort) canClean=\(c.canCleanStaleProxy)")
        c.qaReceive(residualFrame)
        c.detectStaleLocalProxy()
        try check(c.staleProxyPort == t02Port && c.canCleanStaleProxy && c.issueKind == .staleProxy && c.issue.contains("清理代理残留"),
                  "T02/M05 regression: residual cleanup entry disappeared after duplicate frame + reactivate: port=\(c.staleProxyPort) canClean=\(c.canCleanStaleProxy)")

        // 切换到 proxy_unconfirmed：不得误导用户执行缺乏依据的残留清理（staleProxyPort 归零、canCleanStaleProxy=false）。
        c.qaReceive(makeStateFrame(proxy: "127.0.0.1:\(t02Port)", recovery: true, failure: "proxy_unconfirmed", residualPort: 0))
        try check(c.staleProxyPort == 0 && !c.canCleanStaleProxy && c.issueKind == .proxyRecovery && c.canRetryProxyRecovery,
                  "T02 unconfirmed must hide stale clean entry and expose retry recovery: port=\(c.staleProxyPort) canClean=\(c.canCleanStaleProxy)")

        // 切回 proxy_residual，然后模拟后台确认恢复完成 -> 旧警告、残留端口和入口全部消失。
        c.qaReceive(residualFrame)
        try check(c.staleProxyPort == t02Port && c.canCleanStaleProxy, "T02 re-entered residual")
        _ = try await reply(c, "proxy", ["on": false])
        try await wait("T02 listener stopped") { c.proxy.isEmpty }
        c.qaReceive(makeStateFrame(proxy: "", recovery: false, failure: "", residualPort: 0))
        try check(c.staleProxyPort == 0 && !c.canCleanStaleProxy && !c.hasServiceProxyRecovery && c.issue.isEmpty && c.issueKind == .none,
                  "T02 recovery completion must clear warning and cleanup entry: port=\(c.staleProxyPort) issue=\(c.issue)")

        // 确认弹窗不能仅凭缺少本进程的监听，就断言端口一定空闲。
        let deadHistoryPort = try allocateFreeLocalPort()
        c.staleProxyPort = deadHistoryPort
        try check(!c.hasLiveResidualListener && c.canCleanStaleProxy &&
                  c.cleanStaleProxyConfirmationText.contains("仅在确认端口无人监听") &&
                  c.cleanStaleProxyConfirmationText.contains("127.0.0.1:\(deadHistoryPort)"),
                  "T02 dead history residual must retain 无人监听 wording and cleanup entry")
        c.staleProxyPort = 0

        var interrupted = makeStateFrame(proxy: "", recovery: false, failure: "proxy_interrupted", residualPort: 0)
        interrupted["tun"] = "utun99"
        c.qaReceive(interrupted)
        try check(c.tun && !c.systemProxy && c.issueKind == .proxyInterrupted && !c.issue.contains("签名"),
                  "T02 proxy interruption while TUN is running must be retryable")
        var active = interrupted
        active["sysProxy"] = true
        active["sysProxyFailure"] = ""
        c.qaReceive(active)
        try check(c.issue.isEmpty && c.systemProxy, "T02 stale interruption after proxy reconnect")
        c.qaReceive(interrupted)
        c.issue = "其他操作错误"
        c.qaReceive(active)
        try check(c.issue == "其他操作错误", "T02 reconnect erased unrelated issue")
        active["tun"] = ""
        active["sysProxy"] = false
        c.qaReceive(active)

        // ── T01：手动清理失败/无实际变更/复核异常后的真实联网保护（表驱动覆盖 A–G 及原端口被占） ──
        struct CleanCase {
            let id: String
            let serviceRecovery: Bool
            let startListener: Bool
            let initialCommitted: Bool
            let initialLive: Bool
            let authSucceeds: Bool
            let cleanerCode: String
            let cleanerClearsCommitted: Bool
            let cleanerClearsLive: Bool
            let recheckUnconfirmed: Bool
            let occupyPortDuringClean: Bool
            let expectListeningAfter: Bool
            let expectLiveProxyAfter: Bool
            let expectRecoveryAfter: Bool
            let expectStalePortKept: Bool
            let expectCanCleanAfter: Bool
            let expectRecoveredNotice: Bool
            let expectIssueKind: Core.IssueKind
            let expectIssueContains: String
        }

        var cases: [CleanCase] = [
            // A：后台重启 residual + 保活监听，清理成功并确认持久化与运行态均清除。
            CleanCase(id: "A-clean-success", serviceRecovery: true, startListener: true,
                      initialCommitted: true, initialLive: true, authSucceeds: true,
                      cleanerCode: "off", cleanerClearsCommitted: true, cleanerClearsLive: true,
                      recheckUnconfirmed: false, occupyPortDuringClean: false,
                      expectListeningAfter: false, expectLiveProxyAfter: false, expectRecoveryAfter: false,
                      expectStalePortKept: false, expectCanCleanAfter: false, expectRecoveredNotice: true,
                      expectIssueKind: .none, expectIssueContains: ""),
            // B：仅运行态残留（持久化已空），清理器无配置变更返回 off -> 复核仍为 residual -> 绝不提前报恢复成功，必须精确恢复原端口监听！
            CleanCase(id: "B-live-only-residual", serviceRecovery: true, startListener: true,
                      initialCommitted: false, initialLive: true, authSucceeds: true,
                      cleanerCode: "off", cleanerClearsCommitted: false, cleanerClearsLive: false,
                      recheckUnconfirmed: false, occupyPortDuringClean: false,
                      expectListeningAfter: true, expectLiveProxyAfter: true, expectRecoveryAfter: true,
                      expectStalePortKept: true, expectCanCleanAfter: true, expectRecoveredNotice: false,
                      expectIssueKind: .staleProxy, expectIssueContains: "已恢复本地监听"),
            // C：持久化和运行态均有残留，清理器 Commit 失败返回 permission -> 精确恢复原端口监听防断网！
            CleanCase(id: "C-commit-failed", serviceRecovery: true, startListener: true,
                      initialCommitted: true, initialLive: true, authSucceeds: true,
                      cleanerCode: "permission", cleanerClearsCommitted: false, cleanerClearsLive: false,
                      recheckUnconfirmed: false, occupyPortDuringClean: false,
                      expectListeningAfter: true, expectLiveProxyAfter: true, expectRecoveryAfter: true,
                      expectStalePortKept: true, expectCanCleanAfter: true, expectRecoveredNotice: false,
                      expectIssueKind: .staleProxy, expectIssueContains: "已恢复本地监听"),
            // D：Commit 成功但 Apply 失败（运行态仍指向原端口），清理器返回 permission -> 精确恢复原端口监听防断网！
            CleanCase(id: "D-apply-failed", serviceRecovery: true, startListener: true,
                      initialCommitted: true, initialLive: true, authSucceeds: true,
                      cleanerCode: "permission", cleanerClearsCommitted: true, cleanerClearsLive: false,
                      recheckUnconfirmed: false, occupyPortDuringClean: false,
                      expectListeningAfter: true, expectLiveProxyAfter: true, expectRecoveryAfter: true,
                      expectStalePortKept: true, expectCanCleanAfter: true, expectRecoveredNotice: false,
                      expectIssueKind: .staleProxy, expectIssueContains: "已恢复本地监听"),
            // E：清理器返回 off，复核阶段返回 unconfirmed -> 绝不提前宣告网络恢复，精确恢复原端口监听并转交重试恢复入口！
            CleanCase(id: "E-recheck-unconfirmed", serviceRecovery: true, startListener: true,
                      initialCommitted: true, initialLive: true, authSucceeds: true,
                      cleanerCode: "off", cleanerClearsCommitted: true, cleanerClearsLive: true,
                      recheckUnconfirmed: true, occupyPortDuringClean: false,
                      expectListeningAfter: true, expectLiveProxyAfter: false, expectRecoveryAfter: true,
                      expectStalePortKept: false, expectCanCleanAfter: false, expectRecoveredNotice: false,
                      expectIssueKind: .proxyRecovery, expectIssueContains: "已恢复本地监听"),
            // F：用户取消授权 / 授权失败 -> 原监听全程不受影响，不调用清理器！
            CleanCase(id: "F-auth-cancelled", serviceRecovery: true, startListener: true,
                      initialCommitted: true, initialLive: true, authSucceeds: false,
                      cleanerCode: "off", cleanerClearsCommitted: false, cleanerClearsLive: false,
                      recheckUnconfirmed: false, occupyPortDuringClean: false,
                      expectListeningAfter: true, expectLiveProxyAfter: true, expectRecoveryAfter: true,
                      expectStalePortKept: true, expectCanCleanAfter: true, expectRecoveredNotice: false,
                      expectIssueKind: .staleProxy, expectIssueContains: "授权"),
            // G1：原本无人监听的历史死端口残留清理失败 -> 绝不能错误启动新监听！
            CleanCase(id: "G1-history-dead-failed", serviceRecovery: false, startListener: false,
                      initialCommitted: true, initialLive: true, authSucceeds: true,
                      cleanerCode: "permission", cleanerClearsCommitted: false, cleanerClearsLive: false,
                      recheckUnconfirmed: false, occupyPortDuringClean: false,
                      expectListeningAfter: false, expectLiveProxyAfter: true, expectRecoveryAfter: false,
                      expectStalePortKept: true, expectCanCleanAfter: true, expectRecoveredNotice: false,
                      expectIssueKind: .staleProxy, expectIssueContains: "授权"),
            // G2：原本无人监听的历史死端口残留清理成功 -> 不启动监听，正确清理并提示恢复。
            CleanCase(id: "G2-history-dead-cleaned", serviceRecovery: false, startListener: false,
                      initialCommitted: true, initialLive: true, authSucceeds: true,
                      cleanerCode: "off", cleanerClearsCommitted: true, cleanerClearsLive: true,
                      recheckUnconfirmed: false, occupyPortDuringClean: false,
                      expectListeningAfter: false, expectLiveProxyAfter: false, expectRecoveryAfter: false,
                      expectStalePortKept: false, expectCanCleanAfter: false, expectRecoveredNotice: true,
                      expectIssueKind: .none, expectIssueContains: ""),
            // H：清理失败且原端口在清理期间被外部占用 -> 绝不误报成功，绝不偷偷换绑随机端口，如实提示端口被占！
            CleanCase(id: "H-port-occupied", serviceRecovery: true, startListener: true,
                      initialCommitted: true, initialLive: true, authSucceeds: true,
                      cleanerCode: "permission", cleanerClearsCommitted: false, cleanerClearsLive: false,
                      recheckUnconfirmed: false, occupyPortDuringClean: true,
                      expectListeningAfter: false, expectLiveProxyAfter: true, expectRecoveryAfter: true,
                      expectStalePortKept: true, expectCanCleanAfter: true, expectRecoveredNotice: false,
                      expectIssueKind: .staleProxy, expectIssueContains: "已被占用"),
        ]

        for id in ["global", "scoped", "unreadable"] {
            cases.append(CleanCase(id: id, serviceRecovery: false, startListener: false,
                      initialCommitted: false, initialLive: true, authSucceeds: true,
                      cleanerCode: "off", cleanerClearsCommitted: false, cleanerClearsLive: false,
                      recheckUnconfirmed: false, occupyPortDuringClean: false,
                      expectListeningAfter: false, expectLiveProxyAfter: true, expectRecoveryAfter: false,
                      expectStalePortKept: true, expectCanCleanAfter: true, expectRecoveredNotice: false,
                      expectIssueKind: .staleProxy, expectIssueContains: "尚未确认"))
        }
        let errors = ["proxy_recovery", "proxy_journal", "proxy_transport"]
        for code in errors {
            cases.append(CleanCase(id: code, serviceRecovery: true, startListener: true,
                      initialCommitted: true, initialLive: true, authSucceeds: true,
                      cleanerCode: "off", cleanerClearsCommitted: true, cleanerClearsLive: false,
                      recheckUnconfirmed: false, occupyPortDuringClean: false,
                      expectListeningAfter: true, expectLiveProxyAfter: true, expectRecoveryAfter: true,
                      expectStalePortKept: false, expectCanCleanAfter: false, expectRecoveredNotice: false,
                      expectIssueKind: .proxyRecovery, expectIssueContains: "本地监听"))
        }
        for tc in cases {
            if !c.proxy.isEmpty {
                _ = try await reply(c, "proxy", ["on": false])
                try await wait("\(tc.id) clean initial listener") { c.proxy.isEmpty }
            }
            c.clearMessages()
            c.staleProxyPort = 0

            let port = try allocateFreeLocalPort()
            if tc.startListener {
                _ = try await reply(c, "proxy", ["on": true, "port": port])
                try await wait("\(tc.id) keepalive listener ready") { c.proxyPort == port && isLocalPortListening(port) }
            }

            var simCommitted = tc.initialCommitted
            var simLive = tc.initialLive
            var simRecovery = tc.serviceRecovery
            var simFailure = tc.serviceRecovery ? "proxy_residual" : ""
            var simResidualPort = tc.serviceRecovery ? port : 0
            var cleanerCalls = 0
            var cleanerSawDeadPort = false
            var noticeBeforeRecheckDone: String?
            var recheckCalls = 0
            var occupiedFD: Int32 = -1
            defer {
                c.qaOverlayState = nil
                if occupiedFD >= 0 { close(occupiedFD) }
            }

            c.qaOverlayState = { frame in
                frame["sysProxy"] = false
                frame["sysProxyChanging"] = false
                frame["sysProxyRecovery"] = simRecovery
                frame["sysProxyFailure"] = simFailure
                frame["sysProxyResidualPort"] = simResidualPort
            }

            if tc.serviceRecovery {
                c.qaReceive(makeStateFrame(proxy: tc.startListener ? "127.0.0.1:\(port)" : "", recovery: true, failure: "proxy_residual", residualPort: port))
            } else {
                c.qaReceive(makeStateFrame(proxy: "", recovery: false, failure: "", residualPort: 0))
                c.staleProxyPort = port
                c.setIssue(c.staleProxyMessage, kind: .staleProxy)
            }

            c.qaAuthorizeClean = {
                if tc.authSucceeds { return "qa-auth-token" }
                throw Vault.Issue.access
            }
            c.qaLiveProxies = {
                if tc.id == "unreadable" { return nil }
                let record: Fields = ["HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": port]
                if tc.id == "scoped" { return ["__SCOPED__": ["en0": record]] }
                return simLive ? record : [:]
            }
            c.qaRunCleaner = { cleanPort, done in
                cleanerCalls += 1
                cleanerSawDeadPort = (cleanPort == port) && !isLocalPortListening(cleanPort)
                if tc.cleanerClearsCommitted { simCommitted = false }
                if tc.cleanerClearsLive { simLive = false }
                if tc.occupyPortDuringClean {
                    occupiedFD = (try? bindOccupyingSocket(port: port)) ?? -1
                }
                DispatchQueue.main.async { done(tc.cleanerCode) }
            }
            c.qaServiceRestoreOverride = { _, done in
                recheckCalls += 1
                // M03 关键断言点：复核刚触发、尚无权威结果时，绝不能已经提前写入「网络已恢复」等成功提示！
                noticeBeforeRecheckDone = c.notice
                if errors.contains(tc.id) {
                    // 先收到失败回复，旧的 residual 仍在 Core.state。本地监听的恢复会触发下一帧。
                    simFailure = tc.id
                    simResidualPort = 0
                    done(["event": "response", "op": "sysProxy", "error": tc.id])
                    return
                }
                let outcome: String
                var data: Fields = [:]
                if tc.recheckUnconfirmed {
                    outcome = "unconfirmed"
                    data = ["outcome": outcome]
                } else if simCommitted || simLive {
                    outcome = "residual"
                    data = ["outcome": outcome, "port": port]
                } else {
                    outcome = "clean"
                    data = ["outcome": outcome]
                }
                DispatchQueue.main.async {
                    // 同步后台权威状态（保持真实 c.proxy 地址不被伪造覆盖）。
                    switch outcome {
                    case "clean":
                        simRecovery = false
                        simFailure = ""
                        simResidualPort = 0
                    case "residual":
                        simRecovery = true
                        simFailure = "proxy_residual"
                        simResidualPort = port
                    default:
                        simRecovery = true
                        simFailure = "proxy_unconfirmed"
                        simResidualPort = 0
                    }
                    c.qaReceive(makeStateFrame(proxy: c.proxy, recovery: simRecovery, failure: simFailure, residualPort: simResidualPort))
                    done(["event": "response", "op": "sysProxy", "data": data])
                }
            }

            var finished = false
            var completionIssue = ""
            c.proxyReleased = { completionIssue = c.issue; finished = true }
            c.cleanStaleProxy()
            try await wait("\(tc.id) cleanStaleProxy completed") { finished && !c.proxyChanging }

            if tc.authSucceeds {
                try check(cleanerCalls == 1 && cleanerSawDeadPort,
                          "T01(\(tc.id)): cleaner must run once after listener stopped: calls=\(cleanerCalls) dead=\(cleanerSawDeadPort)")
            } else {
                try check(cleanerCalls == 0, "T01(\(tc.id)): cancelled auth must never invoke cleaner")
            }
            if tc.serviceRecovery && tc.authSucceeds && tc.cleanerCode == "off" {
                try check(recheckCalls == 1, "T01(\(tc.id)): service residual off must trigger authoritative recheck")
                try check((noticeBeforeRecheckDone ?? "").isEmpty,
                          "T01/M03(\(tc.id)): premature recovery notice before recheck finished: \(noticeBeforeRecheckDone ?? "")")
            }
            if tc.occupyPortDuringClean {
                try check(c.proxy.isEmpty, "T01(\(tc.id)): occupied original port must not open random port, got \(c.proxy)")
                try check(occupiedFD >= 0 && isLocalPortListening(port) &&
                          c.cleanStaleProxyConfirmationText.contains("仅在确认端口无人监听") &&
                          !c.cleanStaleProxyConfirmationText.contains("指向无人监听端口"),
                          "T01 occupied port must not be reported as dead")
            } else if tc.expectListeningAfter {
                try check(c.proxyPort == port && isLocalPortListening(port),
                          "T01/M01/M02(\(tc.id)): expected exact original port \(port) listening, got proxy=\(c.proxy) tcp=\(isLocalPortListening(port))")
            } else {
                try check(c.proxy.isEmpty && !isLocalPortListening(port),
                          "T01(\(tc.id)): unexpected listener left active on \(port): proxy=\(c.proxy)")
            }
            try check(simLive == tc.expectLiveProxyAfter, "T01(\(tc.id)): live proxy state mismatch")
            try check(c.hasServiceProxyRecovery == tc.expectRecoveryAfter,
                      "T01(\(tc.id)): recovery responsibility mismatch: hasServiceRecovery=\(c.hasServiceProxyRecovery)")
            try check((c.staleProxyPort == port) == tc.expectStalePortKept,
                      "T01(\(tc.id)): staleProxyPort mismatch: got=\(c.staleProxyPort) wantKept=\(tc.expectStalePortKept)")
            try check(c.canCleanStaleProxy == tc.expectCanCleanAfter,
                      "T01(\(tc.id)): canCleanStaleProxy mismatch: got=\(c.canCleanStaleProxy) want=\(tc.expectCanCleanAfter)")
            if tc.expectRecoveredNotice {
                try check(c.notice == "已清理失效的系统代理残留。" && c.issue.isEmpty && c.issueKind == .none,
                          "T01(\(tc.id)): expected clean recovery notice, got notice=\(c.notice) issue=\(c.issue)")
            } else {
                try check(c.notice.isEmpty,
                          "T01/M03(\(tc.id)): must not claim recovery succeeded: notice=\(c.notice)")
                try check(c.issueKind == tc.expectIssueKind && c.issue.contains(tc.expectIssueContains),
                          "T01(\(tc.id)): issue mismatch: kind=\(c.issueKind) issue=\(c.issue)")
            }
            if errors.contains(tc.id) {
                try check(completionIssue.contains("已恢复本地监听") && !completionIssue.contains("监听已停止") &&
                          !completionIssue.contains("清理代理残留"), "T01(\(tc.id)): contradictory completion \(completionIssue)")
                try check(!c.issue.contains("监听已停止") && !c.issue.contains("清理代理残留") &&
                          (c.issue.contains("已恢复本地监听") || c.issue.contains("已保留本地监听")) &&
                          c.canRetryProxyRecovery, "T01(\(tc.id)): stale recheck message \(c.issue)")
            }
            if tc.id == "scoped" || tc.id == "unreadable" {
                c.detectStaleLocalProxy()
                try check(c.staleProxyPort == port && c.canCleanStaleProxy, "T01 historical entry lost on reactivation")
                c.qaLiveProxies = { [:] }
                c.detectStaleLocalProxy()
                try check(c.staleProxyPort == 0 && c.issue.isEmpty, "T01 verified clean state did not remove the warning")
            }

            // 对场景 B 额外验证：连续重复执行恢复操作仍返回 residual 且原监听继续保活；待真正清掉运行态后再重试则彻底释放！
            if tc.id == "B-live-only-residual" {
                for round in 1...2 {
                    c.setSystemProxy(false, recover: true)
                    try await wait("B repeat retry \(round)") { !c.proxyChanging }
                    try check(c.hasServiceProxyRecovery && c.staleProxyPort == port && c.proxyPort == port && isLocalPortListening(port),
                              "T01(B) repeat restore \(round) must keep residual port and listener")
                }
                simLive = false
                c.setSystemProxy(false, recover: true)
                try await wait("B final clean restore") { !c.proxyChanging && !c.hasServiceProxyRecovery }
                try check(c.staleProxyPort == 0 && c.issue.isEmpty && c.issueKind == .none,
                          "T01(B) final clean restore must clear stale state")
            }

            if occupiedFD >= 0 {
                close(occupiedFD)
                occupiedFD = -1
            }
            c.qaOverlayState = nil
            if !c.proxy.isEmpty {
                _ = try await reply(c, "proxy", ["on": false])
                try await wait("\(tc.id) teardown listener") { c.proxy.isEmpty }
            }
            c.qaReceive(makeStateFrame(proxy: "", recovery: false, failure: "", residualPort: 0))
            c.clearMessages()
            c.staleProxyPort = 0
        }
    }

    private static func checkUpgradeAndWiFiGuards(_ c: Core) async throws {
        func stateFrame(recovery: Bool, failure: String) -> Fields {
            var frame = c.state
            frame["event"] = "state"
            frame["proxy"] = ""
            frame["sysProxy"] = false
            frame["sysProxyChanging"] = false
            frame["sysProxyRecovery"] = recovery
            frame["sysProxyFailure"] = failure
            frame["sysProxyResidualPort"] = 0
            return frame
        }
        // 1. BUG-04：正在调整后台网络服务期间，readyToRestart 与 readyToRestartExplicit 必须为 false。
        try check(c.readyToRestart, "idle core should be readyToRestart")
        let idle = c.state
        var healthy = stateFrame(recovery: false, failure: "")
        healthy["sysProxy"] = true
        healthy["proxy"] = "127.0.0.1:7891"
        c.qaReceive(healthy)
        try check(!c.readyToRestartExplicit && c.restartBlockMessage.contains("关闭系统代理") &&
                  !c.restartBlockMessage.contains("残留"), "active system proxy is not a recovery failure")
        healthy["tun"] = "utun9"
        healthy["vpn"] = ["phase":"connected"]
        c.qaReceive(healthy)
        try check(["TUN", "系统代理", "企业 VPN"].allSatisfy { c.restartBlockMessage.contains($0) } &&
                  !c.restartBlockMessage.contains("残留"), "restart message must list all active paths")
        c.qaReceive(idle)
        c.networkServiceChanging = true
        try check(!c.readyToRestart && !c.readyToRestartExplicit, "BUG-04: networkServiceChanging must block restart")
        let savedService = c.serviceState, savedFailure = c.tunnelFailure
        c.serviceState = "enabled"
        c.tunnelFailure = "tun_outdated"
        try check(!c.canRepairService && !c.serviceOutdated && !c.serviceSummary.contains("已就绪") &&
                  !c.serviceSummary.contains("更新服务…"), "handoff offered a premature repair")
        c.tunnelFailure = savedFailure
        c.serviceState = savedService
        c.networkServiceChanging = false
        try check(c.readyToRestart, "clearing networkServiceChanging should restore readyToRestart")

        // 2. BUG-03：全部通路已关闭时，关窗遗留的陈旧 traffic.active > 0 不得永久阻塞自动更新。
        c.qaReceive(["event": "traffic", "data": ["active": 7, "at": Int(Date().timeIntervalSince1970), "rate": ["up": 0, "down": 0]]])
        try check(c.readyToRestart, "BUG-03: stale active count with no active transport must not block restart")

        // 3. P2-01 全面验证：系统代理恢复未完成、监听仍在、存在活动连接或代理残留时绝不放行手动重启；
        //    仅在旧服务不兼容且本地监听已停/无活动连接/无残留并经只读核查确认系统代理已解除时放行自救。
        let prevService = c.serviceState
        let prevTunnelFailure = c.tunnelFailure
        let prevLiveProxies = c.qaLiveProxies
        defer {
            c.qaLiveProxies = prevLiveProxies
            c.staleProxyPort = 0
            c.serviceState = prevService
            c.tunnelFailure = prevTunnelFailure
        }

        func stateFrameWith(proxy: String, recovery: Bool, failure: String, residualPort: Int = 0) -> Fields {
            var frame = c.state
            frame["event"] = "state"
            frame["proxy"] = proxy
            frame["sysProxy"] = false
            frame["sysProxyChanging"] = false
            frame["sysProxyRecovery"] = recovery
            frame["sysProxyFailure"] = failure
            frame["sysProxyResidualPort"] = residualPort
            return frame
        }

        // 3a. 当前服务正常 + proxy_unconfirmed + 本地监听仍在 -> 常规与手动均拦截！
        c.serviceState = "enabled"
        c.tunnelFailure = ""
        c.qaLiveProxies = { [:] }
        c.qaReceive(stateFrameWith(proxy: "127.0.0.1:7891", recovery: true, failure: "proxy_unconfirmed"))
        c.qaReceive(["event": "traffic", "data": ["active": 4, "at": Int(Date().timeIntervalSince1970), "rate": ["up": 0, "down": 0]]])
        try check(!c.readyToRestart && !c.readyToRestartExplicit, "P2-01: healthy service with unconfirmed recovery & live listener must block explicit restart")

        // 3b. 当前服务正常 + 确认代理残留（proxy_residual）+ 监听仍在 -> 常规与手动均拦截！
        c.qaReceive(stateFrameWith(proxy: "127.0.0.1:7891", recovery: true, failure: "proxy_residual", residualPort: 7891))
        try check(!c.readyToRestart && !c.readyToRestartExplicit, "P2-01: healthy service with confirmed residual must block explicit restart")

        // 3c. 旧服务（tun_outdated）+ 确认存在代理残留（proxy_residual）+ 监听仍在 -> 必须拦截！
        c.tunnelFailure = "tun_outdated"
        try check(!c.readyToRestart && !c.readyToRestartExplicit, "P2-01: outdated service with confirmed residual & live listener must block explicit restart")

        // 3d. 旧服务 + proxy_unconfirmed + 本地监听仍在 -> 必须拦截，不得提前关闭本地监听！
        c.staleProxyPort = 0
        c.qaReceive(stateFrameWith(proxy: "127.0.0.1:7891", recovery: true, failure: "proxy_unconfirmed"))
        try check(!c.readyToRestart && !c.readyToRestartExplicit, "P2-01: outdated service with active local listener must block explicit restart")

        // 3e. 旧服务 + proxy_unconfirmed + 监听已停，但只读复核发现系统实际代理仍指向本机 127.0.0.1:7891 -> 必须拦截！
        c.qaLiveProxies = { ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 7891] }
        c.qaReceive(stateFrameWith(proxy: "", recovery: true, failure: "proxy_unconfirmed"))
        c.qaReceive(["event": "traffic", "data": ["active": 0, "at": Int(Date().timeIntervalSince1970), "rate": ["up": 0, "down": 0]]])
        try check(!c.readyToRestart && !c.readyToRestartExplicit, "P2-01: outdated service must block explicit restart if live system proxy still points to 127.0.0.1")

        // 3f. 旧服务 + proxy_unconfirmed + 监听已停 + 只读复核确认系统代理已解除（或仅第三方外部 PAC）-> 放行显式重启自救！
        c.qaLiveProxies = { ["ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": "https://corp.example/proxy.pac"] }
        try check(!c.readyToRestart, "P2-01: automatic restart stays conservative during recovery")
        try check(c.readyToRestartExplicit, "P2-01: explicit restart must allow outdated service self-rescue once live proxy verified clear")

        // 3g. 无恢复态但存在真实活动连接（本地监听活跃 + active = 4）-> 常规与手动均拦截！
        c.qaReceive(stateFrameWith(proxy: "127.0.0.1:7891", recovery: false, failure: ""))
        c.qaReceive(["event": "traffic", "data": ["active": 4, "at": Int(Date().timeIntervalSince1970), "rate": ["up": 0, "down": 0]]])
        try check(!c.readyToRestart && !c.readyToRestartExplicit, "P2-01: live listener with active connections must block both restarts")

        // 3h. 统一入口核验：handleSystemProxyControl 在服务待恢复态调用恢复而非开启代理；在确认残留态跳转设置页恢复清理。
        let nav = Navigation()
        c.qaReceive(stateFrameWith(proxy: "", recovery: true, failure: "proxy_residual", residualPort: 7891))
        c.handleSystemProxyControl(enable: true, navigation: nav)
        try check(nav.page == .settings && nav.settingsSearch == "恢复系统代理", "P2-01: residual control must route consistently to settings recovery")
        var retryDispatched = false
        let prevRestoreOverride = c.qaServiceRestoreOverride
        c.qaServiceRestoreOverride = { _, done in
            retryDispatched = true
            done(["data": ["outcome": "clean"]])
        }
        c.qaReceive(stateFrameWith(proxy: "", recovery: true, failure: "proxy_unconfirmed"))
        c.handleSystemProxyControl(enable: true, navigation: nav)
        c.qaServiceRestoreOverride = prevRestoreOverride
        try check(retryDispatched, "P2-01: pending recovery control must dispatch service restore rather than attempting proxy start")

        // 4. MED-03：代理待恢复或存在残留端口期间，不允许触发 Wi-Fi 暂停。
        c.qaReceive(stateFrameWith(proxy: "", recovery: true, failure: "proxy_unconfirmed"))
        try check(!c.canPauseForWiFi, "MED-03: pending proxy recovery must block Wi-Fi pause")
        c.qaReceive(stateFrame(recovery: false, failure: ""))
        c.staleProxyPort = 7891
        try check(!c.canPauseForWiFi, "MED-03: stale proxy port must block Wi-Fi pause")
        try check(!c.needsProxyRecovery && c.canCleanStaleProxy, "historical port without a recovery journal")
        try check(!c.readyToRestart && !c.readyToRestartExplicit, "historical proxy port must block both restart paths")
        let historicalNav = Navigation()
        var starts = 0
        let previousStart = c.qaStartProxy
        c.qaStartProxy = { starts += 1 }
        defer { c.qaStartProxy = previousStart }
        let historicalMenu = StatusMenu(core: c, navigation: historicalNav)
        historicalMenu.menuNeedsUpdate(historicalMenu.menu)
        guard let proxyItem = historicalMenu.menu.item(withTitle: "系统代理（待清理）"), proxyItem.isEnabled else {
            throw Failure.check("historical proxy cleanup missing from the menu")
        }
        historicalMenu.menu.performActionForItem(at: historicalMenu.menu.index(of: proxyItem))
        try check(starts == 0 && historicalNav.page == .settings && historicalNav.settingsSearch == "恢复系统代理",
                  "historical proxy must open cleanup, not start another listener")
        c.setSystemProxy(true)
        try check(starts == 0 && c.staleProxyPort == 7891, "auto takeover must not overwrite an unresolved historical proxy")
        c.qaStartProxy = previousStart

        // 清理测试状态
        c.staleProxyPort = 0
        c.serviceState = prevService
        c.tunnelFailure = prevTunnelFailure
        c.qaReceive(["event": "traffic", "data": ["active": 0, "at": Int(Date().timeIntervalSince1970), "rate": ["up": 0, "down": 0]]])
        try check(c.readyToRestart && c.readyToRestartExplicit, "clearing the residual port must release both guards")
        c.clearMessages()

        // 5. P1-01 总览页「出口与防泄漏检测」前端保护验证
        //    零后台外联、严格按候选首位识别路由（不跳过 DIRECT/REJECT）、代理失败绝不复制直连 IP、切网清空旧结论、异步期间状态变更丢弃过期结果。
        try check(c.leakCheck.isEmpty && !c.leakChecking, "leakCheck must stay idle with zero background traffic")
        try check(LeakCheckFormatter.maskIP("198.51.100.42") == "198.51.•••.42", "IPv4 masking")
        try check(LeakCheckFormatter.maskIP("2001:db8:85a3::8a2e:370:7334") == "2001:db8:••••:7334", "IPv6 masking")
        try check(LeakCheckFormatter.maskIP("") == "", "empty IP masking")
        let jpLabel = LeakCheckFormatter.regionLabel("jp")
        try check(jpLabel.contains("🇯🇵") && jpLabel.contains("日本"), "region flag + localized name: \(jpLabel)")

        var copiedText = ""
        struct CaptureClipboard: ClipboardWriter {
            let onWrite: (String) -> Void
            func write(_ text: String) -> Bool { onWrite(text); return true }
        }
        defer { c.leakCheck = [:]; c.hideLeakIP = false; c.clearMessages() }

        let savedState = c.state
        let someNodeID = c.nodes.first?.id ?? "fixture"
        func injectInternationalCandidates(_ candidates: [String], mode: String = "rule") {
            var frame = savedState
            frame["event"] = "state"
            var config = frame.object("config"), policy = config.object("policy")
            policy["mode"] = mode
            config["policy"] = policy
            frame["config"] = config
            if frame.rows("nodes").isEmpty { frame["nodes"] = [["id":someNodeID,"name":"Fixture"]] }
            var projections = frame.rows("projections")
            if let idx = projections.firstIndex(where: { $0.string("example") == "international" }) {
                projections[idx]["candidates"] = candidates
                frame["projections"] = projections
            }
            c.qaReceive(frame)
        }
        injectInternationalCandidates([someNodeID, "DIRECT"])
        try check(c.leakCheckCurrentRoute == .proxy(someNodeID), "live proxy fixture")
        // 5a. 剪贴板保留原 IP，提示不再复述地址，以免切换隐藏后仍显示在窗口和菜单栏。
        c.leakCheckReportEpoch = c.leakCheckEpoch
        c.leakCheck = [
            "mode": c.mode,
            "routeOutcome": "proxy",
            "nodeID": c.leakCheckCurrentNodeID,
            "tun": c.tun,
            "systemProxy": c.systemProxy,
            "proxyIPv6": c.preferences.bool("proxyIPv6"),
            "exitIP": ["proxyIP": "198.51.100.42", "directIP": "203.0.113.9", "proxyLoc": "JP", "status": "safe", "label": "节点已隔离"]
        ]
        try check(c.leakCopyableExitIP?.ip == "198.51.100.42" && c.leakCopyableExitIP?.isDirect == false, "proxy exit should be copyable as proxy IP")
        c.hideLeakIP = true
        c.copyLeakExitIP(using: CaptureClipboard { copiedText = $0 })
        try check(copiedText == "198.51.100.42", "copy must place raw exit IP into clipboard")
        try check(c.notice.contains("代理出口 IP") && !c.notice.contains("198.51."), "masked notice must not repeat IP")
        c.leakCheck["mode"] = "global"
        try check(c.leakCheckStale && c.leakCopyableExitIP == nil, "a stale proxy IP must not be copyable")
        c.leakCheck["mode"] = c.mode

        // 5b. P1-01 核心：代理路由下代理探测失败但直连成功时，绝不可把直连 IP 暴露给复制或冒充代理出口！
        copiedText = ""
        c.clearMessages()
        c.leakCheck["exitIP"] = ["proxyIP": "", "directIP": "203.0.113.9", "directLoc": "CN", "status": "error", "label": "代理不可达"]
        try check(c.leakCopyableExitIP == nil, "P1-01: proxy failure must disable exit IP copy instead of falling back to directIP")
        c.copyLeakExitIP(using: CaptureClipboard { copiedText = $0 })
        try check(copiedText.isEmpty, "P1-01: copyLeakExitIP must not copy direct IP when proxy probe failed")

        // 5c. 明确直连路由时，可复制直连 IP 并明确标注为直连出口
        injectInternationalCandidates(["DIRECT", someNodeID])
        c.leakCheckReportEpoch = c.leakCheckEpoch
        c.leakCheck = [
            "mode": c.mode, "routeOutcome": "direct", "nodeID": "",
            "tun": c.tun, "systemProxy": c.systemProxy, "proxyIPv6": c.preferences.bool("proxyIPv6"),
            "exitIP": ["directIP": "203.0.113.9", "status": "direct"]
        ]
        try check(c.leakCopyableExitIP?.ip == "203.0.113.9" && c.leakCopyableExitIP?.isDirect == true, "direct route should label copyable IP as direct")
        c.hideLeakIP = false
        c.copyLeakExitIP(using: CaptureClipboard { copiedText = $0 })
        try check(copiedText == "203.0.113.9" && c.notice.contains("直连出口 IP"), "direct copy must clearly label direct IP")
        c.hideLeakIP = true
        try check(!c.notice.contains("203.0."), "copy before hiding must not leave a direct address visible")

        // 5d. REJECT 路由不得复制任何 IP
        copiedText = ""
        injectInternationalCandidates(["REJECT", someNodeID])
        c.leakCheckReportEpoch = c.leakCheckEpoch
        c.leakCheck = ["mode": c.mode, "nodeID": "", "tun": c.tun, "systemProxy": c.systemProxy,
                       "proxyIPv6": c.preferences.bool("proxyIPv6"), "exitIP": ["directIP": "203.0.113.9"]]
        c.leakCheck["routeOutcome"] = "reject"
        try check(!c.leakCheckStale && c.leakCopyableExitIP == nil, "reject route must not offer copyable IP")

        // 5e. 候选顺序识别：DIRECT 优先、REJECT 优先时绝不跳过首位选取后面的代理节点！
        injectInternationalCandidates(["VPN"], mode: "direct")
        try check(c.mode=="direct" && c.leakCheckCurrentRoute == .vpn, "company grant must override direct mode in the UI")
        injectInternationalCandidates(["DIRECT", someNodeID])
        try check(c.leakCheckCurrentRoute == .direct && c.leakCheckCurrentNodeID.isEmpty, "P1-01 UI: DIRECT before proxy must resolve to .direct")
        injectInternationalCandidates(["REJECT", someNodeID])
        try check(c.leakCheckCurrentRoute == .reject && c.leakCheckCurrentNodeID.isEmpty, "P1-01 UI: REJECT before proxy must resolve to .reject")
        if !c.nodes.isEmpty {
            injectInternationalCandidates([someNodeID, "DIRECT"])
            try check(c.leakCheckCurrentRoute == .proxy(someNodeID), "P1-01 UI: proxy before DIRECT must resolve to .proxy")
        }
        var restoredFrame = savedState
        restoredFrame["event"] = "state"
        c.qaReceive(restoredFrame)

        // 5f. 切网后必须清空旧检测结果，且模式/IPv6 变更触发 leakCheckStale
        c.leakCheckReportEpoch = c.leakCheckEpoch
        c.leakCheck = [
            "mode": c.mode,
            "routeOutcome": c.leakCheckCurrentRoute.wireValue,
            "nodeID": c.leakCheckCurrentNodeID,
            "tun": c.tun,
            "systemProxy": c.systemProxy,
            "proxyIPv6": c.preferences.bool("proxyIPv6"),
            "exitIP": ["proxyIP": "198.51.100.42", "status": "safe"]
        ]
        try check(!c.leakCheckStale, "fresh leakCheck snapshot must not be stale")
        c.leakCheck["mode"] = c.mode == "rule" ? "global" : "rule"
        try check(c.leakCheckStale && c.leakCopyableExitIP == nil, "stale report must not be copyable")
        c.leakCheck["mode"] = c.mode
        c.leakCheck["proxyIPv6"] = !c.preferences.bool("proxyIPv6")
        try check(c.leakCheckStale, "IPv6 setting mismatch must mark leakCheck stale")
        c.invalidateLeakCheck(clear: true)
        try check(c.leakCheck.isEmpty, "P1-01: network change must clear stale leakCheck report")

        // 5g. P1-01 异步防覆盖：检测请求在途期间切换网络/状态，迟到的旧结果必须被丢弃不得覆盖新状态！
        var deferredCallback: ((Fields) -> Void)?
        c.qaLeakCheckOverride = { done in deferredCallback = done }
        defer { c.qaLeakCheckOverride = nil }
        c.runLeakCheck()
        try check(c.leakChecking && deferredCallback != nil, "runLeakCheck should start async request")
        c.invalidateLeakCheck(clear: true) // 模拟检测在途切网
        deferredCallback?(["data": [
            "mode": c.mode,
            "routeOutcome": "proxy",
            "nodeID": c.leakCheckCurrentNodeID,
            "exitIP": ["proxyIP": "198.51.100.99", "status": "safe"]
        ]])
        try check(!c.leakChecking && c.leakCheck.isEmpty, "P1-01: stale async leakCheck response after network change must be discarded")
        // 正常未变更场景回包应正常落地
        deferredCallback = nil
        c.runLeakCheck()
        deferredCallback?(["data": [
            "mode": c.mode,
            "routeOutcome": c.leakCheckCurrentRoute.wireValue,
            "nodeID": c.leakCheckCurrentNodeID,
            "tun": c.tun,
            "systemProxy": c.systemProxy,
            "proxyIPv6": c.preferences.bool("proxyIPv6"),
            "exitIP": ["proxyIP": "198.51.100.88", "status": "safe"]
        ]])
        try check(!c.leakChecking && c.leakCheck.object("exitIP").string("proxyIP") == "198.51.100.88" && !c.leakCheckStale,
                  "fresh async leakCheck response must populate cleanly")
        c.qaLeakCheckOverride = nil

        // 5h. 隐私打码按钮与复制解耦、表单错误隔离及页面快捷键/弹窗唤醒顺序
        c.leakCheck["exitIP"] = ["proxyIP": "", "directIP": "203.0.113.9", "status": "error"]
        c.leakCheck["mode"] = c.mode == "rule" ? "global" : "rule"
        try check(c.leakCheckStale && c.leakCopyableExitIP == nil && c.leakHasVisibleIP,
                  "stale or proxy-failed report with visible direct IP must still allow privacy masking")
        // 表单错误与主窗口全局告警严格隔离
        c.setIssue("系统代理恢复尚未完成", kind: .proxyRecovery)
        c.sheetActive = true
        c.qaReceive(["event": "response", "op": "editRule", "error": "invalid"])
        try check(c.issue == "系统代理恢复尚未完成" && c.issueKind == .proxyRecovery && !c.sheetIssue.isEmpty,
                  "sheet RPC failure must write to sheetIssue without overwriting main window global issue")
        c.sheetActive = false
        c.sheetIssue = ""
        c.clearMessages()
        // NoticeTone 自动区分负向提示
        c.notice = "当前端口为自动分配，未开启系统代理前未复制终端命令。"
        try check(c.noticeTone == .warning, "warning notice must use warning tone instead of green check")
        c.notice = "已保存本地规则。"
        try check(c.noticeTone == .success, "normal confirmation notice must use success tone")
        // ⌘1–⌘6 顺序与侧边栏完全一致（⌘3 企业 VPN，⌘4 订阅）
        try check(Array(Page.allCases.prefix(6)) == Page.primarySidebar,
                  "Page.allCases shortcut order must match sidebar primary order")
        // Navigation.present 必须先关闭菜单、拉起主窗口，再打开引导 Sheet
        let testNav = Navigation()
        var closedMenu = false
        var broughtForward = false
        testNav.closeMenu = { closedMenu = true }
        testNav.bringForward = { broughtForward = true }
        testNav.present(.tunSetup)
        try check(closedMenu && broughtForward && testNav.editor == .tunSetup,
                  "Navigation.present(.tunSetup) must close menu and bring window forward")

        // 5i. VPN 连接异常（.error）状态下：菜单栏同时提供「重新连接…」与「断开连接」，
        // 点击「断开连接」经真实内核执行 disconnect 将异常清回未连接，且在 TUN 等待恢复期间仍允许断开清异常。
        let errSavedState = c.state
        var errObserved = [String]()
        let prevAfter = c.qaAfterResponse
        c.qaAfterResponse = { frame in
            errObserved.append(frame.string("op"))
            prevAfter?(frame)
        }
        defer {
            c.qaAfterResponse = prevAfter
            c.qaReceive(errSavedState)
        }
        let errMenu = StatusMenu(core: c, navigation: Navigation())
        for tunWait in [false, true] {
            errObserved = []
            var errFrame = errSavedState
            var errCfg = errFrame.object("config")
            let errProfileID = "corp-err"
            errCfg["profiles"] = [["id": errProfileID, "name": "Corp", "type": "easyconnect", "gateway": "https://vpn.example.test"]]
            errCfg["current"] = errProfileID
            errFrame["event"] = "state"
            errFrame["config"] = errCfg
            errFrame["tun"] = tunWait ? "utun9" : ""
            errFrame["tunChanging"] = tunWait
            errFrame["tunRefreshing"] = tunWait
            errFrame["vpn"] = ["phase": "error", "profile": errProfileID, "failure": "network"]
            c.qaReceive(errFrame)
            errMenu.menuNeedsUpdate(errMenu.menu)
            let reconnectItem = errMenu.menu.item(withTitle: "重新连接…")
            let disconnectItem = errMenu.menu.item(withTitle: "断开连接")
            try check(reconnectItem != nil && disconnectItem != nil,
                      "VPN error state menu must offer both 重新连接… and 断开连接 (tunWait=\(tunWait))")
            try check(reconnectItem?.isEnabled == !tunWait && disconnectItem?.isEnabled == true,
                      "VPN error state disconnect must stay enabled during TUN wait while reconnect is disabled")
            if let item = disconnectItem {
                errMenu.menu.performActionForItem(at: errMenu.menu.index(of: item))
            }
            _ = try await reply(c, "snapshot")
            try check(errObserved.contains("disconnect") && c.phase == .off && c.effectivePhase == .off && c.lastError.isEmpty,
                      "clicking 断开连接 in VPN error state must execute disconnect and clear error state (tunWait=\(tunWait), ops=\(errObserved))")
        }
    }
}
