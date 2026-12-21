import AppKit

// QA-only startup, no application delegate, status item, preferences, network
// service, system proxy or external traffic. The signed child uses a fresh HOME.
extension NativeChecks {
    static func offlineRoutes(authentication:Bool=false) {
        DispatchQueue.global().asyncAfter(deadline:.now()+35) {
            FileHandle.standardError.write(Data("Offline route test timed out\n".utf8))
            exit(1)
        }
        Task { @MainActor in
            let c=Core()
            var status:Int32=1
            do {
                try check(Brand.bundleID=="local.lanvia.qa","unexpected QA identity")
                c.launch()
                try await wait("offline core"){c.ready}
                if authentication { try await checkVerification(c) }
                else {
                    try await checkRouting(c)
                    try await checkReviews(c)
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
            guard let list=items.first(where:{$0.title.hasPrefix(group+"　")})?.submenu,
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
        try check(menu.menu.item(withTitle:"TUN")?.toolTip==c.tunnelHelp,"TUN menu guidance")
        try check(NetworkSetup.repairable("tun_identity") && !NetworkSetup.repairable("tun_other_tunnel") && !NetworkSetup.repairable("tun_dns_scope"),"service repair guidance")
        try check(NetworkSetup.summary("approval").contains("登录项") && NetworkSetup.summary("missing").contains("应用程序"),"service status guidance")
        // A local numeric exception must not change the subscription's MATCH
        // choice or cause unrelated hostnames to resolve for this rule.
        try select("漏网之鱼","直连","节点选择")
        try await wait("direct numeric fallback"){c.choice=="DIRECT"}
        let before=try await inspect("1.1.1.1")
        try check(before.strings("path")==[final,"DIRECT"],"literal IP default")
        let ipRule:Fields=["kind":"IP-CIDR","value":"1.1.1.1/32","target":pick,"noResolve":true]
        _=try await reply(c,"editRule",["name":"save","generation":c.state.number("generation"),"position":1,"rules":[ipRule]])
        let after=try await inspect("1.1.1.1"), other=try await inspect("1.1.1.2"), unrelated=try await inspect("other.test")
        try check(after.strings("path")==[pick,second] && other.strings("path")==[final,"DIRECT"] &&
                  unrelated.strings("path")==[final,"DIRECT"] && !unrelated.bool("needsIP") && c.choice=="DIRECT",
                  "numeric exception must be local and leave MATCH alone")
    }
}
