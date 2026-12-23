import AppKit
import SwiftUI

extension NativeChecks {
    // Use only in-process events to a nonactivating test panel outside all
    // screens. Never post events to the OS, move the pointer or focus a window.
    private static func pressReview(_ window:NSWindow,_ x:CGFloat,_ y:CGFloat) throws {
        guard NSApp.activationPolicy() == .prohibited, !window.isKeyWindow,
              NSScreen.screens.allSatisfy({!window.frame.intersects($0.frame)})
        else {throw Failure.check("unsafe UI fixture")}
        for kind in [NSEvent.EventType.leftMouseDown,.leftMouseUp] {
            guard let event=NSEvent.mouseEvent(with:kind,location:NSPoint(x:x,y:y),modifierFlags:[],
                timestamp:ProcessInfo.processInfo.systemUptime,windowNumber:window.windowNumber,
                context:nil,eventNumber:0,clickCount:1,pressure:1) else {throw Failure.check("review click")}
            window.sendEvent(event)
        }
    }

    static func reviewWindow<V:View>(_ view:V,_ core:Core,_ nav:Navigation,_ file:String) async throws -> NSWindow {
        let host=NSHostingView(rootView:view.font(TypeScale.body.font).foregroundStyle(Ink.primary)
            .environmentObject(core).environmentObject(nav))
        let left=NSScreen.screens.map{$0.frame.minX}.min() ?? 0
        let win=NSPanel(contentRect:NSRect(x:left-3200,y:-3200,width:512,height:482),styleMask:[.borderless,.nonactivatingPanel],
                         backing:.buffered,defer:false)
        win.hidesOnDeactivate=false
        win.collectionBehavior=[.transient,.ignoresCycle]
        win.alphaValue=0.001
        win.contentView=host
        win.setFrameOrigin(NSPoint(x:left-3200,y:-3200))
        try check(win.frame.maxX<left,"panel must be offscreen")
        win.orderBack(nil)
        for _ in 0..<3 {
            host.layoutSubtreeIfNeeded()
            win.setContentSize(host.fittingSize)
            win.displayIfNeeded()
            try await settle(80)
        }
        try check(!win.isKeyWindow && win.frame.maxX<left && win.frame.width>=512 && win.frame.height>120,"hidden review window "+file)
        try await paired(win,file)
        return win
    }

    // Measure the actual scroll document with all cards present. Testing
    // only the window's fitting size misses overflow inside a ScrollView.
    private static func checkOverviewLayout(_ c:Core, empty:Fields) async throws {
        let original=c.state
        let issue=c.issue
        var frame=original, config=original.object("config")
        var feeds=config.rows("feeds")
        try check(!feeds.isEmpty && !c.nodes.isEmpty,"overview data")
        feeds[0]["name"]="长名称的示例订阅，用于检查窄窗口下的横向布局"
        feeds[0]["usage"]=["total":268435456000,"download":36909875200,"expires":Int(Date().timeIntervalSince1970)+86400]
        config["feeds"]=feeds
        frame["config"]=config
        c.qaReceive(frame)
        defer {c.qaReceive(original);c.issue=issue}
        let nav=Navigation()
        let host=NSHostingView(rootView:RootView().environmentObject(c).environmentObject(c.meter).environmentObject(nav))
        host.sizingOptions=[]
        host.safeAreaRegions=[]
        let left=NSScreen.screens.map{$0.frame.minX}.min() ?? 0
        let origin=NSPoint(x:left-3200,y:-3200)
        let panel=NSPanel(contentRect:NSRect(origin:origin,size:WindowZoom.base),styleMask:[.borderless,.nonactivatingPanel],
                          backing:.buffered,defer:false)
        panel.hidesOnDeactivate=false
        panel.collectionBehavior=[.transient,.ignoresCycle]
        panel.alphaValue=0.001
        panel.contentView=host
        defer {panel.orderOut(nil);panel.contentView=nil}
        func overview(_ view:NSView)->NSScrollView? {
            if let scroll=view as? NSScrollView,scroll.bounds.width>600 {return scroll}
            for child in view.subviews {if let found=overview(child) {return found}}
            return nil
        }
        let sizes=[WindowZoom.base,NSSize(width:1036,height:679),NSSize(width:912,height:705),NSSize(width:1152,height:754),WindowZoom.base,WindowZoom.base]
        for (index,size) in sizes.enumerated() {
            if index==sizes.count-2 {c.issue="系统代理需要恢复，请检查网络设置。"}
            if index==sizes.count-1 {
                c.issue=""
                c.qaReceive(empty)
                try check(c.nodes.isEmpty && !c.networkActive && c.leakCheck.isEmpty,"empty overview fixture")
            }
            panel.setFrame(NSRect(origin:origin,size:size),display:false)
            try check(panel.frame.maxX<left && !panel.isKeyWindow,"overview fixture isolation")
            panel.orderBack(nil)
            host.layoutSubtreeIfNeeded()
            try await settle()
            host.layoutSubtreeIfNeeded()
            guard let scroll=overview(host),let doc=scroll.documentView else {throw Failure.check("missing overview scroll view")}
            let clip=scroll.contentView.bounds.size, content=doc.frame.size
            let visible=scroll.convert(scroll.bounds,to:host)
            try check(host.bounds.insetBy(dx:-0.5,dy:-0.5).contains(visible) && content.height>400,
                      "unexpected overview bounds \(size) \(clip) \(content)")
            try check(content.width<=clip.width+0.5 && content.height<=clip.height+0.5,
                      "overview overflow at \(size), visible \(clip), content \(content)")
            try check(!scroll.hasHorizontalScroller && scroll.horizontalScrollElasticity != .allowed &&
                      scroll.verticalScrollElasticity != .allowed,"unexpected overview bounce at \(size)")
            if index==0 || index==sizes.count-1 {
                // Exercise the visible button in the minimum window both with
                // nodes and with no subscription, without sending a real probe.
                try check(!c.leakChecking && c.leakCheck.isEmpty,"unexpected initial check")
                let direct = c.nodes.isEmpty
                let route = c.leakCheckCurrentRoute
                try check(direct ? route == .direct : !route.nodeID.isEmpty, "unexpected overview route")
                let result: Fields = [
                    "mode":c.mode, "routeOutcome":route.wireValue, "nodeID":route.nodeID, "tun":c.tun,
                    "systemProxy":c.systemProxy, "proxyIPv6":c.preferences.bool("proxyIPv6"),
                    "elapsedMs":180, "nodeName":direct ? "" : c.name(route.nodeID),
                    "exitIP":["status":direct ? "direct" : "ready","label":direct ? "直连出口" : "节点可达",
                              "proxyIP":direct ? "" : "198.51.100.5","directIP":"203.0.113.8"],
                    "dns":["status":direct ? "direct" : "ready","label":direct ? "本地解析" : "未接管本机",
                           "directDNS":"203.0.113.53","proxyDNS":direct ? "" : "198.51.100.53","method":direct ? "" : "tcp"],
                    "ipv6":["status":direct ? "direct" : "configured","label":direct ? "IPv6 不可达" : "已配置锁 IPv4"],
                    "webrtc":["status":direct ? "direct" : "ready","label":direct ? "直连 UDP" : "节点可达",
                              "directStunIP":"203.0.113.8","proxyStunIP":direct ? "" : "198.51.100.5"]
                ]
                var requests = 0
                c.qaLeakCheckOverride = { done in requests += 1; done(["data":result]) }
                defer {c.qaLeakCheckOverride=nil;c.invalidateLeakCheck()}
                for attempt in 1...2 {
                    try pressReview(panel, size.width-67, size.height-(direct ? 326 : 362))
                    try await wait("manual exit check with \(c.nodes.count) nodes"){requests == attempt}
                    try await settle()
                    try check(!c.leakChecking && c.leakCopyableExitIP?.isDirect == direct,"unexpected exit result")
                    try check(doc.frame.width<=clip.width+0.5 && doc.frame.height<=clip.height+0.5,"exit result overflow")
                }
            }
        }
        try await checkWiFiCancellation(c, nav, panel)
    }

    // Exercise both SwiftUI alert presenters on the existing offscreen panel.
    // Trigger only the QA application's own Cancel button, without OS input.
    private static func checkWiFiCancellation(_ c: Core, _ nav: Navigation, _ panel: NSPanel) async throws {
        func buttons(_ view: NSView) -> [NSButton] {
            if let button = view as? NSButton { return [button] }
            return view.subviews.flatMap(buttons)
        }
        func cancelButton() -> NSButton? {
            for window in NSApp.windows where window.isVisible {
                guard let view = window.contentView else { continue }
                let actions = buttons(view)
                if actions.contains(where: { $0.title == "暂停并登录" }) {
                    return actions.first(where: { $0.title == "取消" })
                }
            }
            return nil
        }
        func cancelLogin() async throws {
            nav.requestWiFiLogin()
            try await wait("Wi-Fi confirmation") { cancelButton() != nil }
            cancelButton()?.performClick(nil)
            try await wait("cancel Wi-Fi confirmation") { !nav.confirmWiFiLogin && cancelButton() == nil }
            try check(nav.page == .subscriptions && c.wifiPause == nil, "cancel changed page or paused traffic")
        }
        nav.page = .subscriptions
        nav.edit(.feed, ["name":"draft"])
        try await wait("subscription editor") { nav.subscriptionInput != nil && panel.attachedSheet != nil }
        try await settle(350)
        guard let field = nav.subscriptionInput, let editor = field.cell?.fieldEditor(for: field) as? NSTextView
        else { throw Failure.check("missing subscription field editor") }
        let address = "https://draft.example.test/test-value"
        _ = editor.shouldChangeText(in: NSRange(location: 0, length: 0), replacementString: address)
        try check(field.address == address && !field.stringValue.contains("test-value"), "masked subscription draft")
        try await cancelLogin()
        try check(panel.attachedSheet != nil && nav.editor == .feed && nav.subscriptionInput === field &&
                  field.address == address, "cancel discarded the masked subscription address")
        nav.dismiss()
        try await wait("dismiss subscription editor") { panel.attachedSheet == nil }
        try await cancelLogin()
    }

    static func checkReviews(_ c:Core) async throws {
        try check(NSApp.activationPolicy() == .prohibited && c.proxy.isEmpty && !c.tun,"review isolation")
        for feed in c.feeds {_=try await reply(c,"deleteFeed",["id":feed.id])}
        try await wait("empty overview"){c.feeds.isEmpty && c.nodes.isEmpty}
        let emptyOverview=c.state
        let nav=Navigation()
        // A rejected first downgrade leaves zero exceptions in the installed
        // feed. The real confirmation sheet must still let the user opt in.
        let baseline="proxies:\n  - {name: Edge, type: trojan, server: edge.example.test, port: 443, password: mock, network: grpc, grpc-opts: {grpc-service-name: test1}}\nrules:\n  - MATCH,Edge\n"
        let item=try await reply(c,"previewFile",["name":"证书测试","text":baseline]).object("data")
        let cleanID=try await reply(c,"applyPreview",["id":item.string("token")]).string("data")
        try await wait("feed without exceptions"){c.feeds.first?.id==cleanID}
        let clean=c.feeds[0]
        let changed=baseline.replacingOccurrences(of:"password: mock",with:"password: mock, skip-cert-verify: true")
        let risk=try await reply(c,"previewFile",["id":cleanID,"name":"证书测试","text":changed]).object("data")
        try check(risk.number("tlsDowngraded")==1 && clean.number("requestedSkip")==0,"first TLS exception")
        _=try await reply(c,"discard")
        let early=try await reviewWindow(CertificateEditor(feed:clean),c,nav,"review-first-strict")
        defer {early.orderOut(nil)}
        try pressReview(early,450,38)
        try await wait("strict before first exception"){c.feeds.first?.bool("strictTLS")==true}
        early.orderOut(nil)
        let retry=try await reply(c,"previewFile",["id":cleanID,"name":"证书测试","text":changed]).object("data")
        try check(retry.number("tlsDowngraded")==0 && retry.object("feed").bool("strictTLS"),"strict retry")
        _=try await reply(c,"applyPreview",["id":retry.string("token")])
        try await wait("exception suppressed"){c.feeds.first?.number("requestedSkip")==1 && c.nodes.first?.bool("insecure")==false}
        try await checkReplacedExit(c, id:cleanID, source:changed)
        _=try await reply(c,"deleteFeed",["id":cleanID])
        let nodes=(1...18).map { index in
            let transport = index == 1 ? ", network: grpc, grpc-opts: {grpc-service-name: private-demo}" : ""
            return "  - {name: 模拟节点 \(index), type: trojan, server: 127.0.0.1, port: 4444, password: mock, udp: \(index==1), skip-cert-verify: true\(transport)}"
        }
        let source="""
        mixed-port: 8095
        allow-lan: true
        unknown-setting: ignored-value
        mode: rule
        log-level: debug
        external-controller: 127.0.0.1:9876
        dns: {}
        proxies:
        """+"\n"+nodes.joined(separator:"\n")+"\n"+"""
        proxy-groups:
          - {name: 节点选择, type: select, proxies: [模拟节点 1, 模拟节点 2]}
          - {name: 全球直连, type: select, proxies: [DIRECT]}
        rules:
          - DOMAIN-SUFFIX,go.jp,全球直连
          - DOMAIN-SUFFIX,*.JMA.Go.Jp.,节点选择
          - DOMAIN-KEYWORD,google,节点选择
          - DOMAIN,dl.google.com,全球直连
          - DOMAIN-SUFFIX,hiwifi.com,节点选择
          - DOMAIN-SUFFIX,hiwifi.com,全球直连
          - DOMAIN-SUFFIX,blocked.test,REJECT
          - DOMAIN,sub.blocked.test,全球直连
          - MATCH,DIRECT
        """
        let preview=try await reply(c,"previewFile",["name":"本地示例","text":source]).object("data")
        let id=try await reply(c,"applyPreview",["id":preview.string("token")]).string("data")
        try await wait("review fixture"){c.feeds.first?.id==id && c.nodes.count==18}
        let labels=c.nodes.map { Format.transport($0) }
        try check(labels.filter{$0=="Trojan · gRPC"}.count==1 && labels.filter{$0=="Trojan"}.count==17,
                  "gRPC and plain TLS nodes must remain distinguishable")
        let failure=ProbeReport.reason("probe_grpc")
        try check(failure.label=="gRPC 失败" && failure.advice.contains("服务名"),"gRPC troubleshooting")
        try await checkOverviewLayout(c,empty:emptyOverview)
        let f=c.feeds[0], r=SubscriptionReview(f)
        try check(!r.strict && r.count==18 && r.certificate?.contains("18 个节点")==true && r.skipped==5 &&
                  r.groups[.accepted]?.count==2 && r.groups[.local]?.count==1 && r.groups[.control]?.count==1 &&
                  r.groups[.dns]?.count==1 && !r.lines.joined().contains("ignored-value"),"compatibility categories")
        let old:Fields=["skipped":7,"nodes":18,"issues":["已忽略 mixed-port","已忽略 mode","已忽略 dns","已忽略 log-level","已忽略 allow-lan","已忽略 external-controller","已忽略未支持的顶层配置"]]
        let legacy=SubscriptionReview(old)
        try check(legacy.skipped==7 && legacy.groups.count==7 && legacy.groups[.mode] != nil && legacy.groups[.port] != nil &&
                  SubscriptionReview.Section.local.action==nil && SubscriptionReview.Section.control.action==nil,"historic record, no unsafe action")
        SubscriptionReview.Section.port.open(nav,feed:f)
        try check(nav.page == .settings && nav.settingsSearch=="本地代理端口","port settings link")
        SubscriptionReview.Section.dns.open(nav,feed:f)
        try check(nav.editor == .lan,"DNS settings link")
        nav.dismiss()
        let report=SubscriptionCompatibility(feed:f,initiallyExpanded:true){}.padding(16).frame(width:692).background(Ink.page)
        let reportWindow=try await reviewWindow(report,c,nav,"review-subscription")
        reportWindow.orderOut(nil)
        let details=try await reply(c,"reviewTLS",["id":id,"generation":c.state.number("generation"),"query":["offset":0,"limit":50]]).object("data")
        try check(details.number("count")==18 && details.strings("names")==c.nodes.map(\.label),"affected node names")
        let certWindow=try await reviewWindow(CertificateEditor(feed:f),c,nav,"review-certificates")
        try check(c.nodes.allSatisfy{$0.bool("insecure")},"viewing confirmation changed TLS")
        defer {certWindow.orderOut(nil)}
        try pressReview(certWindow,450,38)
        try await wait("effective certificates"){c.feeds.first?.bool("strictTLS")==true && c.nodes.allSatisfy{!$0.bool("insecure")}}
        try check(c.state.string("undoStrict")==id,"undo would silently disable certificate verification")
        let replacement=try await reply(c,"previewFile",["id":id,"name":"本地示例","text":source]).object("data")
        let status=SubscriptionReview(replacement.object("feed"))
        try check(status.strict && status.certificate?.contains("已对 18 个")==true,"strict replacement preview")
        _=try await reply(c,"discard")
        let conflicts=try await reply(c,"previewExceptions",["query":["limit":40]]).object("data")
        let rows=conflicts.rows("rows")
        try check(rows.count==4 && rows.map{$0.string("kind")}==["specific","specific","manual",""] && rows[3].id.isEmpty,"suggested vs manual")
        try check(rows[0].string("value")=="jma.go.jp","wildcard must use the canonical matching scope")
        var selection=ConflictSelection()
        try check(selection.ids.isEmpty && !selection.accepts(rows[3]),"unselected by default")
        selection.set(rows[0],true);selection.set(rows[0],true);selection.set(rows[3],true)
        try check(selection.ids==[rows[0].id],"invalid or duplicate choice")
        let editor=try await reviewWindow(ConflictEditor(original:[:]),c,nav,"review-conflicts")
        try check(c.state.number("exceptionCount")==0,"preview should not act")
        defer {editor.orderOut(nil)}
        try pressReview(editor,42,editor.frame.height-124)
        try await settle()
        try pressReview(editor,440,38)
        try await settle()
        if let host=editor.contentView {editor.setContentSize(host.fittingSize)}
        try await paired(editor,"review-confirmation")
        let plan=try await reply(c,"reviewExceptionChanges",["generation":conflicts.number("generation"),"name":"applyExceptions","ids":selection.ids]).object("data")
        try check(!plan.string("digest").isEmpty && plan.rows("rows").map(\.id)==selection.ids && c.state.number("exceptionCount")==0,"combined preview")
        try pressReview(editor,450,38)
        try await wait("one exception"){c.state.number("exceptionCount")==1}
        let udp=try await reply(c,"match",["destination":["host":"a.jma.go.jp","port":443,"network":"udp"]]).object("data")
        try check(udp.string("source")=="local" && udp.strings("path")==rows[0].strings("nextUDP"),"UDP as previewed")
        let removed=try await reviewWindow(ConflictEditor(original:["active":true]),c,nav,"review-removal")
        defer {removed.orderOut(nil)}
        try pressReview(removed,42,removed.frame.height-124)
        try await settle()
        try pressReview(removed,440,38)
        try await settle()
        try pressReview(removed,450,38)
        try await wait("remove exception"){c.state.number("exceptionCount")==0}
        _=try await reply(c,"undo")
        try await wait("undo removal"){c.state.number("exceptionCount")==1}
        _=try await reply(c,"undo")
        try await wait("undo exceptions"){c.state.number("exceptionCount")==0}
        try check(c.feeds[0].bool("strictTLS"),"rule undo touched certificate choice")
        print("Offline · compatibility, TLS confirmation, conflict preview, manual choice, exception, UDP and undo passed")
    }

    private static func checkReplacedExit(_ c:Core, id:String, source:String) async throws {
        let node = c.leakCheckCurrentNodeID
        try check(!node.isEmpty && node == c.nodes.first?.id, "selected gRPC node")
        var finish: ((Fields) -> Void)?
        c.qaLeakCheckOverride = { finish = $0 }
        defer { c.qaLeakCheckOverride = nil; c.invalidateLeakCheck() }
        let response:Fields = ["data": [
            "mode":c.mode, "nodeID":node, "routeOutcome":"proxy", "tun":c.tun, "systemProxy":c.systemProxy,
            "proxyIPv6":c.preferences.bool("proxyIPv6"), "exitIP":["proxyIP":"198.51.100.22","status":"safe"]
        ]]
        func replace(_ text:String) async throws {
            let generation = c.state.number("generation")
            let p = try await reply(c,"previewFile",["id":id,"name":"证书测试","text":text]).object("data")
            _ = try await reply(c,"applyPreview",["id":p.string("token")])
            try await wait("subscription applied"){c.state.number("generation") != generation}
            try check(c.leakCheckCurrentNodeID == node,"the replacement must preserve the selected ID")
        }
        c.runLeakCheck()
        finish?(response)
        try check(c.leakCopyableExitIP?.ip=="198.51.100.22","fresh exit")
        try await replace(source)
        try check(c.leakCopyableExitIP?.ip=="198.51.100.22","identical configuration invalidated the exit")
        let moved = source.replacingOccurrences(of:"edge.example.test",with:"next.example.test")
        try await replace(moved)
        try check(c.leakCheck.isEmpty && c.leakCopyableExitIP == nil, "same label retained old server result")
        finish = nil
        c.runLeakCheck()
        try check(finish != nil && c.leakChecking,"held exit request")
        try await replace(moved.replacingOccurrences(of:"test1",with:"test2"))
        finish?(response)
        try check(!c.leakChecking && c.leakCheck.isEmpty && c.leakCopyableExitIP == nil,"late gRPC result restored")
    }
}
