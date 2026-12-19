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

    static func checkReviews(_ c:Core) async throws {
        try check(NSApp.activationPolicy() == .prohibited && c.proxy.isEmpty && !c.tun,"review isolation")
        for feed in c.feeds {_=try await reply(c,"deleteFeed",["id":feed.id])}
        let nav=Navigation()
        let nodes=(1...18).map{"  - {name: 模拟节点 \($0), type: trojan, server: 127.0.0.1, port: 4444, password: mock, udp: \($0==1), skip-cert-verify: true}"}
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
        let f=c.feeds[0], r=SubscriptionReview(f)
        try check(!r.strict && r.count==18 && r.certificate?.contains("18 个节点")==true && r.skipped==5 &&
                  r.groups[.accepted]?.count==2 && r.groups[.local]?.count==1 && r.groups[.control]?.count==1 &&
                  r.groups[.dns]?.count==1 && !r.lines.joined().contains("ignored-value"),"compatibility categories")
        let old:Fields=["skipped":7,"nodes":18,"issues":["已忽略 mixed-port","已忽略 mode","已忽略 dns","已忽略 log-level","已忽略 allow-lan","已忽略 external-controller","已忽略未支持的顶层配置"]]
        let legacy=SubscriptionReview(old)
        try check(legacy.skipped==7 && legacy.groups.count==7 && legacy.groups[.mode] != nil && legacy.groups[.port] != nil &&
                  SubscriptionReview.Section.local.action==nil && SubscriptionReview.Section.control.action==nil,"historic record, no unsafe action")
        SubscriptionReview.Section.port.open(nav,feed:f)
        try check(nav.page == .settings && nav.settingsSearch=="系统代理转发端口","port settings link")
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
}
