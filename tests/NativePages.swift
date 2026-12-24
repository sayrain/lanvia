import Foundation
import AppKit
import SwiftUI

extension NativeChecks {
    static func settle(_ ms:UInt64=135) async throws {
        try await Task.sleep(nanoseconds:ms*1_000_000)
    }
    static func reply(_ c:Core,_ operation:String, _ fields:Fields=[:]) async throws -> Fields {
        var data:Fields?
        c.send(operation,fields){data=$0}
        try await wait(operation){data != nil}
        guard let result=data,result["error"]==nil else {throw Failure.check(operation+" failed")}
        return result
    }
    static func drawButton(_ button:NSStatusBarButton,scale:Int)throws{
        let frame=button.bounds
        guard frame.width>0 && frame.height>0,let rep=NSBitmapImageRep(bitmapDataPlanes:nil,pixelsWide:Int(frame.width)*scale,pixelsHigh:Int(frame.height)*scale,bitsPerSample:8,samplesPerPixel:4,hasAlpha:true,isPlanar:false,colorSpaceName:.deviceRGB,bytesPerRow:0,bitsPerPixel:0) else {throw Failure.check("status display size")}
        rep.size=frame.size
        button.layoutSubtreeIfNeeded()
        button.cacheDisplay(in:frame,to:rep)
        try check(rep.pixelsWide==Int(frame.width)*scale && rep.pixelsHigh==Int(frame.height)*scale,"template pixel size")
        guard let bytes=rep.bitmapData else {throw Failure.check("empty status button")}
        let colors=Set(UnsafeBufferPointer(start:bytes,count:rep.bytesPerRow*rep.pixelsHigh))
        try check(colors.count>=3,"status button raster")
    }
    static func verifyIcons() throws {
        guard let path=Bundle.main.url(forResource:"AppIcon",withExtension:"png"),
              let source=NSImage(contentsOf:path),let runtime=NSApp.applicationIconImage else {
            throw Failure.check("application image")
        }
        // Check the actual workspace icon resolver, including OS masking and shadows.
        func gradient(_ image:NSImage) throws -> Set<Int> {
            let side=96
            guard let bitmap=NSBitmapImageRep(bitmapDataPlanes:nil,pixelsWide:side,pixelsHigh:side,
                  bitsPerSample:8,samplesPerPixel:4,hasAlpha:true,isPlanar:false,colorSpaceName:.deviceRGB,
                  bytesPerRow:0,bitsPerPixel:0),let context=NSGraphicsContext(bitmapImageRep:bitmap)
            else {throw Failure.check("icon raster")}
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current=context
            image.draw(in:NSRect(x:0,y:0,width:side,height:side),from:.zero,operation:.copy,fraction:1)
            NSGraphicsContext.restoreGraphicsState()
            var points=Set<Int>()
            for i in 0..<(side*side) {
                guard let c=bitmap.colorAt(x:i%side,y:i/side)?.usingColorSpace(.sRGB) else {continue}
                if c.alphaComponent>0.5 && c.blueComponent-c.redComponent>0.26 {points.insert(i)}
            }
            return points
        }
        let expected=try gradient(source)
        try check(expected.count>900,"missing B gradient")
        for (role,image) in [("AppKit",runtime),("Workspace",NSWorkspace.shared.icon(forFile:Bundle.main.bundlePath))] {
            let points=try gradient(image)
            let overlap=Double(points.intersection(expected).count)/Double(points.union(expected).count)
            print(role,"application icon silhouette overlap",overlap)
            try check(overlap>0.6,"wrong icon "+role)
        }
    }
    @MainActor final class MenuVisit:NSObject {
        let d:Delegate
        let capture:String?
        var start=ProcessInfo.processInfo.systemUptime
        var elapsed:Double?
        var failure:Error?
        var closed=false
        var restore=[()->Void]()
        func applyAppearance(_ look:NSAppearance,to view:NSView) {
            let initial=view.appearance
            restore.append {view.appearance=initial}
            view.appearance=look
            view.needsDisplay=true
            for subview in view.subviews {applyAppearance(look,to:subview)}
        }
        init(_ app:Delegate,_ name:String?) {d=app;capture=name}
        @objc func checkMenu(_ timer:Timer) {
            let now=ProcessInfo.processInfo.systemUptime
            guard let button=d.item.button,let menu=d.item.menu,d.statusMenu.isOpen,
                  let header=menu.items.first?.view,let window=header.window,window.isVisible else {
                if now-start<3 {return}
                failure=Failure.check("native menu didn't track "+String(d.statusMenu.isOpen)+" "+String(describing:d.item.menu?.items.first?.view?.window))
                d.item.menu?.cancelTracking()
                timer.invalidate()
                closed=true
                return
            }
            if elapsed==nil {
                elapsed=(now-start)*1000
                if let capture,let content=window.contentView,
                   let look=NSAppearance(named:capture=="panel" ? .aqua:.darkAqua) {
                    // Exercise both appearance cascades in this temporary
                    // menu window. Leave the system appearance unchanged.
                    let original=window.appearance
                    restore.append {window.appearance=original}
                    window.appearance=look
                    applyAppearance(look,to:content)
                }
            }
            guard now-start>(capture==nil ? 0.06:0.3) else {return}
            timer.invalidate()
            do {
                let anchor=button.window!.convertToScreen(button.convert(button.bounds,to:nil))
                if let capture {
                    print("Native NSMenu",capture,"bar",anchor,"menu",window.frame,"summary",header.frame)
                    print("Menu appearance",window.effectiveAppearance.name.rawValue,header.effectiveAppearance.name.rawValue)
                    try screenshot(window,capture)
                }
                try check(window.frame.maxY <= anchor.minY+2,"menu overlaps status item")
                try check(window.frame.width>=240 && window.frame.height>225,"incomplete native menu")
                try check(window.frame.maxX>anchor.minX && window.frame.minX<anchor.maxX,
                          "wrong screen or x anchor · menu \(window.frame), button \(anchor)")
                try check(!d.canInstallUpdate,"restart while menu tracking")
            } catch {failure=error}
            restore.reversed().forEach{$0()}
            restore.removeAll()
            menu.cancelTracking()
            closed=true
        }
    }
    @discardableResult static func openMenu(_ d:Delegate,capture:String?=nil) async throws -> Double {
        guard let button=d.item.button else {throw Failure.check("native button")}
        let previous=button.window?.appearance
        if let capture {
            let appearance=NSAppearance(named:capture=="panel" ? .aqua:.darkAqua)
            button.window?.appearance=appearance
            button.appearance=appearance
        }
        defer {button.window?.appearance=previous;button.appearance=nil}
        let visit=MenuVisit(d,capture)
        let timer=Timer(timeInterval:0.01,target:visit,selector:#selector(MenuVisit.checkMenu(_:)),userInfo:nil,repeats:true)
        RunLoop.main.add(timer,forMode:.eventTracking)
        RunLoop.main.add(timer,forMode:.default)
        defer {timer.invalidate()}
        button.effectiveAppearance.performAsCurrentDrawingAppearance {button.performClick(nil)}
        try await wait("menu dismissed"){visit.closed && !d.statusMenu.isOpen}
        if let failure=visit.failure {throw failure}
        return visit.elapsed ?? -1
    }
    static func inspectPanel(_ d:Delegate) async throws {
        var samples=[Double]()
        guard let menu=d.item.menu else {throw Failure.check("missing status menu")}
        try check(menu===d.statusMenu.menu,"status menu attachment")
        let previous=NSApp.appearance
        defer {NSApp.appearance=previous}
        for index in 0..<11 {
            if index<=1 {NSApp.appearance=NSAppearance(named:index==0 ? .aqua:.darkAqua)}
            if index==2 {NSApp.appearance=previous}
            try await settle(35)
            let elapsed=try await openMenu(d,capture:index==0 ? "panel":index==1 ? "dark-panel":nil)
            samples.append(elapsed)
        }
        let list=menu.items
        try check(list.contains{$0.title=="系统代理" && $0.state == .off} && list.contains{$0.title=="TUN 接管" && $0.state == .off},"system and tun state")
        try check(list.first{$0.title.hasPrefix("代理模式")}?.submenu?.items.first?.state == .on,"checked rule mode")
        let overflowGroups=list.first{$0.title.hasPrefix("更多策略组")}?.submenu?.items ?? []
        try check(!list.contains{$0.title.hasPrefix("默认出口")} && (list.contains{$0.title.hasPrefix("其他流量　")} || overflowGroups.contains{$0.title.hasPrefix("其他流量　")}),"menu follows MATCH")
        guard let nodes=list.first(where:{$0.title.hasPrefix("节点选择　")})?.submenu,
              let tokyo=nodes.items.first(where:{RegionFlag.cleanTitle($0.title)=="东京 01"}),
              let osaka=nodes.items.first(where:{RegionFlag.cleanTitle($0.title)=="大阪 03"}) else {throw Failure.check("missing member menu")}
        try check(osaka.state == .on && tokyo.state == .off,"actual selected member")
        nodes.performActionForItem(at:nodes.index(of:tokyo))
        try await wait("native menu choose"){d.core.choice==d.core.nodes[0].id}
        try check(RoutePreview(d.core.state.rows("projections")[0],core:d.core).detail=="东京 01","menu changed preview exit")
        nodes.performActionForItem(at:nodes.index(of:osaka))
        try await wait("select Osaka"){d.core.choice==d.core.nodes[1].id}
        print(String(format:"Native NSMenu first %.2f ms · median %.2f ms · slowest %.2f ms (11 opens)",samples[0],samples.sorted()[5],samples.max() ?? 0))
        // 同步检验并抓拍新版毛玻璃菜单栏控制中心面板（浅色 + 深色）
        if let button = d.item.button {
            let savedMenu = d.item.menu
            d.item.menu = nil
            defer {
                d.statusPopover.close()
                d.statusPopover.popover.appearance = nil
                d.item.menu = savedMenu
            }
            for dark in [false, true] {
                let look = NSAppearance(named: dark ? .darkAqua : .aqua)
                NSApp.appearance = look
                d.statusPopover.popover.appearance = look
                d.statusPopover.toggle(relativeTo: button)
                try await wait("popover shown") { d.statusPopover.isOpen && d.statusPopover.popover.contentViewController?.view.window?.isVisible == true }
                try await settle(260)
                if let popWindow = d.statusPopover.popover.contentViewController?.view.window {
                    popWindow.appearance = look
                    try await settle(120)
                    try screenshot(popWindow, dark ? "popover-dark" : "popover-light")
                }
                let previous = d.statusPopover.popover.contentViewController?.view.window
                d.statusPopover.close()
                try await wait("popover closed") {
                    !d.statusPopover.isOpen && !d.statusPopover.popover.isShown &&
                    d.statusPopover.popover.contentViewController == nil && previous?.isVisible != true
                }
                try await settle(80)
            }
        }
    }
    // Use an isolated, non-key window. Dispatch clicks directly to its document
    // so the test never moves the pointer or submits a subscription request.
    private static func subscriptionDetails() async throws {
        func locate(_ view:NSView)->NSScrollView? {
            if let scroll=view as? NSScrollView {return scroll}
            for child in view.subviews {if let found=locate(child) {return found}}
            return nil
        }
        let merged=["已按订阅设置跳过 18 个节点的证书验证，无法防止中间人攻击。",
                    "已忽略策略组设置 url，测速需手动触发（4 项）","已忽略 dns","已忽略 hosts","已跳过第 1 条规则，目标不可用"]
        let many=(1...35).map{"规则 \($0) 无法使用"}+["另有 20 项未逐一列出"]
        for (total,lines) in [(7,merged),(7,[]),(55,many)] {
            let feed:Fields=["nodes":18,"skipped":total,"issues":lines]
            let host=NSHostingView(rootView:ScrollViewReader { reader in
                ScrollView {
                    VStack(spacing:0) {
                        Color.clear.frame(height:176)
                        SubscriptionCompatibility(feed:feed){reader.scrollTo("report",anchor:.top)}.id("report")
                        Color.clear.frame(height:48)
                    }
                }
            }.frame(width:624,height:262))
            let window=NSWindow(contentRect:NSRect(x:-3200,y:-3200,width:624,height:262),
                                styleMask:.borderless,backing:.buffered,defer:false)
            window.contentView=host
            window.alphaValue=0.001
            window.orderBack(nil)
            defer {window.orderOut(nil)}
            try await settle(100)
            guard let scroll=locate(host),let doc=scroll.documentView else {throw Failure.check("compatibility scroll")}
            let initial=doc.bounds.height
            for x:CGFloat in [12,320,592] {
                func click() throws {
                    let point=doc.convert(NSPoint(x:x,y:176+18),to:nil)
                    for kind in [NSEvent.EventType.leftMouseDown,.leftMouseUp] {
                        guard let event=NSEvent.mouseEvent(with:kind,location:point,modifierFlags:[],
                            timestamp:ProcessInfo.processInfo.systemUptime,windowNumber:window.windowNumber,
                            context:nil,eventNumber:0,clickCount:1,pressure:1) else {throw Failure.check("compatibility click")}
                        window.sendEvent(event)
                    }
                }
                let label="\(total) skipped, \(lines.count) labels, x=\(x)"
                try click()
                try await wait("expand "+label){doc.bounds.height>initial+40 && scroll.documentVisibleRect.minY>0}
                let start=scroll.documentVisibleRect.origin
                doc.scroll(NSPoint(x:0,y:doc.bounds.height-scroll.documentVisibleRect.height))
                try await wait("scroll "+label){scroll.documentVisibleRect.maxY>=doc.bounds.height-1}
                doc.scroll(start)
                try await wait("return "+label){abs(scroll.documentVisibleRect.minY-start.y)<1}
                try click()
                try await wait("collapse "+label){abs(doc.bounds.height-initial)<1 && scroll.documentVisibleRect.minY<1}
            }
        }
        print("Subscription details: merged, legacy and long reports × three click positions")
    }
    static func routes(_ d:Delegate) async throws {
        try await subscriptionDetails()
        let c=d.core
        let nav=d.navigation
        let empty=RoutePreview(c.state.rows("projections")[0],core:c)
        try check(empty.example=="international" && empty.host=="www.google.com" && empty.output=="直连" && empty.reason=="未导入订阅","first run without feeds")
        let sample="""
        proxies:
          - {name: 东京 01, type: socks5, server: 127.0.0.1, port: 1, region: 日本}
          - {name: 大阪 03, type: http, server: 127.0.0.1, port: 1, region: 日本}
          - {name: 新加坡 02, type: socks5, server: 127.0.0.1, port: 1, region: 新加坡}
        proxy-groups:
          - {name: 节点选择, type: select, proxies: [东京 01, 大阪 03, 新加坡 02]}
          - {name: 直连策略, type: select, proxies: [DIRECT, 节点选择]}
          - {name: 其他流量, type: select, proxies: [节点选择, DIRECT]}
        rules:
          - DOMAIN-SUFFIX,corp.test,节点选择
          - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
          - DOMAIN-SUFFIX,baidu.com,直连策略
          - GEOIP,CN,直连策略
          - MATCH,其他流量
        """
        let preview=try await reply(c,"previewFile",["name":"本机回环测试","text":sample]).object("data")
        try check(preview.number("groups")==3 && preview.number("rules")==5 && c.feeds.isEmpty,"preview state")
        _=try await reply(c,"applyPreview",["id":preview.string("token")])
        try await wait("nodes"){c.groups.count==3 && c.nodes.count==3}
        let g=c.groups[0]
        c.choose(c.nodes[1].id,in:g.id)
        try await wait("group selection"){c.choice==c.nodes[1].id}
        let rows=c.state.rows("projections").map{RoutePreview($0,core:c)}
        try check(rows.count==3 && rows[0].output.contains("走订阅节点") && rows[0].detail=="大阪 03","international subscription follows choice")
        try check(rows[0].output=="预计走订阅节点" && rows[0].rule=="解析 IP 后可能变化","pending GEOIP must remain provisional")
        try check(rows[1].output=="直连" && rows[2].output=="直连","site and LAN using actual rules "+rows.map{$0.output}.joined(separator:" "))
        try check(c.fallback.strings("path")==[c.groups[2].id,g.id,c.nodes[1].id] && !c.usesSelection,"nested MATCH path")
        try check(!CompanyScope(c).active && CompanyScope(c).status=="未配置 VPN","unconfigured scope")
        try check(!NetworkSetup.repairable("tun_other_tunnel") && !NetworkSetup.repairable("tun_dns_scope") && NetworkSetup.repairable("tun_identity") && NetworkSetup.repairable("tun_outdated"),"repair only for service errors")
        try check(NetworkSetup.summary("absent").contains("管理员授权") && NetworkSetup.summary("missing").contains("应用程序"),"settings guidance")
        c.choose("DIRECT",in:c.groups[2].id)
        try await wait("independent MATCH"){c.choice=="DIRECT"}
        try check(c.groupValue(g)==c.nodes[1].id && c.groupPath(c.groups[2].id)==[c.groups[2].id,"DIRECT"],"select groups independent")
        c.choose(g.id,in:c.groups[2].id)
        try await wait("restore nested MATCH"){c.choice==c.nodes[1].id}
        let endpoint:Fields=["host":"git.corp.test","network":"tcp","port":22]
        _=try await reply(c,"company",["domains":["corp.test"],"networks":["10.23.0.0/16"]])
        let company=RoutePreview(c.state.rows("projections").last ?? [:],core:c)
        try check(company.example=="company" && company.detail=="大阪 03" && company.host=="corp.test","disconnected company follows subscription")
        let prediction=try await reply(c,"match",["destination":endpoint]).object("data")
        try check(prediction.strings("candidates")==[c.nodes[1].id],"normal proxy before auth")
        let file=try await reply(c,"previewRules",["text":sample]).object("data")
        try check(file.number("count")==5 && file.number("skipped")==0,"rule file")
        let map=Dictionary(uniqueKeysWithValues:c.groups.map{($0.label,$0.id)})
        _=try await reply(c,"applyRules",["id":file.string("token"),"mapping":map])
        try await wait("five local rules"){c.state.number("localCount")==5}
        let page=try await reply(c,"rulePage",["query":["limit":80]]).object("data")
        try check(page.number("conflicts")==0,"same exits were reported as conflicts")
        _=try await reply(c,"undo")
        try await wait("rule rollback"){c.state.number("localCount")==0}
        let revision=c.revision
        c.setSystemProxy(true)
        try await wait("mock guard denial"){c.issue==Message.text("keychain") && c.revision>=revision+2 && c.proxy.isEmpty && !c.proxyChanging && c.proxyGuard==nil}
        c.clearMessages()
        do {
            let secret="not-a-real-private-host"
            let log=LogItem.sanitized([["code":secret,"kind":"system","level":"error","at":1,"host":secret],["kind":secret,"code":secret]])
            try check(!log.contains(secret),"redacted log export")
        }
        d.application(NSApp,open:[URL(string:"lanvia://vpn?password=fake")!])
        try check(nav.page == .overview,"rejected deep-link arguments")
        d.application(NSApp,open:[URL(string:"lanvia://rules")!])
        try check(nav.page == .rules,"allowed deep-link page")
        nav.page = .overview
        try await settle()
        try await inspectPanel(d)
        let first=d.item.length
        c.setPreference("showRate",true)
        try await wait("speed text"){d.item.length>first && d.item.button?.title.contains("↓")==true}
        let width=d.item.length
        c.send("snapshot")
        try await settle(60)
        try check(width==d.item.length,"stable menu bar width")
        c.setPreference("showRate",false)
        try await wait("disable menu text"){d.item.button?.title==""}
        c.setPreference("showVPN",true)
        try await wait("vpn text"){d.item.button?.title.contains("VPN")==true}
        c.setPreference("showVPN",false)
        try await wait("restore menu state"){d.item.button?.title==""}
        print("Native group switch, rule mapping/undo, deep links, log sanitization and mock proxy rollback passed")
    }
    static func zoomCommand(_ d:Delegate,level:Int,key:String="",code:UInt16=0) async throws {
        guard let menu=NSApp.windowsMenu,let root=menu.items.first(where:{$0.title.hasPrefix("缩放比例")}),
              let list=root.submenu,let item=list.items.first(where:{$0.tag==level}) else {
            throw Failure.check("missing Window zoom menu")
        }
        if key.isEmpty {
            list.update()
            try check(item.isEnabled && NSApp.sendAction(item.action!,to:item.target,from:item),"preset action \(level)")
        } else {
            guard let event=NSEvent.keyEvent(with:.keyDown,location:.zero,modifierFlags:.command,
                timestamp:ProcessInfo.processInfo.systemUptime,windowNumber:NSApp.keyWindow?.windowNumber ?? 0,
                context:nil,characters:key,charactersIgnoringModifiers:key,isARepeat:false,keyCode:code) else {
                throw Failure.check("zoom key")
            }
            try check(menu.performKeyEquivalent(with:event),"shortcut "+key)
        }
        try await wait("Window zoom \(level)%"){d.core.zoom.percent==level && d.core.preferences.number("zoom")==level}
        try await settle(205)
        try check(item.state == .on && root.title.hasSuffix("\(level)%"),"zoom menu checkmark")
    }
    // Exercise the real field editor while the main window remains closed.
    // Changing the user's display preference must leave this challenge intact.
    static func zoomWhileEnteringCode(_ d:Delegate, panel:NSPanel, editor:NSTextView) async throws {
        guard let input=d.auth.qaField,let content=panel.contentView else {
            throw Failure.check("no live challenge field")
        }
        let challenge=d.core.vpn.number("challenge")
        let natural=content.bounds.size
        let base=input.convert(input.bounds,to:nil)
        editor.insertText("001",replacementRange:editor.selectedRange())
        try await settle(80)
        let selection=editor.selectedRange()
        try check(selection.location==3 && selection.length==0,"partial entry")
        let available=(d.window.screen ?? NSScreen.main)?.visibleFrame.size ?? .zero
        var visited=[Int]()
        for level in [90,80,110,125,150,100] {
            let factor=CGFloat(level)/100
            if level>100 && (available.width<ceil(WindowZoom.base.width*factor) ||
                              available.height<ceil(WindowZoom.base.height*factor)) {continue}
            try await zoomCommand(d,level:level)
            let rect=input.convert(input.bounds,to:nil)
            try check(d.auth.qaPanel === panel && input.currentEditor() === editor &&
                      editor.font?.pointSize==12 && editor.alignment == .left &&
                      editor.selectedRange()==selection && input.stringValue=="001" &&
                      !d.window.isVisible && d.core.phase == .otp &&
                      d.core.vpn.number("challenge")==challenge && d.auth.promptCount==1,
                      "changed active editor, focus or challenge at \(level)%")
            try check(abs(content.frame.width-natural.width*factor)<=1 &&
                      abs(content.frame.height-natural.height*factor)<=1 &&
                      abs(rect.width-base.width*factor)<=1.5 && abs(rect.height-base.height*factor)<=1.5,
                      "incorrect secure field geometry at \(level)% \(content.frame.size) \(rect.size)")
            if level==80 || level==90 {try await paired(panel,"zoom\(level)-otp")}
            print("native OTP zoom",level,"active",NSApp.isActive,"key",panel.isKeyWindow,"main",d.window.isKeyWindow,"editor",d.auth.qaEditor)
            visited.append(level)
        }
        try check(content.frame.size==natural,"reset secure panel size")
        print("OTP zoom preserves 12 pt editor, selection, partial input and challenge",visited)
    }
    static func scaleTest(_ d:Delegate) async throws {
        let original=d.window.frame
        let reference=original.size
        d.navigation.page = .overview
        try await settle()
        guard let menu=NSApp.windowsMenu,let minus=menu.item(withTitle:"缩小") else {throw Failure.check("zoom menu")}
        d.core.qaDenyStorage=true
        defer {d.core.qaDenyStorage=false}
        _=NSApp.sendAction(minus.action!,to:minus.target,from:minus)
        try check(d.core.issue==Message.text("keychain") && d.window.frame==original,"denied zoom persistence")
        d.core.qaDenyStorage=false
        d.core.clearMessages()
        try await zoomCommand(d,level:90,key:"-",code:27)
        print("Zoom shortcut recovered after storage denial")
        try check(abs(d.window.frame.width-reference.width*0.90)<1 &&
                  abs(d.window.frame.height-reference.height*0.90)<1,"90% resized \(d.window.frame) vs \(original)")
        try screenshot(d.window,"zoom90")
        d.navigation.edit(.profile)
        try await wait("90% sheet"){d.window.attachedSheet?.isVisible==true}
        try await settle(350)
        guard let sheet=d.window.attachedSheet else {throw Failure.check("no 90% sheet")}
        try check(abs(sheet.frame.width-FormMetrics.width*0.9)<=1,"scaled field sheet \(sheet.frame)")
        try screenshot(sheet,"zoom90-sheet")
        d.navigation.dismiss()
        try await wait("dismiss scaled sheet"){d.window.attachedSheet==nil}
        try await zoomCommand(d,level:100,key:"=",code:24)
        try check(d.window.frame.size==reference,"zoom inverse")
        try await zoomCommand(d,level:110,key:"+",code:24)
        try screenshot(d.window,"zoom110")
        try await zoomCommand(d,level:100,key:"0",code:29)
        try check(d.window.frame.size==reference,"100% size changed")
        try await zoomCommand(d,level:80)
        try check(abs(d.window.minSize.width-Delegate.minimumWindow.width*0.80)<=1,"80% minimum")
        try screenshot(d.window,"zoom80")
        if let area=d.window.screen?.visibleFrame,
           area.width>=ceil(WindowZoom.base.width*1.5),area.height>=ceil(WindowZoom.base.height*1.5) {
            try await zoomCommand(d,level:150)
            try check(area.insetBy(dx:-1,dy:-1).contains(d.window.frame),"150% bounds")
            try screenshot(d.window,"zoom150")
            print("150% scale stays inside the visible screen")
        }
        try await zoomCommand(d,level:125)
        try screenshot(d.window,"zoom125")
        d.vpn()
        try await wait("scaled auth"){d.auth.qaPanel?.isVisible==true}
        try await settle(230)
        guard let auth=d.auth.qaPanel,let field=d.auth.qaField else {throw Failure.check("no scaled panel")}
        let rect=field.convert(field.bounds,to:nil)
        try screenshot(auth,"zoom125-login")
        try check(abs(auth.frame.width-AuthMetrics.width*1.25)<=1 && abs(rect.width-AuthMetrics.fieldWidth*1.25)<3,"125% field placement \(auth.frame) \(rect)")
        try await zoomCommand(d,level:100,key:"0",code:29)
        try check(auth.frame.width==AuthMetrics.width && field.window===auth && d.auth.qaEditor,
                  "scaled auth lost editor \(auth.frame)")
        d.auth.cancelAuth()
        try check(d.window.frame.size==reference && d.core.phase == .off,"reset geometry")
        print("Window menu ⌘− ⌘= ⌘+ ⌘0, 80/90/100/110/125%, native sheet and authentication entry passed")
    }
    static func appearance(_ d:Delegate,_ dark:Bool) async throws {
        let value=dark ? "dark":"light"
        let before=d.window.frame
        let content=d.window.contentView?.bounds.size
        d.core.setPreference("appearance",value)
        try await wait("native appearance "+value) {
            d.core.preferences.string("appearance")==value &&
            d.window.effectiveAppearance.bestMatch(from:[.aqua,.darkAqua])==(dark ? .darkAqua:.aqua)
        }
        try await settle(80)
        try check(before==d.window.frame && content==d.window.contentView?.bounds.size,
                  "appearance resized or moved window \(before) -> \(d.window.frame)")
    }
    // Exercise the actual import sheet after capture. Never submit a link or
    // use the general pasteboard. Keep the field alive to verify dismissal.
    private static func inspectSubscriptionInput(_ form:NSWindow) throws -> SubscriptionAddressField {
        func find(_ view:NSView) -> SubscriptionAddressField? {
            if let field=view as? SubscriptionAddressField {return field}
            for child in view.subviews {
                if let field=find(child) {return field}
            }
            return nil
        }
        guard let root=form.contentView,let field=find(root),form.makeFirstResponder(field),
              let editor=field.currentEditor() as? NSTextView else {
            throw Failure.check("missing subscription address editor")
        }
        try check(!field.isKind(of:NSSecureTextField.self) && field.contentType==nil &&
                  field.accessibilityLabel()=="HTTPS 订阅地址" && field.placeholderString?.contains("https://")==true &&
                  field.address.isEmpty && !field.hasAddress,"subscription input identity")
        try check(!editor.allowsUndo && !editor.isAutomaticTextCompletionEnabled &&
                  !editor.isAutomaticSpellingCorrectionEnabled && !editor.isAutomaticLinkDetectionEnabled &&
                  !editor.isAutomaticDataDetectionEnabled && editor.inlinePredictionType == .no &&
                  editor.writingToolsBehavior == .none,"subscription input text services")
        let board=NSPasteboard.withUniqueName()
        defer {board.releaseGlobally()}
        let first="https://sub.example.test/PRIVATE_PATH?token=PRIVATE_TOKEN"
        let second="https://other.example.test:8443/PRIVATE_PATH?code=PRIVATE_CODE"
        func verify(_ raw:String,_ shown:String) throws {
            try check(field.address==raw && field.hasAddress == !raw.isEmpty &&
                      field.stringValue==shown && editor.string==shown,"subscription input masking")
            for value in [field.accessibilityValue(),editor.accessibilityValue()] {
                try check(value?.contains("PRIVATE_") != true,"subscription input accessibility disclosure")
            }
        }
        try check(board.setString(first,forType:.string) && editor.readSelection(from:board,type:.string),
                  "isolated subscription paste")
        try verify(first,"https://sub.example.test/••••")
        editor.insertText(second,replacementRange:editor.selectedRange())
        try verify(second,"https://other.example.test:8443/••••")
        let ipv6="https://[2001:db8::1]:8443/PRIVATE_PATH?code=PRIVATE_CODE"
        editor.insertText(ipv6,replacementRange:editor.selectedRange())
        try verify(ipv6,"https://[2001:db8::1]:8443/••••")
        for malformed in ["https://PRIVATE_USER@sub.example.test/",
                          "https://sub.example.test%2FPRIVATE_PATH","PRIVATE_TOKEN"] {
            editor.insertText(malformed,replacementRange:editor.selectedRange())
            try check(!field.stringValue.contains("PRIVATE_") && !editor.string.contains("PRIVATE_") &&
                      field.accessibilityValue()?.contains("PRIVATE_") != true &&
                      editor.accessibilityValue()?.contains("PRIVATE_") != true,"malformed subscription disclosure")
        }
        field.clear()
        try verify("","")
        for character in first {
            editor.insertText(String(character),replacementRange:editor.selectedRange())
        }
        try verify(first,"https://sub.example.test/••••")
        field.isEnabled=false
        editor.insertText(second,replacementRange:editor.selectedRange())
        field.isEnabled=true
        try check(field.address==first,"disabled subscription input changed")
        try check(form.makeFirstResponder(nil) && field.address==first &&
                  field.stringValue=="https://sub.example.test/••••","subscription input lost on blur")
        return field
    }
    static func verifyPhysicalDNS() throws {
        var values:[String:Fields]=[
            "State:/Network/Global/IPv4":["PrimaryInterface":"en0","PrimaryService":"wifi"],
            "State:/Network/Global/IPv6":["PrimaryInterface":"utun7","PrimaryService":"tunnel"],
            "State:/Network/Service/wifi/DNS":["ServerAddresses":["192.168.1.53"],"SearchDomains":["lab.test"],"SupplementalMatchDomains":["team.test"]],
            "Setup:/Network/Service/wifi/DNS":["ServerAddresses":["192.168.1.54"]],
            "State:/Network/Service/tunnel/DNS":["ServerAddresses":["198.18.0.1"]],
            "State:/Network/Global/DNS":["ServerAddresses":["198.18.0.1"]]
        ]
        func read()->LocalDNS {LocalDNS.read{values[$0] ?? [:]}}
        try check(read()==LocalDNS(search:["lab.test"],domains:["team.test"],servers:["192.168.1.54"]),"manual DNS and DHCP suffixes")
        values["Setup:/Network/Service/wifi/DNS"]=nil
        values["State:/Network/Global/IPv6"]=values["State:/Network/Global/IPv4"]
        try check(read().servers==["192.168.1.53"],"same service counted twice")
        values["State:/Network/Service/wifi/DNS"]=["ServerAddresses":["192.168.40.53"],"SearchDomains":["guest.test"]]
        try check(read()==LocalDNS(search:["guest.test"],servers:["192.168.40.53"]),"switching Wi-Fi must replace old DNS data")
        values["State:/Network/Global/IPv4"]=nil
        values["State:/Network/Global/IPv6"]=nil
        try check(read()==LocalDNS(),"stale or synthetic global resolver")
    }
    static func pages(_ d:Delegate) async throws {
        try verifyPhysicalDNS()
        let nav=d.navigation
        let c=d.core
        let original=d.window.frame
        for small in [false,true] {
            if small {
                print("Native compact minimum",d.window.minSize,"source size",d.window.frame.size)
                try check(d.window.minSize.width>=912 && d.window.minSize.height>=614,"minimum is enforced")
                d.window.setContentSize(Delegate.minimumWindow)
                try await settle(120)
                try check(d.window.frame.width>=912 && d.window.frame.height>=614,"minimum frame")
            }
            let fixed=d.window.frame
            for page in Page.allCases {
                nav.page=page
                try await settle(165)
                for dark in [false,true] {
                    try await appearance(d,dark)
                    try check(d.window.frame==fixed && c.issue.isEmpty && d.window.isVisible,"page \(page.rawValue)")
                    let label=small ? (dark ? "compact-":"small-"):(dark ? "dark-":"full-")
                    try screenshot(d.window,label+page.rawValue)
                }
            }
            print("Unchanged window across 9 light/dark pairs",fixed.size)
        }
        nav.page = .overview
        try await settle()
        for dark in [false,true] {
            try await appearance(d,dark)
            for edit in Editor.allCases {
                var fields:Fields=[:]
                if [.subscription, .subscriptionExport, .certificates].contains(edit) {fields=c.feeds[0]}
                if edit == .match {fields=["host":"git.corp.test","port":22]}
                if edit == .help || edit == .shortcuts {
                    let label=edit == .help ? "Lanvia 使用帮助与反馈":"键盘快捷键"
                    guard let entry=NSApp.helpMenu?.item(withTitle:label),
                          NSApp.sendAction(entry.action!,to:entry.target,from:entry) else {
                        throw Failure.check("native help menu")
                    }
                    try check(nav.editor==edit,"wrong help sheet")
                } else { nav.edit(edit,fields) }
                try await wait("editor "+edit.rawValue){d.window.attachedSheet?.isVisible==true}
                try await settle(255)
                guard let form=d.window.attachedSheet else {throw Failure.check("missing sheet")}
                if edit == .match {try check(form.frame.height>310,"preset match evaluated")}
                try check(form.frame.height>142 && form.frame.width==FormMetrics.width && form.frame.width<=d.window.frame.width,"sheet bounds "+edit.rawValue)
                try screenshot(form,(dark ? "form-dark-":"form-")+edit.rawValue)
                let address=edit == .feed ? try inspectSubscriptionInput(form):nil
                if let address {try check(nav.subscriptionInput===address,"subscription field ownership")}
                nav.dismiss()
                if let address {
                    try check(address.address.isEmpty && !address.hasAddress && address.stringValue.isEmpty,
                              "subscription address retained on dismiss")
                }
                try await wait("dismiss "+edit.rawValue){d.window.attachedSheet==nil}
                try await settle(80)
                if let address {
                    // SwiftUI releases the hosted view after the AppKit sheet animation.
                    try await wait("clear subscription address after dismissal") {
                        address.address.isEmpty && address.stringValue.isEmpty && !address.hasAddress
                    }
                }
            }
        }
        d.window.setFrame(original,display:true)
        c.setPreference("appearance","system")
        try await wait("appearance restored"){c.preferences.string("appearance")=="system"}
        try check(c.issue.isEmpty,"editor state")

        print("Native \(Page.allCases.count) pages × 2 sizes × 2 appearances, \(Editor.allCases.count) real sheets × 2 appearances")
    }
}
