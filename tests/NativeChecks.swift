import AppKit
import Carbon.HIToolbox
import UserNotifications
import Foundation

@MainActor
enum NativeChecks {
    enum Failure: Error { case timedOut(String), check(String) }
    static func check(_ condition: Bool, _ text: String) throws {
        if !condition { throw Failure.check(text) }
    }
    static func wait(_ step:String, _ test: () -> Bool) async throws {
        let deadline = Date().addingTimeInterval(8)
        while !test() {
            if Date() > deadline { throw Failure.timedOut(step) }
            try await Task.sleep(nanoseconds:25_000_000)
        }
    }
    static func screenshot(_ window:NSWindow, _ name:String) throws {
        try autoreleasepool {
            var output:Result<Void,Error>?
            window.effectiveAppearance.performAsCurrentDrawingAppearance {
                output=Result {try render(window,name)}
            }
            guard let output else {throw Failure.check("appearance")}
            try output.get()
        }
    }
    private static func render(_ window:NSWindow, _ name:String) throws {
        guard let view = window.contentView else { throw Failure.check("no content") }
        view.layoutSubtreeIfNeeded()
        guard let bitmap = view.bitmapImageRepForCachingDisplay(in:view.bounds) else { throw Failure.check("bitmap "+name+" "+String(describing:view.bounds)) }
        view.cacheDisplay(in:view.bounds,to:bitmap)
        let base = NSImage(size:view.bounds.size)
        base.addRepresentation(bitmap)
        let image = NSImage(size:view.bounds.size,flipped:false) { rect in
            NSColor.windowBackgroundColor.setFill()
            rect.fill()
            base.draw(in: rect,from: .zero,operation: .sourceOver,fraction: 1)
            return true
        }
        guard let data = image.tiffRepresentation, let rep = NSBitmapImageRep(data:data), let png = rep.representation(using:.png,properties:[:]) else { throw Failure.check("png") }
        try png.write(to:Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent(name+".png"))
    }
    static func paired(_ window:NSWindow, _ name:String) async throws {
        let original=window.appearance, before=window.frame
        defer {window.appearance=original}
        for dark in [false,true] {
            window.appearance=NSAppearance(named:dark ? .darkAqua:.aqua)
            try await settle(100)
            try check(window.frame==before,"theme changed "+name)
            try screenshot(window,(dark ? "dark-":"")+name)
        }
    }
    static func integration(_ d: Delegate) async throws {
        let c=d.core
        c.inspectLogin()
        await c.inspectAlerts()
        try check(!c.hotkeyActive && !c.preferences.bool("alerts"),"unexpected defaults")
        let now=Date(timeIntervalSince1970:1_780_000_000)
        let deadline=Int(now.timeIntervalSince1970)+7*86400
        let feed:Fields=["enabled":true,"name":"PRIVATE_FEED", "usage":["total":100,"upload":0,"download":90,"expires":deadline]]
        let plan=QuotaReview(feeds:[feed,feed],now:now)
        try check(plan.pending == [.quota,.expires] && plan.next != nil,"quota thresholds")
        let near=QuotaReview(feeds:[feed],now:now.addingTimeInterval(-1))
        try check(near.pending == [.quota] && near.next == now,"quota wake boundary")
        try check(QuotaReview(feeds:[["enabled":false,"usage":feed.object("usage")],
             ["enabled":true,"usage":["total":100,"download":99]]],now:now).pending.isEmpty,"usage without consent or full data")
        for kind in AlertKind.allCases {
            let r=kind.request()
            try check(!r.content.body.isEmpty && r.content.userInfo.isEmpty && r.trigger==nil &&
                       !r.content.body.contains("PRIVATE_FEED") && r.content.sound==nil,"notification privacy")
        }
        let hotkey=HotKey()
        var invoked=0
        defer {hotkey.stop()}
        hotkey.pressed={invoked += 1}
        try check(hotkey.register(key:kVK_F19) && hotkey.registered,"register shortcut")
        _=hotkey.exercise(valid:false)
        try check(invoked==0,"foreign shortcut")
        try check(hotkey.exercise(valid:true) && invoked==1,"own shortcut")
        hotkey.stop()
        _=hotkey.exercise(valid:true)
        try check(!hotkey.registered && invoked==1,"removed shortcut")
        print("Native shortcut registration, internal event, cleanup, quota thresholds and local notification payloads passed · authorization", c.alertStatus, "login item", c.loginStatus)
    }
    static func probeDiagnostics(_ d:Delegate) async throws {
        var report=ProbeReport()
        report.merge(["failed":18,"reasons":["probe_fake_ip":18]])
        try check(report.message(total:18).contains("0/18 可达") && report.details.first?.contains("Fake-IP 例外")==true,"Fake-IP guidance")
        report.merge(["failed":3,"reasons":["probe_certificate":2,"unexpected-private-message":1]])
        try check(report.failed==21 && report.details.count==3 && report.details[1].contains("证书") &&
                  !report.message(total:22).contains("private") && !report.details.joined().contains("private"),
                  "mixed batch counts and unknown signal sanitization")
        try check(ProbeReport().message(total:1).contains("1/1 可达"),"successful probe count")

        // Deliberately point a new local feed at the QA process's own listener.
        // All probes must stop before DNS or a connection to another process.
        let c=d.core
        let port=try await reply(c,"proxy",["on":true]).number("data")
        try check(port>0 && !c.systemProxy && !c.tun,"isolated listener")
        let rows=(1...18).map{"- {name: 测试\($0), type: trojan, server: 127.0.0.1, port: \(port), password: mock, skip-cert-verify: true}"}
        let data="mode: rule\ndns: {}\nlog-level: info\nhosts: {}\nallow-lan: false\nipv6: true\nprofile: {}\nproxies:\n"+rows.joined(separator:"\n")
        let preview=try await reply(c,"previewFile",["name":"本地诊断验证","text":data]).object("data")
        try check(preview.number("skipped")==7 && preview.object("feed").number("nodes")==18,"preview totals")
        let feed=try await reply(c,"applyPreview",["id":preview.string("token")]).string("data")
        try await wait("diagnostic feed"){c.index.enabledNodes[feed]?.count==18}
        let ids=(c.index.enabledNodes[feed] ?? []).map(\.id)
        try check(c.probeSummary(feedID:feed)==nil && c.available(feed)=="未测速","unmeasured feed")
        d.navigation.selectedFeed=feed
        d.navigation.page = .subscriptions
        c.probe(ids)
        try await wait("first-hop results"){c.notice.contains("0/18 可达") && c.available(feed)=="0 可达"}
        try check(!c.lastProbeWarning.isEmpty && c.notice==c.lastProbeWarning && c.issue.isEmpty &&
                  c.probeSummary(feedID:feed)?.contains("代理回环")==true && c.latency(ids[0])=="代理回环" &&
                  c.feeds.first{$0.id==feed}?.strings("issues").count==8,"warning and retained details")
        try await settle()
        try screenshot(d.window,"probe-warning")
        c.clearMessages()
        try await settle()
        try screenshot(d.window,"probe-details")
        d.navigation.page = .overview
        d.navigation.selectedFeed=""
        _=try await reply(c,"proxy",["on":false])
        _=try await reply(c,"deleteFeed",["id":feed])
        try await wait("remove diagnostic fixture"){c.nodes.count==3 && c.proxy.isEmpty}
        print("First-hop warning, 18 local loops, 7 skipped settings, summary and retry advice passed")
    }
    static func windowLifecycle(_ d:Delegate,locked:Bool) async throws {
        let c=d.core
        let child=c.qaChild
        try check(NSApp.activationPolicy() == .regular && d.item.isVisible,"launch presence")
        guard let copyItem = NSApp.mainMenu?.items.compactMap({ $0.submenu }).flatMap({ $0.items })
            .first(where:{ $0.action == #selector(Delegate.copyShellProxy) }) else {throw Failure.check("missing copy shortcut")}
        func verifyCopyShortcut(enabled:Bool) throws {
            copyItem.menu?.update()
            try check(copyItem.isEnabled == enabled && copyItem.keyEquivalentModifierMask.contains([.command,.shift]) &&
                      (enabled || copyItem.title.contains("请先开启系统代理")),"terminal proxy shortcut availability")
        }
        try verifyCopyShortcut(enabled:false)
        c.setPreference("hideMenu",true)
        try await wait("hide status item while Dock is available"){!d.item.isVisible}
        // Only the disposable core's loopback listener. No proxy settings helper.
        _=try await reply(c,"proxy",["on":true])
        try await wait("local listener"){c.proxy.hasPrefix("127.0.0.1:")}
        try verifyCopyShortcut(enabled:true)
        let endpoint=c.proxy
        guard let close=d.window.standardWindowButton(.closeButton) else {throw Failure.check("close button")}
        close.performClick(nil)
        try await wait("close to menu bar"){!d.window.isVisible && d.item.isVisible && NSApp.activationPolicy() == .accessory}
        _=try await reply(c,"snapshot")
        try check(c.ready && c.qaChild==child && c.proxy==endpoint && !c.systemProxy && c.proxyGuard==nil &&
                  c.preferences.bool("hideMenu") && !c.preferences.bool("hideDock") && !d.canInstallUpdate,
                  "main window close changed the listener, preferences or restart safety")
        let menu=d.statusMenu.menu
        // After switching to accessory mode AppKit can report isVisible before
        // the newly restored status item has a stable position in the menu bar.
        var lastFrame=NSRect.zero
        try await wait("restored status item on screen") {
            guard let button=d.item.button,let window=button.window,let screen=window.screen else {return false}
            let frame=window.convertToScreen(button.convert(button.bounds,to:nil))
            defer {lastFrame=frame}
            return !frame.isEmpty && frame.intersects(screen.frame) && frame==lastFrame
        }
        try await openMenu(d)
        guard let open=menu.item(withTitle:"打开主窗口") else {throw Failure.check("missing reopen action")}
        menu.performActionForItem(at:menu.index(of:open))
        try await wait("restore window and presence from status item"){
            d.window.isVisible && !d.item.isVisible && NSApp.activationPolicy() == .regular
        }
        if !locked {
            do {try await wait("focus window after reopen"){d.window.isKeyWindow}}
            catch {
                print("Reopen visible",d.window.isVisible,"active",NSApp.isActive,"hidden",NSApp.isHidden,"key",d.window.isKeyWindow,"other key",NSApp.keyWindow != nil)
                throw error
            }
        }
        d.window.performClose(nil)
        try check(!d.window.isVisible,"performClose did not close")
        d.workspace.shortcut.pressed?()
        try await settle()
        try check(d.window.isVisible && NSApp.activationPolicy() == .regular && !d.item.isVisible &&
                  c.qaChild==child && c.proxy==endpoint,"deferred close overrode shortcut reopen")
        _=try await reply(c,"proxy",["on":false])
        try await wait("listener stopped"){c.proxy.isEmpty}
        try verifyCopyShortcut(enabled:false)
        c.setPreference("hideMenu",false)
        try await wait("restore menu preference"){d.item.isVisible}
        c.setPreference("hideDock",true)
        try await wait("user hides Dock"){NSApp.activationPolicy() == .accessory}
        d.window.close()
        d.application(NSApp,open:[URL(string:"lanvia://open")!])
        try await settle()
        try check(d.window.isVisible && NSApp.activationPolicy() == .accessory && d.item.isVisible,
                  "deep link ignored user Dock preference")
        c.setPreference("hideDock",false)
        try await wait("restore Dock preference"){NSApp.activationPolicy() == .regular}
        // Let macOS complete the last Dock transition before timing menus.
        try await settle(450)
        print("Close button, loopback listener, status item, shortcut race, URL reopen and Dock preferences passed")
    }
    static func quitWithListener(_ d:Delegate,fromApplicationMenu:Bool) async throws {
        let c=d.core
        _=try await reply(c,"proxy",["on":true])
        try await wait("background listener before quit"){!d.window.isVisible && c.proxy.hasPrefix("127.0.0.1:")}
        let status=d.statusMenu.menu
        d.statusMenu.menuNeedsUpdate(status)
        guard let app=NSApp.mainMenu?.items.first?.submenu,
              let command=app.item(withTitle:"退出 Lanvia"),command.keyEquivalent=="q",
              command.action == #selector(NSApplication.terminate(_:)),
              let quit=status.item(withTitle:"退出 Lanvia"),quit.keyEquivalent=="q" else {
            throw Failure.check("application or status quit command missing")
        }
        let child=c.qaChild
        // The driver requires this marker. Emit it only after normal AppKit quit
        // has waited for the child that owns the local listener to exit.
        _=NotificationCenter.default.addObserver(forName:NSApplication.willTerminateNotification,object:NSApp,queue:.main){_ in
            if kill(child,0) == -1 && errno==ESRCH {
                print("Native modal, cancellation, challenge rotation, listener shutdown and shared status passed")
            } else {print("Core still running at termination")}
        }
        let menu=fromApplicationMenu ? app:status
        let index=menu.index(of:fromApplicationMenu ? command:quit)
        RunLoop.main.perform(inModes:[.default]) {
            MainActor.assumeIsolated {
                let target=fromApplicationMenu ? NSApp.mainMenu?.items.first?.submenu:d.statusMenu.menu
                target?.performActionForItem(at:index)
            }
        }
    }
    static func start(_ d: Delegate) {
        let started = ProcessInfo.processInfo.systemUptime
        Task { @MainActor in
            do {
                let c = d.core
                let centerApp=NotificationCenter.default
                let activation=[NSApplication.didBecomeActiveNotification,NSApplication.didResignActiveNotification].map { name in
                    centerApp.addObserver(forName:name,object:NSApp,queue:.main){ _ in
                        print(String(format:"Native QA %.2f s",ProcessInfo.processInfo.systemUptime-started),name.rawValue)
                    }
                }
                defer { for observer in activation {centerApp.removeObserver(observer)} }
                let data = FileHandle.standardInput.readDataToEndOfFile()
                let input = try JSONSerialization.jsonObject(with:data) as! Fields
                try await wait("ready") { c.ready && d.window.isVisible }
                try Meter(c).start()
                print("Window to core ready (ms)",Int((ProcessInfo.processInfo.systemUptime-started)*1000))
                try check(!c.state.bool("persistent") && c.proxy.isEmpty && c.phase == .off,"isolated defaults")
                try await Task.sleep(nanoseconds:350_000_000)
                try screenshot(d.window,"window")
                try check(TypeScale.verify(),"bundled typeface, language fallback and tabular digits")
                print("Google Sans and PingFang SC · \(TypeScale.allCases.count) roles with equal-width numerals")
                try check(TypeScale.body.points==13 && TypeScale.note.points==12 && TypeScale.title.points==19 && TypeScale.rate.points==20,"compact typography")
                try verifyIcons()
                let suite=Brand.bundleID+".updates"
                guard let defaults=UserDefaults(suiteName:suite) else {throw Failure.check("QA defaults")}
                let updater=ApplicationUpdater(defaults:defaults)
                try check(updater.enabled && updater.supported,"launch updates default")
                updater.setEnabled(false)
                try check(!ApplicationUpdater(defaults:defaults).enabled,"update opt-out persists")
                updater.setEnabled(true)
                try check(ApplicationUpdater(defaults:defaults).enabled,"update opt-in persists")
                defaults.removePersistentDomain(forName:suite)
                try await integration(d)
                if !input.bool("measure"){try await windowLifecycle(d,locked:input.bool("locked"))}
                guard let button = d.item.button else { throw Failure.check("menu button") }
                try check(button.image?.isTemplate == true,"template state")
                for theme in [NSAppearance.Name.aqua,.darkAqua] {
                    button.appearance = NSAppearance(named:theme)
                    for phase in VPNPhase.allCases {
                        for tun in [true,false] {
                            for system in [true,false] {
                                let key = MenuKey(phase:phase,tun:tun,system:system)
                                button.image = d.images[key]
                                button.displayIfNeeded()
                                for scale in [1,2] {try drawButton(button,scale:scale)}
                                try check(button.image?.isTemplate == true && button.image?.representations.count == 2,"status reps")
                            }
                        }
                    }
                }
                print("Native template matrix: 20 combinations × 2 appearances × 2 bitmap scales")
                button.appearance = nil
                button.image = d.images[c.key]
                try await routes(d)
                if !input.bool("measure") {try await probeDiagnostics(d)}
                let p:Fields = ["name":"本地测试网关","type":"easyconnect","gateway":input.string("gateway"),
                                "username":input.string("username"),"ca":input.string("ca")]
                c.send("saveProfile",["profile":p])
                try await wait("profile") { !c.current.isEmpty }
                let savedProfile=c.current
                if !input.bool("measure") {try await scaleTest(d)}
                d.vpn()
                try await wait("stale credential panel"){ d.auth.qaPanel?.isVisible == true }
                var changed=savedProfile
                changed["gateway"]="https://127.0.0.1:1/"
                c.send("saveProfile",["profile":changed])
                try await wait("changed portal"){c.current.string("gateway")==changed.string("gateway")}
                d.auth.qaCredentials(input.string("username"),input.string("password"))
                try await wait("stale profile refused"){ c.issue==Message.text("stale") && d.auth.qaPanel==nil && c.phase == .off }
                c.issue=""
                c.send("saveProfile",["profile":savedProfile])
                try await wait("portal restored"){c.current.string("gateway")==savedProfile.string("gateway")}
                print("Changed gateway rejected before submitting credentials")
                d.window.close()
                try await wait("background mode before login"){NSApp.activationPolicy() == .accessory && d.item.isVisible}
                if input.bool("measure") {
                    try await Meter.idle(d)
                    // idle() opens the main window and closes it a second time.
                    try await wait("second close after visible sample"){
                        !d.window.isVisible && NSApp.activationPolicy() == .accessory && d.item.isVisible
                    }
                }
                d.vpn()
                try await wait("login before sleep"){d.auth.qaPanel?.isVisible == true}
                let center=d.workspace.center
                center.post(name:NSWorkspace.willSleepNotification,object:nil)
                try check(d.workspace.sleeping && d.auth.qaPanel==nil,"suspend closes sign in")
                center.post(name:NSWorkspace.didWakeNotification,object:nil)
                try check(!d.workspace.sleeping && !d.window.isVisible && d.auth.qaPanel==nil,"wake should not show sign in")

                var credentialsBox=NSRect.zero,credentialsInput=NSSize.zero
                @MainActor func checkSecureField() throws {
                    guard let input=d.auth.qaField,
                          let placeholder=input.placeholderAttributedString,
                          let font=placeholder.attribute(.font,at:0,effectiveRange:nil) as? NSFont else {
                        throw Failure.check("missing native secure entry")
                    }
                    try check(input.alignment == .left && input.font?.pointSize==12 && font.pointSize==12 && TypeScale.code.weight==400 &&
                        font.familyName=="Google Sans","inconsistent native type")
                    try check(input.frame.height>=24 && input.frame.height<=28 && input.frame.width>=240,
                              "incorrect input size \(input.frame)")
                    try check(input.stringValue.isEmpty,"secret present before input")
                    let hiddenOTP = d.auth.qaForm?.isToken == true && d.auth.qaForm?.freeformCode == false
                    try check(input.focusRingType == (hiddenOTP ? .none : .default),
                              "unexpected focus ring state for secure entry (hiddenOTP=\(hiddenOTP), ring=\(input.focusRingType.rawValue))")
                }
                @MainActor func login() async throws {
                    let menu=d.statusMenu.menu
                    try await openMenu(d)
                    guard let entry=menu.items.first(where:{$0.title=="连接…" || $0.title=="重新连接…"}),entry.isEnabled else {throw Failure.check("no native VPN command")}
                    menu.performActionForItem(at:menu.index(of:entry))
                    try await wait("credential panel") {d.auth.qaPanel?.isVisible == true}
                    try check(!d.window.isVisible && NSApp.activationPolicy() == .accessory && d.item.isVisible,
                              "login changed main window or Dock visibility")
                    try await Task.sleep(nanoseconds:120_000_000)
                    if let panel=d.auth.qaPanel {
                        try checkSecureField()
                        credentialsBox=panel.frame
                        credentialsInput=d.auth.qaFrame.size
                        print("Credential form",credentialsBox,credentialsInput,"active",NSApp.isActive,"key",panel.isKeyWindow)
                        try await paired(panel,"login")
                    }
                    d.auth.qaCredentials(input.string("username"),input.string("password"))
                }
                try await login()
                try await wait("visible challenge") { c.phase == .otp && d.auth.qaPanel != nil }
                try await Task.sleep(nanoseconds:250_000_000)
                if let panel = d.auth.qaPanel {
                    print("Modal",panel.frame, "visible",panel.isVisible,"active", NSApp.isActive, "key",panel.isKeyWindow, "eligible",panel.canBecomeKey,"editor",d.auth.qaEditor,"input",d.auth.qaFrame)
                    try screenshot(panel,"otp")
                }
                @MainActor func inputReady() -> Bool {
                    if input.bool("locked") {
                        return d.auth.qaPanel?.isVisible == true && d.auth.qaEditor
                    }
                    return d.auth.qaFocused
                }
                try await wait("first challenge") { c.phase == .otp && inputReady() }
                try await openMenu(d)
                try check(d.statusMenu.menu.item(withTitle:"输入动态口令…") != nil,"OTP action on menu")
                try check(!d.window.isVisible && d.auth.promptCount == 1 && !d.canInstallUpdate,"menu-only challenge")
                guard let panel = d.auth.qaPanel else { throw Failure.check("missing panel") }
                try checkSecureField()
                try check(credentialsBox==panel.frame && credentialsInput==d.auth.qaFrame.size &&
                          panel.frame.width==AuthMetrics.width,"credential and code geometry differs \(credentialsBox) -> \(panel.frame)")
                try await paired(panel,"otp")
                for _ in 0..<3 { c.send("snapshot") }
                try await Task.sleep(nanoseconds:150_000_000)
                try check(d.auth.promptCount == 1,"duplicated challenge")
                guard let cancelEditor=d.auth.qaField?.currentEditor() as? NSTextView else {
                    throw Failure.check("missing editor for Escape")
                }
                if !input.bool("measure") {
                    try await zoomWhileEnteringCode(d, panel:panel, editor:cancelEditor)
                    try check(inputReady(),"zoom lost challenge focus")
                }
                cancelEditor.doCommand(by:#selector(NSResponder.cancelOperation(_:)))
                try await wait("cancel") { c.phase == .off && d.auth.qaPanel == nil }
                try await login()
                try await wait("second challenge") { c.phase == .otp && inputReady() }
                let n = c.vpn.number("challenge")
                let retryPanel=d.auth.qaPanel
                guard let activeField=d.auth.qaField,let editor=activeField.currentEditor() as? NSTextView else {
                    throw Failure.check("missing focused editor")
                }
                editor.insertText("000111",replacementRange:editor.selectedRange())
                try await settle()
                try check(activeField.stringValue=="000111" && editor.font?.pointSize == 12 &&
                          editor.alignment == .left, "input editor geometry \(String(describing:editor.font))")
                print("Native secure field · 12 pt left aligned during editing")
                if let retryPanel {try await paired(retryPanel,"otp-input")}
                editor.doCommand(by:#selector(NSResponder.insertNewline(_:)))
                try await wait("new challenge") { c.phase == .otp && c.vpn.number("challenge") != n && inputReady() }
                try check(d.auth.promptCount == 3,"retry count")
                try check(d.auth.qaPanel === retryPanel && d.auth.qaPanel?.frame==credentialsBox,"new panel or moved retry")
                try checkSecureField()
                if let retryPanel {try await paired(retryPanel,"otp-retry")}
                d.auth.qaSubmit(input.string("otp"))
                try await wait("connected") { c.phase == .connected && d.auth.qaPanel == nil }
                try check(button.image === d.images[c.key] && !d.window.isVisible,"menu status after auth")
                let previousSession=c.vpn.number("since")
                center.post(name:NSWorkspace.willSleepNotification,object:nil)
                center.post(name:NSWorkspace.didWakeNotification,object:nil)
                try await Task.sleep(nanoseconds:300_000_000)
                try check(c.phase == .connected && c.vpn.number("since")==previousSession && !d.window.isVisible,"wake session changed")
                if input.bool("measure") {try await Meter.active(d)}
                else {
                    d.show()
                    try await settle(230)
                    try screenshot(d.window,"connected")
                    d.navigation.page = .vpn
                    try await settle(230)
                    try screenshot(d.window,"vpn-connected")
                    d.window.close()
                    try await wait("VPN still active in background"){NSApp.activationPolicy() == .accessory}
                    _=try await reply(c,"snapshot")
                    try check(c.phase == .connected && c.vpn.number("since")==previousSession,"close interrupted VPN")
                }
                c.send("disconnect")
                try await wait("disconnected") { c.phase == .off }
                try check(c.issue.isEmpty,"unexpected app error")
                if !input.bool("measure"){d.show();try await pages(d);d.window.close()}
                if !input.bool("locked") { print("Foreground key-window focus passed") }
                try await quitWithListener(d,fromApplicationMenu:input.bool("measure"))
            } catch {
                print("Native QA failed",error,"state",d.core.phase.rawValue,"message",d.core.issue,"vpn",d.core.lastError)
                d.core.stop { exit(1) }
            }
        }
    }
}
