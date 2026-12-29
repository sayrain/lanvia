import AppKit
import SwiftUI
import Darwin

@main
struct LanviaApp {
    @MainActor static func main() throws {
        signal(SIGPIPE,SIG_IGN)
        let app = NSApplication.shared
        let images = try MenuImages()
        #if LANVIA_QA && !LANVIA_UPDATE_TEST
        if CommandLine.arguments.contains("--offline-routes") || CommandLine.arguments.contains("--offline-auth") {
            app.setActivationPolicy(.prohibited)
            NativeChecks.offlineRoutes(authentication:CommandLine.arguments.contains("--offline-auth"))
            app.run()
            return
        }
        #endif
        if CommandLine.arguments.contains("--check-assets") {
            guard images.validate(), TypeScale.verify() else { exit(1) }
            print(Brand.title + " " + Brand.version + " · 20/20 · Google Sans + PingFang SC")
            return
        }
        if let other = NSRunningApplication.runningApplications(withBundleIdentifier:Brand.bundleID)
            .first(where:{ $0.processIdentifier != ProcessInfo.processInfo.processIdentifier && !$0.isTerminated }) {
            other.activate(options:[.activateAllWindows])
            return
        }
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        cleanupOrphanProcesses()
        #endif
        let delegate = Delegate(images:images)
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        withExtendedLifetime(delegate) { app.run() }
    }

    #if !LANVIA_QA && !LANVIA_UPDATE_TEST
    /// 仅清理当前用户遗留的孤儿辅助进程（ppid == 1 且绝对路径严格属于当前应用包或 /Applications/Lanvia.app）。
    private static func cleanupOrphanProcesses() {
        let count = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
        guard count > 0 else { return }
        let capacity = Int(count) / MemoryLayout<pid_t>.size + 32
        var pids = [pid_t](repeating: 0, count: capacity)
        let bytes = proc_listpids(UInt32(PROC_ALL_PIDS), 0, &pids, Int32(capacity * MemoryLayout<pid_t>.size))
        guard bytes > 0 else { return }
        let me = getpid()
        let uid = getuid()
        let appRoots = Set([
            Bundle.main.bundleURL.standardizedFileURL.path,
            "/Applications/\(Brand.name).app"
        ])
        let corePaths = Set(appRoots.map { "\($0)/Contents/MacOS/\(Brand.core)" })
        let proxyPaths = Set(appRoots.map { "\($0)/Contents/Helpers/\(Brand.value("LanviaGuard"))" })
        func inspectOrphan(_ pid: pid_t) -> String? {
            guard pid > 1, pid != me else { return nil }
            var info = proc_bsdinfo()
            let got = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size))
            guard got == MemoryLayout<proc_bsdinfo>.size, info.pbi_uid == uid, info.pbi_ppid == 1 else { return nil }
            var pathBuf = [CChar](repeating: 0, count: 4096)
            let plen = proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
            guard plen > 0 else { return nil }
            return String(cString: pathBuf)
        }
        var coreOrphans: [pid_t] = []
        var proxyOrphans: [pid_t] = []
        let total = Int(bytes) / MemoryLayout<pid_t>.size
        for i in 0..<total {
            let pid = pids[i]
            guard let path = inspectOrphan(pid) else { continue }
            if corePaths.contains(path) {
                coreOrphans.append(pid)
            } else if proxyPaths.contains(path) {
                proxyOrphans.append(pid)
            }
        }
        let targets = proxyOrphans + coreOrphans
        guard !targets.isEmpty else { return }
        for pid in targets { _ = kill(pid, SIGTERM) }
        for _ in 0..<30 {
            if targets.allSatisfy({ kill($0, 0) != 0 && errno == ESRCH }) { break }
            usleep(50_000)
        }
        // 发 SIGKILL 前再次复核 uid、ppid==1 与绝对路径，防止 PID 复用误杀无关进程；绝不对 proxyGuard 发 SIGKILL。
        for pid in coreOrphans {
            if let path = inspectOrphan(pid), corePaths.contains(path) {
                _ = kill(pid, SIGKILL)
            }
        }
    }
    #endif
}

@MainActor
final class Delegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuItemValidation {
    let core = Core()
    let navigation = Navigation()
    lazy var auth = Authentication(core:core)
    lazy var workspace = Workspace(core,auth)
    let images: MenuImages
    private(set) var item: NSStatusItem!
    private(set) var window: NSWindow!
    private var closing = false
    private var lastKey: MenuKey?
    init(images:MenuImages) { self.images = images }

    static let minimumWindow=WindowZoom.base
    lazy var statusMenu=StatusMenu(core:core,navigation:navigation)
    lazy var statusPopover=StatusPopover(core:core,navigation:navigation)
    private var lastRate=false
    private var lastClassicMenu:Bool?
    private var look=""
    private var lastWatch:NSDictionary?
    private var mainWindowClosed=false

    func applicationDidFinishLaunching(_ notification:Notification) {
        mainMenu()
        let screen=NSScreen.main?.visibleFrame.size ?? NSSize(width:1280,height:840)
        let frame=NSRect(x:0,y:0,width:min(1152,max(912,screen.width-48)),height:min(754,max(614,screen.height-36)))
        window=NSWindow(contentRect:frame,styleMask:[.titled,.resizable,.closable,.miniaturizable,.fullSizeContentView],backing:.buffered,defer:false)
        window.title=Brand.name
        window.titlebarAppearsTransparent=true
        window.titleVisibility = .hidden
        window.titlebarSeparatorStyle = .none
        window.isMovableByWindowBackground=true
        window.isReleasedWhenClosed=false
        window.delegate=self
        let root=NSHostingView(rootView:RootView().environmentObject(core).environmentObject(core.meter).environmentObject(navigation).frame(minWidth:Self.minimumWindow.width,minHeight:Self.minimumWindow.height).scaledInterface(core.zoom))
        root.sizingOptions=[.minSize]
        root.safeAreaRegions=[]
        window.contentView=root
        window.minSize=Self.minimumWindow
        window.center()
        item=NSStatusBar.system.statusItem(withLength:NSStatusItem.variableLength)
        item.button?.imagePosition = .imageLeading
        item.button?.imageScaling = .scaleNone
        syncStatusInteraction()
        statusMenu.tracking = { [weak self] _ in self?.watch() }
        statusPopover.tracking = { [weak self] _ in self?.watch() }
        navigation.bringForward = { [weak self] in self?.show() }
        navigation.refresh = { [weak self] in self?.watch() }
        navigation.closeMenu = { [weak self] in
            self?.statusMenu.menu.cancelTracking()
            self?.statusPopover.close()
        }
        navigation.authenticate = { [weak self] profile,action in self?.auth.start(profile,action:action) }
        navigation.sheetChanged = { [weak self] open in
            self?.core.sheetActive = open
            self?.core.sheetIssue = ""
        }
        navigation.enterCode = { [weak self] in self?.auth.raise() }
        navigation.quit = { [weak self] in self?.quit() }
        navigation.showAbout = { [weak self] in self?.about() }
        workspace.start()
        workspace.shortcut.pressed = { [weak self] in self?.show() }
        workspace.refresh = { [weak self] in self?.watch(force:true) }
        core.updated = { [weak self] in self?.sync() }
        core.changedTraffic = { [weak self] in self?.statusText() }
        core.updates.safe = { [weak self] in self?.canInstallUpdate == true }
        core.updates.safeExplicit = { [weak self] in self?.canInstallUpdateExplicit == true }
        core.updates.installBlocked = { [weak self] in
            guard let self, !self.closing else { return }
            // A menu action closes its own surface. Reveal the reason without
            // changing pages, discarding input or turning off a live tunnel.
            self.show()
            if self.navigation.editor != nil {
                self.core.sheetIssue = "请先完成或取消当前编辑，再重启更新。"
            } else {
                self.core.showNotice(self.core.restartBlockMessage, tone: .warning)
            }
        }
        core.updates.notice = { [weak self] text in self?.core.notice=text }
        core.updates.didFinishUpdate = { [weak self] in self?.core.onApplicationUpdated() }
        core.firstState = { [weak self] in
            self?.core.inspectService(probeHealth: true)
            self?.core.inspectCertificateTrust()
            self?.core.detectStaleLocalProxy()
            self?.workspace.dns.refresh(force: true)
            self?.watch(force:true)
            if self?.core.wifiPause == nil { self?.core.updates.launched() }
        }
        sync()
        show()
        core.launch()
        #if LANVIA_UPDATE_TEST
        UpdateScenario.start(self)
        #elseif LANVIA_QA
        NativeChecks.start(self)
        #endif
    }
    private func statusText() {
        guard let button=item.button else {return}
        if statusMenu.isOpen {statusMenu.updateMetrics()}
        let prefs=core.preferences
        let speeds=prefs.bool("showRate")
        let vpn=prefs.bool("showVPN")
        let rate=core.traffic.object("rate")
        func value(_ key:String)->String {
            let n=Format.value(rate.number(key),decimals:0)
            return n.amount+String(n.unit.prefix(1))
        }
        var text=speeds ? "  ↓"+value("down")+" ↑"+value("up"):""
        if vpn {
            let shortVPN = [VPNPhase.off:"待命",.connecting:"连中",.otp:"待验证",.connected:"已连",.error:"异常"][core.effectivePhase,default:"—"]
            text += speeds ? " · VPN \(shortVPN)" : "  VPN \(shortVPN)"
        }
        if text != button.title {
            button.attributedTitle=NSAttributedString(string:text,attributes:[.font:TypeScale.badge.native])
        }
        // Size to the actual title instead of a fixed reservation, which left a
        // wide empty gap before the next menu-bar item. Quantize to a small grid
        // so the item does not resize on every per-second digit change.
        let width:CGFloat
        if !speeds && !vpn {
            width = NSStatusItem.variableLength
        } else {
            let textWidth = button.attributedTitle.size().width
            width = 28 + ceil(textWidth/6)*6 + 6
        }
        if item.length != width {item.length=width}
        let status = core.tunnelWaitLabel.map { "Lanvia · " + $0 } ?? core.key.label(for:core.phaseLabel)
        let details = speeds ? " · 下载 "+Format.size(rate.number("down"))+"/s · 上传 "+Format.size(rate.number("up"))+"/s" : ""
        let described = core.wifiPause?.title ?? (status + details)
        if button.toolTip != described {
            button.toolTip=described
            button.setAccessibilityLabel(described)
        }
    }
    func sync() {
        guard !closing else {return}
        let key=core.key
        if core.wifiPause?.phase == .waiting {
            if lastKey != nil {
                item.button?.image = NSImage(systemSymbolName:"wifi.exclamationmark",accessibilityDescription:"Lanvia 已暂停")
                lastKey = nil
            }
        } else if key != lastKey {
            item.button?.image=images[key]
            lastKey=key
        }
        core.zoom.sync()
        let p=core.preferences
        if look != p.string("appearance") {
            look=p.string("appearance")
            NSApp.appearance=look=="light" ? NSAppearance(named:.aqua) : look=="dark" ? NSAppearance(named:.darkAqua):nil
        }
        syncPresence()
        syncStatusInteraction()
        statusText()
        workspace.sync()
        if core.wifiPause?.phase == .releasing { auth.suspend() }
        else if !workspace.sleeping { auth.update() }
    }
    // Closing the main window temporarily overrides both visibility preferences.
    // Keep an entry point even if AppKit rejects a policy change.
    private func syncPresence() {
        let p=core.preferences
        let dock = !mainWindowClosed && !p.bool("hideDock")
        let policy:NSApplication.ActivationPolicy=dock ? .regular:.accessory
        if !dock && !item.isVisible {item.isVisible=true}
        if NSApp.activationPolicy() != policy {
            let keepPanel=NSApp.isActive && auth.isPresenting
            let keepWindow = !mainWindowClosed && window.isKeyWindow
            if NSApp.setActivationPolicy(policy) {
                if keepPanel {auth.raise()}
                else if keepWindow {window.makeKeyAndOrderFront(nil);NSApp.activate(ignoringOtherApps:true)}
            }
        }
        let visible = !p.bool("hideMenu") || !dock || NSApp.activationPolicy() != .regular
        if item.isVisible != visible {item.isVisible=visible}
        if lastRate != (visible && p.bool("showRate")) {
            lastRate=visible && p.bool("showRate")
            watch()
        }
    }
    func watch(force:Bool=false) {
        guard core.ready, !closing else {return}
        let visible = !mainWindowClosed && window.isVisible && !window.isMiniaturized && !NSApp.isHidden
        let live = !workspace.sleeping && (visible || statusMenu.isOpen || statusPopover.isOpen || lastRate)
        let query:Fields=visible ? navigation.query:["section":"summary"]
        let intent:NSDictionary=["live":live,"query":query]
        if !force, lastWatch?.isEqual(intent)==true {return}
        lastWatch=intent
        core.watch(live:live,query:query)
    }
    func windowWillResize(_ sender:NSWindow,to frameSize:NSSize)->NSSize {
        NSSize(width:max(frameSize.width,core.zoom.minimum.width),height:max(frameSize.height,core.zoom.minimum.height))
    }
    func windowDidChangeScreen(_ notification:Notification) {core.zoom.sync()}
    func windowDidChangeScreenProfile(_ notification:Notification) {core.zoom.sync()}
    func applicationShouldTerminateAfterLastWindowClosed(_ sender:NSApplication)->Bool {false}
    func windowWillClose(_ notification:Notification) {
        guard !closing,notification.object as? NSWindow === window else {return}
        mainWindowClosed=true
        navigation.unsavedPort=false
        window.makeFirstResponder(nil)
        watch()
        // Wait for AppKit to finish closing. A reopen or quit can win this turn.
        DispatchQueue.main.async { [weak self] in
            guard let self,!self.closing,self.mainWindowClosed else {return}
            self.syncPresence()
        }
    }
    func windowDidMiniaturize(_ notification:Notification) { watch() }
    func windowDidDeminiaturize(_ notification:Notification) { watch() }
    func applicationDidHide(_ notification:Notification) {watch()}
    func applicationDidUnhide(_ notification:Notification) {watch()}
    func applicationDidBecomeActive(_ notification:Notification) {
        if window != nil {auth.didActivate()}
        if window != nil && navigation.page == .settings {
            core.inspectService()
            core.inspectLogin()
            core.inspectCertificateTrust()
            core.detectStaleLocalProxy()
        }
    }
    @objc func show() {
        guard !closing,window != nil else {return}
        let reopening=mainWindowClosed
        mainWindowClosed=false
        syncPresence()
        if NSApp.isHidden {NSApp.unhide(nil)}
        if window.isMiniaturized { window.deminiaturize(nil) }
        window.makeKeyAndOrderFront(nil)
        NSApp.activate()
        if auth.isPresenting {auth.raise()}
        watch()
        if reopening {
            // A status-menu action can finish before activation switches back to
            // regular. Never take focus from an editor, login panel or new sheet.
            DispatchQueue.main.asyncAfter(deadline:.now()+0.15) { [weak self] in
                guard let self,!self.closing,!self.mainWindowClosed,self.window.isVisible,
                      !self.window.isMiniaturized,!self.window.isKeyWindow,
                      NSApp.keyWindow==nil,
                      !self.auth.isPresenting,self.window.attachedSheet==nil,NSApp.modalWindow==nil else {return}
                if NSApp.isHidden {NSApp.unhide(nil)}
                NSApp.activate(ignoringOtherApps:true)
                self.window.makeKeyAndOrderFront(nil)
            }
        }
    }
    private var isEditingVisibleWindow: Bool {
        guard !mainWindowClosed, window.isVisible else { return false }
        return navigation.unsavedPort || window.firstResponder is NSTextView
    }
    var canInstallUpdate:Bool {
        !closing && !workspace.sleeping && core.readyToRestart && !auth.isPresenting &&
        !isEditingVisibleWindow && navigation.editor==nil && window.attachedSheet==nil && NSApp.modalWindow==nil &&
        !statusMenu.isOpen && !statusPopover.isOpen
    }
    var canInstallUpdateExplicit: Bool {
        !closing && !workspace.sleeping && core.readyToRestartExplicit && !auth.isPresenting &&
        navigation.editor == nil && window.attachedSheet == nil && NSApp.modalWindow == nil
    }
    func validateMenuItem(_ menuItem: NSMenuItem) -> Bool {
        if menuItem.action == #selector(copyShellProxy) {
            menuItem.title = core.shellProxyTitle
            menuItem.toolTip = core.shellProxyHelp
            return core.canCopyShellProxy
        }
        if menuItem.action == #selector(checkUpdate) {
            return core.wifiPause == nil && core.updates.canCheck
        }
        if menuItem.action == #selector(search) || menuItem.action == #selector(settings) || menuItem.action == #selector(visit(_:)) {
            return navigation.editor == nil && window?.attachedSheet == nil
        }
        return true
    }
    func applicationShouldHandleReopen(_ sender:NSApplication,hasVisibleWindows flag:Bool)->Bool {
        show()
        if !flag && core.ready {core.updates.check()}
        return true
    }
    func application(_ application:NSApplication,open urls:[URL]) {
        guard let url = urls.first, url.scheme?.lowercased() == Brand.scheme,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
              let page = url.host, ["open","vpn","subscriptions","settings","rules"].contains(page)
        else { return }
        navigation.page = Page(rawValue:page) ?? .overview
        if window != nil { show() }
    }
    func applicationShouldTerminate(_ sender:NSApplication)->NSApplication.TerminateReply {
        if closing { return .terminateLater }
        closing = true
        core.wifiPause = nil
        statusPopover.close()
        statusMenu.menu.cancelTracking()
        core.updates.stop()
        workspace.stop()
        DispatchQueue.main.async { [weak self] in
            self?.core.stop { NSApp.reply(toApplicationShouldTerminate:true) }
        }
        return .terminateLater
    }
    @objc func about() {
        NSApp.orderFrontStandardAboutPanel(options:[.applicationName:Brand.title,
            .applicationVersion:Brand.version, .credits:NSAttributedString(string:"独立开发的本地网络客户端 · GPL-3.0\n更新来自 GitHub · sayrain/lanvia，不收集遥测。",attributes:[.font:TypeScale.note.native])])
        NSApp.activate()
    }
    func mainMenu() {
        let bar = NSMenu()
        let app = NSMenuItem();bar.addItem(app)
        let actions = NSMenu(title:Brand.name);app.submenu = actions
        actions.addItem(withTitle:"关于 Lanvia",action:#selector(about),keyEquivalent:"").target = self
        actions.addItem(withTitle:"检查并更新…",action:#selector(checkUpdate),keyEquivalent:"").target=self
        actions.addItem(withTitle:"设置…",action:#selector(settings),keyEquivalent:",").target=self
        actions.addItem(.separator())
        actions.addItem(withTitle:"隐藏 Lanvia",action:#selector(NSApplication.hide(_:)),keyEquivalent:"h")
        actions.addItem(withTitle:"退出 Lanvia",action:#selector(NSApplication.terminate(_:)),keyEquivalent:"q")
        let edit = NSMenuItem();bar.addItem(edit)
        let editMenu = NSMenu(title:"编辑");edit.submenu = editMenu
        for (title,selector,key) in [("撤销","undo:","z"),("重做","redo:","Z"),("剪切","cut:","x"),("复制","copy:","c"),("粘贴","paste:","v"),("全选","selectAll:","a")] {
            editMenu.addItem(withTitle:title,action:NSSelectorFromString(selector),keyEquivalent:key)
        }
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle:"搜索",action:#selector(search),keyEquivalent:"f").target=self
        let copyProxy=editMenu.addItem(withTitle:"复制终端代理命令",action:#selector(copyShellProxy),keyEquivalent:"C")
        copyProxy.keyEquivalentModifierMask=[.command,.shift]
        copyProxy.target=self
        let sections=NSMenu(title:"前往")
        let top=NSMenuItem()
        bar.addItem(top)
        top.submenu=sections
        for (index,page) in Page.allCases.enumerated() {
            let row=sections.addItem(withTitle:page.label,action:#selector(visit(_:)),keyEquivalent:String(index+1))
            row.tag=index
            row.target=self
        }
        let windows = NSMenu(title:"窗口")
        let win = NSMenuItem();bar.addItem(win);win.submenu = windows
        windows.addItem(withTitle:"打开主窗口",action:#selector(show),keyEquivalent:"").target = self
        windows.addItem(withTitle:"关闭",action:#selector(NSWindow.performClose(_:)),keyEquivalent:"w")
        windows.addItem(withTitle:"最小化",action:#selector(NSWindow.performMiniaturize(_:)),keyEquivalent:"m")
        core.zoom.install(in:windows,app:self)
        let help=NSMenu(title:"帮助")
        let last=NSMenuItem()
        last.submenu=help
        bar.addItem(last)
        help.addItem(withTitle:"Lanvia 使用帮助与反馈",action:#selector(helpGuide),keyEquivalent:"?").target=self
        help.addItem(withTitle:"键盘快捷键",action:#selector(shortcuts),keyEquivalent:"").target=self
        NSApp.mainMenu = bar
        NSApp.helpMenu=help
        NSApp.windowsMenu = windows
    }

    @objc func helpGuide() {show();navigation.edit(.help)}
    @objc func shortcuts() {show();navigation.edit(.shortcuts)}
    @objc func checkUpdate() {
        guard core.wifiPause == nil, core.updates.canCheck else { return }
        navigation.settingsSearch=""
        navigation.show(.settings)
        core.updates.check(manual:true)
    }
    @objc func settings() {
        guard navigation.editor == nil, window?.attachedSheet == nil else { return }
        navigation.settingsSearch=""
        navigation.show(.settings)
    }
    @objc func search() {
        guard navigation.editor == nil, window?.attachedSheet == nil else { return }
        show()
        navigation.search()
    }
    @objc func copyShellProxy() {core.copyShellProxy()}
    @objc func visit(_ sender:NSMenuItem){
        guard navigation.editor == nil, window?.attachedSheet == nil else { return }
        navigation.show(Page.allCases[sender.tag])
    }
    @objc func vpn() { if core.isBusy { core.send("disconnect") } else { navigation.signIn(core.current) } }
    @objc func quit() {NSApp.terminate(nil)}

    private func syncStatusInteraction() {
        #if LANVIA_QA
        guard lastClassicMenu != true, let button = item?.button else { return }
        lastClassicMenu = true
        statusPopover.close()
        button.target = nil
        button.action = nil
        button.sendAction(on: [])
        item.menu = statusMenu.menu
        #else
        let classic = !core.preferences.bool("popoverMenu")
        guard lastClassicMenu != classic, let button = item?.button else { return }
        lastClassicMenu = classic
        if classic {
            statusPopover.close()
            button.target = nil
            button.action = nil
            button.sendAction(on: [])
            item.menu = statusMenu.menu
        } else {
            item.menu = nil
            button.target = self
            button.action = #selector(statusItemClicked(_:))
            button.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }
        #endif
    }

    @objc private func statusItemClicked(_ sender: NSStatusBarButton) {
        if NSApp.currentEvent?.type == .rightMouseUp {
            statusPopover.close()
            statusMenu.menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.height + 4), in: sender)
        } else {
            statusPopover.toggle(relativeTo: sender)
        }
    }
}
