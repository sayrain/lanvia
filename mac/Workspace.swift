import AppKit
import ServiceManagement

@MainActor
final class Workspace: NSObject {
    let shortcut = HotKey()
    let alerts = LocalAlerts()
    let dns = LocalDNSMonitor()
    private let wifi = WiFiMonitor()
    private let core: Core
    private let auth: Authentication
    private var enabled = false
    private var listening = false
    private(set) var sleeping = false
    var refresh: (() -> Void)?
    #if LANVIA_QA
    let center = NotificationCenter()
    #else
    let center = NSWorkspace.shared.notificationCenter
    #endif

    init(_ core:Core, _ auth:Authentication) { self.core = core; self.auth = auth }

    func start() {
        guard !listening else { return }
        listening = true
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        dns.pathChanged = { [weak self] in
            guard let self, !self.sleeping else { return }
            self.core.invalidateLeakCheck(clear: true)
            self.wifi.sync(self.core, changed: true)
        }
        #endif
        dns.start(core)
        center.addObserver(self,selector:#selector(suspend),name:NSWorkspace.willSleepNotification,object:nil)
        center.addObserver(self,selector:#selector(wake),name:NSWorkspace.didWakeNotification,object:nil)
    }
    func stop() {
        if listening { center.removeObserver(self); listening = false }
        shortcut.stop()
        wifi.stop()
        dns.stop()
        alerts.stop()
    }
    @objc private func suspend() {
        guard !sleeping else { return }
        sleeping = true
        wifi.stop()
        auth.suspend()
        if core.ready { core.send("suspend") }
    }
    @objc private func wake() {
        guard sleeping else { return }
        sleeping = false
        core.invalidateLeakCheck(clear: true)
        if core.ready {
            dns.refresh()
            core.send("wake")
            refresh?()
        }
    }
    func sync() {
        let requested = core.preferences.bool("hotkey")
        if requested != enabled {
            enabled = requested
            if requested {
                if !shortcut.register() { core.issue = "快捷键 ⌃⌥⌘L 已占用或不可用。请关闭冲突的快捷键后重新启用。" }
            } else { shortcut.stop() }
            core.hotkeyActive = shortcut.registered
        }
        if !sleeping {
            #if !LANVIA_QA && !LANVIA_UPDATE_TEST
            wifi.sync(core)
            #endif
            alerts.sync(core)
        }
    }
}

@MainActor extension Core {
    func inspectLogin() {
        let path = Bundle.main.bundleURL.path
        let relocated = path.contains("/AppTranslocation/") || path.hasPrefix("/Volumes/")
        switch SMAppService.mainApp.status {
        case .enabled: loginStatus = "enabled"
        case .requiresApproval: loginStatus = "approval"
        case .notRegistered: loginStatus = "absent"
        case .notFound: loginStatus = relocated ? "missing" : "absent"
        @unknown default: loginStatus = "unknown"
        }
    }
    // No imported setting may register or remove a login item.
    func setLogin(_ enabled:Bool) {
        #if LANVIA_QA
        issue = "测试版不会修改系统登录项。"
        #else
        do {
            if enabled { try SMAppService.mainApp.register() }
            else { try SMAppService.mainApp.unregister() }
            inspectLogin()
            if loginStatus == "approval" { notice = "请在系统设置的登录项与扩展中允许 Lanvia。" }
        } catch {
            inspectLogin()
            issue = "登录项未能更改，请检查应用位置、签名和系统设置。"
        }
        #endif
    }
    func setPreference(_ key:String,_ value:Any,then:((Fields)->Void)?=nil) {
        guard ready else { return }
        persist(onFailure:then) { [weak self] in
            guard let self else { return }
            self.send("preference",["name":key,"value":value],then:then)
        }
    }
}
