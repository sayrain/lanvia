import AppKit

@MainActor extension Core {
    func groupValue(_ group:Fields)->String {
        config.object("choices")[group.id] as? String ?? group.strings("members").first ?? ""
    }
    func refreshFeeds() {
        send("refreshAll") { [weak self] result in
            guard result["error"]==nil else {return}
            let data=result.object("data")
            self?.notice="订阅更新完成，成功 \(data.number("success"))，失败 \(data.number("failed"))，跳过 \(data.number("skipped"))。"
        }
    }
    var canRefresh:Bool { feeds.contains{$0.bool("remote") && $0.bool("enabled") && !busyJobs.bool($0.id)} }
    func setMode(_ value:String){ persist { [weak self] in self?.send("mode",["mode":value]) } }
    var canToggleNetwork:Bool {ready && !proxyChanging && !tunChanging && !recovery}
    func toggleTunnel(_ enabled:Bool,navigation:Navigation) {
        if enabled {
            inspectService()
            guard serviceState=="enabled" else {
                navigation.settingsSearch="网络服务"
                navigation.show(.settings)
                notice="先在设置中注册并允许网络服务，再手动开启 TUN。"
                return
            }
        }
        setTunnel(enabled)
    }
}

/// Leave anchoring, focus, vibrancy, submenus, dismissal and keyboard
/// navigation to AppKit. Only the read-only rate summary uses a custom view.
@MainActor final class StatusMenu:NSObject,NSMenuDelegate {
    let menu=NSMenu(title:Brand.name)
    private let core:Core
    private let navigation:Navigation
    private let metrics=NSView(frame:NSRect(x:0,y:0,width:272,height:48))
    private let rate=NSTextField(labelWithString:"")
    private let total=NSTextField(labelWithString:"")
    var tracking:((Bool)->Void)?
    private(set) var isOpen=false
    init(core:Core,navigation:Navigation) {
        self.core=core
        self.navigation=navigation
        super.init()
        menu.autoenablesItems=false
        menu.delegate=self
        menu.minimumWidth=metrics.frame.width
        menu.font=TypeScale.body.native
        for (label,y,style) in [(rate,24,TypeScale.name),(total,4,TypeScale.note)] {
            label.frame=NSRect(x:18,y:y,width:238,height:19)
            label.lineBreakMode = .byTruncatingTail
            label.autoresizingMask=[.width]
            label.font=style.native
            label.textColor=label===rate ? .labelColor:.secondaryLabelColor
            metrics.addSubview(label)
        }
    }
    func updateMetrics() {
        let snapshot=core.traffic
        let speeds=snapshot.object("rate")
        let left=Quota(core.primaryFeed).left
        rate.stringValue="↓ "+Format.size(speeds.number("down"))+"/s      ↑ "+Format.size(speeds.number("up"))+"/s"
        rate.setAccessibilityLabel("下载 "+Format.size(speeds.number("down"))+"/s，上传 "+Format.size(speeds.number("up"))+"/s")
        total.stringValue="今日 "+Format.size(snapshot.object("today").bytes)+"     "+(left==nil ? "暂无套餐用量":"剩余 "+Format.size(left))
    }
    func menuWillOpen(_ menu:NSMenu) {
        isOpen=true
        tracking?(true)
    }
    func menuDidClose(_ menu:NSMenu) {
        isOpen=false
        tracking?(false)
    }
    private typealias Action = @MainActor ()->Void
    @objc private func performEntry(_ sender:NSMenuItem) {
        guard let action=sender.representedObject as? Action else {return}
        action()
    }
    @discardableResult private func add(_ title:String,to parent:NSMenu?=nil,check:Bool=false,
                        enabled:Bool=true,key:String="",_ action:@escaping Action)->NSMenuItem {
        let label=title.split(whereSeparator:\.isNewline).joined(separator:" ")
        let short=label.count>26 ? String(label.prefix(25))+"…":label
        let row=(parent ?? menu).addItem(withTitle:short,action:#selector(performEntry(_:)),keyEquivalent:key)
        row.target=self
        row.representedObject=action
        row.state=check ? .on:.off
        row.isEnabled=enabled
        if label != short {row.toolTip=label}
        return row
    }
    private func submenu(_ title:String)->NSMenu {
        let branch=NSMenu(title:title)
        branch.autoenablesItems=false
        branch.font=menu.font
        let item=add(title){}
        item.submenu=branch
        return branch
    }
    func menuNeedsUpdate(_ menu:NSMenu) {
        guard menu===self.menu,!isOpen else {return}
        let c=core,nav=navigation
        menu.removeAllItems()
        updateMetrics()
        let header=NSMenuItem()
        header.view=metrics
        menu.addItem(header)
        menu.addItem(.separator())
        add("系统代理",check:c.systemProxy,enabled:c.canToggleNetwork){c.setSystemProxy(!c.systemProxy)}
        add("TUN",check:c.tun,enabled:c.canToggleNetwork){c.toggleTunnel(!c.tun,navigation:nav)}
        if c.ready {policy()}
        menu.addItem(.separator())
        vpn()
        let problem = !c.issue.isEmpty ? c.issue : (c.phase == .error ? c.lastError:c.notice)
        if !problem.isEmpty {
            let info=add(problem){nav.show(.overview)}
            info.toolTip=problem
            info.image=NSImage(systemSymbolName:c.issue.isEmpty && c.phase != .error ? "info.circle":"exclamationmark.triangle",accessibilityDescription:nil)
        }
        menu.addItem(.separator())
        add("更新订阅",enabled:c.canRefresh){c.refreshFeeds()}
        add("测试节点延迟",enabled:!c.effective.isEmpty && !c.busyJobs.bool(c.choice) && c.mode != "direct"){c.probe([c.choice])}
        add("网络诊断…",enabled:c.ready){nav.test(online:true)}
        menu.addItem(.separator())
        add("打开主窗口"){nav.show(nav.page)}
        add("设置…",key:","){nav.settingsSearch="";nav.show(.settings)}
        add("退出 Lanvia",key:"q"){nav.quit?()}
    }
    private func policy() {
        let c=core,nav=navigation
        let modes=submenu("代理模式　"+Format.kind(c.mode))
        for kind in ["rule","global","direct"] {
            add(Format.kind(kind),to:modes,check:c.mode==kind){c.setMode(kind)}
        }
        guard !c.nodes.isEmpty else {
            add(c.feeds.isEmpty ? "导入订阅…":"管理订阅…"){
                nav.show(.subscriptions)
                if c.feeds.isEmpty {nav.edit(.feed)}
            }
            return
        }
        let choices=submenu("默认策略　"+c.name(c.selected))
        for group in c.groups.prefix(24) {
            add(group.label,to:choices,check:c.selected==group.id){c.choose(group.id)}
        }
        if !c.groups.isEmpty {choices.addItem(.separator())}
        for node in c.nodes.prefix(24) {
            add(node.label,to:choices,check:c.selected==node.id){c.choose(node.id)}
        }
        choices.addItem(.separator())
        add("全部节点与策略…",to:choices){nav.selectedGroup=c.chosenGroup.id;nav.show(.proxy)}
        let group=c.chosenGroup
        let label="节点　"+c.exitLabel+((c.effective.isEmpty || c.mode=="direct") ? "":" · "+c.latency(c.choice))
        if group.string("kind")=="select" && c.mode != "direct" {
            let members=submenu(label)
            for id in group.strings("members").prefix(40) {
                add(c.name(id),to:members,check:id==c.groupValue(group)){c.choose(id,in:group.id)}
            }
            members.addItem(.separator())
            add("查看全部组员…",to:members){nav.selectedGroup=group.id;nav.show(.proxy)}
        } else {
            add(label){nav.selectedGroup=group.id;nav.show(.proxy)}
        }
    }
    private func vpn() {
        let c=core,nav=navigation
        let profile=c.activeProfile
        let label=profile.isEmpty ? "企业 VPN":"企业 VPN · "+profile.label
        let ok=c.ready && !c.tunChanging && !c.recovery
        if c.profiles.count>1 && !c.isBusy {
            let profiles=submenu(label)
            for p in c.profiles {add(p.label,to:profiles,check:p.id==profile.id){c.send("current",["id":p.id])}}
            profiles.addItem(.separator())
            add("管理企业 VPN…",to:profiles){nav.show(.vpn)}
        } else if !profile.isEmpty {
            add(label+" · "+c.phase.label){nav.show(.vpn)}
        }
        switch c.phase {
        case .connected:
            add("断开企业 VPN",enabled:ok){c.send("disconnect")}
            add("重新认证…",enabled:ok){nav.signIn(c.activeProfile,"reconnect")}
        case .otp:
            add("输入动态口令…",enabled:ok){nav.enterCode?()}
            add("取消连接"){c.send("disconnect")}
        case .connecting: add("取消连接"){c.send("disconnect")}
        case .error,.off:
            add(profile.isEmpty ? "添加企业 VPN…":c.phase == .error ? "重新连接企业 VPN…":"连接企业 VPN…",enabled:ok){
                nav.signIn(c.current)
            }
        }
    }
}
