import AppKit
import SwiftUI

enum Page:String, CaseIterable, Identifiable {
    case overview, proxy, vpn, subscriptions, rules, connections, stats, logs, settings
    var id:String { rawValue }
    /// 侧栏主导航保留 6 个核心入口，网络连接 / 流量统计 / 日志诊断整合在「网络活动」内以原生分段切换。
    static let primarySidebar:[Page] = [.overview, .proxy, .vpn, .subscriptions, .rules, .connections]
    static let activityTabs:[Page] = [.connections, .stats, .logs]
    var isActivity:Bool { Self.activityTabs.contains(self) }
    var sidebarLabel:String { isActivity ? "网络活动" : label }
    var sidebarIcon:String { isActivity ? "waveform.path.ecg" : icon }
    var label:String {
        switch self {
        case .overview: return "总览"
        case .proxy: return "代理与策略"
        case .subscriptions: return "订阅"
        case .vpn: return "企业 VPN"
        case .rules: return "分流规则"
        case .connections: return "网络连接"
        case .stats: return "流量统计"
        case .logs: return "日志诊断"
        case .settings: return "设置"
        }
    }
    var shortLabel:String {
        switch self {
        case .connections: return "实时连接"
        case .stats: return "流量统计"
        case .logs: return "日志诊断"
        default: return label
        }
    }
    var icon:String {
        switch self {
        case .overview: return "square.grid.2x2"
        case .proxy: return "globe"
        case .subscriptions: return "square.stack.3d.up"
        case .vpn: return "lock.shield"
        case .rules: return "arrow.triangle.branch"
        case .connections: return "waveform.path.ecg"
        case .stats: return "chart.bar"
        case .logs: return "doc.text.magnifyingglass"
        case .settings: return "gearshape"
        }
    }
}

enum Editor:String, CaseIterable, Identifiable {
    case profile, company, lan, feed, subscription, certificates, conflicts, routing, rule, match, diagnostics, backup, restore, shortcuts, subscriptionExport, help, tunSetup
    var id:String { rawValue }
}

@MainActor
final class Navigation:ObservableObject {
    var unsavedPort=false
    // SwiftUI can retain a dismissed sheet. Release transient input when
    // the selection changes, independently of the view's eventual teardown.
    weak var subscriptionInput:SubscriptionAddressField?
    var sheetChanged: ((Bool) -> Void)?
    @Published var editor:Editor? {
        didSet {
            if oldValue == .feed && editor != .feed {
                subscriptionInput?.clear()
                subscriptionInput=nil
            }
            if (oldValue != nil) != (editor != nil) {
                sheetChanged?(editor != nil)
            }
        }
    }
    @Published var original:Fields = [:]
    @Published var page:Page = .overview {
        didSet {
            if page != oldValue {
                query = defaultQuery
                refresh?()
            }
        }
    }
    @Published var focusSignal = 0
    @Published var confirmWiFiLogin = false
    func requestWiFiLogin() {
        closeMenu?()
        bringForward?()
        confirmWiFiLogin = true
    }
    func proceedWithWiFiLogin(_ core: Core) {
        confirmWiFiLogin = false
        guard core.canPauseForWiFi else { return }
        if editor != nil { dismiss() }
        page = .overview
        core.pauseForWiFi(.manual)
    }
    @Published var selectedFeed = ""
    @Published var selectedGroup = ""
    @Published var proxyGrid = true
    @Published var proxyProbeSignal = 0
    @Published var closeConnectionsPrompt = false
    var pendingNode = ""
    func inspectPolicy(group:String,node:String="") {
        selectedGroup=group
        pendingNode=group.isEmpty ? node:""
        page = .proxy
    }
    @Published var rulesSource = ""
    @Published var selectedProfile = ""
    private var connectionRule:Fields=[:]
    @Published var connectionSearch = "" {
        didSet {connectionRule=[:]}
    }
    func showRuleConnections(_ order:Int,hit:Fields) {
        connectionSearch="#\(order)"
        if !hit.string("rule").isEmpty {
            connectionRule=["rule":hit.string("rule"),"source":hit.string("source")]
        }
        page = .connections
    }
    @Published var settingsSearch = ""
    private(set) var query: Fields = ["section":"summary"]
    var refresh: (() -> Void)?
    var bringForward: (() -> Void)?
    var authenticate: ((Fields,String) -> Void)?
    var enterCode: (() -> Void)?
    var showAbout: (() -> Void)?
    var closeMenu: (() -> Void)?
    var quit: (() -> Void)?
    var defaultQuery:Fields {
        switch page {
        case .connections:
            var initial:Fields=["section":"connections","limit":100,"search":String(connectionSearch.clean.prefix(62))]
            initial.merge(connectionRule){_,new in new}
            return initial
        case .stats,.vpn,.proxy: return ["section":"stats","period":"today"]
        case .logs: return ["section":"logs","limit":160]
        default: return ["section":"summary"]
        }
    }
    func observe(_ source:Page,_ options:Fields) {
        guard source == page else {return}
        let next = defaultQuery.merging(options) { _,new in new }
        if !(query as NSDictionary).isEqual(to:next) {
            query = next
            refresh?()
        }
    }
    func show(_ destination:Page) {
        closeMenu?()
        page = destination
        bringForward?()
    }
    func edit(_ next:Editor,_ values:Fields=[:]) {
        guard editor == nil else { return }
        original = values
        editor = next
    }
    /// 从菜单栏或全局入口弹出模态引导/编辑页时，先关闭菜单并拉起主窗口，避免弹窗隐藏在后台窗口上。
    func present(_ next:Editor,_ values:Fields=[:]) {
        closeMenu?()
        bringForward?()
        edit(next, values)
    }
    func dismiss() {
        editor = nil
        original = [:]
    }
    func signIn(_ profile:Fields, _ op:String="connect") {
        closeMenu?()
        if profile.isEmpty {
            show(.vpn)
            edit(.profile)
        } else {
            authenticate?(profile,op)
        }
    }
    func test(_ destination:Fields=[:],online:Bool=false) {
        closeMenu?()
        bringForward?()
        edit(online ? .diagnostics : .match,destination)
    }
    func quickRule(kind:String,value:String,target:String) {
        edit(.rule,["kind":kind,"value":value,"target":target,"disabled":false,"index":1,"quick":true])
    }
    func search() {
        guard editor == nil else { return }
        if page == .overview {
            page = .settings
            DispatchQueue.main.async { [weak self] in self?.focusSignal &+= 1 }
        } else {
            focusSignal &+= 1
        }
    }
}
