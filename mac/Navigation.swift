import AppKit
import SwiftUI

enum Page:String, CaseIterable, Identifiable {
    case overview, proxy, subscriptions, vpn, rules, connections, stats, logs, settings
    var id:String { rawValue }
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
    var icon:String {
        switch self {
        case .overview: return "square.grid.2x2"
        case .proxy: return "point.3.connected.trianglepath.dotted"
        case .subscriptions: return "tray"
        case .vpn: return "lock.shield"
        case .rules: return "slider.horizontal.3"
        case .connections: return "arrow.left.arrow.right"
        case .stats: return "chart.bar"
        case .logs: return "doc.text.magnifyingglass"
        case .settings: return "gearshape"
        }
    }
}

enum Editor:String, Identifiable {
    case profile, company, feed, subscription, routing, rule, match, diagnostics, backup, restore, shortcuts, subscriptionExport, help
    var id:String { rawValue }
}

@MainActor
final class Navigation:ObservableObject {
    var unsavedPort=false
    // SwiftUI can retain a dismissed sheet. Release transient input when
    // the selection changes, independently of the view's eventual teardown.
    weak var subscriptionInput:SubscriptionAddressField?
    @Published var editor:Editor? {
        didSet {
            if oldValue == .feed && editor != .feed {
                subscriptionInput?.clear()
                subscriptionInput=nil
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
    @Published var selectedFeed = ""
    @Published var selectedGroup = ""
    @Published var rulesSource = ""
    @Published var selectedProfile = ""
    @Published var connectionSearch = ""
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
        case .connections: return ["section":"connections","limit":100]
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
    func search() {
        if page == .overview { page = .settings }
        focusSignal &+= 1
    }
}
