import Foundation
import UserNotifications

/// Notification content is a closed set. It cannot include a host, profile,
/// account, quota, challenge, error text or another user-supplied value.
enum AlertKind: String, CaseIterable {
    case vpn, tunnel, quota, expires, wifi
    var title: String {
        switch self {
        case .wifi: return "网络异常，Lanvia 已暂停"
        case .vpn: return "企业 VPN 连接异常"
        case .tunnel: return "TUN 已停止"
        case .quota: return "订阅流量不足"
        case .expires: return "请检查订阅有效期"
        }
    }
    var message: String {
        switch self {
        case .wifi: return "请检查 Wi-Fi 是否需要登录。其他应用可能直接联网，请在登录后打开 Lanvia 恢复。"
        case .vpn: return "请打开 Lanvia 查看原因，需要时手动重新认证。"
        case .tunnel: return "请检查网络和辅助服务，确认需要接管的应用。"
        case .quota: return "服务商报告的剩余流量不超过套餐的 10%。"
        case .expires: return "有启用的订阅已到期或将在 7 天内到期。"
        }
    }
    func request() -> UNNotificationRequest {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = message
        return UNNotificationRequest(identifier:Brand.bundleID+"."+rawValue,content:content,trigger:nil)
    }
}

struct QuotaReview {
    var pending = Set<AlertKind>()
    var next: Date?
    init(feeds:[Fields],now:Date) {
        for feed in feeds where feed.bool("enabled") {
            let u = feed.object("usage")
            let total = u.number("total")
            if total > 0, let up = u["upload"] as? NSNumber, let down = u["download"] as? NSNumber,
               up.doubleValue + down.doubleValue >= Double(total) * 0.9 {
                pending.insert(.quota)
            }
            if u.number("expires") > 0 {
                let start = Date(timeIntervalSince1970:Double(u.number("expires"))-7*86400)
                if start <= now { pending.insert(.expires) }
                else if start < next ?? .distantFuture { next = start }
            }
        }
        if !pending.isEmpty,let tomorrow = Calendar.current.dateInterval(of:.day,for:now)?.end,
           tomorrow < next ?? .distantFuture { next = tomorrow }
    }
}

@MainActor
final class LocalAlerts {
    private var timer: Timer?
    private var sent: [AlertKind:Date] = [:]
    private var previousFailure = ""
    private var previousTunnel = ""
    private var wifiPaused = false
    private var enabled = false

    func stop() {
        enabled = false
        timer?.invalidate()
        timer = nil
    }
    func sync(_ core:Core) {
        let failure = core.phase == .error ? core.vpn.string("failure") : ""
        let tunnel = core.state.string("tunFailure")
        defer { previousFailure = failure; previousTunnel = tunnel }
        let paused = core.wifiPause?.phase == .waiting && core.wifiPause?.problem != .manual
        defer { wifiPaused = paused }
        guard (core.ready || paused), core.preferences.bool("alerts") else {
            if enabled { stop() }
            return
        }
        enabled = true
        let now = Date()
        if paused {
            if !wifiPaused { post(.wifi, now) }
            return
        }
        if !failure.isEmpty, failure != previousFailure { post(.vpn,now) }
        if !tunnel.isEmpty, tunnel != previousTunnel { post(.tunnel,now) }
        let plan = QuotaReview(feeds:core.feeds,now:now)
        for kind in plan.pending { post(kind,now) }
        guard plan.next != timer?.fireDate else { return }
        timer?.invalidate()
        timer = nil
        if let next = plan.next {
            let alarm = Timer(fire:next,interval:0,repeats:false) { [weak self,weak core] _ in
                Task { @MainActor in
                    guard let self,let core,self.enabled else { return }
                    self.timer = nil
                    self.sync(core)
                }
            }
            alarm.tolerance = 30
            timer = alarm
            RunLoop.main.add(alarm,forMode:.common)
        }
    }
    private func post(_ kind:AlertKind,_ now:Date) {
        if let last = sent[kind] {
            if kind == .expires || kind == .quota {
                if Calendar.current.isDate(last,inSameDayAs:now) { return }
            } else if now.timeIntervalSince(last) < 30 { return }
        }
        sent[kind] = now
        #if LANVIA_QA
        requests.append(kind.request())
        #else
        Task { @MainActor [weak self] in
            let center = UNUserNotificationCenter.current()
            let authorization = await center.notificationSettings().authorizationStatus
            guard self?.enabled == true, authorization == .authorized || authorization == .provisional else { return }
            try? await center.add(kind.request())
        }
        #endif
    }
    #if LANVIA_QA
    private(set) var requests = [UNNotificationRequest]()
    #endif
}

@MainActor extension Core {
    func inspectAlerts() async {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        switch settings.authorizationStatus {
        case .authorized, .provisional: alertStatus = "enabled"
        case .denied: alertStatus = "denied"
        case .notDetermined: alertStatus = "absent"
        default: alertStatus = "unknown"
        }
    }
    func setAlerts(_ enabled:Bool) {
        if !enabled { setPreference("alerts",false); return }
        #if LANVIA_QA
        issue = "测试环境不会申请系统通知权限。"
        #else
        Task { @MainActor in
            let allowed = try? await UNUserNotificationCenter.current().requestAuthorization(options:[.alert])
            await inspectAlerts()
            if allowed == true { setPreference("alerts",true) }
            else { issue = "通知未启用。需要提醒时，请在系统设置中允许 Lanvia 显示通知。" }
        }
        #endif
    }
}
