import Foundation
import SystemConfiguration

enum WiFiProblem: String {
    case portal, offline, manual
}

/// Only the current primary link matters. Do not ask for location access,
/// inspect SSIDs or probe an inactive Wi-Fi adapter alongside Ethernet.
enum PrimaryLink {
    case wifi, absent, other

    static func current() -> Self {
        var names = Set<String>()
        for family in ["IPv4", "IPv6"] {
            let key = "State:/Network/Global/\(family)" as CFString
            guard let route = SCDynamicStoreCopyValue(nil, key) as? Fields else {
                if SCError() != kSCStatusNoKey { return .other }
                continue
            }
            if let name = route["PrimaryInterface"] as? String { names.insert(name) }
        }
        guard !names.isEmpty else { return .absent }
        guard let interfaces = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else { return .other }
        let wifi = Set(interfaces.compactMap { iface -> String? in
            guard SCNetworkInterfaceGetInterfaceType(iface) == kSCNetworkInterfaceTypeIEEE80211 else { return nil }
            return SCNetworkInterfaceGetBSDName(iface) as String?
        })
        return names.isSubset(of: wifi) ? .wifi : .other
    }
}

@MainActor
final class WiFiMonitor {
    private var pending: DispatchWorkItem?
    private var generation = 0
    private var previous: WiFiProblem?
    private var wasWiFi = false
    private var hadTunnel = false
    private var monitoring = false
    #if LANVIA_QA
    var qaLink = PrimaryLink.wifi
    var qaProbe: ((@escaping (Fields) -> Void) -> Void)?
    func qaTick() { pending?.perform() }
    #endif

    func stop() {
        monitoring = false
        previous = nil
        generation &+= 1
        pending?.cancel()
        pending = nil
    }

    func sync(_ core: Core, changed: Bool = false) {
        // The TUN service may already have relinquished the route while DHCP
        // is settling. Finish this check, but don't follow a manual switch-off.
        let lostTunnel = hadTunnel && ["tun_uplink", "tun_lost", "tun_no_path", "tun_path_changed",
                                       "tun_dns_missing"].contains(core.state.string("tunFailure"))
        hadTunnel = core.tun || lostTunnel
        let interrupted = lostTunnel || core.interruptedSystemProxy
        guard core.ready, core.wifiPause == nil, !core.preferences.bool("disableWiFiCheck"),
              core.hasWiFiTraffic || (monitoring && interrupted) else {
            if monitoring { stop() }
            wasWiFi = false
            hadTunnel = false
            return
        }
        guard changed || !monitoring else { return }
        stop()
        monitoring = true
        schedule(core, delay: 2)
    }

    private func schedule(_ core: Core, delay: Int) {
        let token = generation
        let item = DispatchWorkItem { [weak self, weak core] in
            guard let self, let core, self.generation == token else { return }
            if !core.canPauseForWiFi {
                self.previous = nil
                self.schedule(core, delay: 5)
                return
            }
            #if LANVIA_QA
            let link = self.qaLink
            #else
            let link = PrimaryLink.current()
            #endif
            switch link {
            case .other:
                self.wasWiFi = false
                self.record(nil, core)
            case .absent:
                self.record(self.wasWiFi ? .offline : nil, core)
            case .wifi:
                self.wasWiFi = true
                let receive: (Fields) -> Void = { [weak self, weak core] reply in
                    guard let self, let core, self.generation == token else { return }
                    switch reply.string("data") {
                    case "portal": self.record(.portal, core)
                    case "offline": self.record(.offline, core)
                    default: self.record(nil, core)
                    }
                }
                #if LANVIA_QA
                self.qaProbe?(receive)
                #else
                core.send("wifiCheck", then: receive)
                #endif
            }
        }
        pending = item
        #if !LANVIA_QA
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(delay), execute: item)
        #endif
    }

    // A change of physical network or sleep invalidates both the outstanding
    // result and the first observation. Login gateways can alternate between
    // dropping traffic and redirecting to a form on the same connection.
    private func record(_ result: WiFiProblem?, _ core: Core) {
        if let result, let previous, core.canPauseForWiFi {
            let problem: WiFiProblem = result == .portal || previous == .portal ? .portal : .offline
            stop()
            core.pauseForWiFi(problem, hadTunnel: hadTunnel)
        } else if result == nil && !core.hasWiFiTraffic {
            stop()
        } else {
            previous = result
            schedule(core, delay: result == nil ? 60 : 5)
        }
    }
}
