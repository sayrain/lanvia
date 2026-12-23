import Foundation
import SystemConfiguration

/// Read only the primary physical service. The global resolver can be a
/// temporary DNS server installed by a tunnel, including our own.
struct LocalDNS:Equatable {
    var search:[String]=[]
    var domains:[String]=[]
    var servers:[String]=[]
    var fields:Fields { ["search":search,"domains":domains,"servers":servers] }

    static func read(_ value:(String)->Fields) -> Self {
        var result=Self()
        var services=Set<String>()
        for family in ["IPv4","IPv6"] {
            let route=value("State:/Network/Global/\(family)")
            let iface=route.string("PrimaryInterface")
            let service=route.string("PrimaryService")
            guard iface.hasPrefix("en"), iface.count>2, iface.dropFirst(2).allSatisfy({$0.isASCII && $0.isNumber}),
                  !service.isEmpty, !service.contains("/"), services.insert(service).inserted else {continue}
            let state=value("State:/Network/Service/\(service)/DNS")
            let setup=value("Setup:/Network/Service/\(service)/DNS")
            // Explicit DNS settings take precedence over DHCP on this service.
            func list(_ key:String)->[String] {
                let configured=setup.strings(key)
                return Array((configured.isEmpty ? state.strings(key):configured).prefix(32))
            }
            let suffixes=list("SearchDomains")
            let domain=setup.string("DomainName").isEmpty ? state.string("DomainName"):setup.string("DomainName")
            result.servers += list("ServerAddresses")
            result.search += suffixes
            if !domain.isEmpty {
                if suffixes.isEmpty {result.search.append(domain)}
                else {result.domains.append(domain)}
            }
            result.domains += list("SupplementalMatchDomains")
        }
        return result
    }
}

@MainActor
final class LocalDNSMonitor {
    var pathChanged: (() -> Void)?
    private var store:SCDynamicStore?
    private var last=LocalDNS()
    private weak var core:Core?

    func start(_ core:Core) {
        self.core=core
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        var context=SCDynamicStoreContext(version:0,info:Unmanaged.passUnretained(self).toOpaque(),retain:nil,release:nil,copyDescription:nil)
        let keys=["State:/Network/Global/IPv4","State:/Network/Global/IPv6"]
        let patterns=["State:/Network/Service/[^/]+/DNS","Setup:/Network/Service/[^/]+/DNS",
                      "State:/Network/Interface/en[0-9]+/(IPv4|IPv6|Link)$"]
        guard let s=SCDynamicStoreCreate(nil,"Lanvia local DNS" as CFString,{_,_,raw in
            guard let raw else {return}
            MainActor.assumeIsolated {Unmanaged<LocalDNSMonitor>.fromOpaque(raw).takeUnretainedValue().refresh()}
        },&context),SCDynamicStoreSetNotificationKeys(s,keys as CFArray,patterns as CFArray),
              SCDynamicStoreSetDispatchQueue(s,.main) else {return}
        store=s
        #endif
    }
    func refresh(force: Bool = false) {
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        guard let core, core.ready else {return}
        pathChanged?()
        let dns=LocalDNS.read { SCDynamicStoreCopyValue(nil,$0 as CFString) as? Fields ?? [:] }
        guard dns != last || force && dns != LocalDNS() else {return}
        last=dns
        core.send("localDNS",["localDNS":dns.fields])
        #endif
    }
    func stop() {
        if let store {SCDynamicStoreSetDispatchQueue(store,nil)}
        store=nil
        core=nil
        last=LocalDNS()
    }
}
