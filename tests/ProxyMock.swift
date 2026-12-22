import Foundation

// Linked only by the guard lifecycle test. Never calls SystemConfiguration.
final class NetworkSettings {
    static var directory:URL {
        let base=FileManager.default.currentDirectoryPath
        precondition(URL(fileURLWithPath:base).lastPathComponent.hasPrefix("lanvia-guard-test-"))
        return URL(fileURLWithPath:base)
    }
    private let file = directory.appendingPathComponent("fixture.plist")
    init(grant:Data) throws {}
    func read() throws -> Values {
        try PropertyListSerialization.propertyList(from:Data(contentsOf:file),format:nil) as! Values
    }
    func save(_ settings:Values) throws {
        try PropertyListSerialization.data(fromPropertyList:settings,format:.binary,options:0).write(to:file,options:.atomic)
    }
    func enable(port:Int,journal:RecoveryJournal)throws->ProxyLease {
        if journal.exists {throw ProxyIssue.recovery}
        let (lease,next)=try ProxyLease.plan(service:"mock",port:port,current:read())
        try journal.write(lease)
        try save(next)
        return lease
    }
    func restore(_ lease:ProxyLease,journal:RecoveryJournal)throws->Bool {
        try restoreAll([lease], journal: journal)
    }
    func restoreAll(_ fallback:[ProxyLease],journal:RecoveryJournal)throws->Bool {
        let targets = journal.exists ? try journal.readAll() : fallback
        guard !targets.isEmpty else { return false }
        if FileManager.default.fileExists(atPath:"refuse") {throw ProxyIssue.permission}
        var current = try read()
        var anyChanged = false
        for lease in targets {
            let result = try lease.restore(service:"mock",current:current)
            if result.changed { anyChanged = true }
            if result.count > 0 { current = result.value ?? [:] }
        }
        try save(current)
        if journal.exists { try journal.remove() }
        return anyChanged
    }
    func stillActive(_ lease:ProxyLease) -> Bool {lease.intact((try? read()) ?? [:])}
    func cleanStale(port:Int) throws {}
}
