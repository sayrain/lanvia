import Foundation
import CryptoKit

@main
struct ProxyChecks {
    static func require(_ cond:Bool,_ message:String) {
        guard cond else {fatalError(message)}
    }
    static func main() throws {
        let service="sample-service"
        let input:Values=["HTTPEnable":0,"HTTPPort":6412,"HTTPProxy":"previous.example","ExceptionsList":["*.local"],"ProxyAutoConfigURLString":"sensitive.example/path"]
        let (lease,installed)=try ProxyLease.plan(service:service,port:42919,current:input)
        require(lease.intact(installed),"applied proxy not recognized")
        require(!String(decoding:lease.previous,as:UTF8.self).contains("sensitive.example"),"PAC information in journal")
        let all=try lease.restore(service:service,current:installed)
        require(all.count==3 && (all.value! as NSDictionary).isEqual(to:input),"did not restore original")
        var other=installed
        other["HTTPPort"]=3333
        other["ExceptionsList"]=["new.example"]
        other["ProxyAutoConfigEnable"]=1
        require(!lease.intact(other),"foreign changes ignored")
        let mixed=try lease.restore(service:service,current:other)
        require(mixed.changed && mixed.count==2 && mixed.value?["HTTPPort"] as? Int==3333,"overwrote later proxy")
        require(mixed.value?["ExceptionsList"] as? [String]==["new.example"] && mixed.value?["ProxyAutoConfigEnable"] as? Int==1,"modified other keys")
        require((try? lease.restore(service:"a different service",current:installed)) == nil,"wrong service")
        for mode in ["HTTP","HTTPS","SOCKS","ProxyAutoConfig","ProxyAutoDiscovery"] {
            require((try? ProxyLease.plan(service:service,port:4567,current:[mode+"Enable":1])) == nil,"overwriting "+mode)
        }
        for p in [-1,80,65536] { require((try? ProxyLease.plan(service:service,port:p,current:nil))==nil,"invalid port") }
        let (nilLease,nilInstalled)=try ProxyLease.plan(service:service,port:1234,current:nil)
        require(nilInstalled["ExceptionsList"] as? [String]==ProxyLease.defaultExceptions,"default local exceptions missing")
        require(try nilLease.restore(service:service,current:nilInstalled).value==nil,"nil state lost")
        var editedExceptions=nilInstalled
        editedExceptions["ExceptionsList"]=["custom.local"]
        let keptExceptions=try nilLease.restore(service:service,current:editedExceptions)
        require(keptExceptions.value?["ExceptionsList"] as? [String]==["custom.local"],"user edited exceptions lost")
        let dir=FileManager.default.temporaryDirectory.appendingPathComponent("lanvia-net-test-"+UUID().uuidString)
        try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer {try? FileManager.default.removeItem(at:dir)}
        let key=SymmetricKey(size:.bits256).withUnsafeBytes{Data($0)}
        let record=try RecoveryJournal(directory:dir,key:key)
        try record.write(lease)
        require((try? record.write(lease))==nil,"overwrote pending recovery")
        require(!String(decoding:try Data(contentsOf:record.url),as:UTF8.self).contains("previous.example"),"plaintext record")
        let read=try record.read()
        require(try read.restore(service:service,current:other).count==2,"crash restore")
        let different=try RecoveryJournal(directory:dir,key:Data(repeating:1,count:32))
        require((try? different.read())==nil,"invalid key accepted")
        let (migratedLease,_)=try ProxyLease.plan(service:"next-service",port:42919,current:nil)
        try record.replace(migratedLease)
        let replaced=try record.read()
        require(replaced.service=="next-service" && replaced.port==42919,"atomic journal replace failed")
        try record.replaceAll([lease, migratedLease])
        let multi=try record.readAll()
        require(multi.count==2 && multi[0].service==service && multi[1].service=="next-service","multi-record journal failed")
        try record.remove()
        require(!record.exists,"journal left behind")
        try checkTransactionFaultInjection(dir:dir, key:key)
        print("Proxy ownership, untouched keys, conflicts, tamper rejection, fault injection and recovery passed")
    }

    /// 对生产 ProxyTransactionController 实施全分支故障注入测试（不接触真实 SystemConfiguration）。
    private final class FaultStore: ProxyConfigStore {
        var primary = "wifi"
        var committed: [String: Values?] = [:]
        var draft: [String: Values?] = [:]
        var applied: [String: Values?] = [:]
        var enabledServices: Set<String> = ["wifi", "dock"]
        var failLock = false
        var failReadFor: Set<String> = []
        var failServiceExistsFor: Set<String> = []
        var failSetFor: Set<String> = []
        var failCommit = false
        var failApply = false
        var failApplyCount = 0
        var onBeforeCommit: (() -> Void)?

        init() {
            committed["wifi"] = ["HTTPEnable": 0, "HTTPPort": 7000]
            committed.updateValue(nil, forKey: "dock")
            draft = committed
            applied = committed
        }
        func primaryService() throws -> String {
            guard !primary.isEmpty else { throw ProxyIssue.inactive }
            return primary
        }
        func lock() throws {
            if failLock { throw ProxyIssue.permission }
        }
        func unlock() {}
        func synchronize() { draft = committed }
        func serviceExists(_ service: String) throws -> Bool {
            if failServiceExistsFor.contains(service) { throw ProxyIssue.failed }
            return committed.keys.contains(service)
        }
        func serviceEnabled(_ service: String) -> Bool { enabledServices.contains(service) }
        func currentConfiguration(_ service: String) throws -> Values? {
            if failReadFor.contains(service) { throw ProxyIssue.failed }
            guard let val = draft[service] else { throw ProxyIssue.inactive }
            return val
        }
        func setConfiguration(_ service: String, values: Values?) -> Bool {
            if failSetFor.contains(service) { return false }
            draft[service] = values
            return true
        }
        func commit() -> Bool {
            onBeforeCommit?()
            if failCommit { return false }
            committed = draft
            return true
        }
        func apply() -> Bool {
            if failApply { return false }
            if failApplyCount > 0 {
                failApplyCount -= 1
                return false
            }
            applied = committed
            return true
        }
    }

    static func checkTransactionFaultInjection(dir: URL, key: Data) throws {
        do {
            let store = FaultStore()
            let journal = try RecoveryJournal(directory: dir, key: key)
            let ctl = ProxyTransactionController(store: store)
            let lease = try ctl.enable(port: 41000, journal: journal)
            store.primary = ""
            require(ctl.stillActive(lease), "brief absence of a primary route must not drop an intact Wi-Fi lease")
            store.enabledServices.remove("wifi")
            require(!ctl.stillActive(lease), "disabled service must not keep the lease")
            store.enabledServices.insert("wifi")
            store.primary = "dock"
            require(!ctl.stillActive(lease), "another primary service must still trigger migration")
            store.primary = ""
            store.committed["wifi"] = ["HTTPEnable": 1, "HTTPProxy": "other", "HTTPPort": 8888]
            require(!ctl.stillActive(lease), "third party changes during DHCP must be respected")
            _ = try ctl.restoreAll([lease], journal: journal)
            require((store.committed["wifi"] ?? nil)?["HTTPProxy"] as? String == "other", "third party proxy overwritten")
        }
        // 1. enable 时 Commit 失败：未落盘，恢复日志必须被清理，不留脏状态。
        do {
            let store = FaultStore()
            let journal = try RecoveryJournal(directory: dir, key: key)
            let ctl = ProxyTransactionController(store: store)
            store.failCommit = true
            require((try? ctl.enable(port: 41001, journal: journal)) == nil, "enable commit failure should throw")
            require(!journal.exists, "uncommitted enable must remove journal")
            require(((store.committed["wifi"] ?? nil)?["HTTPEnable"] as? Int ?? 0) == 0, "uncommitted config mutated")
        }

        // 2. enable 时 Commit 成功、Apply 失败、且回滚的 Apply 再次失败：绝不能删除恢复日志，后续重试可彻底恢复。
        do {
            let store = FaultStore()
            let journal = try RecoveryJournal(directory: dir, key: key)
            let ctl = ProxyTransactionController(store: store)
            store.failApplyCount = 2 // 首次 apply 与回滚 apply 均失败
            var threwRecovery = false
            do {
                _ = try ctl.enable(port: 41002, journal: journal)
            } catch ProxyIssue.recovery {
                threwRecovery = true
            }
            require(threwRecovery && journal.exists, "failed rollback apply must preserve recovery journal")
            // 解除 Apply 故障后，恢复必须成功清理并删除日志。
            _ = try ctl.restoreAll([], journal: journal)
            require(!journal.exists, "successful retry restore must clear journal")
            require(((store.applied["wifi"] ?? nil)?["HTTPEnable"] as? Int ?? 0) == 0, "wifi not restored")
        }

        // 3. 切网迁移在双记录落盘之后、Commit 之前模拟进程崩溃（强杀）：日志中同时含 [wifi, dock]，重启恢复精准归还 wifi 且不破坏 dock。
        do {
            let store = FaultStore()
            let journal = try RecoveryJournal(directory: dir, key: key)
            let ctl = ProxyTransactionController(store: store)
            let wifiLease = try ctl.enable(port: 41003, journal: journal)
            store.primary = "dock"
            var sawDualJournal = false
            store.onBeforeCommit = {
                if let saved = try? journal.readAll(), saved.count == 2 {
                    sawDualJournal = (saved[0].service == "wifi" && saved[1].service == "dock")
                }
            }
            store.failCommit = true
            require((try? ctl.migrate(wifiLease, journal: journal)) == nil, "migrate commit failure should throw")
            require(sawDualJournal, "migrate must persist both old and new leases before commit")
            // 模拟如果在 onBeforeCommit 瞬间崩溃，磁盘上是 [wifi, dock] 双记录而 committed 里仍是 wifi 挂着代理：
            let (dockLease, _) = try ProxyLease.plan(service: "dock", port: 41003, current: nil)
            try journal.replaceAll([wifiLease, dockLease])
            store.failCommit = false
            store.onBeforeCommit = nil
            _ = try ctl.restoreAll([], journal: journal)
            require(!journal.exists, "crash recovery with dual journal must succeed")
            require(((store.applied["wifi"] ?? nil)?["HTTPEnable"] as? Int ?? 0) == 0, "wifi proxy leaked after crash")
            require((store.applied["dock"] ?? nil) == nil, "dock must stay untouched")
        }

        // 4. 切网迁移 Commit 成功但 Apply 失败：新网卡已持久化落盘，日志必须保留新网卡记录，随后恢复精准清理新网卡！
        do {
            let store = FaultStore()
            let journal = try RecoveryJournal(directory: dir, key: key)
            let ctl = ProxyTransactionController(store: store)
            let wifiLease = try ctl.enable(port: 41004, journal: journal)
            store.primary = "dock"
            store.failApply = true
            var migrateFailed = false
            do {
                _ = try ctl.migrate(wifiLease, journal: journal)
            } catch ProxyIssue.recovery {
                migrateFailed = true
            }
            require(migrateFailed && journal.exists, "migrate apply failure must keep journal")
            let kept = try journal.readAll()
            require(kept.count == 1 && kept[0].service == "dock", "journal must track committed new service dock")
            // 此时连续两次恢复均因 Apply 失败（第二次磁盘已清空、仅剩待应用运行态），日志均绝不能被丢弃；待 Apply 恢复后再次恢复才彻底刷新运行态并清理日志。
            require((try? ctl.restoreAll([], journal: journal)) == nil && journal.exists, "failed restore must not drop journal")
            require((try? ctl.restoreAll([], journal: journal)) == nil && journal.exists, "second failed apply retry must not drop journal")
            store.failApply = false
            _ = try ctl.restoreAll([], journal: journal)
            require(!journal.exists, "retried restore should remove journal")
            require((store.applied["dock"] ?? nil) == nil, "dock proxy was not restored")
            require(((store.applied["wifi"] ?? nil)?["HTTPEnable"] as? Int ?? 0) == 0, "wifi proxy not clean")
        }

        // 5. restoreAll 遇到 Lock / SetConfiguration / 读取异常 / 服务查询异常时绝不能删除日志。
        do {
            let store = FaultStore()
            let journal = try RecoveryJournal(directory: dir, key: key)
            let ctl = ProxyTransactionController(store: store)
            let wifiLease = try ctl.enable(port: 41005, journal: journal)
            store.failLock = true
            require((try? ctl.restoreAll([wifiLease], journal: journal)) == nil && journal.exists, "lock failure dropped journal")
            store.failLock = false
            store.failServiceExistsFor = ["wifi"]
            require((try? ctl.restoreAll([wifiLease], journal: journal)) == nil && journal.exists, "serviceExists error dropped journal")
            store.failServiceExistsFor = []
            store.failReadFor = ["wifi"]
            require((try? ctl.restoreAll([wifiLease], journal: journal)) == nil && journal.exists, "read failure in restoreAll dropped journal")
            store.failReadFor = []
            store.failSetFor = ["wifi"]
            require((try? ctl.restoreAll([wifiLease], journal: journal)) == nil && journal.exists, "setConfig failure dropped journal")
            store.failSetFor = []
            _ = try ctl.restoreAll([wifiLease], journal: journal)
            require(!journal.exists && ((store.applied["wifi"] ?? nil)?["HTTPEnable"] as? Int ?? 0) == 0, "final restore failed")
        }

        // 6. 回归验证 P1-03-B：enable 时 Commit 成功、Apply 失败、且回滚读取配置抛出异常时，
        // 绝不能把异常扁平化为 nil 误判为已失权而删除 RecoveryJournal！
        do {
            let store = FaultStore()
            let journal = try RecoveryJournal(directory: dir, key: key)
            let ctl = ProxyTransactionController(store: store)
            store.failApply = true
            // 在 Commit 成功之后注入读取异常（模拟回滚期间读取配置失败）
            var commitDone = false
            store.onBeforeCommit = {
                commitDone = true
                store.failReadFor = ["wifi"]
            }
            var threwRecovery = false
            do {
                _ = try ctl.enable(port: 41006, journal: journal)
            } catch ProxyIssue.recovery {
                threwRecovery = true
            }
            require(commitDone && threwRecovery && journal.exists,
                    "P1-03-B regression: rollback read error deleted recovery journal")
            // 确认已提交的配置仍指向 41006，待故障恢复后可完整清理。
            require(((store.committed["wifi"] ?? nil)?["HTTPPort"] as? Int) == 41006, "committed proxy lost")
            store.onBeforeCommit = nil
            store.failReadFor = []
            store.failApply = false
            _ = try ctl.restoreAll([], journal: journal)
            require(!journal.exists && ((store.applied["wifi"] ?? nil)?["HTTPEnable"] as? Int ?? 0) == 0,
                    "retry restore after P1-03-B rollback read failure failed")
        }
    }
}
