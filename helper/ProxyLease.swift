import Foundation
import CryptoKit

enum ProxyIssue: String, Error {
    case conflict, permission, inactive, invalid, changed, journal, transport, failed, recovery
}

typealias Values = [String: Any]

// 仅允许修改三组代理字段；若原服务未设置绕过列表，则在接管期间补充标准本机/局域网绕过项，退出时原样还原。
// PAC 地址、账号凭据与其他网络配置绝不进入恢复快照。
struct ProxyLease: Codable {
    static let modes = ["HTTP","HTTPS","SOCKS"]
    static let defaultExceptions = ["127.0.0.1","localhost","*.local","169.254/16"]
    let service: String
    let port: Int
    let previous: Data
    let emptyConfig: Bool
    let addedExceptions: Bool?
    private static func active(_ before: Values, _ key:String) -> Bool {
        guard let value = before[key] else {return false}
        return (value as? NSNumber)?.intValue != 0
    }
    static func plan(service:String, port:Int, current:Values?) throws -> (ProxyLease, Values) {
        guard (1024...65535).contains(port), !service.isEmpty else {throw ProxyIssue.invalid}
        var next = current ?? [:]
        if ["ProxyAutoConfigEnable","ProxyAutoDiscoveryEnable"].contains(where:{active(next,$0)}) {throw ProxyIssue.conflict}
        var original = Values()
        for mode in modes {
            guard !active(next,mode+"Enable"), (next[mode+"User"] as? String ?? "").isEmpty else {throw ProxyIssue.conflict}
            for key in ["Enable","Proxy","Port"] {original[mode+key] = next[mode+key]}
            next[mode+"Enable"] = 1
            next[mode+"Proxy"] = "127.0.0.1"
            next[mode+"Port"] = port
        }
        let existingExceptions = next["ExceptionsList"] as? [String] ?? []
        let shouldAddExceptions = existingExceptions.isEmpty
        if shouldAddExceptions {
            next["ExceptionsList"] = defaultExceptions
        }
        let data = try PropertyListSerialization.data(fromPropertyList:original,format:.binary,options:0)
        return (ProxyLease(service:service,port:port,previous:data,emptyConfig:current==nil,addedExceptions:shouldAddExceptions),next)
    }
    func owns(_ now:Values,_ mode:String) -> Bool {
        (now[mode+"Enable"] as? NSNumber)?.intValue == 1 &&
        now[mode+"Proxy"] as? String == "127.0.0.1" &&
        (now[mode+"Port"] as? NSNumber)?.intValue == port &&
        (now[mode+"User"] as? String ?? "").isEmpty
    }
    func intact(_ now:Values) -> Bool {
        !Self.active(now,"ProxyAutoConfigEnable") && !Self.active(now,"ProxyAutoDiscoveryEnable") &&
        Self.modes.allSatisfy {owns(now,$0)}
    }
    struct Restoration {
        let value: Values?
        let count:Int
        var changed:Bool {count != ProxyLease.modes.count}
    }
    func restore(service:String,current:Values?) throws -> Restoration {
        guard service==self.service else {throw ProxyIssue.changed}
        guard let before=try PropertyListSerialization.propertyList(from:previous,format:nil) as? Values else {throw ProxyIssue.journal}
        var next=current ?? [:]
        var count=0
        for mode in Self.modes where owns(next,mode) {
            for key in ["Enable","Proxy","Port"] {next[mode+key]=before[mode+key]}
            count+=1
        }
        if count > 0 && addedExceptions == true,
           let list = next["ExceptionsList"] as? [String], list == Self.defaultExceptions {
            next.removeValue(forKey:"ExceptionsList")
        }
        return Restoration(value:emptyConfig && next.isEmpty ? nil : next,count:count)
    }
}

struct ProxyRecoveryState: Codable {
    let leases: [ProxyLease]
}

struct RecoveryJournal {
    let url:URL
    let secret:SymmetricKey
    private let purpose=Data("Lanvia proxy recovery v1".utf8)
    init(directory:URL,key:Data) throws {
        guard key.count==32 else {throw ProxyIssue.journal}
        secret=SymmetricKey(data:key)
        let fm=FileManager.default
        let fields=try fm.attributesOfItem(atPath:directory.path)
        guard fields[.type] as? FileAttributeType == .typeDirectory,
              (fields[.ownerAccountID] as? NSNumber)?.uint32Value==geteuid(),
              let perm=(fields[.posixPermissions] as? NSNumber)?.intValue, perm & 0o077 == 0
        else {throw ProxyIssue.journal}
        url=directory.appendingPathComponent("proxy-recovery.lv")
    }
    var exists:Bool {FileManager.default.fileExists(atPath:url.path)}
    private func seal(_ leases:[ProxyLease]) throws -> Data {
        guard !leases.isEmpty else {throw ProxyIssue.journal}
        let payload:Data
        if leases.count == 1 {
            payload = try PropertyListEncoder().encode(leases[0])
        } else {
            payload = try PropertyListEncoder().encode(ProxyRecoveryState(leases: leases))
        }
        guard let sealed=try AES.GCM.seal(payload,using:secret,authenticating:purpose).combined else {throw ProxyIssue.journal}
        return sealed
    }
    func write(_ lease:ProxyLease) throws {
        try writeAll([lease])
    }
    func writeAll(_ leases:[ProxyLease]) throws {
        let sealed=try seal(leases)
        let fd=open(url.path,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600)
        guard fd >= 0 else {throw ProxyIssue.journal}
        let file=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        do {
            try file.write(contentsOf:sealed)
            try file.synchronize()
            try file.close()
        } catch {
            try? file.close()
            try? FileManager.default.removeItem(at:url)
            throw ProxyIssue.journal
        }
    }
    /// 原子替换已有恢复日志（写临时文件 + fsync + rename），确保切网迁移中途失败或强杀绝不丢失恢复记录。
    func replace(_ lease:ProxyLease) throws {
        try replaceAll([lease])
    }
    func replaceAll(_ leases:[ProxyLease]) throws {
        let sealed=try seal(leases)
        let tmp=url.deletingLastPathComponent().appendingPathComponent("proxy-recovery.\(getpid()).\(UUID().uuidString).tmp")
        let fd=open(tmp.path,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0o600)
        guard fd >= 0 else {throw ProxyIssue.journal}
        let file=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        do {
            try file.write(contentsOf:sealed)
            try file.synchronize()
            try file.close()
        } catch {
            try? file.close()
            try? FileManager.default.removeItem(at:tmp)
            throw ProxyIssue.journal
        }
        guard rename(tmp.path,url.path) == 0 else {
            try? FileManager.default.removeItem(at:tmp)
            throw ProxyIssue.journal
        }
    }
    func read()throws->ProxyLease {
        let all=try readAll()
        guard let last=all.last else {throw ProxyIssue.journal}
        return last
    }
    /// 读取全部待恢复租约；同时向后兼容单条 ProxyLease 与切网迁移期间落盘的双记录 ProxyRecoveryState。
    func readAll()throws->[ProxyLease] {
        let fd=open(url.path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
        guard fd>=0 else {throw ProxyIssue.journal}
        let file=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        defer {try? file.close()}
        var st=stat()
        guard fstat(fd,&st)==0,st.st_mode & S_IFMT == S_IFREG,st.st_uid==geteuid(),
              st.st_mode & 0o077 == 0,st.st_size < 1<<20, let data=try file.read(upToCount:Int(st.st_size))
        else {throw ProxyIssue.journal}
        let clear=try AES.GCM.open(AES.GCM.SealedBox(combined:data),using:secret,authenticating:purpose)
        if let multi = try? PropertyListDecoder().decode(ProxyRecoveryState.self,from:clear), !multi.leases.isEmpty {
            return multi.leases
        }
        return [try PropertyListDecoder().decode(ProxyLease.self,from:clear)]
    }
    func remove()throws{try FileManager.default.removeItem(at:url)}
}

/// 可替换的 SystemConfiguration 代理配置后端接口，使生产代码与故障注入测试共用同一套事务编排。
protocol ProxyConfigStore: AnyObject {
    func primaryService() throws -> String
    func lock() throws
    func unlock()
    func synchronize()
    /// 区分“确认服务已从系统删除（返回 false）”与“无法读取服务目录（抛出错误）”。
    func serviceExists(_ service: String) throws -> Bool
    func serviceEnabled(_ service: String) -> Bool
    func currentConfiguration(_ service: String) throws -> Values?
    func setConfiguration(_ service: String, values: Values?) -> Bool
    func commit() -> Bool
    func apply() -> Bool
}

/// 独立 ProxyGuard 的事务控制器：
/// - 区分未提交、已提交未应用、回滚成功与回滚失败，绝不在恢复/回滚失败时删除有效恢复日志；
/// - 切网迁移在 Commit 前先原子落盘 [oldLease, newLease] 双记录，彻底消除崩溃窗口。
struct ProxyTransactionController {
    let store: ProxyConfigStore

    func enable(port: Int, journal: RecoveryJournal) throws -> ProxyLease {
        if journal.exists { throw ProxyIssue.recovery }
        let candidate = try store.primaryService()
        guard store.serviceEnabled(candidate) else { throw ProxyIssue.inactive }
        _ = try ProxyLease.plan(service: candidate, port: port, current: try store.currentConfiguration(candidate))
        try store.lock()
        defer { store.unlock() }
        let id = try store.primaryService()
        guard candidate == id else { throw ProxyIssue.changed }
        guard store.serviceEnabled(id) else { throw ProxyIssue.inactive }
        let (lease, next) = try ProxyLease.plan(service: id, port: port, current: try store.currentConfiguration(id))
        try journal.write(lease)
        guard store.setConfiguration(id, values: next), store.commit() else {
            // 配置尚未落盘：放弃未提交改动并安全删除刚创建的恢复日志。
            store.synchronize()
            try? journal.remove()
            throw ProxyIssue.permission
        }
        if !store.apply() {
            // Commit 已落盘但 Apply 失败：在锁内严格读取并回滚；
            // 严禁使用 try? 将读取异常吞为 nil（否则会误判为已失权并误删恢复日志）！
            do {
                let current = try store.currentConfiguration(id)
                let restored = try lease.restore(service: id, current: current)
                if restored.count == 0 {
                    // 已确认当前配置归属不再属于本租约：仍须确认一次 apply 生效再清理日志。
                    guard store.apply() else {
                        throw ProxyIssue.recovery
                    }
                    try? journal.remove()
                } else if store.setConfiguration(id, values: restored.value), store.commit(), store.apply() {
                    try? journal.remove()
                } else {
                    store.synchronize()
                    throw ProxyIssue.recovery
                }
            } catch {
                store.synchronize()
                throw ProxyIssue.recovery
            }
            throw ProxyIssue.permission
        }
        return lease
    }

    func restoreAll(_ fallback: [ProxyLease], journal: RecoveryJournal) throws -> Bool {
        try store.lock()
        defer { store.unlock() }
        let targets: [ProxyLease]
        if journal.exists {
            targets = try journal.readAll()
        } else {
            targets = fallback
        }
        guard !targets.isEmpty else { return false }

        var anyForeignChanged = false
        var updated: [ProxyLease] = []
        var failed: [ProxyLease] = []

        for lease in targets {
            do {
                guard try store.serviceExists(lease.service) else {
                    anyForeignChanged = true
                    continue
                }
                let current = try store.currentConfiguration(lease.service)
                let restored = try lease.restore(service: lease.service, current: current)
                if restored.changed { anyForeignChanged = true }
                if restored.count > 0 {
                    if store.setConfiguration(lease.service, values: restored.value) {
                        updated.append(lease)
                    } else {
                        failed.append(lease)
                    }
                }
            } catch {
                // 无法确认服务存在性或配置读取异常：绝不视作已失权，保留该记录进入待恢复集合。
                failed.append(lease)
            }
        }

        if updated.isEmpty && failed.isEmpty {
            // 所有记录均已失去合法归属或服务已删除（亦包含上次恢复已 Commit 但 Apply 失败后的重试）：
            // 若存在待恢复日志，必须先确认一次 apply 成功刷新运行态，再删除恢复日志。
            if journal.exists {
                guard store.apply() else {
                    throw ProxyIssue.recovery
                }
                try journal.remove()
            }
            return anyForeignChanged
        }

        if !updated.isEmpty {
            guard store.commit() else {
                // 未提交落盘：同步放弃草稿，保留所有仍需恢复的记录绝不删除日志。
                store.synchronize()
                let pending = updated + failed
                if !pending.isEmpty { try? journal.replaceAll(pending) }
                throw ProxyIssue.recovery
            }
            guard store.apply() else {
                // Commit 已落盘但 Apply 失败：保留记录供后续重试，绝不删除日志。
                let pending = updated + failed
                if !pending.isEmpty { try? journal.replaceAll(pending) }
                throw ProxyIssue.recovery
            }
        }

        if !failed.isEmpty {
            // 更新残余待恢复日志失败也不得删除原有日志，保证恢复责任绝不丢失。
            try? journal.replaceAll(failed)
            throw ProxyIssue.recovery
        }
        if journal.exists {
            try journal.remove()
        }
        return anyForeignChanged
    }

    func migrate(_ lease: ProxyLease, journal: RecoveryJournal) throws -> ProxyLease? {
        store.synchronize()
        guard let nextID = try? store.primaryService(), nextID != lease.service else { return nil }
        guard store.serviceEnabled(lease.service),
              let oldCur = try? store.currentConfiguration(lease.service),
              lease.intact(oldCur) else {
            return nil
        }
        try store.lock()
        defer { store.unlock() }
        guard store.serviceEnabled(lease.service),
              let oldLive = try? store.currentConfiguration(lease.service),
              lease.intact(oldLive) else { return nil }
        guard store.serviceEnabled(nextID) else { throw ProxyIssue.inactive }
        let targetCur = try store.currentConfiguration(nextID)
        let (nextLease, nextValues) = try ProxyLease.plan(service: nextID, port: lease.port, current: targetCur)
        let restored = try lease.restore(service: lease.service, current: oldLive)

        if restored.count > 0 {
            guard store.setConfiguration(lease.service, values: restored.value) else {
                store.synchronize()
                throw ProxyIssue.permission
            }
        }
        guard store.setConfiguration(nextID, values: nextValues) else {
            store.synchronize()
            throw ProxyIssue.permission
        }
        // 在 Commit 前先原子落盘 [旧网卡, 新网卡] 双记录：
        // 即使在此刻至 Commit 完成之间进程被强杀，重启恢复也能按归属逐条精确清理，彻底零崩溃窗口。
        try journal.replaceAll([lease, nextLease])
        guard store.commit() else {
            store.synchronize()
            try? journal.replaceAll([lease])
            throw ProxyIssue.permission
        }
        // Commit 已持久化落盘：旧网卡已归还，新网卡已生效落盘，立刻将日志收口为 [nextLease]。
        try? journal.replaceAll([nextLease])
        guard store.apply() else {
            // Apply 失败：保留已落盘的新网卡恢复日志，交由上层 finish 清理新网卡。
            throw ProxyIssue.recovery
        }
        return nextLease
    }

    func stillActive(_ lease: ProxyLease) -> Bool {
        store.synchronize()
        do {
            guard try store.primaryService() == lease.service else { return false }
        } catch ProxyIssue.inactive {
            // The primary service can disappear briefly during DHCP or a
            // Wi-Fi handoff. Keep only an intact, enabled lease during that gap.
        } catch { return false }
        guard store.serviceEnabled(lease.service),
              let cur = try? store.currentConfiguration(lease.service) else { return false }
        return lease.intact(cur)
    }
}
