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
    func write(_ lease:ProxyLease) throws {
        let payload=try PropertyListEncoder().encode(lease)
        guard let sealed=try AES.GCM.seal(payload,using:secret,authenticating:purpose).combined else {throw ProxyIssue.journal}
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
    func read()throws->ProxyLease {
        let fd=open(url.path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
        guard fd>=0 else {throw ProxyIssue.journal}
        let file=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        defer {try? file.close()}
        var st=stat()
        guard fstat(fd,&st)==0,st.st_mode & S_IFMT == S_IFREG,st.st_uid==geteuid(),
              st.st_mode & 0o077 == 0,st.st_size < 1<<20, let data=try file.read(upToCount:Int(st.st_size))
        else {throw ProxyIssue.journal}
        let clear=try AES.GCM.open(AES.GCM.SealedBox(combined:data),using:secret,authenticating:purpose)
        return try PropertyListDecoder().decode(ProxyLease.self,from:clear)
    }
    func remove()throws{try FileManager.default.removeItem(at:url)}
}
