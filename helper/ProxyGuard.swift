// 独立系统代理守护进程，不具备 root 特权或公开接口；仅由主应用在用户触发时通过私有管道拉起。
import Foundation
import Security
import SystemConfiguration
import Darwin

#if !LANVIA_GUARD_MOCK
final class NetworkSettings {
    var authorization:AuthorizationRef
    var prefs:SCPreferences
    // 默认优先复用父进程传入的会话授权，避免重复弹窗；若跨进程令牌在 macOS 15 下过期或失效，则兜底在同进程重建一次交互授权。
    init(grant:Data) throws {
        var ref:AuthorizationRef?
        let status=grant.withUnsafeBytes { (raw:UnsafeRawBufferPointer)->OSStatus in
            guard raw.count==MemoryLayout<AuthorizationExternalForm>.size,let base=raw.baseAddress else {return errAuthorizationBadAddress}
            var form=AuthorizationExternalForm()
            withUnsafeMutableBytes(of:&form){$0.copyMemory(from:UnsafeRawBufferPointer(start:base,count:raw.count))}
            return AuthorizationCreateFromExternalForm(&form,&ref)
        }
        guard status==errAuthorizationSuccess,let auth=ref else {throw ProxyIssue.permission}
        guard let p=SCPreferencesCreateWithAuthorization(nil,"Lanvia" as CFString,nil,auth) else {
            AuthorizationFree(auth,[])
            throw ProxyIssue.permission
        }
        authorization=auth
        prefs=p
    }
    deinit {AuthorizationFree(authorization,[])}
    private func reauthorizeLocally() throws {
        var fresh:AuthorizationRef?
        guard AuthorizationCreate(nil,nil,[],&fresh)==errAuthorizationSuccess, let auth=fresh else {throw ProxyIssue.permission}
        let status = "system.preferences.network".withCString { name in
            var right = AuthorizationItem(name:name,valueLength:0,value:nil,flags:0)
            return withUnsafeMutablePointer(to:&right) { pointer in
                var rights = AuthorizationRights(count:1,items:pointer)
                return AuthorizationCopyRights(auth,&rights,nil,[.extendRights,.interactionAllowed],nil)
            }
        }
        guard status==errAuthorizationSuccess,
              let newPrefs=SCPreferencesCreateWithAuthorization(nil,"Lanvia" as CFString,nil,auth) else {
            AuthorizationFree(auth,[])
            throw ProxyIssue.permission
        }
        AuthorizationFree(authorization,[])
        authorization=auth
        prefs=newPrefs
    }
    private func primary() throws ->String {
        // 优先取 IPv4 主服务，无 IPv4 时回退 IPv6 主服务，兼容 Wi-Fi 与有线扩展坞双网卡场景。
        for type in ["IPv4","IPv6"] {
            if let it=SCDynamicStoreCopyValue(nil,"State:/Network/Global/\(type)" as CFString) as? Values,
               let id=it["PrimaryService"] as? String, !id.isEmpty,
               let svc=SCNetworkServiceCopy(prefs,id as CFString), SCNetworkServiceGetEnabled(svc) {
                return id
            }
        }
        throw ProxyIssue.inactive
    }
    private func configuration(_ service:String) throws ->SCNetworkProtocol {
        guard let item=SCNetworkServiceCopy(prefs,service as CFString),
              let proto=SCNetworkServiceCopyProtocol(item,kSCNetworkProtocolTypeProxies),
              SCNetworkProtocolGetEnabled(proto)
        else {throw ProxyIssue.inactive}
        return proto
    }
    private func save(_ proto:SCNetworkProtocol,_ next:Values?)throws{
        guard SCNetworkProtocolSetConfiguration(proto,next as CFDictionary?),
              SCPreferencesCommitChanges(prefs),SCPreferencesApplyChanges(prefs)
        else {throw ProxyIssue.permission}
    }
    private func lock(interactive:Bool=false,allowReauth:Bool=true) throws {
        let flags:AuthorizationFlags = interactive ? [.extendRights,.interactionAllowed] : [.extendRights]
        let status = "system.preferences.network".withCString { name in
            var right = AuthorizationItem(name:name,valueLength:0,value:nil,flags:0)
            return withUnsafeMutablePointer(to:&right) { pointer in
                var rights = AuthorizationRights(count:1,items:pointer)
                return AuthorizationCopyRights(authorization,&rights,nil,flags,nil)
            }
        }
        if status != errAuthorizationSuccess {
            if !interactive && status == errAuthorizationInteractionNotAllowed {
                SCPreferencesSynchronize(prefs)
                if SCPreferencesLock(prefs,true) { return }
                try lock(interactive:true,allowReauth:allowReauth)
                return
            }
            if allowReauth {
                try reauthorizeLocally()
                try lock(interactive:true,allowReauth:false)
                return
            }
            throw ProxyIssue.permission
        }
        SCPreferencesSynchronize(prefs)
        if SCPreferencesLock(prefs,true) { return }
        if allowReauth {
            try reauthorizeLocally()
            SCPreferencesSynchronize(prefs)
            if SCPreferencesLock(prefs,true) { return }
        }
        throw ProxyIssue.permission
    }
    func enable(port:Int, journal:RecoveryJournal)throws ->ProxyLease{
        if journal.exists {throw ProxyIssue.recovery}
        // 在触发权限检查前先做冲突校验，获得锁后再二次复核避免竞态。
        let candidate=try primary()
        let check=try configuration(candidate)
        _=try ProxyLease.plan(service:candidate,port:port,current:SCNetworkProtocolGetConfiguration(check) as? Values)
        try lock()
        defer {SCPreferencesUnlock(prefs)}
        let id=try primary()
        guard candidate == id else {throw ProxyIssue.changed}
        let proto=try configuration(id)
        guard let svc=SCNetworkServiceCopy(prefs,id as CFString),SCNetworkServiceGetEnabled(svc) else {throw ProxyIssue.inactive}
        let (lease,next)=try ProxyLease.plan(service:id,port:port,current:SCNetworkProtocolGetConfiguration(proto) as? Values)
        try journal.write(lease)
        do {
            try save(proto,next)
        } catch {
            // 若未能真正写入系统偏好设置，立刻清理刚写出的恢复日志，避免假残留锁死后续开启。
            try? journal.remove()
            throw error
        }
        return lease
    }
    func restore(_ lease:ProxyLease,journal:RecoveryJournal)throws ->Bool{
        try lock()
        defer {SCPreferencesUnlock(prefs)}
        let proto=try configuration(lease.service)
        let restored=try lease.restore(service:lease.service,current:SCNetworkProtocolGetConfiguration(proto) as? Values)
        if restored.count>0 {try save(proto,restored.value)}
        try journal.remove()
        return restored.changed
    }
    /// 确认 127.0.0.1:<port> 当前确实无人监听（返回 ECONNREFUSED），防止误清正在运行的其他代理工具。
    private static func isDeadLocalPort(_ port:Int) -> Bool {
        guard (1024...65535).contains(port) else { return false }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(port).bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if res == 0 { return false }
        if errno == ECONNREFUSED { return true }
        if errno != EINPROGRESS { return false }
        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pr = poll(&pfd, 1, 250)
        guard pr > 0 else { return false }
        var soErr: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 else { return false }
        return soErr == ECONNREFUSED
    }
    /// 仅清理所有已启用网卡上指向指定死端口（127.0.0.1:<port> 且无人监听、无账号密码、无 PAC）的系统代理字段。
    func cleanStale(port:Int) throws {
        guard (1024...65535).contains(port) else { throw ProxyIssue.invalid }
        guard Self.isDeadLocalPort(port) else { throw ProxyIssue.conflict }
        try lock()
        defer { SCPreferencesUnlock(prefs) }
        guard let services = SCNetworkServiceCopyAll(prefs) as? [SCNetworkService] else { return }
        var dirty = false
        for svc in services where SCNetworkServiceGetEnabled(svc) {
            guard let proto = SCNetworkServiceCopyProtocol(svc, kSCNetworkProtocolTypeProxies),
                  SCNetworkProtocolGetEnabled(proto),
                  let current = SCNetworkProtocolGetConfiguration(proto) as? Values else { continue }
            if (current["ProxyAutoConfigEnable"] as? NSNumber)?.intValue ?? 0 != 0 ||
               (current["ProxyAutoDiscoveryEnable"] as? NSNumber)?.intValue ?? 0 != 0 {
                continue
            }
            var next = current
            var matched = 0
            for mode in ProxyLease.modes {
                let enabled = (next[mode+"Enable"] as? NSNumber)?.intValue == 1
                let host = next[mode+"Proxy"] as? String == "127.0.0.1"
                let p = (next[mode+"Port"] as? NSNumber)?.intValue == port
                let noUser = (next[mode+"User"] as? String ?? "").isEmpty
                if enabled && host && p && noUser {
                    next[mode+"Enable"] = 0
                    next.removeValue(forKey: mode+"Proxy")
                    next.removeValue(forKey: mode+"Port")
                    matched += 1
                }
            }
            if matched > 0 {
                if let list = next["ExceptionsList"] as? [String], list == ProxyLease.defaultExceptions {
                    next.removeValue(forKey: "ExceptionsList")
                }
                if SCNetworkProtocolSetConfiguration(proto, next.isEmpty ? nil : next as CFDictionary) {
                    dirty = true
                }
            }
        }
        if dirty {
            guard SCPreferencesCommitChanges(prefs), SCPreferencesApplyChanges(prefs) else {
                throw ProxyIssue.permission
            }
        }
    }
    func migrate(_ lease:ProxyLease,journal:RecoveryJournal)throws ->ProxyLease? {
        SCPreferencesSynchronize(prefs)
        guard let nextID=try? primary(), nextID != lease.service else {return nil}
        guard let oldProto=try? configuration(lease.service),
              lease.intact((SCNetworkProtocolGetConfiguration(oldProto) as? Values) ?? [:]) else {
            return nil
        }
        try lock()
        defer {SCPreferencesUnlock(prefs)}
        let oldLive=try configuration(lease.service)
        guard lease.intact((SCNetworkProtocolGetConfiguration(oldLive) as? Values) ?? [:]) else {return nil}
        let target=try configuration(nextID)
        let (nextLease,nextValues)=try ProxyLease.plan(service:nextID,port:lease.port,current:SCNetworkProtocolGetConfiguration(target) as? Values)
        let restored=try lease.restore(service:lease.service,current:SCNetworkProtocolGetConfiguration(oldLive) as? Values)
        if restored.count>0 {try save(oldLive,restored.value)}
        try journal.remove()
        try journal.write(nextLease)
        try save(target,nextValues)
        return nextLease
    }
    func stillActive(_ lease:ProxyLease)->Bool {
        SCPreferencesSynchronize(prefs)
        guard let actual=try? primary(),actual==lease.service,let proto=try? configuration(actual) else{return false}
        return lease.intact((SCNetworkProtocolGetConfiguration(proto) as? Values) ?? [:])
    }
}

#endif

final class GuardSession {
    let settings:NetworkSettings
    let journal:RecoveryJournal
    private let exclusive:FileHandle
    private var lease:ProxyLease?
    private var watcher:SCDynamicStore?
    private var signals:[DispatchSourceSignal]=[]
    init(key:Data,grant:Data)throws {
        #if LANVIA_GUARD_MOCK
        let directory=NetworkSettings.directory
        #else
        let directory=FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0].appendingPathComponent("Lanvia",isDirectory:true)
        #endif
        journal=try RecoveryJournal(directory:directory,key:key)
        let path=directory.appendingPathComponent("proxy.lock")
        let fd=open(path.path,O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0o600)
        guard fd>=0 else {throw ProxyIssue.journal}
        exclusive=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        var st=stat()
        guard fstat(fd,&st)==0,st.st_mode & S_IFMT == S_IFREG,st.st_uid==geteuid(),
              st.st_mode & 0o077 == 0,st.st_nlink==1,flock(fd,LOCK_EX|LOCK_NB)==0 else {throw ProxyIssue.recovery}
        settings=try NetworkSettings(grant:grant)
    }
    func recover()throws {
        if !journal.exists {return}
        if try settings.restore(journal.read(),journal:journal){throw ProxyIssue.changed}
    }
    func clean(_ port:Int)throws {
        if journal.exists {
            _ = try? settings.restore(journal.read(),journal:journal)
        }
        try settings.cleanStale(port:port)
    }
    func begin(_ port:Int)throws {
        // Capture changes to the active service or its proxy settings. Avoid
        // periodic inspection, and leave a later owner alone.
        #if !LANVIA_GUARD_MOCK
        var context=SCDynamicStoreContext(version:0,info:Unmanaged.passUnretained(self).toOpaque(),retain:nil,release:nil,copyDescription:nil)
        guard let store=SCDynamicStoreCreate(nil,"Lanvia" as CFString,{_,_,raw in
            guard let raw else{return}
            let session=Unmanaged<GuardSession>.fromOpaque(raw).takeUnretainedValue()
            session.verify()
        },&context),SCDynamicStoreSetNotificationKeys(store,["State:/Network/Global/IPv4","State:/Network/Global/IPv6","State:/Network/Global/Proxies"] as CFArray,["Setup:/Network/Service/[^/]+/Proxies"] as CFArray),
        SCDynamicStoreSetDispatchQueue(store,.main) else {throw ProxyIssue.failed}
        watcher=store
        #endif
        let existed=journal.exists
        do {
            lease=try settings.enable(port:port,journal:journal)
        }catch {
            if !existed && journal.exists, let pending=try? journal.read(),pending.port==port {
                _=try? settings.restore(pending,journal:journal)
            }
            throw error
        }
        for signalId in [SIGINT,SIGTERM,SIGHUP] {
            signal(signalId,SIG_IGN)
            let source=DispatchSource.makeSignalSource(signal:signalId,queue:.main)
            source.setEventHandler{[weak self] in self?.finish()}
            source.resume()
            signals.append(source)
        }
        DispatchQueue.global(qos:.utility).async { [self] in
            // Any input after enable or loss of the parent revokes the lease.
            _ = readLine()
            DispatchQueue.main.async {self.finish()}
        }
    }
    func verify(){
        guard let current=lease else {return}
        if settings.stillActive(current) {return}
        #if !LANVIA_GUARD_MOCK
        // 主网络服务切换（例如 Wi-Fi 与有线扩展坞切换）时自动迁移系统代理，避免中断接管。
        if let migrated=try? settings.migrate(current,journal:journal) {
            lease=migrated
            return
        }
        #endif
        finish(reason:.changed)
    }
    func finish(reason:ProxyIssue?=nil) {
        guard let active=lease else{return}
        lease=nil
        if let watcher {SCDynamicStoreSetDispatchQueue(watcher,nil)}
        do {
            let changed=try settings.restore(active,journal:journal)
            ProxyGuard.emit(reason?.rawValue ?? (changed ? ProxyIssue.changed.rawValue : "off"))
            exit(0)
        } catch {
            ProxyGuard.emit(ProxyIssue.recovery.rawValue)
            exit(1)
        }
    }
}

@main
struct ProxyGuard {
    static var active:GuardSession?
    static func emit(_ message:String) {try? FileHandle.standardOutput.write(contentsOf:Data((message+"\n").utf8))}
    static func main() {
        signal(SIGPIPE,SIG_IGN)
        var st=stat()
        guard geteuid() != 0,CommandLine.arguments==[CommandLine.arguments[0],"--stdio"],fstat(STDIN_FILENO,&st)==0,
              st.st_mode & S_IFMT == S_IFIFO,let text=readLine(),text.utf8.count<1024,let data=text.data(using:.utf8),
              let request=try? JSONSerialization.jsonObject(with:data) as? Values,request["api"] as? String=="1",
              let action=request["op"] as? String, ["enable","recover","clean"].contains(action),
              let value=request["key"] as? String,let key=Data(base64Encoded:value),
              let authValue=request["authorization"] as? String,let grant=Data(base64Encoded:authValue),
              let port=request["port"] as? Int else {emit("invalid");exit(2)}
        do {
            let session=try GuardSession(key:key,grant:grant)
            if action=="recover" {try session.recover();emit("off");return}
            if action=="clean" {try session.clean(port);emit("off");return}
            active=session
            try session.begin(port)
            emit("on")
            dispatchMain()
        }catch let error as ProxyIssue {emit(error.rawValue);exit(1)}
        catch {emit("journal");exit(1)}
    }
}
