// The proxy guard has no elevated process privileges or public endpoint.
// Launch with a private input pipe only after a user requests a change.
import Foundation
import Security
import SystemConfiguration

#if !LANVIA_GUARD_MOCK
final class NetworkSettings {
    let authorization:AuthorizationRef
    let prefs:SCPreferences
    init() throws {
        var ref:AuthorizationRef?
        guard AuthorizationCreate(nil,nil,[],&ref)==errAuthorizationSuccess,let auth=ref else {throw ProxyIssue.permission}
        guard let p=SCPreferencesCreateWithAuthorization(nil,"Lanvia" as CFString,nil,auth) else {
            AuthorizationFree(auth,[])
            throw ProxyIssue.permission
        }
        authorization=auth
        prefs=p
    }
    deinit {AuthorizationFree(authorization,[])}
    private func primary() throws ->String {
        var ids=Set<String>()
        for type in ["IPv4","IPv6"] {
            if let it=SCDynamicStoreCopyValue(nil,"State:/Network/Global/\(type)" as CFString) as? Values,
               let id=it["PrimaryService"] as? String {ids.insert(id)}
        }
        guard ids.count==1,let value=ids.first else {throw ProxyIssue.inactive}
        return value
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
    private func lock() throws {
        let status = "system.preferences.network".withCString { name in
            var right = AuthorizationItem(name:name,valueLength:0,value:nil,flags:0)
            return withUnsafeMutablePointer(to:&right) { pointer in
                var rights = AuthorizationRights(count:1,items:pointer)
                return AuthorizationCopyRights(authorization,&rights,nil,[.interactionAllowed,.extendRights],nil)
            }
        }
        guard status == errAuthorizationSuccess else {throw ProxyIssue.permission}
        SCPreferencesSynchronize(prefs)
        guard SCPreferencesLock(prefs,false) else {throw ProxyIssue.permission}
    }
    func enable(port:Int, journal:RecoveryJournal)throws ->ProxyLease{
        if journal.exists {throw ProxyIssue.recovery}
        // Detect conflicts before a possible permission dialog. Re-evaluate
        // under the preferences lock after authorization and before writing.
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
        try save(proto,next)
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
    init(key:Data)throws {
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
        settings=try NetworkSettings()
    }
    func recover()throws {
        if !journal.exists {return}
        if try settings.restore(journal.read(),journal:journal){throw ProxyIssue.changed}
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
        if let lease,!settings.stillActive(lease){finish(reason:.changed)}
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
              let action=request["op"] as? String, ["enable","recover"].contains(action),
              let value=request["key"] as? String,let key=Data(base64Encoded:value),
              let port=request["port"] as? Int else {emit("invalid");exit(2)}
        do {
            let session=try GuardSession(key:key)
            if action=="recover" {try session.recover();emit("off");return}
            active=session
            try session.begin(port)
            emit("on")
            dispatchMain()
        }catch let error as ProxyIssue {emit(error.rawValue);exit(1)}
        catch {emit("journal");exit(1)}
    }
}
