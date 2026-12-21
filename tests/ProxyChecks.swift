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
        try record.remove()
        require(!record.exists,"journal left behind")
        print("Proxy ownership, untouched keys, conflicts, tamper rejection and recovery passed")
    }
}
