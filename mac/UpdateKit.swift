import Foundation
import CryptoKit
import Darwin

// Shared by the GUI and the unprivileged, single-purpose relaunch process.
// No destination or download URL is accepted from a remote document.
enum UpdateFailure: Error {
    case source, network, unavailable, signature, metadata, system, installLocation
    case archive, bundle, helper, storage, cancelled
    var message:String {
        switch self {
        case .source: return "此构建未启用官方更新。"
        case .network: return "无法连接 GitHub。请检查网络后重试。"
        case .unavailable: return "GitHub 尚未提供可用的更新清单。"
        case .signature,.metadata: return "无法验证更新清单，已停止更新。"
        case .system: return "新版本需要更高版本的 macOS。"
        case .installLocation: return "请将 Lanvia.app 放入你有写入权限的「应用程序」目录后再更新。"
        case .archive,.bundle: return "更新包校验失败，已保留当前版本。"
        case .helper: return "无法安全重启，已取消本次更新。"
        case .storage: return "无法写入更新，请检查可用空间和安装目录权限。"
        case .cancelled: return "已取消本次更新。"
        }
    }
}

struct UpdateSource:Equatable, Sendable {
    let bundleID:String
    let version:String
    let build:Int
    let key:String
    let feed:URL
    let repository:String
    let certLeaf:String
    static let base="https://github.com/sayrain/lanvia/releases/"
    static let manifest="Lanvia-update.json"

    init(bundleID:String,version:String,build:Int,key:String,feed:URL,repository:String,certLeaf:String="") {
        self.bundleID=bundleID;self.version=version;self.build=build;self.key=key
        self.feed=feed;self.repository=repository;self.certLeaf=certLeaf
    }

    // Read the on-disk plist afresh, also after an atomic replacement.
    static func load(_ app:URL) throws -> UpdateSource {
        let data=try Data(contentsOf:app.appendingPathComponent("Contents/Info.plist"))
        guard let p=try PropertyListSerialization.propertyList(from:data,format:nil) as? [String:Any],
              p["CFBundleName"] as? String=="Lanvia",p["CFBundleExecutable"] as? String=="Lanvia",
              p["LanviaUpdater"] as? String=="lanvia-update",p["LanviaUpdatesEnabled"] as? Bool==true,
              let id=p["CFBundleIdentifier"] as? String, id.count<150,
              id.range(of:#"^[A-Za-z0-9.-]+$"#,options:.regularExpression) != nil,
              let version=p["CFBundleShortVersionString"] as? String,components(version) != nil,
              let buildString=p["CFBundleVersion"] as? String,let build=Int(buildString),build>0,
              let key=p["LanviaUpdateKey"] as? String,Data(base64Encoded:key)?.count==32,
              let url=p["LanviaUpdateURL"] as? String, url==base+"latest/download/"+manifest,
              let feed=URL(string:url),
              let repository=p["LanviaRepositoryID"] as? String,repository=="1501732920"
        else {throw UpdateFailure.source}
        let leaf=(p["LanviaCodeSigningFingerprint"] as? String ?? "").lowercased()
        if !leaf.isEmpty {
            guard leaf.utf8.count==40, leaf.allSatisfy({$0.isHexDigit && !$0.isUppercase}) else {throw UpdateFailure.source}
        }
        return UpdateSource(bundleID:id,version:version,build:build,key:key,feed:feed,repository:repository,certLeaf:leaf)
    }
    static func components(_ value:String,counts:ClosedRange<Int>=3...3)->[Int]? {
        let groups=value.split(separator:".",omittingEmptySubsequences:false)
        guard counts.contains(groups.count) else {return nil}
        var result=[Int]()
        for group in groups {
            guard group.utf8.count<=8, let n=Int(group),n>=0,String(n)==group else {return nil}
            result.append(n)
        }
        return result
    }
    func permitsRedirect(_ url:URL,from initial:URL)->Bool {
        guard url.scheme=="https",url.user==nil,url.password==nil,url.fragment==nil,
              url.port==nil || url.port==443,
              let parts=URLComponents(url:url,resolvingAgainstBaseURL:false) else {return false}
        let path=parts.percentEncodedPath
        if url.host=="github.com" {
            let prefix="/sayrain/lanvia/releases/download/v"
            let suffix="/"+Self.manifest
            guard initial==feed,path.hasPrefix(prefix),path.hasSuffix(suffix),url.query==nil else {return false}
            return Self.components(String(path.dropFirst(prefix.count).dropLast(suffix.count))) != nil
        }
        let prefix="/github-production-release-asset/"+repository+"/"
        guard ["release-assets.githubusercontent.com","objects.githubusercontent.com"].contains(url.host),
              path.hasPrefix(prefix) else {return false}
        let name=path.dropFirst(prefix.count)
        return !name.isEmpty && name.allSatisfy{$0.isHexDigit || $0=="-"}
    }
}

struct UpdatePackage:Codable,Sendable {
    let schema:Int
    let repository:String
    let platform:String
    let bundleID:String
    let version:String
    let build:Int
    let minimumOS:String
    let asset:String
    let size:Int
    let sha256:String
    let tree:String
    let cdhash:String
    struct Envelope:Codable { let payload:Data; let signature:Data }
    static let maxFeed=16*1024
    static let maxSize=96*1024*1024

    static func verify(_ envelope:Data,source:UpdateSource) throws -> UpdatePackage? {
        guard envelope.count<=maxFeed,let outer=try? JSONDecoder().decode(Envelope.self,from:envelope),
              outer.payload.count<=8192,outer.signature.count==64,
              let raw=Data(base64Encoded:source.key),let key=try? Curve25519.Signing.PublicKey(rawRepresentation:raw),
              key.isValidSignature(outer.signature,for:outer.payload) else {throw UpdateFailure.signature}
        guard let candidate=try? JSONDecoder().decode(Self.self,from:outer.payload),
              candidate.schema==1,candidate.repository==source.repository,candidate.bundleID==source.bundleID,
              candidate.platform=="macos-arm64",
              let version=UpdateSource.components(candidate.version),
              let current=UpdateSource.components(source.version),
              candidate.build>0,candidate.build<=Int(Int32.max),
              candidate.asset=="Lanvia-\(candidate.version)-arm64.zip",
              (1...maxSize).contains(candidate.size),
              validHex(candidate.sha256,64),validHex(candidate.tree,64), validHex(candidate.cdhash,40),
              var minimum=UpdateSource.components(candidate.minimumOS,counts:2...3)
        else {throw UpdateFailure.metadata}
        if version==current && candidate.build==source.build {return nil}
        guard current.lexicographicallyPrecedes(version), candidate.build>source.build else {throw UpdateFailure.metadata}
        if minimum.count==2 {minimum.append(0)}
        guard ProcessInfo.processInfo.isOperatingSystemAtLeast(
              OperatingSystemVersion(majorVersion:minimum[0],minorVersion:minimum[1],patchVersion:minimum[2]))
        else {throw UpdateFailure.system}
        return candidate
    }
    private static func validHex(_ s:String,_ count:Int)->Bool {
        s.utf8.count==count && s.allSatisfy{$0.isHexDigit && !$0.isUppercase}
    }
    var url:URL {
        // Only called after verification of the canonical version and filename.
        URL(string:UpdateSource.base+"download/v"+version+"/"+asset)!
    }
    static func digest(_ bytes:Data)->String {
        SHA256.hash(data:bytes).map{String(format:"%02x",$0)}.joined()
    }
    func checkArchive(_ data:Data)throws{
        guard data.count==size, Self.digest(data)==sha256 else {throw UpdateFailure.archive}
    }
}

// Everything in this transaction stays on the app's volume. No shell, sudo,
// authorization prompt, privileged daemon or path selected by the network.
struct UpdateStage:Sendable {
    let live:URL
    let nonce:UUID
    var folder:URL {live.deletingLastPathComponent().appendingPathComponent(".lanvia-update-"+nonce.uuidString,isDirectory:true)}
    // Keep the transaction/receipt path stable for older installers. Neither
    // the waiting update nor the swapped-out backup is a second .app.
    var replacement:URL {folder.appendingPathComponent("payload",isDirectory:true)}
    var pending:URL {folder.appendingPathComponent("pending",isDirectory:true)}
    var receipt:URL {folder.appendingPathComponent("started")}
    var manifest:URL {folder.appendingPathComponent(UpdateSource.manifest)}
    static let fm=FileManager.default

    static func checkLocation(_ app:URL) throws {
        let parent=app.deletingLastPathComponent()
        #if LANVIA_UPDATE_TEST
        let allowed=parent.lastPathComponent=="Applications" && parent.deletingLastPathComponent().lastPathComponent.hasPrefix("update-test-")
        #else
        let allowed=["/Applications",fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications").path].contains(parent.path)
        #endif
        var info=stat()
        guard allowed,app.lastPathComponent=="Lanvia.app",app.isFileURL,
              app.standardizedFileURL.path==app.path,app.resolvingSymlinksInPath().path==app.path,
              getuid() != 0,getuid()==geteuid(),lstat(app.path,&info)==0,
              info.st_uid==getuid(),info.st_mode & S_IFMT==S_IFDIR,
              access(parent.path,W_OK|X_OK)==0 else {throw UpdateFailure.installLocation}
    }
    func validateFolder() throws {
        var attrs=stat()
        guard folder.resolvingSymlinksInPath().path==folder.path,lstat(folder.path,&attrs)==0,
              attrs.st_mode & S_IFMT==S_IFDIR,attrs.st_uid==getuid(),attrs.st_mode & 0o077==0
        else {throw UpdateFailure.storage}
    }
    static func run(_ executable:String,_ args:[String]) throws {
        let process=Process()
        process.executableURL=URL(fileURLWithPath:executable)
        process.environment=["PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"en_US.UTF-8"]
        process.arguments=args
        process.standardOutput=FileHandle.nullDevice
        process.standardError=FileHandle.nullDevice
        process.standardInput=FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        guard process.terminationReason == .exit,process.terminationStatus==0 else {throw UpdateFailure.bundle}
    }
    static func inspectSignature(_ app:URL) throws -> (cdhash:String, isCertificate:Bool) {
        let process=Process()
        let pipe=Pipe()
        process.executableURL=URL(fileURLWithPath:"/usr/bin/codesign")
        process.environment=["PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"en_US.UTF-8"]
        process.arguments=["-d","-vvv",app.path]
        process.standardOutput=pipe
        process.standardError=pipe
        process.standardInput=FileHandle.nullDevice
        try process.run()
        let raw=pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationReason == .exit,process.terminationStatus==0,
              let report=String(data:raw,encoding:.utf8) else {throw UpdateFailure.bundle}
        var foundHash=""
        var hasAuthority=false
        var isAdhoc=false
        for line in report.split(whereSeparator:\.isNewline) {
            if line.hasPrefix("CDHash=") {
                foundHash=String(line.dropFirst(7)).trimmingCharacters(in:.whitespacesAndNewlines).lowercased()
            } else if line.hasPrefix("Authority=") {
                hasAuthority=true
            } else if line=="Signature=adhoc" {
                isAdhoc=true
            }
        }
        guard foundHash.utf8.count==40, foundHash.allSatisfy({$0.isHexDigit && !$0.isUppercase}),
              hasAuthority != isAdhoc else {throw UpdateFailure.bundle}
        return (foundHash, hasAuthority)
    }
    /// 校验候选应用包或已安装应用的代码签名：同时支持 ad hoc 与固定自签名证书包，并始终严格核对精确 CDHash。
    static func code(_ app:URL,_ id:String,hash:String?=nil,certLeaf:String="")throws{
        let meta=try inspectSignature(app)
        if let hash {
            guard meta.cdhash == hash.lowercased() else {throw UpdateFailure.bundle}
        }
        let rule:String
        if meta.isCertificate {
            let leaf=certLeaf.lowercased()
            guard leaf.utf8.count==40, leaf.allSatisfy({$0.isHexDigit && !$0.isUppercase}) else {throw UpdateFailure.bundle}
            rule="identifier \"\(id)\" and certificate leaf = H\"\(leaf)\""
        } else {
            rule="identifier \"\(id)\""+(hash.map{" and cdhash H\"\($0)\""} ?? "")
        }
        try run("/usr/bin/codesign",["--verify","--strict","--deep","-R="+rule,app.path])
    }

    // The signed tree commits to every path, executable flag and byte,
    // including files outside the set sealed by ordinary bundle signing.
    static func fingerprint(_ app:URL) throws -> String {
        var issue=false
        var meta=stat()
        guard lstat(app.path,&meta)==0,meta.st_mode & S_IFMT==S_IFDIR,
              let files=fm.enumerator(at:app,includingPropertiesForKeys:nil,options:[],errorHandler:{_,_ in issue=true;return false})
        else {throw UpdateFailure.bundle}
        var records=[String]()
        var total:Int64=0
        var entries=0
        for case let url as URL in files {
            entries+=1
            guard entries<=2048,lstat(url.path,&meta)==0,meta.st_uid==getuid(),
                  meta.st_mode & 0o7022==0 else {throw UpdateFailure.bundle}
            if meta.st_mode & S_IFMT == S_IFDIR {continue}
            guard meta.st_mode & S_IFMT == S_IFREG,meta.st_nlink==1,meta.st_size>=0,meta.st_size<=128*1024*1024
            else {throw UpdateFailure.bundle}
            total+=meta.st_size
            guard total<=256*1024*1024 else {throw UpdateFailure.bundle}
            // Foundation can enumerate /var using a /private/var prefix.
            // Use the enumerator's actual depth, independent of the root spelling.
            let depth=files.level
            guard depth>0,depth<url.pathComponents.count else {throw UpdateFailure.bundle}
            let name=url.pathComponents.suffix(depth).joined(separator:"/")
            guard !name.contains("\n"),!name.contains("\r"),!name.contains("\t")
            else {throw UpdateFailure.bundle}
            let contents=try Data(contentsOf:url,options:.mappedIfSafe)
            let flag=meta.st_mode & 0o111 == 0 ? "-":"x"
            records.append(name+"\t"+flag+"\t"+UpdatePackage.digest(contents)+"\n")
        }
        guard !issue,!records.isEmpty else {throw UpdateFailure.bundle}
        return UpdatePackage.digest(Data(records.sorted{ $0.utf8.lexicographicallyPrecedes($1.utf8) }.joined().utf8))
    }

    func extractArchive(_ file:URL)throws{
        try validateFolder()
        guard mkdir(replacement.path,0o755)==0 else {throw UpdateFailure.storage}
        // The signed ZIP still has Lanvia.app/ at its root for older clients.
        // Strip only that component while extracting, before writing any file.
        try Self.run("/usr/bin/tar",["-xf",file.path,"-C",replacement.path,
                                     "--strip-components","1","Lanvia.app/*"])
    }

    func stage(_ bytes:Data,manifest data:Data,source:UpdateSource,package:UpdatePackage)throws{
        try Self.checkLocation(live)
        try package.checkArchive(bytes)
        guard mkdir(folder.path,0o700)==0 else {throw UpdateFailure.storage}
        do {
            try validateFolder()
            guard mkdir(pending.path,0o700)==0 else {throw UpdateFailure.storage}
            let file=folder.appendingPathComponent("update.zip")
            try bytes.write(to:file,options:.withoutOverwriting)
            try data.write(to:manifest,options:.withoutOverwriting)
            try extractArchive(file)
            try Self.fm.removeItem(at:file)
            try verifyReplacement(package,source:source)
        } catch { discard();throw error }
    }

    func verifyReplacement(_ package:UpdatePackage,source:UpdateSource) throws {
        try validateFolder()
        guard try Self.fingerprint(replacement)==package.tree else {throw UpdateFailure.bundle}
        let new=try UpdateSource.load(replacement)
        guard new.bundleID==source.bundleID,new.build==package.build,new.version==package.version,
              new.feed==source.feed,new.key==source.key,new.repository==source.repository
        else {throw UpdateFailure.bundle}
        try Self.code(replacement,new.bundleID,hash:package.cdhash,certLeaf:source.certLeaf)
    }

    // The installer and recovery compete for the same empty directory. Only
    // the winner may proceed. A swapped-out backup can never be pending.
    func claimPending() throws {
        try validateFolder()
        guard rmdir(pending.path)==0 else {throw UpdateFailure.storage}
    }

    func discardInterruptedDownload() {
        guard (try? validateFolder()) != nil,
              let names=try? Self.fm.contentsOfDirectory(atPath:folder.path),
              Set(names).isSubset(of:[pending.lastPathComponent,replacement.lastPathComponent,
                                      manifest.lastPathComponent,"update.zip"]),
              (try? claimPending()) != nil else {return}
        discard()
    }

    func discard() {
        guard (try? validateFolder()) != nil else {return}
        try? Self.fm.removeItem(at:folder)
    }
}
