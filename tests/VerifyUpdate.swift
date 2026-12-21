// Read-only verification of the release pipeline, using the same download,
// signature, archive, file tree, identity and code checks as the app.
// No installation, Launch Services calls, user preferences or credentials.
import Foundation

@main enum VerifyUpdate {
    static func main() async {
        do {try await verify()}
        catch {print("Release verification failed:",(error as? UpdateFailure)?.message ?? "invalid file or arguments");exit(1)}
    }
    static func verify() async throws {
        let args=CommandLine.arguments
        guard args.count==3 || args.count==4 else {throw UpdateFailure.metadata}
        let app=URL(fileURLWithPath:args[1],isDirectory:true)
        let current=try UpdateSource.load(app)
        let older:UpdateSource
        if args.count==4 {
            older=try UpdateSource.load(URL(fileURLWithPath:args[3],isDirectory:true))
            print("Checking the upgrade from",older.version,"build",older.build)
        } else {
            older=UpdateSource(bundleID:current.bundleID,version:"0.0.1",build:1,key:current.key,
                               feed:current.feed,repository:current.repository,certLeaf:current.certLeaf)
        }
        let online=args[2]=="--online"
        let directory=URL(fileURLWithPath:args[2],isDirectory:true)
        let manifest = online ? try await UpdateDownload.fetch(older):try Data(contentsOf:directory.appendingPathComponent(UpdateSource.manifest))
        guard let info=try UpdatePackage.verify(manifest,source:older),
              try UpdatePackage.verify(manifest,source:current)==nil else {throw UpdateFailure.metadata}
        print("Signed \(info.version) build \(info.build) verified. Current version skips, older build downloads.")
        let bytes = online ? try await UpdateDownload.fetch(older,package:info):try Data(contentsOf:directory.appendingPathComponent(info.asset))
        try info.checkArchive(bytes)
        print("Archive size and SHA-256 verified.")
        let fm=FileManager.default
        let workspace=fm.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("lanvia-verify-"+UUID().uuidString,isDirectory:true)
        try fm.createDirectory(at:workspace,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        defer {try? fm.removeItem(at:workspace)}
        let stage=UpdateStage(live:workspace.appendingPathComponent("Lanvia.app"),nonce:UUID())
        try fm.createDirectory(at:stage.folder,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
        let file=workspace.appendingPathComponent(info.asset)
        try bytes.write(to:file,options:.withoutOverwriting)
        try UpdateStage.run("/usr/bin/ditto",["-x","-k",file.path,stage.folder.path])
        print("Archive extracted. Checking signed file tree and bundle…")
        try stage.verifyReplacement(info,source:older)
        print("Replacement verified. Comparing against original build…")
        guard try UpdateSource.load(stage.replacement)==current,try UpdateStage.fingerprint(app)==info.tree else {throw UpdateFailure.bundle}
        print("Local tree verified. Checking build signature…")
        try UpdateStage.code(app,current.bundleID,hash:info.cdhash,certLeaf:current.certLeaf)
        print(online ? "GitHub latest":"Local package",info.asset,info.size,info.sha256,"matches build including CDHash, permissions and file tree")
    }
}
