import AppKit
import Darwin
import Foundation

/// Runs only as the user who owns the application. A fixed path derived
/// from this executable and its live parent is the only installation target.
@main enum UpdateHost {
    @MainActor static func main() async {
        signal(SIGPIPE,SIG_IGN)
        do {try await run()} catch {exit(1)}
    }
    struct Inode:Equatable {
        let device:dev_t
        let number:ino_t
        init(_ path:URL)throws{
            var meta=stat()
            guard lstat(path.path,&meta)==0,meta.st_mode & S_IFMT==S_IFDIR,meta.st_uid==getuid()
            else {throw UpdateFailure.bundle}
            device=meta.st_dev
            number=meta.st_ino
        }
    }
    static func swap(_ stage:UpdateStage,from:Inode,to:Inode)throws{
        try UpdateStage.checkLocation(stage.live)
        try stage.validateFolder()
        guard try Inode(stage.live)==from,try Inode(stage.replacement)==to,
              renamex_np(stage.live.path,stage.replacement.path,UInt32(RENAME_SWAP))==0
        else {throw UpdateFailure.storage}
    }
    @MainActor static func launch(_ app:URL,marker:String) async throws -> NSRunningApplication {
        let options=NSWorkspace.OpenConfiguration()
        options.createsNewApplicationInstance=true
        options.activates=true
        options.promptsUserIfNeeded=true
        options.environment=["LANVIA_RELAUNCH":marker]
        return try await NSWorkspace.shared.openApplication(at:app,configuration:options)
    }
    static func checkedPackage(_ stage:UpdateStage,_ source:UpdateSource)throws->UpdatePackage{
        try stage.validateFolder()
        var attrs=stat()
        guard lstat(stage.manifest.path,&attrs)==0,attrs.st_mode & S_IFMT==S_IFREG,
              attrs.st_uid==getuid(),attrs.st_nlink==1,attrs.st_size<=UpdatePackage.maxFeed,
              let package=try UpdatePackage.verify(Data(contentsOf:stage.manifest),source:source)
        else {throw UpdateFailure.metadata}
        try stage.verifyReplacement(package,source:source)
        return package
    }
    @MainActor static func run() async throws {
        let pid=getppid()
        guard CommandLine.arguments.count==2,CommandLine.arguments[1]=="--install",
              pid>1,getuid() != 0,let parent=NSRunningApplication(processIdentifier:pid),
              let app=parent.bundleURL,let id=parent.bundleIdentifier,
              parent.executableURL?.path==app.appendingPathComponent("Contents/MacOS/Lanvia").path,
              CommandLine.arguments[0]==app.appendingPathComponent("Contents/Helpers/lanvia-update").path,
              let line=readLine(),let nonce=UUID(uuidString:line) else {throw UpdateFailure.helper}
        try UpdateStage.checkLocation(app)
        let stage=UpdateStage(live:app,nonce:nonce)
        let source=try UpdateSource.load(app)
        guard source.bundleID==id else {throw UpdateFailure.bundle}
        let old=try Inode(app)
        let new=try Inode(stage.replacement)
        try UpdateStage.code(app,id,certLeaf:source.certLeaf)
        let oldHash=try UpdateStage.fingerprint(app)
        let package=try checkedPackage(stage,source)
        // Authorize the final swap only after the GUI has rechecked that
        // there are no active connections, dialogs or configuration changes.
        try FileHandle.standardOutput.write(contentsOf:Data("R".utf8))
        guard readLine()=="install" else {return}
        let clock=ContinuousClock()
        let expiry=clock.now.advanced(by:.seconds(35))
        while getppid()==pid {
            if clock.now>=expiry {throw UpdateFailure.cancelled}
            try await Task.sleep(for:.milliseconds(80))
        }
        guard !running(id) else {throw UpdateFailure.cancelled}
        var swapped=false
        do {
            guard try UpdateSource.load(app)==source,try UpdateStage.fingerprint(app)==oldHash
            else {throw UpdateFailure.bundle}
            try stage.verifyReplacement(package,source:source)
            try stage.claimPending()
            try swap(stage,from:old,to:new)
            swapped=true
            guard try UpdateStage.fingerprint(app)==package.tree else {throw UpdateFailure.bundle}
            try UpdateStage.code(app,id,hash:package.cdhash,certLeaf:source.certLeaf)
            let next=try await launch(app,marker:nonce.uuidString)
            let deadline=clock.now.advanced(by:.seconds(60))
            while clock.now<deadline {
                if let data=try? Data(contentsOf:stage.receipt),data==Data(String(package.build).utf8) {
                    guard try Inode(stage.replacement)==old,try UpdateStage.fingerprint(stage.replacement)==oldHash
                    else {return}
                    stage.discard()
                    return
                }
                if gone(next) {throw UpdateFailure.helper}
                try await Task.sleep(for:.milliseconds(150))
            }
            // System prompts can delay startup. Never kill a running copy or
            // erase the backup without a positive acknowledgement.
        } catch {
            guard !running(id) else {throw UpdateFailure.cancelled}
            if swapped {
                guard try UpdateStage.fingerprint(stage.replacement)==oldHash else {throw UpdateFailure.bundle}
                try UpdateStage.code(stage.replacement,id,certLeaf:source.certLeaf)
                try swap(stage,from:new,to:old)
            }
            guard try Inode(app)==old,try UpdateStage.fingerprint(app)==oldHash else {throw UpdateFailure.bundle}
            try UpdateStage.code(app,id,certLeaf:source.certLeaf)
            _=try await launch(app,marker:"rollback-"+String(package.build))
            if (try? Inode(stage.replacement))==new {stage.discard()}
        }
    }
    // Launch Services can retain a running-application entry after a
    // short-lived process exits. Confirm kernel liveness without signalling it.
    @MainActor static func gone(_ app:NSRunningApplication)->Bool {
        let pid=app.processIdentifier
        return app.isTerminated || (pid>1 && kill(pid,0) == -1 && errno==ESRCH)
    }
    @MainActor static func running(_ id:String)->Bool{
        NSRunningApplication.runningApplications(withBundleIdentifier:id).contains {
            $0.processIdentifier != getpid() && !gone($0)
        }
    }
}
