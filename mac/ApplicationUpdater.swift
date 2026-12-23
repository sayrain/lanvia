import AppKit
import Foundation

/// Private two-phase handoff. Closing the pipe before "install" cancels it.
private final class UpdateHandshake:@unchecked Sendable {
    let process=Process()
    private let input=Pipe()
    private let output=Pipe()
    func prepare(_ stage:UpdateStage) async throws {
        process.executableURL=try Component.update.verifiedURL()
        process.arguments=["--install"]
        process.environment=["HOME":NSHomeDirectory(),"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"en_US.UTF-8"]
        process.standardInput=input
        process.standardOutput=output
        process.standardError=FileHandle.nullDevice
        try process.run()
        try input.fileHandleForWriting.write(contentsOf:Data((stage.nonce.uuidString+"\n").utf8))
        let reply=await withCheckedContinuation { (continuation:CheckedContinuation<Bool,Never>) in
            DispatchQueue.global(qos:.utility).async { [output] in
                let reader=output.fileHandleForReading
                var readiness=pollfd(fd:reader.fileDescriptor,events:Int16(POLLIN),revents:0)
                guard poll(&readiness,1,20000)>0 else {
                    continuation.resume(returning:false)
                    return
                }
                let token=try? reader.read(upToCount:1)
                continuation.resume(returning:token==Data("R".utf8))
            }
        }
        guard reply,process.isRunning else {throw UpdateFailure.helper}
    }
    func handoff()throws {
        guard process.isRunning else {throw UpdateFailure.helper}
        try input.fileHandleForWriting.write(contentsOf:Data("install\n".utf8))
        cancel()
    }
    func cancel(){ try? input.fileHandleForWriting.close() }
}

@MainActor final class ApplicationUpdater:ObservableObject {
    @Published private(set) var status="启动时检查 GitHub 上的正式版本。"
    @Published private(set) var busy=false
    @Published private(set) var enabled:Bool
    @Published private(set) var handingOff=false
    @Published private(set) var readyVersion=""
    @Published private(set) var bannerDismissed=false
    var hasReadyUpdate: Bool { !readyVersion.isEmpty && stage != nil && !handingOff }
    let supported:Bool
    var safe:()->Bool = {false}
    var safeExplicit:()->Bool = {false}
    var notice:(String)->Void = {_ in}
    var didFinishUpdate:(()->Void)?
    // AppKit spins a nested event loop for terminateLater. Enter it from
    // the run loop, outside an executing main-queue task, so the queue
    // remains available for core shutdown and replyToApplicationShouldTerminate.
    static func terminateAfterTurn() {
        RunLoop.main.perform(inModes:[.default]) { NSApp.terminate(nil) }
    }
    private var job:Task<Void,Never>?
    private var lastCheck:ContinuousClock.Instant?
    private var stage:UpdateStage?
    private var installer:UpdateHandshake?
    private let preference="automaticApplicationUpdates"
    private let rejectedBuild="unsuccessfulApplicationUpdate"
    private let defaults:UserDefaults
    private let location:URL
    private var closing=false
    #if LANVIA_UPDATE_TEST
    var fixture:((UpdatePackage?) throws -> Data)?
    #endif
    init(location:URL=Bundle.main.bundleURL,defaults:UserDefaults = .standard){
        self.defaults=defaults
        self.location=location
        supported=(try? UpdateSource.load(location)) != nil
        enabled=supported && (defaults.object(forKey:preference) as? Bool ?? true)
        if !supported {status=UpdateFailure.source.message}
        else if !enabled {status="已关闭启动时检查。仍可手动检查并更新。"}
    }

    func setEnabled(_ value:Bool){
        guard supported,!handingOff else {return}
        enabled=value
        defaults.set(value,forKey:preference)
        if !value {
            cancel()
            discardStaged()
            status="已关闭启动时检查。仍可手动检查并更新。"
        } else {
            status="下次打开时将检查更新，就绪后由你确认重启。"
        }
    }
    func deferBanner() {
        bannerDismissed = true
    }
    private func discardStaged() {
        stage?.discard()
        stage = nil
        readyVersion = ""
        bannerDismissed = false
    }
    /// 由用户在顶部条、菜单栏或设置页主动点击「立即重启更新」触发平滑交接。
    func installNow() {
        #if LANVIA_QA && !LANVIA_UPDATE_TEST
        return
        #else
        guard !closing, !handingOff, let transaction = stage, !readyVersion.isEmpty else { return }
        guard safe() || safeExplicit() else {
            notice("请先断开企业 VPN 或关闭正在进行的网络接管操作，再重启更新。")
            return
        }
        guard job == nil else { return }
        let version = readyVersion
        busy = true
        status = "即将更新至 \(version) 并重启…"
        job = Task { [weak self] in
            guard let self else { return }
            defer {
                if !self.handingOff {
                    self.installer?.cancel()
                    self.installer = nil
                    self.busy = false
                }
                self.job = nil
            }
            do {
                let child = UpdateHandshake()
                self.installer = child
                try await child.prepare(transaction)
                try Task.checkCancellation()
                guard self.safe() || self.safeExplicit() else {
                    child.cancel()
                    self.installer = nil
                    self.status = "\(version) 已就绪，可随时重启更新。"
                    self.notice("有新操作正在进行，已暂缓重启更新。")
                    return
                }
                try child.handoff()
                self.handingOff = true
                Self.terminateAfterTurn()
            } catch {
                if !Task.isCancelled {
                    self.status = ((error as? UpdateFailure) ?? .storage).message
                    self.notice(self.status)
                }
            }
        }
        #endif
    }
    // Only a new process started by a pending installation should return
    // control to its installer on a definitive failure before the first state.
    // An ordinary launch or a delayed keychain prompt keeps the UI open.
    func failedToStart(){
        guard !closing,let marker=ProcessInfo.processInfo.environment["LANVIA_RELAUNCH"],
              let nonce=UUID(uuidString:marker), (try? UpdateStage.checkLocation(location)) != nil else {return}
        let transaction=UpdateStage(live:location,nonce:nonce)
        guard (try? transaction.validateFolder()) != nil,
              !FileManager.default.fileExists(atPath:transaction.receipt.path) else {return}
        Self.terminateAfterTurn()
    }
    func launched(){
        #if LANVIA_QA && !LANVIA_UPDATE_TEST
        return
        #else
        if let marker=ProcessInfo.processInfo.environment["LANVIA_RELAUNCH"] {
            if let nonce=UUID(uuidString:marker),let current=try? UpdateSource.load(location) {
                let transaction=UpdateStage(live:location,nonce:nonce)
                if (try? transaction.validateFolder()) != nil {
                    // The UI received its first valid state from the matching core.
                    try? Data(String(current.build).utf8).write(to:transaction.receipt,options:.withoutOverwriting)
                    defaults.removeObject(forKey:rejectedBuild)
                    status="已更新至 \(current.version)。"
                    notice(status)
                    lastCheck=ContinuousClock().now
                    didFinishUpdate?()
                    return
                }
            } else if marker.hasPrefix("rollback-"),let build=Int(marker.dropFirst(9)) {
                defaults.set(build,forKey:rejectedBuild)
                status="新版未能启动，已恢复上一版。可手动重试。"
                notice(status)
                lastCheck=ContinuousClock().now
                return
            }
        }
        check()
        #endif
    }
    func check(manual:Bool=false){
        #if LANVIA_QA && !LANVIA_UPDATE_TEST
        return
        #else
        guard supported,!closing,!handingOff,job==nil,manual || enabled else {return}
        if manual && hasReadyUpdate {
            // 手动检查时若已有就绪版本，允许继续拉取远端清单确认是否有更新版本。
            bannerDismissed = false
        }
        let now=ContinuousClock().now
        if !manual,let lastCheck,lastCheck.duration(to:now) < .seconds(60) {return}
        lastCheck=now
        busy=true
        status="正在检查更新…"
        job=Task { [weak self] in await self?.perform(manual:manual) }
        #endif
    }
    func stop(){
        closing=true
        if !handingOff {
            cancel()
            discardStaged()
        }
    }
    func cancel(){
        guard !handingOff else {return}
        job?.cancel()
        installer?.cancel()
        if !closing && busy && stage != nil {notice("本次更新已取消。")}
    }

    private func fetch(_ source:UpdateSource,package:UpdatePackage?=nil) async throws -> Data {
        #if LANVIA_UPDATE_TEST
        if let fixture {return try fixture(package)}
        throw UpdateFailure.network
        #else
        return try await UpdateDownload.fetch(source,package:package)
        #endif
    }
    private func perform(manual:Bool) async {
        var keepStaged = false
        defer {
            if !handingOff {
                installer?.cancel()
                installer=nil
                if !keepStaged {
                    discardStaged()
                }
                busy=false
            }
            job=nil
        }
        do {
            try Task.checkCancellation()
            let source=try UpdateSource.load(location)
            let document=try await fetch(source)
            try Task.checkCancellation()
            guard let package=try UpdatePackage.verify(document,source:source) else {
                status="已是最新版本 \(source.version)。"
                return
            }
            guard manual || defaults.integer(forKey:rejectedBuild) != package.build else {
                status="上次更新未成功。可手动重试 \(package.version)。"
                return
            }
            // 若当前已暂存相同版本，无需重复下载。
            if readyVersion == package.version, let existing = stage, (try? existing.validateFolder()) != nil {
                keepStaged = true
                bannerDismissed = false
                status = "\(package.version) 已下载校验完成，随时可重启更新。"
                if manual { notice(status) }
                return
            }
            discardStaged()
            try UpdateStage.checkLocation(location)
            status="正在下载 \(package.version)…"
            let contents=try await fetch(source,package:package)
            try Task.checkCancellation()
            status="正在校验 \(package.version)…"
            let transaction=UpdateStage(live:location,nonce:UUID())
            try await Task.detached(priority:.utility) {
                try transaction.stage(contents,manifest:document,source:source,package:package)
            }.value
            stage=transaction
            readyVersion=package.version
            bannerDismissed=false
            try Task.checkCancellation()
            #if LANVIA_UPDATE_TEST
            while true {
                if !safe() {
                    status="\(package.version) 已就绪。网络连接和编辑操作结束后会自动重启。"
                    notice(status)
                    while !safe(){try await Task.sleep(for:.seconds(2))}
                }
                try Task.checkCancellation()
                status="即将更新至 \(package.version) 并重启。"
                notice(status)
                try await Task.sleep(for:.seconds(3))
                guard safe() else {continue}
                let child=UpdateHandshake()
                installer=child
                try await child.prepare(transaction)
                try Task.checkCancellation()
                guard safe() else {child.cancel();installer=nil;continue}
                try child.handoff()
                handingOff=true
                Self.terminateAfterTurn()
                return
            }
            #else
            // 正式运行下完成下载与签名校验后不无预警强退，释放检查任务并由用户在顶部条/菜单栏/设置页主动点击「立即重启更新」。
            keepStaged = true
            status="\(package.version) 已下载校验完成，随时可重启更新。"
            if manual { notice(status) }
            #endif
        } catch {
            if Task.isCancelled {
                if enabled {status=UpdateFailure.cancelled.message}
            } else {
                status=((error as? UpdateFailure) ?? .storage).message
                if manual || stage != nil {notice(status)}
            }
        }
    }
}
