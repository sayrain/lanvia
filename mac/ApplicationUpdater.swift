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
    private enum Activity { case checking, preparing }
    @Published private var activity: Activity?
    var busy: Bool { activity != nil }
    var preparingRestart: Bool { activity == .preparing }
    @Published private(set) var enabled:Bool
    @Published private(set) var handingOff=false
    @Published private(set) var readyVersion=""
    @Published private(set) var bannerDismissed=false
    var hasReadyUpdate: Bool { !readyVersion.isEmpty && stage != nil && !handingOff }
    var canRequestRestart: Bool { hasReadyUpdate && !busy }
    var canCheck: Bool { supported && !closing && !busy && !handingOff }
    let supported:Bool
    var safe:()->Bool = {false}
    var safeExplicit:()->Bool = {false}
    var installBlocked:()->Void = {}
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
    private var pendingStage:UpdateStage?
    private let pendingKey="pendingApplicationUpdateIDs"
    private var installer:UpdateHandshake?
    private let preference="automaticApplicationUpdates"
    private let rejectedBuild="unsuccessfulApplicationUpdate"
    private let defaults:UserDefaults
    private let location:URL
    private var closing=false
    #if LANVIA_UPDATE_TEST
    var fixture:(@MainActor (UpdatePackage?) async throws -> Data)?
    var stagedDirectoryForTest: URL? { stage?.folder }
    var stagedPayloadForTest: URL? { stage?.replacement }
    var installHookForTest: (() -> Void)?
    #endif
    init(location:URL=Bundle.main.bundleURL,defaults:UserDefaults = .standard){
        self.defaults=defaults
        self.location=location
        supported=(try? UpdateSource.load(location)) != nil
        enabled=supported && (defaults.object(forKey:preference) as? Bool ?? true)
        // Only revisit our own interrupted downloads, never enumerate Applications.
        if supported,let ids=defaults.stringArray(forKey:pendingKey),
           (try? UpdateStage.checkLocation(location)) != nil {
            for id in ids.prefix(2) {
                guard let nonce=UUID(uuidString:id) else {continue}
                UpdateStage(live:location,nonce:nonce).discardInterruptedDownload()
            }
            defaults.removeObject(forKey:pendingKey)
        }
        if !supported {status=UpdateFailure.source.message}
        else if !enabled {status="已关闭启动时检查。仍可手动检查并更新。"}
    }

    func setEnabled(_ value:Bool){
        guard supported,!preparingRestart,!handingOff else {return}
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
    private func rememberPending() {
        let ids=[stage,pendingStage].compactMap { $0?.nonce.uuidString }
        if ids.isEmpty {defaults.removeObject(forKey:pendingKey)}
        else {defaults.set(ids,forKey:pendingKey)}
    }
    private func discardStaged() {
        stage?.discard()
        stage = nil
        rememberPending()
        readyVersion = ""
        bannerDismissed = false
    }

    /// 离线只读复核已暂存的更新目录、Ed25519 签名清单、版本递增、完整文件树和代码签名是否仍然完好有效。
    private nonisolated static func verifyStagedPackage(_ candidate: UpdateStage, source: UpdateSource) -> UpdatePackage? {
        guard (try? candidate.validateFolder()) != nil,
              let manifest = try? Data(contentsOf: candidate.manifest),
              let package = try? UpdatePackage.verify(manifest, source: source),
              (try? candidate.verifyReplacement(package, source: source)) != nil else {
            return nil
        }
        return package
    }

    /// 由用户在顶部条、菜单栏或设置页主动点击「立即重启更新」触发平滑交接。
    /// 正式版与 LANVIA_UPDATE_TEST 统一执行完全一致的复核与交接路径。
    func installNow() {
        #if LANVIA_QA && !LANVIA_UPDATE_TEST
        return
        #else
        guard !closing, canRequestRestart, job == nil, let transaction = stage else { return }
        guard safe() || safeExplicit() else {
            installBlocked()
            return
        }
        let version = readyVersion
        let appLocation = location
        activity = .preparing
        status = "正在准备重启更新至 \(version)…"
        job = Task { [weak self] in
            guard let self else { return }
            defer {
                if !self.handingOff {
                    self.installer?.cancel()
                    self.installer = nil
                    self.activity = nil
                }
                self.job = nil
            }
            do {
                // 安装交接前再次核验暂存包的签名、版本递增与完整文件树，绝不安装已损坏或失效的暂存包。
                let source = try UpdateSource.load(appLocation)
                let stillValid = await Task.detached(priority: .utility) {
                    Self.verifyStagedPackage(transaction, source: source) != nil
                }.value
                guard !self.closing else { return }
                guard stillValid else {
                    self.discardStaged()
                    self.status = UpdateFailure.bundle.message
                    self.notice("已就绪更新包校验失效，请重新检查更新。")
                    return
                }
                try Task.checkCancellation()
                guard self.safe() || self.safeExplicit() else {
                    self.status = "\(version) 已就绪，可随时重启更新。"
                    self.installBlocked()
                    return
                }
                let child = UpdateHandshake()
                self.installer = child
                try await child.prepare(transaction)
                try Task.checkCancellation()
                guard self.safe() || self.safeExplicit() else {
                    child.cancel()
                    self.installer = nil
                    self.status = "\(version) 已就绪，可随时重启更新。"
                    self.installBlocked()
                    return
                }
                #if LANVIA_UPDATE_TEST
                self.installHookForTest?()
                #endif
                try child.handoff()
                self.handingOff = true
                Self.terminateAfterTurn()
            } catch {
                if Task.isCancelled {
                    if !self.closing && self.hasReadyUpdate {
                        self.status = "已取消重启更新，\(version) 仍已就绪。"
                        self.notice(self.status)
                    }
                } else {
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
        guard canCheck,job==nil,manual || enabled else {return}
        if manual && hasReadyUpdate {
            // 手动检查时若已有就绪版本，恢复横幅可见并尝试拉取远端清单确认是否有更新版本。
            bannerDismissed = false
        }
        let now=ContinuousClock().now
        if !manual,let lastCheck,lastCheck.duration(to:now) < .seconds(60) {return}
        lastCheck=now
        activity = .checking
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
        if !closing && activity == .checking { notice("本次更新检查已取消。") }
    }

    private func fetch(_ source:UpdateSource,package:UpdatePackage?=nil) async throws -> Data {
        #if LANVIA_UPDATE_TEST
        if let fixture {return try await fixture(package)}
        throw UpdateFailure.network
        #else
        return try await UpdateDownload.fetch(source,package:package)
        #endif
    }

    private func perform(manual:Bool) async {
        let previousStage = stage
        let previousVersion = readyVersion
        defer {
            if !handingOff {
                installer?.cancel()
                installer = nil
                pendingStage?.discard()
                pendingStage = nil
                rememberPending()
                activity = nil
            }
            job = nil
        }
        do {
            try Task.checkCancellation()
            let source = try UpdateSource.load(location)
            let document = try await fetch(source)
            try Task.checkCancellation()
            guard let package = try UpdatePackage.verify(document, source: source) else {
                // 远端确认当前已是最新，清理不再需要的旧暂存包。
                discardStaged()
                status = "已是最新版本 \(source.version)。"
                return
            }
            guard manual || defaults.integer(forKey: rejectedBuild) != package.build else {
                status = "上次更新未成功。可手动重试 \(package.version)。"
                return
            }
            // 若当前已暂存相同版本且复核签名、文件树依然完好，无需重复下载。
            if let existing = previousStage, previousVersion == package.version {
                let validExisting = await Task.detached(priority: .utility) {
                    Self.verifyStagedPackage(existing, source: source) != nil
                }.value
                try Task.checkCancellation()
                if validExisting {
                    bannerDismissed = false
                    status = "\(package.version) 已下载校验完成，随时可重启更新。"
                    if manual { notice(status) }
                    return
                }
                // 已破坏的旧暂存包立即清除，重新下载。
                discardStaged()
            }
            try UpdateStage.checkLocation(location)
            status = "正在下载 \(package.version)…"
            let contents = try await fetch(source, package: package)
            try Task.checkCancellation()
            status = "正在校验 \(package.version)…"
            // 新版本在独立暂存目录下载并完整校验；成功前绝不破坏此前已就绪的有效更新包。
            let transaction = UpdateStage(live: location, nonce: UUID())
            pendingStage = transaction
            rememberPending()
            try await Task.detached(priority: .utility) {
                try transaction.stage(contents, manifest: document, source: source, package: package)
            }.value
            try Task.checkCancellation()
            // 新包完全通过签名与文件树验证后，原子切换并淘汰旧暂存包。
            pendingStage = nil
            stage = transaction
            readyVersion = package.version
            bannerDismissed = false
            if let previousStage, previousStage.folder != transaction.folder {
                previousStage.discard()
            }
            status = "\(package.version) 已下载校验完成，随时可重启更新。"
            if manual { notice(status) }
        } catch {
            // 重新检查失败或取消时，如实复核先前已暂存的更新包：
            // 完好有效则完整保留继续供用户安装，若已被破坏或失效则立即清理。
            let keptValid: Bool
            if let existing = stage, !readyVersion.isEmpty, let source = try? UpdateSource.load(location) {
                keptValid = await Task.detached(priority: .utility) {
                    Self.verifyStagedPackage(existing, source: source) != nil
                }.value
                if !keptValid {
                    discardStaged()
                }
            } else {
                keptValid = false
                if stage != nil { discardStaged() }
            }
            if Task.isCancelled {
                if keptValid {
                    status = "已取消本次检查，\(readyVersion) 仍已就绪，可随时重启更新。"
                } else if enabled || manual {
                    status = UpdateFailure.cancelled.message
                }
            } else {
                let errText = ((error as? UpdateFailure) ?? .storage).message
                if keptValid {
                    status = "\(errText)此前已就绪的 \(readyVersion) 仍可安装。"
                    if manual { notice(status) }
                } else {
                    status = errText
                    if manual || previousStage != nil { notice(status) }
                }
            }
        }
    }
}
