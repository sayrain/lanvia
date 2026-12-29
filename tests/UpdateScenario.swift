// Embedded ONLY in the disposable fixture; no credentials, IPC server,
// system settings or non-loopback networking are used.
import AppKit
import Darwin

@MainActor enum UpdateScenario {
    static let home = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent()
    static let mode = (try? String(contentsOf: home.appendingPathComponent("mode"), encoding: .utf8)) ?? "missing"
    static func record(_ event: String) {
        let name = event + "-" + String(getpid())
        try! Data(event.utf8).write(to: home.appendingPathComponent(name))
    }

    private static func waitUntil(_ timeoutMs: Int = 15000, _ condition: @escaping @MainActor () -> Bool) async -> Bool {
        let steps = max(1, timeoutMs / 50)
        for _ in 0..<steps {
            if condition() { return true }
            try? await Task.sleep(for: .milliseconds(50))
        }
        return condition()
    }

    // Suspend the request, leaving the main actor free to deliver the actual
    // user action. An expired wait must never simulate a cancellation.
    private static func waitForCancellation() async throws -> Data {
        record("request-waiting")
        do {
            try await Task.sleep(for: .seconds(15))
        } catch {
            if Task.isCancelled { record("request-cancelled") }
            throw error
        }
        record("timeout-missing-cancellation")
        throw UpdateFailure.network
    }

    static func start(_ app: Delegate) {
        guard home.lastPathComponent.hasPrefix("update-test-") else { exit(40) }
        let updates = app.core.updates
        let marker = ProcessInfo.processInfo.environment["LANVIA_RELAUNCH"] ?? ""
        record("start-" + Brand.version)
        if let nonce=UUID(uuidString:marker) {
            // Check before the first successful core state can acknowledge startup.
            let stage=UpdateStage(live:Bundle.main.bundleURL,nonce:nonce)
            guard (try? stage.live.resourceValues(forKeys:[.isApplicationKey]).isApplication)==true,
                  (try? stage.replacement.resourceValues(forKeys:[.isApplicationKey]).isApplication)==false,
                  !FileManager.default.fileExists(atPath:stage.pending.path),
                  !FileManager.default.fileExists(atPath:stage.folder.appendingPathComponent("Lanvia.app").path),
                  (try? UpdateSource.load(stage.replacement))?.build == 1 else {
                record("unexpected-backup")
                exit(53)
            }
            record("protected-backup")
        }
        if mode == "rollback", UUID(uuidString: marker) != nil { record("failed-start"); exit(71) }
        if mode == "disabled" || mode == "manual-cancel" { updates.setEnabled(false) }
        if mode == "defer", marker.isEmpty { app.navigation.edit(.company) }

        var phase = 0 // 用于多阶段场景切换 fixture（如 recheck-fail / recheck-bad-new / recheck-replace / recheck-cancel）
        var checkCount = 0
        var downloadCount = 0

        updates.fixture = { package in
            if let package {
                downloadCount += 1
                record("downloaded-\(downloadCount)")
                if mode == "cancel" || mode == "manual-cancel" { return try await waitForCancellation() }
                if phase == 1 && mode == "recheck-download-fail" {
                    throw UpdateFailure.network
                }
                let bytes = try Data(contentsOf: home.appendingPathComponent(package.asset))
                if phase == 1 && mode == "recheck-bad-new" {
                    guard bytes.count == package.size, UpdatePackage.digest(bytes) != package.sha256 else { exit(48) }
                    record("delivered-corrupt-archive")
                }
                return bytes
            } else {
                checkCount += 1
                record("checked-\(checkCount)")
                if phase == 1 {
                    switch mode {
                    case "recheck-fail":
                        throw UpdateFailure.network
                    case "recheck-cancel":
                        return try await waitForCancellation()
                    case "recheck-bad-new", "recheck-download-fail", "recheck-replace":
                        return try Data(contentsOf: home.appendingPathComponent("Lanvia-update-v2.json"))
                    default:
                        break
                    }
                }
                return try Data(contentsOf: home.appendingPathComponent(UpdateSource.manifest))
            }
        }
        updates.installHookForTest = {
            record("handoff")
        }

        Task { @MainActor in
            guard await waitUntil(25000, { app.core.ready }) else {
                record("timeout-core")
                ApplicationUpdater.terminateAfterTurn()
                return
            }

            // 1. 新版或回滚旧版启动后的收尾核对
            if !marker.isEmpty {
                let reverted = marker.hasPrefix("rollback-")
                let ok = await waitUntil(12000) { updates.status.contains(reverted ? "已恢复" : "已更新至") }
                if ok {
                    record(reverted ? "restored" : "booted")
                    try? await Task.sleep(for: .milliseconds(600))
                } else {
                    record("timeout-relaunch-" + updates.status)
                }
                ApplicationUpdater.terminateAfterTurn()
                return
            }

            // 2. 初始实例按场景执行与正式版 100% 一致的更新逻辑
            switch mode {
            case "disabled":
                try? await Task.sleep(for: .milliseconds(500))
                if !updates.busy && !updates.enabled && !updates.hasReadyUpdate {
                    record("opted-out")
                }
                ApplicationUpdater.terminateAfterTurn()

            case "cancel", "manual-cancel":
                let manual = mode == "manual-cancel"
                if manual { updates.check(manual:true) }
                guard await waitUntil(10000, { updates.busy && downloadCount > 0 }) else {
                    record("timeout-enter-download")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                if manual { updates.cancel() } else { updates.setEnabled(false) }
                let settled = await waitUntil(8000) { !updates.busy && !updates.enabled && !updates.hasReadyUpdate }
                if settled && updates.canCheck && updates.status.contains(manual ? "已取消" : "已关闭启动时检查") { record("cancelled") }
                else if settled { record("unexpected-cancel-status-" + updates.status) }
                else { record("timeout-cancel-" + updates.status) }
                ApplicationUpdater.terminateAfterTurn()

            case "current", "signature", "archive", "tree", "cdhash":
                let done = await waitUntil(15000) {
                    !updates.busy && (updates.status.contains("已是最新") || updates.status.contains("失败") || updates.status.contains("无法") || updates.status.contains("停止"))
                }
                if done && !updates.hasReadyUpdate {
                    record("stopped-" + updates.status)
                } else {
                    record("timeout-invalid-" + updates.status)
                }
                ApplicationUpdater.terminateAfterTurn()

            case "success", "rollback", "badcore", "stale-proxy", "restart-cancel", "interrupted":
                // 等待下载并完成签名与文件树校验，进入等待用户确认态
                guard await waitUntil(20000, { !updates.busy && updates.hasReadyUpdate }) else {
                    record("timeout-stage-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                // 关键验证：正式版下载完成后绝不得自行退出，必须停在就绪态等待用户主动点击安装！
                guard let folder=updates.stagedDirectoryForTest, let payload=updates.stagedPayloadForTest,
                      payload.pathExtension.isEmpty,
                      (try? payload.resourceValues(forKeys:[.isApplicationKey]).isApplication)==false,
                      FileManager.default.fileExists(atPath:payload.appendingPathComponent("Contents/Info.plist").path),
                      !FileManager.default.fileExists(atPath:folder.appendingPathComponent("Lanvia.app").path) else {
                    record("unexpected-staged-app")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                record("staged-payload")
                try? await Task.sleep(for: .milliseconds(900))
                if mode == "interrupted" {
                    // Skip the application termination delegate just this once.
                    record("interrupted")
                    _exit(0)
                }
                guard updates.hasReadyUpdate && !updates.handingOff else {
                    record("unexpected-auto-handoff")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                record("awaited-user")
                if mode == "restart-cancel" {
                    guard await waitUntil(5000, { app.canInstallUpdateExplicit }) else { exit(52) }
                    let version = updates.readyVersion
                    updates.installNow()
                    guard updates.busy, !updates.handingOff, !updates.canRequestRestart else {
                        record("unexpected-restart-state")
                        ApplicationUpdater.terminateAfterTurn()
                        return
                    }
                    updates.cancel()
                    guard await waitUntil(8000, { !updates.busy }), !updates.handingOff,
                          updates.status.contains("已取消重启"), updates.status.contains("已就绪"),
                          app.core.notice.contains("已取消重启"), !app.core.notice.contains("检查"),
                          updates.canRequestRestart, updates.stagedDirectoryForTest == folder,
                          updates.readyVersion == version else {
                        record("unexpected-restart-cancel")
                        ApplicationUpdater.terminateAfterTurn()
                        return
                    }
                    record("restart-cancelled")
                }
                if mode == "stale-proxy" {
                    // Simulate only the in-memory result of a read-only local
                    // proxy check. Keep the real OS settings untouched.
                    guard await waitUntil(5000, { app.canInstallUpdate && app.canInstallUpdateExplicit }) else { exit(49) }
                    app.core.staleProxyPort = 7891
                    guard !app.core.needsProxyRecovery && app.core.canCleanStaleProxy else { exit(50) }
                    app.window.orderOut(nil)
                    guard !app.window.isVisible else { exit(51) }
                    updates.installNow()
                    guard !updates.busy, !updates.handingOff, updates.hasReadyUpdate,
                          app.window.isVisible, app.core.noticeTone == .warning,
                          app.core.notice == app.core.restartBlockMessage,
                          !app.canInstallUpdate, !app.canInstallUpdateExplicit else {
                        record("unexpected-residual-handoff")
                        ApplicationUpdater.terminateAfterTurn()
                        return
                    }
                    record("blocked-residual")
                    app.core.staleProxyPort = 0
                }
                // 调用正式手动安装入口（若 installNow() 被改为空操作，这里无法交接退出，用例必然失败！）
                updates.installNow()
                let handed = await waitUntil(15000) { updates.handingOff }
                if !handed {
                    record("install-no-handoff")
                    ApplicationUpdater.terminateAfterTurn()
                }

            case "defer":
                // 打开编辑弹窗期间完成下载校验
                guard await waitUntil(20000, { !updates.busy && updates.hasReadyUpdate }) else {
                    record("timeout-defer-stage-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                guard !app.canInstallUpdate && !app.canInstallUpdateExplicit else { exit(44) }
                // 用户选择「稍后」
                updates.deferBanner()
                guard updates.bannerDismissed && updates.hasReadyUpdate else { exit(45) }
                // 在安全条件不满足时点击「立即重启更新」，必须被正式逻辑拦截
                updates.installNow()
                try? await Task.sleep(for: .milliseconds(300))
                guard !updates.handingOff && updates.hasReadyUpdate else { exit(46) }
                record("deferred")
                // 关闭编辑弹窗后再次点击「立即重启更新」，完成真实交接
                app.navigation.dismiss()
                guard await waitUntil(5000, { app.navigation.editor == nil && app.canInstallUpdate }) else { exit(47) }
                updates.installNow()
                let handed = await waitUntil(15000) { updates.handingOff }
                if !handed {
                    record("install-no-handoff")
                    ApplicationUpdater.terminateAfterTurn()
                }

            case "recheck-fail":
                // P2-04 核心：下载验签就绪 -> 点稍后 -> 断网重查失败 -> 必须保留原有效更新包并可成功安装！
                guard await waitUntil(20000, { !updates.busy && updates.hasReadyUpdate }) else {
                    record("timeout-initial-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                updates.deferBanner()
                let firstDir = updates.stagedDirectoryForTest
                phase = 1
                updates.check(manual: true)
                guard await waitUntil(10000, { !updates.busy && checkCount >= 2 }) else {
                    record("timeout-recheck-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                guard updates.hasReadyUpdate,
                      let keptDir = updates.stagedDirectoryForTest, keptDir == firstDir,
                      FileManager.default.fileExists(atPath: keptDir.path) else {
                    record("lost-staged-update")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                record("preserved-staged")
                updates.installNow()
                let handed = await waitUntil(15000) { updates.handingOff }
                if !handed {
                    record("install-no-handoff")
                    ApplicationUpdater.terminateAfterTurn()
                }

            case "recheck-same":
                guard await waitUntil(20000, { !updates.busy && updates.hasReadyUpdate }) else {
                    record("timeout-initial-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                updates.deferBanner()
                updates.check(manual: true)
                guard await waitUntil(10000, { !updates.busy && checkCount >= 2 }) else {
                    record("timeout-recheck-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                guard updates.hasReadyUpdate && downloadCount == 1 else {
                    record("unexpected-redownload-\(downloadCount)")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                record("reused-staged")
                updates.installNow()
                let handed = await waitUntil(15000) { updates.handingOff }
                if !handed {
                    record("install-no-handoff")
                    ApplicationUpdater.terminateAfterTurn()
                }

            case "recheck-bad-new", "recheck-download-fail":
                // Exercise a failed download and real archive validation independently.
                guard await waitUntil(20000, { !updates.busy && updates.hasReadyUpdate }) else {
                    record("timeout-initial-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                let firstVersion = updates.readyVersion
                let firstDir = updates.stagedDirectoryForTest
                phase = 1
                updates.check(manual: true)
                guard await waitUntil(10000, { !updates.busy && checkCount >= 2 }) else {
                    record("timeout-recheck-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                guard updates.hasReadyUpdate && updates.readyVersion == firstVersion && updates.stagedDirectoryForTest == firstDir else {
                    record("lost-staged-after-bad-new")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                let expected = mode == "recheck-bad-new" ? UpdateFailure.archive : .network
                guard updates.status.contains(expected.message) else {
                    record("unexpected-recheck-error")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                record("preserved-after-bad-new")
                updates.installNow()
                let handed = await waitUntil(15000) { updates.handingOff }
                if !handed {
                    record("install-no-handoff")
                    ApplicationUpdater.terminateAfterTurn()
                }

            case "recheck-replace":
                // 已有旧就绪包，检查到更高有效新版本并校验成功 -> 原子替换新包并清理旧暂存目录
                guard await waitUntil(20000, { !updates.busy && updates.hasReadyUpdate }) else {
                    record("timeout-initial-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                let firstDir = updates.stagedDirectoryForTest
                let firstVer = updates.readyVersion
                phase = 1
                updates.check(manual: true)
                guard await waitUntil(20000, { !updates.busy && checkCount >= 2 && updates.readyVersion != firstVer && !updates.readyVersion.isEmpty }) else {
                    record("timeout-replace-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                let secondDir = updates.stagedDirectoryForTest
                guard updates.hasReadyUpdate,
                      let firstDir, let secondDir, secondDir != firstDir,
                      !FileManager.default.fileExists(atPath: firstDir.path) else {
                    record("old-stage-not-cleaned")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                record("replaced-staged")
                updates.installNow()
                let handed = await waitUntil(15000) { updates.handingOff }
                if !handed {
                    record("install-no-handoff")
                    ApplicationUpdater.terminateAfterTurn()
                }

            case "recheck-cancel":
                // 已有就绪包，手动重查后立即取消 -> 原有效就绪包必须保留
                guard await waitUntil(20000, { !updates.busy && updates.hasReadyUpdate }) else {
                    record("timeout-initial-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                let firstDir = updates.stagedDirectoryForTest
                let firstVersion = updates.readyVersion
                phase = 1
                updates.check(manual: true)
                guard await waitUntil(3000, { updates.busy && checkCount == 2 }) else {
                    record("timeout-enter-recheck")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                let menu = app.statusMenu
                menu.menuNeedsUpdate(menu.menu)
                let check = NSMenuItem(title: "检查并更新…", action: #selector(Delegate.checkUpdate), keyEquivalent: "")
                guard !updates.canRequestRestart, !app.validateMenuItem(check),
                      menu.menu.item(withTitle: updates.status)?.isEnabled == false,
                      !menu.menu.items.contains(where: { $0.title.contains("并重启") && $0.isEnabled }) else {
                    record("unexpected-busy-update-menu")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                record("recheck-menu-busy")
                updates.cancel()
                guard await waitUntil(8000, { !updates.busy }) else {
                    record("timeout-recheck-cancel-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                menu.menuNeedsUpdate(menu.menu)
                guard updates.status.contains("已取消"), updates.canRequestRestart, app.validateMenuItem(check),
                      menu.menu.item(withTitle:"更新至 \(firstVersion) 并重启…")?.isEnabled == true,
                      updates.stagedDirectoryForTest == firstDir, updates.readyVersion == firstVersion else {
                    record("lost-staged-on-cancel")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                record("preserved-on-cancel")
                updates.installNow()
                let handed = await waitUntil(15000) { updates.handingOff }
                if !handed {
                    record("install-no-handoff")
                    ApplicationUpdater.terminateAfterTurn()
                }

            case "corrupted-staged":
                // 已就绪包在磁盘上被篡改破坏 -> installNow 必须拒绝安装并清理损坏包
                guard await waitUntil(20000, { !updates.busy && updates.hasReadyUpdate }),
                      let dir = updates.stagedDirectoryForTest else {
                    record("timeout-initial-" + updates.status)
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                guard let payload=updates.stagedPayloadForTest else { exit(51) }
                let tamperTarget = payload.appendingPathComponent("Contents/Info.plist")
                let damaged=Data("corrupted".utf8)
                guard FileManager.default.fileExists(atPath:tamperTarget.path),
                      (try? damaged.write(to:tamperTarget,options:.atomic)) != nil,
                      (try? Data(contentsOf:tamperTarget))==damaged else { exit(52) }
                record("damaged-payload")
                updates.installNow()
                guard await waitUntil(10000, { !updates.busy && !updates.hasReadyUpdate && !updates.handingOff }) else {
                    record("installed-corrupted-stage")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                guard !FileManager.default.fileExists(atPath: dir.path) else {
                    record("corrupted-stage-left-behind")
                    ApplicationUpdater.terminateAfterTurn()
                    return
                }
                record("stopped-corrupted")
                ApplicationUpdater.terminateAfterTurn()

            default:
                record("unknown-mode-" + mode)
                ApplicationUpdater.terminateAfterTurn()
            }
        }
    }
}
