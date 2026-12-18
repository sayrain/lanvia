// Embedded ONLY in the disposable fixture; no credentials, IPC server,
// system settings or non-loopback networking are used.
import AppKit
import Darwin

@MainActor enum UpdateScenario {
    static let home=Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent()
    static let mode=(try? String(contentsOf:home.appendingPathComponent("mode"),encoding:.utf8)) ?? "missing"
    static func record(_ event:String){
        let name=event+"-"+String(getpid())
        try! Data(event.utf8).write(to:home.appendingPathComponent(name))
    }
    static func start(_ app:Delegate) {
        guard home.lastPathComponent.hasPrefix("update-test-") else {exit(40)}
        let updates=app.core.updates
        let marker=ProcessInfo.processInfo.environment["LANVIA_RELAUNCH"] ?? ""
        record("start-"+Brand.version)
        if mode=="rollback",UUID(uuidString:marker) != nil {record("failed-start");exit(71)}
        if mode=="disabled"{updates.setEnabled(false)}
        if mode=="defer",marker.isEmpty {app.navigation.edit(.company)}
        updates.fixture={ package in
            record(package==nil ? "checked":"downloaded")
            return try Data(contentsOf:home.appendingPathComponent(package?.asset ?? UpdateSource.manifest))
        }
        Task { @MainActor in
            for _ in 0..<450 {
                try? await Task.sleep(for:.milliseconds(100))
                if app.core.ready {
                    if !marker.isEmpty {
                        let reverted=marker.hasPrefix("rollback-")
                        let correct=updates.status.contains(reverted ? "已恢复":"已更新至")
                        if correct {
                            record(reverted ? "restored":"booted")
                            try? await Task.sleep(for:.seconds(1))
                            ApplicationUpdater.terminateAfterTurn()
                            return
                        }
                    } else if mode=="disabled" {
                        try? await Task.sleep(for:.milliseconds(600))
                        if !updates.busy && !updates.enabled {record("opted-out")}
                        ApplicationUpdater.terminateAfterTurn()
                        return
                    } else if mode=="defer",updates.status.contains("已就绪"),app.navigation.editor != nil {
                        guard !app.canInstallUpdate else {exit(44)}
                        record("deferred")
                        app.navigation.dismiss()
                    } else if mode=="cancel",updates.status.contains("即将更新") {
                        updates.setEnabled(false)
                    } else if mode=="cancel",!updates.busy,!updates.enabled {
                        record("cancelled")
                        ApplicationUpdater.terminateAfterTurn()
                        return
                    } else if !updates.busy && (updates.status.contains("已是最新") || updates.status.contains("失败") || updates.status.contains("无法") || updates.status.contains("停止")) {
                        record("stopped-"+updates.status)
                        ApplicationUpdater.terminateAfterTurn()
                        return
                    }
                }
            }
            record("timeout-"+updates.status)
            ApplicationUpdater.terminateAfterTurn()
        }
    }
}
