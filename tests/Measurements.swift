import Darwin
import Foundation
import AppKit

/// QA-only process accounting. Read the test app and its exact child, never
/// enumerate or inspect other applications.
struct Meter {
    let app: rusage_info_v6
    let child: rusage_info_v6
    let tick: UInt64

    static func nanos(_ ticks:UInt64) -> Double {
        var base = mach_timebase_info_data_t()
        mach_timebase_info(&base)
        return Double(ticks) * Double(base.numer) / Double(base.denom)
    }
    static func read(_ pid:pid_t) throws -> rusage_info_v6 {
        var raw = rusage_info_v6()
        let status = withUnsafeMutablePointer(to:&raw) { p in
            p.withMemoryRebound(to:rusage_info_t?.self,capacity:1) { proc_pid_rusage(pid,RUSAGE_INFO_V6,$0) }
        }
        guard status == 0 else { throw NativeChecks.Failure.check("resource accounting \(errno)") }
        return raw
    }
    @MainActor init(_ core:Core) throws {
        tick = mach_absolute_time()
        app = try Self.read(getpid())
        child = try Self.read(core.qaChild)
    }
    func start() throws {
        var actual = rusage()
        getrusage(RUSAGE_SELF,&actual)
        let micros = (actual.ru_utime.tv_sec+actual.ru_stime.tv_sec)*1_000_000 +
            Int(actual.ru_utime.tv_usec)+Int(actual.ru_stime.tv_usec)
        let measured = Self.nanos(app.ri_user_time+app.ri_system_time)/1_000
        guard abs(measured-Double(micros)) < max(25_000,measured*0.08) else {
            throw NativeChecks.Failure.check("CPU time units \(measured) vs \(micros)")
        }
        print(String(format:"Process start to first state %.1f ms",Self.nanos(tick-app.ri_proc_start_abstime)/1e6))
    }
    func report(_ name:String,since begin:Meter) {
        let duration = Self.nanos(tick-begin.tick)/1e9
        for (who,now,old) in [("app",app,begin.app),("core",child,begin.child)] {
            let cpu = Self.nanos((now.ri_user_time-old.ri_user_time)+(now.ri_system_time-old.ri_system_time))/1e9
            print(String(format:"%@ %@ %.2fs · CPU %.4f%% · phys %.2f MiB · max %.2f MiB · energy %.4f mJ · wake %llu/%llu · written %llu B",
                         name,who,duration,cpu*100/duration,Double(now.ri_phys_footprint)/1048576,
                         Double(now.ri_lifetime_max_phys_footprint)/1048576,Double(now.ri_energy_nj-old.ri_energy_nj)/1e6,
                         now.ri_interrupt_wkups-old.ri_interrupt_wkups,now.ri_pkg_idle_wkups-old.ri_pkg_idle_wkups,
                         now.ri_diskio_byteswritten-old.ri_diskio_byteswritten))
        }
    }
    @MainActor static func idle(_ d:Delegate) async throws {
        let core = d.core
        try await Task.sleep(nanoseconds:2_000_000_000)
        let hidden = try Meter(core)
        let old = core.traffic.number("at")
        try await Task.sleep(nanoseconds:60_000_000_000)
        try Meter(core).report("hidden",since:hidden)
        try NativeChecks.check(core.traffic.number("at")==old && !d.window.isVisible,"hidden chart polling")
        d.show()
        try await Task.sleep(nanoseconds:1_000_000_000)
        let shown = core.traffic.number("at")
        let visible = try Meter(core)
        try await Task.sleep(nanoseconds:15_000_000_000)
        try Meter(core).report("visible",since:visible)
        try NativeChecks.check(shown>old && core.traffic.number("at")==shown,"idle window refreshes outside watch")
        d.window.close()
    }
    @MainActor static func active(_ d:Delegate) async throws {
        let core=d.core
        core.send("proxy",["on":true])
        try await NativeChecks.wait("active proxy"){ core.proxy.hasPrefix("127.0.0.1:") }
        guard core.phase == .connected else { throw NativeChecks.Failure.check("not connected") }
        d.show()
        try await Task.sleep(nanoseconds:500_000_000)
        let started = try Meter(core)
        let parent = Bundle.main.bundleURL.deletingLastPathComponent()
        try Data(core.proxy.utf8).write(to:parent.appendingPathComponent("endpoint"),options:.atomic)
        try await Task.sleep(nanoseconds:10_000_000_000)
        try Meter(core).report("stream-before-screenshots",since:started)
        try NativeChecks.screenshot(d.window,"traffic")
        d.navigation.page = .connections
        try await NativeChecks.wait("monitor receives active VPN flow"){
            core.traffic.rows("connections").contains{$0.string("host")=="perf.corp.test" && $0.string("exit")=="VPN" && $0.number("down")>0}
        }
        try await NativeChecks.settle()
        try NativeChecks.screenshot(d.window,"active-flow")
        d.navigation.page = .stats
        try await NativeChecks.wait("grouped VPN statistics"){
            core.traffic.object("totals").object("exit:VPN").bytes>0
        }
        try await NativeChecks.settle()
        try NativeChecks.screenshot(d.window,"active-stats")
        d.navigation.page = .overview
        try await Task.sleep(nanoseconds:11_000_000_000)
        try Meter(core).report("active",since:started)
        let total=core.traffic.object("total")
        try NativeChecks.check(total.number("up")==20*1024*1024 && total.number("down")==20*1024*1024,
                               "measured bytes \(total.number("up"))/\(total.number("down"))")
        d.window.close()
        core.send("proxy",["on":false])
        try await NativeChecks.wait("active proxy stop"){core.proxy.isEmpty}
    }
}
