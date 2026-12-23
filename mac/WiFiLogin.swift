import AppKit
import SwiftUI

struct WiFiPause {
    enum Phase { case releasing, waiting, starting }
    let problem: WiFiProblem
    let tunnel: Bool
    let systemProxy: Bool
    let vpn: Bool
    var phase = Phase.releasing
    var restore = true
    var status: String {
        switch phase {
        case .releasing: return "正在断开"
        case .waiting: return "网络已暂停"
        case .starting: return "正在启动"
        }
    }
    var resumeTitle: String {
        if tunnel && systemProxy { return "恢复 TUN 和系统代理" }
        if tunnel { return "恢复 TUN" }
        if systemProxy { return "恢复系统代理" }
        return "返回 Lanvia"
    }
    var title: String {
        switch problem {
        case .portal: return "Wi-Fi 可能需要登录"
        case .offline: return "Wi-Fi 暂时无法联网"
        case .manual: return "已暂停网络接管"
        }
    }
}

struct WiFiPauseView: View {
    @EnvironmentObject var core: Core
    let pause: WiFiPause
    var body: some View {
        VStack(spacing: 12) {
            if pause.phase == .waiting {
                Image(systemName: "wifi.exclamationmark").font(.largeTitle).foregroundStyle(.secondary)
                Text(pause.title).font(.headline)
                Text("Lanvia 已断开，其他应用可能直接联网。请先在系统弹窗或浏览器中完成 Wi-Fi 登录。")
                    .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                if pause.vpn {
                    Text("企业 VPN 需重新连接。").foregroundStyle(.secondary)
                }
                Button("打开 Wi-Fi 登录页") { core.openWiFiLogin() }
                    .buttonStyle(.borderedProminent)
                Button(pause.resumeTitle) { core.resumeAfterWiFi(restore: true) }
                    .buttonStyle(.bordered)
                if pause.tunnel || pause.systemProxy {
                    Button("保持断开，返回 Lanvia") { core.resumeAfterWiFi(restore: false) }
                        .buttonStyle(.link)
                }
            } else {
                ProgressView(pause.status + "…")
            }
        }.frame(maxWidth: 380).padding()
    }
}

@MainActor extension Core {
    var hasWiFiTraffic: Bool {
        tun || isBusy || (systemProxy && !hasServiceProxyRecovery) || (!proxy.isEmpty && !needsProxyRecovery)
    }
    var interruptedSystemProxy: Bool {
        issueKind == .proxyInterrupted && state.string("sysProxyFailure") == "proxy_interrupted"
    }
    var canPauseForWiFi: Bool {
        canToggleNetwork && !shuttingDown && !state.bool("sysProxyChanging") && !certificateInstalling
    }

    func pauseForWiFi(_ problem: WiFiProblem, hadTunnel: Bool = false) {
        guard canPauseForWiFi else { return }
        wifiPause = WiFiPause(problem: problem, tunnel: tun || hadTunnel,
                              systemProxy: systemProxy || interruptedSystemProxy,
                              vpn: isBusy)
        clearMessages()
        updated?()
        // Disconnect also cancels an in-flight authentication/OTP challenge.
        // The core processes these commands in FIFO order. No password is replayed.
        send("disconnect")
        if tun { send("tun", ["on": false]) }
        if state.bool("sysProxy") || hasServiceProxyRecovery {
            setSystemProxy(false)
        } else if proxyGuard == nil && !proxy.isEmpty && !needsProxyRecovery {
            send("proxy", ["on": false])
        }
        // A stand-alone guard owns its journal until its final pipe event.
        releaseProxy { [weak self] in
            guard let self, self.wifiPause?.phase == .releasing else { return }
            // snapshot emits a state frame *before* the response, unlike a
            // normal command acknowledgement. Verify release before exiting.
            self.send("snapshot") { [weak self] result in
                guard let self, self.wifiPause?.phase == .releasing else { return }
                guard result["error"] == nil, !self.networkActive, !self.isBusy,
                      !self.needsProxyRecovery, self.proxy.isEmpty, self.proxyGuard == nil,
                      !self.proxyChanging, !self.state.bool("sysProxyChanging"), !self.tunChanging,
                      self.staleProxyPort == 0 else {
                    self.wifiPause = nil
                    if self.needsProxyRecovery {
                        self.setIssue(self.proxyRecoveryMessage, kind: self.serviceResidualPort > 0 ? .staleProxy : .proxyRecovery)
                    } else if self.staleProxyPort > 0 {
                        self.setIssue(self.staleProxyMessage, kind: .staleProxy)
                    } else if self.issue.isEmpty {
                        self.issue = "尚未完全断开网络连接，请检查系统代理和 TUN 后重试。"
                    }
                    self.updated?()
                    return
                }
                self.stop { [weak self] in
                    guard let self, self.wifiPause?.phase == .releasing else { return }
                    self.wifiPause?.phase = .waiting
                    self.updated?()
                    if problem == .manual { self.openWiFiLogin() }
                }
            }
        }
    }

    func openWiFiLogin() {
        guard wifiPause?.phase == .waiting else { return }
        #if !LANVIA_QA && !LANVIA_UPDATE_TEST
        // Only a user action opens the default browser. Never open a URL
        // returned by the network, or collect portal credentials in Lanvia.
        let page = URL(string: "http://captive.apple.com/hotspot-detect.html")!
        if !NSWorkspace.shared.open(page) {
            issue = "无法打开默认浏览器，请重新选择 Wi-Fi，在系统弹窗中登录。"
        }
        #endif
    }

    func resumeAfterWiFi(restore: Bool) {
        guard wifiPause?.phase == .waiting else { return }
        clearMessages()
        wifiPause?.restore = restore
        wifiPause?.phase = .starting
        relaunchAfterWiFi()
    }

    func restoreAfterWiFi() {
        guard let plan = wifiPause, plan.phase == .starting else { return }
        wifiPause = nil
        guard plan.restore, !recovery, !needsProxyRecovery, staleProxyPort == 0 else { return }
        if plan.tunnel {
            toggleTunnel(true) { [weak self] success in
                guard let self, success, plan.systemProxy else { return }
                self.send("snapshot") { [weak self] result in
                    guard let self, result["error"] == nil, self.tun, self.canToggleNetwork else { return }
                    self.setSystemProxy(true)
                }
            }
        } else if plan.systemProxy {
            setSystemProxy(true)
        }
    }
}
