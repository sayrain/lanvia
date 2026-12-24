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
        let isOffline = pause.problem == .offline
        VStack(spacing: 14) {
            if pause.phase == .waiting {
                IconBadge(
                    symbol: isOffline ? "wifi.slash" : AppSymbol.wifi,
                    color: Ink.amber,
                    size: 46,
                    iconSize: 20,
                    cornerRadius: 13,
                    active: true
                )
                VStack(spacing: 5) {
                    Text(pause.title).font(TypeScale.dialog.font).foregroundStyle(Ink.primary)
                    Text(isOffline
                         ? "已暂停网络接管以免影响排查。请检查 Wi-Fi 连接或在网络恢复后点击重试。"
                         : "已暂停网络接管。请先在系统弹窗或浏览器中完成 Wi-Fi 认证，完成后再恢复接管。")
                        .font(TypeScale.note.font)
                        .foregroundStyle(Ink.soft)
                        .multilineTextAlignment(.center)
                        .lineSpacing(2)
                        .fixedSize(horizontal: false, vertical: true)
                    if pause.vpn {
                        Text("恢复后企业 VPN 需重新连接。")
                            .font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                    }
                }
                VStack(spacing: 8) {
                    if isOffline {
                        Button { core.resumeAfterWiFi(restore: true) } label: {
                            Text(pause.resumeTitle).frame(maxWidth: .infinity)
                        }
                        .buttonStyle(PrimaryButtonStyle())
                        HStack(spacing: 8) {
                            Button { core.openWiFiLogin() } label: {
                                Text("打开 Wi-Fi 登录页").frame(maxWidth: .infinity)
                            }
                            if pause.tunnel || pause.systemProxy {
                                Button { core.resumeAfterWiFi(restore: false) } label: {
                                    Text("保持断开返回").frame(maxWidth: .infinity)
                                }
                            }
                        }
                    } else {
                        Button { core.openWiFiLogin() } label: {
                            Text("打开 Wi-Fi 登录页").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(PrimaryButtonStyle())
                        HStack(spacing: 8) {
                            Button { core.resumeAfterWiFi(restore: true) } label: {
                                Text(pause.resumeTitle).frame(maxWidth: .infinity)
                            }
                            if pause.tunnel || pause.systemProxy {
                                Button { core.resumeAfterWiFi(restore: false) } label: {
                                    Text("保持断开返回").frame(maxWidth: .infinity)
                                }
                            }
                        }
                    }
                }
                .padding(.top, 2)
            } else {
                ProgressView(pause.status + "…")
                    .padding(.vertical, 24)
            }
        }
        .frame(maxWidth: 372)
        .cardSurface(fill: Ink.page, border: Ink.stroke, cornerRadius: 14, padding: 22, elevated: true)
        .padding()
    }
}

@MainActor extension Core {
    var automaticWiFiPauseEnabled: Bool {
        !tun && !tunChanging && !preferences.bool("disableWiFiCheck")
    }
    var hasWiFiTraffic: Bool {
        isBusy || (systemProxy && !hasServiceProxyRecovery) || (!proxy.isEmpty && !needsProxyRecovery)
    }
    var interruptedSystemProxy: Bool {
        issueKind == .proxyInterrupted && state.string("sysProxyFailure") == "proxy_interrupted"
    }
    var canPauseForWiFi: Bool {
        canToggleTunnel && !state.bool("sysProxyChanging") && !certificateInstalling && !needsProxyRecovery && staleProxyPort == 0
    }

    func pauseForWiFi(_ problem: WiFiProblem) {
        guard canPauseForWiFi, problem == .manual || automaticWiFiPauseEnabled else { return }
        wifiPause = WiFiPause(problem: problem, tunnel: tun,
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
