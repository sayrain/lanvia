import AppKit

extension NativeChecks {
    // Exercise the signed core, form and native menu without a status item,
    // a visible window, a system service or a persistent configuration.
    static func checkVerification(_ c:Core) async throws {
        let data=FileHandle.standardInput.readDataToEndOfFile()
        guard let input=try JSONSerialization.jsonObject(with:data) as? Fields,
              let url=URL(string:input.string("gateway")),url.scheme=="https",url.host=="127.0.0.1",url.port != nil,
              NSApp.activationPolicy() == .prohibited else {throw Failure.check("loopback QA only")}
        let delivered=input.bool("delivered")
        let kind=delivered ? "message":"token"
        let profile:Fields=["name":"本地测试网关","type":"easyconnect","gateway":input.string("gateway"),
                            "username":input.string("username"),"ca":input.string("ca")]
        _=try await reply(c,"saveProfile",["profile":profile])
        try await wait("temporary gateway"){c.current.string("gateway")==input.string("gateway")}
        let auth=Authentication(core:c), nav=Navigation()
        let status=StatusMenu(core:c,navigation:nav)
        c.updated={ [weak auth] in auth?.update() }
        defer {c.updated=nil;auth.suspend();Vault.qaResetFaults()}
        if input.bool("noChallenge") {
            try await checkNoChallengeVerification(c, auth: auth, input: input)
            return
        }
        func begin(_ action:String) async throws {
            auth.start(c.current,action:action)
            guard let size=auth.qaPanel?.frame.size else {throw Failure.check("missing credential form")}
            auth.qaCredentials(input.string("username"),input.string("password"))
            try await wait("gateway challenge"){c.phase == .otp && auth.qaField?.isEnabled==true}
            guard let field=auth.qaField,let panel=auth.qaPanel else {throw Failure.check("missing secure code field")}
            let title=delivered ? "验证码":"动态口令"
            try check(c.vpn.string("codeKind")==kind && c.phaseLabel=="等待"+title,"incorrect code instructions")
            try check(!panel.isVisible && panel.frame.size==size && field.stringValue.isEmpty &&
                      field.font?.pointSize==12 && field.placeholderAttributedString?.string.contains(delivered ? "收到":"当前")==true,
                      "challenge layout, placeholder or isolation")
            status.menuNeedsUpdate(status.menu)
            try check(status.menu.item(withTitle:"输入"+title+"…") != nil,"missing matching status menu command")
        }
        try await begin("test")
        try check(c.vpn.number("challenge") == 1, "expected initial challenge serial 1")
        guard let codeForm = auth.qaForm else { throw Failure.check("missing challenge form") }
        let online = c.state
        var paused = online
        paused["tun"] = "utun9"
        paused["tunChanging"] = true
        paused["tunRefreshing"] = true
        codeForm.secret.stringValue = "123456"
        codeForm.validate()
        try check(codeForm.canSubmit, "fixture code must be accepted before waiting")
        c.qaReceive(paused)
        try check(!codeForm.canSubmit && codeForm.secret.isEnabled && codeForm.cancel != nil,
                  "network wait must disable submission but preserve input and cancel")
        codeForm.submit()
        if delivered { codeForm.resend?() }
        try check(!codeForm.waiting && !codeForm.resending && codeForm.secret.stringValue == "123456",
                  "waiting challenge submitted, resent or lost input")
        c.qaReceive(online)
        try check(auth.qaForm === codeForm && codeForm.canSubmit && codeForm.secret.stringValue == "123456",
                  "network recovery replaced the challenge")
        auth.cancelAuth()
        try await wait("cancelled verification"){c.phase == .off && auth.qaPanel==nil}

        // 回归验证 P2-03（一）：
        // 1. 同一内核实例中，迟到/重复的已取消 challenge=1 事件必须继续被忽略，不得重弹窗口；
        var lateCancelled = c.state
        lateCancelled["event"] = "state"
        var lateVPN = lateCancelled.object("vpn")
        lateVPN["phase"] = "otp"
        lateVPN["profile"] = c.current.id
        lateVPN["codeKind"] = kind
        lateVPN["challenge"] = 1
        lateCancelled["vpn"] = lateVPN
        c.qaReceive(lateCancelled)
        try check(auth.qaPanel == nil, "P2-03: late cancelled challenge on same core instance must remain ignored")
        var resetOff = c.state
        resetOff["event"] = "state"
        resetOff["vpn"] = ["phase": "off"]
        c.qaReceive(resetOff)

        // 2. Wi-Fi 暂停导致旧内核退出，恢复后启动全新内核实例（新内核首次 challenge 编号同样为 1）：
        //    不得继续沿用旧内核的已取消记录，验证码窗口与输入框必须真实可用！
        let prevCoreInstance = c.coreInstanceID
        c.pauseForWiFi(.portal)
        try await wait("Wi-Fi pause exited core for P2-03") { c.wifiPause?.phase == .waiting && !c.ready }
        c.resumeAfterWiFi(restore: true)
        try await wait("Wi-Fi resume relaunched new core for P2-03") {
            c.ready && c.wifiPause == nil && c.coreInstanceID != prevCoreInstance
        }
        _ = try await reply(c, "saveProfile", ["profile": profile])
        try await wait("profile restored on new core") { c.current.string("gateway") == input.string("gateway") }
        try await begin("test")
        try check(c.vpn.number("challenge") == 1 && auth.qaPanel != nil && auth.qaForm?.isToken == true && auth.qaField?.isEnabled == true,
                  "P2-03: new core challenge=1 must present an active verification field")
        auth.cancelAuth()
        try await wait("cancelled verification on new core"){c.phase == .off && auth.qaPanel==nil}

        // 回归验证 P1-03（两种验证码流程均覆盖）：
        // 1. 预置账号 A 凭据后打开手动登录窗；先取消勾选记住密码，再将用户名改为 B，
        //    密码框中自动预填的旧密码必须立即清空，绝不沿用旧账号密码！
        // 2. 用户手动输入新密码后再次微调用户名，绝不误清空手输的新密码；
        // 3. 取消登录或失败时，绝不误删账号 A 原有合法凭据！
        let accountA = Vault.account(c.current, username: input.string("username"))
        try Vault.save(Data("saved-secret-A".utf8), account: accountA)
        auth.start(c.current, action: "manual")
        guard let manualForm = auth.qaForm else { throw Failure.check("missing manual credential form") }
        try check(manualForm.secret.stringValue == "saved-secret-A" && manualForm.remember,
                  "manual dialog did not prefill saved secret")
        // 关键复现步骤：先取消勾选记住密码，再修改用户名 A -> B
        manualForm.remember = false
        manualForm.user.stringValue = "other-user-b"
        manualForm.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: manualForm.user))
        try check(manualForm.secret.stringValue.isEmpty,
                  "P1-03 regression: changing username after unchecking remember kept old password")
        // 手动输入 B 的新密码后再微调用户名，不得误清空手输密码
        manualForm.secret.stringValue = "typed-secret-B"
        manualForm.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: manualForm.secret))
        manualForm.user.stringValue = "other-user-b2"
        manualForm.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: manualForm.user))
        try check(manualForm.secret.stringValue == "typed-secret-B",
                  "manually typed password must not be cleared when refining username")
        // 取消勾选记住密码但取消本次登录：原有合法凭据 A 必须保留，不被提前误删
        auth.cancelAuth()
        try check((try Vault.get(accountA)) == Data("saved-secret-A".utf8),
                  "cancelling login must not delete existing valid credential")
        // 恢复原账号并测试取消勾选记住密码但输错密码（提交后取消）也不误删原合法凭据
        auth.start(c.current, action: "manual")
        guard let forgetCancelForm = auth.qaForm else { throw Failure.check("missing second manual form") }
        forgetCancelForm.remember = false
        forgetCancelForm.secret.stringValue = input.string("password")
        forgetCancelForm.submit()
        try await wait("otp before cancel"){c.phase == .otp}
        auth.cancelAuth()
        try await wait("off after cancel"){c.phase == .off}
        try check((try Vault.get(accountA)) == Data("saved-secret-A".utf8),
                  "unchecking remember and cancelling at OTP must not delete existing valid credential")
        try Vault.removeAll(profileID: c.current.id)

        // 回归验证 TEST-06（P2-01 + P2-02 + P2-04，动态口令与短信验证码双流程全覆盖）：
        let extraOTPs = input.strings("extraOtps")
        try check(extraOTPs.count >= 5, "missing extra OTP fixture values")
        let gatewayUser = input.string("username")
        let gatewayPass = input.string("password")
        let savedUserA = "saved-user-a"
        func setProfileUsername(_ user: String) async throws {
            var p = c.current
            p["username"] = user
            _ = try await reply(c, "saveProfile", ["profile": p])
            try await wait("profile username updated to \(user)") { c.current.string("username") == user }
        }
        // 辅助函数：通过真实原生 AuthenticationForm 完成测试登录。
        func runTestLogin(user: String, pass: String, remember: Bool, otp: String) async throws {
            let savedBefore = c.current.string("username").clean
            auth.start(c.current, action: "test")
            guard let f = auth.qaForm else { throw Failure.check("missing test credential form") }
            f.remember = remember
            f.user.stringValue = user
            f.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: f.user))
            f.secret.stringValue = pass
            f.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: f.secret))
            f.submit()
            try await wait("test login otp challenge") { c.phase == .otp && auth.qaField?.isEnabled == true }
            // P2-03（二）：验证码窗口必须展示当次实际提交的账号，且在验证完成前不得提前覆盖保存的旧账号。
            guard let tokenForm = auth.qaForm, tokenForm.isToken else {
                throw Failure.check("P2-03: expected active token verification form")
            }
            try check(tokenForm.tokenContextLabel.contains(user),
                      "P2-03: verification panel must display submitted username \(user), got \(tokenForm.tokenContextLabel)")
            if !savedBefore.isEmpty && savedBefore != user {
                try check(!tokenForm.tokenContextLabel.contains(savedBefore) && c.current.string("username") == savedBefore,
                          "P2-03: verification panel leaked old saved username \(savedBefore) or mutated profile early")
            }
            auth.qaSubmit(otp)
            try await wait("test login verified") { c.phase == .off && c.vpnAnyVerified && auth.qaPanel == nil }
        }

        // 场景 1（P2-02）：配置原账号为 A 并存有效凭据，用临时账号 B（不勾选记住）测试登录通过：
        // - 必须明确区分：vpnAnyVerified==true，但 vpnVerified==false，vpnTemporaryVerifiedUser==B；
        // - 配置仍为 A，A 的旧凭据完好保留，且未写入 B 的凭据。
        try await setProfileUsername(savedUserA)
        let savedAccountA = Vault.account(c.current, username: savedUserA)
        let savedAccountB = Vault.account(c.current, username: gatewayUser)
        try Vault.save(Data("saved-secret-A".utf8), account: savedAccountA)
        try await runTestLogin(user: gatewayUser, pass: gatewayPass, remember: false, otp: extraOTPs[0])
        try check(c.vpnAnyVerified && !c.vpnVerified && c.vpnTemporaryVerifiedUser == gatewayUser,
                  "P2-02 regression: temporary user B test verification must not mark saved user A verified")
        try check(c.current.string("username") == savedUserA &&
                  (try Vault.get(savedAccountA)) == Data("saved-secret-A".utf8) &&
                  (try Vault.get(savedAccountB)) == nil,
                  "temporary test login must preserve saved user A and its credential")

        // 场景 2（P2-01 配置保存失败）：永久换号 A -> B 并勾选记住，但配置落盘被拒（qaDenyStorage=true）：
        // - 用户名未落盘时严禁写入不匹配的新账号密码，且原有 A 凭据完整保留！
        c.qaDenyStorage = true
        c.issue = ""
        try await runTestLogin(user: gatewayUser, pass: gatewayPass, remember: true, otp: extraOTPs[1])
        try await wait("persist failure surfaced") { !c.issue.isEmpty }
        c.qaDenyStorage = false
        try check(c.current.string("username") == savedUserA &&
                  (try Vault.get(savedAccountA)) == Data("saved-secret-A".utf8) &&
                  (try Vault.get(savedAccountB)) == nil,
                  "P2-01 regression: failed username save must not write mismatched password or drop A credential")

        // 场景 3（P2-01 换号凭据落盘失败 + P2-04 合法保存用户名保留 verified）：
        // - 永久换号 A -> B 并勾选记住，用户名落盘成功但注入 Vault.qaFailNextWrite=true；
        // - 原子替换失败不得破坏原有效凭据 A，同时提示明确错误；
        // - 且当前登录用户名 B 已保存后，vpnVerified 应保持 true（不因 saveProfile 被 ResetIdle 清空）。
        c.issue = ""
        Vault.qaFailNextWrite = true
        try await runTestLogin(user: gatewayUser, pass: gatewayPass, remember: true, otp: extraOTPs[2])
        try await wait("username switched and vault error surfaced") {
            c.current.string("username") == gatewayUser && c.issue.contains("原凭据未破坏")
        }
        try check((try Vault.get(savedAccountA)) == Data("saved-secret-A".utf8) &&
                  (try Vault.get(savedAccountB)) == nil,
                  "P2-01 regression: Vault write failure on user switch must not delete existing valid credential A")
        try check(c.vpnVerified && c.vpnTemporaryVerifiedUser.isEmpty,
                  "P2-04 regression: saving authenticated username must preserve verified state")

        // 场景 4（P2-01 同账号保存新密码失败）：同账号 B 已有旧有效密码，注入 Vault.qaFailNextWrite=true，
        // - 写入失败不得先删后写导致旧密码丢失！
        try Vault.save(Data("old-secret-B".utf8), account: savedAccountB)
        c.issue = ""
        Vault.qaFailNextWrite = true
        try await runTestLogin(user: gatewayUser, pass: gatewayPass, remember: true, otp: extraOTPs[3])
        try await wait("same-account vault error surfaced") { c.issue.contains("保留原有已存密码") }
        try check((try Vault.get(savedAccountB)) == Data("old-secret-B".utf8),
                  "P2-01 regression: Vault write failure on same account must keep previous valid password")

        // 场景 5（P2-01 原子替换成功）：恢复正常存储，再次勾选记住完成测试登录：
        // - 新密码写入成功，历史账号 A 凭据被原子清理无残留，vpnVerified==true。
        c.issue = ""
        Vault.qaResetFaults()
        try await runTestLogin(user: gatewayUser, pass: gatewayPass, remember: true, otp: extraOTPs[4])
        try await wait("atomic replace persisted") { (try? Vault.get(savedAccountB)) == Data(gatewayPass.utf8) }
        try check((try Vault.get(savedAccountA)) == nil && c.vpnVerified && c.vpnTemporaryVerifiedUser.isEmpty,
                  "atomic Vault.replace must clean previous account A credential and preserve verified state")

        // 场景 6（FIX-03）：新密码已成功写入但旧钥匙串清理失败 -> 绝不能误报写入失败或要求重输！
        try check(extraOTPs.count >= 6, "missing 6th extra OTP fixture value")
        try Vault.save(Data("previous-secret-B".utf8), account: savedAccountB)
        c.issue = ""
        Vault.qaFailNextLegacyCleanup = true
        try await runTestLogin(user: gatewayUser, pass: gatewayPass, remember: true, otp: extraOTPs[5])
        try await wait("legacy cleanup failure surfaced accurately") { !c.issue.isEmpty }
        try check((try Vault.get(savedAccountB)) == Data(gatewayPass.utf8),
                  "FIX-03 regression: new password must be persisted when legacy keychain cleanup fails")
        try check(c.issue.contains("已保存") && c.issue.contains("旧版钥匙串") && !c.issue.contains("写入本机加密存储失败") && !c.issue.contains("保留原有已存密码"),
                  "FIX-03 regression: misleading write-failure message when only legacy cleanup failed: \(c.issue)")
        try Vault.removeAll(profileID: c.current.id)

        try await begin("connect")
        guard let panel=auth.qaPanel else {throw Failure.check("missing verification panel")}
        let challenge=c.vpn.number("challenge")
        let count=auth.promptCount
        auth.update()
        try check(auth.promptCount==count,"duplicated verification prompt")
        try await paired(panel,"verification-"+kind)
        auth.qaSubmit("000000")
        try await wait("code retry"){c.phase == .otp && c.vpn.number("challenge") != challenge && auth.qaField?.isEnabled==true}
        try check(auth.qaPanel === panel && auth.qaField?.stringValue=="" && c.lastError.contains(delivered ? "验证码":"动态口令"),
                  "retry used wrong method, retained a secret or created a second panel")
        try await paired(panel,"verification-retry-"+kind)
        auth.qaSubmit("000000")
        try await wait("reject reused code"){c.vpn.string("failure")=="reused" && auth.qaField?.isEnabled==true}
        try check(auth.qaField?.stringValue=="" && c.issue.isEmpty && c.lastError.contains(delivered ? "验证码":"口令"),
                  "reused code error must stay in this challenge")
        auth.qaSubmit(input.string("otp"))
        try await wait("mock tunnel"){c.phase == .connected && auth.qaPanel==nil}
        let logs: [Fields]
        if delivered {
            logs = try await reply(c,"logs").rows("data")
            // The loopback gateway independently counts the logout and would
            // reject any automatic authentication after the child relaunch.
            c.pauseForWiFi(.portal)
            try await wait("Wi-Fi pause with live VPN") { c.wifiPause?.phase == .waiting }
            try check(c.wifiPause?.vpn == true && !c.ready && !c.isBusy, "VPN still connected during Wi-Fi login")
            c.resumeAfterWiFi(restore: true)
            try await wait("Wi-Fi resume without reauthentication") { c.ready && c.wifiPause == nil }
        } else {
            _=try await reply(c,"disconnect")
            logs = try await reply(c,"logs").rows("data")
        }
        try await wait("mock disconnect"){c.phase == .off && auth.qaPanel == nil}
        let exported=LogItem.sanitized(logs)
        try check(exported.contains(delivered ? "等待验证码":"等待动态口令"),"log missed challenge")
        for value in [input.string("password"),input.string("otp"),"000000",input.string("gateway")] {
            try check(!exported.contains(value),"sensitive authentication fields in log")
        }
        let issue:Fields=["failure":"unsupported","authIssue":["stage":"password","service":"auth/radius","number":"8"]]
        let hint=Message.vpnFailure(issue)
        try check(hint.contains("提交账号密码后") && hint.contains("RADIUS") && hint.contains("类型 8"),"missing safe verification detail")
        let unsafe:Fields=["failure":"unsupported","authIssue":["stage":"private","service":"auth/private","number":"123456"]]
        let safe=Message.vpnFailure(unsafe)
        try check(!safe.contains("private") && !safe.contains("123456"),"unsafe unknown service")
        print("Native verification ·",kind,"· cancel, retry, same panel, menu, log privacy, tunnel and logout")
    }

    // FIX-01 & TEST-01 & FIX-03 完整回归验证：
    // 通过真实签名内核、真实 Authentication 控制器、真实 AuthenticationForm 与隔离回环网关验证无验证码完整认证流程，
    // 并同时验证 QA 认证链路与生产 Vault.FileStore 加密落盘的凭据写入/旧钥匙串清理分离逻辑（含 WireGuard 私钥）。
    private static func checkNoChallengeVerification(_ c: Core, auth: Authentication, input: Fields) async throws {
        let gatewayUser = input.string("username")
        let gatewayPass = input.string("password")

        func setProfileUsername(_ user: String) async throws {
            var p = c.current
            p["username"] = user
            _ = try await reply(c, "saveProfile", ["profile": p])
            try await wait("profile username updated to \(user)") { c.current.string("username") == user }
        }

        // 1. 无验证码普通连接成功：认证窗口必须自动关闭，无滞留等待态。
        auth.start(c.current, action: "connect")
        guard let connectForm = auth.qaForm else { throw Failure.check("missing no-challenge connect form") }
        connectForm.remember = false
        auth.qaCredentials(gatewayUser, gatewayPass)
        try await wait("no-challenge connect succeeded and panel closed") {
            c.phase == .connected && auth.qaPanel == nil && auth.qaForm == nil && !auth.isPresenting
        }
        try check(c.issue.isEmpty, "unexpected issue after no-challenge connect: \(c.issue)")
        _ = try await reply(c, "disconnect")
        try await wait("disconnected after no-challenge connect") { c.phase == .off }

        // 1.5 回归验证 A06：无验证码快速认证（屏蔽全部 .connecting 中间帧，直接到达本轮 .connected 终态）仍能正常完成、保存凭据并关闭窗口。
        let fastAccount = Vault.account(c.current, username: gatewayUser)
        try Vault.removeAll(profileID: c.current.id)
        auth.start(c.current, action: "connect")
        guard let fastForm = auth.qaForm else { throw Failure.check("missing A06 fast connect form") }
        fastForm.remember = true
        c.qaDroppedConnectingCount = 0
        c.qaDropConnectingStates = true
        defer { c.qaDropConnectingStates = false }
        auth.qaCredentials(gatewayUser, gatewayPass)
        try await wait("A06 fast no-challenge connect succeeded without connecting frame") {
            c.phase == .connected && auth.qaPanel == nil && !auth.isPresenting &&
            c.qaDroppedConnectingCount >= 1 && (try? Vault.get(fastAccount)) == Data(gatewayPass.utf8)
        }
        c.qaDropConnectingStates = false
        _ = try await reply(c, "disconnect")
        try await wait("disconnected after A06 fast connect") { c.phase == .off }
        try Vault.removeAll(profileID: c.current.id)

        // 2. 无验证码测试登录成功：正确关闭窗口并显示真实验证结果。
        auth.start(c.current, action: "test")
        guard let testForm = auth.qaForm else { throw Failure.check("missing no-challenge test form") }
        testForm.remember = false
        auth.qaCredentials(gatewayUser, gatewayPass)
        try await wait("no-challenge test verified and panel closed") {
            c.phase == .off && c.vpnAnyVerified && c.vpnVerified && auth.qaPanel == nil && !auth.isPresenting
        }

        // 3. 登录请求发出后收到旧的空闲/已验证状态帧：绝不能提前结束本轮认证或提前关闭窗口！
        // 此时 c.phase == .off && c.vpnAnyVerified == true（上一步留下的旧已验证空闲态）。
        let raceAccount = Vault.account(c.current, username: gatewayUser)
        try Vault.removeAll(profileID: c.current.id)
        auth.start(c.current, action: "connect")
        guard let raceForm = auth.qaForm, let racePanel = auth.qaPanel else {
            throw Failure.check("missing stale-idle race form")
        }
        raceForm.remember = true
        auth.qaCredentials(gatewayUser, gatewayPass)
        // 在内核尚未完成受理前，模拟旧的 .off + vpnAnyVerified 状态回调到达：
        try check(c.phase == .off && c.vpnAnyVerified, "expected stale verified idle state before core reply")
        auth.update()
        try check(auth.qaPanel === racePanel && auth.qaForm?.waiting == true && (try Vault.get(raceAccount)) == nil,
                  "stale idle/verified state prematurely ended new login attempt or saved credentials")
        try await wait("delayed no-challenge connect finished and saved credential") {
            c.phase == .connected && auth.qaPanel == nil && (try? Vault.get(raceAccount)) == Data(gatewayPass.utf8)
        }
        _ = try await reply(c, "disconnect")
        try await wait("off after stale-idle race connect") { c.phase == .off }

        // 4. 保留静默一键直连行为：已保存密码且上次无凭据错误时，直接静默连上不弹窗。
        auth.start(c.current, action: "connect")
        try check(auth.qaPanel == nil && auth.isPresenting, "saved credential should trigger silent connect without panel")
        try await wait("silent no-challenge connect succeeded") { c.phase == .connected && !auth.isPresenting }

        // 4.5 回归验证 FIX-01（A01–A05 & A08 取消）：已连接状态重新认证时，队列中存在旧连接 .connected 状态帧（经 localDNS 触发）：
        let reconnectAccount = Vault.account(c.current, username: gatewayUser)
        func ensureConnectedForReconnect(_ savedSecret: String) async throws {
            if c.phase != .connected {
                if c.phase != .off {
                    _ = try await reply(c, "disconnect")
                    try await wait("off before reconnect prep") { c.phase == .off }
                }
                auth.start(c.current, action: "manual")
                guard let prepForm = auth.qaForm else { throw Failure.check("missing prep connect form") }
                prepForm.remember = false
                auth.qaCredentials(gatewayUser, gatewayPass)
                try await wait("connected for reconnect prep") { c.phase == .connected && auth.qaPanel == nil }
            }
            try Vault.removeAll(profileID: c.current.id)
            try Vault.save(Data(savedSecret.utf8), account: reconnectAccount)
        }

        // A01 + A03：已连接重新认证，remember=true，夹带旧 .connected 状态帧并提交错误密码 ->
        // 绝不得将错误密码写入凭据库，原密码完整保留，表单留在当前窗口并恢复可编辑，可直接重输正确密码连上！
        try await ensureConnectedForReconnect(gatewayPass)
        auth.start(c.current, action: "reconnect")
        guard let reconSavePanel = auth.qaPanel, let reconSaveForm = auth.qaForm else {
            throw Failure.check("missing A01 reconnect form")
        }
        reconSaveForm.remember = true
        c.send("localDNS", ["localDNS": Fields()])
        auth.qaCredentials(gatewayUser, "wrong-reconnect-save")
        try await wait("A01 reconnect failed with password error") {
            c.phase == .error && c.vpn.string("failure") == "password"
        }
        try check((try Vault.get(reconnectAccount)) == Data(gatewayPass.utf8),
                  "A01 regression: stale .connected state wrote rejected password or damaged saved credential")
        try check(auth.qaPanel === reconSavePanel && !reconSaveForm.waiting &&
                  reconSaveForm.user.isEnabled && reconSaveForm.secret.isEnabled && reconSaveForm.secret.stringValue.isEmpty,
                  "A01/A03 regression: reconnect bad password must keep panel open and editable")
        // A03：直接在保留表单重输正确密码并成功连上。
        auth.qaCredentials(gatewayUser, gatewayPass)
        try await wait("A03 retry after A01 connected") {
            c.phase == .connected && auth.qaPanel == nil && !auth.isPresenting
        }
        try check((try Vault.get(reconnectAccount)) == Data(gatewayPass.utf8),
                  "A03 regression: retry connect with remember=true must preserve valid credential")

        // A02 + A03：已连接重新认证，remember=false，夹带旧 .connected 状态帧并提交错误密码 ->
        // 绝不得提前删除原有合法凭据，表单留在当前窗口并恢复可编辑，可直接重输正确密码连上！
        try await ensureConnectedForReconnect(gatewayPass)
        auth.start(c.current, action: "reconnect")
        guard let reconForgetPanel = auth.qaPanel, let reconForgetForm = auth.qaForm else {
            throw Failure.check("missing A02 reconnect form")
        }
        reconForgetForm.remember = false
        c.send("localDNS", ["localDNS": Fields()])
        auth.qaCredentials(gatewayUser, "wrong-reconnect-forget")
        try await wait("A02 reconnect failed with password error") {
            c.phase == .error && c.vpn.string("failure") == "password"
        }
        try check((try Vault.get(reconnectAccount)) == Data(gatewayPass.utf8),
                  "A02 regression: stale .connected state deleted existing valid credential on failed reconnect")
        try check(auth.qaPanel === reconForgetPanel && !reconForgetForm.waiting &&
                  reconForgetForm.user.isEnabled && reconForgetForm.secret.isEnabled && reconForgetForm.secret.stringValue.isEmpty,
                  "A02/A03 regression: reconnect bad password with remember=false must keep panel editable")
        // A03：在保留表单直接重输正确密码（勾选记住）并成功连上。
        reconForgetForm.remember = true
        auth.qaCredentials(gatewayUser, gatewayPass)
        try await wait("A03 retry after A02 connected") {
            c.phase == .connected && auth.qaPanel == nil && !auth.isPresenting
        }

        // A04：已连接重新认证成功，remember=true（夹带旧 .connected 帧）-> 正确保存本轮新凭据。
        try await ensureConnectedForReconnect("old-secret-before-reconnect")
        auth.start(c.current, action: "reconnect")
        guard let reconOkSaveForm = auth.qaForm else { throw Failure.check("missing A04 reconnect form") }
        reconOkSaveForm.remember = true
        c.send("localDNS", ["localDNS": Fields()])
        auth.qaCredentials(gatewayUser, gatewayPass)
        try await wait("A04 reconnect succeeded and saved new credential") {
            c.phase == .connected && auth.qaPanel == nil && !auth.isPresenting &&
            (try? Vault.get(reconnectAccount)) == Data(gatewayPass.utf8)
        }

        // A05：已连接重新认证成功，remember=false（夹带旧 .connected 帧）-> 按产品语义正确清理原凭据。
        try await ensureConnectedForReconnect(gatewayPass)
        auth.start(c.current, action: "reconnect")
        guard let reconOkForgetForm = auth.qaForm else { throw Failure.check("missing A05 reconnect form") }
        reconOkForgetForm.remember = false
        c.send("localDNS", ["localDNS": Fields()])
        auth.qaCredentials(gatewayUser, gatewayPass)
        try await wait("A05 reconnect succeeded and forgot old credential") {
            c.phase == .connected && auth.qaPanel == nil && !auth.isPresenting &&
            (try? Vault.get(reconnectAccount)) == nil
        }

        // A08：提交重新认证后立刻取消认证（过期受理回调不得误存/误删凭据或阻塞后续认证）。
        try await ensureConnectedForReconnect(gatewayPass)
        auth.start(c.current, action: "reconnect")
        guard let cancelForm = auth.qaForm else { throw Failure.check("missing A08 cancel reconnect form") }
        cancelForm.remember = false
        c.send("localDNS", ["localDNS": Fields()])
        auth.qaCredentials(gatewayUser, gatewayPass)
        auth.cancelAuth()
        try await wait("A08 cancelled reconnect returned off") {
            c.phase == .off && auth.qaPanel == nil && !auth.isPresenting
        }
        try check((try Vault.get(reconnectAccount)) == Data(gatewayPass.utf8),
                  "A08 regression: cancelled reconnect must not delete saved credential")

        // 4.6 回归验证 T03（M06 & M07）：确定性验证 reconnect 受理回执到达后、首条新 state 帧到达前的刷新窗口。
        // 非短路分别运行 remember=true 与 remember=false 两条用例，确保两者均被独立验证且不会互相遮挡失败断言。
        var windowFailures: [String] = []
        for remember in [true, false] {
            let tag = remember ? "T03(remember=true)" : "T03(remember=false)"
            let rejectedPass = remember ? "wrong-window-save" : "wrong-window-forget"
            try await ensureConnectedForReconnect(gatewayPass)
            auth.start(c.current, action: "reconnect")
            guard let winPanel = auth.qaPanel, let winForm = auth.qaForm else {
                throw Failure.check("missing \(tag) reconnect form")
            }
            winForm.remember = remember
            var windowHit = false
            var sawOldConnected = false
            var prematureClosed = false
            var credAtWindow: Data?
            c.qaAfterResponse = { frame in
                guard frame.string("op") == "reconnect", frame["error"] == nil, !windowHit else { return }
                windowHit = true
                sawOldConnected = (c.phase == .connected)
                // 在 reconnect 受理回执刚把 loginStage 推进到 .active(afterRevision:)、但首条新 state 帧尚未到达前，
                // 确定性触发真实 UI/控制器更新回调（c.updated?() -> auth.update()）。
                c.updated?()
                prematureClosed = (auth.qaPanel == nil || !auth.isPresenting)
                credAtWindow = try? Vault.get(reconnectAccount)
            }
            auth.qaCredentials(gatewayUser, rejectedPass)
            try await wait("\(tag) rejected by gateway") {
                windowHit && c.phase == .error && c.vpn.string("failure") == "password"
            }
            c.qaAfterResponse = nil

            let finalCred = try? Vault.get(reconnectAccount)
            if !windowHit || !sawOldConnected {
                windowFailures.append("\(tag): deterministic response-to-state window did not observe stale .connected phase")
            }
            if prematureClosed {
                windowFailures.append("\(tag): premature panel close in response-to-state window before first fresh state")
            }
            if credAtWindow != Data(gatewayPass.utf8) || finalCred != Data(gatewayPass.utf8) {
                if remember {
                    windowFailures.append("T03/M06(remember=true): stale .connected in response-to-state window overwrote valid password with rejected secret")
                } else {
                    windowFailures.append("T03/M07(remember=false): stale .connected in response-to-state window prematurely deleted existing valid password")
                }
            }
            let formEditable = (auth.qaPanel === winPanel && !winForm.waiting &&
                                winForm.user.isEnabled && winForm.secret.isEnabled && winForm.secret.stringValue.isEmpty)
            if !formEditable {
                windowFailures.append("\(tag): auth form not preserved editable after rejected reconnect")
            } else {
                // 原窗口仍保持可编辑：直接重输正确密码并完成连接。
                auth.qaCredentials(gatewayUser, gatewayPass)
                try await wait("\(tag) retry with valid password connected") {
                    c.phase == .connected && auth.qaPanel == nil && !auth.isPresenting
                }
                let afterRetryCred = try? Vault.get(reconnectAccount)
                let expectedAfterRetry: Data? = remember ? Data(gatewayPass.utf8) : nil
                if afterRetryCred != expectedAfterRetry {
                    windowFailures.append("\(tag): retry connect credential mismatch after valid reconnect")
                }
            }
        }
        if !windowFailures.isEmpty {
            throw Failure.check(windowFailures.joined(separator: " | "))
        }
        if c.phase != .off {
            _ = try await reply(c, "disconnect")
            try await wait("off after T03 window checks") { c.phase == .off }
        }
        try Vault.removeAll(profileID: c.current.id)

        // 5. 输入错误密码后直接留在可编辑表单重试并成功（无需手动关闭失效窗口）：
        auth.start(c.current, action: "connect")
        guard let badPassPanel = auth.qaPanel, let badPassForm = auth.qaForm else {
            throw Failure.check("missing bad-password credential form")
        }
        badPassForm.remember = false
        auth.qaCredentials(gatewayUser, "wrong-password-xyz")
        try await wait("wrong password rejected and form restored for editing") {
            c.phase == .error && c.vpn.string("failure") == "password" &&
            !badPassForm.waiting && badPassForm.user.isEnabled && badPassForm.secret.isEnabled
        }
        try check(auth.qaPanel === badPassPanel && badPassForm.secret.stringValue.isEmpty && !badPassForm.message.isEmpty,
                  "wrong password must keep editable panel with cleared secret and inline message")
        // 再次调用登录入口，必须返回可编辑窗口而不是禁用死窗。
        auth.start(c.current, action: "connect")
        try check(auth.qaPanel === badPassPanel && auth.qaForm?.waiting == false && auth.qaForm?.secret.isEnabled == true,
                  "re-entering start() after wrong password must keep form editable")
        // 在同一窗口重新输入正确密码并提交成功。
        auth.qaCredentials(gatewayUser, gatewayPass)
        try await wait("retry with correct password succeeded") {
            c.phase == .connected && auth.qaPanel == nil && !auth.isPresenting
        }
        _ = try await reply(c, "disconnect")
        try await wait("off after bad-password retry") { c.phase == .off }

        // 6. 尚未进入验证码阶段就被非凭据原因拒绝（unsupported）：窗口自动关闭，重新登录立即可用新表单。
        auth.start(c.current, action: "connect")
        guard let unsupForm = auth.qaForm else { throw Failure.check("missing unsupported rejection form") }
        unsupForm.remember = false
        auth.qaCredentials("unsupported-user", gatewayPass)
        try await wait("unsupported rejection closes panel") {
            c.phase == .error && c.vpn.string("failure") == "unsupported" && auth.qaPanel == nil && !auth.isPresenting
        }
        try check(c.lastError.contains("RADIUS"), "expected safe unsupported detail in lastError: \(c.lastError)")
        // 无需手动关闭任何旧窗口，再次点连接即可获得全新的可编辑凭据窗口并成功登录。
        auth.start(c.current, action: "connect")
        guard let freshForm = auth.qaForm else { throw Failure.check("missing fresh form after unsupported rejection") }
        try check(!freshForm.waiting && freshForm.user.isEnabled && freshForm.secret.isEnabled,
                  "fresh login form after rejection must be immediately editable")
        auth.qaCredentials(gatewayUser, gatewayPass)
        try await wait("connect after unsupported rejection succeeded") { c.phase == .connected && auth.qaPanel == nil }
        _ = try await reply(c, "disconnect")
        try await wait("off after unsupported recovery") { c.phase == .off }

        // 7. FIX-03 完整回归矩阵（无验证码路径：同账号、切换账号、用户名保存失败、清理失败、全部成功）：
        let savedUserA = "saved-user-a"
        let accountA = Vault.account(c.current, username: savedUserA)
        let accountB = Vault.account(c.current, username: gatewayUser)

        func runNoChallengeTest(user: String, pass: String, remember: Bool) async throws {
            auth.start(c.current, action: "test")
            guard let f = auth.qaForm else { throw Failure.check("missing no-challenge test form") }
            f.remember = remember
            f.user.stringValue = user
            f.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: f.user))
            f.secret.stringValue = pass
            f.controlTextDidChange(Notification(name: NSControl.textDidChangeNotification, object: f.secret))
            f.submit()
            try await wait("no-challenge test finished") { c.phase == .off && c.vpnAnyVerified && auth.qaPanel == nil }
        }

        // 7a. 用户名配置保存失败（切换账号 A -> B）：不写 B 密码，保留 A 原凭据。
        try await setProfileUsername(savedUserA)
        try Vault.removeAll(profileID: c.current.id)
        try Vault.save(Data("secret-A".utf8), account: accountA)
        c.qaDenyStorage = true
        c.issue = ""
        try await runNoChallengeTest(user: gatewayUser, pass: gatewayPass, remember: true)
        try await wait("username persist failure surfaced") { !c.issue.isEmpty }
        c.qaDenyStorage = false
        try check(c.current.string("username") == savedUserA &&
                  (try Vault.get(accountA)) == Data("secret-A".utf8) &&
                  (try Vault.get(accountB)) == nil,
                  "failed username save must preserve A and avoid writing B credential")

        // 7b. 切换账号 A -> B，新密码写入失败：保留 A 原凭据，提示写入失败且原凭据未破坏。
        c.issue = ""
        Vault.qaFailNextWrite = true
        try await runNoChallengeTest(user: gatewayUser, pass: gatewayPass, remember: true)
        try await wait("switched user write failure surfaced") {
            c.current.string("username") == gatewayUser && c.issue.contains("写入本机加密存储失败")
        }
        try check((try Vault.get(accountA)) == Data("secret-A".utf8) && (try Vault.get(accountB)) == nil,
                  "switched user write failure must keep original credential A intact")

        // 7c. 切换账号 A -> B，新密码写入成功但旧钥匙串清理失败：新密码已生效、旧 A 已被替换，提示准确！
        try await setProfileUsername(savedUserA)
        try Vault.removeAll(profileID: c.current.id)
        try Vault.save(Data("secret-A".utf8), account: accountA)
        c.issue = ""
        Vault.qaFailNextLegacyCleanup = true
        try await runNoChallengeTest(user: gatewayUser, pass: gatewayPass, remember: true)
        try await wait("switched user legacy cleanup failure surfaced") {
            c.current.string("username") == gatewayUser && !c.issue.isEmpty
        }
        try check((try Vault.get(accountB)) == Data(gatewayPass.utf8) && (try Vault.get(accountA)) == nil,
                  "switched user legacy cleanup failure must still keep newly saved password B")
        try check(c.issue.contains("新账号与新密码已保存") && c.issue.contains("旧版钥匙串") && !c.issue.contains("写入本机加密存储失败"),
                  "misleading switched-account cleanup failure message: \(c.issue)")

        // 7d. 同账号 B 新密码写入失败：保留旧密码 B，提示准确。
        try Vault.save(Data("old-secret-B".utf8), account: accountB)
        c.issue = ""
        Vault.qaFailNextWrite = true
        try await runNoChallengeTest(user: gatewayUser, pass: gatewayPass, remember: true)
        try await wait("same account write failure surfaced") { c.issue.contains("保留原有已存密码") }
        try check((try Vault.get(accountB)) == Data("old-secret-B".utf8),
                  "same-account write failure must keep old password B")

        // 7e. 同账号 B 新密码写入成功但旧钥匙串清理失败：新密码已写入，提示明确告知无需重输！
        c.issue = ""
        Vault.qaFailNextLegacyCleanup = true
        try await runNoChallengeTest(user: gatewayUser, pass: gatewayPass, remember: true)
        try await wait("same account legacy cleanup failure surfaced") { !c.issue.isEmpty }
        try check((try Vault.get(accountB)) == Data(gatewayPass.utf8),
                  "same-account legacy cleanup failure must persist new password B")
        try check(c.issue.contains("新密码已保存") && c.issue.contains("旧版钥匙串") && !c.issue.contains("写入本机加密存储失败") && !c.issue.contains("保留原有已存密码"),
                  "misleading same-account cleanup failure message: \(c.issue)")

        // 7f. 同账号 B 新密码写入与旧记录清理全部成功：新密码落盘且无错误提示。
        c.issue = ""
        Vault.qaResetFaults()
        try await runNoChallengeTest(user: gatewayUser, pass: gatewayPass, remember: true)
        try await wait("same account full replace succeeded") { (try? Vault.get(accountB)) == Data(gatewayPass.utf8) }
        try check(c.issue.isEmpty && (try Vault.get(accountA)) == nil,
                  "clean credential save must leave issue empty: \(c.issue)")

        // 8. WireGuard 私钥保存对应全场景（共用生产 Core.saveCredential 路径）：
        let wgProfile: Fields = [
            "id": "wg-qa-profile",
            "name": "测试 WG",
            "type": "wireguard",
            "gateway": "vpn.example.test:51820",
            "publicKey": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            "address": "10.20.0.2",
            "allowed": ["10.20.0.0/24"],
            "keepalive": 0
        ]
        let wgAccount = Vault.account(wgProfile, username: "")
        let oldWGKey = Data("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".utf8)
        let newWGKey = Data("BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=".utf8)
        try Vault.save(oldWGKey, account: wgAccount)

        // 8a. WireGuard 私钥写入失败 -> 保留旧私钥，提示私钥写入失败。
        c.issue = ""
        Vault.qaFailNextWrite = true
        let wgFailOutcome = c.saveCredential(profileID: "wg-qa-profile", account: wgAccount, data: newWGKey, context: .wireGuardPrivateKey)
        try check(wgFailOutcome == nil && (try Vault.get(wgAccount)) == oldWGKey && c.issue.contains("本机私钥写入失败"),
                  "WireGuard write failure must preserve old key and report write failure: \(c.issue)")

        // 8b. WireGuard 私钥写入成功但旧钥匙串清理失败 -> 新私钥已写入，提示已保存可正常使用且无需重输私钥！
        c.issue = ""
        Vault.qaFailNextLegacyCleanup = true
        let wgCleanupOutcome = c.saveCredential(profileID: "wg-qa-profile", account: wgAccount, data: newWGKey, context: .wireGuardPrivateKey)
        try check(wgCleanupOutcome == .savedLegacyCleanupFailed && (try Vault.get(wgAccount)) == newWGKey,
                  "WireGuard legacy cleanup failure must persist new private key")
        try check(c.issue.contains("本机私钥已保存") && c.issue.contains("旧版钥匙串") && !c.issue.contains("私钥写入失败"),
                  "WireGuard legacy cleanup failure showed wrong message: \(c.issue)")

        // 8c. WireGuard 私钥写入与清理全部成功 -> 新私钥落盘且无错误提示。
        c.issue = ""
        Vault.qaResetFaults()
        let wgOKOutcome = c.saveCredential(profileID: "wg-qa-profile", account: wgAccount, data: oldWGKey, context: .wireGuardPrivateKey)
        try check(wgOKOutcome == .saved && (try Vault.get(wgAccount)) == oldWGKey && c.issue.isEmpty,
                  "WireGuard full save must succeed without issue: \(c.issue)")
        try Vault.removeAll(profileID: "wg-qa-profile")
        try Vault.removeAll(profileID: c.current.id)

        // 9. 生产加密文件存储路径（Vault.FileStore）真实 AES-256-GCM 磁盘落盘测试（使用隔离临时目录，不碰真实用户目录或钥匙串）：
        try checkProductionVaultFileStore()

        print("Native verification · no-challenge · connect, test, bad-password retry, unsupported close, stale-idle guard, FIX-03 & FileStore passed")
    }

    private static func checkProductionVaultFileStore() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("lanvia-vault-store-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer {
            _ = chmod(dir.path, 0o700)
            try? fm.removeItem(at: dir)
        }
        var failLegacy = false
        var cleanedPrefixes: [String] = []
        let store = Vault.FileStore(
            directory: dir,
            removeLegacyPrefix: { prefix in
                cleanedPrefixes.append(prefix)
                if failLegacy { throw Vault.Issue.access }
            },
            removeLegacyAccount: { _ in
                if failLegacy { throw Vault.Issue.access }
            },
            legacyMasterKey: { nil },
            legacyMasterExists: { false }
        )

        let accOld = "vpn.p1.old"
        let accNew = "vpn.p1.new"
        // (a) 正常写入与清理全部成功，检查 0600 权限与密文（不得含明文）。
        let r1 = try store.replace(profileID: "p1", account: accOld, data: Data("initial-secret-v1".utf8))
        try check(r1 == .saved && (try store.getLocal(accOld)) == Data("initial-secret-v1".utf8),
                  "FileStore initial save failed")
        let rawBytes = try Data(contentsOf: store.credentialsFileURL)
        try check(!String(decoding: rawBytes, as: UTF8.self).contains("initial-secret-v1"),
                  "FileStore wrote plaintext credential")

        // (b) 目录只读导致原子写入失败：必须抛 Issue.access 且保留旧加密凭据完好无损！
        guard chmod(dir.path, 0o500) == 0 else { throw Failure.check("chmod 0500 failed") }
        var threwWriteErr = false
        do {
            _ = try store.replace(profileID: "p1", account: accNew, data: Data("should-fail-v2".utf8))
        } catch Vault.Issue.access {
            threwWriteErr = true
        }
        guard chmod(dir.path, 0o700) == 0 else { throw Failure.check("chmod 0700 restore failed") }
        try check(threwWriteErr && (try store.getLocal(accOld)) == Data("initial-secret-v1".utf8) && (try store.getLocal(accNew)) == nil,
                  "FileStore write failure must preserve previous encrypted credential")

        // (c) 新凭据原子写入成功但旧钥匙串清理失败：必须返回 .savedLegacyCleanupFailed，且磁盘已落盘新凭据、旧账号项已原子替换！
        failLegacy = true
        let r2 = try store.replace(profileID: "p1", account: accNew, data: Data("replaced-secret-v2".utf8))
        try check(r2 == .savedLegacyCleanupFailed &&
                  (try store.getLocal(accNew)) == Data("replaced-secret-v2".utf8) &&
                  (try store.getLocal(accOld)) == nil &&
                  cleanedPrefixes.last == "vpn.p1.",
                  "FileStore legacy cleanup failure must return .savedLegacyCleanupFailed after persisting new credential")
    }
}
