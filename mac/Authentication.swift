import AppKit
import SwiftUI

@MainActor
final class Authentication: NSObject, NSWindowDelegate {
    private enum LoginStage: Equatable {
        case idle
        case submitting
        case active(afterRevision: Int)
    }
    private enum CredentialAction {
        case save(account: String, password: Data, profile: Fields, newUsername: String?)
        case forget(profileID: String)
    }
    private let core: Core
    private var panel: NSPanel?
    private var form:AuthenticationForm?
    private var challenge = 0
    private var ending = false
    private var loginStage: LoginStage = .idle
    private var attemptID = 0
    var isPresenting:Bool {panel != nil || loginStage != .idle || challenge != 0}
    private var cancelledChallenge = 0
    private var cancelledCoreInstance = 0
    private var submittedUsername = ""
    private var lastFrame:NSRect?
    private var naturalSize=NSSize.zero
    private var tick: Timer?
    private var credentialAction: CredentialAction?
    private(set) var promptCount = 0
    #if LANVIA_QA
    var qaPanel: NSPanel? {panel}
    var qaForm: AuthenticationForm? {form}
    var qaField:NSSecureTextField? {form?.secret}
    var qaEditor: Bool {qaField?.currentEditor() != nil}
    var qaFrame: NSRect {qaField?.frame ?? .zero}
    var qaFocused: Bool {panel?.isKeyWindow == true && qaEditor}
    func qaCredentials(_ name:String,_ password:String){
        guard let form,!form.isToken else {return}
        form.user.stringValue=name
        form.secret.stringValue=password
        _=form.secret.sendAction(form.secret.action,to:form.secret.target)
    }
    func qaSubmit(_ value:String) {
        guard let form,form.isToken else {return}
        let field=form.secret
        field.stringValue=value
        _=field.sendAction(field.action,to:field.target)
    }
    #endif
    init(core: Core) {self.core=core}

    private static func isRetryableCredentialFailure(_ code: String) -> Bool {
        code == "password" || code == "invalid"
    }

    private func clearAttempt(clearUsername: Bool = true) {
        loginStage = .idle
        credentialAction = nil
        if clearUsername { submittedUsername = "" }
    }

    private func applyCredentialAction(_ action: CredentialAction?) {
        guard let action else { return }
        switch action {
        case .save(let account, let password, let profile, let newUsername):
            if let newUser = newUsername, !newUser.isEmpty {
                // 先持久化新用户名，确认配置保存成功后再原子替换本机凭据库，杜绝先删后写失败丢凭据或用户名与密码分裂。
                core.persist(onFailure: { [weak core] _ in
                    core?.issue = Message.text("save")
                }) { [weak core] in
                    core?.send("saveProfile", ["profile": profile]) { [weak core] res in
                        guard res["error"] == nil else {
                            core?.issue = Message.text(res.string("error"))
                            return
                        }
                        core?.saveCredential(profileID: profile.id, account: account, data: password, context: .switchedAccountPassword)
                    }
                }
            } else {
                let context: Vault.CredentialSaveContext = profile.string("type") == "wireguard" ? .wireGuardPrivateKey : .sameAccountPassword
                core.saveCredential(profileID: profile.id, account: account, data: password, context: context)
            }
        case .forget(let profileID):
            do { try Vault.removeAll(profileID: profileID) }
            catch { core.issue = Message.text("keychain") }
        }
    }

    func start(_ profile:Fields,action:String="connect") {
        guard !profile.isEmpty,core.ready,core.wifiPause == nil,!core.tunChanging else {return}
        if panel != nil {raise();return}
        guard loginStage == .idle,core.phase != .connecting,core.phase != .otp else {return}
        do {
            let username=profile.string("username")
            let account=Vault.account(profile,username:username)
            let password=try Vault.get(account).flatMap{String(data:$0,encoding:.utf8)} ?? ""
            let isWireGuard = profile.string("type") == "wireguard"
            let forceDialog = action == "manual"
            let rpcAction = forceDialog ? "connect" : action
            let lastCredentialFailure = core.phase == .error && core.vpn.string("profile") == profile.id && ["password", "invalid", "unsupported"].contains(core.vpn.string("failure"))
            // 已保存凭据且上次非凭据错误时直接静默一键直连，免去重复弹窗；
            // 若上次账号密码失败或用户主动选择「输入凭据连接」，则弹出凭证窗供修改。
            if !forceDialog && rpcAction == "connect" && !lastCredentialFailure && !profile.bool("automatic") && !password.isEmpty && (isWireGuard || !username.isEmpty) {
                attemptID &+= 1
                let currentAttempt = attemptID
                loginStage = .submitting
                credentialAction = nil
                submittedUsername = username.clean
                core.issue = ""
                core.send(rpcAction,["id":profile.id,"profile":profile,"name":username,"password":password,"seed":""]) { [weak self] result in
                    guard let self, self.attemptID == currentAttempt else { return }
                    if result["error"] != nil {
                        self.clearAttempt()
                    } else if self.loginStage == .submitting {
                        self.loginStage = .active(afterRevision: self.core.revision)
                    }
                }
                return
            }
            let fields=AuthenticationForm(profile,action:rpcAction,password:password)
            fields.accept={ [weak self] in self?.submitCredentials() }
            present(fields)
        } catch {core.issue=Message.text("keychain")}
    }
    private func submitCredentials() {
        guard let form,!form.isToken,loginStage == .idle else {return}
        let profile=form.profile
        guard core.profiles.contains(where:{($0 as NSDictionary).isEqual(to:profile)}) else {
            closePanel()
            core.issue=Message.text("stale")
            return
        }
        let username=form.user.stringValue.clean
        let changedUser = form.accountLogin && username != profile.string("username").clean
        var updatedProfile = profile
        if changedUser { updatedProfile["username"] = username }
        let token=Vault.account(updatedProfile,username:username)
        let remember=form.remember && form.canRemember
        let password=form.secret.stringValue
        let seed=form.seed.stringValue
        // 取消勾选「记住密码」且未更换账号时，仅在本次认证成功后再清除已保存凭据，
        // 避免输错密码、取消登录或验证码失败时误删原有合法凭据；
        // 取消勾选「记住密码」并更换账号视为临时登录，不改动或误删原账号配置与凭据。
        if remember {
            credentialAction = .save(account: token, password: Data(password.utf8), profile: updatedProfile, newUsername: changedUser ? username : nil)
        } else if !changedUser {
            credentialAction = .forget(profileID: profile.id)
        } else {
            credentialAction = nil
        }
        attemptID &+= 1
        let currentAttempt = attemptID
        submittedUsername = username
        lastFrame=panel?.frame
        form.pending()
        loginStage = .submitting
        core.issue=""
        core.send(form.action,["id":profile.id,"profile":profile,"name":username,"password":password,"seed":seed]) { [weak self] result in
            guard let self, self.attemptID == currentAttempt else { return }
            if result["error"] != nil {
                self.clearAttempt()
                self.closePanel()
            } else if self.loginStage == .submitting {
                self.loginStage = .active(afterRevision: self.core.revision)
            }
        }
    }
    func suspend() {
        if challenge != 0 {
            cancelledChallenge = challenge
            cancelledCoreInstance = core.coreInstanceID
        }
        attemptID &+= 1
        clearAttempt()
        closePanel()
    }
    private var networkWait: String {
        guard core.tunChanging else { return "" }
        return core.tunRefreshing ? core.tunnelProgress : "正在切换网络…"
    }
    func update() {
        if !core.ready {suspend();return}
        if let form, form.networkWait != networkWait { form.networkWait = networkWait }
        if loginStage == .submitting {
            // 等待当前登录请求经内核 FIFO 受理回执后再观察状态帧，
            // 防止重新认证或提交瞬间队列中的旧 .connected / 旧空闲状态帧误触发凭据保存、删除或关窗。
            return
        }
        if case .active(let afterRevision) = loginStage {
            // 受理回执到达后、内核紧跟发出的首条新 state 帧到达前，系统代理/TUN 等回调可能触发 update()，
            // 此时 core.revision 未递增且 core.state 仍为旧会话状态，必须跳过等待新 state 帧。
            if core.revision == afterRevision { return }
            if core.phase == .connected || core.vpnAnyVerified {
                let action = credentialAction
                clearAttempt()
                applyCredentialAction(action)
                closePanel()
                return
            }
            if core.phase == .error || core.phase == .off {
                clearAttempt()
                if core.phase == .error, challenge == 0, let form, !form.isToken,
                   Self.isRetryableCredentialFailure(core.vpn.string("failure")) {
                    // 账号或密码错误时留在当前登录窗就近提示，恢复全部输入框可编辑并聚焦密码框直接重试。
                    form.retry(core.lastError)
                    raise()
                } else {
                    closePanel()
                }
                return
            }
        } else if loginStage == .idle && (core.phase == .off || core.phase == .error) {
            credentialAction = nil
            submittedUsername = ""
        }
        guard core.phase == .otp else {
            // Keep the independent challenge panel during verification. A
            // retry from this same session reuses its frame and field editor.
            if challenge != 0 && core.phase != .connecting {closePanel()}
            return
        }
        let id=core.vpn.number("challenge")
        guard id != 0, !(id == cancelledChallenge && cancelledCoreInstance == core.coreInstanceID) else {return}
        if id==challenge && panel != nil {updateHint();return}
        promptCount+=1
        if let form,form.isToken,form.delivered==core.awaitingMessage,panel != nil {
            challenge=id
            form.retry(core.lastError)
            updateHint()
            raise()
            return
        }
        challenge=id
        let fields=AuthenticationForm(core.activeProfile,action:"code",delivered:core.awaitingMessage,displayUsername:submittedUsername)
        fields.message=core.lastError
        fields.deliveryNote=core.vpn.string("deliveryNote")
        fields.accept={ [weak self] in self?.submitCode() }
        fields.resend={ [weak self] in self?.resendCode() }
        present(fields)
        updateHint()
        tick?.invalidate()
        tick=Timer.scheduledTimer(withTimeInterval:1,repeats:true) { [weak self] _ in
            Task { @MainActor in self?.onTick() }
        }
    }
    private func onTick() {
        if let form, form.resendCooldown > 0 { form.resendCooldown -= 1 }
        updateHint()
    }
    private func updateHint() {
        guard let form,form.isToken,!form.waiting else {return}
        let seconds=max(0,Int(ceil(Double(core.vpn.number("deadline"))/1000-Date().timeIntervalSince1970)))
        if form.remaining != seconds {form.remaining=seconds}
        let note=core.vpn.string("deliveryNote")
        if form.deliveryNote != note {form.deliveryNote=note}
    }
    private func present(_ fields:AuthenticationForm) {
        form=fields
        fields.networkWait = networkWait
        fields.cancel={ [weak self] in self?.cancelAuth() }
        let view=NSHostingView(rootView:AuthenticationView(form:fields).scaledInterface(core.zoom))
        let size=view.fittingSize
        naturalSize=NSSize(width:AuthMetrics.width,height:(size.height/core.zoom.factor).rounded())
        view.sizingOptions=[]
        // Keep keyboard focus in the independent authentication window as
        // the server asks for another factor. Never reopen the main window.
        let window=panel ?? NSPanel(contentRect:NSRect(origin:.zero,size:size),styleMask:[.titled,.closable],backing:.buffered,defer:false)
        window.setContentSize(size)
        window.title=Brand.name
        window.titlebarSeparatorStyle = .none
        window.hidesOnDeactivate=false
        window.becomesKeyOnlyIfNeeded=false
        window.worksWhenModal=true
        window.isFloatingPanel=true
        window.level = .floating
        window.isReleasedWhenClosed=false
        window.collectionBehavior=[.moveToActiveSpace,.fullScreenAuxiliary]
        window.contentView=view
        window.delegate=self
        if fields.isToken,let previous=lastFrame,NSScreen.screens.contains(where:{$0.visibleFrame.contains(previous)}) {
            window.setFrameTopLeftPoint(NSPoint(x:previous.minX,y:previous.maxY))
        } else {window.center()}
        panel=window
        view.layoutSubtreeIfNeeded()
        window.initialFirstResponder=fields.initial
        raise()
    }
    func rescale() {
        guard let panel,let screen=panel.screen ?? NSScreen.main else {return}
        let area=screen.visibleFrame
        let old=panel.frame
        let scale=core.zoom.factor
        let content=NSRect(origin:.zero,size:NSSize(width:ceil(naturalSize.width*scale),height:ceil(naturalSize.height*scale)))
        var frame=panel.frameRect(forContentRect:content)
        frame.origin=NSPoint(x:min(area.maxX-frame.width,max(area.minX,(old.midX-frame.width/2).rounded())),
                             y:min(area.maxY-frame.height,max(area.minY,(old.midY-frame.height/2).rounded())))
        panel.setFrame(frame,display:true)
        lastFrame=panel.frame
    }
    func raise() {
        guard let panel,let form else {return}
        #if LANVIA_QA
        // The offline fixture lays out the real panel without activating the app.
        if NSApp.activationPolicy() == .prohibited {return}
        #endif
        panel.makeKeyAndOrderFront(nil)
        if form.initial.isEnabled {
            panel.makeFirstResponder(form.initial)
            form.syncSecretPresentation()
        }
        // An explicit sign-in can start from the status item with no Dock presence.
        if !NSApp.isActive {NSApp.activate(ignoringOtherApps:true)}
    }
    func didActivate() {
        guard let panel,panel.isVisible,let form,form.isToken,form.secret.isEnabled else {return}
        if !panel.isKeyWindow {panel.makeKey()}
        if form.secret.currentEditor()==nil {
            panel.makeFirstResponder(form.secret)
            form.syncSecretPresentation()
        }
    }
    private func closePanel() {
        ending=true
        tick?.invalidate()
        tick=nil
        form?.clearSecrets()
        form?.accept=nil
        form?.cancel=nil
        form?.resend=nil
        panel?.close()
        panel=nil
        form=nil
        challenge=0
        ending=false
    }
    private func submitCode() {
        guard let form,form.isToken,!form.waiting,!form.resending,challenge != 0 else {return}
        let id=challenge
        let input=form.secret.stringValue
        let delivered=form.delivered
        form.pending()
        core.send("code",["challenge":id,"code":input]) { [weak self] result in
            guard let self,challenge==id,result["error"] != nil else {return}
            let error=result.string("error")
            self.form?.retry(Message.codeInput(error,delivered:delivered))
            updateHint()
            raise()
        }
    }
    private func resendCode() {
        guard let form, form.isToken, form.delivered, form.canResend, challenge != 0 else { return }
        let id = challenge
        form.resending = true
        form.message = ""
        form.resendNote = ""
        core.send("resendCode", ["challenge": id]) { [weak self] result in
            guard let self, self.challenge == id, let form = self.form else { return }
            form.resending = false
            if let error = result["error"] as? String {
                form.message = Message.text(error)
                if error == "resend_limited" { form.resendCooldown = 30 }
            } else {
                form.deliveryNote = ""
                form.resendNote = "已向网关请求重新发送验证码，请查收最新消息。"
                form.resendCooldown = 60
                self.updateHint()
            }
        }
    }
    @objc func cancelAuth() {
        if challenge != 0 || loginStage != .idle {
            cancelledChallenge = challenge
            cancelledCoreInstance = core.coreInstanceID
            core.send("disconnect")
        }
        attemptID &+= 1
        clearAttempt()
        closePanel()
    }
    func windowShouldClose(_ sender:NSWindow)->Bool {
        if !ending {cancelAuth();return false}
        return true
    }
}
