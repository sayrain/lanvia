import AppKit
import SwiftUI

@MainActor
final class Authentication: NSObject, NSWindowDelegate {
    private let core: Core
    private var panel: NSPanel?
    private var form:AuthenticationForm?
    private var challenge = 0
    private var ending = false
    private var loginPending = false
    var isPresenting:Bool {panel != nil || loginPending || challenge != 0}
    private var cancelledChallenge = 0
    private var lastFrame:NSRect?
    private var naturalSize=NSSize.zero
    private var tick: Timer?
    private var saved: (account: String, password: Data, profile: Fields, newUsername: String?)?
    private(set) var promptCount = 0
    #if LANVIA_QA
    var qaPanel: NSPanel? {panel}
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

    func start(_ profile:Fields,action:String="connect") {
        guard !profile.isEmpty,core.ready else {return}
        if panel != nil {raise();return}
        guard !loginPending,core.phase != .connecting,core.phase != .otp else {return}
        do {
            let username=profile.string("username")
            let account=Vault.account(profile,username:username)
            let password=try Vault.get(account).flatMap{String(data:$0,encoding:.utf8)} ?? ""
            let isWireGuard = profile.string("type") == "wireguard"
            let forceDialog = action == "manual"
            let rpcAction = forceDialog ? "connect" : action
            let lastCredentialFailure = core.phase == .error && ["password", "invalid", "unsupported"].contains(core.vpn.string("failure"))
            // 已保存凭据且上次非凭据错误时直接静默一键直连，免去重复弹窗；
            // 若上次账号密码失败或用户主动选择「输入凭据连接」，则弹出凭证窗供修改。
            if !forceDialog && rpcAction == "connect" && !lastCredentialFailure && !profile.bool("automatic") && !password.isEmpty && (isWireGuard || !username.isEmpty) {
                loginPending = true
                core.issue = ""
                core.send(rpcAction,["id":profile.id,"profile":profile,"name":username,"password":password,"seed":""]) { [weak self] result in
                    if result["error"] != nil { self?.loginPending = false }
                }
                return
            }
            let fields=AuthenticationForm(profile,action:rpcAction,password:password)
            fields.accept={ [weak self] in self?.submitCredentials() }
            present(fields)
        } catch {core.issue=Message.text("keychain")}
    }
    private func submitCredentials() {
        guard let form,!form.isToken,!loginPending else {return}
        let profile=form.profile
        guard core.profiles.contains(where:{($0 as NSDictionary).isEqual(to:profile)}) else {
            closePanel()
            core.issue=Message.text("stale")
            return
        }
        let username=form.user.stringValue.clean
        let changedUser = form.accountLogin && username != profile.string("username")
        var updatedProfile = profile
        if changedUser { updatedProfile["username"] = username }
        let token=Vault.account(updatedProfile,username:username)
        let remember=form.remember && form.canRemember
        if !remember && username==profile.string("username") {
            do {try Vault.remove(token)}
            catch {form.message=Message.text("keychain");return}
        }
        let password=form.secret.stringValue
        let seed=form.seed.stringValue
        saved=remember ? (token,Data(password.utf8),updatedProfile,changedUser ? username : nil):nil
        lastFrame=panel?.frame
        form.pending()
        loginPending=true
        core.issue=""
        core.send(form.action,["id":profile.id,"profile":profile,"name":username,"password":password,"seed":seed]) { [weak self] result in
            if result["error"] != nil {self?.saved=nil;self?.loginPending=false;self?.closePanel()}
        }
    }
    func suspend() {
        if challenge != 0 {cancelledChallenge=challenge}
        saved=nil
        loginPending=false
        closePanel()
    }
    func update() {
        if !core.ready {suspend();return}
        let submitting=loginPending
        if loginPending && (core.phase == .connected || core.vpn.bool("verified")) {
            if let saved {
                do {
                    try Vault.save(saved.password,account:saved.account)
                    if let newUser = saved.newUsername, !newUser.isEmpty, !core.isBusy {
                        core.send("saveProfile", ["profile": saved.profile])
                    }
                }
                catch {core.issue=Message.text("keychain")}
            }
            saved=nil
            loginPending=false
        }
        if core.phase == .off || core.phase == .error {
            saved=nil
            loginPending=false
        }
        guard core.phase == .otp else {
            // Keep the independent challenge panel during verification. A
            // retry from this same session reuses its frame and field editor.
            if (challenge != 0 || submitting) && core.phase != .connecting {closePanel()}
            return
        }
        let id=core.vpn.number("challenge")
        guard id != 0,id != cancelledChallenge else {return}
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
        let fields=AuthenticationForm(core.activeProfile,action:"code",delivered:core.awaitingMessage)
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
        fields.cancel={ [weak self] in self?.cancelAuth() }
        let view=NSHostingView(rootView:AuthenticationView(form:fields).scaledInterface(core.zoom))
        let size=view.fittingSize
        naturalSize=NSSize(width:FormMetrics.width,height:(size.height/core.zoom.factor).rounded())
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
        if form.initial.isEnabled {panel.makeFirstResponder(form.initial)}
        // An explicit sign-in can start from the status item with no Dock presence.
        if !NSApp.isActive {NSApp.activate(ignoringOtherApps:true)}
    }
    func didActivate() {
        guard let panel,panel.isVisible,let form,form.isToken,form.secret.isEnabled else {return}
        if !panel.isKeyWindow {panel.makeKey()}
        if form.secret.currentEditor()==nil {panel.makeFirstResponder(form.secret)}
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
        guard let form,form.isToken,!form.waiting,challenge != 0 else {return}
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
        guard let form, form.isToken, form.delivered, !form.waiting, !form.resending, form.resendCooldown == 0, challenge != 0 else { return }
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
        if challenge != 0 || loginPending {cancelledChallenge=challenge;core.send("disconnect")}
        saved=nil
        loginPending=false
        closePanel()
    }
    func windowShouldClose(_ sender:NSWindow)->Bool {
        if !ending {cancelAuth();return false}
        return true
    }
}
