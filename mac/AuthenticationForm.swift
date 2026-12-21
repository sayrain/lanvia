import AppKit
import SwiftUI

/// The editor is native, including paste, obscured input, the field editor
/// and input method handling. No credential is published as SwiftUI state.
@MainActor
final class AuthenticationForm:NSObject, ObservableObject, NSTextFieldDelegate {
    let profile:Fields
    let action:String
    var isToken:Bool { action=="code" }
    let delivered:Bool
    var codeLabel:String {delivered ? "验证码":"动态口令"}
    var accountLogin:Bool {profile.string("type")=="easyconnect"}
    var automatic:Bool {profile.bool("automatic")}
    let user=NSTextField()
    let secret=NSSecureTextField()
    let seed=NSSecureTextField()
    @Published var remember=false
    @Published private(set) var canRemember=false
    @Published private(set) var canSubmit=false
    @Published private(set) var waiting=false
    @Published var message=""
    @Published var remaining=0
    @Published var deliveryNote=""
    @Published var resending=false
    @Published var resendCooldown=0
    @Published var resendNote=""
    var accept:(()->Void)?
    var cancel:(()->Void)?
    var resend:(()->Void)?

    init(_ profile:Fields,action:String,password:String="",delivered:Bool=false) {
        self.profile=profile
        self.action=action
        self.delivered=delivered && action=="code"
        super.init()
        user.stringValue=profile.string("username")
        secret.stringValue=password
        remember = !password.isEmpty
        setup(user,"账号","请输入账号")
        setup(secret,isToken ? codeLabel:accountLogin ? "密码":"本机私钥",
              isToken ? (self.delivered ? "请输入收到的验证码":"请输入当前口令"):accountLogin ? "请输入密码":"仅用于本机隧道")
        setup(seed,"TOTP 密钥","仅用于本次自动验证")
        validate()
    }
    private func setup(_ field:NSTextField,_ label:String,_ placeholder:String) {
        field.controlSize = .regular
        field.font=TypeScale.code.native
        field.bezelStyle = .roundedBezel
        field.isBezeled=true
        field.usesSingleLineMode=true
        field.focusRingType = .default
        field.alignment = .left
        field.placeholderAttributedString=NSAttributedString(string:placeholder,attributes:[
            .font:TypeScale.code.native,.foregroundColor:NSColor.placeholderTextColor])
        field.setAccessibilityLabel(label)
        field.setContentCompressionResistancePriority(.defaultLow,for:.horizontal)
        field.setContentHuggingPriority(.defaultLow,for:.horizontal)
        field.delegate=self
        field.target=self
        field.action = #selector(enter)
        (field.cell as? NSTextFieldCell)?.sendsActionOnEndEditing=false
    }
    var initial:NSTextField { !isToken && accountLogin && user.stringValue.isEmpty ? user:secret }
    func controlTextDidChange(_ obj:Notification) {
        if let view=obj.object as? NSTextField,view===user && user.stringValue != profile.string("username") {
            if remember && !profile.string("username").isEmpty { secret.stringValue="" }
        }
        if !message.isEmpty {message=""}
        validate()
    }
    func validate() {
        canRemember = !accountLogin || !user.stringValue.clean.isEmpty
        canSubmit = !waiting && !secret.stringValue.isEmpty &&
            (isToken ? !secret.stringValue.clean.isEmpty :
             (!accountLogin || !user.stringValue.clean.isEmpty) && (!automatic || !seed.stringValue.isEmpty))
    }
    @objc func enter(_ sender:NSTextField) {
        if sender===user && secret.stringValue.isEmpty {sender.window?.makeFirstResponder(secret);return}
        if sender===secret && !isToken && automatic && seed.stringValue.isEmpty {sender.window?.makeFirstResponder(seed);return}
        submit()
    }
    func control(_ control:NSControl,textView:NSTextView,doCommandBy selector:Selector)->Bool {
        if selector == #selector(NSResponder.cancelOperation(_:)) {cancel?();return true}
        return false
    }
    func submit() {
        validate()
        guard canSubmit else {return}
        accept?()
    }
    func pending() {
        waiting=true
        user.isEnabled=false
        seed.isEnabled=false
        canSubmit=false
        clearSecrets()
        secret.isEnabled=false
    }
    func retry(_ reason:String) {
        waiting=false
        secret.isEnabled=true
        clearSecrets()
        message=reason
        validate()
    }
    func clearSecrets() {
        for field in [secret,seed] {
            if let editor=field.currentEditor() {editor.string=""}
            field.stringValue=""
        }
    }
}

private struct CredentialField:NSViewRepresentable {
    let entry:NSTextField
    func makeNSView(context:Context)->NSTextField {entry}
    func updateNSView(_ view:NSTextField,context:Context) {}
    func sizeThatFits(_ proposal:ProposedViewSize,nsView:NSTextField,context:Context)->CGSize? {
        CGSize(width:proposal.width ?? 220,height:27)
    }
}

/// Both stages have the same geometry. Validation and the countdown occupy
/// reserved space. Submitting a wrong or already-used code never moves a field.
struct AuthenticationView:View {
    @ObservedObject var form:AuthenticationForm
    private var title:String {
        switch form.action {
        case "code":return "输入"+form.codeLabel
        case "test":return "测试登录"
        case "reconnect":return "重新认证"
        default:return "连接企业 VPN"
        }
    }
    private var submitTitle:String {form.isToken ? "验证":form.action=="test" ? "测试":"连接"}
    var body:some View {
        VStack(alignment:.leading,spacing:16) {
            HStack(spacing:12) {
                Image(systemName:form.isToken ? "key":"lock.shield").font(.system(size:24,weight:.medium))
                    .foregroundStyle(.blue).frame(width:36)
                VStack(alignment:.leading,spacing:4){
                    HStack(alignment:.firstTextBaseline,spacing:10) {
                        Text(title).font(TypeScale.dialog.font).fixedSize().accessibilityAddTraits(.isHeader)
                        Text(form.profile.label).font(TypeScale.note.font).foregroundStyle(Ink.soft)
                            .lineLimit(1).truncationMode(.middle).help(form.profile.label)
                    }
                    Text(verbatim:form.profile.string("gateway")).font(TypeScale.note.font)
                        .lineSpacing(2).foregroundStyle(Ink.soft).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
                }
            }
            VStack(alignment:.leading,spacing:11) {
                if form.isToken {
                    HStack(spacing:12) {
                        Text("验证方式").frame(width:72,alignment:.leading)
                        Text(form.delivered ? "一次性验证码":"手机令牌")
                        Spacer()
                        if form.waiting {
                            ProgressView().controlSize(.small)
                            Text("正在验证…").font(TypeScale.note.font)
                        } else {
                            Text("剩余 \(form.remaining) 秒").font(TypeScale.note.font)
                                .foregroundStyle(form.remaining<15 ? Ink.amber:Ink.soft)
                        }
                    }.frame(height:27)
                    row(form.codeLabel,form.secret)
                    if form.message.isEmpty {
                        let tip:String = {
                            if !form.resendNote.isEmpty { return form.resendNote }
                            if !form.delivered { return "请输入手机令牌上显示的口令。仅用于本次验证。" }
                            switch form.deliveryNote {
                            case "cooldown": return "网关处于发送间隔冷却中，可能未发新短信；可稍候点「重新发送」。"
                            case "failed": return "网关短信下发可能失败，请稍候点「重新发送」或核对企业网关。"
                            default: return "请使用本次登录收到的验证码。未收到可点击「重新发送」。"
                            }
                        }()
                        Text(tip)
                            .font(TypeScale.note.font)
                            .foregroundStyle(form.deliveryNote.isEmpty ? Ink.soft : Ink.amber)
                            .padding(.leading,84)
                            .fixedSize(horizontal:false,vertical:true).lineSpacing(2)
                    }
                } else {
                    if form.accountLogin {row("账号",form.user)}
                    row(form.accountLogin ? "密码":"本机私钥",form.secret)
                    if form.automatic {row("TOTP 密钥",form.seed)}
                    Toggle(form.accountLogin ? "记住密码（本机加密存储）":"记住本机私钥（本机加密存储）",isOn:$form.remember)
                        .disabled(form.waiting || !form.canRemember).padding(.leading,84)
                }
                if form.waiting && !form.isToken {
                    Text("正在登录…").font(TypeScale.note.font).foregroundStyle(Ink.soft).padding(.leading,84)
                } else if !form.message.isEmpty {
                    Text(form.message).font(TypeScale.note.font).foregroundStyle(Ink.amber).padding(.leading,84)
                        .fixedSize(horizontal:false,vertical:true).lineSpacing(2)
                } else if !form.isToken {
                    Text(form.action=="test" ? "测试通过后会断开。正式连接请使用新口令或验证码。" :
                        form.accountLogin ? form.automatic ? "密钥仅用于本次连接。收到验证码时仍需手动输入。" : "勾选记住后下次将免弹窗一键直连；如需口令或验证码会自动弹出。" : "勾选记住后下次一键直连；仅允许已配置的企业网段通过此隧道。")
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft).padding(.leading,84)
                        .fixedSize(horizontal:false,vertical:true).lineSpacing(2)
                }
            }.frame(maxWidth:.infinity,minHeight:form.automatic ? 164:126,alignment:.topLeading)
            HStack {
                if form.isToken && form.delivered {
                    let resendTitle = form.resending ? "发送中…" : (form.resendCooldown > 0 ? "重新发送 (\(form.resendCooldown)s)" : "重新发送")
                    Button(resendTitle) { form.resend?() }
                        .disabled(form.waiting || form.resending || form.resendCooldown > 0)
                }
                Spacer()
                Button("取消"){form.cancel?()}.keyboardShortcut(.cancelAction)
                Button(submitTitle){form.submit()}.keyboardShortcut(.defaultAction)
                    .buttonStyle(PrimaryButtonStyle()).disabled(!form.canSubmit)
            }
        }.font(TypeScale.body.font).foregroundStyle(Ink.primary).controlSize(.regular)
            .buttonStyle(ActionButtonStyle())
            .padding(FormMetrics.inset).frame(width:FormMetrics.width).background(Ink.page)
    }
    private func row(_ label:String,_ field:NSTextField)->some View {
        HStack(spacing:12) {
            Text(label).frame(width:72,alignment:.leading)
            CredentialField(entry:field).frame(height:27)
        }
    }
}
