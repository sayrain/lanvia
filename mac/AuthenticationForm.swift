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
    /// 仅在一次性验证码/动态口令阶段同步短暂展示字符供 6 格 OTP 视图渲染，提交或重试时立即清零；永不发布登录密码。
    @Published var otpPreview=""
    @Published var freeformCode=false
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
        if isToken {
            let cleaned = secret.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
            if !freeformCode && (cleaned.count > 6 || cleaned.contains(where: { !$0.isNumber })) {
                freeformCode = true
            }
            otpPreview = cleaned
            validate()
            if !freeformCode && cleaned.count == 6 && cleaned.allSatisfy(\.isNumber) && !waiting {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) { [weak self] in
                    guard let self, !self.waiting, self.secret.stringValue.trimmingCharacters(in: .whitespacesAndNewlines) == cleaned else { return }
                    self.submit()
                }
            }
            return
        }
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
        otpPreview=""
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
        CGSize(width:proposal.width ?? 280,height:30)
    }
}

/// 全新居中现代认证浮窗（对标 Apple ID / 1Password / Linear）：
/// - 登录阶段与二次验证阶段严格保持一致窗口与输入尺寸，报错或倒计时切换绝不抖动；
/// - 验证码/动态口令阶段默认采用 6 格独立圆角 OTP 大字号数字格（支持 ⌘V 粘贴、输满自动提交），并可一键切换自由安全输入框。
struct AuthenticationView:View {
    @ObservedObject var form:AuthenticationForm
    private var title:String {
        switch form.action {
        case "code":return form.delivered ? "输入短信验证码":"输入动态口令"
        case "test":return "测试企业 VPN 登录"
        case "reconnect":return "重新认证企业 VPN"
        default:return "连接企业 VPN"
        }
    }
    private var submitTitle:String {form.isToken ? "验证并连接":form.action=="test" ? "开始测试":"安全连接"}
    private var contextText:String {
        if form.isToken {
            let user = form.profile.string("username")
            return user.isEmpty ? form.profile.label : "\(form.profile.label) · \(user)"
        }
        let host = form.profile.string("gateway").replacingOccurrences(of: "https://", with: "")
        return host.isEmpty ? form.profile.label : "\(form.profile.label) · \(host)"
    }
    private var formattedRemaining:String {
        let m = form.remaining / 60
        let s = form.remaining % 60
        return String(format: "%02d:%02d", m, s)
    }
    var body:some View {
        VStack(spacing:16) {
            // 顶部居中安全盾牌徽章与身份上下文胶囊
            VStack(spacing:8) {
                Image(systemName:form.isToken ? "key.viewfinder":"lock.shield.fill")
                    .font(.system(size:22,weight:.semibold))
                    .foregroundStyle(Ink.indigo)
                    .frame(width:48,height:48)
                    .background(Ink.indigo.opacity(0.12),in:RoundedRectangle(cornerRadius:13,style:.continuous))
                Text(title).font(TypeScale.title.font).fixedSize().accessibilityAddTraits(.isHeader)
                HStack(spacing:6) {
                    Image(systemName:"building.2").font(.system(size:11,weight:.medium)).foregroundStyle(Ink.soft)
                    Text(verbatim:contextText).font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                        .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                }
                .padding(.horizontal,10).padding(.vertical,4)
                .background(Ink.subtle,in:Capsule())
                .overlay(Capsule().strokeBorder(Ink.stroke,lineWidth:1))
            }

            // 中部核心输入区（登录与验证码两阶段等高，防止重绘跳动）
            VStack(spacing:12) {
                if form.isToken {
                    Text(form.delivered ? "请输入发送至你认证设备的验证码" : "请输入企业令牌当前显示的 6 位动态口令")
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    if !form.freeformCode {
                        // 6 格独立圆角大字号 OTP 数字格，由原生 NSSecureTextField 承载焦点、粘贴与安全输入
                        ZStack {
                            otpDigitBoxes
                            CredentialField(entry:form.secret)
                                .frame(width:316,height:30)
                                .opacity(0.015)
                        }
                        .frame(width:320,height:54)
                        .contentShape(Rectangle())
                        .onTapGesture {
                            form.secret.window?.makeFirstResponder(form.secret)
                        }
                        Text("支持直接粘贴（⌘V），输满 6 位自动提交")
                            .font(TypeScale.caption.font).foregroundStyle(Ink.soft.opacity(0.85))
                    } else {
                        HStack(spacing:10) {
                            Image(systemName:"key").font(.system(size:13,weight:.medium)).foregroundStyle(Ink.soft).frame(width:18)
                            CredentialField(entry:form.secret).frame(width:316,height:30)
                        }
                        .padding(.horizontal,12).padding(.vertical,8)
                        .background(Ink.subtle,in:RoundedRectangle(cornerRadius:10,style:.continuous))
                        .overlay(RoundedRectangle(cornerRadius:10,style:.continuous).strokeBorder(Ink.stroke,lineWidth:1))
                    }
                    tokenStatusBar
                } else {
                    VStack(spacing:0) {
                        if form.accountLogin {
                            groupedFieldRow(icon:"person",label:"账号",field:form.user)
                            Hairline().opacity(0.7).padding(.leading,12)
                        }
                        groupedFieldRow(icon:"key",label:form.accountLogin ? "密码":"私钥",field:form.secret)
                        if form.automatic {
                            Hairline().opacity(0.7).padding(.leading,12)
                            groupedFieldRow(icon:"clock.badge.checkmark",label:"TOTP",field:form.seed)
                        }
                    }
                    .background(Ink.subtle,in:RoundedRectangle(cornerRadius:11,style:.continuous))
                    .overlay(RoundedRectangle(cornerRadius:11,style:.continuous).strokeBorder(Ink.stroke,lineWidth:1))
                    .frame(width:416)

                    HStack {
                        Toggle(form.accountLogin ? "记住密码（本机加密存储）":"记住本机私钥（本机加密存储）",isOn:$form.remember)
                            .selectStyle()
                            .disabled(form.waiting || !form.canRemember)
                        Spacer()
                    }.frame(width:416)

                    loginFeedbackStrip.frame(width:416,alignment:.leading)
                }
            }
            .frame(maxWidth:.infinity,minHeight:form.automatic ? 210:176,maxHeight:form.automatic ? 210:176,alignment:.top)

            // 底部统一对称主/次按钮栏
            HStack(spacing:10) {
                Button("取消"){form.cancel?()}.keyboardShortcut(.cancelAction)
                    .frame(width:104)
                Button(submitTitle){form.submit()}.keyboardShortcut(.defaultAction)
                    .buttonStyle(PrimaryButtonStyle(accent:Ink.indigo))
                    .disabled(!form.canSubmit)
            }.frame(width:416,alignment:.trailing)
        }
        .font(TypeScale.body.font).foregroundStyle(Ink.primary).controlSize(.regular)
        .buttonStyle(ActionButtonStyle())
        .padding(.horizontal,FormMetrics.inset).padding(.vertical,22)
        .frame(width:FormMetrics.width).background(Ink.page)
    }

    private var otpDigitBoxes:some View {
        let chars = Array(form.otpPreview.prefix(6))
        let hasError = !form.message.isEmpty
        return HStack(spacing:8) {
            ForEach(0..<6,id:\.self) { idx in
                let filled = idx < chars.count
                let active = !form.waiting && idx == min(chars.count, 5) && chars.count < 6
                let focusedBorder = !form.waiting && idx == min(chars.count, 5)
                ZStack {
                    RoundedRectangle(cornerRadius:10,style:.continuous)
                        .fill(filled ? Ink.subtle : Ink.page)
                    RoundedRectangle(cornerRadius:10,style:.continuous)
                        .strokeBorder(
                            hasError ? Ink.bad.opacity(0.75) : (focusedBorder ? Ink.indigo : Ink.stroke),
                            lineWidth: focusedBorder ? 1.8 : 1
                        )
                    if filled {
                        Text(String(chars[idx]))
                            .font(.system(size:22,weight:.semibold,design:.rounded).monospacedDigit())
                            .foregroundStyle(Ink.primary)
                    } else if active {
                        RoundedRectangle(cornerRadius:1).fill(Ink.indigo).frame(width:2,height:22)
                    }
                }
                .frame(width:45,height:52)
                .padding(.leading, idx == 3 ? 6 : 0)
            }
        }
    }

    @ViewBuilder private var tokenStatusBar:some View {
        if form.waiting {
            HStack(spacing:7) {
                ProgressView().controlSize(.small)
                Text("正在验证并建立企业隧道…").font(TypeScale.note.font).foregroundStyle(Ink.soft)
            }
            .padding(.horizontal,12).padding(.vertical,6)
            .background(Ink.subtle,in:Capsule())
        } else if !form.message.isEmpty {
            HStack(spacing:6) {
                Image(systemName:"exclamationmark.circle.fill").font(.system(size:12)).foregroundStyle(Ink.amber)
                Text(form.message).font(TypeScale.note.font).foregroundStyle(Ink.amber).lineLimit(2)
            }
            .padding(.horizontal,12).padding(.vertical,6)
            .background(Ink.amber.opacity(0.10),in:RoundedRectangle(cornerRadius:8,style:.continuous))
        } else {
            VStack(spacing:6) {
                HStack(spacing:10) {
                    HStack(spacing:4) {
                        Image(systemName:"clock").font(.system(size:11))
                        Text("剩余 \(formattedRemaining)").font(TypeScale.note.font.monospacedDigit())
                    }.foregroundStyle(form.remaining < 20 ? Ink.amber : Ink.soft)
                    if form.delivered {
                        Text("·").foregroundStyle(Ink.soft.opacity(0.5))
                        let resendTitle = form.resending ? "发送中…" : (form.resendCooldown > 0 ? "重新发送 (\(form.resendCooldown)s)" : "重新发送验证码")
                        Button(resendTitle) { form.resend?() }
                            .buttonStyle(.plain)
                            .font(TypeScale.note.font)
                            .foregroundStyle((form.waiting || form.resending || form.resendCooldown > 0) ? Ink.soft : Ink.indigo)
                            .disabled(form.waiting || form.resending || form.resendCooldown > 0)
                    }
                    Text("·").foregroundStyle(Ink.soft.opacity(0.5))
                    Button(form.freeformCode ? "切回 6 格输入" : "切换输入方式") {
                        form.freeformCode.toggle()
                        form.secret.window?.makeFirstResponder(form.secret)
                    }
                    .buttonStyle(.plain)
                    .font(TypeScale.caption.font)
                    .foregroundStyle(Ink.soft)
                }
                if !form.resendNote.isEmpty || !form.deliveryNote.isEmpty {
                    let noteText:String = {
                        if !form.resendNote.isEmpty { return form.resendNote }
                        switch form.deliveryNote {
                        case "cooldown": return "网关处于发送间隔冷却中，可能未发新短信；可稍候点「重新发送」。"
                        case "failed": return "网关短信下发可能失败，请稍候点「重新发送」或核对企业网关。"
                        default: return ""
                        }
                    }()
                    if !noteText.isEmpty {
                        Text(noteText).font(TypeScale.caption.font).foregroundStyle(form.deliveryNote.isEmpty ? Ink.teal : Ink.amber)
                            .multilineTextAlignment(.center).lineLimit(2)
                    }
                }
            }
        }
    }

    @ViewBuilder private var loginFeedbackStrip:some View {
        if form.waiting {
            HStack(spacing:7) {
                ProgressView().controlSize(.small)
                Text("正在安全连接企业网关…").font(TypeScale.note.font).foregroundStyle(Ink.soft)
            }
        } else if !form.message.isEmpty {
            Hint(form.message,true)
        } else {
            Text(form.action=="test" ? "测试通过后会断开。正式连接请使用新口令或验证码。" :
                form.accountLogin ? form.automatic ? "TOTP 密钥仅用于本次连接，收到短信验证码仍可手动输入。" : "勾选记住后下次免弹窗一键直连；如需口令或验证码会自动弹出。" : "勾选记住后下次一键直连；仅允许已配置的企业网段通过此隧道。")
                .font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                .fixedSize(horizontal:false,vertical:true).lineSpacing(2)
        }
    }

    private func groupedFieldRow(icon:String,label:String,field:NSTextField)->some View {
        HStack(spacing:10) {
            HStack(spacing:6) {
                Image(systemName:icon).font(.system(size:12,weight:.medium)).foregroundStyle(Ink.soft).frame(width:16)
                Text(label).font(TypeScale.note.font).foregroundStyle(Ink.soft)
            }.frame(width:64,alignment:.leading)
            CredentialField(entry:field).frame(width:316,height:30)
        }.padding(.horizontal,12).padding(.vertical,7)
    }
}
