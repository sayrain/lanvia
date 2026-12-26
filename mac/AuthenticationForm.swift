import AppKit
import SwiftUI

/// The editor is native, including paste, obscured input, the field editor
/// and input method handling. No credential is published as SwiftUI state.
@MainActor
final class AuthenticationForm:NSObject, ObservableObject, NSTextFieldDelegate {
    let profile:Fields
    let action:String
    let displayUsername:String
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
    @Published var networkWait = "" {
        didSet { validate() }
    }
    var canResend: Bool { networkWait.isEmpty && !waiting && !resending && resendCooldown == 0 }
    @Published private(set) var waiting=false
    @Published var message=""
    @Published var remaining=0
    @Published var deliveryNote=""
    @Published var resending=false {
        didSet { validate() }
    }
    @Published var resendCooldown=0
    @Published var resendNote=""
    /// 仅在一次性验证码/动态口令阶段同步短暂展示字符供 6 格 OTP 视图渲染，提交或重试时立即清零；永不发布登录密码。
    @Published var otpPreview=""
    @Published var freeformCode=false {
        didSet { syncSecretPresentation() }
    }
    @Published var secretFocused=false
    private let initialUsername:String
    private var prefilledSecret:Bool
    var accept:(()->Void)?
    var cancel:(()->Void)?
    var resend:(()->Void)?

    init(_ profile:Fields,action:String,password:String="",delivered:Bool=false,displayUsername:String="") {
        self.profile=profile
        self.action=action
        self.displayUsername=displayUsername.clean
        self.delivered=delivered && action=="code"
        self.initialUsername=profile.string("username").clean
        self.prefilledSecret = (action != "code") && !password.isEmpty
        super.init()
        user.stringValue=profile.string("username")
        secret.stringValue=password
        remember = !password.isEmpty
        setup(user,"账号","请输入账号")
        setup(secret,isToken ? codeLabel:accountLogin ? "密码":"本机私钥",
              isToken ? (self.delivered ? "请输入收到的验证码":"请输入当前口令"):accountLogin ? "请输入密码":"仅用于本机隧道")
        setup(seed,"TOTP 密钥","仅用于本次自动验证")
        syncSecretPresentation()
        validate()
    }
    /// 6 格 OTP 模式下关闭底层原生安全输入框的系统焦点环与光标，避免 AppKit 在 6 格自定义视图上方绘制蓝色焦点框；
    /// 保持标准圆角 bezel 以维持与登录框完全一致的 264×26 几何对齐，切回自由输入或密码登录时恢复默认焦点环。
    func syncSecretPresentation() {
        let hiddenOTP = isToken && !freeformCode
        secret.focusRingType = hiddenOTP ? .none : .default
        secret.textColor = hiddenOTP ? .clear : .controlTextColor
        if let editor = secret.currentEditor() as? NSTextView {
            editor.insertionPointColor = hiddenOTP ? .clear : .controlTextColor
            editor.selectedTextAttributes = hiddenOTP
                ? [.backgroundColor: NSColor.clear, .foregroundColor: NSColor.clear]
                : [:]
        }
        secret.noteFocusRingMaskChanged()
        secret.needsDisplay = true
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
    func controlTextDidBeginEditing(_ obj:Notification) {
        if (obj.object as? NSTextField) === secret {
            secretFocused = true
            syncSecretPresentation()
        }
    }
    func controlTextDidEndEditing(_ obj:Notification) {
        if (obj.object as? NSTextField) === secret { secretFocused = false }
    }
    func controlTextDidChange(_ obj:Notification) {
        if let view=obj.object as? NSTextField {
            if view===secret {
                // 用户手动输入/修改密码后，不再视作旧账号的自动预填密码。
                prefilledSecret=false
            } else if view===user && prefilledSecret && user.stringValue.clean != initialUsername {
                // 无论是否勾选「记住密码」，一旦更换登录账号必须立即清空此前自动填入的旧密码，绝不跨账号串用。
                if let editor=secret.currentEditor() {editor.string=""}
                secret.stringValue=""
                prefilledSecret=false
            }
        }
        if !message.isEmpty {message=""}
        if isToken {
            let cleaned = secret.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
            if !freeformCode && (cleaned.count > 6 || cleaned.contains(where: { !$0.isNumber })) {
                freeformCode = true
            }
            otpPreview = cleaned
            validate()
            return
        }
        validate()
    }
    func validate() {
        canRemember = !accountLogin || !user.stringValue.clean.isEmpty
        canSubmit = networkWait.isEmpty && !waiting && !resending && !secret.stringValue.isEmpty &&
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
        if !isToken {
            user.isEnabled=true
            seed.isEnabled=true
        }
        secret.isEnabled=true
        clearSecrets()
        message=reason
        validate()
    }
    /// 验证码阶段展示当次实际提交的账号（不篡改保存的配置 profile），其余阶段展示网关上下文。
    var tokenContextLabel: String {
        let user = displayUsername.isEmpty ? profile.string("username") : displayUsername
        return user.isEmpty ? profile.label : "\(profile.label) · \(user)"
    }
    func clearSecrets() {
        prefilledSecret=false
        otpPreview=""
        for field in [secret,seed] {
            if let editor=field.currentEditor() {editor.string=""}
            field.stringValue=""
        }
    }
}

enum AuthMetrics {
    static let width: CGFloat = 392
    static let fieldWidth: CGFloat = 264
    static let contentWidth: CGFloat = 336
}

private struct CredentialField:NSViewRepresentable {
    let entry:NSTextField
    var hiddenFocusRing:Bool = false
    func makeNSView(context:Context)->NSTextField {
        entry.focusRingType = hiddenFocusRing ? .none : .default
        return entry
    }
    func updateNSView(_ view:NSTextField,context:Context) {
        let expected: NSFocusRingType = hiddenFocusRing ? .none : .default
        if view.focusRingType != expected {
            view.focusRingType = expected
            view.noteFocusRingMaskChanged()
        }
    }
    func sizeThatFits(_ proposal:ProposedViewSize,nsView:NSTextField,context:Context)->CGSize? {
        CGSize(width:proposal.width ?? AuthMetrics.fieldWidth,height:26)
    }
}

/// 1:1 还原设计稿的修长居中认证与 6 格 OTP 浮窗（392pt 黄金比例，Apple ID / 1Password / Linear 质感）：
/// - 登录与验证码两阶段严格同宽同高、输入框同尺寸，切换阶段或错误重试零跳动；
/// - 验证码阶段默认 6 格独立圆角大字号 OTP 数字格（3+3 微间距），支持 ⌘V 粘贴、输满自动提交及一键切换自由输入。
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
    private var submitTitle:String {
        if !form.networkWait.isEmpty { return form.networkWait }
        return form.isToken ? "验证并连接":form.action=="test" ? "开始测试":"安全连接"
    }
    private var contextText:String {
        if form.isToken {
            return form.tokenContextLabel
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
            // 顶部居中安全盾牌徽章与身份上下文胶囊（与全应用 AppSymbol.vpn 严格统一）
            VStack(spacing:8) {
                IconBadge(
                    symbol: form.isToken ? "key.horizontal" : AppSymbol.vpn,
                    color: Ink.indigo,
                    size: 48,
                    iconSize: 21,
                    cornerRadius: 13,
                    active: true
                )
                Text(title).font(TypeScale.title.font).fixedSize().accessibilityAddTraits(.isHeader)
                HStack(spacing:6) {
                    Image(systemName:AppSymbol.vpn).font(.system(size:11,weight:.medium)).foregroundStyle(Ink.indigo)
                    Text(verbatim:contextText).font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                        .lineLimit(1).truncationMode(.middle)
                }
                .padding(.horizontal,11).padding(.vertical,4)
                .background(Ink.subtle,in:RoundedRectangle(cornerRadius:12,style:.continuous))
                .overlay(RoundedRectangle(cornerRadius:12,style:.continuous).strokeBorder(Ink.stroke,lineWidth:1))
                .frame(maxWidth:AuthMetrics.contentWidth)
            }

            // 中部核心输入区（登录与验证码两阶段等高，防止重绘跳动）
            VStack(spacing:12) {
                if form.isToken {
                    Text(form.delivered ? "验证码已发送至你的认证设备" : "请输入企业令牌当前显示的 6 位口令")
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft)
                    if !form.freeformCode {
                        ZStack {
                            CredentialField(entry:form.secret, hiddenFocusRing:true)
                                .frame(width:AuthMetrics.fieldWidth,height:26)
                                .opacity(0.01)
                                .focusEffectDisabled(true)
                            otpDigitBoxes
                                .frame(width:AuthMetrics.contentWidth,height:56)
                                .background(Ink.page)
                                .allowsHitTesting(false)
                        }
                        .frame(width:AuthMetrics.contentWidth,height:56)
                        .contentShape(Rectangle())
                        .onTapGesture {
                            form.secret.window?.makeFirstResponder(form.secret)
                            form.syncSecretPresentation()
                            if let editor = form.secret.currentEditor() {
                                let end = form.secret.stringValue.utf16.count
                                editor.selectedRange = NSRange(location: end, length: 0)
                            }
                        }
                        Text("支持直接粘贴（⌘V），输入完成后按回车提交")
                            .font(TypeScale.caption.font).foregroundStyle(Ink.soft.opacity(0.85))
                    } else {
                        HStack(spacing:8) {
                            Image(systemName:"key").font(.system(size:12,weight:.medium)).foregroundStyle(Ink.soft).frame(width:16)
                            CredentialField(entry:form.secret).frame(width:AuthMetrics.fieldWidth,height:26)
                        }
                        .padding(.horizontal,12).padding(.vertical,10)
                        .frame(width:AuthMetrics.contentWidth)
                        .background(Ink.subtle,in:RoundedRectangle(cornerRadius:11,style:.continuous))
                        .overlay(RoundedRectangle(cornerRadius:11,style:.continuous).strokeBorder(Ink.stroke,lineWidth:1))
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
                    .frame(width:AuthMetrics.contentWidth)

                    HStack {
                        Text(form.accountLogin ? "记住密码":"记住本机私钥")
                            .font(TypeScale.note.font).foregroundStyle(Ink.primary)
                        Spacer()
                        Toggle("",isOn:$form.remember).labelsHidden().selectStyle()
                            .disabled(form.waiting || !form.canRemember)
                    }.frame(width:AuthMetrics.contentWidth)

                    loginFeedbackStrip.frame(width:AuthMetrics.contentWidth,alignment:.leading)
                }
            }
            .frame(maxWidth:.infinity,minHeight:form.automatic ? 210:176,maxHeight:form.automatic ? 210:176,alignment:.top)

            // 底部按钮区（严格等高 74pt：OTP 阶段为全宽靛紫主按钮 + 下方居中轻量取消；登录阶段为对称等宽双按钮）
            VStack(spacing:8) {
                if form.isToken {
                    Button { form.submit() } label: {
                        Text(submitTitle).frame(maxWidth:.infinity).frame(height:34)
                    }
                    .keyboardShortcut(.defaultAction)
                    .buttonStyle(PrimaryButtonStyle(accent:Ink.indigoFill))
                    .disabled(!form.canSubmit)
                    Button("取消"){form.cancel?()}.keyboardShortcut(.cancelAction)
                        .buttonStyle(GhostButtonStyle())
                } else {
                    HStack(spacing:10) {
                        Button { form.cancel?() } label: {
                            Text("取消").frame(maxWidth:.infinity).frame(height:34)
                        }.keyboardShortcut(.cancelAction)
                        Button { form.submit() } label: {
                            Text(submitTitle).frame(maxWidth:.infinity).frame(height:34)
                        }
                        .keyboardShortcut(.defaultAction)
                        .buttonStyle(PrimaryButtonStyle(accent:Ink.indigoFill))
                        .disabled(!form.canSubmit)
                    }
                    Spacer(minLength:0)
                }
            }.frame(width:AuthMetrics.contentWidth,height:72,alignment:.top)
        }
        .font(TypeScale.body.font).foregroundStyle(Ink.primary).controlSize(.regular)
        .buttonStyle(ActionButtonStyle())
        .padding(.horizontal,28).padding(.vertical,22)
        .frame(width:AuthMetrics.width,height:form.automatic ? 470:436)
        .background(Ink.page)
    }

    private var otpDigitBoxes:some View {
        let chars = Array(form.otpPreview.prefix(6))
        let hasError = !form.message.isEmpty
        return HStack(spacing:7) {
            ForEach(0..<6,id:\.self) { idx in
                let filled = idx < chars.count
                let isFocused = form.secretFocused || form.secret.currentEditor() != nil
                let active = isFocused && !form.waiting && idx == min(chars.count, 5) && chars.count < 6
                let focusedBorder = isFocused && !form.waiting && idx == min(chars.count, 5)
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
                .frame(width:48,height:54)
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
        } else {
            VStack(spacing:6) {
                // 倒计时、重发按钮与切换输入方式始终保留，不因重发失败/限流或错误提示而消失。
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
                            .foregroundStyle(form.canResend ? Ink.indigo : Ink.soft)
                            .disabled(!form.canResend)
                    }
                    Text("·").foregroundStyle(Ink.soft.opacity(0.5))
                    let cleanedCode = form.secret.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
                    let fitsSixDigits = cleanedCode.count <= 6 && cleanedCode.allSatisfy(\.isNumber)
                    Button(form.freeformCode ? "切回 6 格输入" : "切换输入方式") {
                        guard !form.freeformCode || fitsSixDigits else { return }
                        if form.freeformCode {
                            form.secret.stringValue = cleanedCode
                            form.otpPreview = cleanedCode
                        }
                        form.freeformCode.toggle()
                        form.secret.window?.makeFirstResponder(form.secret)
                        if !form.freeformCode, let editor = form.secret.currentEditor() {
                            let end = form.secret.stringValue.utf16.count
                            editor.selectedRange = NSRange(location: end, length: 0)
                        }
                    }
                    .buttonStyle(.plain)
                    .font(TypeScale.caption.font)
                    .foregroundStyle((form.freeformCode && !fitsSixDigits) ? Ink.soft.opacity(0.45) : Ink.soft)
                    .disabled(form.freeformCode && !fitsSixDigits)
                    .help(form.freeformCode && !fitsSixDigits ? "当前输入超过 6 位或含非数字，清空或删减为 6 位数字后可切回 6 格输入" : "")
                }
                if !form.message.isEmpty {
                    HStack(spacing:5) {
                        Image(systemName:"exclamationmark.circle.fill").font(.system(size:11)).foregroundStyle(Ink.amber)
                        Text(form.message).font(TypeScale.caption.font).foregroundStyle(Ink.amber)
                            .multilineTextAlignment(.center).fixedSize(horizontal:false,vertical:true)
                    }
                    .padding(.horizontal,10).padding(.vertical,4)
                    .background(Ink.amber.opacity(0.10),in:RoundedRectangle(cornerRadius:7,style:.continuous))
                } else if !form.resendNote.isEmpty || !form.deliveryNote.isEmpty {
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
        HStack(spacing:8) {
            HStack(spacing:5) {
                Image(systemName:icon).font(.system(size:12,weight:.medium)).foregroundStyle(Ink.soft).frame(width:14)
                Text(label).font(TypeScale.note.font).foregroundStyle(Ink.soft)
            }.frame(width:48,alignment:.leading)
            CredentialField(entry:field).frame(width:AuthMetrics.fieldWidth,height:26)
        }.padding(.horizontal,10).padding(.vertical,8)
    }
}
