import AppKit
import SwiftUI

enum SubscriptionAddress {
    static func masked(_ input:String) -> String {
        let value=input.clean
        if value.isEmpty {return ""}
        guard value.utf8.count<=8192,let parts=URLComponents(string:value),parts.scheme?.lowercased()=="https",
              parts.user==nil,parts.password==nil,parts.fragment==nil,
              let host=parts.encodedHost,!host.isEmpty,
              host.allSatisfy({$0.isASCII && ($0.isLetter || $0.isNumber || ".-:[]".contains($0))}) else {
            return "请检查 HTTPS 订阅地址"
        }
        let port=parts.port.map{":\($0)"} ?? ""
        return "https://\(host)\(port)/••••"
    }
}

// Keep the original link out of the field editor, its undo stack and accessibility
// value. A dedicated editor also leaves other text fields' input settings alone.
private final class AddressEditor:NSTextView {
    weak var field:SubscriptionAddressField?
    override func shouldChangeText(in range:NSRange,replacementString text:String?) -> Bool {
        guard let text else {return false}
        field?.replace(range,with:text)
        return false
    }
    override func shouldChangeText(inRanges ranges:[NSValue],replacementStrings strings:[String]?) -> Bool {
        guard ranges.count==1,let text=strings?.first else {return false}
        return shouldChangeText(in:ranges[0].rangeValue,replacementString:text)
    }
}

private final class AddressCell:NSTextFieldCell {
    private let editor=AddressEditor()
    override func fieldEditor(for controlView:NSView) -> NSTextView? {
        editor.field=controlView as? SubscriptionAddressField
        editor.isFieldEditor=true
        return editor
    }
    override func setUpFieldEditorAttributes(_ textObj:NSText) -> NSText {
        let view=super.setUpFieldEditorAttributes(textObj)
        editor.allowsUndo=false
        editor.inlinePredictionType = .no
        editor.writingToolsBehavior = .none
        editor.isAutomaticTextCompletionEnabled=false
        editor.isAutomaticSpellingCorrectionEnabled=false
        editor.isContinuousSpellCheckingEnabled=false
        editor.isAutomaticQuoteSubstitutionEnabled=false
        editor.isAutomaticDashSubstitutionEnabled=false
        editor.isAutomaticTextReplacementEnabled=false
        editor.isAutomaticDataDetectionEnabled=false
        editor.isAutomaticLinkDetectionEnabled=false
        return view
    }
}

final class SubscriptionAddressField:NSTextField,ObservableObject {
    private(set) var address=""
    @Published private(set) var hasAddress=false

    override init(frame:NSRect) {
        super.init(frame:frame)
        cell=AddressCell(textCell:"")
        cell?.allowsUndo=false
        isEditable=true
        isBezeled=true
        bezelStyle = .roundedBezel
        usesSingleLineMode=true
        font=TypeScale.body.native
        contentType=nil
        isAutomaticTextCompletionEnabled=false
        placeholderString="粘贴或输入 https:// 开头的订阅链接"
        setAccessibilityLabel("HTTPS 订阅地址")
        setAccessibilityIdentifier("subscription-address")
        setContentCompressionResistancePriority(.defaultLow,for:.horizontal)
        setContentHuggingPriority(.defaultLow,for:.horizontal)
    }
    required init?(coder:NSCoder) {return nil}

    func clear() {
        guard !address.isEmpty || !stringValue.isEmpty || hasAddress else {return}
        address=""
        show("")
    }
    fileprivate func replace(_ range:NSRange,with text:String) {
        guard isEnabled else {return}
        let visible=currentEditor()?.string ?? stringValue
        let typed=text.count<=1
        if !typed || range.length==visible.utf16.count {
            address=text.clean
        } else if visible==address,let span=Range(range,in:address) {
            address.replaceSubrange(span,with:text)
        } else if NSMaxRange(range)==visible.utf16.count {
            if text.isEmpty {
                if !address.isEmpty {address.removeLast()}
            } else {address+=text}
        } else {return}
        // While typing, show the scheme and host as entered. Never show a URL
        // path, query, fragment or unrecognized pasted string.
        let scheme="https://"
        let lower=address.lowercased()
        let typingHost=scheme.hasPrefix(lower) || (lower.hasPrefix(scheme) &&
            lower.dropFirst(scheme.count).allSatisfy{$0.isLetter || $0.isNumber || ".-".contains($0)})
        show(typed && typingHost ? address:SubscriptionAddress.masked(address))
    }
    private func show(_ value:String) {
        stringValue=value
        if let editor=currentEditor() {
            editor.string=value
            editor.selectedRange=NSRange(location:value.utf16.count,length:0)
        }
        hasAddress = !address.clean.isEmpty
    }
}

struct SubscriptionAddressInput:NSViewRepresentable {
    let field:SubscriptionAddressField
    let pending:Bool
    func makeNSView(context:Context)->SubscriptionAddressField {field}
    static func dismantleNSView(_ view:SubscriptionAddressField,coordinator:()) {
        view.clear()
    }
    func updateNSView(_ view:SubscriptionAddressField,context:Context) {view.isEnabled = !pending}
    func sizeThatFits(_ proposal:ProposedViewSize,nsView:SubscriptionAddressField,context:Context)->CGSize? {
        CGSize(width:proposal.width ?? 280,height:27)
    }
}
