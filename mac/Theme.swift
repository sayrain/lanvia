import AppKit
import SwiftUI

enum Ink {
    private static func pair(_ light:UInt32,_ dark:UInt32)->Color {
        Color(nsColor:NSColor(name:nil) { traits in
            let code=traits.bestMatch(from:[.darkAqua,.aqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed:CGFloat(code>>16)/255,green:CGFloat((code>>8)&255)/255,blue:CGFloat(code&255)/255,alpha:1)
        })
    }
    static let page=pair(0xffffff,0x1c2026)
    static let side=pair(0xf1f4f7,0x15191e)
    static let subtle=pair(0xf4f7fa,0x242a32)
    static let primary=pair(0x172232,0xeaf0f6)
    static let soft=pair(0x4d5e73,0xa8b7cb)
    static let stroke=pair(0xdce4eb,0x343d49)
    static let active=pair(0xdbebfc,0x1a3857)
    static let blue=pair(0x005ac5,0x70b4ff)
    static let teal=pair(0x006c62,0x50d5be)
    static let amber=pair(0x914606,0xffbd75)
    static let bad=pair(0xa52d37,0xff8b8e)
}
struct Hairline:View {
    var body:some View { Rectangle().fill(Ink.stroke).frame(height:1).accessibilityHidden(true) }
}
struct Separator:View {
    var body:some View { Rectangle().fill(Ink.stroke).frame(width:1).accessibilityHidden(true) }
}

/// 封装原生 macOS NSVisualEffectView，用于侧边栏与菜单栏弹出面板的磨砂材质。
struct VisualEffectView: NSViewRepresentable {
    var material: NSVisualEffectView.Material
    var blendingMode: NSVisualEffectView.BlendingMode = .behindWindow
    var state: NSVisualEffectView.State = .followsWindowActiveState
    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = material
        view.blendingMode = blendingMode
        view.state = state
        return view
    }
    func updateNSView(_ view: NSVisualEffectView, context: Context) {
        view.material = material
        view.blendingMode = blendingMode
        view.state = state
    }
}

/// 统一 macOS 分组圆角卡片容器，支持高亮语义边框与微弱底色。
struct CardSurface: ViewModifier {
    var fill: Color = Ink.subtle
    var border: Color = Ink.stroke
    var cornerRadius: CGFloat = 11
    var padding: CGFloat = 14
    var lineWidth: CGFloat = 1
    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        content
            .padding(padding)
            .background(fill, in: shape)
            .overlay(shape.strokeBorder(border, lineWidth: lineWidth).allowsHitTesting(false))
    }
}

// Keep the hit area and outline identical across toolbar actions, menus and search.
private struct ControlSurface:ViewModifier {
    @Environment(\.isEnabled) private var enabled
    @Environment(\.isFocused) private var focused
    @Environment(\.colorSchemeContrast) private var contrast
    @ViewState private var hovering=false
    var pressed=false
    var destructive=false
    var editing=false

    func body(content:Content)->some View {
        let shape=RoundedRectangle(cornerRadius:7,style:.continuous)
        let accent=destructive ? Ink.bad:Ink.blue
        let focus=enabled && (focused || editing)
        let hover=enabled && hovering
        let border=contrast == .increased ? Ink.soft:destructive ? Ink.bad.opacity(0.35):Ink.soft.opacity(0.3)
        content
            .frame(minHeight:28)
            .contentShape(Rectangle())
            .background(pressed ? accent.opacity(0.10):hover && !editing ? Ink.subtle:Ink.page,in:shape)
            .overlay {
                shape.strokeBorder(focus || pressed ? accent:hover ? accent.opacity(0.55):border,
                                   lineWidth:focus ? 1.5:1)
                    .allowsHitTesting(false)
            }
            .opacity(enabled ? 1:0.48)
            .onHover{hovering=$0}
    }
}

struct ActionButtonStyle:ButtonStyle {
    func makeBody(configuration:Configuration)->some View {
        let destructive=configuration.role == .destructive
        configuration.label
            .font(TypeScale.action.font).lineLimit(1)
            .foregroundStyle(destructive ? Ink.bad:Ink.primary)
            .padding(.horizontal,11)
            .modifier(ControlSurface(pressed:configuration.isPressed,destructive:destructive))
    }
}

/// 统一主操作按钮样式（蓝底白字），与 ActionButtonStyle 严格同高同圆角，且在 Popover 或非焦点窗口不会意外退化为灰色块。
struct PrimaryButtonStyle:ButtonStyle {
    var compact:Bool=false
    func makeBody(configuration:Configuration)->some View {
        PrimaryButtonBody(configuration:configuration,compact:compact)
    }
    private struct PrimaryButtonBody:View {
        @Environment(\.isEnabled) private var enabled
        @ViewState private var hovering=false
        let configuration:Configuration
        let compact:Bool
        var body:some View {
            let destructive = configuration.role == .destructive
            let base = destructive ? Ink.bad : Ink.blue
            let shape = RoundedRectangle(cornerRadius:7,style:.continuous)
            configuration.label
                .font(compact ? TypeScale.note.font : TypeScale.action.font).lineLimit(1)
                .foregroundStyle(.white)
                .padding(.horizontal,compact ? 10 : 12)
                .frame(minHeight:compact ? 24 : 28)
                .background(base.opacity(configuration.isPressed ? 0.82 : hovering ? 0.92 : 1.0),in:shape)
                .contentShape(Rectangle())
                .opacity(enabled ? 1 : 0.45)
                .onHover{hovering=$0}
        }
    }
}

/// 极简通透悬停按钮：专为菜单栏控制中心底栏与工具栏轻量操作设计，默认无灰底块，悬停浮现柔和圆角高亮。
struct GhostButtonStyle:ButtonStyle {
    var compact:Bool=false
    func makeBody(configuration:Configuration)->some View {
        GhostButtonBody(configuration:configuration,compact:compact)
    }
    private struct GhostButtonBody:View {
        @Environment(\.isEnabled) private var enabled
        @ViewState private var hovering=false
        let configuration:Configuration
        let compact:Bool
        var body:some View {
            let destructive = configuration.role == .destructive
            let shape = RoundedRectangle(cornerRadius:6,style:.continuous)
            let fg:Color = destructive ? (hovering ? Ink.bad : Ink.soft) : (hovering ? Ink.primary : Ink.soft)
            let bg:Color = configuration.isPressed
                ? (destructive ? Ink.bad.opacity(0.14) : Ink.blue.opacity(0.12))
                : hovering
                    ? (destructive ? Ink.bad.opacity(0.08) : Ink.stroke.opacity(0.65))
                    : .clear
            configuration.label
                .font(compact ? TypeScale.note.font : TypeScale.action.font).lineLimit(1)
                .foregroundStyle(enabled ? fg : Ink.soft.opacity(0.55))
                .padding(.horizontal,compact ? 7 : 9)
                .frame(minHeight:compact ? 24 : 26)
                .background(bg,in:shape)
                .contentShape(Rectangle())
                .opacity(enabled ? 1 : 0.45)
                .onHover{hovering=$0}
        }
    }
}

struct ChoiceLabel:View {
    let value:String
    init(_ value:String){self.value=value}
    var body:some View {
        HStack(spacing:5) {
            Text(verbatim:value).lineLimit(1).truncationMode(.middle)
            Spacer(minLength:0)
            Image(systemName:"chevron.up.chevron.down").font(.system(size:10,weight:.medium))
                .foregroundStyle(Ink.soft).accessibilityHidden(true)
        }
    }
}

// The menu still belongs to macOS. An inline picker supplies native selection,
// checkmarks and keyboard navigation, while the closed control uses our label.
struct ChoiceMenu<Selection:Hashable,Content:View>:View {
    let title:String
    @Binding var selection:Selection
    let value:String
    let content:Content
    init(_ title:String,selection:Binding<Selection>,value:String,@ViewBuilder content:()->Content) {
        self.title=title;self._selection=selection;self.value=value;self.content=content()
    }
    var body:some View {
        Menu {
            Picker(title,selection:$selection){content}.pickerStyle(.inline).labelsHidden()
        } label:{ChoiceLabel(value)}
        .choiceStyle()
        .accessibilityLabel(title).accessibilityValue(value)
    }
}

extension View {
    func choiceStyle()->some View {
        menuStyle(.button).menuIndicator(.hidden).buttonStyle(ActionButtonStyle())
    }
}

struct GroupTitle:View {
    var title:String
    var detail:String
    init(_ title:String,_ detail:String=""){self.title=title;self.detail=detail}
    var body:some View {
        HStack(spacing:10) {
            Text(title).font(TypeScale.section.font).foregroundStyle(Ink.primary).lineLimit(1).truncationMode(.middle).help(title)
            if !detail.isEmpty { Text(detail).font(TypeScale.note.font).foregroundStyle(Ink.soft).lineLimit(1).help(detail) }
        }.accessibilityAddTraits(.isHeader)
    }
}
struct LinkButton:View {
    @Environment(\.isEnabled) private var enabled
    @ViewState private var hovering=false
    var title:String
    var arrow:Bool
    var action:()->Void
    init(_ title:String,arrow:Bool=false,action:@escaping ()->Void) {self.title=title;self.arrow=arrow;self.action=action}
    var body:some View {
        Button(action:action) {
            HStack(spacing:5) {
                Text(title).underline(hovering && enabled)
                if arrow {Image(systemName:"chevron.right").font(.system(size:10,weight:.medium))}
            }.padding(.vertical,4).foregroundStyle(hovering && enabled ? Ink.blue.opacity(0.82) : Ink.blue).contentShape(Rectangle())
        }.buttonStyle(.plain).font(TypeScale.action.font).opacity(enabled ? 1 : 0.45).onHover{hovering=$0}
    }
}
struct IconButton:View {
    @Environment(\.isEnabled) private var enabled
    @ViewState private var hovering=false
    var icon,title:String
    var action:()->Void
    init(_ icon:String,_ title:String,action:@escaping ()->Void) {self.icon=icon;self.title=title;self.action=action}
    var body:some View {
        Button(action:action) {
            Image(systemName:icon).font(.system(size:13,weight:.medium))
                .foregroundStyle(hovering && enabled ? Ink.primary : Ink.soft)
                .frame(minWidth:26,minHeight:26)
                .background(hovering && enabled ? Ink.stroke.opacity(0.62) : .clear,in:RoundedRectangle(cornerRadius:6,style:.continuous))
                .contentShape(Rectangle())
        }
        .accessibilityLabel(title).help(title).buttonStyle(.plain)
        .opacity(enabled ? 1 : 0.45)
        .onHover{hovering=$0}
    }
}
struct Pill:View {
    var label:String
    var color:Color
    init(_ label:String,_ color:Color=Ink.soft){self.label=label;self.color=color}
    var body:some View {
        Text(label).lineLimit(1).help(label).font(TypeScale.badge.font).foregroundStyle(color)
            .padding(.horizontal,7).padding(.vertical,3).background(color.opacity(0.1),in:RoundedRectangle(cornerRadius:5))
    }
}
struct StatusMark:View {
    var title:String
    var color:Color
    init(_ title:String,_ color:Color=Ink.teal) {self.title=title;self.color=color}
    var body:some View {
        HStack(spacing:7) {
            Circle().fill(color).frame(width:7,height:7)
            Text(title).font(TypeScale.note.font).lineLimit(1)
        }.foregroundStyle(color)
    }
}
struct Pair:View {
    let label,value:String
    var color:Color
    init(_ label:String,_ value:String,_ color:Color=Ink.primary) {self.label=label;self.value=value;self.color=color}
    var body:some View {
        VStack(alignment:.leading,spacing:4) {
            Text(label).font(TypeScale.note.font).foregroundStyle(Ink.soft)
            Text(value.isEmpty ? "暂无数据":value).help(value).font(TypeScale.name.font).foregroundStyle(color).lineLimit(2).textSelection(.enabled)
        }.frame(maxWidth:.infinity,alignment:.leading)
    }
}
struct KeyValue:View {
    var label,value:String
    var width:CGFloat
    init(_ label:String,_ value:String,width:CGFloat=88) {self.label=label;self.value=value;self.width=width}
    var body:some View {
        HStack(alignment:.firstTextBaseline,spacing:12) {
            Text(label).font(TypeScale.note.font).foregroundStyle(Ink.soft).frame(width:width,alignment:.leading)
            Text(value.isEmpty ? "暂无数据":value).lineSpacing(2).textSelection(.enabled).frame(maxWidth:.infinity,alignment:.leading)
        }.fixedSize(horizontal:false,vertical:true)
    }
}
struct NameDetail:View {
    var title,detail:String
    var color:Color=Ink.primary
    init(_ title:String,_ detail:String,_ color:Color=Ink.primary){self.title=title;self.detail=detail;self.color=color}
    var body:some View {
        VStack(alignment:.leading,spacing:3) {
            Text(title).font(TypeScale.name.font).foregroundStyle(color)
            if !detail.isEmpty {Text(detail).font(TypeScale.note.font).foregroundStyle(Ink.soft)}
        }.lineLimit(1).truncationMode(.middle).help(detail.isEmpty ? title:title+"\n"+detail)
    }
}
struct EmptyState:View {
    let icon,title,detail,actionTitle:String
    var action:(()->Void)?
    init(_ icon:String,_ title:String,_ detail:String,_ actionTitle:String="", action:(()->Void)?=nil) {
        self.icon=icon;self.title=title;self.detail=detail;self.actionTitle=actionTitle;self.action=action
    }
    var body:some View {
        VStack(spacing:10) {
            Image(systemName:icon).font(.system(size:30,weight:.light)).foregroundStyle(Ink.soft).padding(.bottom,5)
            Text(title).font(TypeScale.section.font)
            Text(detail).foregroundStyle(Ink.soft).multilineTextAlignment(.center).lineSpacing(2).frame(maxWidth:360)
            if let action { Button(actionTitle,action:action).buttonStyle(PrimaryButtonStyle()).padding(.top,8) }
        }.padding(22).frame(maxWidth:.infinity,maxHeight:.infinity)
    }
}
struct FinderField:View {
    @EnvironmentObject var nav:Navigation
    var hint:String
    @Binding var search:String
    @FocusState private var editing:Bool
    init(_ hint:String,_ search:Binding<String>){self.hint=hint;self._search=search}
    var body:some View {
        HStack(spacing:6) {
            Image(systemName:"magnifyingglass").foregroundStyle(Ink.soft)
            TextField(hint,text:$search).font(TypeScale.note.font).textFieldStyle(.plain).focused($editing)
            if !search.isEmpty {
                Button {search=""} label: { Image(systemName:"xmark.circle.fill").foregroundStyle(Ink.soft) }
                    .buttonStyle(.plain).accessibilityLabel("清除搜索")
            }
        }.padding(.horizontal,9).frame(minWidth:98,idealWidth:210,maxWidth:280)
        .modifier(ControlSurface(editing:editing))
        .onChange(of:nav.focusSignal){editing=true}
    }
}
struct Options:View {
    var title:String
    @Binding var value:String
    var items:[(String,String)]
    var width:CGFloat?
    init(_ title:String,_ binding:Binding<String>,_ items:[(String,String)],_ width:CGFloat?=nil){
        self.title=title;self._value=binding;self.items=items;self.width=width
    }
    var body:some View {
        ChoiceMenu(title,selection:$value,value:items.first{$0.0==value}?.1 ?? title) {
            ForEach(items.indices,id:\.self){i in Text(items[i].1).tag(items[i].0)}
        }.frame(width:width).help(title)
    }
}
struct HeaderLine<Content:View>:View {
    let content:Content
    init(@ViewBuilder content:()->Content){ self.content=content() }
    var body:some View {
        HStack(spacing:12){content}.font(TypeScale.action.font).foregroundStyle(Ink.soft)
            .padding(.horizontal,10).frame(minHeight:32).background(Ink.subtle,in:RoundedRectangle(cornerRadius:6))
    }
}
struct PageBar:View {
    var start,count,total:Int
    var change:(Int)->Void
    var body:some View {
        HStack(spacing:10) {
            Text(total==0 ? "0 项":"\(min(start+1,total))–\(min(start+count,total)) / \(total) 项")
                .font(TypeScale.note.font).foregroundStyle(Ink.soft)
            IconButton("chevron.left","上一页"){change(max(0,start-count))}.disabled(start==0)
            IconButton("chevron.right","下一页"){change(start+count)}.disabled(start+count>=total)
        }.fixedSize()
    }
}
struct Hint:View {
    let text:String
    var warning:Bool
    init(_ text:String,_ warning:Bool=false){self.text=text;self.warning=warning}
    var body:some View {
        HStack(alignment:.firstTextBaseline,spacing:7) {
            Image(systemName:warning ? "exclamationmark.triangle":"info.circle")
            Text(text).fixedSize(horizontal:false,vertical:true).lineSpacing(2)
        }.font(TypeScale.note.font).foregroundStyle(warning ? Ink.amber:Ink.soft).frame(maxWidth:.infinity,alignment:.leading)
    }
}
struct IssueStrip:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    @ViewState private var confirmRepair = false
    @ViewState private var confirmRecover = false
    @ViewState private var confirmCleanStale = false
    var body:some View {
        let value = core.issue.isEmpty ? core.notice:core.issue
        let error = !core.issue.isEmpty || value==core.lastProbeWarning
        let needsRepair = core.canRepairService && (value == core.tunnelIssue || value.contains("修复服务"))
        let needsProxyRecover = core.hasRecovery && !core.systemProxy && (value == Message.text("proxy_recovery") || value == Message.text("proxy_journal"))
        let needsCleanStale = core.staleProxyPort > 0 && !core.systemProxy && value == core.staleProxyMessage
        let needsCertTrust = !core.certificateTrusted && CertificateTrust.available && value == core.certificatePromptMessage
        let inlineTunnel=nav.page == .settings && value==core.tunnelIssue &&
            (nav.settingsSearch.clean.isEmpty || nav.settingsSearch.clean.uppercased()=="TUN" || nav.settingsSearch.clean.contains("服务") || nav.settingsSearch.clean.contains("系统代理"))
        if !value.isEmpty && !inlineTunnel {
            let color = (error || needsRepair) ? Ink.amber : Ink.teal
            HStack(spacing:8) {
                Image(systemName:(error || needsRepair) ? "exclamationmark.triangle":(needsCertTrust ? "checkmark.shield" : "checkmark.circle"))
                Text(value).font(TypeScale.note.font).lineSpacing(2).fixedSize(horizontal:false,vertical:true)
                Spacer(minLength:4)
                if core.recovery {
                    LinkButton("核对范围"){nav.edit(.company)}
                } else if needsRepair {
                    Button("修复服务…"){confirmRepair = true}
                        .buttonStyle(PrimaryButtonStyle(compact:true))
                        .disabled(core.networkServiceChanging || core.tunChanging || core.proxyChanging)
                } else if needsProxyRecover {
                    Button("恢复系统代理…"){confirmRecover = true}
                        .buttonStyle(PrimaryButtonStyle(compact:true))
                        .disabled(core.proxyChanging)
                } else if needsCleanStale {
                    Button("清理代理残留…"){confirmCleanStale = true}
                        .buttonStyle(PrimaryButtonStyle(compact:true))
                        .disabled(core.proxyChanging || core.tunChanging)
                } else if needsCertTrust {
                    Button("安装签名证书…"){core.installCodeSigningCertificate()}
                        .buttonStyle(PrimaryButtonStyle(compact:true))
                        .disabled(core.certificateInstalling)
                } else if error && (value==core.tunnelIssue || value==Message.text("proxy_conflict") || value==Message.text("proxy_failed")) && nav.page != .settings {
                    LinkButton("查看诊断"){nav.test(online:true)}
                }
                if !error && core.updates.busy && core.updates.status==value {
                    LinkButton("稍后更新"){core.updates.cancel()}
                } else {
                    IconButton("xmark","关闭提示"){core.clearMessages()}
                }
            }.foregroundStyle(color).padding(.horizontal,12).padding(.vertical,6)
                .background(color.opacity(0.07),in:RoundedRectangle(cornerRadius:7))
                .confirmationDialog("重新安装并加载当前版本的后台网络服务？将更新系统守护进程（不会影响你的订阅、规则与 VPN 凭据），完成后 TUN 与系统代理均可免密切换。",isPresented:$confirmRepair,titleVisibility:.visible) {
                    Button("修复服务"){core.manageNetworkService(register:true,repair:true)}
                    Button("取消",role:.cancel){}
                }
                .confirmationDialog("仅恢复上次由 Lanvia 修改且保持不变的系统代理字段？",isPresented:$confirmRecover,titleVisibility:.visible) {
                    Button("恢复设置"){core.setSystemProxy(false,recover:true)}
                    Button("取消",role:.cancel){}
                }
                .confirmationDialog("清理网卡上指向无人监听端口（127.0.0.1:\(core.staleProxyPort)）的系统代理残留？仅移除该失效端口的代理设置。",isPresented:$confirmCleanStale,titleVisibility:.visible) {
                    Button("清理残留"){core.cleanStaleProxy()}
                    Button("取消",role:.cancel){}
                }
        }
    }
}
struct FormEnd:View {
    @EnvironmentObject var nav:Navigation
    @EnvironmentObject var core:Core
    var label:String
    var disabled:Bool
    var save:()->Void
    init(_ label:String,disabled:Bool=false,save:@escaping ()->Void) {self.label=label;self.disabled=disabled;self.save=save}
    var body:some View {
        if !core.issue.isEmpty { Hint(core.issue,true) }
        HStack {
            Spacer()
            Button("取消"){nav.dismiss()}.keyboardShortcut(.cancelAction)
            Button(label,action:save).buttonStyle(PrimaryButtonStyle()).keyboardShortcut(.defaultAction).disabled(disabled)
        }
    }
}
// Size sheets to their content, but keep all controls reachable when a
// preview, validation error, or multi-line diagnostic expands on a small Mac.
enum FormMetrics {
    static let width:CGFloat=512
    static let inset:CGFloat=24
}

private struct FormLayout:ViewModifier {
    @Environment(\.interfaceZoom) private var zoom
    @ViewState private var height:CGFloat=360
    func body(content:Content)->some View {
        let available=(NSApp.mainWindow?.screen ?? NSScreen.main)?.visibleFrame.height ?? 720
        let limit=max(300,min(680,(available-108)/zoom))
        ScrollView(.vertical) {
            content.font(TypeScale.body.font).buttonStyle(ActionButtonStyle())
                .frame(maxWidth:.infinity,alignment:.leading)
                .fixedSize(horizontal:false,vertical:true).padding(FormMetrics.inset)
                .onGeometryChange(for:CGFloat.self) {ceil($0.size.height) + 4} action:{ next in
                    if next>0 && next != height { height=next }
                }
        }.scrollBounceBehavior(.basedOnSize)
            .frame(width:FormMetrics.width,height:min(limit,height)).controlSize(.regular).background(Ink.page)
    }
}
/// 统一列表行悬停与选中态表面，贴近原生 macOS Finder / 系统设置列表手感。
private struct RowSurface:ViewModifier {
    let chosen:Bool
    @ViewState private var hovering=false
    func body(content:Content)->some View {
        let shape = RoundedRectangle(cornerRadius:6,style:.continuous)
        content
            .padding(.horizontal,10).padding(.vertical,9)
            .background(chosen ? Ink.active : (hovering ? Ink.subtle : Color.clear),in:shape)
            .contentShape(Rectangle())
            .onHover{hovering=$0}
    }
}
/// 统一可交互卡片表面（节点卡、时段卡、快捷磁贴）：默认柔和描边，悬停语义提亮，选中态高对比度边框。
private struct InteractiveCard:ViewModifier {
    let selected:Bool
    var accent:Color=Ink.blue
    var cornerRadius:CGFloat=10
    var paddingH:CGFloat=11
    var paddingV:CGFloat=9
    var baseFill:Color=Ink.subtle
    @ViewState private var hovering=false
    func body(content:Content)->some View {
        let shape = RoundedRectangle(cornerRadius:cornerRadius,style:.continuous)
        let fill:Color = selected
            ? (accent == Ink.blue ? Ink.active : accent.opacity(0.11))
            : (hovering ? Ink.page : baseFill)
        let border:Color = selected
            ? accent.opacity(0.75)
            : (hovering ? accent.opacity(0.45) : Ink.stroke)
        content
            .padding(.horizontal,paddingH).padding(.vertical,paddingV)
            .background(fill,in:shape)
            .overlay(shape.strokeBorder(border,lineWidth:selected ? 1.4 : 1).allowsHitTesting(false))
            .contentShape(Rectangle())
            .onHover{hovering=$0}
    }
}
extension View {
    func cell(_ w:CGFloat?=nil,_ a:Alignment = .leading)->some View {
        lineLimit(1).truncationMode(.middle).frame(minWidth:w,maxWidth:w ?? .infinity,alignment:a)
    }
    func rowsStyle(_ chosen:Bool=false)->some View {
        modifier(RowSurface(chosen:chosen))
    }
    func interactiveCard(selected:Bool,accent:Color=Ink.blue,cornerRadius:CGFloat=10,paddingH:CGFloat=11,paddingV:CGFloat=9,baseFill:Color=Ink.subtle)->some View {
        modifier(InteractiveCard(selected:selected,accent:accent,cornerRadius:cornerRadius,paddingH:paddingH,paddingV:paddingV,baseFill:baseFill))
    }
    func formLayout()->some View {
        modifier(FormLayout())
    }
    func cardSurface(fill: Color = Ink.subtle, border: Color = Ink.stroke, cornerRadius: CGFloat = 11, padding: CGFloat = 14, lineWidth: CGFloat = 1) -> some View {
        modifier(CardSurface(fill: fill, border: border, cornerRadius: cornerRadius, padding: padding, lineWidth: lineWidth))
    }
    func selectStyle()->some View {toggleStyle(.switch).controlSize(.small)}
}
