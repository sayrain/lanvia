import AppKit
import SwiftUI

enum Ink {
    private static func pair(_ light:UInt32,_ dark:UInt32)->Color {
        Color(nsColor:NSColor(name:nil) { traits in
            let code=traits.bestMatch(from:[.darkAqua,.aqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed:CGFloat(code>>16)/255,green:CGFloat((code>>8)&255)/255,blue:CGFloat(code&255)/255,alpha:1)
        })
    }
    static let page=pair(0xffffff,0x1c212b)
    static let canvas=pair(0xf5f7fa,0x12161c)
    static let side=pair(0xeef2f6,0x161a22)
    static let subtle=pair(0xf3f6fa,0x222833)
    static let primary=pair(0x16202e,0xecf1f8)
    static let soft=pair(0x4b5c72,0xa6b5ca)
    static let stroke=pair(0xe1e7ef,0x2d3543)
    static let active=pair(0xe0eeff,0x1b3554)
    static let blue=pair(0x005ac5,0x70b4ff)
    static let blueFill=pair(0x0066d6,0x1f6feb)
    static let teal=pair(0x006c62,0x4cd4bc)
    static let tealFill=pair(0x007a6e,0x0f8a7c)
    static let indigo=pair(0x4f46e5,0x8b90ff)
    static let indigoFill=pair(0x4f46e5,0x5e5ce6)
    static let slateFill=pair(0x4b5c72,0x475569)
    static let amber=pair(0x914606,0xffbd75)
    static let bad=pair(0xa52d37,0xff8b8e)
    static let badFill=pair(0xb92b36,0xc93c46)
}

/// 全应用唯一语义图标与色系表：侧边栏、总览卡片、业务子页、原生菜单栏、控制中心与弹窗严格一一对齐。
enum AppSymbol {
    static let overview = "square.grid.2x2"
    static let international = "globe"
    static let domestic = "safari"
    static let lan = "wifi.router"
    static let vpn = "lock.shield"
    static let vpnActive = "lock.shield.fill"
    static let systemProxy = "network"
    static let tun = "bolt.shield"
    static let tunActive = "bolt.shield.fill"
    static let wifi = "wifi"
    static let wifiAlert = "wifi.exclamationmark"
    static let terminal = "terminal"
    static let subscription = "square.stack.3d.up"
    static let rules = "arrow.triangle.branch"
    static let activity = "waveform.path.ecg"
    static let settings = "gearshape"
    static let refresh = "arrow.triangle.2.circlepath"
    static let probe = "bolt"
    static let diagnostics = "stethoscope"
}

/// 统一原生 macOS 轻盈图标徽章：通透浅底托 + 极细语义描边 + 居中层次化矢量 SF Symbol，
/// 彻底取代高饱和实心色块与风格各异的零散图标。
struct IconBadge: View {
    let symbol: String
    var color: Color = Ink.blue
    var size: CGFloat = 32
    var iconSize: CGFloat = 15
    var cornerRadius: CGFloat = 9
    var active: Bool = false

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        Image(systemName: symbol)
            .font(.system(size: iconSize, weight: .semibold))
            .symbolRenderingMode(.hierarchical)
            .foregroundStyle(color)
            .frame(width: size, height: size)
            .background(color.opacity(active ? 0.15 : 0.10), in: shape)
            .overlay(shape.strokeBorder(color.opacity(active ? 0.30 : 0.16), lineWidth: 0.75).allowsHitTesting(false))
            .accessibilityHidden(true)
    }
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

/// 统一 macOS 分组圆角卡片容器，支持浮起微阴影、语义边框与底色。
struct CardSurface: ViewModifier {
    @Environment(\.colorScheme) private var scheme
    var fill: Color = Ink.page
    var border: Color = Ink.stroke
    var cornerRadius: CGFloat = 12
    var padding: CGFloat = 14
    var lineWidth: CGFloat = 1
    var elevated: Bool = false
    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        content
            .padding(padding)
            .background(fill, in: shape)
            .overlay(shape.strokeBorder(border, lineWidth: lineWidth).allowsHitTesting(false))
            .shadow(
                color: elevated ? Color.black.opacity(scheme == .dark ? 0.24 : 0.045) : .clear,
                radius: elevated ? (scheme == .dark ? 6 : 4) : 0,
                x: 0,
                y: elevated ? (scheme == .dark ? 2 : 1) : 0
            )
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

/// 统一主操作按钮样式（主色底白字），与 ActionButtonStyle 严格同高同圆角，支持语义主色（品牌蓝 / 企业靛紫）。
struct PrimaryButtonStyle:ButtonStyle {
    var compact:Bool=false
    var accent:Color=Ink.blueFill
    func makeBody(configuration:Configuration)->some View {
        PrimaryButtonBody(configuration:configuration,compact:compact,accent:accent)
    }
    private struct PrimaryButtonBody:View {
        @Environment(\.isEnabled) private var enabled
        @ViewState private var hovering=false
        let configuration:Configuration
        let compact:Bool
        let accent:Color
        var body:some View {
            let destructive = configuration.role == .destructive
            let base = destructive ? Ink.badFill : accent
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
    @ObservedObject var updates:ApplicationUpdater
    @ViewState private var confirmRepair = false
    @ViewState private var confirmRecover = false
    @ViewState private var confirmCleanStale = false
    var body:some View {
        VStack(alignment:.leading,spacing:8) {
            if updates.hasReadyUpdate && !updates.bannerDismissed {
                HStack(spacing:9) {
                    Image(systemName:"arrow.up.circle.fill")
                        .font(.system(size:14,weight:.semibold))
                        .foregroundStyle(Ink.blue)
                    Text(updates.busy ? updates.status : "Lanvia \(updates.readyVersion) 已就绪，重启后完成更新。")
                        .font(TypeScale.note.font).foregroundStyle(Ink.primary)
                        .lineSpacing(2).fixedSize(horizontal:false,vertical:true)
                    Spacer(minLength:6)
                    Button("立即重启更新"){ updates.installNow() }
                        .buttonStyle(PrimaryButtonStyle(compact:true))
                        .disabled(!updates.canRequestRestart)
                    Button("稍后"){ updates.deferBanner() }
                        .buttonStyle(GhostButtonStyle(compact:true))
                        .disabled(updates.busy)
                }
                .padding(.horizontal,12).padding(.vertical,7)
                .background(Ink.blue.opacity(0.08),in:RoundedRectangle(cornerRadius:9,style:.continuous))
                .overlay(RoundedRectangle(cornerRadius:9,style:.continuous).strokeBorder(Ink.blue.opacity(0.24),lineWidth:1))
            }

            let value = core.issue
            let needsRepair = core.canRepairService && (value == core.tunnelIssue || value.contains("修复服务") || value.contains("更新服务"))
            let needsProxyRecover = core.needsProxyRecovery && core.issueKind == .proxyRecovery
            let needsCleanStale = core.staleProxyPort > 0 && !core.systemProxy && core.issueKind == .staleProxy
            let needsCertTrust = !core.certificateTrusted && CertificateTrust.available && value == core.certificatePromptMessage
            let inlineTunnel = nav.page == .settings && (value == core.tunnelIssue || needsRepair)
            if !value.isEmpty && !inlineTunnel {
                let color = needsCertTrust ? Ink.blue : Ink.amber
                HStack(spacing:8) {
                    Image(systemName:needsCertTrust ? "checkmark.shield" : "exclamationmark.triangle")
                    Text(value).font(TypeScale.note.font).lineSpacing(2).fixedSize(horizontal:false,vertical:true)
                    Spacer(minLength:4)
                    if core.recovery {
                        LinkButton("核对范围"){nav.edit(.company)}
                    } else if needsRepair {
                        Button(core.serviceOutdated ? "更新服务…" : "修复服务…"){confirmRepair = true}
                            .buttonStyle(PrimaryButtonStyle(compact:true))
                            .disabled(core.networkServiceChanging || core.tunChanging || core.proxyChanging)
                    } else if needsProxyRecover {
                        Button("恢复系统代理…"){confirmRecover = true}
                            .buttonStyle(PrimaryButtonStyle(compact:true))
                            .disabled(!core.canRetryProxyRecovery)
                    } else if needsCleanStale {
                        Button("清理代理残留…"){confirmCleanStale = true}
                            .buttonStyle(PrimaryButtonStyle(compact:true))
                            .disabled(!core.canCleanStaleProxy)
                    } else if core.issueKind == .proxyInterrupted && !core.systemProxy && !core.needsProxyRecovery {
                        Button("重试系统代理"){core.setSystemProxy(true)}
                            .disabled(!core.canToggleNetwork)
                    } else if needsCertTrust {
                        Button("安装签名证书…"){core.installCodeSigningCertificate()}
                            .buttonStyle(PrimaryButtonStyle(compact:true))
                            .disabled(core.certificateInstalling)
                    } else if (value==core.tunnelIssue || value==Message.text("proxy_conflict") || value==Message.text("proxy_failed")) && nav.page != .settings {
                        LinkButton("查看诊断"){nav.test(online:true)}
                    }
                    IconButton("xmark","关闭提示"){core.issue=""}
                }.foregroundStyle(color).padding(.horizontal,12).padding(.vertical,7)
                    .background(color.opacity(0.08),in:RoundedRectangle(cornerRadius:9,style:.continuous))
                    .overlay(RoundedRectangle(cornerRadius:9,style:.continuous).strokeBorder(color.opacity(0.22),lineWidth:1))
                    .confirmationDialog("同步更新并重新加载当前版本的后台网络服务？不会影响你的订阅、规则与 VPN 凭据，完成后 TUN 与系统代理均可免密切换。",isPresented:$confirmRepair,titleVisibility:.visible) {
                        Button(core.serviceOutdated ? "更新服务" : "修复服务"){core.manageNetworkService(register:true,repair:true)}
                        Button("取消",role:.cancel){}
                    }
                    .confirmationDialog("仅恢复上次由 Lanvia 修改且保持不变的系统代理字段？",isPresented:$confirmRecover,titleVisibility:.visible) {
                        Button("恢复设置"){core.setSystemProxy(false,recover:true)}
                        Button("取消",role:.cancel){}
                    }
                    .confirmationDialog(core.cleanStaleProxyConfirmationText,isPresented:$confirmCleanStale,titleVisibility:.visible) {
                        Button("清理残留"){core.cleanStaleProxy()}
                        Button("取消",role:.cancel){}
                    }
            }
        }
    }
}

/// 底部浮层轻提示 Toast（2.5 秒自动淡出，不推挤主页面内容）。
struct NoticeToast: View {
    @EnvironmentObject var core: Core
    @Environment(\.colorScheme) private var scheme
    @ViewState private var visible = false
    @ViewState private var hovered = false

    var body: some View {
        let warn = core.noticeTone == .warning
        let info = core.noticeTone == .info
        let icon = warn ? "exclamationmark.triangle.fill" : (info ? "info.circle.fill" : "checkmark.circle.fill")
        let iconColor = warn ? Ink.amber : (info ? Ink.blue : Ink.teal)
        Group {
            if visible && !core.notice.isEmpty {
                Button {
                    withAnimation(.easeOut(duration: 0.16)) { visible = false }
                    core.dismissNotice()
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: icon)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(iconColor)
                        Text(core.notice)
                            .font(TypeScale.note.font)
                            .foregroundStyle(scheme == .dark ? Ink.primary : .white)
                            .multilineTextAlignment(.leading)
                            .lineLimit(4)
                    }
                    .padding(.horizontal, 14).padding(.vertical, 9)
                    .frame(maxWidth: 520)
                    .background(
                        (scheme == .dark ? Color(nsColor: .windowBackgroundColor).opacity(0.95) : Color(red: 0.11, green: 0.15, blue: 0.21).opacity(0.92)),
                        in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                    )
                    .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder((warn ? Ink.amber : Color.white).opacity(scheme == .dark ? 0.28 : 0.14), lineWidth: 0.8))
                    .shadow(color: Color.black.opacity(0.20), radius: 10, x: 0, y: 4)
                }
                .buttonStyle(.plain)
                .onHover { hovered = $0 }
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.easeOut(duration: 0.2), value: visible)
        .onChange(of: core.noticeToken) { _, token in
            guard !core.notice.isEmpty else {
                visible = false
                return
            }
            visible = true
            let delay: Double = core.noticeTone == .warning ? 4.5 : 2.6
            Task { @MainActor in
                try? await Task.sleep(for: .seconds(delay))
                while hovered && core.noticeToken == token {
                    try? await Task.sleep(for: .milliseconds(350))
                }
                guard core.noticeToken == token else { return }
                withAnimation(.easeOut(duration: 0.2)) { visible = false }
                try? await Task.sleep(for: .milliseconds(220))
                if core.noticeToken == token { core.dismissNotice() }
            }
        }
        .onChange(of: core.notice) { _, next in
            if next.isEmpty { visible = false }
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
        if !core.sheetIssue.isEmpty { Hint(core.sheetIssue,true) }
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
    @Environment(\.colorScheme) private var scheme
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
            .shadow(color: Color.black.opacity(scheme == .dark ? 0.22 : (hovering || selected ? 0.06 : 0.035)), radius: hovering || selected ? 5 : 3, x: 0, y: 1)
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
    func cardSurface(fill: Color = Ink.page, border: Color = Ink.stroke, cornerRadius: CGFloat = 12, padding: CGFloat = 14, lineWidth: CGFloat = 1, elevated: Bool = true) -> some View {
        modifier(CardSurface(fill: fill, border: border, cornerRadius: cornerRadius, padding: padding, lineWidth: lineWidth, elevated: elevated))
    }
    func selectStyle()->some View {toggleStyle(.switch).controlSize(.small)}
}

/// 离线国家/地区旗帜识别与展示组件：完全在本地映射 ISO 码与常见节点地名，绝不发起任何外部请求。
enum RegionFlag {
    private static let isoAliases: [String: String] = [
        "UK": "GB", "ENG": "GB", "ENGLAND": "GB",
        "USA": "US", "AMERICA": "US",
        "HKG": "HK", "TWN": "TW", "SGP": "SG", "JPN": "JP", "KOR": "KR",
        "DEU": "DE", "FRA": "FR", "CAN": "CA", "AUS": "AU", "NLD": "NL",
        "IND": "IN", "RUS": "RU", "TUR": "TR", "MYS": "MY", "THA": "TH",
        "VNM": "VN", "PHL": "PH", "IDN": "ID", "CHE": "CH", "SWE": "SE",
        "ITA": "IT", "ESP": "ES", "BRA": "BR", "ARG": "AR", "ARE": "AE",
        "IRL": "IE", "POL": "PL", "FIN": "FI", "NOR": "NO", "MAC": "MO",
        "NZL": "NZ", "CHN": "CN", "ISR": "IL", "ZAF": "ZA", "MEX": "MX",
        "AUT": "AT", "BEL": "BE", "DNK": "DK", "PRT": "PT", "UKR": "UA"
    ]

    private static let keywords: [(String, String)] = [
        ("新加坡", "SG"), ("狮城", "SG"), ("singapore", "SG"),
        ("香港", "HK"), ("hong kong", "HK"), ("hongkong", "HK"),
        ("台湾", "TW"), ("台灣", "TW"), ("台北", "TW"), ("高雄", "TW"), ("新北", "TW"), ("taiwan", "TW"),
        ("日本", "JP"), ("东京", "JP"), ("東京", "JP"), ("大阪", "JP"), ("埼玉", "JP"), ("名古屋", "JP"), ("福冈", "JP"), ("japan", "JP"), ("tokyo", "JP"), ("osaka", "JP"),
        ("美国", "US"), ("美國", "US"), ("洛杉矶", "US"), ("硅谷", "US"), ("圣何塞", "US"), ("西雅图", "US"), ("纽约", "US"), ("芝加哥", "US"), ("达拉斯", "US"), ("凤凰城", "US"), ("华盛顿", "US"), ("迈阿密", "US"), ("united states", "US"), ("los angeles", "US"), ("san jose", "US"), ("seattle", "US"), ("silicon", "US"),
        ("英国", "GB"), ("英國", "GB"), ("伦敦", "GB"), ("倫敦", "GB"), ("united kingdom", "GB"), ("london", "GB"), ("britain", "GB"),
        ("韩国", "KR"), ("韓國", "KR"), ("首尔", "KR"), ("首爾", "KR"), ("春川", "KR"), ("korea", "KR"), ("seoul", "KR"),
        ("德国", "DE"), ("德國", "DE"), ("法兰克福", "DE"), ("柏林", "DE"), ("germany", "DE"), ("frankfurt", "DE"),
        ("法国", "FR"), ("法國", "FR"), ("巴黎", "FR"), ("france", "FR"), ("paris", "FR"),
        ("加拿大", "CA"), ("多伦多", "CA"), ("温哥华", "CA"), ("蒙特利尔", "CA"), ("canada", "CA"), ("toronto", "CA"), ("vancouver", "CA"),
        ("澳大利亚", "AU"), ("澳洲", "AU"), ("悉尼", "AU"), ("墨尔本", "AU"), ("australia", "AU"), ("sydney", "AU"),
        ("荷兰", "NL"), ("荷蘭", "NL"), ("阿姆斯特丹", "NL"), ("netherlands", "NL"), ("amsterdam", "NL"),
        ("印度", "IN"), ("孟买", "IN"), ("新德里", "IN"), ("india", "IN"), ("mumbai", "IN"),
        ("俄罗斯", "RU"), ("俄羅斯", "RU"), ("莫斯科", "RU"), ("russia", "RU"), ("moscow", "RU"),
        ("土耳其", "TR"), ("伊斯坦布尔", "TR"), ("turkey", "TR"), ("istanbul", "TR"),
        ("马来西亚", "MY"), ("馬來西亞", "MY"), ("吉隆坡", "MY"), ("malaysia", "MY"),
        ("泰国", "TH"), ("泰國", "TH"), ("曼谷", "TH"), ("thailand", "TH"), ("bangkok", "TH"),
        ("越南", "VN"), ("胡志明", "VN"), ("河内", "VN"), ("vietnam", "VN"),
        ("菲律宾", "PH"), ("菲律賓", "PH"), ("马尼拉", "PH"), ("philippines", "PH"),
        ("印尼", "ID"), ("印度尼西亚", "ID"), ("雅加达", "ID"), ("indonesia", "ID"),
        ("瑞士", "CH"), ("苏黎世", "CH"), ("switzerland", "CH"), ("zurich", "CH"),
        ("瑞典", "SE"), ("斯德哥尔摩", "SE"), ("sweden", "SE"),
        ("意大利", "IT"), ("米兰", "IT"), ("italy", "IT"), ("milan", "IT"),
        ("西班牙", "ES"), ("马德里", "ES"), ("spain", "ES"),
        ("巴西", "BR"), ("圣保罗", "BR"), ("brazil", "BR"),
        ("阿根廷", "AR"), ("argentina", "AR"),
        ("阿联酋", "AE"), ("迪拜", "AE"), ("dubai", "AE"), ("uae", "AE"),
        ("爱尔兰", "IE"), ("都柏林", "IE"), ("ireland", "IE"), ("dublin", "IE"),
        ("波兰", "PL"), ("华沙", "PL"), ("poland", "PL"),
        ("芬兰", "FI"), ("赫尔辛基", "FI"), ("finland", "FI"),
        ("挪威", "NO"), ("奥斯陆", "NO"), ("norway", "NO"),
        ("澳门", "MO"), ("澳門", "MO"), ("macau", "MO"), ("macao", "MO"),
        ("新西兰", "NZ"), ("新西蘭", "NZ"), ("奥克兰", "NZ"), ("new zealand", "NZ"),
        ("以色列", "IL"), ("israel", "IL"),
        ("南非", "ZA"), ("south africa", "ZA"),
        ("墨西哥", "MX"), ("mexico", "MX"),
        ("奥地利", "AT"), ("维也纳", "AT"), ("austria", "AT"),
        ("比利时", "BE"), ("布鲁塞尔", "BE"), ("belgium", "BE"),
        ("丹麦", "DK"), ("哥本哈根", "DK"), ("denmark", "DK"),
        ("葡萄牙", "PT"), ("里斯本", "PT"), ("portugal", "PT"),
        ("乌克兰", "UA"), ("基辅", "UA"), ("ukraine", "UA"),
        ("中国", "CN"), ("中國", "CN"), ("大陆", "CN"), ("china", "CN")
    ]

    private static let validISO: Set<String> = [
        "SG","HK","TW","JP","US","GB","KR","DE","FR","CA","AU","NL","IN","RU","TR",
        "MY","TH","VN","PH","ID","CH","SE","IT","ES","BR","AR","AE","IE","PL","FI",
        "NO","MO","NZ","IL","ZA","MX","AT","BE","DK","PT","UA","CN","CZ","GR","HU",
        "RO","CL","CO","PE","KZ","PK","BD","EG","NG","SA","BG","HR","SK","SI","LV",
        "LT","EE","IS","LU","MT","CY","KH","LA","MM","BN","NP","LK","QA","KW","OM"
    ]

    /// 将 2 字母 ISO 国家码转为原生 Unicode 旗帜标识。
    static func emoji(forISO code: String) -> String? {
        let up = code.uppercased()
        let resolved = isoAliases[up] ?? up
        guard resolved.count == 2, validISO.contains(resolved) else { return nil }
        return countryFlag(resolved)
    }

    /// 归属地来自明确的地区码，支持节点名称识别列表以外的国家和地区。
    static func countryFlag(_ code: String) -> String? {
        guard code.count == 2, Locale.Region(code).isISORegion else { return nil }
        var scalars = String.UnicodeScalarView()
        for ch in code.unicodeScalars {
            guard ch.value >= 65 && ch.value <= 90,
                  let indicator = UnicodeScalar(0x1F1E6 + (ch.value - 65)) else { return nil }
            scalars.append(indicator)
        }
        return String(scalars)
    }

    /// 如果字符串本身已包含区域指示符旗帜，提取首个旗帜。
    private static func embeddedFlag(in text: String) -> String? {
        let scalars = Array(text.unicodeScalars)
        guard scalars.count >= 2 else { return nil }
        for i in 0..<(scalars.count - 1) {
            let a = scalars[i].value, b = scalars[i + 1].value
            if (0x1F1E6...0x1F1FF).contains(a) && (0x1F1E6...0x1F1FF).contains(b) {
                return String(String.UnicodeScalarView([scalars[i], scalars[i + 1]]))
            }
        }
        return nil
    }

    /// 根据节点的 region 与名称返回对应国家/地区旗帜图标。
    static func flag(region: String = "", name: String = "") -> String? {
        if let f = embeddedFlag(in: name) { return f }
        let r = region.trimmingCharacters(in: .whitespacesAndNewlines)
        if !r.isEmpty {
            if let f = emoji(forISO: r) { return f }
            let low = r.lowercased()
            for (k, iso) in keywords where low.contains(k) {
                if let f = emoji(forISO: iso) { return f }
            }
        }
        let lowName = name.lowercased()
        for (k, iso) in keywords where lowName.contains(k) {
            if let f = emoji(forISO: iso) { return f }
        }
        // 识别独立词边界中的 2 字母代码（如 "SG 01" / "[JP]" / "US-02"）
        let tokens = name.uppercased().split { !$0.isLetter }
        for token in tokens where token.count == 2 || token.count == 3 {
            if let f = emoji(forISO: String(token)) { return f }
        }
        return nil
    }

    /// 剥离节点名开头已自带的重复国旗 emoji，避免在带图标的控件中重复显示两面国旗。
    static func cleanTitle(_ name: String) -> String {
        var scalars = Array(name.unicodeScalars)
        while scalars.count >= 2,
              (0x1F1E6...0x1F1FF).contains(scalars[0].value),
              (0x1F1E6...0x1F1FF).contains(scalars[1].value) {
            scalars.removeFirst(2)
            while let first = scalars.first, CharacterSet.whitespaces.contains(first) {
                scalars.removeFirst()
            }
        }
        let cleaned = String(String.UnicodeScalarView(scalars)).trimmingCharacters(in: .whitespaces)
        return cleaned.isEmpty ? name : cleaned
    }
}

/// 节点/国家旗帜徽章视图：优先显示原生高清国旗图标，未识别国家时优雅回退为柔和球体图标。
struct RegionFlagView: View {
    let region: String
    let name: String
    var size: CGFloat = 15
    var fallbackSymbol: String = "globe"
    var fallbackColor: Color = Ink.soft

    var body: some View {
        if let flag = RegionFlag.flag(region: region, name: name) {
            Text(flag)
                .font(.system(size: size))
                .frame(width: size + 4, height: size + 2, alignment: .center)
                .accessibilityHidden(true)
        } else if !fallbackSymbol.isEmpty {
            Image(systemName: fallbackSymbol)
                .font(.system(size: max(11, size - 3), weight: .medium))
                .foregroundStyle(fallbackColor)
                .frame(width: size + 4, height: size + 2, alignment: .center)
                .accessibilityHidden(true)
        }
    }
}

/// 全局一键浅色/深色外观切换组件：同步侧边栏、菜单栏控制中心与设置页偏好，右键可随时切回「跟随系统」。
struct AppearanceQuickToggle: View {
    enum Style { case pill, icon }
    @EnvironmentObject var core: Core
    @Environment(\.colorScheme) private var scheme
    var style: Style = .pill

    private var pref: String {
        let v = core.preferences.string("appearance")
        return v.isEmpty ? "system" : v
    }
    private var isDarkEffective: Bool {
        pref == "dark" || (pref == "system" && scheme == .dark)
    }

    var body: some View {
        Group {
            switch style {
            case .pill:
                HStack(spacing: 2) {
                    segment(symbol: "sun.max.fill", active: !isDarkEffective, label: "浅色外观") {
                        core.setPreference("appearance", "light")
                    }
                    segment(symbol: "moon.fill", active: isDarkEffective, label: "深色外观") {
                        core.setPreference("appearance", "dark")
                    }
                }
                .padding(2)
                .background(Ink.stroke.opacity(0.55), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                .help(pref == "system" ? "当前跟随系统外观 · 点击切换浅色/深色，右键可恢复跟随系统" : "点击一键切换浅色/深色，右键可恢复跟随系统")
            case .icon:
                Button {
                    core.setPreference("appearance", isDarkEffective ? "light" : "dark")
                } label: {
                    Image(systemName: isDarkEffective ? "sun.max.fill" : "moon.fill")
                        .font(.system(size: 12, weight: .medium))
                }
                .buttonStyle(GhostButtonStyle(compact: true))
                .help(isDarkEffective ? "切换为浅色外观（右键可跟随系统）" : "切换为深色外观（右键可跟随系统）")
            }
        }
        .contextMenu {
            Button { core.setPreference("appearance", "system") } label: {
                Label("跟随系统外观", systemImage: pref == "system" ? "checkmark" : "circle.lefthalf.filled")
            }
            Button { core.setPreference("appearance", "light") } label: {
                Label("浅色外观", systemImage: pref == "light" ? "checkmark" : "sun.max")
            }
            Button { core.setPreference("appearance", "dark") } label: {
                Label("深色外观", systemImage: pref == "dark" ? "checkmark" : "moon")
            }
        }
    }

    private func segment(symbol: String, active: Bool, label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(active ? (isDarkEffective ? Ink.indigo : Ink.blue) : Ink.soft)
                .frame(width: 24, height: 22)
                .background(active ? Ink.page : .clear, in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                .shadow(color: active ? Color.black.opacity(0.08) : .clear, radius: 1.5, x: 0, y: 0.5)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
    }
}

/// 统一可折叠高级选项卡片：保持高频表单极简清爽，进阶选项一键展开。
struct CollapsibleSection<Content: View>: View {
    let title: String
    let summary: String
    @Binding var isExpanded: Bool
    let content: Content
    @ViewState private var hovering = false

    init(_ title: String, summary: String = "", isExpanded: Binding<Bool>, @ViewBuilder content: () -> Content) {
        self.title = title
        self.summary = summary
        self._isExpanded = isExpanded
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(.easeInOut(duration: 0.16)) { isExpanded.toggle() }
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(Ink.soft)
                        .frame(width: 12)
                    Text(title).font(TypeScale.name.font).foregroundStyle(Ink.primary)
                    if !summary.isEmpty && !isExpanded {
                        Text(summary).font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1).truncationMode(.tail)
                    }
                    Spacer(minLength: 4)
                }
                .padding(.horizontal, 12).padding(.vertical, 9)
                .background(hovering ? Ink.stroke.opacity(0.45) : Ink.subtle, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).strokeBorder(Ink.stroke, lineWidth: 1))
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .onHover { hovering = $0 }

            if isExpanded {
                VStack(alignment: .leading, spacing: 12) {
                    content
                }
                .padding(.top, 12)
                .padding(.horizontal, 12)
                .padding(.bottom, 12)
                .background(Ink.subtle.opacity(0.55), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Ink.stroke.opacity(0.85), lineWidth: 1))
                .padding(.top, 6)
            }
        }
    }
}
