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
    var title:String
    var arrow:Bool
    var action:()->Void
    init(_ title:String,arrow:Bool=false,action:@escaping ()->Void) {self.title=title;self.arrow=arrow;self.action=action}
    var body:some View {
        Button(action:action) {
            HStack(spacing:6) {
                Text(title)
                if arrow {Image(systemName:"chevron.right").font(.system(size:10,weight:.medium))}
            }.padding(.vertical,4).foregroundStyle(Ink.blue).contentShape(Rectangle())
        }.buttonStyle(.plain).font(TypeScale.action.font)
    }
}
struct IconButton:View {
    var icon,title:String
    var action:()->Void
    init(_ icon:String,_ title:String,action:@escaping ()->Void) {self.icon=icon;self.title=title;self.action=action}
    var body:some View {
        Button(action:action) {Image(systemName:icon).font(.system(size:13)).frame(minWidth:22,minHeight:24).contentShape(Rectangle())}
            .accessibilityLabel(title).help(title).buttonStyle(.borderless)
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
            if let action { Button(actionTitle,action:action).controlSize(.large).buttonStyle(.borderedProminent).padding(.top,8) }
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
    var body:some View {
        let error = !core.issue.isEmpty
        let value = error ? core.issue:core.notice
        if !value.isEmpty {
            let color=error ? Ink.amber:Ink.teal
            HStack(spacing:8) {
                Image(systemName:error ? "exclamationmark.triangle":"checkmark.circle")
                Text(value).font(TypeScale.note.font).lineSpacing(2).fixedSize(horizontal:false,vertical:true)
                Spacer(minLength:4)
                if core.recovery {LinkButton("核对范围"){nav.edit(.company)}}
                if !error && core.updates.busy && core.updates.status==value {
                    LinkButton("稍后更新"){core.updates.cancel()}
                } else {
                    IconButton("xmark","关闭提示"){core.clearMessages()}
                }
            }.foregroundStyle(color).padding(.horizontal,12).padding(.vertical,6)
                .background(color.opacity(0.07),in:RoundedRectangle(cornerRadius:7))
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
            Button(label,action:save).buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(disabled)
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
                .onGeometryChange(for:CGFloat.self) {ceil($0.size.height)} action:{ next in
                    if next>0 && next != height { height=next }
                }
        }.scrollBounceBehavior(.basedOnSize)
            .frame(width:FormMetrics.width,height:min(limit,height)).controlSize(.regular).background(Ink.page)
    }
}
extension View {
    func cell(_ w:CGFloat?=nil,_ a:Alignment = .leading)->some View {
        lineLimit(1).truncationMode(.middle).frame(minWidth:w,maxWidth:w ?? .infinity,alignment:a)
    }
    func rowsStyle(_ chosen:Bool=false)->some View {
        self.padding(.horizontal,10).padding(.vertical,9).background(chosen ? Ink.active : Color.clear,in:RoundedRectangle(cornerRadius:6))
            .contentShape(Rectangle())
    }
    func formLayout()->some View {
        modifier(FormLayout())
    }
    func selectStyle()->some View {toggleStyle(.switch).controlSize(.small)}
}
