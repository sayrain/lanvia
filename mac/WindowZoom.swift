import AppKit
import SwiftUI

private struct ZoomKey:EnvironmentKey {static let defaultValue:CGFloat=1}
extension EnvironmentValues {
    var interfaceZoom:CGFloat {
        get { self[ZoomKey.self] }
        set { self[ZoomKey.self]=newValue }
    }
}

// Supply logical dimensions to the child. Scaling alone would leave the old
// intrinsic size in the parent and clip native fields and their hit targets.
private struct ScaleLayout:Layout {
    let factor:CGFloat
    private func logical(_ proposal:ProposedViewSize)->ProposedViewSize {
        ProposedViewSize(width:proposal.width.map{$0/factor},height:proposal.height.map{$0/factor})
    }
    func sizeThatFits(proposal:ProposedViewSize,subviews:Subviews,cache:inout ())->CGSize {
        guard let child=subviews.first else {return .zero}
        let size=child.sizeThatFits(logical(proposal))
        return CGSize(width:ceil(size.width*factor),height:ceil(size.height*factor))
    }
    func placeSubviews(in bounds:CGRect,proposal:ProposedViewSize,subviews:Subviews,cache:inout ()) {
        subviews.first?.place(at:bounds.origin,anchor:.topLeading,proposal:logical(ProposedViewSize(bounds.size)))
    }
}

private struct ProportionalScale:ViewModifier {
    @ObservedObject var zoom:WindowZoom
    func body(content:Content)->some View {
        ScaleLayout(factor:zoom.factor) {
            content.environment(\.interfaceZoom,zoom.factor).scaleEffect(zoom.factor,anchor:.topLeading)
        }
    }
}
extension View {
    func scaledInterface(_ zoom:WindowZoom)->some View {modifier(ProportionalScale(zoom:zoom))}
}

@MainActor final class WindowZoom:NSObject,ObservableObject {
    static let steps=[80,90,100,110,125,150]
    static let base=NSSize(width:912,height:614)
    @Published private(set) var factor:CGFloat=1
    @Published private(set) var percent=100
    private var reference:NSSize?
    private var lastApplied:NSSize?
    private var applying=false
    private var requested:Int?
    private var revision=0
    private weak var menuTitle:NSMenuItem?
    private weak var app:Delegate?

    func install(in menu:NSMenu,app:Delegate) {
        self.app=app
        menu.addItem(.separator())
        func item(_ title:String,_ key:String,_ tag:Int)->NSMenuItem{
            let entry=menu.addItem(withTitle:title,action:#selector(change(_:)),keyEquivalent:key)
            entry.target=self
            entry.tag=tag
            return entry
        }
        _=item("放大","+",1)
        let alias=item("放大","=",1)
        alias.isHidden=true
        alias.allowsKeyEquivalentWhenHidden=true
        _=item("缩小","-",-1)
        _=item("实际大小","0",100)
        let presets=NSMenu(title:"缩放比例")
        for n in Self.steps {
            let choice=presets.addItem(withTitle:"\(n)%",action:#selector(change(_:)),keyEquivalent:"")
            choice.target=self
            choice.tag=n
            choice.state=n==percent ? .on:.off
        }
        let root=NSMenuItem(title:"缩放比例　100%",action:nil,keyEquivalent:"")
        root.submenu=presets
        menuTitle=root
        menu.addItem(root)
    }
    private func options(for screen:NSScreen?)->[Int] {
        guard let display=screen?.visibleFrame.size else {return Self.steps}
        let fit=Self.steps.filter { level in
            let f=CGFloat(level)/100
            return ceil(Self.base.width*f)<=display.width && ceil(Self.base.height*f)<=display.height
        }
        return fit.isEmpty ? [Self.steps[0]]:fit
    }
    var availableSteps:[Int] {
        options(for:app?.window?.screen ?? NSScreen.main)
    }
    func setLevel(_ value:Int) {
        guard let app,app.core.ready,!app.core.recovery else {return}
        let available=options(for:app.window?.screen ?? NSScreen.main)
        guard available.contains(value),value != (requested ?? percent) else {return}
        requested=value
        revision &+= 1
        app.core.setPreference("zoom",value){[weak self,revision] _ in
            if self?.revision==revision {self?.requested=nil}
        }
    }
    private func target(_ item:NSMenuItem)->Int? {
        guard let app,app.core.ready,!app.core.recovery else {return nil}
        let available=options(for:app.window?.screen ?? NSScreen.main)
        let position=requested ?? percent
        switch item.tag {
        case 1:return available.first{$0>position}
        case -1:return available.last{$0<position}
        default:return available.contains(item.tag) ? item.tag:nil
        }
    }
    @objc func change(_ item:NSMenuItem) {
        guard let app,let value=target(item),value != (requested ?? percent) else {return}
        requested=value
        revision &+= 1
        app.core.setPreference("zoom",value){[weak self,revision] _ in
            if self?.revision==revision {self?.requested=nil}
        }
    }
    var minimum:NSSize {
        NSSize(width:ceil(Self.base.width*factor),height:ceil(Self.base.height*factor))
    }
    func sync() {
        guard !applying,let app,let window=app.window,let display=window.screen ?? NSScreen.main else {return}
        let preferred=app.core.preferences.known("zoom") ?? 100
        let available=options(for:display)
        let value=available.last(where:{$0<=preferred}) ?? available.first ?? 100
        guard percent != value else {return}
        applying=true
        defer {applying=false}
        let area=display.visibleFrame
        let before=window.frame
        let full=window.styleMask.contains(.fullScreen)
        // Keep an unrounded reference, including across a screen-edge clamp.
        if !full && (reference==nil || before.size != lastApplied) {
            reference=NSSize(width:before.width/factor,height:before.height/factor)
        }
        percent=value
        factor=CGFloat(value)/100
        menuTitle?.title="缩放比例　\(value)%"
        for entry in menuTitle?.submenu?.items ?? [] {entry.state=entry.tag==value ? .on:.off}
        window.minSize=minimum
        if !full,let base=reference {
            let w=min(area.width,max(minimum.width,round(base.width*factor)))
            let h=min(area.height,max(minimum.height,round(base.height*factor)))
            let x=min(area.maxX-w,max(area.minX,round(before.midX-w/2)))
            let y=min(area.maxY-h,max(area.minY,round(before.midY-h/2)))
            window.setFrame(NSRect(x:x,y:y,width:w,height:h),display:true)
            lastApplied=window.frame.size
        }
        app.auth.rescale()
        app.statusPopover.rescale()
        if let sheet=window.attachedSheet,let content=sheet.contentView {
            DispatchQueue.main.async {
                content.layoutSubtreeIfNeeded()
                let fit=content.fittingSize
                if fit.width>0 && fit.height>0 {
                    let clamped=NSSize(width:min(area.width-24,ceil(fit.width)),height:min(area.height-48,ceil(fit.height)))
                    sheet.setContentSize(clamped)
                }
            }
        }
    }
}
extension WindowZoom:NSMenuItemValidation {
    func validateMenuItem(_ menuItem:NSMenuItem)->Bool {target(menuItem) != nil}
}
