import SwiftUI
import AppKit

struct NetworkSwitches:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    var body:some View {
        HStack(spacing:20) {
            HStack(spacing:8) {
                Text("系统代理")
                if core.proxyChanging {ProgressView().controlSize(.small)}
                Toggle("系统代理",isOn:Binding(get:{core.systemProxy},set:{ if core.canToggleSystemProxy {core.handleSystemProxyControl(enable:$0,navigation:nav)} }))
                    .labelsHidden().selectStyle().disabled(!core.canToggleSystemProxy)
                    .help(core.canCleanStaleProxy ? "前往设置检查系统代理残留" : (core.needsProxyRecovery ? "重试恢复系统代理" : "接管遵循系统代理的应用。要接管 UDP 和终端流量，请开启 TUN。"))
            }
            HStack(spacing:8) {
                Text("TUN")
                if core.tunChanging {
                    ProgressView().controlSize(.small)
                    Text(core.tunnelProgress).font(TypeScale.note.font).foregroundStyle(core.tunRefreshing ? Ink.amber : Ink.soft)
                }
                Toggle("TUN",isOn:Binding(get:{core.tun},set:{core.toggleTunnel($0,navigation:nav)}))
                    .labelsHidden().selectStyle().disabled(!core.canToggleTunnel)
                    .help(core.tunnelHelp)
            }
        }.fixedSize()
    }
}

struct VPNAction:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    var profile:Fields=[:]
    var compact:Bool=false
    var body:some View {
        let baseDisabled = !core.ready || core.recovery || (core.tunChanging && !(core.tunRefreshing && core.isBusy))
        let connectDisabled = !core.ready || core.recovery || core.tunChanging
        Group {
            switch core.phase {
            case .otp where core.tunRefreshing:
                Button("取消"){core.send("disconnect")}.disabled(baseDisabled)
            case .otp:
                Button(core.awaitingMessage ? "输入验证码":"输入口令"){nav.closeMenu?();nav.enterCode?()}
                    .buttonStyle(PrimaryButtonStyle(compact:compact,accent:Ink.indigoFill))
                    .disabled(baseDisabled)
            case .connecting:
                Button("取消"){core.send("disconnect")}.disabled(baseDisabled)
            case .connected:
                Button("断开"){core.send("disconnect")}.disabled(baseDisabled)
            default:
                let p=profile.isEmpty ? core.activeProfile : profile
                if core.effectivePhase == .error && !p.isEmpty {
                    HStack(spacing: compact ? 6 : 8) {
                        if compact {
                            Button("断开"){core.send("disconnect")}
                                .buttonStyle(GhostButtonStyle(compact:true))
                                .disabled(!core.ready)
                                .help("断开并清除连接异常状态")
                        } else {
                            Button("断开"){core.send("disconnect")}
                                .disabled(!core.ready)
                                .help("断开并清除连接异常状态")
                        }
                        Button("重新连接") {nav.signIn(p)}
                            .buttonStyle(PrimaryButtonStyle(compact:compact,accent:Ink.indigoFill))
                            .disabled(connectDisabled)
                    }
                } else {
                    Button(p.isEmpty ? "添加配置" : "连接") {nav.signIn(p)}
                        .buttonStyle(PrimaryButtonStyle(compact:compact,accent:Ink.indigoFill))
                        .disabled(connectDisabled)
                }
            }
        }
    }
}
struct RateReadout:View {
    var data:Fields
    var compact=false
    var body:some View {
        HStack(spacing:compact ? 12:30) {
            rate("down",Ink.blue)
            if compact {Spacer(minLength:4)}
            rate("up",Ink.teal)
        }
    }
    func rate(_ key:String,_ color:Color)->some View {
        let f=Format.value(data.object("rate").number(key))
        return HStack(alignment:.firstTextBaseline,spacing:5) {
            Image(systemName:key=="down" ? "arrow.down":"arrow.up").font(.system(size:15,weight:.medium))
            Text(f.amount).font(compact ? TypeScale.metric.font:TypeScale.rate.font)
            Text(f.unit+"/s").font(TypeScale.note.font).foregroundStyle(Ink.soft)
        }.lineLimit(1).foregroundStyle(color).accessibilityElement(children:.combine).accessibilityLabel((key=="down" ? "下载 ":"上传 ")+f.amount+" "+f.unit+"/s")
    }
}
struct RateGraph:View {
    var samples:[SpeedSample]
    var height:CGFloat?=148
    @Environment(\.colorScheme) private var scheme
    var body:some View {
        let peak=max(1,samples.reduce(0){max($0,$1.up,$1.down)})
        let step=pow(1024.0,Double(min(6,Int(log(Double(peak))/log(1024)))))
        let maximum=max(1,ceil(Double(peak)/step*1.1))
        let unit=Format.value(peak).unit
        VStack(spacing:6){
            Canvas { context,size in
                for y in [0.0,size.height*0.33,size.height*0.67,size.height] {
                    var p=Path()
                    p.move(to:CGPoint(x:0,y:y))
                    p.addLine(to:CGPoint(x:size.width,y:y))
                    context.stroke(p,with:.color(Ink.stroke.opacity(0.75)),style:StrokeStyle(lineWidth:1,dash:y==size.height ? []:[3,3]))
                }
                guard let last=samples.last else {return}
                for upload in [false,true] {
                    let color=upload ? Ink.teal:Ink.blue
                    var line=Path()
                    var previous:SpeedSample?
                    var start=0.0
                    var end=CGPoint.zero
                    func draw(_ context:inout GraphicsContext) {
                        var area=line
                        area.addLine(to:CGPoint(x:end.x,y:size.height))
                        area.addLine(to:CGPoint(x:start,y:size.height))
                        area.closeSubpath()
                        context.fill(area,with:.linearGradient(Gradient(colors:[color.opacity(0.20),color.opacity(0.01)]),startPoint:.zero,endPoint:CGPoint(x:0,y:size.height)))
                        context.stroke(line,with:.color(color),style:StrokeStyle(lineWidth:2.0,lineCap:.round,lineJoin:.round))
                    }
                    for sample in samples {
                        let x=size.width*(1-Double(last.at-sample.at)/60)
                        let y=size.height*(1-Double(upload ? sample.up:sample.down)/(step*maximum))
                        let point=CGPoint(x:x,y:y)
                        if let prior=previous,sample.at-prior.at<=2 {
                            line.addLine(to:point)
                        } else {
                            if previous != nil {draw(&context);line=Path()}
                            start=x
                            line.move(to:point)
                        }
                        end=point
                        previous=sample
                    }
                    draw(&context)
                    context.fill(Path(ellipseIn:CGRect(x:end.x-3,y:end.y-3,width:6,height:6)),with:.color(color))
                }
            }.padding(.vertical,6).frame(height:height).frame(minHeight:48)
            HStack {
                Text("60 秒前");Spacer();Text("30 秒");Spacer();Text("现在 · 峰值 \(Format.decimal(maximum,0)) \(unit)/s")
            }.font(TypeScale.caption.font).foregroundStyle(Ink.soft)
        }.accessibilityElement(children:.ignore).accessibilityLabel("60 秒上传和下载趋势，单位为 \(unit)/s，未采样时段留空")
    }
}
