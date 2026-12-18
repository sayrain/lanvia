
import SwiftUI

/// Each preview is for a specific TCP destination, not a regional promise.
/// A rule's target may itself be a group that ultimately selects DIRECT.
@MainActor
struct RoutePreview {
    let example,title,icon,host,output,detail,reason,rule,symbol,group:String
    let color:Color
    let destination:Fields
    var isNode:Bool {symbol=="point.3.connected.trianglepath.dotted"}
    init(_ row:Fields,core:Core) {
        example=row.string("example")
        let company=example=="company"
        let on=core.phase == .connected
        let meta=["international":("国外网站","globe"),"domestic":("国内网站","mappin.and.ellipse"),
                  "lan":("局域网","desktopcomputer"),"company":("公司内网","building.2")][example]
        title=meta?.0 ?? "目标"
        icon=meta?.1 ?? "network"
        let d=row.object("destination")
        destination=d
        let address=d.string("host").isEmpty ? d.string("ip"):d.string("host")
        host=address.isEmpty ? (core.current.isEmpty ? "未配置 VPN":core.activeProfile.label):address
        let candidate=row.strings("candidates").first ?? ""
        let target=row.string("target")
        let matched=row.string("rule")
        let node=core.index.entries[candidate] ?? [:]
        let groupRow=core.index.entries[target] ?? [:]
        let hasGroup = !groupRow.strings("members").isEmpty
        group=hasGroup ? target:""
        let provisional=row.bool("needsIP")
        let source=row.string("source")
        let origin=["local":"本地规则","system":"内置规则","company":"公司范围","gateway":"网关授权"][source] ?? "订阅规则"
        let normal=["LAN":"局域网直连","DOMESTIC CN":"国内直连","DEFAULT":"默认策略",
                    "DIRECT":"直连模式","GLOBAL":"全局模式","MATCH":"其余流量"][matched] ?? origin
        let why=hasGroup ? "策略组 · "+groupRow.label:normal
        let parts=matched.split(separator:" ",maxSplits:1)
        let labels=["DOMAIN-SUFFIX":"域名后缀","DOMAIN":"域名","DOMAIN-KEYWORD":"关键词","IP-CIDR":"网段","IP-RANGE":"IP 范围","PROCESS-NAME":"进程","GEOIP":"IP 地区"]
        let decoded=parts.count==2 ? (labels[String(parts[0])].map{$0+" "+parts[1]} ?? matched):matched
        let sub=provisional ? "解析 IP 后可能变化":source=="system" ? "":matched=="MATCH" ? origin+" · 其余流量":decoded
        let prefix=provisional ? "预计":""
        if company && address.isEmpty {
            output=on ? "企业 VPN":"按分流规则"
            detail=on ? "仅限公司网络范围":core.nodes.isEmpty || core.mode=="direct" ? "当前不走 VPN":"可直连或走订阅节点"
            symbol=on ? "lock.fill":"arrow.triangle.branch"
            color=on ? Ink.teal:Ink.primary
            reason="VPN "+core.phase.label
            rule=on ? "按授权范围访问":"连接后优先走 VPN"
            return
        }
        if company {
            reason="VPN "+core.phase.label
            rule=provisional ? sub:why
        } else if example=="international",candidate=="DIRECT",matched=="DEFAULT",core.nodes.isEmpty {
            reason=core.feeds.isEmpty ? "未导入订阅":"暂无可用节点"
            rule=provisional ? sub:""
        } else {
            reason=why
            rule=sub
        }
        switch candidate {
        case "DIRECT":
            output=prefix+"直连"; detail="使用当前网络"; symbol="arrow.right"; color=Ink.primary
        case "VPN":
            output=prefix+"走企业 VPN"; detail=core.activeProfile.label; symbol="lock.fill"; color=Ink.teal
        case "REJECT":
            output=prefix+"阻断";detail="不建立连接";symbol="nosign";color=Ink.amber
        case "":
            output="出口不可用";detail="请检查策略";symbol="exclamationmark.circle";color=Ink.amber
        default:
            output=prefix+"走订阅节点";detail=node.label.isEmpty ? core.name(candidate):node.label
            symbol="point.3.connected.trianglepath.dotted";color=Ink.blue
        }
    }
}

struct RouteSummary:View {
    var compact=false
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    var body:some View {
        let previews=core.state.rows("projections")
        let rows=previews.contains{$0.string("example")=="company"} ? previews:previews+[["example":"company"]]
        VStack(alignment:.leading,spacing:3) {
            HStack(spacing:16) {
                GroupTitle("分流预览",core.networkActive ? "按示例地址预判":"仅为示例，系统代理和 TUN 均已关闭")
                Spacer(minLength:0)
                LinkButton("查域名或 IP"){nav.test()}
                LinkButton("实际连接",arrow:true){nav.connectionSearch="";nav.page = .connections}
            }.padding(.bottom,compact ? 4:10)
            ForEach(rows,id:\.exampleKey) {row in
                line(RoutePreview(row,core:core))
            }
            if !core.lastError.isEmpty && core.phase == .error {Hint(core.lastError,true).padding(.top,5)}
            if core.phase == .connected && !core.networkActive {Hint("VPN 已连接。开启系统代理或 TUN 后，Lanvia 才能接管应用流量。",true)}
        }
    }
    func line(_ row:RoutePreview)->some View {
        HStack(spacing:12){
            HStack(spacing:10){
                Image(systemName:row.icon).font(.system(size:15,weight:.medium)).foregroundStyle(Ink.soft)
                    .frame(width:32,height:32).background(Ink.subtle,in:RoundedRectangle(cornerRadius:9))
                NameDetail(row.title,row.host)
            }.frame(minWidth:150,maxWidth:228,alignment:.leading)
            HStack(spacing:9){
                Image(systemName:row.symbol).frame(width:17).foregroundStyle(row.color==Ink.primary ? Ink.soft:row.color)
                NameDetail(row.output,row.detail,row.color)
            }.frame(minWidth:154,maxWidth:.infinity,alignment:.leading)
            NameDetail(row.reason,row.rule,Ink.soft).frame(minWidth:128,maxWidth:195,alignment:.leading)
            action(row).frame(width:86,alignment:.trailing)
        }.frame(minHeight:compact ? 48:58)
        .contentShape(Rectangle()).contextMenu {
            if !row.destination.isEmpty {
                Button("查看 \(row.host) 的匹配规则"){nav.test(row.destination)}
                Button("筛选实际连接"){nav.connectionSearch=row.host;nav.page = .connections}
            }
            if row.example=="company" {
                Button("管理企业 VPN"){nav.page = .vpn}
                Button("编辑公司网络范围…"){nav.edit(.company)}
                if core.phase == .connected {Button("重新认证…"){nav.signIn(core.activeProfile,"reconnect")}}
            } else {
                Button("查看分流规则"){nav.page = .rules}
            }
        }
    }
    @ViewBuilder func action(_ row:RoutePreview)->some View {
        if row.example=="company" {VPNAction()}
        else if row.example=="international",core.nodes.isEmpty {
            LinkButton(core.feeds.isEmpty ? "导入订阅":"管理订阅"){
                if core.feeds.isEmpty {nav.edit(.feed)} else {nav.page = .subscriptions}
            }
        } else if row.isNode || !row.group.isEmpty || (row.example=="international" && core.mode=="direct") {
            LinkButton(row.isNode ? "查看节点":"查看策略"){
                nav.selectedGroup=row.group;nav.page = .proxy
            }
        } else {
            LinkButton("匹配详情"){nav.test(row.destination)}
        }
    }
}
private extension Dictionary where Key==String, Value==Any {
    var exampleKey:String {string("example")}
}
