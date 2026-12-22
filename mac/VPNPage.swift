import SwiftUI

struct VPNPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var meter:TrafficData
    @EnvironmentObject var nav:Navigation
    @ViewState private var search=""
    @ViewState private var offset=0
    @ViewState private var confirmed=false
    private let limit=80
    private var profile:Fields {core.activeProfile}
    private var connected:Bool {core.phase == .connected}
    var body:some View {
        if core.profiles.isEmpty {
            EmptyState("lock.shield","添加企业 VPN","按需连接公司网络。外出也能同时访问国内外网与公司内网，支持随时热切 TUN 不掉线。","添加配置…"){nav.edit(.profile)}
        } else {
            ScrollView {
                VStack(alignment:.leading,spacing:14) {
                    controls
                    scope
                    lanSynergyCard
                }.padding(.bottom,18)
            }
        }
    }
    var controls:some View {
        let v=core.vpn
        let bytes=meter.snapshot.object("totals").object("exit:VPN")
        return VStack(alignment:.leading,spacing:14) {
            HStack(spacing:10) {
                Image(systemName:connected ? "lock.shield.fill":"lock.shield").font(.system(size:20,weight:.semibold))
                    .foregroundStyle(connected ? Ink.indigo : Ink.soft)
                    .frame(width:38,height:38)
                    .background((connected ? Ink.indigo : Ink.soft).opacity(0.13),in:RoundedRectangle(cornerRadius:10,style:.continuous))
                if core.profiles.count>1 && !core.isBusy {
                    ChoiceMenu("配置",selection:Binding(get:{core.current.id},set:{core.send("current",["id":$0])}),value:core.current.label) {
                        ForEach(core.profiles,id:\.id) {p in Text(p.label).tag(p.id) }
                    }.frame(maxWidth:210)
                } else {
                    Text(profile.label).font(TypeScale.dialog.font).lineLimit(1).truncationMode(.middle).help(profile.label)
                }
                Pill(core.phaseLabel,connected ? Ink.indigo : core.effectivePhase == .off ? Ink.soft : Ink.amber)
                if core.vpn.bool("test") && core.isBusy {Pill("测试登录",Ink.blue)}
                if connected {Pill("物理网卡已绑定 · 支持热切 TUN",Ink.teal)}
                Spacer(minLength:0)
                if core.phase == .otp {Button("取消"){core.send("disconnect")}}
                if connected {Button("重新认证…"){nav.signIn(profile,"reconnect")}}
                if !core.isBusy {
                    Button("编辑…"){nav.edit(.profile,profile)}
                    Button("测试登录…"){nav.signIn(profile,"test")}
                }
                if connected {
                    Button("断开连接",role:.destructive){core.send("disconnect")}
                } else {
                    VPNAction(profile:profile)
                }
                Menu {
                    Button("输入凭据连接…"){nav.signIn(profile,"manual")}.disabled(core.isBusy)
                    Button("复制配置"){core.send("copyProfile",["id":profile.id])}.disabled(core.isBusy)
                    Button("编辑或删除…"){nav.edit(.profile,profile)}.disabled(core.isBusy)
                    Button("清除已存凭据…"){confirmed=true}.disabled(core.isBusy)
                } label:{Image(systemName:"ellipsis.circle")}.menuStyle(.borderlessButton).fixedSize().help("更多配置操作")
                    .confirmationDialog("移除此配置已保存的密码或私钥？",isPresented:$confirmed,titleVisibility:.visible) {
                        Button("清除凭据",role:.destructive){
                            do {try Vault.removeAll(profileID:profile.id);core.notice="凭据已清除。"}
                            catch {core.issue=Message.text("keychain")}
                        }
                    }
            }
            Hairline().opacity(0.65)
            // 单行三栏水平元数据条（1:1 还原设计稿，紧凑清晰）
            HStack(spacing:16) {
                HStack(spacing:5) {
                    Text("协议：").foregroundStyle(Ink.soft)
                    Text(profile.string("type") == "easyconnect" ? (profile.bool("legacyTLS") ? "EasyConnect（兼容 TLS 1.1）" : "EasyConnect") : "WireGuard")
                        .lineLimit(1)
                }
                Separator().frame(height:13)
                HStack(spacing:5) {
                    Text("网关：").foregroundStyle(Ink.soft)
                    Text(verbatim:profile.string("gateway")).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                }
                Separator().frame(height:13)
                HStack(spacing:5) {
                    Text(profile.string("type") == "easyconnect" ? "证书：" : "网段：").foregroundStyle(Ink.soft)
                    Text(profile.string("type") == "easyconnect"
                         ? (profile.string("ca").isEmpty ? "系统信任库 · 主机名校验" : "企业 CA · 主机名校验")
                         : profile.strings("allowed").joined(separator:"、"))
                        .lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength:0)
            }.font(TypeScale.note.font)
            if !core.lastError.isEmpty {
                HStack(alignment:.firstTextBaseline,spacing:10) {
                    Hint(core.lastError,true)
                    if core.vpnMatchesSelectedProfile && core.vpn.string("failure")=="tls" && profile.string("type")=="easyconnect" && !profile.bool("legacyTLS") && !core.isBusy {
                        LinkButton("开启旧版隧道兼容…"){nav.edit(.profile,profile)}.fixedSize()
                    }
                }
            }
            if core.vpnVerified {
                Hint("测试登录已通过。正式连接需重新认证，请使用新口令或验证码。")
            } else if !core.vpnTemporaryVerifiedUser.isEmpty {
                let savedUser = profile.string("username").clean
                Hint(savedUser.isEmpty
                     ? "临时账号「\(core.vpnTemporaryVerifiedUser)」测试登录已通过（未保存凭据）。正式连接需重新认证。"
                     : "临时账号「\(core.vpnTemporaryVerifiedUser)」测试登录已通过（当前配置保存的账号仍为「\(savedUser)」，原有凭据未修改）。正式连接需重新认证。")
            }
            if connected && !core.networkActive {Hint(NetworkSetup.connectedHint,true)}
            HStack(alignment:.top,spacing:10) {
                telemetryTile("连接时长",connected ? Format.elapsed(v.number("since")):"—",Ink.primary)
                telemetryTile("虚拟 IP",connected ? v.string("address"):"—",Ink.primary)
                telemetryTile("企业 DNS",connected ? v.strings("dns").joined(separator:"、"):"—",Ink.primary)
                telemetryTile("今日下载",core.preferences.string("scope")=="summary" ? "未统计":Format.size(bytes.number("down")),Ink.blue)
                telemetryTile("今日上传",core.preferences.string("scope")=="summary" ? "未统计":Format.size(bytes.number("up")),Ink.teal)
            }
        }
        .padding(.leading,4)
        .cardSurface(
            fill: Ink.page,
            border: connected ? Ink.indigo.opacity(0.55) : Ink.stroke,
            cornerRadius:12,
            padding:16,
            lineWidth: connected ? 1.3 : 1,
            elevated: true
        )
        .overlay(alignment:.leading) {
            RoundedRectangle(cornerRadius:2,style:.continuous)
                .fill(connected ? Ink.indigo : Ink.indigo.opacity(0.45))
                .frame(width:3.5)
                .padding(.vertical,10)
                .padding(.leading,2)
        }
        .contextMenu {
            Button("编辑…"){nav.edit(.profile,profile)}.disabled(core.isBusy)
            Button("复制"){core.send("copyProfile",["id":profile.id])}.disabled(core.isBusy)
        }
    }

    private func telemetryTile(_ title:String,_ value:String,_ color:Color)->some View {
        VStack(alignment:.leading,spacing:5) {
            Text(title).font(TypeScale.caption.font).foregroundStyle(Ink.soft)
            Text(value.isEmpty ? "—" : value).font(TypeScale.metric.font).foregroundStyle(color).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
        }
        .frame(maxWidth:.infinity,alignment:.leading)
        .cardSurface(fill:Ink.subtle,border:Ink.stroke.opacity(0.7),cornerRadius:9,padding:11,elevated:false)
    }

    var lanSynergyCard:some View {
        let lan = core.policy.object("lan")
        let enabled = lan.bool("enabled")
        let netCount = lan.strings("networks").count
        let domCount = lan.strings("domains").count
        let dnsCount = lan.rows("resolvers").count
        return HStack(spacing:10) {
            Image(systemName:"desktopcomputer").font(.system(size:14,weight:.medium)).foregroundStyle(Ink.soft)
                .frame(width:30,height:30).background(Ink.soft.opacity(0.11),in:RoundedRectangle(cornerRadius:8,style:.continuous))
            VStack(alignment:.leading,spacing:2) {
                Text("局域网协同").font(TypeScale.emphasis.font)
                Text(enabled ? "本地局域网直连已开启（\(netCount) 网段 · \(domCount) 域名 · 专用 DNS \(dnsCount) 条）" : "本地局域网识别已停用")
                    .font(TypeScale.note.font).foregroundStyle(Ink.soft).lineLimit(1).truncationMode(.middle)
            }
            Spacer(minLength:6)
            LinkButton("调整局域网配置",arrow:true){nav.edit(.lan)}
        }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:13,elevated:true)
    }

    var scope:some View {
        let domains=core.policy.strings("domains")
        let networks=core.policy.strings("networks")
        let grants=core.vpn.rows("resources")
        let items=domains.map{["host":$0,"origin":"自定义域名"] as Fields}+networks.map{["host":$0,"origin":"自定义网段"] as Fields}+grants
        let rows=items.filter{ $0.includes(search,"host","protocol","origin") }
        let start = min(offset,rows.isEmpty ? 0:((rows.count-1)/limit)*limit)
        return VStack(alignment:.leading,spacing:12) {
            HStack(spacing:8) {
                GroupTitle("公司网络范围")
                Pill("手动配置 \(domains.count+networks.count)",Ink.soft)
                Pill("网关下发 \(grants.count)",Ink.indigo)
                Spacer()
                FinderField("搜索域名、网段或协议",$search)
                LinkButton("查看实时连接",arrow:true){nav.connectionSearch="";nav.page = .connections}
                LinkButton("管理范围"){nav.edit(.company)}
            }
            HStack(spacing:8) {
                Image(systemName:connected ? "lock.shield.fill":"info.circle").foregroundStyle(connected ? Ink.indigo : Ink.soft)
                Text(connected ? "VPN 已连接：以下公司域名与网段优先走企业隧道，其余国内外网与局域网保持原有分流。":"VPN 未连接，公司规则暂未生效。内网按当前局域网配置处理，其他目标按现有规则分流。")
                    .font(TypeScale.note.font).foregroundStyle(connected ? Ink.primary : Ink.soft).fixedSize(horizontal:false,vertical:true)
            }.padding(.horizontal,11).padding(.vertical,8)
                .frame(maxWidth:.infinity,alignment:.leading)
                .background((connected ? Ink.indigo : Ink.soft).opacity(0.07),in:RoundedRectangle(cornerRadius:8,style:.continuous))
            if rows.isEmpty {
                Text(search.isEmpty ? "暂无资源。可以手动添加公司域名和网段，或等待登录后网关下发。":"没有匹配的资源。")
                    .foregroundStyle(Ink.soft).padding(.vertical,24).frame(maxWidth:.infinity)
            } else {
                HeaderLine {
                    Text("目标").cell()
                    Text("来源").cell(114)
                    Text("协议与端口").cell(136)
                    Text("生效状态").cell(106)
                    Text("").cell(48)
                }
                LazyVStack(spacing:1) {
                    ForEach(start..<min(start+limit,rows.count),id:\.self) {i in
                        resource(rows[i])
                    }
                }
                if rows.count>limit {HStack {Spacer();PageBar(start:start,count:limit,total:rows.count){offset=$0}}}
            }
        }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:16,elevated:true)
        .onChange(of:search){offset=0}
    }
    func resource(_ row:Fields)->some View {
        let host=row.string("host")
        let first=row.number("from"),last=row.number("to")
        let byServer=row.string("origin").isEmpty
        let ports=(first==1 && last==65535 || first==0) ? "全部":first==last ? String(first):"\(first)–\(last)"
        let proto=row.string("protocol")
        let target=String(host.prefix(while:{$0 != "/" && $0 != "~"}))
        let originLabel = byServer ? (profile.string("type")=="wireguard" ? "允许网段":"网关下发") : row.string("origin")
        return HStack(spacing:12) {
            Text(host).textSelection(.enabled).cell().help(host)
            Pill(originLabel, byServer ? Ink.indigo : Ink.soft).frame(width:114,alignment:.leading)
            Text((proto=="all" || proto.isEmpty ? "":proto.uppercased()+" ")+ports).foregroundStyle(Ink.soft).cell(136)
            Text(connected ? "企业 VPN · 已生效":"按规则分流").foregroundStyle(connected ? Ink.teal : Ink.soft).cell(106)
            LinkButton("预判"){nav.test(["host":target,"network":proto=="udp" ? "udp":"tcp","port":first>1 ? first:443])}.cell(48)
        }.rowsStyle()
    }
}
