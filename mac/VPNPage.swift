import SwiftUI

struct VPNPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var meter:TrafficData
    @EnvironmentObject var nav:Navigation
    @ViewState private var search=""
    @ViewState private var offset=0
    @ViewState private var confirmed=false
    private let limit=80
    private var profile:Fields {core.isBusy ? core.activeProfile:core.current}
    private var connected:Bool {core.phase == .connected}
    var body:some View {
        if core.profiles.isEmpty {
            EmptyState("lock.shield","添加企业 VPN","按需连接公司网络。外出也能同时访问国内外网与公司内网，支持随时热切 TUN 不掉线。","添加配置…"){nav.edit(.profile)}
        } else {
            ScrollView {
                VStack(alignment:.leading,spacing:16) {
                    controls
                    session
                    scope
                }.padding(.bottom,18)
            }
        }
    }
    var controls:some View {
        VStack(alignment:.leading,spacing:14) {
            HStack(spacing:10) {
                Image(systemName:connected ? "lock.shield.fill":"lock.shield").font(.system(size:22,weight:.medium))
                    .foregroundStyle(connected ? Ink.teal:Ink.soft)
                    .frame(width:38,height:38)
                    .background((connected ? Ink.teal : Ink.soft).opacity(0.12),in:RoundedRectangle(cornerRadius:10,style:.continuous))
                if core.profiles.count>1 && !core.isBusy {
                    ChoiceMenu("配置",selection:Binding(get:{core.current.id},set:{core.send("current",["id":$0])}),value:core.current.label) {
                        ForEach(core.profiles,id:\.id) {p in Text(p.label).tag(p.id) }
                    }.frame(maxWidth:210)
                } else {
                    Text(profile.label).font(TypeScale.dialog.font).lineLimit(1).truncationMode(.middle).help(profile.label)
                }
                StatusMark(core.phaseLabel,connected ? Ink.teal:core.phase == .off ? Ink.soft:Ink.amber)
                if core.vpn.bool("test") && core.isBusy {Pill("测试登录",Ink.blue)}
                if connected {Pill("物理网卡已绑定 · 支持热切 TUN",Ink.teal)}
                Spacer(minLength:0)
                if core.phase == .otp {Button("取消"){core.send("disconnect")}}
                if connected {Button("重新认证…"){nav.signIn(profile,"reconnect")}}
                if !core.isBusy {
                    Button("编辑…"){nav.edit(.profile,profile)}
                    Button("测试登录…"){nav.signIn(profile,"test")}
                }
                VPNAction(profile:profile)
                Menu {
                    Button("输入凭据连接…"){nav.signIn(profile,"manual")}.disabled(core.isBusy)
                    Button("复制配置"){core.send("copyProfile",["id":profile.id])}.disabled(core.isBusy)
                    Button("编辑或删除…"){nav.edit(.profile,profile)}.disabled(core.isBusy)
                    Button("清除已存凭据…"){confirmed=true}.disabled(core.isBusy)
                } label:{Image(systemName:"ellipsis.circle")}.menuStyle(.borderlessButton).fixedSize().help("更多配置操作")
                    .confirmationDialog("移除此配置在钥匙串中保存的密码或私钥？",isPresented:$confirmed,titleVisibility:.visible) {
                        Button("清除凭据",role:.destructive){
                            do {try Vault.remove(Vault.account(profile,username:profile.string("username")));core.notice="凭据已清除。"}
                            catch {core.issue=Message.text("keychain")}
                        }
                    }
            }
            Hairline()
            VStack(alignment:.leading,spacing:9) {
                KeyValue("服务器",profile.string("gateway"))
                KeyValue("认证方式",Format.auth(profile))
                if profile.string("type")=="easyconnect" {
                    let tlsText = profile.bool("legacyTLS") ? "登录 TLS 1.2+ · 数据隧道兼容 TLS 1.1" : "TLS 1.2 及以上"
                    KeyValue("证书验证",(profile.string("ca").isEmpty ? "系统信任库":"指定企业 CA")+" · 主机名校验 · "+tlsText)
                } else {
                    KeyValue("允许网段",profile.strings("allowed").joined(separator:"、"))
                }
            }
            if !core.lastError.isEmpty {
                HStack(alignment:.firstTextBaseline,spacing:10) {
                    Hint(core.lastError,true)
                    if core.vpn.string("failure")=="tls" && profile.string("type")=="easyconnect" && !profile.bool("legacyTLS") && !core.isBusy {
                        LinkButton("开启旧版隧道兼容…"){nav.edit(.profile,profile)}.fixedSize()
                    }
                }
            }
            if core.vpn.bool("verified") { Hint("测试登录已通过。正式连接需重新认证，请使用新口令或验证码。") }
            if connected && !core.networkActive {Hint(NetworkSetup.connectedHint,true)}
        }
        .cardSurface(
            fill: connected ? Ink.teal.opacity(0.06) : Ink.subtle,
            border: connected ? Ink.teal.opacity(0.45) : Ink.stroke,
            cornerRadius:12,
            padding:15,
            lineWidth: connected ? 1.2 : 1
        )
        .contextMenu {
            Button("编辑…"){nav.edit(.profile,profile)}.disabled(core.isBusy)
            Button("复制"){core.send("copyProfile",["id":profile.id])}.disabled(core.isBusy)
        }
    }
    var session:some View {
        let v=core.vpn
        let bytes=meter.snapshot.object("totals").object("exit:VPN")
        return VStack(alignment:.leading,spacing:12) {
            HStack {
                GroupTitle("隧道状态")
                Spacer()
                LinkButton("查看实时连接",arrow:true){nav.connectionSearch="";nav.page = .connections}
            }
            HStack(alignment:.top,spacing:10) {
                Pair("连接时长",connected ? Format.elapsed(v.number("since")):"—").cardSurface(fill:Ink.subtle,border:Ink.stroke,cornerRadius:10,padding:11)
                Pair("虚拟 IP",connected ? v.string("address"):"—").cardSurface(fill:Ink.subtle,border:Ink.stroke,cornerRadius:10,padding:11)
                Pair("企业 DNS",connected ? v.strings("dns").joined(separator:"、"):"—").cardSurface(fill:Ink.subtle,border:Ink.stroke,cornerRadius:10,padding:11)
                Pair("今日下载",core.preferences.string("scope")=="summary" ? "未统计":Format.size(bytes.number("down")),Ink.blue).cardSurface(fill:Ink.subtle,border:Ink.stroke,cornerRadius:10,padding:11)
                Pair("今日上传",core.preferences.string("scope")=="summary" ? "未统计":Format.size(bytes.number("up")),Ink.teal).cardSurface(fill:Ink.subtle,border:Ink.stroke,cornerRadius:10,padding:11)
            }
        }
    }

    var scope:some View {
        let domains=core.policy.strings("domains")
        let networks=core.policy.strings("networks")
        let grants=core.vpn.rows("resources")
        let items=domains.map{["host":$0,"origin":"自定义域名"] as Fields}+networks.map{["host":$0,"origin":"自定义网段"] as Fields}+grants
        let rows=items.filter{ $0.includes(search,"host","protocol","origin") }
        let start = min(offset,rows.isEmpty ? 0:((rows.count-1)/limit)*limit)
        return VStack(alignment:.leading,spacing:12) {
            HStack {
                GroupTitle("公司网络范围","手动 \(domains.count+networks.count) · 本次授权 \(grants.count)")
                Spacer()
                FinderField("搜索域名、网段或协议",$search)
                LinkButton("编辑范围"){nav.edit(.company)}
            }
            Hint(connected ? "以下范围通过企业 VPN 访问，其余国内外网和局域网保持原有分流。":"VPN 未连接，公司规则暂未生效。内网按当前局域网配置处理，其他目标按现有规则分流。")
            if rows.isEmpty {
                Text(search.isEmpty ? "暂无资源。可以手动添加公司域名和网段，或等待登录后网关下发。":"没有匹配的资源。")
                    .foregroundStyle(Ink.soft).padding(.vertical,28).frame(maxWidth:.infinity)
            } else {
                HeaderLine {
                    Text("目标").cell()
                    Text("来源").cell(114)
                    Text("协议与端口").cell(136)
                    Text("当前处理").cell(106)
                    Text("").cell(48)
                }
                LazyVStack(spacing:1) {
                    ForEach(start..<min(start+limit,rows.count),id:\.self) {i in
                        resource(rows[i])
                    }
                }
                if rows.count>limit {HStack {Spacer();PageBar(start:start,count:limit,total:rows.count){offset=$0}}}
            }
        }.onChange(of:search){offset=0}
    }
    func resource(_ row:Fields)->some View {
        let host=row.string("host")
        let first=row.number("from"),last=row.number("to")
        let byServer=row.string("origin").isEmpty
        let ports=(first==1 && last==65535 || first==0) ? "全部":first==last ? String(first):"\(first)–\(last)"
        let proto=row.string("protocol")
        let target=String(host.prefix(while:{$0 != "/" && $0 != "~"}))
        return HStack(spacing:12) {
            Text(host).textSelection(.enabled).cell().help(host)
            Text(byServer ? profile.string("type")=="wireguard" ? "允许网段":"网关下发" : row.string("origin")).foregroundStyle(Ink.soft).cell(114)
            Text((proto=="all" || proto.isEmpty ? "":proto.uppercased()+" ")+ports).cell(136)
            Text(connected ? "企业 VPN":"按规则分流").foregroundStyle(connected ? Ink.teal:Ink.soft).cell(106)
            LinkButton("预判"){nav.test(["host":target,"network":proto=="udp" ? "udp":"tcp","port":first>1 ? first:443])}.cell(48)
        }.rowsStyle()
    }
}
