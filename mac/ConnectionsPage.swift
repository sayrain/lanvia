import SwiftUI

@MainActor extension Core {
    func exitName(_ row:Fields)->String {
        let node=row.string("node")
        return node.isEmpty ? Format.kind(row.string("exit")) : rowName(node)
    }
    func sourceName(_ id:String)->String {
        ["local":"本地规则","system":"系统规则","company":"公司范围","gateway":"网关授权"][id] ?? rowName(id)
    }
    func groupName(_ key:String, _ dimension:String)->String {
        if key=="other" {return "其他"}
        switch dimension {
        case "group","node","feed":return rowName(key)
        case "exit","network":return Format.kind(key)
        default:return key.isEmpty || key=="—" ? "未识别":key
        }
    }
}

struct ConnectionsPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var meter:TrafficData
    @EnvironmentObject var nav:Navigation
    @ViewState private var route=""
    @ViewState private var network=""
    @ViewState private var dimension=""
    @ViewState private var order=""
    @ViewState private var ascending=false
    @ViewState private var selected=0
    @ViewState private var closeID=0
    @ViewState private var closeAllPrompt=false
    @ViewState private var offset=0
    @ViewState private var serial=0
    private let limit=100
    var base:Fields {meter.snapshot.string("section")=="connections" ? meter.snapshot:[:]}
    var aggregated:Bool {!dimension.isEmpty}
    var count:Int {base.number(aggregated ? "groupCount":"matches")}
    var search:String {nav.connectionSearch}
    var context:[String] {[route,network,dimension,order,String(ascending)]}
    var body:some View {
        let rows=base.rows(aggregated ? "groups":"connections")
        let rate=meter.snapshot.object("rate")
        let downVal=Format.value(rate.number("down"))
        let upVal=Format.value(rate.number("up"))
        VStack(alignment:.leading,spacing:12) {
            // 顶部 4 格实时连接 KPI 概览卡片
            HStack(spacing:10) {
                Pair("实时下载","\(downVal.amount) \(downVal.unit)/s",Ink.blue).cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:11,padding:11,elevated:true)
                Pair("实时上传","\(upVal.amount) \(upVal.unit)/s",Ink.teal).cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:11,padding:11,elevated:true)
                Pair("活跃连接","\(meter.snapshot.number("active")) 条",Ink.primary).cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:11,padding:11,elevated:true)
                Pair("企业 VPN",core.phase == .connected ? "已连接" : "未连接",core.phase == .connected ? Ink.indigo : Ink.soft).cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:11,padding:11,elevated:true)
            }
            HStack(spacing:10) {
                FinderField("搜索应用、目标、#规则编号或节点",$nav.connectionSearch)
                Options("出口",$route,[("","全部出口"),("DIRECT","直连"),("PROXY","代理"),("VPN","企业 VPN")],114)
                Options("协议",$network,[("","协议"),("tcp","TCP"),("udp","UDP")],89)
                Options("聚合方式",$dimension,[("","不聚合"),("app","按应用"),("target","按目标"),("node","按节点"),("feed","按订阅"),("group","按策略"),("rule","按规则"),("exit","按出口"),("network","按协议")],107)
                Options("排序",$order,sorts,105)
                IconButton(ascending ? "arrow.up":"arrow.down",ascending ? "升序":"降序"){ascending.toggle()}
                Button("全部断开",role:.destructive){closeAllPrompt=true}.disabled(meter.snapshot.number("active")==0)
            }
            VStack(alignment:.leading,spacing:6) {
                if aggregated {
                    HeaderLine {
                        Text("聚合项").cell()
                        Text("连接数").cell(80,.trailing)
                        Text("下载").cell(96,.trailing)
                        Text("上传").cell(96,.trailing)
                        Text("总流量").cell(100,.trailing)
                    }
                } else {
                    HeaderLine {
                        Text("应用").cell(108)
                        Text("目标与协议").cell()
                        Text("实际出口").cell(142)
                        Text("时长").cell(76,.trailing)
                        Text("下载 / 上传").cell(99,.trailing)
                        Text("").cell(24)
                    }
                }
                if rows.isEmpty {
                    if meter.snapshot.number("active")==0 {
                        EmptyState("arrow.left.arrow.right","暂无活跃连接",core.networkActive ? "接管的应用发起请求后，连接会显示在这里。":(core.phase == .connected ? NetworkSetup.connectedHint:"在总览开启系统代理或 TUN 后查看应用连接。"),"查看总览"){nav.page = .overview}
                    } else {
                        EmptyState("magnifyingglass","没有匹配的连接","可调整目标、协议或出口。","清除筛选"){route="";network="";nav.connectionSearch=""}
                    }
                } else {
                    ScrollView {
                        LazyVStack(spacing:1) {
                            ForEach(rows,id:\.connectionKey) {r in
                                if aggregated { aggregate(r) }
                                else { connection(r) }
                            }
                        }
                    }.id(offset).frame(minHeight:112)
                }
            }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:10,elevated:true)
            HStack {
                Text(aggregated ? "共 \(base.number("matches")) 个匹配连接" : "选择连接查看实际出口。规则编号以建立连接时为准。").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                Spacer()
                PageBar(start:offset,count:limit,total:count){offset=$0;query()}
            }
            if !aggregated,let r=rows.first(where:{$0.number("id")==selected}) {
                detail(r).cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:14,elevated:true)
            }
        }
        .onAppear{query()}
        .onChange(of:context){offset=0;query()}
        .onChange(of:dimension){order="";selected=0}
        .onChange(of:search){offset=0;query(delay:true)}
        .onChange(of:count){if count<=offset && offset>0 {offset=max(0,(count-1)/limit*limit);query()}}
        .alert("关闭选中的连接？",isPresented:Binding(get:{closeID>0},set:{if !$0{closeID=0}})) {
            Button("取消",role:.cancel){}
            Button("关闭连接",role:.destructive){core.send("close",["connection":closeID])}
        } message:{Text("连接会立即中断，应用可能自行重新连接。")}
        .confirmationDialog("断开全部 \(meter.snapshot.number("active")) 个活跃连接？",isPresented:$closeAllPrompt,titleVisibility:.visible) {
            Button("断开全部连接",role:.destructive){core.closeAllConnections()}
            Button("取消",role:.cancel){}
        } message:{Text("切换节点或修改分流规则后，断开旧连接可让应用立即按新路径重连。")}
    }
    var sorts:[(String,String)] {
        let both=[("bytes","总流量"),("up","上传"),("down","下载")]
        if aggregated {return [("","总流量"),("count","连接数"),("up","上传"),("down","下载")]}
        return [("","建立时间"),("duration","时长"),("app","应用"),("host","域名"),("port","端口")]+both
    }
    func query(delay:Bool=false) {
        serial &+= 1
        let expected=serial
        DispatchQueue.main.asyncAfter(deadline:.now()+(delay ? 0.15:0)){
            guard serial==expected else {return}
            nav.observe(.connections,["search":String(search.clean.prefix(62)),"sort":order,"exit":route,"network":network,"group":dimension,"ascending":ascending,"limit":limit,"offset":offset])
        }
    }
    func aggregate(_ r:Fields)->some View {
        HStack(spacing:12) {
            Text(core.groupName(r.string("key"),dimension)).cell()
            Text(String(r.number("count"))).cell(80,.trailing)
            Text(Format.size(r.number("down"))).foregroundStyle(Ink.blue).cell(96,.trailing)
            Text(Format.size(r.number("up"))).foregroundStyle(Ink.teal).cell(96,.trailing)
            Text(Format.size(r.bytes)).cell(100,.trailing)
        }.rowsStyle()
    }
    func connection(_ r:Fields)->some View {
        let id=r.number("id")
        let host=r.string("host").isEmpty ? r.string("ip"):r.string("host")
        let app=r.string("process").isEmpty ? "未识别":r.string("process")
        let ip=r.string("host").isEmpty ? "":r.string("ip")
        let subtitle=[r.string("network").uppercased()+" · "+String(r.number("port")),ip].filter{!$0.isEmpty}.joined(separator:" · ")
        let exitKind = r.string("exit")
        let nodeID = r.string("node")
        let rawExit = core.exitName(r)
        let exitColor: Color = exitKind == "VPN" ? Ink.indigo : exitKind == "DIRECT" ? Ink.teal : exitKind == "REJECT" ? Ink.bad : Ink.blue
        let exitDisplay: String = {
            if !nodeID.isEmpty, let entry = core.index.entries[nodeID], let f = RegionFlag.flag(region: entry.string("region"), name: rawExit) {
                return "\(f) \(RegionFlag.cleanTitle(rawExit))"
            }
            return rawExit
        }()
        return HStack(spacing:12) {
            Text(app).font(TypeScale.name.font).cell(108).help(app)
            NameDetail(host,subtitle).cell()
            VStack(alignment:.leading,spacing:2) {
                Pill(exitDisplay, exitColor)
                Text(r.ruleNumber+core.sourceName(r.string("source"))).font(TypeScale.caption.font).foregroundStyle(Ink.soft).lineLimit(1)
            }.frame(width:142,alignment:.leading)
            Text(Format.elapsed(r.number("started"))).font(TypeScale.note.font).cell(76,.trailing)
            VStack(alignment:.trailing,spacing:3) {
                Text("↓ "+Format.size(r.number("down"))).foregroundStyle(Ink.blue)
                Text("↑ "+Format.size(r.number("up"))).foregroundStyle(Ink.teal)
            }.font(TypeScale.note.font).cell(99,.trailing)
            IconButton("xmark.circle","关闭这条连接"){closeID=id}.cell(24)
        }.rowsStyle(selected==id).onTapGesture{selected = selected==id ? 0:id}
        .contextMenu {
            Button("查看详情"){selected=id}
            Button("按当前规则重新预判…"){nav.test(example(r))}
            let ruleKind = r.string("host").isEmpty ? "IP-CIDR" : "DOMAIN-SUFFIX"
            let ruleVal = r.string("host").isEmpty ? r.string("ip") : r.string("host")
            if !ruleVal.isEmpty {
                Menu("快捷创建分流规则") {
                    Button("直连（DIRECT）"){nav.quickRule(kind:ruleKind,value:ruleVal,target:"DIRECT")}
                    Button("走默认代理（SELECTED）"){nav.quickRule(kind:ruleKind,value:ruleVal,target:"SELECTED")}
                    Button("走企业 VPN"){nav.quickRule(kind:ruleKind,value:ruleVal,target:"VPN")}
                    Button("阻断（REJECT）"){nav.quickRule(kind:ruleKind,value:ruleVal,target:"REJECT")}
                }
            }
            Divider()
            Button("关闭这条连接…",role:.destructive){closeID=id}
        }
    }
    func example(_ r:Fields)->Fields {
        var out:Fields = [
            "host":r.string("host").isEmpty ? r.string("ip"):r.string("host"),
            "network":r.string("network"),
            "port":r.number("port"),
            "process":r.string("process")
        ]
        let path = r.string("processPath")
        if !path.isEmpty { out["processPath"] = path }
        return out
    }
    func detail(_ r:Fields)->some View {
        let procName = r.string("process")
        let procPath = r.string("processPath")
        return VStack(alignment:.leading,spacing:9) {
            HStack {
                GroupTitle("连接详情",Format.kind(r.string("ingress"))+" · "+Format.kind(r.string("network"))+" · 端口 \(r.number("port"))")
                Spacer()
                LinkButton("再测规则"){nav.test(example(r))}
                IconButton("xmark","收起详情"){selected=0}
            }
            HStack {
                Pair("应用进程",procName).help(procPath.isEmpty ? procName : procPath)
                Pair("域名",r.string("host"))
                Pair("IP",r.string("ip").isEmpty ? "远端解析或未知":r.string("ip"))
            }
            HStack {
                Pair("命中规则",r.ruleNumber+r.string("rule"))
                Pair("策略目标",core.rowName(r.string("group")))
                Pair("实际出口",core.exitName(r))
                Pair("所属订阅",core.rowName(r.string("feed")))
            }
        }
    }
}
private extension Dictionary where Key==String,Value==Any {
    var ruleNumber:String {number("order")>0 ? "#\(number("order"))  ":""}
    var connectionKey:String {self["id"]==nil ? "g:"+string("key"):"c:"+String(number("id"))}
}
