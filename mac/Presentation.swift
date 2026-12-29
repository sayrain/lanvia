import Foundation
import AppKit
import SwiftUI

struct Directory {
    var nodes,groups,feeds,profiles:[Fields]
    var entries:[String:Fields] = [:]
    var health:Fields
    var enabledNodes:[String:[Fields]] = [:]
    init(_ state:Fields=[:]) {
        nodes=state.rows("nodes")
        groups=state.rows("groups")
        let c=state.object("config")
        feeds=c.rows("feeds")
        profiles=c.rows("profiles")
        health=state.object("health")
        for list in [nodes,groups,feeds,profiles] {
            for row in list { entries[row.string("id")] = row }
        }
        for row in nodes { enabledNodes[row.string("feed"),default:[]].append(row) }
    }
}

// Only fixed protocol codes cross the process boundary. Never echo a raw
// network error, URL, endpoint or certificate into the interface.
struct ProbeReport {
    private(set) var failures:[String:Int]=[:]
    var failed:Int {failures.values.reduce(0,+)}

    static func reason(_ code:String) -> (label:String,advice:String) {
        switch code {
        case "probe_fake_ip":return ("Fake-IP","解析到了虚拟地址，未连接节点。请在其他代理中将节点域名加入 Fake-IP 例外后重试。")
        case "probe_dns":return ("解析失败","请检查当前网络能否解析节点域名。")
        case "probe_blocked":return ("地址受限","请核对节点地址是否属于内网、保留地址或企业保护范围。")
        case "probe_loop":return ("代理回环","请检查节点是否指向 Lanvia 自己的监听端口。")
        case "probe_timeout":return ("连接超时","请检查网络和节点端口，稍后重试或切换节点。")
        case "probe_refused":return ("连接被拒","请向服务商核对节点端口和服务状态。")
        case "probe_connect":return ("连接失败","请检查网络和节点地址，或切换节点重试。")
        case "probe_certificate":return ("证书异常","证书验证失败。请核对系统时间，并请服务商检查证书有效期、域名和信任链。")
        case "probe_tls":return ("TLS 失败","未完成 TLS 握手。请核对节点端口及 TLS 设置。")
        case "probe_websocket":return ("WS 失败","WebSocket 握手失败，请核对路径和主机名。")
        case "probe_grpc":return ("gRPC 失败","请核对节点是否支持 HTTP/2，以及 gRPC 服务名是否正确。")
        case "probe_status":return ("响应异常","目标未返回预期 HTTP 204（可能被跳转、劫持或要求认证），请检查节点或切换其他节点。")
        case "invalid_node":return ("节点已变更","请刷新节点列表后重试。")
        default:return ("不可达","请检查网络或更换节点后重试。")
        }
    }

    mutating func add(_ code:String,count:Int=1) {
        if !code.isEmpty && count>0 {failures[code,default:0]+=count}
    }
    mutating func merge(_ data:Fields) {
        var remaining=data.number("failed")
        for (code,count) in data.object("reasons") {
            guard let n=count as? Int, !code.isEmpty, n>0, n<=remaining else {continue}
            add(code,count:n)
            remaining-=n
        }
        add("unreachable",count:remaining)
    }
    var details:[String] {
        failures.sorted {a,b in a.value==b.value ? a.key<b.key : a.value>b.value}.map {code,count in
            let item=Self.reason(code)
            return "\(item.label)（\(count) 个节点）　\(item.advice)"
        }
    }
    func message(total:Int,urlTest:Bool=false) -> String {
        let title=(urlTest ? "URL-Test 测速 · ":"首跳测速 · ")+"\(total-failed)/\(total) 可达"
        guard let first=details.first else {return title+(urlTest ? "。已验证端到端 204 响应。":"。未测试目标网站。")}
        return title+"　"+first+(failures.count>1 ? " 其余原因见节点列表。":"")
    }
}

struct SpeedSample: Equatable {
    let at,up,down:Int
    init(_ f:Fields) {
        at=f.number("at")
        up=f.object("rate").number("up")
        down=f.object("rate").number("down")
    }
}

extension Dictionary where Key == String, Value == Any {
    var id:String { string("id") }
    var label:String { string("name") }
    var bytes:Int {
        let sum=Swift.max(0,number("up")).addingReportingOverflow(Swift.max(0,number("down")))
        return sum.overflow ? Int.max:sum.partialValue
    }
    func known(_ name:String) -> Int? { (self[name] as? NSNumber)?.intValue }
    func includes(_ query:String,_ keys:String...) -> Bool {
        query.isEmpty || keys.contains(where:{ string($0).localizedCaseInsensitiveContains(query) })
    }
}
enum Format {
    static func decimal(_ number:Double,_ digits:Int=1)->String {
        String(format:"%.\(digits)f",number)
    }
    static let units=["B","KB","MB","GB","TB","PB","EB"]
    static func value(_ number:Int,decimals:Int?=nil) -> (amount:String,unit:String) {
        var n=Double(max(0,number)),i=0
        while n>=1024 && i<units.count-1 { i+=1; n/=1024 }
        return (decimal(n,decimals ?? (i==0 || n>=100 ? 0 : n>=10 ? 1 : 2)),units[i])
    }
    static func size(_ number:Int?) -> String {
        guard let number else {return "暂无数据"}
        let pair=value(number)
        return pair.amount+" "+pair.unit
    }
    static func date(_ seconds:Int?,time:Bool=true,short:Bool=false) -> String {
        guard let seconds,seconds>0,seconds<253402300800 else {return "暂无数据"}
        let formatter=DateFormatter()
        formatter.locale=Locale(identifier:"zh_CN")
        formatter.dateFormat=(short ? "M 月 d 日" : "yyyy 年 M 月 d 日")+(time ? " HH:mm":"")
        return formatter.string(from:Date(timeIntervalSince1970:Double(seconds)))
    }
    static func clock(_ epoch:Int) -> String {
        let bits=Calendar.current.dateComponents([.hour,.minute,.second],from:Date(timeIntervalSince1970:Double(epoch)))
        return String(format:"%02d:%02d:%02d",bits.hour ?? 0,bits.minute ?? 0,bits.second ?? 0)
    }
    static func elapsed(_ since:Int,_ now:Int=Int(Date().timeIntervalSince1970)) -> String {
        guard since>0 else {return "—"}
        let value=max(0,now-since)
        if value>=86400 {return "\(value/86400) 天 \(value%86400/3600) 小时"}
        if value>=3600 {return String(format:"%d:%02d:%02d",value/3600,value%3600/60,value%60)}
        return String(format:"%02d:%02d",value/60,value%60)
    }
    static func kind(_ kind:String) -> String {
        ["http":"HTTP","socks5":"SOCKS5","ss":"Shadowsocks","trojan":"Trojan","vmess":"VMess","vless":"VLESS",
         "wireguard":"WireGuard","easyconnect":"EasyConnect","url-test":"延迟优选","select":"手动选择","fallback":"故障转移",
         "tcp":"TCP","udp":"UDP","PROXY":"代理","DIRECT":"直连","VPN":"企业 VPN","REJECT":"阻断",
         "local":"系统代理转发","tun":"TUN","system":"系统","company":"公司范围","gateway":"网关下发",
         "rule":"规则","global":"全局","direct":"直连",
         "today":"今日","yesterday":"昨日","week":"近七天","month":"本月","total":"累计"][kind] ?? (kind.isEmpty ? "暂无数据" : kind)
    }
    static func transport(_ n:Fields) -> String {
        let kind=n.string("kind")
        if kind=="http" && n.bool("tls") {return "HTTPS"}
        if n.bool("grpc") {return Format.kind(kind)+" · gRPC"}
        return Format.kind(kind)+(n.bool("ws") ? " · WSS" : n.bool("tls") && kind != "trojan" ? " · TLS" : "")
    }
    static func auth(_ p:Fields) -> String {
        if p.string("type")=="wireguard" {return "WireGuard · 密钥对"}
        return p.bool("automatic") ? "账号密码 · 自动 TOTP" : "账号密码 · 按需输入口令或验证码"
    }
}

struct Quota {
    let upload,download,total,reset,expires:Int?
    let balance:Double?
    init(_ feed:Fields){
        let usage=feed.object("usage")
        upload=usage.known("upload")
        download=usage.known("download")
        total=usage.known("total")
        expires=usage.known("expires")
        reset=usage.known("reset")
        balance=(usage["balance"] as? NSNumber)?.doubleValue
    }
    var used:Int? {
        guard let upload,let download,upload>=0,download>=0 else {return nil}
        let sum=upload.addingReportingOverflow(download)
        return sum.overflow ? nil:sum.partialValue
    }
    var left:Int? {
        guard let total,total>0,let used else {return nil}
        return max(0,total-used)
    }
    var fraction:Double? {
        guard let total,let left else {return nil}
        return Double(left)/Double(total)
    }
    var days:Int? {
        guard let expires else {return nil}
        return Int(ceil((Double(expires)-Date().timeIntervalSince1970)/86400))
    }
    var expiry:String {
        guard let days else {return "到期时间暂无数据"}
        return days<1 ? "已到期" : Format.date(expires,time:false)+" 到期 · \(days) 天"
    }
    var warning:Bool { (days ?? Int.max)<=7 || (fraction ?? 1)<=0.10 }
}

@MainActor extension Core {
    var mode:String {policy.string("mode")}
    var fallback:Fields {state.object("fallback")}
    var choice:String {fallback.strings("candidates").first ?? ""}
    var usesSelection:Bool {state.bool("usesSelection")}
    var selectionLabel:String {mode=="global" ? "全局出口":"默认出口"}
    var fallbackLabel:String {
        if mode != "rule" {return mode=="direct" ? "直连模式":"全局出口"}
        return fallback.string("rule")=="MATCH" ? "其余流量 · MATCH":"其余流量"
    }
    func groupID(_ id:String)->String {
        guard let item=index.entries[id],item["members"] != nil else {return ""}
        return id
    }
    func groupPath(_ id:String)->[String] {state.object("groupPaths").strings(id)}
    func pathLabel(_ path:[String])->String {
        path.isEmpty ? "暂无可用出口":path.map{name($0)}.joined(separator:" → ")
    }
    func groupValue(_ group:Fields)->String {
        config.object("choices")[group.id] as? String ?? group.strings("members").first ?? ""
    }
    var firstGroup:String {
        let example=state.rows("projections").first ?? [:]
        for id in [example.string("target"),fallback.string("target")] where !groupID(id).isEmpty {return id}
        return groups.first?.id ?? ""
    }
    /// 沿默认策略链路向下定位首个包含真实节点的 select 策略组，供代理页首屏与菜单栏快捷节点直达展示。
    var firstNodeGroup:String {
        func hasRealNode(_ g:Fields)->Bool {
            g.string("kind")=="select" && g.strings("members").contains { id in
                index.entries[id] != nil && groupID(id).isEmpty
            }
        }
        var visited=Set<String>()
        var cursor=firstGroup
        while !cursor.isEmpty && !visited.contains(cursor) {
            visited.insert(cursor)
            guard let g=groups.first(where:{$0.id==cursor}) else {break}
            if hasRealNode(g) {return g.id}
            let next=groupValue(g)
            if !groupID(next).isEmpty {
                cursor=next
            } else if let child=g.strings("members").first(where:{!groupID($0).isEmpty}) {
                cursor=child
            } else {
                break
            }
        }
        return groups.first(where:hasRealNode)?.id ?? firstGroup
    }
    var probeChoice:String {
        let paths=state.rows("projections").prefix(2).map{$0.strings("candidates").first ?? ""}+[choice]
        return paths.first{!(index.entries[$0]?.string("feed") ?? "").isEmpty} ?? ""
    }
    func examples(using id:String)->String {
        guard !id.isEmpty else {return ""}
        var names=state.rows("projections").prefix(2).compactMap{row -> String? in
            guard row.strings("path").contains(id) || row.string("target")==id else {return nil}
            return row.object("destination").string("host")
        }
        if fallback.strings("path").contains(id) || fallback.string("target")==id {names.append("其余流量")}
        return names.joined(separator:"、")
    }
    var primaryFeed:Fields {
        for row in Array(state.rows("projections").prefix(2))+[fallback] {
            for key in [row.string("target"),row.strings("candidates").first ?? "",row.string("source")] {
                if let feed=index.entries[index.entries[key]?.string("feed") ?? ""] {return feed}
                if let feed=feeds.first(where:{$0.id==key}) {return feed}
            }
        }
        return feeds.first(where:{$0.bool("enabled")}) ?? [:]
    }
    var networkActive:Bool { systemProxy || tun }
    var manualScopeCount:Int {policy.strings("domains").count + policy.strings("networks").count}
    var recovery:Bool {state.bool("recovered")}
    var busyJobs:Fields {state.object("running")}
    func latency(_ id:String) -> String {
        let entry=index.health.object(id)
        let code=entry.string("error")
        if !code.isEmpty {return ProbeReport.reason(code).label}
        if let latency=entry.known("latency"),latency>0 {return "\(latency) ms"}
        return "未测速"
    }
    func latencyColor(_ id:String) -> Color {
        let entry=index.health.object(id)
        if !entry.string("error").isEmpty {return Ink.bad}
        let ms=entry.number("latency")
        if ms<1 {return Ink.soft}
        if ms<200 {return Ink.teal}
        if ms<500 {return Ink.amber}
        return Ink.bad
    }
    func rowName(_ id:String) -> String {
        if id=="" || id=="—" {return "—"}
        let v=name(id)
        return v=="不可用" ? "已移除" : v
    }
    func available(_ feed:String) -> String {
        let nodes=index.enabledNodes[feed] ?? []
        guard !nodes.isEmpty else {return "未启用"}
        let checked=nodes.map {index.health.object($0.id)}.filter {$0.number("checked")>0}
        guard !checked.isEmpty else { return "未测速" }
        let count=checked.filter{$0.string("error").isEmpty}.count
        return "\(count) 可达"+(checked.count<nodes.count ? " · \(nodes.count-checked.count) 未测":"")
    }
    func probeSummary(feedID:String) -> String? {
        var report=ProbeReport()
        for node in index.enabledNodes[feedID] ?? [] {
            report.add(index.health.object(node.id).string("error"))
        }
        return report.failed==0 ? nil : report.details.joined(separator:"\n")
    }
    func choose(_ value:String,in group:String="") {
        guard !tunChanging else {return}
        send("choose",["selected":value,"id":group])
    }
    func probe(_ ids:[String]) {
        guard !tunChanging else {return}
        let ready=ids.filter{!busyJobs.bool($0) && index.entries[$0] != nil}
        guard !ready.isEmpty else {return}
        batch(ready[...],total:ready.count)
    }
    private func batch(_ pending:ArraySlice<String>,total:Int,report:ProbeReport=ProbeReport()){
        guard !pending.isEmpty else {
            let urlTest=preferences.string("probeMode")=="url-test"
            let message=report.message(total:total,urlTest:urlTest)
            lastProbeWarning=report.failed>0 ? message:""
            notice=message
            return
        }
        let part=Array(pending.prefix(384))
        send("probe",["ids":part]){[weak self] result in
            guard result["error"]==nil else{return}
            var next=report
            next.merge(result.object("data"))
            self?.batch(pending.dropFirst(part.count),total:total,report:next)
        }
    }
    func clearMessages() {issue=""; notice=""}
}

/// 可替换剪贴板写入接口，将终端代理命令生成、写入行为与系统全局剪贴板解耦，便于离线测试且不触碰用户剪贴板。
protocol ClipboardWriter {
    @discardableResult
    func write(_ text: String) -> Bool
}

struct SystemClipboard: ClipboardWriter {
    @discardableResult
    func write(_ text: String) -> Bool {
        let board = NSPasteboard.general
        board.clearContents()
        return board.setString(text, forType: .string)
    }
}

@MainActor extension Core {
    private var shellProxyEndpoint: String? {
        if !proxy.isEmpty { return proxy }
        let port = preferences.number("port")
        return port > 0 ? "127.0.0.1:\(port)" : nil
    }
    var canCopyShellProxy: Bool { ready && wifiPause == nil && shellProxyEndpoint != nil }
    var shellProxyTitle: String {
        if wifiPause != nil { return "复制终端代理命令（已暂停）" }
        if !ready { return "复制终端代理命令（服务未就绪）" }
        return shellProxyEndpoint == nil ? "复制终端代理命令（请先开启系统代理）" : "复制终端代理命令"
    }
    var shellProxyHelp: String {
        guard canCopyShellProxy else { return shellProxyTitle }
        return proxy.isEmpty ? "复制固定端口命令（⇧⌘C），开启系统代理后生效" : "复制终端代理命令（⇧⌘C）"
    }
    /// 计算当前应复制的终端代理命令；仅在监听活跃或配置了固定端口时返回非空命令。
    func shellProxyCommand() -> (command: String?, notice: String) {
        guard let endpoint = shellProxyEndpoint else {
            return (nil, "当前使用自动分配端口且系统代理未开启。请先开启系统代理，或在设置中指定固定端口后再复制。")
        }
        let command = "export https_proxy=http://\(endpoint) http_proxy=http://\(endpoint) all_proxy=socks5://\(endpoint)"
        let tip = proxy.isEmpty
            ? "已复制固定端口代理命令（\(endpoint)，请先开启系统代理使监听生效）。"
            : "已复制终端代理命令（\(endpoint)）。"
        return (command, tip)
    }
    /// 一键复制终端代理环境变量：仅在监听已启动或用户显式配置了固定端口时写入剪贴板，避免自动端口未启动时复制失效地址。
    func copyShellProxy(using writer: ClipboardWriter = SystemClipboard()) {
        guard ready, wifiPause == nil else { notice = shellProxyTitle; return }
        let result = shellProxyCommand()
        guard let command = result.command else {
            notice = result.notice
            return
        }
        if writer.write(command) {
            notice = result.notice
        } else {
            issue = "写入剪贴板失败，请重试。"
        }
    }
    /// 一键关闭全部活跃连接（切换节点或修改规则后立即生效）。
    func closeAllConnections() {
        send("close", ["connection": 0, "on": true]) { [weak self] r in
            if r["error"] == nil { self?.notice = "已关闭全部活跃连接。" }
        }
    }
}
