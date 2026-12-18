import Foundation
import AppKit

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
        return Format.kind(kind)+(n.bool("ws") ? " · WSS" : n.bool("tls") && kind != "trojan" ? " · TLS" : "")
    }
    static func auth(_ p:Fields) -> String {
        if p.string("type")=="wireguard" {return "WireGuard · 密钥对"}
        return p.bool("automatic") ? "账号密码 · 自动 TOTP" : "账号密码 · 按需手动口令"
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
    var choice:String { state.strings("candidates").first ?? "" }
    var effective:Fields { index.entries[choice] ?? [:] }
    var chosenGroup:Fields { groups.first { $0.id == selected } ?? [:] }
    var primaryFeed:Fields {
        let id=effective.string("feed").isEmpty ? chosenGroup.string("feed") : effective.string("feed")
        return index.entries[id] ?? feeds.first(where:{$0.bool("enabled")}) ?? [:]
    }
    var networkActive:Bool { systemProxy || tun }
    var protectedCount:Int {policy.strings("domains").count + policy.strings("networks").count + state.number("learnedCount")}
    var recovery:Bool {state.bool("recovered")}
    var busyJobs:Fields {state.object("running")}
    var exitLabel:String {
        if mode=="direct" {return "直连"}
        if selected.isEmpty {return mode=="global" ? "未选择 · 阻断" : "默认直连"}
        return choice.isEmpty ? "出口不可用" : name(choice)
    }
    func latency(_ id:String) -> String {
        let entry=index.health.object(id)
        if !entry.string("error").isEmpty {return "不可达"}
        if let latency=entry.known("latency"),latency>0 {return "\(latency) ms"}
        return "未测速"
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
    func choose(_ value:String,in group:String="") {
        send("choose",["selected":value,"id":group])
    }
    func probe(_ ids:[String]) {
        let ready=ids.filter{!busyJobs.bool($0) && index.entries[$0] != nil}
        guard !ready.isEmpty else {return}
        batch(ready[...],total:ready.count)
    }
    private func batch(_ pending:ArraySlice<String>,total:Int){
        guard !pending.isEmpty else {notice="已完成 \(total) 个节点的首跳测试，结果不含目标网站。";return}
        let part=Array(pending.prefix(384))
        send("probe",["ids":part]){[weak self] result in
            guard result["error"]==nil else{return}
            self?.batch(pending.dropFirst(part.count),total:total)
        }
    }
    func clearMessages() {issue=""; notice=""}
}
