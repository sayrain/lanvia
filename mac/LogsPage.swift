import SwiftUI

enum LogItem {
    static let source=["core":"内核","vpn":"企业 VPN","system":"系统","subscription":"订阅"]
    static let level=["info":"信息","warning":"警告","error":"错误"]
    static let messages=[
        "ready":"内核已就绪","listening":"系统代理转发端口已就绪","stopped":"转发端口已关闭",
        "off":"VPN 已断开","connecting":"正在建立安全连接","otp":"等待动态口令","await_message":"等待验证码","connected":"企业隧道已建立",
        "tun_rechecking":"正在复核物理网卡、DNS 和 TUN 路由","tun_refreshed":"TUN 路径复核通过，已保留服务会话",
        "tun_on":"TUN 已启动","tun_off":"TUN 已关闭","imported":"已导入订阅","updated":"已完成订阅更新",
        "recovery_confirmed":"已核对恢复的公司网络范围","proxy_on":"系统代理已启用","proxy_off":"系统代理已关闭",
        "sleep":"已收到系统休眠事件","wake":"已收到系统唤醒事件","probe_done":"节点测速完成",
        "probe_failed":"部分节点测速未通过","verified":"VPN 测试登录通过"
    ]
    static func line(_ row:Fields)->String {
        let code=row.string("code")
        if row.string("level") != "error",let msg=messages[code] {return msg}
        return Message.text(code)
    }
    static func levelColor(_ level:String)->Color {level=="error" ? Ink.bad:level=="warning" ? Ink.amber:Ink.soft}
    static func sanitized(_ events:[Fields])->String {
        // Do not copy any string from the event payload. Resolve displayed
        // fields through closed label dictionaries, including unknown codes.
        let data=events.compactMap {row -> String? in
            guard let area=source[row.string("kind")],let label=level[row.string("level")],row.number("at")>0 else {return nil}
            return [Format.date(row.number("at")),area,label,line(row)].joined(separator:"\t")
        }
        return (["Lanvia "+Brand.version+" · 本地事件","时间\t类别\t级别\t摘要"]+data).joined(separator:"\n")+"\n"
    }
}
@MainActor extension Core {
    func exportLogs() {
        send("logs") { [weak self] r in
            guard r["error"]==nil else {return}
            do {
                if try LocalFile.save(LogItem.sanitized(r.rows("data")),suggested:"Lanvia-Events.txt") {
                    self?.notice = "已导出脱敏日志。"
                }
            } catch {self?.issue=Message.text("save")}
        }
    }
}
struct LogsPage:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    @ViewState private var paused=false
    @ViewState private var kind=""
    @ViewState private var level=""
    @ViewState private var search=""
    @ViewState private var frozen:[Fields]=[]
    @ViewState private var offset=0
    @ViewState private var remove=false
    @ViewState private var latest:[Fields]=[]
    private let limit=120
    private var rows:[Fields] {
        let data=paused ? frozen:latest
        return data.filter{r in
            if !kind.isEmpty && r.string("kind") != kind {return false}
            if !level.isEmpty && r.string("level") != level {return false}
            return search.isEmpty || r.includes(search,"kind","code","level") || LogItem.line(r).localizedCaseInsensitiveContains(search)
        }
    }
    var body:some View {
        let messages=rows
        VStack(alignment:.leading,spacing:13) {
            HStack(spacing:9) {
                Options("日志来源",$kind,[("","全部来源"),("core","内核"),("vpn","企业 VPN"),("system","系统"),("subscription","订阅")],120)
                Options("日志级别",$level,[("","全部级别"),("info","信息"),("warning","警告"),("error","错误")],115)
                FinderField("搜索事件或错误码",$search)
                Spacer()
                Button(paused ? "继续":"暂停"){if !paused {frozen=latest};paused.toggle();offset=0}
                Button("清理…",role:.destructive){remove=true}.disabled(latest.isEmpty)
            }
            VStack(alignment:.leading,spacing:6) {
                HeaderLine {
                    Text("时间").cell(88)
                    Text("来源").cell(95)
                    Text("级别").cell(67)
                    Text("事件").cell()
                }
                if messages.isEmpty {
                    EmptyState("doc.text.magnifyingglass",core.preferences.number("logs")==0 ? "未记录日志":"暂无匹配的事件","仅在本次运行期间记录固定事件摘要，不保存访问目标或凭据。")
                } else {
                    ScrollView {
                        LazyVStack(spacing:2) {
                            ForEach(min(offset,messages.count)..<min(messages.count,offset+limit),id:\.self) {i in
                                let r=messages[i]
                                HStack(alignment:.top,spacing:12) {
                                    Text(Format.clock(r.number("at"))).foregroundStyle(Ink.soft).cell(88).help(Format.date(r.known("at")))
                                    Text(LogItem.source[r.string("kind")] ?? "系统").cell(95)
                                    Pill(LogItem.level[r.string("level")] ?? "信息",LogItem.levelColor(r.string("level"))).cell(67)
                                    Text(LogItem.line(r)).textSelection(.enabled).fixedSize(horizontal:false,vertical:true).frame(maxWidth:.infinity,alignment:.leading)
                                }.rowsStyle()
                                Hairline().opacity(0.65)
                            }
                        }
                    }.id(offset)
                }
            }.cardSurface(fill:Ink.page,border:Ink.stroke,cornerRadius:12,padding:10,elevated:true)
            HStack {
                Text(paused ? "显示已暂停，内核仍按设置记录。" : "仅存于内存，最多 \(core.preferences.number("logs")) 条。").font(TypeScale.note.font).foregroundStyle(Ink.soft)
                Spacer()
                PageBar(start:offset,count:limit,total:messages.count){offset=$0}
            }
        }
        .onAppear {nav.observe(.logs,["section":"summary"]);refresh()}
        .onChange(of:core.revision){if !paused{refresh()}}
        .onChange(of:paused){if !paused {frozen=[];refresh()}}
        .onChange(of:[search,level,kind]){offset=0}
        .confirmationDialog("清除本次运行的全部事件日志？",isPresented:$remove,titleVisibility:.visible){
            Button("清理日志",role:.destructive){core.send("clear"){r in
                if r["error"]==nil {latest=[];frozen=[];offset=0;core.notice="已清理本次运行日志。"}
            }}
            Button("取消",role:.cancel){}
        }
    }
    func refresh(){
        core.send("logs"){r in
            if r["error"]==nil {latest=Array(r.rows("data").reversed());if offset>latest.count {offset=0}}
        }
    }
}
