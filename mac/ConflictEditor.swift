import SwiftUI

// Keep the complete reviewed rows, including the chosen TCP and UDP paths,
// across pages. Only the core can construct and validate a local exception.
struct ConflictSelection {
    private(set) var rows=[Fields]()
    var ids:[String] {rows.map(\.id)}
    func contains(_ row:Fields)->Bool {!row.id.isEmpty && rows.contains{$0.id==row.id}}
    func accepts(_ row:Fields)->Bool {
        if row.id.isEmpty {return false}
        if contains(row) {return true}
        return rows.count<512 && !rows.contains {
            $0.string("feed")==row.string("feed") && $0.string("value")==row.string("value")
        }
    }
    mutating func set(_ row:Fields,_ value:Bool) {
        if !value {rows.removeAll{$0.id==row.id}}
        else if accepts(row) && !contains(row) {rows.append(row)}
    }
}

struct ConflictEditor:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    let original:Fields
    @ViewState private var page:Fields=[:]
    @ViewState private var selection=ConflictSelection()
    @ViewState private var generation=0
    @ViewState private var review:Fields=[:]
    @ViewState private var offset=0
    @ViewState private var pending=false
    @ViewState private var confirming=false
    @ViewState private var stale=false
    private let limit=40
    var removing:Bool {original.bool("active")}
    var changed:Bool {stale || generation != core.state.number("generation")}
    var action:String {removing ? "移除":"应用"}
    var operation:String {removing ? "removeExceptions":"applyExceptions"}
    var visible:[Fields] {confirming ? review.rows("rows"):page.rows("rows")}

    var body:some View {
        VStack(alignment:.leading,spacing:12) {
            EditorHeader(icon:"arrow.triangle.branch",title:removing ? "管理本地例外":"处理策略冲突",
                         subtitle:removing ? "移除后恢复订阅顺序。原规则变化或订阅停用时，例外会暂停。":"仅处理同一订阅内的域名冲突。不勾选就沿用原来的出口。")
            HStack {
                GroupTitle(confirming ? "确认"+action : (removing ? "已设例外":"当前筛选"),"已选 \(selection.rows.count) 项")
                Spacer()
                if !confirming && !visible.isEmpty {
                    LinkButton("全选本页"){
                        for row in visible where selection.accepts(row) {
                            selection.set(row, true)
                        }
                    }.disabled(pending || changed)
                }
                if pending {ProgressView().controlSize(.small)}
                if !confirming && page.number("count")>limit {
                    PageBar(start:offset,count:limit,total:page.number("count")){load($0)}.disabled(pending || changed)
                }
            }
            if !page.isEmpty && visible.isEmpty {
                Hint(removing ? "暂时没有本地例外。":"当前筛选下没有策略冲突。")
            } else {
                ScrollView {
                    LazyVStack(spacing:0) {
                        ForEach(visible.indices,id:\.self) {index in
                            let row=visible[index]
                            ConflictOption(row:row,removing:removing,confirming:confirming,
                                selected:Binding(get:{selection.contains(row)},set:{selection.set(row,$0)}),
                                allowed:selection.accepts(row))
                            if index+1<visible.count {Hairline()}
                        }
                    }
                }.id("\(offset)-\(confirming)").frame(height:visible.count==1 ? 114:264)
                    .disabled(pending)
                    .background(Ink.subtle,in:RoundedRectangle(cornerRadius:7))
            }
            if changed {
                HStack {
                    Text("规则或出口已变化，请重新检查。").foregroundStyle(Ink.amber)
                    Spacer()
                    Button("重新检查"){restart()}.disabled(pending)
                }
            } else if confirming {
                Hint(removing ? "确认移除所选例外？相关连接可能断开，其他例外和订阅保持不变。":"只在本机采用所选规则的策略组或出口，组内选择仍会生效。相关连接可能断开，可在「本地例外」中移除。",true)
            } else {
                Text(removing ? "右侧为原策略的首选出口。移除前会结合其他例外重新预判。":"右侧为所选策略的首选出口。同条件的规则请手动判断。阻断、跨来源及非域名冲突仅供查看。")
                    .font(TypeScale.note.font).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)
            }
            if !core.sheetIssue.isEmpty && !changed {Hint(core.sheetIssue,true)}
            HStack {
                if confirming {LinkButton("返回选择"){confirming=false}.disabled(pending)}
                else if !selection.rows.isEmpty {LinkButton("清空选择"){selection=ConflictSelection()}.disabled(pending)}
                Spacer()
                Button("取消"){nav.dismiss()}.keyboardShortcut(.cancelAction)
                Button(confirming ? "确认"+action : "预览变更…") {
                    if confirming {submit()} else {preview()}
                }.buttonStyle(PrimaryButtonStyle()).keyboardShortcut(.defaultAction).disabled(changed || pending || selection.rows.isEmpty)
                    .accessibilityIdentifier("review-exceptions-next")
            }
        }.formLayout().onAppear{restart()}
    }

    private func restart() {
        core.sheetIssue=""
        selection=ConflictSelection()
        generation=core.state.number("generation")
        confirming=false
        stale=false
        page=[:]
        load(0)
    }

    private func load(_ start:Int) {
        pending=true
        let query:Fields=["offset":start,"limit":limit,"group":original.string("group"),"search":original.string("search")]
        core.send("previewExceptions",["name":removing ? "active":"","query":query]) {reply in
            pending=false
            let next=reply.object("data")
            guard reply["error"]==nil else {return}
            guard next.number("generation")==generation else {stale=true;return}
            offset=start
            page=next
        }
    }

    private func submit() {
        guard !pending,!changed,confirming,!selection.rows.isEmpty,!review.string("digest").isEmpty else {return}
        pending=true
        let request:Fields=["ids":selection.ids,"generation":generation,"on":true,"digest":review.string("digest")]
        core.persist(onFailure:{_ in pending=false}) {
            core.send(operation,request){reply in
                pending=false
                if reply.string("error")=="stale" {stale=true;core.sheetIssue="";return}
                if reply["error"]==nil {
                    core.notice="已"+(removing ? "移除":"添加")+" \(reply.number("data")) 条本地例外。原订阅保持不变。"
                    nav.dismiss()
                }
            }
        }
    }
    private func preview() {
        guard !pending,!changed,!selection.rows.isEmpty else {return}
        core.sheetIssue=""
        pending=true
        core.send("reviewExceptionChanges",["name":operation,"ids":selection.ids,"generation":generation]) {reply in
            pending=false
            if reply.string("error")=="stale" {stale=true;core.sheetIssue="";return}
            guard reply["error"]==nil else {return}
            let result=reply.object("data")
            guard result.number("generation")==generation, !result.string("digest").isEmpty,
                Set(result.rows("rows").map(\.id))==Set(selection.ids) else {stale=true;return}
            review=result
            confirming=true
        }
    }
}

private struct ConflictOption:View {
    @EnvironmentObject var core:Core
    let row:Fields
    let removing,confirming:Bool
    @Binding var selected:Bool
    let allowed:Bool
    var category:String {
        switch row.string("reason") {
        case "blocked":return "涉及阻断"
        case "different_source":return "跨来源或本地"
        case "unsupported":return "需自行判断"
        case "inactive":return "暂未生效"
        case "pending_ip":return "需解析 IP"
        default:
            if removing {return "本地例外"}
            return row.string("kind")=="manual" ? "同条件 · 手选":"更具体"
        }
    }

    var body:some View {
        let domain=row.string("value")
        let suffix=row.string("rule")=="DOMAIN-SUFFIX"
        let match=row.number("earlier")>0 ? "#\(row.number("earlier")) ":""
        let owner=core.rowName(row.string("feed"))
        let prior=match+row.string("prior")
        let order=row.number("order")>0 ? " #\(row.number("order"))":""
        return HStack(alignment:.top,spacing:9) {
            if !confirming {
                Toggle("选择 "+domain,isOn:$selected).labelsHidden().toggleStyle(.checkbox).disabled(!allowed)
                    .accessibilityLabel((removing ? "移除":"采用")+domain+order)
                    .accessibilityIdentifier("exception-"+row.id)
            }
            VStack(alignment:.leading,spacing:5) {
                HStack(spacing:6) {
                    Text(verbatim:domain).font(TypeScale.emphasis.font).lineLimit(1).truncationMode(.middle).help(domain)
                    Text((suffix ? "含子域名":"仅此域名")+order).foregroundStyle(Ink.soft)
                    Spacer(minLength:2)
                    Text(!allowed && !row.id.isEmpty ? "已选同域名或达上限":category)
                        .foregroundStyle(row.id.isEmpty ? Ink.soft:(row.string("kind")=="manual" ? Ink.amber:Ink.blue))
                }
                Text(verbatim:owner+" · "+prior).lineLimit(1).truncationMode(.middle).help(owner+" · "+prior).foregroundStyle(Ink.soft)
                if row.string("reason")=="inactive" {
                    Text("原规则、出口或订阅当前不可用。").foregroundStyle(Ink.soft)
                } else {
                    let tcp=row.strings("tcp"), udp=row.strings("udp")
                    let nextTCP=row.strings("nextTCP"), nextUDP=row.strings("nextUDP")
                    if tcp==udp && nextTCP==nextUDP {
                        route("TCP / UDP",tcp,nextTCP)
                    } else {
                        route("TCP",tcp,nextTCP)
                        route("UDP",udp,nextUDP)
                    }
                }
            }
        }.font(TypeScale.note.font).padding(.vertical,10).padding(.horizontal,10)
            .background(!confirming && selected ? Ink.active:Color.clear)
    }
    func route(_ name:String,_ before:[String],_ after:[String])->some View {
        HStack(spacing:6) {
            Text(name).foregroundStyle(Ink.soft).cell(64)
            Text(core.pathLabel(before)).cell().help(core.pathLabel(before))
            if !row.id.isEmpty {
                Image(systemName:"arrow.right").foregroundStyle(Ink.soft)
                Text(core.pathLabel(after)).foregroundStyle(after.isEmpty ? Ink.amber:Ink.blue).cell().help(core.pathLabel(after))
            }
        }
    }
}
