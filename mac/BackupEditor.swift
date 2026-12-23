import SwiftUI
import Foundation

struct BackupEditor:View {
    @EnvironmentObject var core:Core
    @EnvironmentObject var nav:Navigation
    let kind:Editor
    @ViewState private var encrypted=false
    @ViewState private var password=""
    @ViewState private var confirm=""
    @ViewState private var buffer=""
    @ViewState private var preview:Fields=[:]
    @ViewState private var working=false
    @ViewState private var replacing=false
    @ViewState private var active=true
    var restoring:Bool {kind == .restore}
    var single:Bool {kind == .subscriptionExport}
    var body:some View {
        VStack(alignment:.leading,spacing:15) {
            EditorHeader(icon:restoring ? "arrow.counterclockwise":"square.and.arrow.up",
                         title:restoring ? "预览与恢复":single ? "导出订阅":"备份配置",
                         subtitle:restoring ? "仅从你信任的来源恢复。会先显示范围，确认前不写入配置。":"不含 VPN 密码、私钥、动态口令、会话、日志和流量历史。")
            if restoring {
                restoreFields
            } else {
                exportFields
            }
            if encrypted && preview.isEmpty {
                SecureField(restoring ? "备份密码":"设置独立密码，至少 12 个字符",text:$password)
                if !restoring {
                    SecureField("再次输入密码",text:$confirm)
                    if !password.isEmpty {
                        let ready = password.count >= 12 && password == confirm
                        let msg = password.count < 12 ? "还需至少 \(12 - password.count) 个字符" : (password == confirm ? "密码长度和确认均已通过":"两次输入的密码不一致")
                        StatusMark(msg, ready ? Ink.teal : Ink.amber)
                    }
                }
            }
            if working {ProgressView("处理中…").controlSize(.small)}
            FormEnd(buttonText,disabled:!allowed) {
                if restoring {
                    if preview.isEmpty {readPreview()} else if preview.bool("feedOnly"){apply()} else {replacing=true}
                } else { save() }
            }
        }.formLayout()
        .onAppear{core.sheetIssue=""}
        .onDisappear{active=false;password="";confirm="";buffer=""}
        .confirmationDialog("用所选备份替换当前配置？",isPresented:$replacing,titleVisibility:.visible){
            Button("确认恢复",role:.destructive){apply()}
            Button("取消",role:.cancel){}
        } message:{Text("请先核对目标网关及企业 CA。原有的本机权限设置不会从文件导入。")}
    }
    var allowed:Bool {
        if working {return false}
        if restoring {return !preview.isEmpty || !buffer.isEmpty && (!encrypted || !password.isEmpty)}
        return !encrypted || password.count>=12 && password==confirm
    }
    var buttonText:String {
        if restoring {return preview.isEmpty ? "查看预览":preview.bool("feedOnly") ? "导入为停用副本":"恢复配置…"}
        return encrypted ? "加密并保存…":"保存…"
    }
    @ViewBuilder var exportFields:some View {
        Picker("导出内容",selection:$encrypted) {
            Text(single ? "不含凭据的摘要":"不含凭据的配置").tag(false)
            Text(single ? "加密订阅":"加密完整配置").tag(true)
        }.pickerStyle(.segmented).labelsHidden()
        if single {
            KeyValue("所选订阅",nav.original.label)
            Hint(encrypted ? "包含此订阅的地址、节点凭据、策略组和规则。恢复时不会覆盖已有订阅。" : "仅保存名称、节点总数和更新时间。摘要不能用于恢复订阅。",encrypted)
        } else {
            Hint(encrypted ? "包含订阅地址、节点凭据、VPN 账号及配置、企业 CA 和手动规则。网关下发的授权不备份。请妥善保管文件与密码。":"将保存网关地址、公司范围、规则、配置名称和偏好值。移除账号、私有 CA 和节点内容。恢复时沿用本机订阅。",true)
        }
    }
    @ViewBuilder var restoreFields:some View {
        HStack {
            Button(buffer.isEmpty && preview.isEmpty ? "选择备份文件…":"重新选择…"){choose()}.disabled(working)
            if !buffer.isEmpty || !preview.isEmpty {Text(encrypted ? "加密文件":"配置 JSON").foregroundStyle(Ink.soft)}
        }
        if !preview.isEmpty {
            if preview.bool("feedOnly") {
                KeyValue("订阅",preview.string("feedName"))
                Hint("将新增一个停用副本。请在订阅页检查并手动启用，自动更新默认关闭。")
            } else {
                Text("恢复后有 \(preview.number("profiles")) 个 VPN 配置、\(preview.number("feeds")) 个订阅和 \(preview.number("rules")) 条本地规则。")
                Text("合并后的公司范围包含 \(preview.number("domains")) 个域名和 \(preview.number("networks")) 个网段。")
                if !preview.rows("targets").isEmpty {
                    ScrollView {
                        VStack(alignment:.leading,spacing:9) {
                            ForEach(preview.rows("targets").indices,id:\.self) {i in
                                let p=preview.rows("targets")[i]
                                KeyValue(p.string("name"),p.string("gateway")+(p.bool("privateCA") ? " · 含企业 CA":""))
                            }
                        }
                    }.frame(height:128)
                }
                Hint(encrypted ? "将替换本地规则、VPN 配置和订阅，保留本机偏好与公司范围。订阅定时更新和自动口令将关闭。":"将替换本地规则与 VPN 配置，沿用本机订阅、偏好和公司范围。需要重新填写账号和私有 CA。",true)
            }
        }
    }
    func choose(){
        do {
            guard let text=try LocalFile.read(limit:56*1024*1024) else {return}
            core.sheetIssue="";preview=[:];password="";buffer=text
            encrypted=text.prefix(40).contains("LANVIA-")
        } catch{core.sheetIssue=Message.text("read")}
    }
    func readPreview(){
        working=true
        core.send(encrypted ? "previewEncrypted":"restorePreview",["text":buffer,"password":password,"on":encrypted]){r in
            working=false
            if active && r["error"]==nil {core.sheetIssue="";preview=r.object("data");buffer=""}
        }
        password=""
    }
    func apply(){
        core.persist {
            working=true
            core.send("restore",["id":preview.string("token")]){r in
                working=false
                if r["error"]==nil {core.notice=preview.bool("feedOnly") ? "已导入为停用副本。":"已恢复配置，请核对服务器和规则。";nav.dismiss()}
            }
        }
    }
    func save(){
        if single && !encrypted {
            let f=nav.original
            let summary:Fields=["name":f.label,"count":f.number("nodes"),"updated":f.number("updated")]
            guard let data=try? JSONSerialization.data(withJSONObject:summary,options:[.prettyPrinted,.sortedKeys]),let raw=String(data:data,encoding:.utf8) else {core.sheetIssue=Message.text("save");return}
            write(raw)
            return
        }
        let op=encrypted ? (single ? "backupFeed":"backupEncrypted"):"export"
        working=true
        core.send(op,["id":nav.original.id,"on":encrypted,"password":encrypted ? password:""]){r in
            working=false
            if r["error"]==nil && active {write(r.string("data"))}
        }
    }
    func write(_ text:String){
        guard !text.isEmpty else {core.sheetIssue=Message.text("save");return}
        do {
            let file=(single ? "Lanvia-Subscription":"Lanvia-Config")+(encrypted ? ".lvbackup":".json")
            if try LocalFile.save(text,suggested:file){
                password="";confirm=""
                core.notice="已保存文件。"
                nav.dismiss()
            }
        } catch {core.sheetIssue=Message.text("save")}
    }
}
