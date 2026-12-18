import AppKit
import SwiftUI
import UniformTypeIdentifiers

extension String {
    var clean: String { trimmingCharacters(in:.whitespacesAndNewlines) }
    var lines: [String] { components(separatedBy:CharacterSet(charactersIn:",，;；\n")).map(\.clean).filter { !$0.isEmpty } }
}

@MainActor
enum LocalFile {
    static func read(limit: Int, fileTypes: [UTType] = [.plainText,.data]) throws -> String? {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = fileTypes
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return try PrivateFile.read(url,limit:limit)
    }
    @discardableResult static func save(_ content: String, suggested name: String) throws -> Bool {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        guard panel.runModal() == .OK, let url = panel.url else { return false }
        try PrivateFile.write(content,to:url)
        return true
    }
}

struct EditorHeader: View {
    let icon: String
    let title: String
    let subtitle: String
    var body: some View {
        HStack(spacing:12) {
            Image(systemName:icon).font(.system(size:24,weight:.medium)).foregroundStyle(.blue).frame(width:36)
            VStack(alignment:.leading,spacing:4) {
                Text(title).font(TypeScale.dialog.font).accessibilityAddTraits(.isHeader)
                Text(subtitle).font(TypeScale.note.font).lineSpacing(2).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)
            }
        }
    }
}
struct ProfileEditor: View {
    @ObservedObject var core: Core
    let original: Fields
    let close: () -> Void
    @ViewState private var deleting = false
    @ViewState private var name = ""
    @ViewState private var gateway = ""
    @ViewState private var username = ""
    @ViewState private var dns = ""
    @ViewState private var ca = ""
    @ViewState private var automatic = false
    @ViewState private var kind = "easyconnect"
    @ViewState private var address = ""
    @ViewState private var publicKey = ""
    @ViewState private var allowed = ""
    @ViewState private var keepalive = "0"
    @ViewState private var pending = false
    var body: some View {
        VStack(alignment:.leading,spacing:16) {
            EditorHeader(icon:"lock.shield",title:original.isEmpty ? "添加企业 VPN" : "编辑企业 VPN",
                         subtitle:"保存配置不会发起登录。密码或私钥在连接时输入。")
            Grid(alignment:.leading,horizontalSpacing:16,verticalSpacing:12) {
                GridRow {
                    Text("协议")
                    Picker("协议",selection:$kind) {
                        Text("EasyConnect").tag("easyconnect")
                        Text("WireGuard").tag("wireguard")
                    }.pickerStyle(.segmented).labelsHidden().disabled(!original.isEmpty)
                }
                GridRow { Text("名称"); TextField("办公网络",text:$name) }
                if kind=="easyconnect" {
                GridRow {
                    Text("网关")
                    HStack {
                        TextField("https://vpn.example.test:443",text:$gateway)
                        Button("从文件填入…") {
                            do {
                                if let value = try LocalFile.read(limit:1024,fileTypes:[.plainText])?.clean {
                                    guard let url = URL(string:value), url.scheme == "https", url.host != nil,
                                          url.user == nil, url.password == nil, url.query == nil,
                                          url.fragment == nil, ["","/"].contains(url.path) else { core.issue = Message.text("invalid");return }
                                    gateway = value
                                    if name.clean.isEmpty { name = "办公网络" }
                                    core.issue = ""
                                }
                            } catch { core.issue = Message.text("read") }
                        }
                    }
                }
                GridRow { Text("账号"); TextField("也可在连接时输入",text:$username) }
                GridRow { Text("企业 DNS"); TextField("默认使用网关下发的地址",text:$dns) }
                GridRow {
                    Text("身份验证")
                    ChoiceMenu("身份验证",selection:$automatic,value:automatic ? "自动生成 TOTP":"按网关要求手动输入口令") {
                        Text("按网关要求手动输入口令").tag(false)
                        Text("自动生成 TOTP").tag(true)
                    }
                }
                GridRow {
                    Text("证书")
                    HStack {
                        Text(ca.isEmpty ? "系统信任库" : "本配置的企业 CA").foregroundStyle(Ink.soft)
                        Spacer()
                        if !ca.isEmpty { Button("移除") { ca = "" } }
                        Button("选择 PEM…") {
                            do {
                                if let file = try LocalFile.read(limit:256*1024) { ca = file }
                            } catch { core.issue = Message.text("read") }
                        }
                    }
                }
                } else {
                    GridRow {Text("对端");TextField("vpn.example.test:51820",text:$gateway)}
                    GridRow {Text("对端公钥");TextField("Base64 格式",text:$publicKey)}
                    GridRow {Text("本机隧道 IP");TextField("10.20.0.2, fd00:12::2",text:$address)}
                    GridRow {
                        Text("允许网段")
                        NetworkLines(text:$allowed,height:76)
                    }
                    GridRow {Text("企业 DNS");TextField("可选，须位于允许网段内",text:$dns)}
                    GridRow {Text("保活间隔");TextField("0 或 15 至 600 秒",text:$keepalive)}
                }
            }
            if kind=="easyconnect" {
            Text("登录和数据隧道均要求 TLS 1.2 或更高版本并校验主机名。企业 CA 仅用于此配置。")
                .font(TypeScale.note.font).foregroundStyle(Ink.soft).lineSpacing(2).fixedSize(horizontal:false,vertical:true)
            } else {
                Hint("单一对端，每行一个 CIDR。请仅添加必要的企业网段，不支持默认路由。")
            }
            if !core.issue.isEmpty { Hint(core.issue,true) }
            HStack {
                if !original.isEmpty {
                    Button("删除配置…",role:.destructive) {deleting=true}
                        .confirmationDialog("删除此配置及已记住的凭据？手动配置的公司范围将保留。",isPresented:$deleting,titleVisibility:.visible){
                            Button("删除配置和凭据",role:.destructive) {
                                core.persist {
                                    core.send("deleteProfile",["id":original.string("id")]){r in
                                        guard r["error"]==nil else{return}
                                        do {try Vault.remove(Vault.account(original,username:original.string("username")))}
                                        catch {core.issue = Message.text("keychain")}
                                        close()
                                    }
                                }
                            }
                            Button("取消",role:.cancel){}
                        }
                }
                Spacer()
                Button("取消",action:close).keyboardShortcut(.cancelAction)
                Button("保存",action:save).buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                    .disabled(name.clean.isEmpty || gateway.clean.isEmpty || pending)
            }
        }.formLayout()
        .onAppear {
            core.issue = ""
            name = original.string("name")
            gateway = original.string("gateway")
            username = original.string("username")
            ca = original.string("ca")
            dns = original.strings("dns").joined(separator:", ")
            automatic = original.bool("automatic")
            if !original.isEmpty {kind=original.string("type")}
            publicKey=original.string("publicKey")
            address=original.string("address")
            allowed=original.strings("allowed").joined(separator:"\n")
            keepalive=String(original.number("keepalive"))
        }
    }
    private func save() {
        var profile: Fields = ["id":original.id, "name":name.clean, "type":kind, "gateway":gateway.clean,"dns":dns.lines]
        if kind=="easyconnect" {
            profile["username"]=username.clean
            profile["ca"]=ca
            profile["automatic"]=automatic
        } else {
            guard let interval=Int(keepalive.clean), !allowed.lines.isEmpty else {core.issue="请检查允许网段和保活间隔。";return}
            profile["publicKey"]=publicKey.clean
            profile["address"]=address.lines.joined(separator:",")
            profile["allowed"]=allowed.lines
            profile["keepalive"]=interval
        }
        core.persist {
            pending = true
            core.send("saveProfile",["profile":profile]) { result in
                pending = false
                guard result["error"] == nil else {
                    if kind=="wireguard" {core.issue="请检查对端地址、端口、公钥、IP、允许网段及 DNS。"}
                    return
                }
                if !original.isEmpty {
                    let oldAccount = Vault.account(original, username:original.string("username"))
                    if oldAccount != Vault.account(profile,username:profile.string("username")) {
                        do { try Vault.remove(oldAccount) } catch { core.issue = Message.text("keychain") }
                    }
                }
                close()
            }
        }
    }
}

private struct NetworkLines:View {
    @Binding var text:String
    var height:CGFloat=88
    @FocusState private var focused:Bool
    var body:some View {
        TextEditor(text:$text).font(TypeScale.body.font).lineSpacing(2).focused($focused)
            .autocorrectionDisabled().scrollContentBackground(.hidden)
            .padding(8).frame(height:height)
            .background(Ink.page,in:RoundedRectangle(cornerRadius:7))
            .overlay(RoundedRectangle(cornerRadius:7).stroke(focused ? Ink.blue:Ink.stroke))
    }
}

struct CompanyEditor: View {
    @ObservedObject var core: Core
    let close: () -> Void
    @ViewState private var domains = ""
    @ViewState private var networks = ""
    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            EditorHeader(icon:"building.2",title:"公司网络范围",subtitle:"VPN 连接后优先匹配。每行一项，也可以用逗号分隔。")
            Text("域名及其子域名").font(TypeScale.name.font)
            NetworkLines(text:$domains)
            Text("IP 地址或 CIDR 网段").font(TypeScale.name.font)
            NetworkLines(text:$networks)
            Text(core.state.bool("recovered") ? "已恢复上一版。核对并保存后恢复联网，VPN 未连接时仍使用普通规则。" : "VPN 断开后，公司域名可能由普通 DNS 解析或交给订阅节点。可在分流规则中单独设置。").font(TypeScale.note.font).lineSpacing(2).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)
            if !core.issue.isEmpty { Hint(core.issue,true) }
            HStack {
                Spacer()
                Button("取消",action:close).keyboardShortcut(.cancelAction)
                Button("保存并生效") {
                    core.persist {
                        core.send("company",["domains":domains.lines,"networks":networks.lines]) { r in
                            if r["error"] == nil { close() }
                        }
                    }
                }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            }
        }.formLayout()
        .onAppear { core.issue = "";domains = core.policy.strings("domains").joined(separator:"\n"); networks = core.policy.strings("networks").joined(separator:"\n") }
    }
}

struct ImportEditor: View {
    @EnvironmentObject var navigation:Navigation
    @ObservedObject var core: Core
    let original: Fields
    let close: () -> Void
    @ViewState private var name = ""
    @StateObject private var link = SubscriptionAddressField()
    @ViewState private var preview: Fields = [:]
    @ViewState private var pending = false
    @ViewState private var active = true
    @ViewState private var interval = 0
    @ViewState private var acceptRemoval=false
    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            EditorHeader(icon:"square.and.arrow.down",title:original.isEmpty ? "导入订阅" : "更新订阅来源",
                         subtitle:"仅按你的选择读取配置。预览不会改动原文件或当前规则。")
            if preview.isEmpty {
                TextField("订阅名称",text:$name).disabled(pending)
                VStack(alignment:.leading,spacing:6) {
                    Text("HTTPS 订阅地址")
                    HStack {
                        SubscriptionAddressInput(field:link,pending:pending)
                        if link.hasAddress {
                            Button("更换地址") {
                                core.issue=""
                                link.clear()
                                link.window?.makeFirstResponder(link)
                            }.disabled(pending)
                        }
                    }
                    Text("路径和参数已隐藏，可直接粘贴新链接。仅遇到虚拟地址（Fake-IP）时使用现有系统代理。")
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)
                }
                HStack {
                    Button("选择 Clash 文件…") {
                        do {
                            if let text = try LocalFile.read(limit:6*1024*1024) {
                                if name.clean.isEmpty {name="本地订阅"}
                                load("previewFile",["text":text])
                            }
                        } catch { core.issue = Message.text("read") }
                    }
                    Spacer()
                    Button("获取预览") {
                        if name.clean.isEmpty {name="新订阅"}
                        load("previewURL",["link":link.address.clean])
                    }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(!link.hasAddress)
                }.disabled(pending)
                if pending { ProgressView("正在读取…").controlSize(.small) }
            } else {
                let feed = preview.object("feed")
                TextField("订阅名称",text:$name).disabled(pending)
                VStack(alignment:.leading,spacing:4) {
                    Text(feed.string("source"))
                    if feed.bool("viaSystem") {
                        Text("已通过现有系统代理获取。后续遇到 Fake-IP 时沿用此方式。")
                    }
                }.font(TypeScale.note.font).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)
                Text("\(feed.number("nodes")) 个节点   ·   \(preview.number("groups")) 个策略组   ·   \(preview.number("rules")) 条规则")
                if preview.number("affected")>0 {
                    Hint("有 \(preview.number("affected")) 个已选出口或规则目标将失效。相关连接会被阻断，需重新选择出口。",true)
                    Toggle("确认替换，稍后重新选择出口",isOn:$acceptRemoval).disabled(pending)
                }
                let issues=feed.strings("issues")
                let certificate=issues.first?.hasPrefix("已保留证书验证")==true ? issues.first:nil
                if let certificate {Hint(certificate,true)}
                if preview.number("skipped") > 0 {
                    let other=issues.dropFirst(certificate==nil ? 0:1)
                    Text("已忽略 \(preview.number("skipped")) 项设置").foregroundStyle(Ink.amber)
                    if !other.isEmpty {
                        ScrollView {
                            Text(other.joined(separator:"\n")).font(TypeScale.note.font).frame(maxWidth:.infinity,alignment:.leading)
                        }.frame(height:min(120,CGFloat(other.count)*36))
                    }
                }
                if feed.bool("remote") {
                    HStack {
                        Text("自动更新")
                        ChoiceMenu("自动更新",selection:$interval,value:interval==0 ? "关闭":"每 \(interval) 小时") {
                            Text("关闭").tag(0)
                            ForEach(Array(Set([1,6,12,24,72,168]+(interval>0 ? [interval]:[]))).sorted(),id:\.self) { n in Text("每 \(n) 小时").tag(n) }
                        }.disabled(pending)
                    }
                }
            }
            if !core.issue.isEmpty { Hint(core.issue,true) }
            HStack {
                Spacer()
                Button("取消") { active=false;link.clear();core.send("discard");close() }.keyboardShortcut(.cancelAction)
                if !preview.isEmpty {
                    Button("应用兼容项") {
                        core.issue=""
                        pending=true
                        core.persist(onFailure:{_ in pending=false}) {
                            guard active else {return}
                            core.send("applyPreview",["id":preview.string("token"),"name":name.clean,"interval":interval,"on":acceptRemoval]) { result in
                                pending=false
                                if result["error"] == nil { close() }
                            }
                        }
                    }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction).disabled(name.clean.isEmpty || pending || (preview.number("affected")>0 && !acceptRemoval))
                }
            }
        }
        .formLayout()
        .onAppear { navigation.subscriptionInput=link;active=true;core.issue = "";name = original.string("name");interval = original.number("interval") }
        .onDisappear { active=false;link.clear() }
        .onChange(of:core.ready) { _,ready in if !ready {pending=false} }
    }
    private func load(_ op:String, _ values:Fields) {
        guard !pending,core.ready else {return}
        pending = true
        core.issue = ""
        var fields = values
        fields["name"] = name.clean;fields["id"] = original.string("id")
        core.send(op,fields) { value in
            guard active else {return}
            pending=false
            guard value["error"]==nil else {return}
            preview=value.object("data")
            if !preview.isEmpty {link.clear()}
        }
    }
}
