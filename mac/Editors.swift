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
    var accent: Color = Ink.blue
    var body: some View {
        HStack(spacing:12) {
            Image(systemName:icon).font(.system(size:18,weight:.semibold)).foregroundStyle(accent)
                .frame(width:40,height:40)
                .background(accent.opacity(0.12),in:RoundedRectangle(cornerRadius:10,style:.continuous))
            VStack(alignment:.leading,spacing:3) {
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
    @ViewState private var legacyTLS = false
    @ViewState private var kind = "easyconnect"
    @ViewState private var address = ""
    @ViewState private var publicKey = ""
    @ViewState private var allowed = ""
    @ViewState private var keepalive = "0"
    @ViewState private var importedPrivateKey = ""
    @ViewState private var saveImportedKey = true
    @ViewState private var importNote = ""
    @ViewState private var pending = false
    @ViewState private var showAdvanced = false
    private var advancedSummary: String {
        var tags: [String] = []
        if !dns.clean.isEmpty { tags.append("自定义 DNS") }
        if kind == "easyconnect" {
            if !ca.isEmpty { tags.append("企业 CA") }
            if legacyTLS { tags.append("TLS 1.1 已启用") }
        } else if (Int(keepalive.clean) ?? 0) > 0 {
            tags.append("保活 \(keepalive.clean)s")
        }
        if tags.isEmpty {
            return kind == "easyconnect" ? "企业 DNS · 自定义 CA 证书 · TLS 1.1 兼容" : "企业 DNS · 保活间隔"
        }
        return tags.joined(separator: " · ")
    }
    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            EditorHeader(icon:"lock.shield.fill",title:original.isEmpty ? "添加企业 VPN" : "编辑企业 VPN",
                         subtitle:"保存配置不会发起登录，密码或私钥在连接时安全输入。",accent:Ink.indigo)
            Picker("协议",selection:$kind) {
                Text("EasyConnect").tag("easyconnect")
                Text("WireGuard").tag("wireguard")
            }.pickerStyle(.segmented).labelsHidden().disabled(!original.isEmpty)

            if kind=="easyconnect" {
                Grid(alignment:.leading,horizontalSpacing:14,verticalSpacing:11) {
                    GridRow { Text("名称").foregroundStyle(Ink.soft); TextField("办公网络",text:$name) }
                    GridRow {
                        Text("网关地址").foregroundStyle(Ink.soft)
                        HStack(spacing:8) {
                            TextField("",text:$gateway,prompt:Text(verbatim:"https://vpn.example.test:443"))
                            Button("导入…") {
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
                    GridRow { Text("登录账号").foregroundStyle(Ink.soft); TextField("也可在连接时输入",text:$username) }
                    GridRow {
                        Text("身份验证").foregroundStyle(Ink.soft)
                        ChoiceMenu("身份验证",selection:$automatic,value:automatic ? "自动生成 TOTP":"手动输入口令或验证码") {
                            Text("手动输入口令或验证码").tag(false)
                            Text("自动生成 TOTP").tag(true)
                        }
                    }
                }.cardSurface(fill:Ink.subtle.opacity(0.65),border:Ink.stroke,cornerRadius:11,padding:13,elevated:false)

                CollapsibleSection("高级选项",summary:advancedSummary,isExpanded:$showAdvanced) {
                    Grid(alignment:.leading,horizontalSpacing:14,verticalSpacing:11) {
                        GridRow { Text("企业 DNS").foregroundStyle(Ink.soft); TextField("默认使用网关下发的地址",text:$dns) }
                        GridRow {
                            Text("CA 证书").foregroundStyle(Ink.soft)
                            HStack {
                                Text(ca.isEmpty ? "系统信任库" : "已指定本配置企业 CA").foregroundStyle(Ink.soft)
                                Spacer()
                                if !ca.isEmpty { Button("移除") { ca = "" } }
                                Button("选择 PEM…") {
                                    do {
                                        if let file = try LocalFile.read(limit:256*1024) { ca = file }
                                    } catch { core.issue = Message.text("read") }
                                }
                            }
                        }
                        GridRow {
                            Text("隧道兼容").foregroundStyle(Ink.soft)
                            Toggle("兼容旧版网关数据隧道（TLS 1.1）",isOn:$legacyTLS)
                        }
                    }
                    Hint(legacyTLS
                        ? "登录门户仍强制 TLS 1.2+ 与证书/主机名校验，仅 L3 数据隧道允许协商 TLS 1.1。"
                        : "默认要求 TLS 1.2+ 并校验主机名。若旧版深信服网关报加密不兼容，可勾选上方隧道兼容。")
                }
            } else {
                Grid(alignment:.leading,horizontalSpacing:14,verticalSpacing:11) {
                    GridRow { Text("名称").foregroundStyle(Ink.soft); TextField("办公网络",text:$name) }
                    GridRow {
                        Text("快捷导入").foregroundStyle(Ink.soft)
                        HStack(spacing:8) {
                            Button("导入 .conf 文件…") {
                                do {
                                    if let text = try LocalFile.read(limit:128*1024,fileTypes:[.plainText,.data]) {
                                        parseWireGuardConf(text)
                                    }
                                } catch { core.issue = Message.text("read") }
                            }
                            Button("从剪贴板粘贴") {
                                if let text = NSPasteboard.general.string(forType:.string), !text.clean.isEmpty {
                                    parseWireGuardConf(text)
                                } else {
                                    core.issue = "剪贴板中没有 WireGuard 配置文本。"
                                }
                            }
                            Spacer()
                        }
                    }
                    GridRow {Text("对端地址").foregroundStyle(Ink.soft);TextField("",text:$gateway,prompt:Text(verbatim:"vpn.example.test:51820"))}
                    GridRow {Text("对端公钥").foregroundStyle(Ink.soft);TextField("Base64 格式",text:$publicKey)}
                    GridRow {Text("本机隧道 IP").foregroundStyle(Ink.soft);TextField("10.20.0.2, fd00:12::2",text:$address)}
                    GridRow {
                        Text("允许网段").foregroundStyle(Ink.soft)
                        NetworkLines(text:$allowed,height:72)
                    }
                    if !importedPrivateKey.isEmpty {
                        GridRow {
                            Text("本机私钥").foregroundStyle(Ink.soft)
                            Toggle("已解析 PrivateKey，保存时写入本机加密存储",isOn:$saveImportedKey)
                        }
                    }
                }.cardSurface(fill:Ink.subtle.opacity(0.65),border:Ink.stroke,cornerRadius:11,padding:13,elevated:false)

                CollapsibleSection("高级选项",summary:advancedSummary,isExpanded:$showAdvanced) {
                    Grid(alignment:.leading,horizontalSpacing:14,verticalSpacing:11) {
                        GridRow {Text("企业 DNS").foregroundStyle(Ink.soft);TextField("可选，须位于允许网段内",text:$dns)}
                        GridRow {Text("保活间隔").foregroundStyle(Ink.soft);TextField("0 或 15 至 600 秒",text:$keepalive)}
                    }
                    Hint(importNote.isEmpty ? "单一对端，每行一个 CIDR。请仅添加必要的企业网段，不支持默认路由。":importNote, !importNote.isEmpty)
                }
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
                Button("保存",action:save).buttonStyle(PrimaryButtonStyle(accent:Ink.indigoFill)).keyboardShortcut(.defaultAction)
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
            legacyTLS = original.bool("legacyTLS")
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
            profile["legacyTLS"]=legacyTLS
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
                if kind=="wireguard" && saveImportedKey && !importedPrivateKey.isEmpty {
                    var savedProfile = profile
                    let newID = result.string("data")
                    if !newID.isEmpty { savedProfile["id"] = newID }
                    let account = Vault.account(savedProfile, username:"")
                    do { try Vault.save(Data(importedPrivateKey.utf8), account:account) }
                    catch { core.issue = Message.text("keychain") }
                    importedPrivateKey = ""
                }
                close()
            }
        }
    }
    /// 解析标准 WireGuard .conf 文本，自动剔除全网默认路由并保护私钥仅存于内存或本机加密存储。
    private func parseWireGuardConf(_ text:String) {
        core.issue = ""
        importNote = ""
        var section = ""
        var parsedEndpoint = "", parsedPub = "", parsedAddr = "", parsedDNS = "", parsedKeep = "", parsedPriv = ""
        var parsedAllowed:[String] = []
        var filteredDefault = false
        for raw in text.components(separatedBy:.newlines) {
            let line = raw.split(separator:"#",maxSplits:1).first.map(String.init)?.clean ?? ""
            if line.isEmpty { continue }
            if line.hasPrefix("[") && line.hasSuffix("]") {
                section = line.lowercased()
                continue
            }
            guard let eq = line.firstIndex(of:"=") else { continue }
            let k = String(line[..<eq]).clean.lowercased()
            let v = String(line[line.index(after:eq)...]).clean
            if section == "[interface]" {
                switch k {
                case "privatekey": parsedPriv = v
                case "address": parsedAddr = v.lines.map { String($0.prefix(while:{$0 != "/"})) }.joined(separator:", ")
                case "dns": parsedDNS = v
                default: break
                }
            } else if section == "[peer]" {
                switch k {
                case "publickey": parsedPub = v
                case "endpoint": parsedEndpoint = v
                case "persistentkeepalive": parsedKeep = v
                case "allowedips":
                    for cidr in v.lines {
                        if cidr == "0.0.0.0/0" || cidr == "::/0" { filteredDefault = true }
                        else { parsedAllowed.append(cidr) }
                    }
                default: break
                }
            }
        }
        guard !parsedEndpoint.isEmpty || !parsedPub.isEmpty else {
            core.issue = "未识别到有效的 WireGuard [Interface] / [Peer] 配置。"
            return
        }
        if name.clean.isEmpty { name = "企业 WireGuard" }
        if !parsedEndpoint.isEmpty { gateway = parsedEndpoint }
        if !parsedPub.isEmpty { publicKey = parsedPub }
        if !parsedAddr.isEmpty { address = parsedAddr }
        if !parsedDNS.isEmpty { dns = parsedDNS }
        if !parsedKeep.isEmpty { keepalive = parsedKeep }
        if !parsedAllowed.isEmpty { allowed = parsedAllowed.joined(separator:"\n") }
        if !parsedPriv.isEmpty { importedPrivateKey = parsedPriv; saveImportedKey = true }
        if filteredDefault {
            importNote = "已自动忽略 0.0.0.0/0 或 ::/0 默认路由，请确认「允许网段」仅包含公司内网 CIDR。"
        } else {
            importNote = "已从 WireGuard 配置自动填入字段，请核对后保存。"
        }
    }
}

struct NetworkLines:View {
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
            EditorHeader(icon:"building.2",title:"公司网络范围",subtitle:"VPN 连接后，这些目标走企业 VPN。每行一项，也可以用逗号分隔。",accent:Ink.indigo)
            VStack(alignment:.leading,spacing:10) {
                Text("域名及其子域名").font(TypeScale.name.font)
                NetworkLines(text:$domains)
                Text("IP 地址或 CIDR 网段").font(TypeScale.name.font)
                NetworkLines(text:$networks)
            }.cardSurface(fill:Ink.subtle.opacity(0.65),border:Ink.stroke,cornerRadius:11,padding:13,elevated:false)
            Text(core.state.bool("recovered") ? "已恢复上一版。核对并保存后恢复联网，VPN 未连接时仍使用普通规则。" : "VPN 断开后，已识别的内网目标按本机配置处理，其余目标按本地与订阅规则分流。").font(TypeScale.note.font).lineSpacing(2).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)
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
                }.buttonStyle(PrimaryButtonStyle(accent:Ink.indigoFill)).keyboardShortcut(.defaultAction)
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
    @ViewState private var exclusiveImport=true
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
                    Text("或直接拖放 .yaml 文件到此窗口").font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                    Spacer()
                    Button("获取预览") {
                        if name.clean.isEmpty {name="新订阅"}
                        load("previewURL",["link":link.address.clean])
                    }.buttonStyle(PrimaryButtonStyle()).keyboardShortcut(.defaultAction).disabled(!link.hasAddress)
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
                let review=SubscriptionReview(feed)
                if let certificate=review.certificate {Hint(certificate,!review.strict)}
                if let settings=review.groups[.accepted] {
                    Text(settings.map(SubscriptionReview.display).joined(separator:"、")+(original.isEmpty ? "将在确认后采用。":"保留本机选择。"))
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft)
                }
                if review.skipped>0 {
                    let other=review.lines.filter{SubscriptionReview.Section($0) != .accepted}
                    Text("未采用 \(review.skipped) 项，可在订阅详情中检查与处理").foregroundStyle(Ink.amber)
                    ScrollView {
                        Text(other.joined(separator:"\n")).font(TypeScale.note.font).frame(maxWidth:.infinity,alignment:.leading)
                    }.frame(height:min(120,CGFloat(other.count)*36))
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
                if original.isEmpty && !core.feeds.isEmpty {
                    VStack(alignment:.leading,spacing:4) {
                        Toggle("停用其他订阅，仅启用此订阅（推荐）",isOn:$exclusiveImport).disabled(pending)
                        Text("避免多套机场订阅的同名策略组与兜底规则冲突；如需同时叠加多份节点可取消勾选。")
                            .font(TypeScale.caption.font).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)
                    }
                    .padding(.horizontal,11).padding(.vertical,9)
                    .frame(maxWidth:.infinity,alignment:.leading)
                    .background(Ink.subtle,in:RoundedRectangle(cornerRadius:9,style:.continuous))
                    .overlay(RoundedRectangle(cornerRadius:9,style:.continuous).strokeBorder(Ink.stroke,lineWidth:1))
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
                            var payload:Fields=["id":preview.string("token"),"name":name.clean,"interval":interval,"on":acceptRemoval]
                            if original.isEmpty && !core.feeds.isEmpty && exclusiveImport { payload["exclusive"]=true }
                            core.send("applyPreview",payload) { result in
                                pending=false
                                if result["error"] == nil { close() }
                            }
                        }
                    }.buttonStyle(PrimaryButtonStyle()).keyboardShortcut(.defaultAction).disabled(name.clean.isEmpty || pending || (preview.number("affected")>0 && !acceptRemoval))
                }
            }
        }
        .formLayout()
        .onDrop(of:[.fileURL],isTargeted:nil) { providers in
            guard preview.isEmpty, !pending,
                  let provider=providers.first(where:{$0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier)}) else {return false}
            provider.loadItem(forTypeIdentifier:UTType.fileURL.identifier,options:nil) { item,_ in
                let url:URL? = (item as? Data).flatMap { URL(dataRepresentation:$0,relativeTo:nil) } ?? (item as? URL)
                guard let url else {return}
                Task { @MainActor in
                    do {
                        let text=try PrivateFile.read(url,limit:6*1024*1024)
                        if name.clean.isEmpty {
                            let stem=url.deletingPathExtension().lastPathComponent
                            name=stem.isEmpty ? "本地订阅":stem
                        }
                        load("previewFile",["text":text])
                    } catch { core.issue=Message.text("read") }
                }
            }
            return true
        }
        .onAppear {
            navigation.subscriptionInput=link;active=true;core.issue = ""
            name = original.string("name").isEmpty ? original.string("droppedName") : original.string("name")
            interval = original.number("interval")
            let dropped = original.string("droppedText")
            if !dropped.isEmpty && preview.isEmpty {
                if name.clean.isEmpty { name = "本地订阅" }
                load("previewFile",["text":dropped])
            }
        }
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
