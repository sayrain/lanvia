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
            IconBadge(symbol: icon, color: accent, size: 38, iconSize: 17, cornerRadius: 10, active: true)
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
            EditorHeader(icon:AppSymbol.vpn,title:original.isEmpty ? "添加企业 VPN" : "编辑企业 VPN",
                         subtitle:"保存配置不会发起登录，密码或私钥在连接时安全输入。",accent:Ink.indigo)
            Picker("协议",selection:$kind) {
                Text("EasyConnect").tag("easyconnect")
                Text("WireGuard").tag("wireguard")
            }.pickerStyle(.segmented).labelsHidden().disabled(!original.isEmpty)
            .onChange(of: kind) { _, _ in
                importedPrivateKey = ""
                saveImportedKey = true
                importNote = ""
                core.sheetIssue = ""
            }

            if kind=="easyconnect" {
                Grid(alignment:.leading,horizontalSpacing:14,verticalSpacing:11) {
                    GridRow { Text("名称").foregroundStyle(Ink.soft); TextField("办公网络",text:$name) }
                    GridRow {
                        Text("网关地址").foregroundStyle(Ink.soft)
                        TextField("",text:$gateway,prompt:Text(verbatim:"https://vpn.example.test:443"))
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
                                    } catch { core.sheetIssue = Message.text("read") }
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
                                } catch { core.sheetIssue = Message.text("read") }
                            }
                            Button("从剪贴板粘贴") {
                                if let text = NSPasteboard.general.string(forType:.string), !text.clean.isEmpty {
                                    parseWireGuardConf(text)
                                } else {
                                    core.sheetIssue = "剪贴板中没有 WireGuard 配置文本。"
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

                if !importNote.isEmpty {
                    let isWarn = importNote.contains("忽略") || importNote.contains("移除") || importNote.contains("默认路由") || importNote.contains("未")
                    Hint(importNote, isWarn)
                }

                CollapsibleSection("高级选项",summary:advancedSummary,isExpanded:$showAdvanced) {
                    Grid(alignment:.leading,horizontalSpacing:14,verticalSpacing:11) {
                        GridRow {Text("企业 DNS").foregroundStyle(Ink.soft);TextField("可选，须位于允许网段内",text:$dns)}
                        GridRow {Text("保活间隔").foregroundStyle(Ink.soft);TextField("0 或 15 至 600 秒",text:$keepalive)}
                    }
                    Hint("单一对端，每行一个 CIDR。请仅添加必要的企业网段，不支持默认路由。")
                }
            }
            if !core.sheetIssue.isEmpty { Hint(core.sheetIssue,true) }
            HStack {
                if !original.isEmpty {
                    Button("删除配置…",role:.destructive) {deleting=true}.disabled(pending)
                        .confirmationDialog("删除此配置及已记住的凭据？手动配置的公司范围将保留。",isPresented:$deleting,titleVisibility:.visible){
                            Button("删除配置和凭据",role:.destructive) {
                                pending = true
                                core.persist(onFailure:{_ in pending=false}) {
                                    core.send("deleteProfile",["id":original.string("id")]){r in
                                        pending = false
                                        guard r["error"]==nil else{return}
                                        do {try Vault.removeAll(profileID:original.string("id"))}
                                        catch {core.issue = Message.text("keychain")}
                                        core.notice = "已删除 VPN 配置。"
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
            core.sheetIssue = ""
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
            guard let interval=Int(keepalive.clean), !allowed.lines.isEmpty else {core.sheetIssue="请检查允许网段和保活间隔。";return}
            if !WireGuardImport.isValidKey(publicKey.clean) {
                core.sheetIssue = WireGuardImport.ParseError.invalidPublicKey.message
                return
            }
            if saveImportedKey && !importedPrivateKey.isEmpty && !WireGuardImport.isValidKey(importedPrivateKey) {
                core.sheetIssue = WireGuardImport.ParseError.invalidPrivateKey.message
                return
            }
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
                    if kind=="wireguard" {core.sheetIssue="请检查对端地址、端口、公钥、IP、允许网段及 DNS。"}
                    return
                }
                if kind=="wireguard" && saveImportedKey && !importedPrivateKey.isEmpty {
                    var savedProfile = profile
                    let newID = result.string("data")
                    if !newID.isEmpty { savedProfile["id"] = newID }
                    let targetID = savedProfile.string("id")
                    let account = Vault.account(savedProfile, username:"")
                    let keyToStore = importedPrivateKey
                    importedPrivateKey = ""
                    // 原子替换同配置旧私钥并写入新私钥，准确区分写入失败与旧钥匙串清理失败。
                    core.saveCredential(profileID: targetID, account: account, data: Data(keyToStore.utf8), context: .wireGuardPrivateKey)
                } else if !original.isEmpty {
                    let oldAccount = Vault.account(original, username:original.string("username"))
                    if oldAccount != Vault.account(profile,username:profile.string("username")) {
                        do { try Vault.removeAll(profileID:original.string("id")) } catch { core.issue = Message.text("keychain") }
                    }
                }
                close()
            }
        }
    }
    /// 严格解析单对端 WireGuard .conf 文本：校验失败原子保持现状不修改表单，校验成功全量覆盖全部字段杜绝串用残留。
    private func parseWireGuardConf(_ text:String) {
        core.sheetIssue = ""
        var form = WireGuardFormState(
            name: name,
            gateway: gateway,
            publicKey: publicKey,
            address: address,
            dns: dns,
            allowed: allowed,
            keepalive: keepalive,
            importedPrivateKey: importedPrivateKey,
            saveImportedKey: saveImportedKey,
            importNote: importNote
        )
        do {
            try form.applyImport(text)
            name = form.name
            gateway = form.gateway
            publicKey = form.publicKey
            address = form.address
            dns = form.dns
            keepalive = form.keepalive
            allowed = form.allowed
            importedPrivateKey = form.importedPrivateKey
            saveImportedKey = form.saveImportedKey
            importNote = form.importNote
        } catch let err as WireGuardImport.ParseError {
            core.sheetIssue = err.message
        } catch {
            core.sheetIssue = "未识别到有效的 WireGuard [Interface] / [Peer] 配置。"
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
    @ViewState private var pending = false
    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            EditorHeader(icon:AppSymbol.vpn,title:"公司网络范围",subtitle:"VPN 连接后，这些目标走企业 VPN。每行一项，也可以用逗号分隔。",accent:Ink.indigo)
            VStack(alignment:.leading,spacing:10) {
                Text("域名及其子域名").font(TypeScale.name.font)
                NetworkLines(text:$domains)
                Text("IP 地址或 CIDR 网段").font(TypeScale.name.font)
                NetworkLines(text:$networks)
            }.cardSurface(fill:Ink.subtle.opacity(0.65),border:Ink.stroke,cornerRadius:11,padding:13,elevated:false)
            Text(core.state.bool("recovered") ? "已恢复上一版。核对并保存后恢复联网，VPN 未连接时仍使用普通规则。" : "VPN 断开后，已识别的内网目标按本机配置处理，其余目标按本地与订阅规则分流。").font(TypeScale.note.font).lineSpacing(2).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)
            if !core.sheetIssue.isEmpty { Hint(core.sheetIssue,true) }
            HStack {
                Spacer()
                Button("取消",action:close).keyboardShortcut(.cancelAction)
                Button("保存并生效") {
                    pending = true
                    core.persist(onFailure:{_ in pending=false}) {
                        core.send("company",["domains":domains.lines,"networks":networks.lines]) { r in
                            pending = false
                            if r["error"] == nil { core.notice = "已保存公司网络范围。"; close() }
                        }
                    }
                }.buttonStyle(PrimaryButtonStyle(accent:Ink.indigoFill)).keyboardShortcut(.defaultAction).disabled(pending)
            }
        }.formLayout()
        .onAppear { core.sheetIssue = "";domains = core.policy.strings("domains").joined(separator:"\n"); networks = core.policy.strings("networks").joined(separator:"\n") }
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
    @ViewState private var dropTargeted=false
    private var isNewFeed: Bool { original.string("id").isEmpty }
    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            EditorHeader(icon:AppSymbol.subscription,title:isNewFeed ? "导入订阅" : "更新订阅来源",
                         subtitle:"仅按你的选择读取配置。预览不会改动原文件或当前规则。")
            if preview.isEmpty {
                TextField("订阅名称",text:$name).disabled(pending)
                VStack(alignment:.leading,spacing:6) {
                    Text("HTTPS 订阅地址")
                    HStack {
                        SubscriptionAddressInput(field:link,pending:pending)
                        if link.hasAddress {
                            Button("更换地址") {
                                core.sheetIssue=""
                                link.clear()
                                link.window?.makeFirstResponder(link)
                            }.disabled(pending)
                        }
                    }
                    Text("链接路径与订阅密钥已自动脱敏隐藏，可直接粘贴新地址。")
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)
                }
                HStack {
                    Button("选择 Clash 文件…") {
                        do {
                            if let text = try LocalFile.read(limit:6*1024*1024) {
                                if name.clean.isEmpty {name="本地订阅"}
                                load("previewFile",["text":text])
                            }
                        } catch { core.sheetIssue = Message.text("read") }
                    }
                    Text("或直接拖放 .yaml 文件到此窗口").font(TypeScale.caption.font).foregroundStyle(Ink.soft)
                    Spacer()
                    Button(!link.hasAddress && original.bool("remote") ? "预览当前来源" : "获取预览") {
                        if name.clean.isEmpty {name="新订阅"}
                        load("previewURL",["link":link.address.clean])
                    }.buttonStyle(PrimaryButtonStyle()).keyboardShortcut(.defaultAction)
                        .disabled(!link.hasAddress && !original.bool("remote"))
                }.disabled(pending)
                if pending { ProgressView("正在读取…").controlSize(.small) }
            } else {
                let feed = preview.object("feed")
                TextField("订阅名称",text:$name).disabled(pending)
                VStack(alignment:.leading,spacing:4) {
                    Text(feed.string("source"))
                    if feed.bool("viaSystem") {
                        Text("此来源遇到 Fake-IP 时，可通过现有系统代理获取订阅。")
                    }
                }.font(TypeScale.note.font).foregroundStyle(Ink.soft).fixedSize(horizontal:false,vertical:true)
                Text("\(feed.number("nodes")) 个节点   ·   \(preview.number("groups")) 个策略组   ·   \(preview.number("rules")) 条规则")
                let needsConfirm = preview.number("affected") > 0 || preview.number("tlsDowngraded") > 0
                if preview.number("affected")>0 {
                    Hint("有 \(preview.number("affected")) 个已选出口或规则目标将失效。相关连接会被阻断，需重新选择出口。",true)
                }
                if preview.number("tlsDowngraded")>0 {
                    Hint("有 \(preview.number("tlsDowngraded")) 个节点请求新的证书验证例外。跳过验证后无法确认服务器身份。可取消替换，在订阅菜单中启用严格验证后重试。",true)
                }
                if needsConfirm {
                    Toggle(preview.number("tlsDowngraded") > 0
                           ? "已知晓上述安全或出口变更，确认替换订阅"
                           : "确认替换，稍后重新选择出口",
                           isOn:$acceptRemoval).disabled(pending)
                }
                let review=SubscriptionReview(feed)
                if preview.number("tlsDowngraded")==0, let certificate=review.certificate {Hint(certificate,!review.strict)}
                if let settings=review.groups[.accepted] {
                    Text(settings.map(SubscriptionReview.display).joined(separator:"、")+(isNewFeed ? "将在确认后采用。":"保留本机选择。"))
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft)
                }
                if review.skipped>0 {
                    let other=review.lines.filter{SubscriptionReview.Section($0) != .accepted}
                    let hasDropped = review.groups[.nodes] != nil || review.groups[.rules] != nil
                    Text(hasDropped ? "部分节点或规则未采用（\(review.skipped) 项），可在下方核对" : "已自动忽略 \(review.skipped) 项本机客户端杂项（不影响节点连接）")
                        .font(TypeScale.note.font)
                        .foregroundStyle(hasDropped ? Ink.amber : Ink.soft)
                    if hasDropped {
                        ScrollView {
                            Text(other.joined(separator:"\n")).font(TypeScale.note.font).frame(maxWidth:.infinity,alignment:.leading)
                        }.frame(height:min(110,CGFloat(other.count)*34))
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
                if isNewFeed && !core.feeds.isEmpty {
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
            if !core.sheetIssue.isEmpty { Hint(core.sheetIssue,true) }
            HStack {
                if !preview.isEmpty {
                    LinkButton("重新选择来源") {
                        core.send("discard")
                        preview = [:]
                        acceptRemoval = false
                        core.sheetIssue = ""
                    }.disabled(pending)
                }
                Spacer()
                Button("取消") { active=false;link.clear();core.send("discard");close() }.keyboardShortcut(.cancelAction)
                if !preview.isEmpty {
                    Button("确认导入") {
                        core.sheetIssue=""
                        pending=true
                        core.persist(onFailure:{_ in pending=false}) {
                            guard active else {return}
                            var payload:Fields=["id":preview.string("token"),"name":name.clean,"interval":interval,"on":acceptRemoval]
                            if isNewFeed && !core.feeds.isEmpty && exclusiveImport { payload["exclusive"]=true }
                            core.send("applyPreview",payload) { result in
                                pending=false
                                if result["error"] == nil { close() }
                            }
                        }
                    }.buttonStyle(PrimaryButtonStyle()).keyboardShortcut(.defaultAction).disabled(name.clean.isEmpty || pending || ((preview.number("affected")>0 || preview.number("tlsDowngraded")>0) && !acceptRemoval))
                }
            }
        }
        .formLayout()
        .overlay {
            if dropTargeted && preview.isEmpty {
                RoundedRectangle(cornerRadius:12,style:.continuous)
                    .fill(Ink.blue.opacity(0.06))
                    .overlay(
                        RoundedRectangle(cornerRadius:12,style:.continuous)
                            .strokeBorder(Ink.blue,style:StrokeStyle(lineWidth:1.8,dash:[6,4]))
                    )
                    .overlay(
                        Label("松开以预览并导入订阅文件",systemImage:"tray.and.arrow.down")
                            .font(TypeScale.emphasis.font).foregroundStyle(Ink.blue)
                            .padding(.horizontal,16).padding(.vertical,10)
                            .background(Ink.page.opacity(0.94),in:RoundedRectangle(cornerRadius:8,style:.continuous))
                    )
                    .padding(10)
                    .allowsHitTesting(false)
            }
        }
        .onDrop(of:[.fileURL],isTargeted:$dropTargeted) { providers in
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
                    } catch { core.sheetIssue=Message.text("read") }
                }
            }
            return true
        }
        .onAppear {
            navigation.subscriptionInput=link;active=true;core.sheetIssue = ""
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
        core.sheetIssue = ""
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

/// 首次开启 TUN 或后台服务版本过旧时的原地原生引导 Sheet（2 步完成安装/更新并自动开启 TUN，不再强跳设置页）。
struct TUNSetupSheet: View {
    @EnvironmentObject var core: Core
    @EnvironmentObject var nav: Navigation
    @ViewState private var working = false

    private var outdated: Bool { core.serviceOutdated }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            EditorHeader(
                icon: AppSymbol.tun,
                title: outdated ? "同步更新后台网络服务" : "首次开启 TUN 接管",
                subtitle: outdated
                    ? "当前已安装的后台网络服务版本过旧，更新后将自动为你开启 TUN。"
                    : "仅需管理员授权安装一次，之后开关 TUN 与系统代理均可免密秒切。",
                accent: Ink.teal
            )

            VStack(alignment: .leading, spacing: 8) {
                Text(outdated
                     ? "将把系统中的 Lanvia 后台网络服务更新至当前版本（\(Brand.version)），随后自动开启 TUN 虚拟网卡。"
                     : "将在系统安装 Lanvia 后台网络服务，完成后自动为你开启 TUN 接管，无需跳转设置页或重复操作。")
                    .font(TypeScale.note.font).foregroundStyle(Ink.primary)
                    .lineSpacing(2).fixedSize(horizontal: false, vertical: true)
                Text("· 仅用于虚拟网卡路由与系统代理，不影响已有订阅、规则与 VPN 凭据。")
                    .font(TypeScale.caption.font).foregroundStyle(Ink.soft)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .cardSurface(fill: Ink.subtle.opacity(0.75), border: Ink.stroke, cornerRadius: 10, padding: 13, elevated: false)

            if !core.sheetIssue.isEmpty {
                Hint(core.sheetIssue, true)
            }

            HStack {
                if working || core.networkServiceChanging {
                    ProgressView().controlSize(.small)
                    Text(outdated ? "正在更新并启动 TUN…" : "正在安装并启动 TUN…")
                        .font(TypeScale.note.font).foregroundStyle(Ink.soft)
                }
                Spacer()
                Button("取消") { nav.dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(working || core.networkServiceChanging)
                Button(outdated ? "更新并开启 TUN" : "安装并开启 TUN") {
                    working = true
                    core.manageNetworkService(register: true, repair: outdated) { ok in
                        working = false
                        if ok {
                            nav.dismiss()
                            core.toggleTunnel(true)
                        }
                    }
                }
                .buttonStyle(PrimaryButtonStyle(accent: Ink.tealFill))
                .keyboardShortcut(.defaultAction)
                .disabled(working || core.networkServiceChanging)
            }
        }
        .formLayout()
        .onAppear { core.sheetIssue = "" }
    }
}
