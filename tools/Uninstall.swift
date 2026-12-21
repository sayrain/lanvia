// Run from the source tree with xcrun swift tools/Uninstall.swift.
// Only the matching app may be moved. No service, data file, login item,
// preference or keychain entry is ever removed from this script.
import Foundation
import AppKit
import Darwin

func stop(_ text:String)->Never {
    FileHandle.standardError.write(Data((text+"\n").utf8))
    exit(1)
}
func check(_ program:String,_ arguments:[String])->Int32{
    let task=Process()
    task.executableURL=URL(fileURLWithPath:program)
    task.environment=["PATH":"/usr/bin:/bin:/usr/sbin:/sbin"]
    task.arguments=arguments
    task.standardOutput=FileHandle.nullDevice
    task.standardError=FileHandle.nullDevice
    do{try task.run();task.waitUntilExit();return task.terminationStatus}
    catch{return -1}
}
let manager=FileManager.default
let args=Array(CommandLine.arguments.dropFirst())
let allowed=["--user","--trash"]
guard args.allSatisfy(allowed.contains), Set(args).count==args.count else {
    stop("用法  xcrun swift tools/Uninstall.swift [--user] [--trash]")
}
guard geteuid() != 0 && geteuid()==getuid() else {stop("请用普通用户运行。")}
let contract=URL(fileURLWithPath:#filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("brand.json")
guard let data=try? Data(contentsOf:contract),
      let brand=try? JSONSerialization.jsonObject(with:data) as? [String:Any],
      brand["product"] as? String == "Lanvia",
      let identity=ProcessInfo.processInfo.environment["LANVIA_BUNDLE_ID"] ?? brand["bundleID"] as? String,
      identity.lowercased().split(separator:".").contains("lanvia"),
      identity.range(of:#"^[a-zA-Z][a-zA-Z0-9-]*(?:\.[a-zA-Z0-9-]+){2,}$"#,options:.regularExpression) != nil else {stop("未找到有效的 Lanvia 标识。")}
#if LANVIA_UNINSTALL_QA
guard let sandbox=ProcessInfo.processInfo.environment["LANVIA_DISPOSABLE_HOME"] else {stop("缺少测试目录。")}
let home=URL(fileURLWithPath:sandbox).resolvingSymlinksInPath()
guard home.lastPathComponent.hasPrefix("uninstall-"),args.contains("--user") else{stop("测试路径不符合要求。")}
let folder=home.appendingPathComponent("Applications")
let busy=manager.fileExists(atPath:home.appendingPathComponent("running").path)
#else
let home=manager.homeDirectoryForCurrentUser
let folder=args.contains("--user") ? home.appendingPathComponent("Applications"):URL(fileURLWithPath:"/Applications")
let busy = !NSRunningApplication.runningApplications(withBundleIdentifier:identity).isEmpty
#endif
let app=folder.appendingPathComponent("Lanvia.app")
let journal=home.appendingPathComponent("Library/Application Support/Lanvia/proxy-recovery.lv")
if busy {stop("请先从 Lanvia 菜单栏退出。")}
guard !manager.fileExists(atPath:journal.path) else {stop("有尚未恢复的系统代理记录。请在 Lanvia 设置中恢复后重试。")}
guard app.path==app.resolvingSymlinksInPath().path,folder.path==folder.resolvingSymlinksInPath().path else {stop("拒绝处理符号链接。")}
var fingerprint=stat()
let certLeaf = (brand["codeSigningFingerprint"] as? String ?? "").lowercased()
let validCode: Bool = check("/usr/bin/codesign",["--verify","--strict","--deep","-R=identifier \""+identity+"\"",app.path])==0
    || (certLeaf.utf8.count == 40 && check("/usr/bin/codesign",["--verify","--strict","--deep","-R=identifier \""+identity+"\" and certificate leaf = H\""+certLeaf+"\"",app.path])==0)
guard lstat(app.path,&fingerprint)==0, fingerprint.st_mode&S_IFMT==S_IFDIR,
      let bundle=Bundle(url:app),bundle.bundleIdentifier==identity,
      bundle.object(forInfoDictionaryKey:"CFBundleExecutable") as? String=="Lanvia",
      bundle.object(forInfoDictionaryKey:"LanviaHelper") as? String==identity+".network",
      bundle.object(forInfoDictionaryKey:"LanviaCore") as? String=="lanvia-core",
      bundle.object(forInfoDictionaryKey:"LanviaKeychain") as? String==identity+".vault",
      validCode
else {stop("没有找到签名及标识匹配的 Lanvia.app，未做修改。")}
#if !LANVIA_UNINSTALL_QA
if check("/bin/launchctl",["print","system/"+identity+".network"])==0 {
    stop("网络服务仍在注册中，请先在 Lanvia 设置中取消注册。")
}
#endif
print("检查通过 · "+app.path)
print("只处理应用。请先在设置中关闭登录项和网络服务，确认代理已恢复，再退出。用户数据与钥匙串保持原样。")
if !args.contains("--trash") {print("预览结束，未做修改。确认卸载时在同一命令后添加 --trash。");exit(0)}
var current=stat()
guard lstat(app.path,&current)==0, current.st_dev==fingerprint.st_dev,
      current.st_ino==fingerprint.st_ino,app.path==app.resolvingSymlinksInPath().path
else {stop("应用已发生变化，请重新核对。")}
do {
    #if LANVIA_UNINSTALL_QA
    try manager.moveItem(at:app,to:home.appendingPathComponent("TestTrash/Lanvia.app"))
    #else
    try manager.trashItem(at:app,resultingItemURL:nil)
    #endif
    print("已将 Lanvia.app 移入废纸篓。")
} catch {stop("系统未允许移动，请在访达中核对应用位置和权限。")}
