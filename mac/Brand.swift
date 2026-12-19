import AppKit

enum Brand {
    static func value(_ key: String) -> String {
        guard let value = Bundle.main.object(forInfoDictionaryKey: key) as? String else {
            preconditionFailure("无效的应用标识")
        }
        return value
    }
    static let name = value("CFBundleName")
    static let title = name + "（" + value("LanviaLocalized") + "）"
    static let version = value("CFBundleShortVersionString")
    static let bundleID = value("CFBundleIdentifier")
    static let api = String(Bundle.main.object(forInfoDictionaryKey:"LanviaAPI") as? Int ?? -1)
    static let core = value("LanviaCore")
    static let scheme = value("LanviaScheme")
    static let keychain = value("LanviaKeychain")
    static let data = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent(name, isDirectory: true)
}

enum VPNPhase: String, CaseIterable, Codable {
    case off, connected, connecting, otp, error
    var label: String {
        switch self {
        case .off: return "未连接"
        case .connected: return "已连接"
        case .connecting: return "连接中"
        case .otp: return "等待动态口令"
        case .error: return "连接异常"
        }
    }
}

struct MenuKey: Hashable {
    var phase: VPNPhase
    var tun: Bool
    var system: Bool
    var mode: String {
        switch (tun,system) {
        case (false,false): return "均关闭"
        case (true,false): return "TUN"
        case (false,true): return "系统代理"
        case (true,true): return "TUN + 系统代理"
        }
    }
    var label: String { label(for: phase.label) }
    func label(for status:String) -> String { "Lanvia · VPN " + status + " · " + (mode == "均关闭" ? "TUN 和系统代理均关闭" : mode) }
}

@MainActor
final class MenuImages {
    private var images = [MenuKey: NSImage]()
    init() throws {
        let resources = Bundle.main.resourceURL!
        let lines = try String(contentsOf: resources.appendingPathComponent("states.csv"), encoding: .utf8)
            .split(whereSeparator: { $0.isNewline }).dropFirst().map { $0.split(separator: ",").map(String.init) }
        guard lines.count == 20 else { throw CocoaError(.fileReadCorruptFile) }
        for phase in VPNPhase.allCases {
            for tun in [true, false] {
                for system in [true, false] {
                    let key = MenuKey(phase: phase, tun: tun, system: system)
                    guard let row = lines.first(where: { $0.count == 3 && $0[0] == phase.label && $0[1] == key.mode }) else {
                        throw CocoaError(.fileReadCorruptFile)
                    }
                    let name = row[2]
                    let dir = resources.appendingPathComponent("Menu/\(name).imageset")
                    let image = NSImage(size: NSSize(width: 18, height: 18))
                    for (suffix,pixels) in [("",18),("@2x",36)] {
                        let url = dir.appendingPathComponent(name + suffix + ".png")
                        guard let rep = NSBitmapImageRep(data: try Data(contentsOf: url)), rep.pixelsWide == pixels, rep.pixelsHigh == pixels else {
                            throw CocoaError(.fileReadCorruptFile)
                        }
                        rep.size = image.size
                        image.addRepresentation(rep)
                    }
                    image.isTemplate = true
                    image.accessibilityDescription = key.label
                    images[key] = image
                }
            }
        }
    }
    subscript(_ key: MenuKey) -> NSImage { images[key]! }
    func validate() -> Bool {
        images.count == 20 && images.allSatisfy { key, image in
            image.isTemplate && image.size == NSSize(width: 18,height: 18)
            && image.representations.map(\.pixelsWide).sorted() == [18,36]
            && image.accessibilityDescription == key.label
        }
    }
}
