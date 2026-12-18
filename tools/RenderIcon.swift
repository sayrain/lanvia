// Re-export the selected vector with the system WebKit renderer. No screenshot or crop.
import AppKit
import WebKit

@MainActor
final class Renderer: NSObject, WKNavigationDelegate {
    let web = WKWebView()
    var source = ""
    let directory = URL(fileURLWithPath: "assets/App/Lanvia.iconset", isDirectory: true)

    func start() throws {
        let data = try Data(contentsOf: URL(fileURLWithPath: "assets/App/B-Lanvia.svg"))
        source = data.base64EncodedString()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        web.navigationDelegate = self
        web.loadHTMLString("<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; img-src data:\">", baseURL: nil)
        DispatchQueue.main.asyncAfter(deadline: .now() + 30) { exit(2) }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        Task {
            do {
                for size in [16, 32, 128, 256, 512] {
                    for scale in [1, 2] {
                        let pixels = size * scale
                        let result = try await webView.callAsyncJavaScript("""
                            const img = new Image();
                            img.src = 'data:image/svg+xml;base64,' + svg;
                            await img.decode();
                            const canvas = document.createElement('canvas');
                            canvas.width = canvas.height = dimension;
                            canvas.getContext('2d').drawImage(img, 0, 0, dimension, dimension);
                            return canvas.toDataURL('image/png').split(',')[1];
                            """, arguments: ["svg": source, "dimension": pixels], in: nil, contentWorld: .page)
                        guard let encoded = result as? String, let png = Data(base64Encoded: encoded) else { exit(3) }
                        let suffix = scale == 2 ? "@2x" : ""
                        try png.write(to: directory.appendingPathComponent("icon_\(size)x\(size)\(suffix).png"), options: .atomic)
                    }
                }
                exit(0)
            } catch {
                fputs("Icon export failed: \(error)\n", stderr)
                exit(1)
            }
        }
    }
}

@main
struct IconMain {
    @MainActor static func main() throws {
        let application = NSApplication.shared
        application.setActivationPolicy(.prohibited)
        let renderer = Renderer()
        try renderer.start()
        withExtendedLifetime(renderer) { application.run() }
    }
}
