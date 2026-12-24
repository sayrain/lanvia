import Foundation

@main
struct ComponentChecks {
    static func main() {
        guard (try? Component.core.verifiedURL()) != nil,
              (try? Component.proxy.verifiedURL()) != nil else {exit(3)}
        #if LANVIA_NETWORK_BUILT
        guard let service = try? Component.network.verifiedURL(), (try? Component.update.verifiedURL()) != nil else {exit(3)}
        if CommandLine.arguments.count == 2 {
            let installed = URL(fileURLWithPath:CommandLine.arguments[1])
            guard Component.network.matchesCode(at:installed, bundled:service) else {exit(4)}
        }
        #endif
    }
}
