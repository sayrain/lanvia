import Foundation

@main
struct ComponentChecks {
    static func main() {
        guard (try? Component.core.verifiedURL()) != nil,
              (try? Component.proxy.verifiedURL()) != nil else {exit(3)}
        #if LANVIA_NETWORK_BUILT
        guard (try? Component.network.verifiedURL()) != nil, (try? Component.update.verifiedURL()) != nil else {exit(3)}
        #endif
    }
}
