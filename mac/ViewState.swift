import SwiftUI

// Explicit property-wrapper spelling also builds with the standalone Apple
// Command Line Tools, which may omit the optional SwiftUI macro plug-in.
typealias ViewState<Value> = SwiftUI.State<Value>
