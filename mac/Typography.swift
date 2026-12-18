import AppKit
import SwiftUI
import CoreText

/// Latin and numerals use the bundled variable face. macOS resolves Chinese
/// at the corresponding PingFang weight. CTFont retains both the exact file
/// descriptor and its cascade, including in a mixed Chinese/English label.
enum TypeScale: CaseIterable {
    case caption, badge, note, action, body, name, emphasis
    case section, dialog, title, brand, metric, rate, code

    var points: CGFloat {
        switch self {
        case .caption, .badge: return 11
        case .note, .action, .code: return 12
        case .body, .name, .emphasis: return 13
        case .section: return 14
        case .dialog, .metric: return 17
        case .title, .brand: return 19
        case .rate: return 20
        }
    }
    var weight: Int {
        switch self {
        case .caption, .note, .body, .code: return 400
        case .badge, .action, .name: return 500
        default: return 600
        }
    }
    var chineseFace: String {
        weight == 400 ? "PingFangSC-Regular" : weight == 500 ? "PingFangSC-Medium" : "PingFangSC-Semibold"
    }
    static let url = Bundle.main.url(forResource:"GoogleSans",withExtension:"ttf",subdirectory:"Fonts")
    private static let source: CTFontDescriptor? = {
        guard let url else {return nil}
        // Process lifetime only. Never install or change the user's fonts.
        CTFontManagerRegisterFontsForURL(url as CFURL,.process,nil)
        return (CTFontManagerCreateFontDescriptorsFromURL(url as CFURL) as? [CTFontDescriptor])?.first
    }()
    private static let fonts = Dictionary(uniqueKeysWithValues:allCases.map{($0,$0.create())})
    private func create() -> NSFont {
        guard let source=Self.source else {return fallback}
        let axes:[NSNumber:Int] = [0x77676874:weight, 0x6f70737a:points<18 ? 17:18] // wght, opsz
        let cjk = CTFontDescriptorCreateWithNameAndSize(chineseFace as CFString,points)
        let features = [[kCTFontFeatureTypeIdentifierKey:kNumberSpacingType,
                         kCTFontFeatureSelectorIdentifierKey:kMonospacedNumbersSelector]]
        let attributes = [kCTFontCascadeListAttribute:[cjk],kCTFontVariationAttribute:axes,
                          kCTFontFeatureSettingsAttribute:features] as CFDictionary
        let face = CTFontDescriptorCreateCopyWithAttributes(source,attributes)
        return CTFontCreateWithFontDescriptor(face,points,nil) as NSFont
    }
    private var fallback:NSFont {
        .monospacedDigitSystemFont(ofSize:points,weight:weight == 400 ? .regular : weight == 500 ? .medium:.semibold)
    }
    var native:NSFont {Self.fonts[self] ?? fallback}
    var font:Font {Font(native)}
    static func verify() -> Bool {
        guard let url else {return false}
        return allCases.allSatisfy { style in
            let font=style.native
            guard font.familyName == "Google Sans",
                  let actual=CTFontCopyAttribute(font,kCTFontURLAttribute) as? URL,
                  actual.resolvingSymlinksInPath()==url.resolvingSymlinksInPath() else {return false}
            let sizes = "0123456789".map{(String($0) as NSString).size(withAttributes:[.font:font]).width}
            guard let first=sizes.first, first>0, sizes.allSatisfy({abs($0-first)<0.01}) else {return false}
            let run=CTFontCreateForString(font,"岚渡" as CFString,CFRange(location:0,length:2))
            return CTFontCopyPostScriptName(run) as String == style.chineseFace
        }
    }
}
