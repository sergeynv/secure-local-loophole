// The QR code (docs/DESIGN.md 6): CoreImage's CIQRCodeGenerator at level M, no vendored encoder. It works headless,
// so the tests generate it and decode it (CIDetector) in memory. Copied from smgw's SMGApprove/QRCode.swift (37d8c24).

import CoreGraphics
import CoreImage
import Foundation

public enum QRCode {
    public enum Failure: Error, Equatable, CustomStringConvertible {
        case noGenerator
        case tooLong
        case render

        public var description: String {
            switch self {
            case .noGenerator: return "CoreImage has no CIQRCodeGenerator"
            case .tooLong: return "the text doesn't fit a QR code"
            case .render: return "the QR code couldn't be rendered"
            }
        }
    }

    /// One pixel per module, as CoreImage makes it (with its own one-module margin).
    public static func modules(_ text: String, correction: String = "M") throws -> CIImage {
        guard let f = CIFilter(name: "CIQRCodeGenerator") else { throw Failure.noGenerator }
        f.setValue(Data(text.utf8), forKey: "inputMessage")
        f.setValue(correction, forKey: "inputCorrectionLevel")
        guard let out = f.outputImage, out.extent.width > 0 else { throw Failure.tooLong }
        return out
    }

    /// The modules per side, CoreImage's margin excluded: 33 is version 4.
    public static func moduleCount(_ text: String, correction: String = "M") throws -> Int {
        Int(try modules(text, correction: correction).extent.width) - 2
    }

    /// Black on white, `scale` pixels per module, nearest neighbour, with a quiet zone of `quiet` modules.
    public static func image(_ text: String, scale: Int = 8, quiet: Int = 4, correction: String = "M") throws -> CGImage {
        let m = try modules(text, correction: correction)
        let scaled = m.samplingNearest().transformed(by: CGAffineTransform(scaleX: CGFloat(scale), y: CGFloat(scale)))
        let pad = CGFloat(max(0, quiet - 1) * scale)
        let canvas = scaled.extent.insetBy(dx: -pad, dy: -pad).integral
        let composed = scaled.composited(over: CIImage(color: .white).cropped(to: canvas))
        let context = CIContext(options: [.useSoftwareRenderer: true, .cacheIntermediates: false])
        guard
            let cg = context.createCGImage(
                composed, from: canvas, format: .RGBA8, colorSpace: CGColorSpace(name: CGColorSpace.sRGB))
        else { throw Failure.render }
        return cg
    }

    /// Every QR code CIDetector finds in `image`: the tests' check.
    public static func decode(_ image: CGImage) -> [String] {
        let context = CIContext(options: [.useSoftwareRenderer: true])
        let detector = CIDetector(
            ofType: CIDetectorTypeQRCode, context: context, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        return detector?.features(in: CIImage(cgImage: image)).compactMap { ($0 as? CIQRCodeFeature)?.messageString } ?? []
    }
}
