// A QR code for the terminal, so the device's Camera can open the profiles page: CoreImage's CIQRCodeGenerator (as
// smgw's setup window draws it), printed two modules per character with ANSI colours, dark on light whatever the
// terminal's theme.

import CoreGraphics
import CoreImage
import Foundation

public enum TerminalQR {
    public static func render(_ text: String) -> String? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let image = filter.outputImage,
            let cg = CIContext().createCGImage(image, from: image.extent)
        else { return nil }
        let width = cg.width, height = cg.height
        var pixels = [UInt8](repeating: 255, count: width * height)
        guard let context = CGContext(
            data: &pixels, width: width, height: height, bitsPerComponent: 8, bytesPerRow: width,
            space: CGColorSpaceCreateDeviceGray(), bitmapInfo: CGImageAlphaInfo.none.rawValue)
        else { return nil }
        context.draw(cg, in: CGRect(x: 0, y: 0, width: width, height: height))
        let margin = 2
        func dark(_ x: Int, _ y: Int) -> Bool {
            let px = x - margin, py = y - margin
            guard px >= 0, py >= 0, px < width, py < height else { return false }
            return pixels[py * width + px] < 128
        }
        let black = "\u{1B}[38;5;16m", white = "\u{1B}[38;5;231m", onBlack = "\u{1B}[48;5;16m", onWhite = "\u{1B}[48;5;231m"
        var out = ""
        for y in stride(from: 0, to: height + 2 * margin, by: 2) {
            for x in 0..<(width + 2 * margin) {
                out += (dark(x, y) ? black : white) + (dark(x, y + 1) ? onBlack : onWhite) + "\u{2580}"
            }
            out += "\u{1B}[0m\n"
        }
        return out
    }
}
