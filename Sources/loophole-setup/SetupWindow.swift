// The QR window (docs/DESIGN.md 6). Adapted from smgw's smgw-approve/SetupWindow.swift (37d8c24), without revoke or
// the changes panel, and with the covering CA made prominent.
//
// What protects the code in the window:
// - It's drawn, never put into a text field: the QR and the URL under it are one custom view that isn't an
//   accessibility element, so a process with Accessibility access can't read the code out of the window's element
//   tree. Elsewhere the window shows the URL without the code.
// - `sharingType = .none` keeps the window out of screenshots and screen sharing where macOS honours it.
// - No copy, no drag, no Copy button: any local process can read the clipboard.
// - Cancel, Reject and the address picker only end or move the setup. Approve lets one redemption through, one the
//   daemon has already checked against the code's hash; a process that could click it runs as the user, which the
//   threat model leaves out (docs/DESIGN.md 1).
//
// What protects the device: the covering CA's name, ranges and SHA-256, prominent, with the advice to compare it with
// the device before turning on the CA's trust. The first download is plain HTTP; the comparison is what rules out a
// swapped profile.
//
// What protects the Mac from a stolen code (docs/DESIGN.md 6): after redemption, nothing is issued until the user
// approves it here. The box names the redeemer, its address and the addresses that downloaded the CA profile, and
// warns when they don't match. Neither button is the default, so Return approves nothing.

import AppKit
import SLLCore
import SLLSetup

/// The QR and its URL, drawn.
final class QRView: NSView {
    static let side: CGFloat = 280
    static let captionHeight: CGFloat = 26

    var payload: String? {
        didSet {
            guard payload != oldValue else { return }
            image = payload.flatMap { try? QRCode.image($0, scale: 8, quiet: 4) }.map {
                NSImage(cgImage: $0, size: NSSize(width: Self.side, height: Self.side))
            }
            needsDisplay = true
        }
    }

    private var image: NSImage?

    override var isFlipped: Bool { true }
    override var intrinsicContentSize: NSSize { NSSize(width: Self.side + 40, height: Self.side + Self.captionHeight) }
    override func isAccessibilityElement() -> Bool { false }
    override func accessibilityChildren() -> [Any]? { [] }
    override func accessibilityValue() -> Any? { nil }
    override func accessibilityLabel() -> String? { nil }

    override func draw(_ dirtyRect: NSRect) {
        NSColor.white.setFill()
        bounds.fill()
        let qrRect = NSRect(x: (bounds.width - Self.side) / 2, y: 0, width: Self.side, height: Self.side)
        let centered = NSMutableParagraphStyle()
        centered.alignment = .center
        if let image, let payload {
            image.draw(
                in: qrRect, from: .zero, operation: .copy, fraction: 1, respectFlipped: true,
                hints: [.interpolation: NSNumber(value: NSImageInterpolation.none.rawValue)])
            (payload as NSString).draw(
                in: NSRect(x: 0, y: Self.side + 6, width: bounds.width, height: Self.captionHeight - 6),
                withAttributes: [
                    .font: NSFont.monospacedSystemFont(ofSize: 9.5, weight: .regular), .foregroundColor: NSColor.black,
                    .paragraphStyle: centered,
                ])
        } else {
            (SetupSnapshot.noCode as NSString).draw(
                in: NSRect(x: 0, y: Self.side / 2 - 10, width: bounds.width, height: 20),
                withAttributes: [
                    .font: NSFont.systemFont(ofSize: 12), .foregroundColor: NSColor.darkGray, .paragraphStyle: centered,
                ])
        }
    }
}

@MainActor
final class SetupWindow: NSObject, NSWindowDelegate {
    var onCancel: () -> Void = {}
    var onChoose: (IPv4Address) -> Void = { _ in }
    var onApprove: () -> Void = {}
    var onReject: () -> Void = {}
    /// The Close button, once the session is over.
    var onDone: () -> Void = {}

    static let width: CGFloat = 400

    private let panel: NSPanel
    private let qr = QRView()
    private let heading = SetupWindow.label("", font: .boldSystemFont(ofSize: 15))
    private let addressPopup = NSPopUpButton(frame: .zero, pullsDown: false)
    private let countdown = SetupWindow.label("", font: .monospacedDigitSystemFont(ofSize: 12, weight: .regular))
    private let caTitle = SetupWindow.label("", font: .boldSystemFont(ofSize: 13))
    private let caRanges = SetupWindow.label("", font: .systemFont(ofSize: 12))
    private let fingerprint = SetupWindow.label("", font: .monospacedSystemFont(ofSize: 13, weight: .semibold))
    private let advice = SetupWindow.label(SetupSnapshot.compareAdvice, font: .boldSystemFont(ofSize: 12))
    private var stepLabels: [NSTextField] = []
    private let approvalBox = NSStackView()
    private let approvalTitle = SetupWindow.label(SetupSnapshot.approvalTitle, font: .boldSystemFont(ofSize: 14))
    private let approvalWho = SetupWindow.label("", font: .systemFont(ofSize: 12))
    private let approvalDownloads = SetupWindow.label("", font: .systemFont(ofSize: 12))
    private let approvalWarning = SetupWindow.label("", font: .boldSystemFont(ofSize: 12))
    private let approvalAdvice = SetupWindow.label(SetupSnapshot.approvalAdvice, font: .systemFont(ofSize: 11))
    private let approvalCountdown = SetupWindow.label("", font: .monospacedDigitSystemFont(ofSize: 11, weight: .regular))
    private let approve = NSButton(title: "Approve", target: nil, action: nil)
    private let reject = NSButton(title: "Reject", target: nil, action: nil)
    private let closedLabel = SetupWindow.label("", font: .boldSystemFont(ofSize: 12))
    private let warning = SetupWindow.label(SetupSnapshot.screenWarning, font: .systemFont(ofSize: 11))
    private let cancel = NSButton(title: "Cancel", target: nil, action: nil)
    private var snapshot: SetupSnapshot?
    private var shown = false

    /// A wrapping label nobody can select, copy or edit.
    static func label(_ text: String, font: NSFont) -> NSTextField {
        let l = NSTextField(wrappingLabelWithString: text)
        l.font = font
        l.isSelectable = false
        l.isEditable = false
        l.preferredMaxLayoutWidth = width - 40
        return l
    }

    override init() {
        panel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: Self.width, height: 760), styleMask: [.titled, .closable],
            backing: .buffered, defer: false)
        super.init()
        panel.title = "Secure Localhost Loophole: enroll a device"
        panel.level = .floating
        panel.sharingType = .none
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.delegate = self

        advice.textColor = .systemOrange
        warning.textColor = .secondaryLabelColor
        addressPopup.target = self
        addressPopup.action = #selector(choose)
        cancel.target = self
        cancel.action = #selector(cancelOrClose)
        cancel.keyEquivalent = "\u{1b}"
        approve.target = self
        approve.action = #selector(approveClicked)
        reject.target = self
        reject.action = #selector(rejectClicked)
        approvalWarning.textColor = .systemRed
        approvalAdvice.textColor = .secondaryLabelColor

        for l in [approvalTitle, approvalWho, approvalDownloads, approvalWarning, approvalAdvice, approvalCountdown] {
            l.preferredMaxLayoutWidth = Self.width - 60
        }
        let buttons = NSStackView(views: [reject, approve])
        buttons.orientation = .horizontal
        buttons.spacing = 12
        for v in [approvalTitle, approvalWho, approvalDownloads, approvalWarning, approvalAdvice, approvalCountdown, buttons] {
            approvalBox.addArrangedSubview(v)
        }
        approvalBox.orientation = .vertical
        approvalBox.alignment = .leading
        approvalBox.spacing = 6
        approvalBox.edgeInsets = NSEdgeInsets(top: 10, left: 10, bottom: 10, right: 10)
        approvalBox.wantsLayer = true
        approvalBox.layer?.borderWidth = 2
        approvalBox.layer?.borderColor = NSColor.systemBlue.cgColor
        approvalBox.layer?.cornerRadius = 6
        approvalBox.isHidden = true

        for l in [caTitle, caRanges, fingerprint, advice] { l.preferredMaxLayoutWidth = Self.width - 60 }
        let ca = NSStackView(views: [caTitle, caRanges, fingerprint, advice])
        ca.orientation = .vertical
        ca.alignment = .leading
        ca.spacing = 4
        ca.edgeInsets = NSEdgeInsets(top: 10, left: 10, bottom: 10, right: 10)
        ca.wantsLayer = true
        ca.layer?.borderWidth = 1
        ca.layer?.borderColor = NSColor.systemOrange.cgColor
        ca.layer?.cornerRadius = 6

        let steps = NSStackView()
        steps.orientation = .vertical
        steps.alignment = .leading
        steps.spacing = 2
        for step in SetupSession.Step.allCases {
            let l = Self.label("○  \(step.rawValue)", font: .systemFont(ofSize: 12))
            stepLabels.append(l)
            steps.addArrangedSubview(l)
        }

        let stack = NSStackView(views: [heading, qr, addressPopup, countdown, approvalBox, ca, steps, closedLabel, warning, cancel])
        stack.orientation = .vertical
        stack.alignment = .centerX
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 16, left: 20, bottom: 16, right: 20)
        panel.contentView = stack
    }

    func show(_ s: SetupSnapshot) {
        snapshot = s
        heading.stringValue = "Enroll a new device with \(s.hostLabel)"
        qr.payload = s.qrPayload

        // Rebuilt only when the choices change, so a tick doesn't disturb an open menu.
        if addressPopup.itemTitles != s.choices.map(\.title) {
            addressPopup.removeAllItems()
            for c in s.choices { addressPopup.addItem(withTitle: c.title) }
        }
        if let i = s.choices.firstIndex(where: { $0.address == s.address }), addressPopup.indexOfSelectedItem != i {
            addressPopup.selectItem(at: i)
        }
        addressPopup.isEnabled = s.canChooseAddress
        addressPopup.isHidden = s.closed != nil

        countdown.stringValue = s.countdown ?? ""
        countdown.isHidden = s.countdown == nil

        caTitle.stringValue = "The CA for \(s.address): \(s.ca.name)"
        caRanges.stringValue = "It covers \(s.ca.ranges)."
        fingerprint.stringValue = "SHA-256, as the device's profile shows it:\n" + s.ca.sha256.joined(separator: "\n")

        for (label, step) in zip(stepLabels, s.steps) {
            label.stringValue = "\(step.done ? "✓" : "○")  \(step.title)" + (step.detail.map { ": \($0)" } ?? "")
            label.textColor = step.done ? .labelColor : .secondaryLabelColor
        }

        let wasAsking = !approvalBox.isHidden
        if let a = s.approval {
            approvalWho.stringValue = a.who
            approvalDownloads.stringValue = a.downloads
            approvalWarning.stringValue = a.warning ?? ""
            approvalWarning.isHidden = a.warning == nil
            approvalCountdown.stringValue = a.countdown
        }
        approvalBox.isHidden = s.approval == nil
        qr.isHidden = s.approval != nil

        closedLabel.stringValue = s.closedLine ?? ""
        closedLabel.isHidden = s.closedLine == nil
        cancel.title = s.closed == nil ? "Cancel" : "Close"

        if !shown {
            shown = true
            panel.layoutIfNeeded()
            panel.setContentSize(panel.contentView!.fittingSize)
            panel.center()
            NSApp.activate()
            panel.makeKeyAndOrderFront(nil)
        } else if wasAsking != (s.approval != nil) {
            // The box replaces the QR, or goes: the window takes its new size, and comes forward to ask.
            panel.layoutIfNeeded()
            panel.setContentSize(panel.contentView!.fittingSize)
            if s.approval != nil {
                NSApp.activate()
                panel.makeKeyAndOrderFront(nil)
            }
        }
    }

    @objc private func approveClicked() {
        guard snapshot?.approval != nil else { return }
        onApprove()
    }

    @objc private func rejectClicked() {
        guard snapshot?.approval != nil else { return }
        onReject()
    }

    @objc private func choose() {
        guard let s = snapshot else { return }
        let i = addressPopup.indexOfSelectedItem
        guard i >= 0, i < s.choices.count else { return }
        onChoose(s.choices[i].address)
    }

    @objc private func cancelOrClose() {
        if snapshot?.closed == nil { onCancel() } else { onDone() }
    }

    /// Closing the window cancels.
    func windowWillClose(_ notification: Notification) {
        if snapshot?.closed == nil { onCancel() }
    }
}
