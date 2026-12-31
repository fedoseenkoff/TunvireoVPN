import AppKit
import TunvireoVPNCore

@MainActor
enum MacKeychainCertificatePicker {
    /// Displays a keyboard-accessible modal chooser for macOS Keychain client identities.
    /// Shows subject, issuer, valid-until date, key algorithm, and a short SHA-256 identifier
    /// automatically when multiple candidates share the same subject/issuer.
    static func choose(
        from candidates: [SystemCertificateCandidate],
        preselectedURI: String? = nil,
        message: String? = nil
    ) -> SystemCertificateCandidate? {
        guard !candidates.isEmpty else { return nil }

        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)

        let alert = NSAlert()
        alert.messageText = L10n.tr("cert.keychain.chooseTitle")
        alert.informativeText = message ?? L10n.tr("cert.keychain.choosePrompt")

        let labels = SystemCertificateCandidate.displayLabels(for: candidates)
        let container = NSView(frame: NSRect(x: 0, y: 0, width: 460, height: 84))

        let popup = NSPopUpButton(frame: NSRect(x: 0, y: 52, width: 460, height: 28), pullsDown: false)
        popup.addItems(withTitles: labels)
        popup.setAccessibilityLabel(L10n.tr("cert.keychain.chooseTitle"))
        if let preselectedURI,
           let idx = candidates.firstIndex(where: { $0.uri == preselectedURI }) {
            popup.selectItem(at: idx)
        }

        let detailsLabel = NSTextField(wrappingLabelWithString: "")
        detailsLabel.frame = NSRect(x: 2, y: 0, width: 456, height: 46)
        detailsLabel.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        detailsLabel.textColor = .secondaryLabelColor
        detailsLabel.isSelectable = true

        func updateDetails() {
            let idx = popup.indexOfSelectedItem
            guard candidates.indices.contains(idx) else {
                detailsLabel.stringValue = ""
                return
            }
            let c = candidates[idx]
            let algText = c.keyAlgorithmDescription.isEmpty ? "" : " • \(c.keyAlgorithmDescription)"
            detailsLabel.stringValue = [
                "\(L10n.tr("cert.keychain.issuerLabel")): \(c.issuerName.isEmpty ? "—" : c.issuerName)",
                "\(L10n.tr("cert.keychain.validUntilLabel")): \(c.expirationDateString)\(algText) • \(L10n.tr("cert.keychain.idLabel")): #\(c.shortIdentifier)"
            ].joined(separator: "\n")
        }

        let proxy = PopupActionProxy(action: updateDetails)
        popup.target = proxy
        popup.action = #selector(PopupActionProxy.handleChange)
        objc_setAssociatedObject(popup, &proxyAssocKey, proxy, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
        updateDetails()

        container.addSubview(popup)
        container.addSubview(detailsLabel)
        alert.accessoryView = container
        alert.addButton(withTitle: L10n.tr("btn.choose"))
        alert.addButton(withTitle: L10n.tr("btn.cancel"))
        alert.window.initialFirstResponder = popup

        guard alert.runModal() == .alertFirstButtonReturn else { return nil }
        let idx = popup.indexOfSelectedItem
        return candidates.indices.contains(idx) ? candidates[idx] : nil
    }
}

@MainActor private var proxyAssocKey: UInt8 = 0

private final class PopupActionProxy: NSObject {
    private let action: () -> Void
    init(action: @escaping () -> Void) { self.action = action }
    @objc func handleChange() { action() }
}
