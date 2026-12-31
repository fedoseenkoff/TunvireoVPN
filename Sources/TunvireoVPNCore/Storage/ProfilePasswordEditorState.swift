import Foundation

/// REV-05: Explicit password editor state model separating programmatic clearing/loading
/// from genuine user edits so SwiftUI `onChange` timing cannot create false dirty flags
/// or accidentally erase saved Keychain passwords.
public struct ProfilePasswordEditorState: Equatable, Sendable {
    public enum FieldEditState: Equatable, Sendable {
        case unchanged
        case edited
        case clearedSaved
    }

    public var vpnPassword: String = ""
    public var certPassword: String = ""
    public var otpCode: String = ""
    public var showVPNPassword: Bool = false
    public var showCertPassword: Bool = false
    public private(set) var hasSavedVPNPassword: Bool = false
    public private(set) var hasSavedCertPassword: Bool = false
    public private(set) var vpnEditState: FieldEditState = .unchanged
    public private(set) var certEditState: FieldEditState = .unchanged

    public init() {}

    public var hasUnsavedPasswordChanges: Bool {
        vpnEditState != .unchanged || certEditState != .unchanged
    }

    public var shouldShowClearSavedVPN: Bool {
        hasSavedVPNPassword && vpnEditState == .unchanged
    }

    public var shouldShowClearSavedCert: Bool {
        hasSavedCertPassword && certEditState == .unchanged
    }

    public var hasActiveSavedVPNIndicator: Bool {
        hasSavedVPNPassword && vpnEditState != .clearedSaved
    }

    public var hasActiveSavedCertIndicator: Bool {
        hasSavedCertPassword && certEditState != .clearedSaved
    }

    /// Invoked strictly from the user-facing Binding setter for VPN password.
    public mutating func userEditedVPNPassword(_ newValue: String) {
        guard newValue != vpnPassword else { return }
        vpnPassword = newValue
        vpnEditState = .edited
    }

    /// Invoked strictly from the user-facing Binding setter for certificate password.
    public mutating func userEditedCertPassword(_ newValue: String) {
        guard newValue != certPassword else { return }
        certPassword = newValue
        certEditState = .edited
    }

    /// Explicit user click on "Удалить" for saved VPN password only.
    public mutating func userClearedSavedVPNPassword() {
        vpnPassword = ""
        showVPNPassword = false
        hasSavedVPNPassword = false
        vpnEditState = .clearedSaved
    }

    /// Explicit user click on "Удалить" for saved certificate password only.
    public mutating func userClearedSavedCertPassword() {
        certPassword = ""
        showCertPassword = false
        hasSavedCertPassword = false
        certEditState = .clearedSaved
    }

    /// Programmatically clears transient plaintext fields and visibility flags
    /// without marking either saved secret as modified or cleared.
    public mutating func clearTransientSecrets() {
        vpnPassword = ""
        certPassword = ""
        otpCode = ""
        showVPNPassword = false
        showCertPassword = false
        if vpnEditState == .edited {
            vpnEditState = .unchanged
        }
        if certEditState == .edited {
            certEditState = .unchanged
        }
    }

    public mutating func resetForProfileLoad(hasSavedVPN: Bool, hasSavedCert: Bool) {
        vpnPassword = ""
        certPassword = ""
        otpCode = ""
        showVPNPassword = false
        showCertPassword = false
        hasSavedVPNPassword = hasSavedVPN
        hasSavedCertPassword = hasSavedCert
        vpnEditState = .unchanged
        certEditState = .unchanged
    }

    public mutating func resetForCredentialContextChange() {
        vpnPassword = ""
        certPassword = ""
        otpCode = ""
        showVPNPassword = false
        showCertPassword = false
        hasSavedVPNPassword = false
        hasSavedCertPassword = false
        vpnEditState = .clearedSaved
        certEditState = .clearedSaved
    }

    public mutating func completeSave(hasSavedVPN: Bool, hasSavedCert: Bool) {
        resetForProfileLoad(hasSavedVPN: hasSavedVPN, hasSavedCert: hasSavedCert)
    }

    public func resolveUpdates() -> (vpn: SecretUpdate, cert: SecretUpdate) {
        let vpnUpdate: SecretUpdate
        switch vpnEditState {
        case .unchanged:
            vpnUpdate = .keepExisting
        case .clearedSaved:
            vpnUpdate = .clear
        case .edited:
            vpnUpdate = vpnPassword.isEmpty ? .clear : .replace(vpnPassword)
        }

        let certUpdate: SecretUpdate
        switch certEditState {
        case .unchanged:
            certUpdate = .keepExisting
        case .clearedSaved:
            certUpdate = .clear
        case .edited:
            certUpdate = certPassword.isEmpty ? .clear : .replace(certPassword)
        }

        return (vpn: vpnUpdate, cert: certUpdate)
    }
}
