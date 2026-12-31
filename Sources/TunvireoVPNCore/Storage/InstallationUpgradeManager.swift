import Foundation

/// REV-01: Idempotent, non-destructive upgrade coordinator for moving from `com.dimon.OpenConnectVPN`
/// to `com.fedoseenkoff.TunvireoVPN`. Never deletes source preferences or attempts to run two helpers.
/// AUD3-10: Tri-state result for probing whether the previous helper daemon is still registered.
public enum PreviousHelperProbeStatus: Equatable, Sendable {
    case active
    case confirmedAbsent
    case unknown(String)

    public var allowsNewRegistration: Bool {
        if case .confirmedAbsent = self { return true }
        return false
    }
}

public enum InstallationUpgradeOutcome: Equatable, Sendable {
    case freshInstall
    case alreadyUpgraded
    case migratedProfiles(count: Int, previousHelperActive: Bool, warnings: [String])
    case skippedCorruptedSource(String)
}

public enum InstallationUpgradeManager {
    public static let previousBundleIdentifier = "com.dimon.OpenConnectVPN"
    public static let previousHelperServiceLabel = "com.dimon.OpenConnectVPN.helper"
    public static let upgradeCompletedKey = "vpn.upgrade.completed.fromDimon"
    private static let profilesKey = "vpn.profiles.v1"
    private static let selectedProfileKey = "vpn.selectedProfileID.v1"

    /// AUD3-10 (T48): Distinguishes active service, confirmed absence (launchctl exit 113), and unknown errors.
    public static func probePreviousHelperStatus(
        runner: (([String]) -> BoundedProcessResult)? = nil
    ) -> PreviousHelperProbeStatus {
        #if os(macOS)
        let exec = runner ?? { args in
            BoundedProcessRunner.runCapturingResult(
                executable: "/bin/launchctl",
                arguments: args,
                timeoutSeconds: 2.0,
                maxBytes: 16_384
            )
        }
        #else
        guard let exec = runner else {
            return .confirmedAbsent
        }
        #endif
        let res = exec(["print", "system/\(previousHelperServiceLabel)"])
        if let launchErr = res.launchError {
            return .unknown(launchErr)
        }
        if res.timedOut {
            return .unknown("тайм-аут launchctl")
        }
        if res.truncated {
            return .unknown("вывод launchctl усечён")
        }
        if res.hasReadError {
            return .unknown("ошибка чтения вывода launchctl")
        }
        guard let code = res.exitCode else {
            return .unknown("неизвестный код завершения launchctl")
        }
        if code == 0 {
            return .active
        }
        if code == 113 && res.stderr.contains("Could not find service") {
            return .confirmedAbsent
        }
        let detail = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        return .unknown(detail.isEmpty ? "код завершения launchctl: \(code)" : detail)
    }

    /// AUD2-05 (T31): Convenience wrapper returning true only when the previous helper is confirmed active.
    public static func isPreviousHelperRegistered() -> Bool {
        if case .active = probePreviousHelperStatus() {
            return true
        }
        return false
    }

    /// Migrates ONLY non-secret profile metadata (resetting `secretVersion = nil` so passwords are
    /// safely re-entered in the new Keychain service). Never overwrites existing profiles in `currentDefaults`.
    public static func runUpgradeIfNeeded(
        previousDefaults: UserDefaults? = UserDefaults(suiteName: previousBundleIdentifier),
        currentDefaults: UserDefaults = .standard,
        previousHelperProbe: () -> PreviousHelperProbeStatus
    ) -> InstallationUpgradeOutcome {
        let probeStatus = previousHelperProbe()
        let prevHelperActive = (probeStatus == .active)
        let helperWarnings: [String]
        switch probeStatus {
        case .active:
            helperWarnings = [L10n.tr("upgrade.previousHelperActive", previousHelperServiceLabel)]
        case .unknown(let reason):
            helperWarnings = [L10n.tr("upgrade.previousHelperUnknown", previousHelperServiceLabel, reason)]
        case .confirmedAbsent:
            helperWarnings = []
        }

        if currentDefaults.bool(forKey: upgradeCompletedKey) {
            if !helperWarnings.isEmpty {
                return .migratedProfiles(count: 0, previousHelperActive: prevHelperActive, warnings: helperWarnings)
            }
            return .alreadyUpgraded
        }

        // Never overwrite an already-populated current profile store.
        if currentDefaults.data(forKey: profilesKey) != nil {
            currentDefaults.set(true, forKey: upgradeCompletedKey)
            if !helperWarnings.isEmpty {
                return .migratedProfiles(count: 0, previousHelperActive: prevHelperActive, warnings: helperWarnings)
            }
            return .alreadyUpgraded
        }

        guard let previousDefaults,
              let oldData = previousDefaults.data(forKey: profilesKey) else {
            if !helperWarnings.isEmpty {
                return .migratedProfiles(count: 0, previousHelperActive: prevHelperActive, warnings: helperWarnings)
            }
            return .freshInstall
        }

        let decoded: [VPNProfile]
        do {
            decoded = try JSONDecoder().decode([VPNProfile].self, from: oldData)
        } catch {
            return .skippedCorruptedSource(L10n.tr("upgrade.corruptedSource", error.localizedDescription))
        }

        guard !decoded.isEmpty else {
            if !helperWarnings.isEmpty {
                return .migratedProfiles(count: 0, previousHelperActive: prevHelperActive, warnings: helperWarnings)
            }
            return .freshInstall
        }

        // Reset secretVersion, savedCredentialContext, and backup consent so users safely re-enter credentials.
        let migrated = decoded.map { p -> VPNProfile in
            var copy = p
            copy.secretVersion = nil
            copy.savedCredentialContext = nil
            copy.backupCredentialsConfirmed = false
            copy.backupConsentContext = nil
            return copy
        }

        guard let encoded = try? JSONEncoder().encode(migrated) else {
            return .skippedCorruptedSource(L10n.tr("upgrade.encodeFailed"))
        }

        currentDefaults.set(encoded, forKey: profilesKey)
        if let oldSelected = previousDefaults.string(forKey: selectedProfileKey) {
            currentDefaults.set(oldSelected, forKey: selectedProfileKey)
        }
        currentDefaults.set(true, forKey: upgradeCompletedKey)

        var warnings = helperWarnings
        warnings.append(L10n.tr("upgrade.reenterPasswords"))
        return .migratedProfiles(
            count: migrated.count,
            previousHelperActive: prevHelperActive,
            warnings: warnings
        )
    }

    /// Backward-compatible overload accepting a boolean active check.
    public static func runUpgradeIfNeeded(
        previousDefaults: UserDefaults? = UserDefaults(suiteName: previousBundleIdentifier),
        currentDefaults: UserDefaults = .standard,
        previousHelperActiveCheck: () -> Bool = { InstallationUpgradeManager.isPreviousHelperRegistered() }
    ) -> InstallationUpgradeOutcome {
        runUpgradeIfNeeded(
            previousDefaults: previousDefaults,
            currentDefaults: currentDefaults,
            previousHelperProbe: { previousHelperActiveCheck() ? .active : .confirmedAbsent }
        )
    }
}
