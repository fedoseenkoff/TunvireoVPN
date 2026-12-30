import SwiftUI
import AppKit
import OpenConnectCore

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    static weak var vpnController: VPNController?
    static weak var profileStore: ProfileStore?
    private static var updateLaunchHandled = false

    static func prepareStartup(vpn: VPNController, store: ProfileStore) {
        if UserDefaults.standard.string(forKey: "update.registerHelperVersion") == AboutInformation.appVersion {
            if !updateLaunchHandled {
                updateLaunchHandled = true
                UserDefaults.standard.removeObject(forKey: "update.registerHelperVersion")
                vpn.setHelperDaemonEnabled(true)
            }
        } else if !updateLaunchHandled {
            vpn.performAutoConnectIfNeeded(store: store)
        }
    }

    private var windowObservers: [NSObjectProtocol] = []
    private var isAwaitingTerminationReply = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        let bundleID = Bundle.main.bundleIdentifier ?? VPNHelperConstants.appBundleIdentifier
        let currentPID = ProcessInfo.processInfo.processIdentifier
        let others = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
            .filter { $0.processIdentifier != currentPID }
        if let existing = others.first {
            existing.activate(options: [.activateAllWindows])
            NSApp.terminate(nil)
            return
        }

        let nc = NotificationCenter.default
        let closeObserver = nc.addObserver(forName: NSWindow.willCloseNotification, object: nil, queue: .main) { note in
            let window = note.object as? NSWindow
            MainActor.assumeIsolated {
                guard let window, window.title == "Tunvireo VPN" else { return }
                NSApp.setActivationPolicy(.accessory)
            }
        }
        let miniObserver = nc.addObserver(forName: NSWindow.didMiniaturizeNotification, object: nil, queue: .main) { note in
            let window = note.object as? NSWindow
            MainActor.assumeIsolated {
                guard let window, window.title == "Tunvireo VPN" else { return }
                window.deminiaturize(nil)
                window.orderOut(nil)
                NSApp.setActivationPolicy(.accessory)
            }
        }
        windowObservers = [closeObserver, miniObserver]

        // LSUIElement login launch opens only MenuBarExtra without main Window — trigger auto-connect here.
        if let vpn = AppDelegate.vpnController, let store = AppDelegate.profileStore {
            AppDelegate.prepareStartup(vpn: vpn, store: store)
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        let nc = NotificationCenter.default
        for obs in windowObservers {
            nc.removeObserver(obs)
        }
        windowObservers.removeAll()
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let vpn = AppDelegate.vpnController else {
            return .terminateNow
        }
        if isAwaitingTerminationReply {
            return .terminateLater
        }
        if vpn.hasActiveManagedSession {
            isAwaitingTerminationReply = true
            vpn.disconnectForTermination { [weak self] result in
                self?.isAwaitingTerminationReply = false
                switch result {
                case .success:
                    sender.reply(toApplicationShouldTerminate: true)
                case .failure(let err):
                    // NEW-13: Never confirm quit when stop fails; keep app open and offer retry
                    sender.reply(toApplicationShouldTerminate: false)
                    self?.presentStopFailedAlert(error: err, sender: sender)
                }
            }
            return .terminateLater
        }
        vpn.clearSecretsInMemory()
        return .terminateNow
    }

    private func presentStopFailedAlert(error: VPNError, sender: NSApplication) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = L10n.tr("alert.stopFailed.title")
        alert.informativeText = L10n.tr("alert.stopFailed.body", error.displayMessage)
        alert.addButton(withTitle: L10n.tr("alert.stopFailed.retry"))
        alert.addButton(withTitle: L10n.tr("alert.stopFailed.stay"))
        let response = alert.runModal()
        if response == .alertFirstButtonReturn {
            sender.terminate(nil)
        }
    }
}

@main
struct OpenConnectVPNApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var store: ProfileStore
    @StateObject private var vpn: VPNController
    @StateObject private var localization: LocalizationStore
    @Environment(\.openWindow) private var openWindow

    init() {
        // AUD2-05 (T30–T31): Run non-secret upgrade check BEFORE creating ProfileStore and VPNController.
        let upgradeOutcome = InstallationUpgradeManager.runUpgradeIfNeeded()
        let upgradeWarnings: [String]
        switch upgradeOutcome {
        case .migratedProfiles(_, _, let warnings):
            upgradeWarnings = warnings
        case .skippedCorruptedSource(let reason):
            upgradeWarnings = [reason]
        case .freshInstall, .alreadyUpgraded:
            upgradeWarnings = []
        }

        let profileStore = ProfileStore()
        let keychainProvider = MacSystemCertificateProvider()
        let vpnController = VPNController(
            systemCertificateProvider: keychainProvider,
            systemCertificateIdentityResolver: keychainProvider,
            systemCertificateChooser: { candidates in
                MacKeychainCertificatePicker.choose(from: candidates)
            },
            initialUpgradeWarnings: upgradeWarnings
        )
        let localizationStore = LocalizationStore()
        vpnController.credentialPrompter = { request in
            await MacCredentialPromptPresenter.shared.prompt(request: request)
        }
        vpnController.systemCertificatePreferenceSaver = { [weak profileStore] profileID, preference in
            guard let store = profileStore,
                  var target = store.profiles.first(where: { $0.id == profileID }) else {
                return .failure(.validationFailed("Profile not found"))
            }
            target.systemCertificatePreference = preference
            switch store.save(profile: target, vpnPasswordUpdate: .keepExisting, certPasswordUpdate: .keepExisting) {
            case .success:
                return .success(())
            case .failure(let err):
                return .failure(.unknown(err.displayMessage))
            }
        }
        vpnController.passwordSaver = { [weak profileStore] profileID, newPassword in
            guard let store = profileStore,
                  var target = store.profiles.first(where: { $0.id == profileID }) else {
                return .failure(.validationFailed("Profile not found"))
            }
            target.rememberPasswords = true
            switch store.save(profile: target, vpnPasswordUpdate: .replace(newPassword), certPasswordUpdate: .keepExisting) {
            case .success:
                return .success(())
            case .failure(let err):
                return .failure(.unknown(err.displayMessage))
            }
        }
        vpnController.onCancelActivePrompt = {
            MacCredentialPromptPresenter.shared.closeActivePanel()
        }
        _store = StateObject(wrappedValue: profileStore)
        _vpn = StateObject(wrappedValue: vpnController)
        _localization = StateObject(wrappedValue: localizationStore)
        AppDelegate.profileStore = profileStore
        AppDelegate.vpnController = vpnController
    }

    var body: some Scene {
        Window("Tunvireo VPN", id: "main") {
            ContentView(store: store, vpn: vpn, localization: localization)
                .task {
                    AppDelegate.profileStore = store
                    AppDelegate.vpnController = vpn
                    AppDelegate.prepareStartup(vpn: vpn, store: store)
                }
        }
        .defaultSize(width: 560, height: 440)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(replacing: .appInfo) {
                Button(L10n.tr("menu.about")) {
                    showAboutPanel()
                }
            }
        }

        MenuBarExtra {
            menuBarContent
        } label: {
            Image(nsImage: menuBarNSImage(state: vpn.state))
        }
    }

    private func menuBarNSImage(state: ConnectionState) -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let image = NSImage(size: size, flipped: false) { rect in
            let symbolName = state.isConnected ? "lock.shield.fill" : "lock.shield"
            let config = NSImage.SymbolConfiguration(pointSize: 13.5, weight: .medium)
            if let symbol = NSImage(systemSymbolName: symbolName, accessibilityDescription: "VPN")?
                .withSymbolConfiguration(config) {
                let tinted = NSImage(size: symbol.size, flipped: false) { sRect in
                    symbol.draw(in: sRect)
                    NSColor.labelColor.set()
                    sRect.fill(using: .sourceAtop)
                    return true
                }
                let origin = NSPoint(
                    x: (rect.width - tinted.size.width) / 2 - 1,
                    y: (rect.height - tinted.size.height) / 2 + 0.5
                )
                tinted.draw(in: NSRect(origin: origin, size: tinted.size))
            }

            let dotColor: NSColor
            switch state {
            case .connected:
                dotColor = .systemGreen
            case .connecting, .disconnecting, .waitingForNetwork, .waitingForRetry, .uncertain:
                dotColor = .systemOrange
            case .disconnected, .error:
                dotColor = .systemRed
            }

            let dotSize: CGFloat = 7.0
            let dotRect = NSRect(
                x: rect.width - dotSize - 0.5,
                y: 0.5,
                width: dotSize,
                height: dotSize
            )

            NSColor.windowBackgroundColor.setFill()
            NSBezierPath(ovalIn: dotRect.insetBy(dx: -1.0, dy: -1.0)).fill()

            dotColor.setFill()
            NSBezierPath(ovalIn: dotRect).fill()

            return true
        }
        image.isTemplate = false
        return image
    }

    @ViewBuilder
    private var menuBarContent: some View {
        let _ = localization.language // Force SwiftUI refresh when language changes
        switch vpn.state {
        case .connected(let session):
            Label(L10n.tr("menu.connected", session.ipAddress), systemImage: "checkmark.circle.fill")
        case .connecting:
            Label(L10n.tr("menu.connecting"), systemImage: "arrow.triangle.2.circlepath.circle.fill")
        case .waitingForNetwork:
            Label(L10n.tr("menu.waitingForNetwork"), systemImage: "wifi.exclamationmark")
        case .waitingForRetry(let attempt, _):
            Label(L10n.tr("menu.waitingForRetry", attempt), systemImage: "arrow.clockwise.circle.fill")
        case .disconnecting:
            Label(L10n.tr("menu.disconnecting"), systemImage: "arrow.triangle.2.circlepath.circle")
        case .uncertain(_, let reason):
            Label(L10n.tr("menu.uncertain", String(reason.prefix(36))), systemImage: "exclamationmark.triangle.fill")
        case .error(let err):
            Label(L10n.tr("menu.error", String(err.displayMessage.prefix(40))), systemImage: "xmark.circle.fill")
            if vpn.cleanupStatus.isUnconfirmed {
                Label(L10n.tr("status.cleanupUnconfirmed"), systemImage: "exclamationmark.triangle.fill")
            } else if vpn.helperCleanupWarning != nil {
                Label(L10n.tr("status.disconnectedCleanupWarning"), systemImage: "exclamationmark.triangle.fill")
            }
        case .disconnected:
            if vpn.cleanupStatus.isUnconfirmed {
                Label(L10n.tr("status.cleanupUnconfirmed"), systemImage: "exclamationmark.triangle.fill")
            } else if vpn.helperCleanupWarning != nil {
                Label(L10n.tr("status.disconnectedCleanupWarning"), systemImage: "exclamationmark.triangle.fill")
            } else {
                Label(L10n.tr("menu.disconnected"), systemImage: "circle")
            }
        }

        Divider()

        if let profile = store.selectedProfile {
            Text(L10n.tr("menu.mode", profile.routingMode.displayName))
                .font(.caption)
            if vpn.state.isConnected {
                Button(L10n.tr("menu.reconnect", profile.name)) {
                    connectFromMenu(profile: profile, reconnect: true)
                }
                .disabled(vpn.state.isBusy)

                Button(L10n.tr("btn.disconnect")) {
                    vpn.disconnect()
                }
                .disabled(vpn.state.isBusy)
            } else if vpn.state.isUncertain {
                Button(L10n.tr("menu.checkStatus")) {
                    Task { await vpn.checkUncertainSession() }
                }
                Button(L10n.tr("menu.stopSession")) {
                    vpn.disconnect()
                }
            } else if vpn.state.isActiveOrPending {
                Button(L10n.tr("btn.cancel")) {
                    vpn.cancel()
                }
            } else {
                Button(L10n.tr("menu.connect", profile.name)) {
                    connectFromMenu(profile: profile, reconnect: false)
                }
                .disabled(profile.server.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }

        Divider()

        Button(L10n.tr("menu.openWindow")) {
            AppDelegate.vpnController = vpn
            NSApp.setActivationPolicy(.regular)
            NSApp.activate(ignoringOtherApps: true)
            openWindow(id: "main")
        }

        Button(L10n.tr("menu.about")) {
            showAboutPanel()
        }

        Button(L10n.tr("menu.quit")) {
            AppDelegate.vpnController = vpn
            NSApp.terminate(nil)
        }
    }

    private func showAboutPanel() {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        let credits = NSAttributedString(
            string: AboutInformation.text(for: .macOS),
            attributes: [
                .font: NSFont.systemFont(ofSize: 12),
                .foregroundColor: NSColor.secondaryLabelColor
            ]
        )
        NSApp.orderFrontStandardAboutPanel(options: [
            .applicationName: "Tunvireo VPN",
            .credits: credits
        ])
    }

    private func connectFromMenu(profile: VPNProfile, reconnect: Bool) {
        switch store.loadPasswords(for: profile.id) {
        case .success(let secrets):
            if reconnect {
                vpn.reconnect(profile: profile, vpnPassword: secrets.vpn, certPassword: secrets.cert, otp: "")
            } else {
                vpn.connect(profile: profile, vpnPassword: secrets.vpn, certPassword: secrets.cert, otp: "")
            }
        case .failure(let err):
            vpn.logBuffer.append("Ошибка чтения Связки ключей: \(err.displayMessage)")
            NSApp.setActivationPolicy(.regular)
            NSApp.activate(ignoringOtherApps: true)
            openWindow(id: "main")
        }
    }
}
