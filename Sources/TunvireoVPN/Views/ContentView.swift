import SwiftUI
import AppKit
import Combine
import UniformTypeIdentifiers
import TunvireoVPNCore

struct ContentView: View {
    @ObservedObject var store: ProfileStore
    @ObservedObject var vpn: VPNController
    @ObservedObject var localization: LocalizationStore
    @ObservedObject private var logBuffer: LogBuffer

    @State private var updateFlow = ReleaseUpdateFlow()
    @State private var didCheckUpdates = false
    @State private var draftProfile = VPNProfile.emptyDefault()
    @State private var originalProfileSnapshot = VPNProfile.emptyDefault()
    @State private var loadedCredentialContext: String = ""
    @State private var portText: String = ""
    // VPN-19: Custom routing editor fields
    @State private var customIncludeRoutesText: String = ""
    @State private var customExcludeRoutesText: String = ""
    @State private var customDNSDomainsText: String = ""
    @State private var customRoutingValidationError: String?
    // REV-05: Explicit password editor model separating programmatic clear from user edits
    @State private var passwordEditor = ProfilePasswordEditorState()
    @State private var statusBanner: (text: String, isError: Bool)?

    // Unsaved changes guard
    @State private var pendingProfileSelection: UUID?
    @State private var showUnsavedAlert: Bool = false
    @State private var suppressSelectionHandler: Bool = false

    // Port validation state (NEW-12)
    @State private var portValidationError: String?
    @State private var keychainStatusMessage: (text: String, isError: Bool)?
    @State private var keychainDuplicateName: Bool = false

    // Collapsible sections (collapsed by default)
    @State private var showSettings: Bool = false
    @State private var showRouting: Bool = false
    @State private var showSystem: Bool = false
    @State private var showLogs: Bool = false
    @State private var showRoutesSheet: Bool = false

    @State private var uptimeText: String = "00:00:00"
    private let uptimeTimer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    init(store: ProfileStore, vpn: VPNController, localization: LocalizationStore) {
        self.store = store
        self.vpn = vpn
        self.localization = localization
        self.logBuffer = vpn.logBuffer
    }

    var body: some View {
        let _ = localization.language // Force SwiftUI re-render on language switch
        VStack(spacing: 12) {
            statusCard

            if let loadError = store.loadError {
                warningBanner(text: loadError, icon: "exclamationmark.triangle.fill", color: .orange, dismissible: false)
            }

            if let recoveryError = store.recoveryError {
                warningBanner(text: recoveryError, icon: "exclamationmark.triangle.fill", color: .orange, dismissible: false)
            }

            if let cleanupWarning = vpn.helperCleanupWarning {
                warningBanner(text: cleanupWarning, icon: "exclamationmark.triangle.fill", color: .orange, dismissible: false)
            }

            ForEach(Array(vpn.upgradeWarnings.enumerated()), id: \.offset) { _, msg in
                warningBanner(text: msg, icon: "exclamationmark.triangle.fill", color: .orange, dismissible: false)
            }

            if let banner = statusBanner {
                warningBanner(
                    text: banner.text,
                    icon: banner.isError ? "xmark.octagon.fill" : "checkmark.circle.fill",
                    color: banner.isError ? .red : .green,
                    dismissible: true
                )
            }

            profileSelectorRow

            ScrollView {
                VStack(spacing: 12) {
                    settingsGroup
                    routingGroup
                    systemGroup
                    logGroup
                }
                .padding(.bottom, 6)
            }
        }
        .padding(16)
        .frame(minWidth: 540, minHeight: 340)
        .onAppear {
            NSApp.setActivationPolicy(.regular)
            vpn.refreshSystemStatuses()
            loadSelectedProfile()
            if !didCheckUpdates {
                didCheckUpdates = true
                Task { await checkForUpdates(manual: false) }
            }
        }
        .onChange(of: store.selectedProfileID) { oldValue, newValue in
            guard !suppressSelectionHandler else {
                suppressSelectionHandler = false
                return
            }
            guard oldValue != newValue else { return }
            if hasUnsavedChanges {
                pendingProfileSelection = newValue
                suppressSelectionHandler = true
                store.selectedProfileID = oldValue
                showUnsavedAlert = true
            } else {
                loadSelectedProfile()
            }
        }
        .onChange(of: vpn.state) { oldState, newState in
            if !oldState.isConnected && newState.isConnected && vpn.minimizeToTrayOnConnect {
                if let win = NSApp.windows.first(where: { $0.title == "Tunvireo VPN" }) {
                    win.orderOut(nil)
                    NSApp.setActivationPolicy(.accessory)
                }
            }
            switch newState {
            case .error:
                // AUD-09 / REV-05: Clear transient secrets and visibility flags without setting dirty flags
                passwordEditor.clearTransientSecrets()
                withAnimation {
                    showLogs = true
                }
            case .disconnected, .connected:
                passwordEditor.clearTransientSecrets()
            default:
                break
            }
        }
        .onChange(of: draftProfile.credentialContextKey) { _, newContext in
            // Security requirement (AUD2-06 / AUD3-06): reset loaded secrets, saved-context indicators,
            // AND backup sharing consent whenever server, backupServer, port, or username changes.
            if !loadedCredentialContext.isEmpty && newContext != loadedCredentialContext {
                passwordEditor.resetForCredentialContextChange()
                draftProfile.backupCredentialsConfirmed = false
                draftProfile.backupConsentContext = nil
                loadedCredentialContext = newContext
                statusBanner = (L10n.tr("banner.contextChanged"), true)
            }
        }
        .onChange(of: draftProfile.systemCertificateBindingContextKey) { _, _ in
            if draftProfile.clientCertificateSource == .systemStoreAuto {
                refreshKeychainStatus()
            }
        }
        .onChange(of: store.profiles) { _, updatedProfiles in
            // Keep draft synced if VPNController persisted a Keychain choice during first manual connect.
            guard let updated = updatedProfiles.first(where: { $0.id == draftProfile.id }),
                  updated.systemCertificatePreference != draftProfile.systemCertificatePreference,
                  draftProfile.systemCertificatePreference == originalProfileSnapshot.systemCertificatePreference else {
                return
            }
            draftProfile.systemCertificatePreference = updated.systemCertificatePreference
            originalProfileSnapshot.systemCertificatePreference = updated.systemCertificatePreference
            refreshKeychainStatus()
        }
        .onReceive(uptimeTimer) { _ in
            updateUptime()
        }
        .sheet(isPresented: $showRoutesSheet) {
            let report = VPNRoutesReportFormatter.format(
                state: vpn.state,
                appliedPolicy: vpn.appliedPolicy,
                lastServerOffer: vpn.lastServerOffer,
                draftProfile: draftProfile,
                activeServerAddress: vpn.activeServerAddress
            )
            VStack(alignment: .leading, spacing: 12) {
                Text(report.title)
                    .font(.headline)
                ScrollView {
                    Text(report.body)
                        .font(.system(.caption, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                }
                .frame(minWidth: 460, minHeight: 260)
                HStack {
                    Button(L10n.tr("btn.copy")) {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(report.body, forType: .string)
                    }
                    Spacer()
                    Button(L10n.tr("about.close")) {
                        showRoutesSheet = false
                    }
                    .keyboardShortcut(.cancelAction)
                }
            }
            .padding(16)
        }
        .alert(L10n.tr("alert.unsaved.title"), isPresented: $showUnsavedAlert) {
            Button(L10n.tr("btn.save")) {
                if saveCurrentDraft() {
                    if let target = pendingProfileSelection {
                        pendingProfileSelection = nil
                        suppressSelectionHandler = true
                        store.selectedProfileID = target
                        loadSelectedProfile()
                    }
                } else {
                    pendingProfileSelection = nil
                }
            }
            Button(L10n.tr("btn.discardChanges"), role: .destructive) {
                if let target = pendingProfileSelection {
                    pendingProfileSelection = nil
                    suppressSelectionHandler = true
                    store.selectedProfileID = target
                    loadSelectedProfile()
                }
            }
            Button(L10n.tr("btn.stay"), role: .cancel) {
                pendingProfileSelection = nil
            }
        } message: {
            Text(L10n.tr("alert.unsaved.body"))
        }
    }

    // MARK: - Warning Banners

    private func warningBanner(text: String, icon: String, color: Color, dismissible: Bool) -> some View {
        HStack(spacing: 8) {
            Image(systemName: icon)
                .foregroundStyle(color)
            Text(text)
                .font(.caption)
                .textSelection(.enabled)
            Spacer()
            if dismissible {
                Button {
                    statusBanner = nil
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption2)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel(L10n.tr("btn.clear"))
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: 8).fill(color.opacity(0.10)))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(color.opacity(0.25), lineWidth: 1))
    }

    // MARK: - Status Card

    private var statusCard: some View {
        HStack(spacing: 12) {
            statusIndicator
                .frame(width: 24, height: 24)
                .accessibilityLabel(statusTitle)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text(statusTitle)
                        .font(.headline)
                    if vpn.state.isConnected {
                        Text(uptimeText)
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                }
                Text(statusSubtitle)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .textSelection(.enabled)
            }

            Spacer(minLength: 8)

            HStack(spacing: 8) {
                if vpn.state.isConnected {
                    Button(L10n.tr("btn.viewRoutes")) {
                        showRoutesSheet = true
                    }
                    .buttonStyle(.bordered)

                    Button(L10n.tr("btn.reconnect")) {
                        performConnectOrReconnect(reconnect: true)
                    }
                    .buttonStyle(.bordered)
                    .disabled(vpn.state.isBusy || portValidationError != nil || customRoutingValidationError != nil)

                    Button(L10n.tr("btn.disconnect")) {
                        vpn.disconnect()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .disabled(vpn.state.isBusy)
                } else if vpn.state.isUncertain {
                    Button(L10n.tr("btn.check")) {
                        Task { await vpn.checkUncertainSession() }
                    }
                    .buttonStyle(.bordered)

                    Button(L10n.tr("btn.stop")) {
                        vpn.disconnect()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                } else if vpn.state.isActiveOrPending {
                    Button(L10n.tr("btn.cancel")) {
                        vpn.cancel()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.orange)
                } else {
                    Button(L10n.tr("btn.connect")) {
                        performConnectOrReconnect(reconnect: false)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(draftProfile.server.trimmingCharacters(in: .whitespaces).isEmpty || portValidationError != nil || customRoutingValidationError != nil)
                }
            }
        }
        .padding(14)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(Color(nsColor: .separatorColor), lineWidth: 1)
        )
    }

    @ViewBuilder
    private var statusIndicator: some View {
        switch vpn.state {
        case .connecting, .disconnecting:
            ProgressView()
                .controlSize(.small)
        case .connected:
            Image(systemName: "checkmark.circle.fill")
                .font(.title2)
                .foregroundStyle(.green)
        case .waitingForNetwork, .waitingForRetry, .uncertain:
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.title2)
                .foregroundStyle(.orange)
        case .error:
            Image(systemName: "xmark.circle.fill")
                .font(.title2)
                .foregroundStyle(.red)
        case .disconnected:
            Image(systemName: "circle.dashed")
                .font(.title2)
                .foregroundStyle(.secondary)
        }
    }

    // MARK: - Profile Selector

    private var profileSelectorRow: some View {
        HStack(spacing: 8) {
            Text(L10n.tr("profile.label"))
                .foregroundStyle(.secondary)

            Picker(L10n.tr("profile.label"), selection: $store.selectedProfileID) {
                ForEach(store.profiles) { profile in
                    Text(profile.name.isEmpty ? (profile.server.isEmpty ? L10n.tr("profile.unnamed") : profile.server) : profile.name)
                        .tag(Optional(profile.id))
                }
            }
            .labelsHidden()
            .frame(maxWidth: .infinity)

            ControlGroup {
                Button {
                    guard syncPortField() else { return }
                    if !hasUnsavedChanges || saveCurrentDraft() {
                        suppressSelectionHandler = true
                        store.addProfile()
                        loadSelectedProfile()
                        showSettings = true
                    }
                } label: {
                    Image(systemName: "plus")
                }
                .help(L10n.tr("profile.add.help"))
                .accessibilityLabel(L10n.tr("profile.add.help"))

                Button {
                    let deletedID = store.selectedProfileID
                    switch store.deleteSelectedProfile() {
                    case .success:
                        if let deletedID {
                            vpn.clearPreferredSystemCertificate(for: deletedID)
                        }
                        loadSelectedProfile()
                    case .failure(let err):
                        statusBanner = (err.displayMessage, true)
                    }
                } label: {
                    Image(systemName: "minus")
                }
                .help(L10n.tr("profile.delete.help"))
                .accessibilityLabel(L10n.tr("profile.delete.help"))
                .disabled(store.profiles.count <= 1)
            }
            .fixedSize()

            Button {
                exportProfilesToFile()
            } label: {
                Image(systemName: "square.and.arrow.up")
            }
            .help(L10n.tr("btn.export"))
            .accessibilityLabel(L10n.tr("btn.export"))

            Button {
                importProfilesFromFile()
            } label: {
                Image(systemName: "tray.and.arrow.down")
            }
            .help(L10n.tr("btn.import"))
            .accessibilityLabel(L10n.tr("btn.import"))

            Button {
                if syncPortField() && syncCustomRoutingFields() {
                    _ = saveCurrentDraft()
                }
            } label: {
                Label(L10n.tr("btn.save"), systemImage: "square.and.arrow.down")
            }
            .keyboardShortcut("s", modifiers: .command)
            .disabled(!hasUnsavedChanges || portValidationError != nil || customRoutingValidationError != nil)
        }
    }

    // MARK: - Collapsible Settings

    private var settingsGroup: some View {
        GroupBox {
            DisclosureGroup(isExpanded: $showSettings) {
                Form {
                    TextField(L10n.tr("settings.name"), text: $draftProfile.name)
                    TextField(L10n.tr("settings.server"), text: $draftProfile.server, prompt: Text(L10n.tr("settings.server.prompt")))
                    TextField(L10n.tr("settings.backupServer"), text: $draftProfile.backupServer, prompt: Text(L10n.tr("settings.backupServer.prompt")))
                    if !draftProfile.backupServer.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        Toggle(
                            L10n.tr("settings.backupCredentialsConfirmed"),
                            isOn: Binding(
                                get: { draftProfile.isBackupCredentialsConsentValid },
                                set: { enabled in
                                    if enabled {
                                        draftProfile.confirmBackupCredentialsForCurrentContext()
                                    } else {
                                        draftProfile.backupCredentialsConfirmed = false
                                        draftProfile.backupConsentContext = nil
                                    }
                                }
                            )
                        )
                        .font(.caption)
                    }
                    TextField(L10n.tr("settings.port"), text: $portText, prompt: Text(L10n.tr("settings.port.prompt")))
                        .onChange(of: portText) { _, newValue in
                            applyPortInput(newValue)
                        }
                    if let portError = portValidationError {
                        Label(portError, systemImage: "exclamationmark.circle.fill")
                            .font(.caption)
                            .foregroundStyle(.red)
                    }

                    Picker(L10n.tr("settings.protocol"), selection: $draftProfile.protocolName) {
                        ForEach(VPNProfile.supportedProtocols, id: \.id) { proto in
                            Text(proto.label).tag(proto.id)
                        }
                    }

                    TextField(L10n.tr("settings.username"), text: $draftProfile.username, prompt: Text(L10n.tr("settings.username.prompt")))

                    passwordRow(
                        label: L10n.tr("settings.vpnPassword"),
                        text: Binding(
                            get: { passwordEditor.vpnPassword },
                            set: { passwordEditor.userEditedVPNPassword($0) }
                        ),
                        revealed: Binding(
                            get: { passwordEditor.showVPNPassword },
                            set: { passwordEditor.showVPNPassword = $0 }
                        ),
                        placeholder: passwordEditor.hasActiveSavedVPNIndicator ? L10n.tr("settings.password.saved") : L10n.tr("settings.password.keychainOnly"),
                        showClearSaved: passwordEditor.shouldShowClearSavedVPN,
                        onClearSaved: {
                            passwordEditor.userClearedSavedVPNPassword()
                        }
                    )

                    TextField(L10n.tr("settings.authgroup"), text: $draftProfile.authGroup, prompt: Text(L10n.tr("settings.optional")))

                    Picker(L10n.tr("cert.source.label"), selection: $draftProfile.clientCertificateSource) {
                        ForEach(ClientCertificateSource.selectableCases, id: \.self) { src in
                            Text(src.displayName).tag(src)
                        }
                    }
                    .onChange(of: draftProfile.clientCertificateSource) { _, newValue in
                        if newValue == .systemStoreAuto {
                            refreshKeychainStatus()
                        } else {
                            keychainStatusMessage = nil
                        }
                    }

                    if draftProfile.clientCertificateSource == .file {
                        LabeledContent(L10n.tr("settings.cert")) {
                            HStack(spacing: 8) {
                                TextField(L10n.tr("settings.cert"), text: $draftProfile.certificatePath, prompt: Text(L10n.tr("settings.optional")))
                                    .labelsHidden()
                                Button(L10n.tr("btn.choose")) {
                                    pickCertificateFile()
                                }
                            }
                        }

                        passwordRow(
                            label: L10n.tr("settings.certPassword"),
                            text: Binding(
                                get: { passwordEditor.certPassword },
                                set: { passwordEditor.userEditedCertPassword($0) }
                            ),
                            revealed: Binding(
                                get: { passwordEditor.showCertPassword },
                                set: { passwordEditor.showCertPassword = $0 }
                            ),
                            placeholder: passwordEditor.hasActiveSavedCertIndicator ? L10n.tr("settings.password.saved") : L10n.tr("settings.password.keychainOnly"),
                            showClearSaved: passwordEditor.shouldShowClearSavedCert,
                            onClearSaved: {
                                passwordEditor.userClearedSavedCertPassword()
                            }
                        )
                    } else if draftProfile.clientCertificateSource == .systemStoreAuto {
                        keychainCertificateSection
                    }

                    Toggle(L10n.tr("settings.remember"), isOn: $draftProfile.rememberPasswords)

                    SecureField(L10n.tr("settings.otp"), text: Binding(
                        get: { passwordEditor.otpCode },
                        set: { passwordEditor.otpCode = $0 }
                    ), prompt: Text(L10n.tr("settings.otp.prompt")))

                    TextField(L10n.tr("settings.mtu"), text: $draftProfile.mtu, prompt: Text(L10n.tr("settings.mtu.prompt")))
                }
                .formStyle(.columns)
                .padding(.top, 10)
                .padding(.horizontal, 4)
            } label: {
                HStack {
                    Label(L10n.tr("settings.section.title"), systemImage: "slider.horizontal.3")
                        .font(.headline)
                    Spacer()
                    if draftProfile.rememberPasswords && (passwordEditor.hasActiveSavedVPNIndicator || passwordEditor.hasActiveSavedCertIndicator) {
                        Label("Keychain", systemImage: "key.fill")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .contentShape(Rectangle())
            }
        }
    }

    private func passwordRow(
        label: String,
        text: Binding<String>,
        revealed: Binding<Bool>,
        placeholder: String,
        showClearSaved: Bool,
        onClearSaved: @escaping () -> Void
    ) -> some View {
        LabeledContent(label) {
            HStack(spacing: 6) {
                if revealed.wrappedValue {
                    TextField(label, text: text, prompt: Text(placeholder))
                        .labelsHidden()
                } else {
                    SecureField(label, text: text, prompt: Text(placeholder))
                        .labelsHidden()
                }
                if showClearSaved {
                    Button(L10n.tr("btn.delete")) {
                        onClearSaved()
                    }
                    .controlSize(.small)
                }
                Button {
                    revealed.wrappedValue.toggle()
                } label: {
                    Image(systemName: revealed.wrappedValue ? "eye.slash" : "eye")
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.borderless)
                .help(revealed.wrappedValue ? L10n.tr("settings.password.hide") : L10n.tr("settings.password.show"))
                .accessibilityLabel(revealed.wrappedValue ? L10n.tr("settings.password.hide") : L10n.tr("settings.password.show"))
            }
        }
    }

    // MARK: - Collapsible Routing & DNS Group (VPN-17, VPN-18, VPN-19)

    private var routingGroup: some View {
        GroupBox {
            DisclosureGroup(isExpanded: $showRouting) {
                VStack(alignment: .leading, spacing: 12) {
                    Form {
                        Picker(L10n.tr("routing.mode.label"), selection: $draftProfile.routingMode) {
                            ForEach(RoutingMode.selectableCases, id: \.self) { mode in
                                Text(mode.displayName).tag(mode)
                            }
                        }

                        if draftProfile.routingMode == .customRoutes {
                            TextField(
                                L10n.tr("routing.custom.includes.label"),
                                text: $customIncludeRoutesText,
                                prompt: Text(L10n.tr("routing.custom.includes.prompt"))
                            )
                            .onChange(of: customIncludeRoutesText) { _, _ in _ = syncCustomRoutingFields() }

                            TextField(
                                L10n.tr("routing.custom.excludes.label"),
                                text: $customExcludeRoutesText,
                                prompt: Text(L10n.tr("routing.custom.excludes.prompt"))
                            )
                            .onChange(of: customExcludeRoutesText) { _, _ in _ = syncCustomRoutingFields() }

                            TextField(
                                L10n.tr("routing.custom.domains.label"),
                                text: $customDNSDomainsText,
                                prompt: Text(L10n.tr("routing.custom.domains.prompt"))
                            )
                            .onChange(of: customDNSDomainsText) { _, _ in _ = syncCustomRoutingFields() }

                            if let err = customRoutingValidationError {
                                Label(err, systemImage: "exclamationmark.circle.fill")
                                    .font(.caption)
                                    .foregroundStyle(.red)
                            }

                            Toggle(L10n.tr("routing.custom.allowExtraDNS"), isOn: $draftProfile.allowExtraDNSServerRoutes)
                                .font(.caption)
                        }
                    }
                    .formStyle(.columns)

                    if draftProfile.routingMode.isCoexistence {
                        Label {
                            Text(L10n.tr("routing.coex.note"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        } icon: {
                            Image(systemName: "arrow.triangle.branch")
                                .foregroundStyle(.blue)
                        }
                    }

                    if case .connected(let session) = vpn.state, session.routingMode != draftProfile.routingMode {
                        Label {
                            Text(L10n.tr("routing.active.reconnectHint", session.routingMode.displayName, draftProfile.routingMode.displayName))
                                .font(.caption)
                                .foregroundStyle(.orange)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)
                        }
                    }

                    Divider()

                    // 3-tier comparison: Received (server) / Selected (profile) / Applied (tunnel)
                    routingSummaryView

                    HStack {
                        Button(L10n.tr("routing.checkConflicts")) {
                            Task { _ = await vpn.runConflictPrecheck(for: draftProfile) }
                        }
                        .controlSize(.small)
                        Button(L10n.tr("btn.viewRoutes")) {
                            showRoutesSheet = true
                        }
                        .controlSize(.small)
                        Spacer()
                    }

                    if let report = vpn.lastConflictReport {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(report.summary)
                                .font(.caption)
                                .foregroundStyle(report.isCompatible ? Color.secondary : Color.red)
                                .textSelection(.enabled)
                            ForEach(report.conflicts) { item in
                                Text(L10n.tr("routing.conflict.row", item.kind, item.target, item.currentInterface ?? "—", item.expectedInterface ?? "—", item.detail))
                                    .font(.caption2)
                                    .foregroundStyle(.red)
                                    .textSelection(.enabled)
                            }
                        }
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 6).fill((report.isCompatible ? Color.secondary : Color.red).opacity(0.08)))
                    }
                }
                .padding(.top, 10)
                .padding(.horizontal, 4)
            } label: {
                HStack {
                    Label(L10n.tr("routing.section.title"), systemImage: "network")
                        .font(.headline)
                    Spacer()
                    Text(draftProfile.routingMode.displayName)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .contentShape(Rectangle())
            }
        }
    }

    @ViewBuilder
    private var routingSummaryView: some View {
        if let policy = vpn.appliedPolicy {
            Form {
                LabeledContent(L10n.tr("routing.field.interface")) {
                    Text("\(policy.interfaceName ?? "—") • \(policy.routingMode.displayName)")
                        .textSelection(.enabled)
                }
                if let offer = vpn.lastServerOffer, !offer.includeRoutes.isEmpty {
                    LabeledContent(L10n.tr("routing.field.serverRoutes")) {
                        Text(offer.includeRoutes.joined(separator: ", "))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                if draftProfile.routingMode == .customRoutes && !draftProfile.customIncludeRoutes.isEmpty {
                    LabeledContent(L10n.tr("routing.field.selectedRoutes")) {
                        Text(draftProfile.customIncludeRoutes.joined(separator: ", "))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                if !policy.allIncludeRoutes.isEmpty {
                    LabeledContent(L10n.tr("routing.field.appliedRoutes")) {
                        Text(policy.allIncludeRoutes.joined(separator: ", "))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                if !policy.allExcludeRoutes.isEmpty {
                    LabeledContent(L10n.tr("routing.field.excludes")) {
                        Text(policy.allExcludeRoutes.joined(separator: ", "))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                if !policy.splitDNSDomains.isEmpty {
                    LabeledContent(L10n.tr("routing.field.dns")) {
                        Text("\(policy.splitDNSDomains.joined(separator: ", ")) → \(policy.dnsServers.joined(separator: ", "))")
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                if !policy.dnsServerRoutes.isEmpty {
                    LabeledContent(L10n.tr("routing.field.dnsRoutes")) {
                        Text(policy.dnsServerRoutes.joined(separator: ", "))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
            }
            .formStyle(.columns)
            .font(.caption)
        } else if case .connected(let session) = vpn.state {
            Form {
                LabeledContent(L10n.tr("routing.field.interface")) {
                    Text("\(session.interfaceName) • \(session.routingMode.displayName)")
                        .textSelection(.enabled)
                }
                if !session.routes.isEmpty {
                    LabeledContent(L10n.tr("routing.field.appliedRoutes")) {
                        Text(session.routes.joined(separator: ", "))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                if !session.excludeRoutes.isEmpty {
                    LabeledContent(L10n.tr("routing.field.excludes")) {
                        Text(session.excludeRoutes.joined(separator: ", "))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                if !session.splitDNSDomains.isEmpty {
                    LabeledContent(L10n.tr("routing.field.dns")) {
                        Text("\(session.splitDNSDomains.joined(separator: ", ")) → \(session.dnsServers.joined(separator: ", "))")
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
            }
            .formStyle(.columns)
            .font(.caption)
        } else {
            Text(L10n.tr("routing.preliminary"))
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    // MARK: - Collapsible System Group

    private var systemGroup: some View {
        GroupBox {
            DisclosureGroup(isExpanded: $showSystem) {
                VStack(alignment: .leading, spacing: 12) {
                    Form {
                        Picker(L10n.tr("lang.label"), selection: $localization.language) {
                            ForEach(AppLanguage.allCases, id: \.self) { lang in
                                Text(lang.displayName).tag(lang)
                            }
                        }

                        Toggle(
                            L10n.tr("system.loginItem"),
                            isOn: Binding(
                                get: { vpn.loginItemStatus == .enabled },
                                set: { vpn.setLoginItemEnabled($0) }
                            )
                        )
                        LabeledContent("") {
                            Text(L10n.tr("system.loginItem.status", vpn.loginItemStatus.displayText))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }

                        Toggle(
                            L10n.tr("system.autoConnect"),
                            isOn: $vpn.autoConnectOnLaunch
                        )

                        Toggle(
                            L10n.tr("system.autoReconnect"),
                            isOn: $vpn.autoReconnect
                        )

                        Toggle(
                            L10n.tr("system.minimizeToTrayOnConnect"),
                            isOn: $vpn.minimizeToTrayOnConnect
                        )
                    }
                    .formStyle(.columns)

                    Button(L10n.tr("update.check")) {
                        Task { await checkForUpdates(manual: true) }
                    }

                    Divider()

                    LabeledContent {
                        HStack(spacing: 8) {
                            Label(
                                vpn.helperDaemonStatus.displayText,
                                systemImage: vpn.helperDaemonStatus == .enabled ? "checkmark.shield.fill" : "shield"
                            )
                            .font(.caption)
                            .foregroundStyle(vpn.helperDaemonStatus == .enabled ? Color.green : Color.secondary)

                            Spacer()

                            Button(L10n.tr("btn.check")) {
                                Task { await vpn.checkHelperHealth() }
                            }
                            .controlSize(.small)

                            if vpn.helperDaemonStatus == .enabled {
                                Button(L10n.tr("btn.disable")) {
                                    vpn.setHelperDaemonEnabled(false)
                                }
                                .controlSize(.small)
                            } else {
                                Button(L10n.tr("btn.register")) {
                                    vpn.setHelperDaemonEnabled(true)
                                }
                                .controlSize(.small)
                            }
                        }
                    } label: {
                        Text(L10n.tr("system.helper.title"))
                            .font(.subheadline)
                    }
                }
                .padding(.top, 10)
                .padding(.horizontal, 4)
            } label: {
                HStack {
                    Label(L10n.tr("system.section.title"), systemImage: "gearshape")
                        .font(.headline)
                    Spacer()
                    if let summary = systemSummaryText {
                        Text(summary)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .contentShape(Rectangle())
            }
        }
    }

    // MARK: - Collapsible Log Group

    private var logGroup: some View {
        GroupBox {
            DisclosureGroup(isExpanded: $showLogs) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Spacer()
                        Button(L10n.tr("btn.copy")) {
                            let sanitized = SecretSanitizer.sanitize(
                                logBuffer.text,
                                redacting: [passwordEditor.vpnPassword, passwordEditor.certPassword, passwordEditor.otpCode]
                            )
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(sanitized, forType: .string)
                        }
                        .controlSize(.small)
                        .disabled(logBuffer.text.isEmpty)

                        Button(L10n.tr("btn.clear")) {
                            logBuffer.clear()
                        }
                        .controlSize(.small)
                        .disabled(logBuffer.text.isEmpty)
                    }

                    ScrollViewReader { proxy in
                        ScrollView {
                            Text(logBuffer.text.isEmpty ? L10n.tr("logs.empty") : logBuffer.text)
                                .font(.system(size: 11, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(8)
                            Color.clear
                                .frame(height: 1)
                                .id("log-bottom")
                        }
                        .frame(minHeight: 130, maxHeight: 200)
                        .background(Color(nsColor: .textBackgroundColor))
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                        .overlay(
                            RoundedRectangle(cornerRadius: 6)
                                .stroke(Color(nsColor: .separatorColor), lineWidth: 1)
                        )
                        .onChange(of: logBuffer.text) { _, _ in
                            withAnimation(.easeOut(duration: 0.15)) {
                                proxy.scrollTo("log-bottom", anchor: .bottom)
                            }
                        }
                    }
                }
                .padding(.top, 8)
            } label: {
                Label(L10n.tr("logs.section.title"), systemImage: "text.alignleft")
                    .font(.headline)
                    .contentShape(Rectangle())
            }
        }
    }

    // MARK: - Computed Helpers

    private var hasUnsavedChanges: Bool {
        draftProfile != originalProfileSnapshot || passwordEditor.hasUnsavedPasswordChanges
    }

    private var systemSummaryText: String? {
        var parts: [String] = []
        if vpn.loginItemStatus == .enabled { parts.append(L10n.tr("system.summary.loginItem")) }
        if vpn.autoConnectOnLaunch { parts.append(L10n.tr("system.summary.autoConnect")) }
        if vpn.autoReconnect { parts.append(L10n.tr("system.summary.autoReconnect")) }
        return parts.isEmpty ? nil : parts.joined(separator: " • ")
    }

    private var statusTitle: String {
        switch vpn.state {
        case .disconnected: return L10n.tr("status.disconnected")
        case .connecting: return L10n.tr("status.connecting")
        case .connected: return L10n.tr("status.connected")
        case .waitingForNetwork: return L10n.tr("status.waitingForNetwork")
        case .waitingForRetry(let attempt, _): return L10n.tr("status.waitingForRetry", attempt)
        case .disconnecting: return L10n.tr("status.disconnecting")
        case .uncertain: return L10n.tr("status.uncertain")
        case .error: return L10n.tr("status.error")
        }
    }

    private var statusSubtitle: String {
        switch vpn.state {
        case .disconnected:
            if vpn.cleanupStatus.isUnconfirmed {
                return L10n.tr("status.cleanupUnconfirmed")
            }
            return vpn.helperCleanupWarning != nil
                ? L10n.tr("status.disconnectedCleanupWarning")
                : L10n.tr("status.ready")
        case .connecting:
            return vpn.activeServerAddress ?? draftProfile.server
        case .connected(let session):
            let backupTag = session.isBackupServer ? " [\(L10n.tr("status.backupBadge"))]" : ""
            return "\(session.profileName)\(backupTag) • \(session.interfaceName) (\(session.ipAddress))"
        case .waitingForNetwork:
            return L10n.tr("status.waitingForNetwork.sub")
        case .waitingForRetry(let attempt, let nextDate):
            let secs = max(0, Int(nextDate.timeIntervalSinceNow))
            return L10n.tr("status.waitingForRetry.sub", attempt, secs)
        case .disconnecting:
            return L10n.tr("status.disconnecting.sub")
        case .uncertain(_, let reason):
            return reason
        case .error(let err):
            if vpn.cleanupStatus.isUnconfirmed {
                return "\(err.displayMessage) • \(L10n.tr("status.cleanupUnconfirmed"))"
            }
            if vpn.helperCleanupWarning != nil {
                return "\(err.displayMessage) • \(L10n.tr("status.disconnectedCleanupWarning"))"
            }
            return err.displayMessage
        }
    }

    // MARK: - Actions

    private func loadSelectedProfile() {
        guard let profile = store.selectedProfile else {
            passwordEditor.resetForProfileLoad(hasSavedVPN: false, hasSavedCert: false)
            return
        }
        draftProfile = profile
        originalProfileSnapshot = profile
        portText = profile.port.map(String.init) ?? ""
        portValidationError = nil
        customIncludeRoutesText = profile.customIncludeRoutes.joined(separator: ", ")
        customExcludeRoutesText = profile.customExcludeRoutes.joined(separator: ", ")
        customDNSDomainsText = profile.customDNSDomains.joined(separator: ", ")
        customRoutingValidationError = nil
        loadedCredentialContext = profile.credentialContextKey

        switch store.hasStoredPasswords(for: profile.id) {
        case .success(let flags):
            passwordEditor.resetForProfileLoad(hasSavedVPN: flags.vpn, hasSavedCert: flags.cert)
        case .failure(let err):
            passwordEditor.resetForProfileLoad(hasSavedVPN: false, hasSavedCert: false)
            statusBanner = (L10n.tr("banner.keychainReadError", err.displayMessage), true)
        }
        refreshKeychainStatus()
    }

    @discardableResult
    private func syncCustomRoutingFields() -> Bool {
        let rawCfg = CustomRoutingConfig(
            includeRoutes: SessionPolicyCalculator.parseCommaOrLineList(customIncludeRoutesText),
            excludeRoutes: SessionPolicyCalculator.parseCommaOrLineList(customExcludeRoutesText),
            dnsDomains: SessionPolicyCalculator.parseCommaOrLineList(customDNSDomainsText)
        )
        draftProfile.customIncludeRoutes = rawCfg.includeRoutes
        draftProfile.customExcludeRoutes = rawCfg.excludeRoutes
        draftProfile.customDNSDomains = rawCfg.dnsDomains

        guard draftProfile.routingMode == .customRoutes else {
            customRoutingValidationError = nil
            return true
        }
        switch SessionPolicyCalculator.validateCustomConfig(rawCfg) {
        case .success(let normalized):
            draftProfile.customIncludeRoutes = normalized.includeRoutes
            draftProfile.customExcludeRoutes = normalized.excludeRoutes
            draftProfile.customDNSDomains = normalized.dnsDomains
            customRoutingValidationError = nil
            return true
        case .failure(let err):
            customRoutingValidationError = err.displayMessage
            return false
        }
    }

    @MainActor
    private func checkForUpdates(manual: Bool) async {
        await updateFlow.check(manual: manual, ready: {
            guard !hasUnsavedChanges else { return false }
            return await vpn.isReadyForUpdate() && !hasUnsavedChanges
        }, confirm: { message in
            let alert = NSAlert()
            alert.messageText = L10n.tr("update.check")
            alert.informativeText = message
            alert.addButton(withTitle: L10n.tr("update.install"))
            alert.addButton(withTitle: L10n.tr("btn.cancel"))
            return alert.runModal() == .alertFirstButtonReturn
        }, install: { file, update in
            guard vpn.beginUpdateInstallation() else { throw ReleaseUpdateError.installationFailed }
            let destination = Bundle.main.bundleURL
            let team = XPCTrustRequirements.currentProcessTeamID()
            var staging: URL?
            do {
                staging = try await Task.detached {
                    try MacReleaseInstaller.prepare(package: file, version: update.version, destination: destination, teamID: team)
                }.value
                guard !hasUnsavedChanges, await vpn.isReadyForUpdate(), let staging else {
                    throw ReleaseUpdateError.installationFailed
                }
                let helperEnabled = vpn.helperDaemonStatus == .enabled
                if helperEnabled {
                    vpn.setHelperDaemonEnabled(false)
                    guard vpn.helperDaemonStatus == .notRegistered else { throw ReleaseUpdateError.installationFailed }
                    UserDefaults.standard.set(update.version, forKey: "update.registerHelperVersion")
                }
                do {
                    try MacReleaseInstaller.launchReplacement(staging: staging, destination: destination)
                } catch {
                    if helperEnabled { vpn.setHelperDaemonEnabled(true) }
                    UserDefaults.standard.removeObject(forKey: "update.registerHelperVersion")
                    throw error
                }
                try? FileManager.default.removeItem(at: file.deletingLastPathComponent())
                NSApp.terminate(nil)
            } catch {
                if let staging { try? FileManager.default.removeItem(at: staging) }
                vpn.endUpdateInstallation()
                throw error
            }
        }, report: { message, error in
            statusBanner = (message, error)
        })
    }

    private func performConnectOrReconnect(reconnect: Bool) {
        guard syncPortField() else {
            statusBanner = (portValidationError ?? "Invalid port", true)
            return
        }
        guard syncCustomRoutingFields() else {
            statusBanner = (customRoutingValidationError ?? "Invalid custom routing", true)
            return
        }
        let transientVPN = passwordEditor.vpnPassword
        let transientCert = passwordEditor.certPassword
        let transientOTP = passwordEditor.otpCode

        guard saveCurrentDraft() else { return }

        let sendVPN: String
        let sendCert: String
        var secretStoreError: String? = nil
        if draftProfile.rememberPasswords {
            switch store.loadPasswords(for: draftProfile.id) {
            case .success(let pair):
                sendVPN = pair.vpn
                sendCert = pair.cert
            case .failure(let err):
                sendVPN = ""
                sendCert = ""
                secretStoreError = err.displayMessage
                statusBanner = (L10n.tr("banner.keychainReadError", err.displayMessage), true)
            }
        } else {
            sendVPN = transientVPN
            sendCert = transientCert
        }

        passwordEditor.clearTransientSecrets()

        if reconnect {
            vpn.reconnect(profile: draftProfile, vpnPassword: sendVPN, certPassword: sendCert, otp: transientOTP)
        } else {
            vpn.connect(
                profile: draftProfile,
                vpnPassword: sendVPN,
                certPassword: sendCert,
                otp: transientOTP,
                allowPromptIfMissing: true,
                secretStoreError: secretStoreError
            )
        }
    }

    private func applyPortInput(_ raw: String) {
        switch ConnectionValidator.parsePortInput(raw) {
        case .success(let parsed):
            portValidationError = nil
            draftProfile.port = parsed
        case .failure(let err):
            portValidationError = err.displayMessage
        }
    }

    @discardableResult
    private func syncPortField() -> Bool {
        applyPortInput(portText)
        return portValidationError == nil
    }

    @discardableResult
    private func saveCurrentDraft() -> Bool {
        guard syncPortField() else {
            statusBanner = (portValidationError ?? "Invalid port", true)
            return false
        }
        guard syncCustomRoutingFields() else {
            statusBanner = (customRoutingValidationError ?? "Invalid custom routing", true)
            return false
        }

        let updates = passwordEditor.resolveUpdates()
        if draftProfile.clientCertificateSource != .systemStoreAuto {
            draftProfile.systemCertificatePreference = nil
            draftProfile.allowLocalMachineCertificateStore = false
        }

        switch store.save(profile: draftProfile, vpnPasswordUpdate: updates.vpn, certPasswordUpdate: updates.cert) {
        case .success:
            if draftProfile.clientCertificateSource != .systemStoreAuto {
                vpn.clearPreferredSystemCertificate(for: draftProfile.id)
            }
            if let saved = store.profiles.first(where: { $0.id == draftProfile.id }) {
                draftProfile = saved
                originalProfileSnapshot = saved
            } else {
                originalProfileSnapshot = draftProfile
            }
            customIncludeRoutesText = draftProfile.customIncludeRoutes.joined(separator: ", ")
            customExcludeRoutesText = draftProfile.customExcludeRoutes.joined(separator: ", ")
            customDNSDomainsText = draftProfile.customDNSDomains.joined(separator: ", ")
            loadedCredentialContext = draftProfile.credentialContextKey
            if case .success(let flags) = store.hasStoredPasswords(for: draftProfile.id) {
                passwordEditor.completeSave(hasSavedVPN: flags.vpn, hasSavedCert: flags.cert)
            } else {
                passwordEditor.completeSave(hasSavedVPN: false, hasSavedCert: false)
            }
            statusBanner = (L10n.tr("banner.saved"), false)
            return true
        case .failure(let err):
            statusBanner = (L10n.tr("banner.saveError", err.displayMessage), true)
            return false
        }
    }

    private var keychainCertificateSection: some View {
        LabeledContent(L10n.tr("cert.keychain.selectedLabel")) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        if let pref = draftProfile.systemCertificatePreference {
                            Text(pref.subjectName.isEmpty ? "#\(pref.shortIdentifier)" : pref.subjectName)
                                .font(.body)
                                .textSelection(.enabled)
                            let parts: [String] = [
                                pref.issuerName.isEmpty ? nil : "\(L10n.tr("cert.keychain.issuerLabel")): \(pref.issuerName)",
                                pref.expirationDateString.map { "\(L10n.tr("cert.keychain.validUntilLabel")): \($0)" },
                                keychainDuplicateName ? "\(L10n.tr("cert.keychain.idLabel")): #\(pref.shortIdentifier)" : nil
                            ].compactMap { $0 }
                            if !parts.isEmpty {
                                Text(parts.joined(separator: " • "))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            }
                        } else {
                            Text(L10n.tr("cert.keychain.notSelected"))
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    Button(draftProfile.systemCertificatePreference == nil
                           ? L10n.tr("cert.keychain.btn.select")
                           : L10n.tr("cert.keychain.btn.change")) {
                        pickKeychainCertificate()
                    }
                }
                if let msg = keychainStatusMessage {
                    Label(msg.text, systemImage: msg.isError ? "exclamationmark.triangle.fill" : "info.circle")
                        .font(.caption)
                        .foregroundStyle(msg.isError ? Color.orange : Color.secondary)
                        .textSelection(.enabled)
                }
                Text(L10n.tr("cert.keychain.hint"))
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func pickKeychainCertificate() {
        let provider = MacSystemCertificateProvider()
        switch provider.enumerateCandidates(includeLocalMachine: false) {
        case .failure(let err):
            keychainStatusMessage = (err.displayMessage, true)
        case .success(let candidates):
            let nowSec = Date().timeIntervalSince1970
            let valid = candidates.filter {
                $0.storeScope != .localMachine
                    && $0.hasPrivateKey
                    && $0.hasClientAuthEKU
                    && $0.hasDigitalSignatureUsage
                    && $0.isKeyUsableAlgorithm
                    && $0.notBefore <= nowSec
                    && nowSec <= $0.notAfter
            }
            guard !valid.isEmpty else {
                keychainStatusMessage = (L10n.tr("cert.keychain.noCandidates"), true)
                return
            }
            guard let picked = MacKeychainCertificatePicker.choose(
                from: valid,
                preselectedURI: draftProfile.systemCertificatePreference?.uri
            ) else {
                return
            }
            draftProfile.systemCertificatePreference = SystemCertificatePreference(
                candidate: picked,
                credentialContextKey: draftProfile.systemCertificateBindingContextKey
            )
            refreshKeychainStatus()
        }
    }

    private func refreshKeychainStatus() {
        guard draftProfile.clientCertificateSource == .systemStoreAuto else {
            keychainStatusMessage = nil
            keychainDuplicateName = false
            return
        }
        let provider = MacSystemCertificateProvider()
        guard case .success(let candidates) = provider.enumerateCandidates(includeLocalMachine: false) else {
            keychainStatusMessage = nil
            keychainDuplicateName = false
            return
        }
        if let pref = draftProfile.systemCertificatePreference {
            keychainDuplicateName = candidates.filter {
                $0.subjectName.caseInsensitiveCompare(pref.subjectName) == .orderedSame
            }.count > 1
        } else {
            keychainDuplicateName = false
        }
        let resolution = SystemCertificateSelector.resolveExplicit(
            from: candidates,
            isBackground: false,
            preferred: draftProfile.systemCertificatePreference,
            expectedBindingContext: draftProfile.systemCertificateBindingContextKey
        )
        switch resolution {
        case .selected:
            keychainStatusMessage = nil
        case .pinnedUnavailable(let reason, _):
            keychainStatusMessage = (reason.localizedDescription, true)
        case .noCandidates(let reason):
            keychainStatusMessage = (reason, true)
        case .requiresSelection:
            keychainStatusMessage = nil
        }
    }

    private func pickCertificateFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = L10n.tr("cert.panel.message")
        if let p12 = UTType(filenameExtension: "p12"),
           let pfx = UTType(filenameExtension: "pfx"),
           let pem = UTType(filenameExtension: "pem") {
            panel.allowedContentTypes = [p12, pfx, pem, .x509Certificate, .data]
        }

        if panel.runModal() == .OK, let url = panel.url {
            draftProfile.certificatePath = url.path
        }
    }

    /// LNX-18: Exports secret-free profile JSON with explicit sensitivity warning.
    private func exportProfilesToFile() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "openconnect-profiles.json"
        panel.message = L10n.tr("portability.exportWarning")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        switch ProfilePortability.exportProfiles(store.profiles) {
        case .success(let exported):
            do {
                try exported.data.write(to: url, options: .atomic)
                statusBanner = (L10n.tr("linux.banner.exportSuccess", exported.warning), false)
            } catch {
                statusBanner = (L10n.tr("banner.saveError", error.localizedDescription), true)
            }
        case .failure(let err):
            statusBanner = (L10n.tr("banner.saveError", err.displayMessage), true)
        }
    }

    /// LNX-18: Imports validated profiles with fresh UUIDs and zero secrets/consents.
    private func importProfilesFromFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.json]
        panel.message = L10n.tr("portability.importWarning")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            statusBanner = (error.localizedDescription, true)
            return
        }
        switch ProfilePortability.importProfiles(from: data) {
        case .failure(let err):
            statusBanner = (err.displayMessage, true)
        case .success(let result):
            switch store.importProfiles(result.importedProfiles) {
            case .failure(let storeErr):
                statusBanner = (storeErr.displayMessage, true)
            case .success(let added):
                loadSelectedProfile()
                statusBanner = (L10n.tr("linux.banner.importSuccess", added.count, result.warnings.joined(separator: " ")), false)
            }
        }
    }

    private func updateUptime() {
        guard case .connected(let session) = vpn.state else {
            uptimeText = "00:00:00"
            return
        }
        let elapsed = max(0, Int(Date().timeIntervalSince(session.connectedAt)))
        let h = elapsed / 3600
        let m = (elapsed % 3600) / 60
        let s = elapsed % 60
        uptimeText = String(format: "%02d:%02d:%02d", h, m, s)
    }
}
