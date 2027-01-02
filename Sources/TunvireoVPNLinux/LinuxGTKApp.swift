#if os(Linux)
import Foundation
import Glibc
import CLinuxGTK
import CLinuxDBus
import TunvireoVPNCore

@_silgen_name("_dispatch_get_main_queue_handle_4CF")
private func oc_dispatch_get_main_queue_handle_4CF() -> Int32

@_silgen_name("_dispatch_main_queue_callback_4CF")
private func oc_dispatch_main_queue_callback_4CF(_ msg: UnsafeMutableRawPointer?)

private func oc_drain_swift_main_queue() {
    oc_dispatch_main_queue_callback_4CF(nil)
}

/// AUD-LNX-14: Abstracts the `libdispatch` main-queue <-> GLib default main context bridge
/// so internal `libdispatch` symbols stay isolated behind a single replaceable boundary.
public protocol LinuxMainLoopBridgeBackend: Sendable {
    func start() -> Bool
    func stop()
}

public struct LiveLinuxMainLoopBridgeBackend: LinuxMainLoopBridgeBackend {
    public init() {}

    public func start() -> Bool {
        let fd = oc_dispatch_get_main_queue_handle_4CF()
        guard fd >= 0 else { return false }
        return oc_gtk_dispatch_bridge_start(fd, oc_drain_swift_main_queue) == 0
    }

    public func stop() {
        oc_gtk_dispatch_bridge_stop()
    }
}

/// LNX-02 / AUD-LNX-14: Starts the `libdispatch` main-queue `eventfd` <-> GLib default main context bridge.
public enum LinuxMainLoopBridge {
    @discardableResult
    public static func start(backend: LinuxMainLoopBridgeBackend = LiveLinuxMainLoopBridgeBackend()) -> Bool {
        backend.start()
    }

    public static func stop(backend: LinuxMainLoopBridgeBackend = LiveLinuxMainLoopBridgeBackend()) {
        backend.stop()
    }
}

/// Testable view contract separating `LinuxGTKApp` logic from live GTK widgets (`T62`, `T65`–`T68`, `T77`, `T80`, `T81`).
@MainActor
public protocol LinuxGTKViewProtocol: AnyObject {
    func applyLabels()
    func setStatus(title: String, subtitle: String, isConnected: Bool, isBusy: Bool)
    func setBanner(text: String, isError: Bool)
    func setConflictReport(text: String)
    func setLogText(_ text: String)
    func setProfiles(names: [String], selectedIndex: Int)
    func setFormFields(profile: VPNProfile)
    func setSystemToggles(autostart: Bool, autoconnect: Bool, autoreconnect: Bool, disconnectOnClose: Bool, language: AppLanguage)
    func readField(_ id: String) -> String
    func clearSecretEntries()
    func setSavedPasswordIndicators(vpn: Bool, certificate: Bool, unavailable: Bool)
    func setMinimizeOnConnect(_ enabled: Bool)
    func confirmUpdate(_ message: String) async -> Bool
    func showRoutesDialog(title: String, body: String)
    func promptCredentials(_ request: CredentialPromptRequest) async -> CredentialPromptResponse?
    func closeCredentialPrompt()
    func closeWindowNow()
    func hideWindow()
    func showWindow()
}

public extension LinuxGTKViewProtocol {
    func confirmUpdate(_ message: String) async -> Bool { false }
    func setMinimizeOnConnect(_ enabled: Bool) {}
    func showRoutesDialog(title: String, body: String) {}
    func promptCredentials(_ request: CredentialPromptRequest) async -> CredentialPromptResponse? { nil }
    func closeCredentialPrompt() {}
}

/// Live GTK 4 implementation of `LinuxGTKViewProtocol`.
@MainActor
public final class LiveLinuxGTKView: LinuxGTKViewProtocol {
    public var gtkApp: OpaquePointer?

    public init() {}

    public func applyLabels() {
        guard let gtkApp else { return }
        let title = L10n.tr("app.name")
        let connectBtn = L10n.tr("btn.connect")
        let connectOneTime = L10n.tr("btn.connectOneTime")
        let cancelBtn = L10n.tr("btn.cancel")
        let disconnectBtn = L10n.tr("btn.disconnect")
        let saveBtn = L10n.tr("btn.save")
        let exportBtn = L10n.tr("btn.export")
        let importBtn = L10n.tr("btn.import")
        let checkBtn = L10n.tr("btn.checkConflicts")
        let secConn = L10n.tr("linux.section.connection")
        let secRoute = L10n.tr("linux.section.routing")
        let secSys = L10n.tr("linux.section.system")
        let secLogs = L10n.tr("linux.section.logs")
        let lblName = L10n.tr("linux.field.profileName")
        let lblServer = L10n.tr("linux.field.server")
        let lblBackup = L10n.tr("linux.field.backupServer")
        let lblPort = L10n.tr("linux.field.port")
        let lblProto = L10n.tr("linux.field.protocol")
        let lblUser = L10n.tr("linux.field.username")
        let lblVPNPass = L10n.tr("linux.field.vpnPassword")
        let lblOTP = L10n.tr("linux.field.otp")
        let lblGroup = L10n.tr("linux.field.authGroup")
        let lblCert = L10n.tr("linux.field.certPath")
        let lblCertPass = L10n.tr("linux.field.certPassword")
        let lblMTU = L10n.tr("linux.field.mtu")
        let lblMode = L10n.tr("linux.field.routingMode")
        let lblInc = L10n.tr("linux.field.allowedCIDRs")
        let lblExc = L10n.tr("linux.field.extraExcludes")
        let lblDom = L10n.tr("linux.field.dnsDomains")
        let lblLang = L10n.tr("linux.field.language")
        let chkRem = L10n.tr("linux.toggle.rememberSecrets")
        let chkBak = L10n.tr("linux.toggle.backupConsent")
        let chkExtra = L10n.tr("linux.toggle.allowExtraDNS")
        let chkAuto = L10n.tr("linux.toggle.autostart")
        let chkAutoConn = L10n.tr("linux.toggle.autoconnect")
        let chkAutoRe = L10n.tr("linux.toggle.autoreconnect")
        let chkDiscClose = L10n.tr("linux.toggle.disconnectOnClose")
        let chkMinConn = L10n.tr("linux.toggle.minimizeOnConnect")
        let viewRoutesBtn = L10n.tr("btn.viewRoutes")
        let modeDef = L10n.tr("routing.mode.serverDefault")
        let modeSrv = L10n.tr("routing.mode.serverRoutesOnly")
        let modeCust = L10n.tr("routing.mode.customRoutes")

        let strs = [
            title, connectBtn, connectOneTime, cancelBtn, disconnectBtn,
            saveBtn, exportBtn, importBtn, checkBtn, secConn,
            secRoute, secSys, secLogs, lblName, lblServer,
            lblBackup, lblPort, lblProto, lblUser, lblVPNPass,
            lblOTP, lblGroup, lblCert, lblCertPass, lblMTU,
            lblMode, lblInc, lblExc, lblDom, lblLang,
            chkRem, chkBak, chkExtra, chkAuto, chkAutoConn,
            chkAutoRe, chkDiscClose, modeDef, modeSrv, modeCust, L10n.tr("btn.choose"),
            L10n.tr("linux.tray.hide"), L10n.tr("linux.tray.minimize"),
            L10n.tr("linux.tray.show"), L10n.tr("menu.quit"),
            chkMinConn, viewRoutesBtn,
            L10n.tr("win.btn.create"), L10n.tr("win.btn.deleteProfile"), L10n.tr("win.btn.more")
        ]
        let cPtrs = strs.map { strdup($0) }
        defer { cPtrs.forEach { p in if let p { free(p) } } }
        func c(_ idx: Int) -> UnsafePointer<CChar>? { UnsafePointer(cPtrs[idx]) }

        var labels = oc_gtk_labels()
        labels.window_title = c(0)
        labels.connect_btn = c(1)
        labels.connect_onetime_btn = c(2)
        labels.cancel_btn = c(3)
        labels.disconnect_btn = c(4)
        labels.save_btn = c(5)
        labels.export_btn = c(6)
        labels.import_btn = c(7)
        labels.check_conflicts_btn = c(8)
        labels.section_connection = c(9)
        labels.section_routing = c(10)
        labels.section_system = c(11)
        labels.section_logs = c(12)
        labels.lbl_name = c(13)
        labels.lbl_server = c(14)
        labels.lbl_backup = c(15)
        labels.lbl_port = c(16)
        labels.lbl_protocol = c(17)
        labels.lbl_username = c(18)
        labels.lbl_vpn_password = c(19)
        labels.lbl_otp = c(20)
        labels.lbl_authgroup = c(21)
        labels.lbl_cert_path = c(22)
        labels.lbl_cert_password = c(23)
        labels.lbl_mtu = c(24)
        labels.lbl_routing_mode = c(25)
        labels.lbl_allowed_cidrs = c(26)
        labels.lbl_extra_excludes = c(27)
        labels.lbl_dns_domains = c(28)
        labels.lbl_language = c(29)
        labels.chk_remember = c(30)
        labels.chk_backup_consent = c(31)
        labels.chk_allow_extra_dns = c(32)
        labels.chk_autostart = c(33)
        labels.chk_autoconnect = c(34)
        labels.chk_autoreconnect = c(35)
        labels.chk_disconnect_on_close = c(36)
        labels.mode_server_default = c(37)
        labels.mode_server_routes = c(38)
        labels.mode_custom_routes = c(39)
        labels.cert_choose_btn = c(40)
        labels.tray_hide_btn = c(41)
        labels.tray_minimize_btn = c(42)
        labels.tray_show = c(43)
        labels.tray_quit = c(44)
        labels.chk_minimize_on_connect = c(45)
        labels.view_routes_btn = c(46)
        labels.add_profile_btn = c(47)
        labels.delete_profile_btn = c(48)
        labels.menu_btn_tooltip = c(49)
        oc_gtk_apply_labels(gtkApp, &labels)
        oc_gtk_set_update_label(gtkApp, L10n.tr("update.check"))
        oc_gtk_set_about(gtkApp, L10n.tr("menu.about"), AboutInformation.text(for: .ubuntu), L10n.tr("about.close"))
    }

    public func confirmUpdate(_ message: String) async -> Bool {
        guard let gtkApp else { return false }
        return await withCheckedContinuation { continuation in
            let box = LinuxUpdateConfirmation(continuation)
            oc_gtk_confirm_update(gtkApp, message, L10n.tr("update.install"), L10n.tr("btn.cancel"), { ctx, accepted in
                guard let ctx else { return }
                Unmanaged<LinuxUpdateConfirmation>.fromOpaque(ctx).takeRetainedValue().continuation.resume(returning: accepted != 0)
            }, Unmanaged.passRetained(box).toOpaque())
        }
    }

    public func setStatus(title: String, subtitle: String, isConnected: Bool, isBusy: Bool) {
        guard let gtkApp else { return }
        oc_gtk_set_status(gtkApp, title, subtitle, isConnected ? 1 : 0, isBusy ? 1 : 0)
    }

    public func setBanner(text: String, isError: Bool) {
        guard let gtkApp else { return }
        oc_gtk_set_banner(gtkApp, text, isError ? 1 : 0)
    }

    public func setConflictReport(text: String) {
        guard let gtkApp else { return }
        oc_gtk_set_conflict_report(gtkApp, text)
    }

    public func setLogText(_ text: String) {
        guard let gtkApp else { return }
        oc_gtk_set_log_text(gtkApp, text)
    }

    public func setProfiles(names: [String], selectedIndex: Int) {
        guard let gtkApp else { return }
        let cStrings = names.map { strdup($0) }
        defer { cStrings.forEach { ptr in if let ptr { free(ptr) } } }
        let constPtrs: [UnsafePointer<CChar>?] = cStrings.map { UnsafePointer($0) }
        constPtrs.withUnsafeBufferPointer { buf in
            oc_gtk_set_profiles(gtkApp, buf.baseAddress, Int32(buf.count), Int32(selectedIndex))
        }
    }

    public func setFormFields(profile: VPNProfile) {
        guard let gtkApp else { return }
        let protoIdx = VPNProfile.supportedProtocols.firstIndex(where: { $0.id == profile.protocolName }) ?? 0
        let modeIdx: Int32
        switch profile.routingMode {
        case .serverDefault: modeIdx = 0
        case .serverRoutesOnly: modeIdx = 1
        case .customRoutes: modeIdx = 2
        }
        oc_gtk_set_form_fields(
            gtkApp,
            profile.name,
            profile.server,
            profile.backupServer,
            profile.port.map(String.init) ?? "",
            Int32(protoIdx),
            profile.username,
            profile.authGroup,
            profile.certificatePath,
            profile.mtu,
            profile.rememberPasswords ? 1 : 0,
            profile.isBackupCredentialsConsentValid ? 1 : 0,
            modeIdx,
            profile.customIncludeRoutes.joined(separator: ", "),
            profile.customExcludeRoutes.joined(separator: ", "),
            profile.customDNSDomains.joined(separator: ", "),
            profile.allowExtraDNSServerRoutes ? 1 : 0
        )
    }

    public func setSystemToggles(autostart: Bool, autoconnect: Bool, autoreconnect: Bool, disconnectOnClose: Bool, language: AppLanguage) {
        guard let gtkApp else { return }
        let langIdx: Int32
        switch language {
        case .system: langIdx = 0
        case .russian: langIdx = 1
        case .english: langIdx = 2
        case .chineseSimplified: langIdx = 3
        case .turkish: langIdx = 4
        case .german: langIdx = 5
        }
        oc_gtk_set_system_toggles(
            gtkApp,
            autostart ? 1 : 0,
            autoconnect ? 1 : 0,
            autoreconnect ? 1 : 0,
            disconnectOnClose ? 1 : 0,
            langIdx
        )
    }

    public func readField(_ id: String) -> String {
        guard let gtkApp, let cStr = oc_gtk_get_entry_text(gtkApp, id) else { return "" }
        defer { oc_gtk_free_string(cStr) }
        return String(cString: cStr)
    }

    public func setSavedPasswordIndicators(vpn: Bool, certificate: Bool, unavailable: Bool) {
        guard let gtkApp else { return }
        let saved = L10n.tr("linux.password.saved")
        let empty = L10n.tr("linux.password.empty")
        let unknown = L10n.tr("linux.password.unavailable")
        oc_gtk_set_password_placeholders(gtkApp, unavailable ? unknown : (vpn ? saved : empty),
            unavailable ? unknown : (certificate ? saved : empty), L10n.tr("linux.password.otp"))
    }

    public func clearSecretEntries() {
        guard let gtkApp else { return }
        oc_gtk_clear_secret_entries(gtkApp)
    }

    public func closeWindowNow() {
        guard let gtkApp else { return }
        oc_gtk_close_window_now(gtkApp)
    }

    public func setMinimizeOnConnect(_ enabled: Bool) {
        guard let gtkApp else { return }
        oc_gtk_set_minimize_on_connect(gtkApp, enabled ? 1 : 0)
    }

    public func showRoutesDialog(title: String, body: String) {
        guard let gtkApp else { return }
        oc_gtk_show_routes_window(gtkApp, title, body, L10n.tr("about.close"))
    }

    public func hideWindow() {
        guard let gtkApp else { return }
        oc_gtk_hide_window(gtkApp)
    }

    public func showWindow() {
        guard let gtkApp else { return }
        oc_gtk_show_window(gtkApp)
    }

    public func promptCredentials(_ request: CredentialPromptRequest) async -> CredentialPromptResponse? {
        guard let gtkApp else { return nil }
        let titleKey: String
        let modeInt: Int32
        let submitKey: String
        let pwLabelKey: String
        switch request.mode {
        case .password:
            titleKey = "auth.prompt.title.password"
            modeInt = OC_GTK_CRED_MODE_PASSWORD
            submitKey = "auth.prompt.btn.submit"
            pwLabelKey = "auth.prompt.field.password"
        case .otp:
            titleKey = "auth.prompt.title.otp"
            modeInt = OC_GTK_CRED_MODE_OTP
            submitKey = "auth.prompt.btn.submit"
            pwLabelKey = "auth.prompt.field.password"
        case .passwordChange:
            titleKey = "auth.prompt.title.passwordChange"
            modeInt = OC_GTK_CRED_MODE_PASSWORD_CHANGE
            submitKey = "auth.prompt.btn.changePassword"
            pwLabelKey = "auth.prompt.field.currentPassword"
        }
        var infoLines: [String] = []
        let srvKey = request.isAdditionalServer ? "auth.prompt.subtitle.serverAdditional" : "auth.prompt.subtitle.server"
        infoLines.append(L10n.tr(srvKey, request.server))
        var userParts: [String] = []
        if !request.username.isEmpty { userParts.append(L10n.tr("auth.prompt.subtitle.user", request.username)) }
        if !request.authGroup.isEmpty { userParts.append(L10n.tr("auth.prompt.subtitle.group", request.authGroup)) }
        if !userParts.isEmpty { infoLines.append(userParts.joined(separator: " • ")) }
        let infoText = infoLines.joined(separator: "\n")

        let strs = [
            L10n.tr(titleKey),
            infoText,
            request.message ?? "",
            L10n.tr(pwLabelKey),
            L10n.tr("auth.prompt.field.newPassword"),
            L10n.tr("auth.prompt.field.confirmPassword"),
            L10n.tr("auth.prompt.field.otp"),
            L10n.tr("auth.prompt.checkbox.savePassword"),
            L10n.tr(submitKey),
            L10n.tr("btn.cancel"),
            L10n.tr("auth.prompt.error.mismatch"),
            L10n.tr("auth.prompt.error.emptyNewPassword")
        ]
        let cPtrs = strs.map { strdup($0) }
        defer { cPtrs.forEach { p in if let p { free(p) } } }
        func c(_ idx: Int) -> UnsafePointer<CChar>? { UnsafePointer(cPtrs[idx]) }

        var params = oc_gtk_credential_prompt_params()
        params.mode = modeInt
        params.is_error = request.isError ? 1 : 0
        params.allow_save_password = request.allowSavePassword ? 1 : 0
        params.default_save_password = request.defaultSavePassword ? 1 : 0
        params.title = c(0)
        params.info = c(1)
        params.message = c(2)
        params.lbl_password = c(3)
        params.lbl_new_password = c(4)
        params.lbl_confirm_password = c(5)
        params.lbl_otp = c(6)
        params.lbl_save = c(7)
        params.lbl_submit = c(8)
        params.lbl_cancel = c(9)
        params.lbl_mismatch = c(10)
        params.lbl_empty_new = c(11)

        return await withCheckedContinuation { cont in
            let box = LinuxCredCallbackBox(mode: request.mode, cont: cont)
            let raw = Unmanaged.passRetained(box).toOpaque()
            oc_gtk_prompt_credentials(gtkApp, &params, linuxCredDoneCallback, raw)
        }
    }

    public func closeCredentialPrompt() {
        guard let gtkApp else { return }
        oc_gtk_close_credential_prompt(gtkApp)
    }
}

/// Step 8 / LNX-01 / LNX-02 / LNX-04 / LNX-05 / LNX-10 / LNX-16 / LNX-17 / LNX-18:
/// GTK 4 desktop shell connecting the shared `VPNController`, `ProfileStore`, `L10n`,
/// `LinuxRouteTableInspector`, `LinuxDNSConfigInspector`, `LinuxNetworkMonitor`,
/// and `LinuxAutostartManager` with safe eventfd<->GLib MainActor integration.
@MainActor
public final class LinuxGTKApp {
    private let updateFlow = ReleaseUpdateFlow()
    public let store: ProfileStore
    public let vpn: VPNController
    public let autostart: LinuxAutostartManager
    public let localization: LocalizationStore
    public let networkMonitor: LinuxNetworkMonitor
    public let view: LinuxGTKViewProtocol

    public private(set) var draftProfile: VPNProfile
    public private(set) var loadedCredentialContext: String = ""
    public private(set) var passwordEditor = ProfilePasswordEditorState()
    public private(set) var disconnectOnClose: Bool = true
    public private(set) var isClosingInProgress: Bool = false
    public private(set) var lastBannerText: String = ""

    private var gtkApp: OpaquePointer?
    private var wasConnected: Bool = false
    private let appDefaults: UserDefaults
    private let closeTimeoutSeconds: TimeInterval
    private let bridgeBackend: LinuxMainLoopBridgeBackend

    public init(
        store: ProfileStore? = nil,
        vpn: VPNController? = nil,
        autostart: LinuxAutostartManager? = nil,
        localization: LocalizationStore? = nil,
        networkMonitor: LinuxNetworkMonitor? = nil,
        view: LinuxGTKViewProtocol? = nil,
        preferences: UserDefaults = .standard,
        closeTimeoutSeconds: TimeInterval = 8.0,
        bridgeBackend: LinuxMainLoopBridgeBackend = LiveLinuxMainLoopBridgeBackend()
    ) {
        let resolvedAutostart = autostart ?? LinuxAutostartManager()
        let resolvedNetMon = networkMonitor ?? LinuxNetworkMonitor(
            initialAvailability: true,
            debounceInterval: 0.25,
            startBackend: { onAvail, onEnv in
                let box = NetworkCallbackBox(onAvail: onAvail, onEnv: onEnv)
                let raw = Unmanaged.passRetained(box).toOpaque()
                let rc = oc_dbus_monitor_start({ ctx, kind, bval in
                    guard let ctx else { return }
                    let b = Unmanaged<NetworkCallbackBox>.fromOpaque(ctx).takeUnretainedValue()
                    switch kind {
                    case 1: b.onAvail(bval != 0)
                    case 2: b.onEnv(.interfaceOrRuleChanged)
                    case 3:
                        if bval == 0 {
                            b.onEnv(.resumedFromSleep)
                        }
                    case 4: b.onEnv(.resolvedRestarted)
                    case 5: b.onEnv(.interfaceOrRuleChanged)
                    default: break
                    }
                }, raw)
                if rc != 0 {
                    Unmanaged<NetworkCallbackBox>.fromOpaque(raw).release()
                    return nil
                }
                return {
                    oc_dbus_monitor_stop()
                    Unmanaged<NetworkCallbackBox>.fromOpaque(raw).release()
                }
            }
        )
        let resolvedStore = store ?? ProfileStore(
            persistence: XDGFileProfilePersistence(),
            secretStore: LinuxSecretServiceStore()
        )
        // LNX-01 / AUD-LNX-06: Wire real Linux route, DNS & policy-routing inspectors (no nil stubs!).
        let resolvedVerifier = SystemTunnelVerifier(
            routeInspector: LinuxRouteTableInspector(),
            dnsInspector: LinuxDNSConfigInspector(),
            policyInspector: LinuxPolicyRoutingInspector()
        )
        let resolvedVPN = vpn ?? VPNController(
            sessionClient: LinuxDBusSessionClient(),
            tunnelVerifier: resolvedVerifier,
            networkMonitor: resolvedNetMon,
            loginItemService: resolvedAutostart,
            pollIntervalSeconds: 2.0
        )
        let resolvedLoc = localization ?? LocalizationStore(
            loadLanguage: { preferences.string(forKey: "app.language.v1") },
            saveLanguage: {
                preferences.set($0, forKey: "app.language.v1")
                preferences.persistImmediately()
            }
        )
        self.store = resolvedStore
        self.vpn = resolvedVPN
        self.autostart = resolvedAutostart
        self.localization = resolvedLoc
        self.networkMonitor = resolvedNetMon
        self.view = view ?? LiveLinuxGTKView()
        self.appDefaults = preferences
        self.disconnectOnClose = preferences.object(forKey: "linux.disconnectOnClose.v1") == nil
            ? true : preferences.bool(forKey: "linux.disconnectOnClose.v1")
        self.closeTimeoutSeconds = closeTimeoutSeconds
        self.bridgeBackend = bridgeBackend
        self.draftProfile = resolvedStore.selectedProfile ?? VPNProfile.emptyDefault()
        self.loadedCredentialContext = self.draftProfile.credentialContextKey

        // AUD-LNX-07: Track async completion inside LinuxNetworkMonitor and re-verify the
        // ACTIVE session's applied policy/generation (never the UI draft profile).
        self.networkMonitor.setAsyncEnvironmentHandler { [weak self] _ in
            await self?.vpn.reverifyActiveSessionOnEnvironmentChange()
        }
        self.vpn.onStateDidChange = { [weak self] in
            self?.renderState()
        }
        self.vpn.logBuffer.onChange = { [weak self] _ in
            self?.renderState()
        }
        self.vpn.credentialPrompter = { [weak self] req in
            guard let self else { return nil }
            return await self.view.promptCredentials(req)
        }
        self.vpn.passwordSaver = { [weak self] profileID, newPassword in
            guard let self,
                  var target = self.store.profiles.first(where: { $0.id == profileID }) else {
                return .failure(.validationFailed("Profile not found"))
            }
            target.rememberPasswords = true
            switch self.store.save(profile: target, vpnPasswordUpdate: .replace(newPassword), certPasswordUpdate: .keepExisting) {
            case .success:
                if self.draftProfile.id == profileID {
                    self.draftProfile.rememberPasswords = true
                }
                return .success(())
            case .failure(let err):
                return .failure(.unknown(err.displayMessage))
            }
        }
        self.vpn.onCancelActivePrompt = { [weak self] in
            self?.view.closeCredentialPrompt()
        }
    }

    /// Creates the exact production dependency bundle used by `LinuxGTKApp` for `T60` verification.
    public static func makeDefaultTunnelVerifier() -> SystemTunnelVerifier {
        SystemTunnelVerifier(
            routeInspector: LinuxRouteTableInspector(),
            dnsInspector: LinuxDNSConfigInspector(),
            policyInspector: LinuxPolicyRoutingInspector()
        )
    }

    public func run() -> Int32 {
        // LNX-02 / AUD-LNX-14: Verify libdispatch<->GLib bridge startup BEFORE opening GTK window.
        guard bridgeBackend.start() else {
            let msg = L10n.tr("linux.error.bridgeInitFailed")
            (msg + "\n").withCString { ptr in
                _ = Glibc.write(STDERR_FILENO, ptr, strlen(ptr))
            }
            setBanner(msg, isError: true)
            return 2
        }
        defer { bridgeBackend.stop() }

        var cbs = oc_gtk_callbacks()
        cbs.ctx = Unmanaged.passUnretained(self).toOpaque()
        cbs.on_check_updates = { raw in LinuxGTKApp.onGLibMain(raw) { app in Task { await app.checkForUpdates(manual: true) } } }
        cbs.on_ready = { raw in LinuxGTKApp.onGLibMain(raw) { $0.handleReady() } }
        cbs.on_connect = { raw in LinuxGTKApp.onGLibMain(raw) { $0.handleConnect() } }
        cbs.on_connect_onetime = { raw in LinuxGTKApp.onGLibMain(raw) { $0.handleOneTimeConnect() } }
        cbs.on_disconnect = { raw in LinuxGTKApp.onGLibMain(raw) { $0.vpn.disconnect() } }
        cbs.on_cancel = { raw in LinuxGTKApp.onGLibMain(raw) { $0.vpn.cancel() } }
        cbs.on_save = { raw in LinuxGTKApp.onGLibMain(raw) { _ = $0.saveDraft() } }
        cbs.on_add_profile = { raw in LinuxGTKApp.onGLibMain(raw) { $0.handleAddProfile() } }
        cbs.on_delete_profile = { raw in LinuxGTKApp.onGLibMain(raw) { $0.handleDeleteProfile() } }
        cbs.on_check_conflicts = { raw in LinuxGTKApp.onGLibMain(raw) { $0.handleCheckConflicts() } }
        cbs.on_view_routes = { raw in LinuxGTKApp.onGLibMain(raw) { $0.handleViewRoutes() } }
        cbs.on_context_edited = { raw in LinuxGTKApp.onGLibMain(raw) { $0.handleCredentialContextEdited() } }
        cbs.on_close_request = { raw in
            guard let raw else { return 0 }
            let app = Unmanaged<LinuxGTKApp>.fromOpaque(raw).takeUnretainedValue()
            return MainActor.assumeIsolated { app.handleCloseRequest() ? 1 : 0 }
        }
        cbs.on_quit_request = { raw in LinuxGTKApp.onGLibMain(raw) { app in
            if !app.handleCloseRequest(forceQuit: true) { app.view.closeWindowNow() }
        } }
        cbs.on_profile_selected = { raw, idx in LinuxGTKApp.onGLibMain(raw) { $0.handleSelectProfile(index: Int(idx)) } }
        cbs.on_routing_mode_changed = { raw, idx in LinuxGTKApp.onGLibMain(raw) { $0.handleRoutingModeChanged(index: Int(idx)) } }
        cbs.on_protocol_changed = { raw, idx in LinuxGTKApp.onGLibMain(raw) { $0.handleProtocolChanged(index: Int(idx)) } }
        cbs.on_language_changed = { raw, idx in LinuxGTKApp.onGLibMain(raw) { $0.handleLanguageChanged(index: Int(idx)) } }
        cbs.on_autostart_toggled = { raw, val in LinuxGTKApp.onGLibMain(raw) { $0.vpn.setLoginItemEnabled(val != 0) } }
        cbs.on_autoconnect_toggled = { raw, val in LinuxGTKApp.onGLibMain(raw) { $0.vpn.autoConnectOnLaunch = (val != 0) } }
        cbs.on_autoreconnect_toggled = { raw, val in LinuxGTKApp.onGLibMain(raw) { $0.vpn.autoReconnect = (val != 0) } }
        cbs.on_disconnect_on_close_toggled = { raw, val in LinuxGTKApp.onGLibMain(raw) { $0.handleDisconnectOnCloseChanged(val != 0) } }
        cbs.on_minimize_on_connect_toggled = { raw, val in LinuxGTKApp.onGLibMain(raw) { $0.handleMinimizeOnConnectChanged(val != 0) } }
        cbs.on_remember_passwords_toggled = { raw, val in LinuxGTKApp.onGLibMain(raw) { $0.draftProfile.rememberPasswords = (val != 0) } }
        cbs.on_backup_consent_toggled = { raw, val in LinuxGTKApp.onGLibMain(raw) {
            if val != 0 { $0.draftProfile.confirmBackupCredentialsForCurrentContext() }
            else { $0.draftProfile.backupCredentialsConfirmed = false; $0.draftProfile.backupConsentContext = nil }
        }}
        cbs.on_allow_extra_dns_toggled = { raw, val in LinuxGTKApp.onGLibMain(raw) { $0.draftProfile.allowExtraDNSServerRoutes = (val != 0) } }
        cbs.on_export_to_path = { raw, pathPtr in
            guard let raw, let pathPtr else { return }
            let path = String(cString: pathPtr)
            LinuxGTKApp.onGLibMain(raw) { $0.handleExport(toPath: path) }
        }
        cbs.on_import_from_path = { raw, pathPtr in
            guard let raw, let pathPtr else { return }
            let path = String(cString: pathPtr)
            LinuxGTKApp.onGLibMain(raw) { $0.handleImport(fromPath: path) }
        }

        gtkApp = oc_gtk_app_create("com.fedoseenkoff.TunvireoVPN", L10n.tr("app.name"), &cbs)
        guard let gtkApp else { return 1 }
        if let live = view as? LiveLinuxGTKView {
            live.gtkApp = gtkApp
        }
        defer {
            if let live = view as? LiveLinuxGTKView {
                live.gtkApp = nil
            }
            oc_gtk_app_destroy(gtkApp)
            self.gtkApp = nil
        }
        return oc_gtk_app_run(gtkApp, CommandLine.argc, CommandLine.unsafeArgv)
    }

    private static func onGLibMain(_ raw: UnsafeMutableRawPointer?, _ body: @escaping @MainActor (LinuxGTKApp) -> Void) {
        guard let raw else { return }
        let app = Unmanaged<LinuxGTKApp>.fromOpaque(raw).takeUnretainedValue()
        // Runs synchronously on GLib main thread (which IS MainActor via LinuxMainLoopBridge).
        MainActor.assumeIsolated {
            body(app)
        }
    }

    // MARK: - Actions (directly callable from integration tests T62, T65–T68, T77, T80, T81)

    public func handleReady() {
        view.applyLabels()
        loadProfilesUI()
        renderState()
        vpn.performAutoConnectIfNeeded(store: store)
        if view is LiveLinuxGTKView {
            Task { await checkForUpdates(manual: false) }
        }
    }

    private func readyForUpdate() async -> Bool {
        guard store.selectedProfile == draftProfile,
              case .success = syncDraftFromEntries(),
              store.selectedProfile == draftProfile,
              view.readField("vpn_password").isEmpty,
              view.readField("cert_password").isEmpty,
              view.readField("otp").isEmpty else { return false }
        return await vpn.isReadyForUpdate()
    }

    private func checkForUpdates(manual: Bool) async {
        await updateFlow.check(manual: manual, ready: { await self.readyForUpdate() },
            confirm: { await self.view.confirmUpdate($0) },
            install: { file, _ in
                guard self.vpn.beginUpdateInstallation() else { throw ReleaseUpdateError.installationFailed }
                defer { self.vpn.endUpdateInstallation() }
                let success = try await Task.detached {
                    let installer = Process()
                    installer.executableURL = URL(fileURLWithPath: "/usr/bin/pkexec")
                    installer.arguments = ["/usr/bin/apt-get", "-y", "install", file.path]
                    try installer.run()
                    installer.waitUntilExit()
                    return installer.terminationStatus == 0
                }.value
                guard success else { throw ReleaseUpdateError.installationFailed }
                try? FileManager.default.removeItem(at: file.deletingLastPathComponent())
                self.view.closeWindowNow()
            }, report: { self.setBanner($0, isError: $1) })
    }

    /// LNX-04: Resets transient secrets, OTP, loaded-context markers, and backup consent immediately
    /// whenever server, backup server, port, or username changes.
    public func handleCredentialContextEdited() {
        let server = view.readField("server")
        let backup = view.readField("backup")
        let portRaw = view.readField("port")
        let username = view.readField("username")
        var temp = draftProfile
        temp.server = server
        temp.backupServer = backup
        if case .success(let parsedPort) = ConnectionValidator.parsePortInput(portRaw) {
            temp.port = parsedPort
        } else {
            temp.port = nil
        }
        temp.username = username
        let nextContext = temp.credentialContextKey
        if !loadedCredentialContext.isEmpty && nextContext != loadedCredentialContext {
            clearTransientSecretsAndContext()
            draftProfile.backupCredentialsConfirmed = false
            draftProfile.backupConsentContext = nil
            loadedCredentialContext = nextContext
            setBanner(L10n.tr("banner.contextChanged"), isError: true)
        }
    }

    private func clearTransientSecretsAndContext() {
        view.clearSecretEntries()
        passwordEditor.resetForCredentialContextChange()
        view.setSavedPasswordIndicators(vpn: false, certificate: false, unavailable: false)
    }

    /// LNX-05: Strict entry sync that NEVER silently keeps an old port when invalid input is entered.
    public func syncDraftFromEntries() -> Result<Void, VPNError> {
        let portText = view.readField("port")
        let parsedPort: Int?
        switch ConnectionValidator.parsePortInput(portText) {
        case .success(let p):
            parsedPort = p
        case .failure(let err):
            return .failure(err)
        }
        draftProfile.name = view.readField("name")
        draftProfile.server = view.readField("server")
        draftProfile.backupServer = view.readField("backup")
        draftProfile.port = parsedPort
        draftProfile.username = view.readField("username")
        draftProfile.authGroup = view.readField("authgroup")
        draftProfile.certificatePath = view.readField("cert_path")
        if draftProfile.clientCertificateSource == .systemStoreAuto &&
            draftProfile.certificatePath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return .failure(.validationFailed(L10n.tr("cert.system.platformUnavailable")))
        }
        draftProfile.clientCertificateSource = draftProfile.certificatePath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? ClientCertificateSource.none
            : .file
        draftProfile.mtu = view.readField("mtu")
        draftProfile.customIncludeRoutes = SessionPolicyCalculator.parseCommaOrLineList(view.readField("custom_includes"))
        draftProfile.customExcludeRoutes = SessionPolicyCalculator.parseCommaOrLineList(view.readField("custom_excludes"))
        draftProfile.customDNSDomains = SessionPolicyCalculator.parseCommaOrLineList(view.readField("custom_domains"))
        return .success(())
    }

    @discardableResult
    public func saveDraft() -> Bool {
        if case .failure(let err) = syncDraftFromEntries() {
            setBanner(err.displayMessage, isError: true)
            return false
        }
        let vpnPass = view.readField("vpn_password")
        let certPass = view.readField("cert_password")
        let vpnUpd: SecretUpdate = vpnPass.isEmpty ? .keepExisting : .replace(vpnPass)
        let certUpd: SecretUpdate = certPass.isEmpty ? .keepExisting : .replace(certPass)
        switch store.save(profile: draftProfile, vpnPasswordUpdate: vpnUpd, certPasswordUpdate: certUpd) {
        case .success:
            if let saved = store.profiles.first(where: { $0.id == draftProfile.id }) {
                draftProfile = saved
            }
            loadedCredentialContext = draftProfile.credentialContextKey
            view.clearSecretEntries()
            if case .success(let flags) = store.hasStoredPasswords(for: draftProfile.id) {
                passwordEditor.completeSave(hasSavedVPN: flags.vpn, hasSavedCert: flags.cert)
            } else {
                passwordEditor.completeSave(hasSavedVPN: false, hasSavedCert: false)
            }
            setBanner(L10n.tr("banner.saved"), isError: false)
            loadProfilesUI()
            return true
        case .failure(let err):
            setBanner(err.displayMessage, isError: true)
            return false
        }
    }

    /// LNX-05: Never ignores save failure, never reuses stale secrets on mismatch/context change.
    public func handleConnect() {
        let typedVPN = view.readField("vpn_password")
        let typedCert = view.readField("cert_password")
        let otp = view.readField("otp")

        guard case .success = syncDraftFromEntries() else {
            if case .failure(let err) = syncDraftFromEntries() {
                setBanner(err.displayMessage, isError: true)
            }
            return
        }
        guard saveDraft() else {
            // Mandatory stop before loading passwords or calling StartSession!
            return
        }
        guard let saved = store.profiles.first(where: { $0.id == draftProfile.id }),
              saved.credentialContextKey == draftProfile.credentialContextKey else {
            setBanner(L10n.tr("linux.banner.contextMismatch"), isError: true)
            return
        }

        var sendVPN = typedVPN
        var sendCert = typedCert
        var secretStoreError: String? = nil
        if saved.rememberPasswords {
            switch store.loadPasswords(for: saved.id) {
            case .success(let pair):
                sendVPN = pair.vpn
                sendCert = pair.cert
            case .failure(let err):
                secretStoreError = err.displayMessage
                setBanner(err.displayMessage, isError: true)
            }
        }
        view.clearSecretEntries()
        passwordEditor.clearTransientSecrets()
        vpn.connect(
            profile: saved,
            vpnPassword: sendVPN,
            certPassword: sendCert,
            otp: otp,
            allowPromptIfMissing: true,
            secretStoreError: secretStoreError
        )
    }

    /// LNX-05: Explicit one-time connect — NEVER reads stored secrets and NEVER saves draft or passwords.
    public func handleOneTimeConnect() {
        if case .failure(let err) = syncDraftFromEntries() {
            setBanner(err.displayMessage, isError: true)
            return
        }
        let typedVPN = view.readField("vpn_password")
        let typedCert = view.readField("cert_password")
        let otp = view.readField("otp")
        var oneTimeProfile = draftProfile
        oneTimeProfile.rememberPasswords = false
        oneTimeProfile.savedCredentialContext = nil
        oneTimeProfile.secretVersion = nil
        view.clearSecretEntries()
        passwordEditor.clearTransientSecrets()
        setBanner(L10n.tr("linux.banner.oneTimeMode"), isError: false)
        vpn.connect(
            profile: oneTimeProfile,
            vpnPassword: typedVPN,
            certPassword: typedCert,
            otp: otp,
            allowPromptIfMissing: true,
            allowSavePassword: false
        )
    }

    public func handleAddProfile() {
        clearTransientSecretsAndContext()
        draftProfile = store.addProfile()
        loadedCredentialContext = draftProfile.credentialContextKey
        loadProfilesUI()
    }

    public func handleDeleteProfile() {
        clearTransientSecretsAndContext()
        if case .failure(let err) = store.deleteSelectedProfile() {
            setBanner(err.displayMessage, isError: true)
        }
        draftProfile = store.selectedProfile ?? VPNProfile.emptyDefault()
        loadedCredentialContext = draftProfile.credentialContextKey
        loadProfilesUI()
    }

    public func handleSelectProfile(index: Int) {
        guard index >= 0 && index < store.profiles.count else { return }
        // LNX-04: Clear secrets, OTP, and loaded context BEFORE showing the selected profile.
        clearTransientSecretsAndContext()
        let selected = store.profiles[index]
        store.selectedProfileID = selected.id
        draftProfile = selected
        loadedCredentialContext = selected.credentialContextKey
        loadProfilesUI()
    }

    public func handleRoutingModeChanged(index: Int) {
        let modes: [RoutingMode] = [.serverDefault, .serverRoutesOnly, .customRoutes]
        if index >= 0 && index < modes.count {
            draftProfile.routingMode = modes[index]
        }
    }

    public func handleProtocolChanged(index: Int) {
        if index >= 0 && index < VPNProfile.supportedProtocols.count {
            draftProfile.protocolName = VPNProfile.supportedProtocols[index].id
        }
    }

    /// LNX-17: Re-translates every form control without resetting the non-secret draft fields.
    public func handleLanguageChanged(index: Int) {
        let langs: [AppLanguage] = [.system, .russian, .english, .chineseSimplified, .turkish, .german]
        if index >= 0 && index < langs.count {
            if case .success = syncDraftFromEntries() {}
            localization.language = langs[index]
            view.applyLabels()
            loadProfilesUI()
            renderState()
        }
    }

    public func handleCheckConflicts() {
        if case .failure(let err) = syncDraftFromEntries() {
            setBanner(err.displayMessage, isError: true)
            return
        }
        let snapshotProfile = draftProfile
        Task { @MainActor [weak self] in
            guard let self else { return }
            let report = await self.vpn.runConflictPrecheck(for: snapshotProfile)
            self.view.setConflictReport(text: report.summary)
            self.renderState()
        }
    }

    public func handleViewRoutes() {
        if !vpn.state.isConnected {
            _ = syncDraftFromEntries()
        }
        let report = VPNRoutesReportFormatter.format(
            state: vpn.state,
            appliedPolicy: vpn.appliedPolicy,
            lastServerOffer: vpn.lastServerOffer,
            draftProfile: draftProfile,
            activeServerAddress: vpn.activeServerAddress
        )
        view.showRoutesDialog(title: report.title, body: report.body)
    }

    public func handleMinimizeOnConnectChanged(_ value: Bool) {
        vpn.minimizeToTrayOnConnect = value
        view.setMinimizeOnConnect(value)
    }

    /// LNX-18: Exports secret-free profile JSON with explicit sensitivity warning.
    public func handleExport(toPath path: String) {
        switch ProfilePortability.exportProfiles(store.profiles) {
        case .failure(let err):
            setBanner(err.displayMessage, isError: true)
        case .success(let exported):
            do {
                try exported.data.write(to: URL(fileURLWithPath: path), options: .atomic)
                setBanner(L10n.tr("linux.banner.exportSuccess", exported.warning), isError: false)
            } catch {
                setBanner(error.localizedDescription, isError: true)
            }
        }
    }

    /// LNX-18: Imports validated profiles with fresh UUIDs and zero secrets/consents.
    public func handleImport(fromPath path: String) {
        clearTransientSecretsAndContext()
        let data: Data
        do {
            data = try Data(contentsOf: URL(fileURLWithPath: path))
        } catch {
            setBanner(error.localizedDescription, isError: true)
            return
        }
        switch ProfilePortability.importProfiles(from: data) {
        case .failure(let err):
            setBanner(err.displayMessage, isError: true)
        case .success(let result):
            switch store.importProfiles(result.importedProfiles) {
            case .failure(let storeErr):
                setBanner(storeErr.displayMessage, isError: true)
            case .success(let added):
                draftProfile = added[0]
                loadedCredentialContext = draftProfile.credentialContextKey
                loadProfilesUI()
                setBanner(L10n.tr("linux.banner.importSuccess", added.count, result.warnings.joined(separator: " ")), isError: false)
            }
        }
    }

    /// LNX-16 / AUD-LNX-12: Distinguishes close-without-disconnect from disconnect-then-close.
    /// Keeps the window open with a visible warning on disconnect failure, timeout, or uncertainty.
    /// Returns `true` to defer closing while disconnect completes (or is already in progress).
    public func handleDisconnectOnCloseChanged(_ value: Bool) {
        disconnectOnClose = value
        appDefaults.set(value, forKey: "linux.disconnectOnClose.v1")
        appDefaults.persistImmediately()
    }

    public func handleCloseRequest(forceQuit: Bool = false) -> Bool {
        if isClosingInProgress {
            return true
        }
        if !forceQuit && !disconnectOnClose {
            view.hideWindow()
            return true
        }
        guard vpn.state.isActiveOrPending else {
            return false
        }
        isClosingInProgress = true
        setBanner(L10n.tr("status.disconnecting.sub"), isError: false)

        let finished = CloseCompletionFlag()
        let timeoutTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(max(0.2, self?.closeTimeoutSeconds ?? 8.0) * 1_000_000_000))
            guard let self, finished.tryFinish() else { return }
            self.isClosingInProgress = false
            self.view.showWindow()
            self.setBanner(L10n.tr("linux.close.timeout", L10n.tr("status.uncertain")), isError: true)
        }

        vpn.disconnectForTermination { [weak self] result in
            Task { @MainActor [weak self] in
                timeoutTask.cancel()
                guard let self, finished.tryFinish() else { return }
                self.isClosingInProgress = false
                let succeeded: Bool
                if case .success = result {
                    succeeded = true
                } else {
                    succeeded = false
                }
                let cleanDisconnect = succeeded && !self.vpn.state.isConnected && !self.vpn.state.isUncertain
                if cleanDisconnect {
                    self.view.closeWindowNow()
                } else {
                    self.view.showWindow()
                    let errDetail: String
                    if case .failure(let err) = result {
                        errDetail = " (\(err.displayMessage))"
                    } else if let w = self.vpn.helperCleanupWarning {
                        errDetail = " (\(w))"
                    } else {
                        errDetail = ""
                    }
                    self.setBanner(L10n.tr("linux.close.failed", L10n.tr("status.uncertain"), errDetail), isError: true)
                }
            }
        }
        return true
    }

    private func setBanner(_ text: String, isError: Bool) {
        lastBannerText = text
        view.setBanner(text: text, isError: isError)
    }

    private func loadProfilesUI() {
        let names = store.profiles.map(\.name)
        let selectedIdx = store.profiles.firstIndex(where: { $0.id == draftProfile.id }) ?? 0
        view.setProfiles(names: names, selectedIndex: selectedIdx)
        view.setFormFields(profile: draftProfile)
        if draftProfile.rememberPasswords,
           store.profiles.first(where: { $0.id == draftProfile.id })?.credentialContextKey == draftProfile.credentialContextKey {
            switch store.hasStoredPasswords(for: draftProfile.id) {
            case .success(let flags):
                view.setSavedPasswordIndicators(vpn: flags.vpn, certificate: flags.cert, unavailable: false)
            case .failure:
                view.setSavedPasswordIndicators(vpn: false, certificate: false, unavailable: true)
            }
        } else {
            view.setSavedPasswordIndicators(vpn: false, certificate: false, unavailable: false)
        }
        view.setSystemToggles(
            autostart: autostart.mainAppStatus() == .enabled,
            autoconnect: vpn.autoConnectOnLaunch,
            autoreconnect: vpn.autoReconnect,
            disconnectOnClose: disconnectOnClose,
            language: localization.language
        )
        view.setMinimizeOnConnect(vpn.minimizeToTrayOnConnect)
    }

    private func renderState() {
        let title: String
        let subtitle: String
        switch vpn.state {
        case .disconnected:
            title = L10n.tr("status.disconnected")
            subtitle = vpn.cleanupStatus.isUnconfirmed
                ? L10n.tr("status.cleanupUnconfirmed")
                : (vpn.helperCleanupWarning != nil ? L10n.tr("status.disconnectedCleanupWarning") : L10n.tr("status.ready"))
        case .connecting:
            title = L10n.tr("status.connecting")
            subtitle = vpn.activeServerAddress ?? draftProfile.server
        case .connected(let s):
            title = L10n.tr("status.connected")
            subtitle = "\(s.interfaceName) (\(s.ipAddress))"
        case .waitingForNetwork:
            title = L10n.tr("status.waitingForNetwork")
            subtitle = L10n.tr("status.waitingForNetwork.sub")
        case .waitingForRetry(let attempt, _):
            title = L10n.tr("status.waitingForRetry", attempt)
            subtitle = ""
        case .disconnecting:
            title = L10n.tr("status.disconnecting")
            subtitle = L10n.tr("status.disconnecting.sub")
        case .uncertain(_, let reason):
            title = L10n.tr("status.uncertain")
            subtitle = reason
        case .error(let err):
            title = L10n.tr("status.error")
            subtitle = err.displayMessage
        }
        let isConnectedNow = vpn.state.isConnected
        view.setStatus(title: title, subtitle: subtitle, isConnected: isConnectedNow, isBusy: vpn.state.isBusy)
        view.setLogText(vpn.logBuffer.text)
        if !wasConnected && isConnectedNow && vpn.minimizeToTrayOnConnect {
            view.hideWindow()
        }
        wasConnected = isConnectedNow
    }
}

private final class LinuxCredCallbackBox: @unchecked Sendable {
    let mode: CredentialPromptMode
    let cont: CheckedContinuation<CredentialPromptResponse?, Never>
    init(mode: CredentialPromptMode, cont: CheckedContinuation<CredentialPromptResponse?, Never>) {
        self.mode = mode
        self.cont = cont
    }
}

private final class LinuxUpdateConfirmation {
    let continuation: CheckedContinuation<Bool, Never>
    init(_ continuation: CheckedContinuation<Bool, Never>) { self.continuation = continuation }
}

private func linuxCredDoneCallback(_ rawCtx: UnsafeMutableRawPointer?, _ resPtr: UnsafePointer<oc_gtk_credential_prompt_result>?) {
    guard let rawCtx else { return }
    let b = Unmanaged<LinuxCredCallbackBox>.fromOpaque(rawCtx).takeRetainedValue()
    guard let resPtr, resPtr.pointee.submitted == 1 else {
        b.cont.resume(returning: .cancelledResponse())
        return
    }
    var copy = resPtr.pointee
    func readTuple<T>(_ t: inout T) -> String {
        withUnsafeBytes(of: &t) { buf in
            guard let base = buf.baseAddress?.assumingMemoryBound(to: CChar.self) else { return "" }
            return String(cString: base)
        }
    }
    let pw = readTuple(&copy.password)
    let newPw = readTuple(&copy.new_password)
    let confPw = readTuple(&copy.confirm_password)
    let otp = readTuple(&copy.otp)
    withUnsafeMutableBytes(of: &copy) { buf in
        if let base = buf.baseAddress { explicit_bzero(base, buf.count) }
    }
    b.cont.resume(returning: CredentialPromptResponse(
        vpnPassword: b.mode == .otp ? nil : pw,
        newPassword: b.mode == .passwordChange ? newPw : nil,
        confirmNewPassword: b.mode == .passwordChange ? confPw : nil,
        otp: b.mode == .otp ? otp : nil,
        savePassword: copy.save_password != 0,
        cancelled: false
    ))
}

private final class NetworkCallbackBox: @unchecked Sendable {
    let onAvail: @Sendable (Bool) -> Void
    let onEnv: @Sendable (LinuxNetworkMonitor.EnvironmentEvent) -> Void
    init(
        onAvail: @escaping @Sendable (Bool) -> Void,
        onEnv: @escaping @Sendable (LinuxNetworkMonitor.EnvironmentEvent) -> Void
    ) {
        self.onAvail = onAvail
        self.onEnv = onEnv
    }
}

private final class CloseCompletionFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func tryFinish() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}
#endif
