import Foundation
import TunvireoVPNCore
import TunvireoVPNWindowsPlatform
import CWindowsPlatform
import CWindowsUI

@_silgen_name("_dispatch_get_main_queue_handle_4CF")
private func oc_win_dispatch_get_main_queue_handle_4CF() -> UnsafeMutableRawPointer?

@_silgen_name("_dispatch_main_queue_callback_4CF")
private func oc_win_dispatch_main_queue_callback_4CF(_ msg: UnsafeMutableRawPointer?)

private func oc_win_drain_swift_main_loop() {
    oc_win_dispatch_main_queue_callback_4CF(nil)
    _ = RunLoop.main.run(mode: .default, before: Date.distantPast)
}

public enum WindowsMainLoopBridge {
    public static func attach(to uiApp: OpaquePointer) {
        let handle = oc_win_dispatch_get_main_queue_handle_4CF()
        oc_win_ui_set_main_loop_bridge(uiApp, handle, oc_win_drain_swift_main_loop)
    }
}

public enum WindowsUIStateKind: Int32, Equatable, Sendable {
    case disconnected = 0
    case connecting = 1
    case connected = 2
    case reconnecting = 3
    case noNetwork = 4
    case disconnecting = 5
    case error = 6
    case uncertain = 7
}

public enum WindowsUISection: Int32, Equatable, Sendable {
    case certificate = 1
    case network = 2
    case logs = 3
}

public enum WindowsUIBannerSeverity: Int32, Equatable, Sendable {
    case info = 0
    case success = 1
    case warning = 2
    case error = 3
}

public enum WindowsUIConfirmResult: Int32, Equatable, Sendable {
    case yes = 6
    case no = 7
    case cancel = 2
}

@MainActor
public protocol WindowsAppViewProtocol: AnyObject {
    func applyLabels()
    func setConnectionState(
        kind: WindowsUIStateKind,
        title: String,
        subtitle: String,
        primaryButtonTitle: String,
        primaryEnabled: Bool
    )
    func setBanner(
        text: String,
        severity: WindowsUIBannerSeverity,
        action1Title: String?,
        action2Title: String?
    )
    func setNetworkResult(text: String, isError: Bool)
    func setLogs(_ text: String)
    func setPasswordPlaceholder(_ text: String)
    func setProfiles(names: [String], selectedIndex: Int)
    func setProtocols(labels: [String], selectedIndex: Int)
    func setRoutingModes(labels: [String], selectedIndex: Int)
    func setCertificateSources(labels: [String], selectedIndex: Int)
    func setFormFields(profile: VPNProfile)
    func setCheckbox(id: String, checked: Bool)
    func setLanguageSelection(index: Int)
    func readField(_ id: String) -> String
    func clearSecrets()
    func expandSection(_ section: WindowsUISection, focusField: String?)
    func confirm(title: String, body: String, includeCancel: Bool) -> WindowsUIConfirmResult
    func copyToClipboard(_ text: String) -> Bool
    func showRoutesDialog(title: String, body: String)
    func pickSystemCertificateCandidate(candidates: [SystemCertificateCandidate]) -> Int?
    func promptCredentials(_ request: CredentialPromptRequest) -> CredentialPromptResponse?
    func closeCredentialPrompt()
    func showWindow()
    func hideWindow()
    func closeNow()
    func pickCertificatePath() -> String?
    func pickExportPath() -> String?
    func pickImportPath() -> String?
    func pickSaveLogPath() -> String?
}

public extension WindowsAppViewProtocol {
    func setStatus(title: String, subtitle: String, isConnected: Bool, isBusy: Bool) {
        let kind: WindowsUIStateKind = isConnected ? .connected : (isBusy ? .connecting : .disconnected)
        let btn = isConnected ? L10n.tr("btn.disconnect") : (isBusy ? L10n.tr("btn.cancel") : L10n.tr("btn.connect"))
        setConnectionState(kind: kind, title: title, subtitle: subtitle, primaryButtonTitle: btn, primaryEnabled: true)
    }

    func setBanner(text: String, isError: Bool) {
        setBanner(text: text, severity: isError ? .error : .info, action1Title: nil, action2Title: nil)
    }

    func setCertificateSources(labels: [String], selectedIndex: Int) {}
    func showRoutesDialog(title: String, body: String) {}
    func pickSystemCertificateCandidate(candidates: [SystemCertificateCandidate]) -> Int? { nil }
    func promptCredentials(_ request: CredentialPromptRequest) -> CredentialPromptResponse? { nil }
    func closeCredentialPrompt() {}
}

private func withOptionalCString<R>(_ value: String?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
    guard let value else { return body(nil) }
    return value.withCString { body($0) }
}

@MainActor
public final class LiveWindowsAppView: WindowsAppViewProtocol {
    public var uiApp: OpaquePointer?

    public init() {}

    public func applyLabels() {
        guard let uiApp else { return }
        let entries: [(String, WritableKeyPath<oc_win_ui_labels, UnsafePointer<CChar>?>)] = [
            (L10n.tr("app.name"), \.window_title),
            (L10n.tr("btn.connect"), \.connect_btn),
            (L10n.tr("btn.disconnect"), \.disconnect_btn),
            (L10n.tr("btn.cancel"), \.cancel_btn),
            (L10n.tr("win.btn.save"), \.save_btn),
            (L10n.tr("win.btn.create"), \.create_btn),
            (L10n.tr("win.btn.more"), \.more_btn),
            (L10n.tr("btn.export"), \.export_btn),
            (L10n.tr("btn.import"), \.import_btn),
            (L10n.tr("win.btn.deleteProfile"), \.delete_btn),
            (L10n.tr("btn.checkConflicts"), \.check_conflicts_btn),
            (L10n.tr("win.btn.diagnostics"), \.diagnostics_btn),
            (L10n.tr("btn.copy"), \.copy_btn),
            (L10n.tr("win.btn.saveLog"), \.save_log_btn),
            (L10n.tr("btn.clear"), \.clear_btn),

            (L10n.tr("win.profile.label"), \.profile_label),
            (L10n.tr("win.field.name"), \.lbl_name),
            (L10n.tr("win.field.server"), \.lbl_server),
            (L10n.tr("win.field.port"), \.lbl_port),
            (L10n.tr("win.field.username"), \.lbl_username),
            (L10n.tr("win.field.authgroup"), \.lbl_authgroup),
            (L10n.tr("win.field.password"), \.lbl_password),
            (L10n.tr("win.field.otp"), \.lbl_otp),
            (L10n.tr("win.field.certPath"), \.lbl_cert_path),
            (L10n.tr("win.field.certPassword"), \.lbl_cert_password),
            (L10n.tr("cert.source.label"), \.lbl_cert_source),
            (L10n.tr("cert.source.systemStoreHint"), \.lbl_cert_system_hint),
            (L10n.tr("win.field.backup"), \.lbl_backup),
            (L10n.tr("win.field.mtu"), \.lbl_mtu),
            (L10n.tr("win.field.includes"), \.lbl_includes),
            (L10n.tr("win.field.excludes"), \.lbl_excludes),
            (L10n.tr("win.field.domains"), \.lbl_domains),
            (L10n.tr("settings.protocol"), \.lbl_protocol),
            (L10n.tr("routing.mode.label"), \.lbl_routing_mode),
            (L10n.tr("routing.coex.note"), \.lbl_coex_note),

            (L10n.tr("win.placeholder.name"), \.ph_name),
            (L10n.tr("win.placeholder.server"), \.ph_server),
            (L10n.tr("win.placeholder.port"), \.ph_port),
            (L10n.tr("win.placeholder.username"), \.ph_username),
            (L10n.tr("win.placeholder.authgroup"), \.ph_authgroup),
            (L10n.tr("win.placeholder.password"), \.ph_password),
            (L10n.tr("win.placeholder.otp"), \.ph_otp),
            (L10n.tr("win.placeholder.certPath"), \.ph_cert_path),
            (L10n.tr("win.placeholder.certPassword"), \.ph_cert_password),
            (L10n.tr("win.placeholder.backup"), \.ph_backup),
            (L10n.tr("win.placeholder.mtu"), \.ph_mtu),
            (L10n.tr("win.placeholder.includes"), \.ph_includes),
            (L10n.tr("win.placeholder.excludes"), \.ph_excludes),
            (L10n.tr("win.placeholder.domains"), \.ph_domains),

            (L10n.tr("win.section.certificate"), \.sec_certificate),
            (L10n.tr("win.section.network"), \.sec_network),
            (L10n.tr("win.section.logs"), \.sec_logs),

            (L10n.tr("win.toggle.remember"), \.chk_remember),
            (L10n.tr("routing.custom.allowExtraDNS"), \.chk_allow_extra_dns),
            (L10n.tr("settings.backupCredentialsConfirmed"), \.chk_backup_consent),
            (L10n.tr("cert.source.allowLocalMachine"), \.chk_cert_local_machine),
            (L10n.tr("win.toggle.minimizeToTray"), \.chk_minimize_to_tray),
            (L10n.tr("win.toggle.minimizeOnConnect"), \.chk_min_on_connect),
            (L10n.tr("system.autoConnect"), \.chk_autoconnect),
            (L10n.tr("win.toggle.autostart"), \.chk_autostart),
            (L10n.tr("btn.viewRoutes"), \.view_routes_btn),
            (L10n.tr("about.close"), \.routes_close_btn),

            (L10n.tr("lang.label"), \.lang_label),
            (L10n.tr("lang.system"), \.lang_system),
            ("Русский", \.lang_ru),
            ("English", \.lang_en),
            ("简体中文", \.lang_zh),
            ("Türkçe", \.lang_tr),
            ("Deutsch", \.lang_de),

            (L10n.tr("linux.tray.show"), \.tray_show),
            (L10n.tr("win.tray.connect"), \.tray_connect),
            (L10n.tr("btn.disconnect"), \.tray_disconnect),
            (L10n.tr("menu.quit"), \.tray_quit),
            (L10n.tr("win.tray.profileSubmenu"), \.tray_profiles),

            (L10n.tr("win.tooltip.showPassword"), \.tip_show_password),
            (L10n.tr("win.tooltip.hidePassword"), \.tip_hide_password),
            (L10n.tr("win.tooltip.pickCert"), \.tip_pick_cert),
            (L10n.tr("win.tooltip.more"), \.tip_more)
        ]

        var duped: [UnsafeMutablePointer<CChar>] = []
        duped.reserveCapacity(entries.count)
        defer { for p in duped { free(p) } }

        var lbl = oc_win_ui_labels()
        for (str, kp) in entries {
            guard let ptr = str.withCString({ _strdup($0) }) else { continue }
            duped.append(ptr)
            lbl[keyPath: kp] = UnsafePointer(ptr)
        }
        oc_win_ui_apply_labels(uiApp, &lbl)
        oc_win_ui_set_update_label(uiApp, L10n.tr("update.check"))
        oc_win_ui_set_about(uiApp, L10n.tr("menu.about"),
            AboutInformation.text(for: .windows).replacingOccurrences(of: "\n", with: "\r\n"),
            L10n.tr("about.close"))
    }

    public func setConnectionState(
        kind: WindowsUIStateKind,
        title: String,
        subtitle: String,
        primaryButtonTitle: String,
        primaryEnabled: Bool
    ) {
        guard let uiApp else { return }
        oc_win_ui_set_state(uiApp, kind.rawValue, title, subtitle, primaryButtonTitle, primaryEnabled ? 1 : 0)
    }

    public func setBanner(
        text: String,
        severity: WindowsUIBannerSeverity,
        action1Title: String?,
        action2Title: String?
    ) {
        guard let uiApp else { return }
        withOptionalCString(action1Title) { a1 in
            withOptionalCString(action2Title) { a2 in
                oc_win_ui_set_banner_ex(uiApp, text, severity.rawValue, a1, a2)
            }
        }
    }

    public func setNetworkResult(text: String, isError: Bool) {
        guard let uiApp else { return }
        oc_win_ui_set_network_result(uiApp, text, isError ? 1 : 0)
    }

    public func setLogs(_ text: String) {
        guard let uiApp else { return }
        oc_win_ui_set_logs(uiApp, text)
    }

    public func setPasswordPlaceholder(_ text: String) {
        guard let uiApp else { return }
        oc_win_ui_set_password_placeholder(uiApp, text)
    }

    private func withUTF8StringArray(_ strings: [String], _ body: (UnsafeMutablePointer<UnsafePointer<CChar>?>?, Int32) -> Void) {
        var duped: [UnsafeMutablePointer<CChar>?] = []
        duped.reserveCapacity(strings.count)
        for s in strings {
            duped.append(s.withCString { _strdup($0) })
        }
        defer { for p in duped { if let p { free(p) } } }
        var constPtrs: [UnsafePointer<CChar>?] = duped.map { $0.map { UnsafePointer($0) } }
        constPtrs.withUnsafeMutableBufferPointer { buf in
            body(buf.baseAddress, Int32(buf.count))
        }
    }

    public func setProfiles(names: [String], selectedIndex: Int) {
        guard let uiApp else { return }
        withUTF8StringArray(names) { ptr, count in
            oc_win_ui_set_profiles(uiApp, ptr, count, Int32(selectedIndex))
        }
    }

    public func setProtocols(labels: [String], selectedIndex: Int) {
        guard let uiApp else { return }
        withUTF8StringArray(labels) { ptr, count in
            oc_win_ui_set_protocols(uiApp, ptr, count, Int32(selectedIndex))
        }
    }

    public func setRoutingModes(labels: [String], selectedIndex: Int) {
        guard let uiApp else { return }
        withUTF8StringArray(labels) { ptr, count in
            oc_win_ui_set_routing_modes(uiApp, ptr, count, Int32(selectedIndex))
        }
    }

    public func setCertificateSources(labels: [String], selectedIndex: Int) {
        guard let uiApp else { return }
        withUTF8StringArray(labels) { ptr, count in
            oc_win_ui_set_cert_sources(uiApp, ptr, count, Int32(selectedIndex))
        }
    }

    public func showRoutesDialog(title: String, body: String) {
        guard let uiApp else { return }
        oc_win_ui_show_text_dialog(
            uiApp,
            title,
            body.replacingOccurrences(of: "\n", with: "\r\n"),
            L10n.tr("btn.copy"),
            L10n.tr("about.close")
        )
    }

    public func pickSystemCertificateCandidate(candidates: [SystemCertificateCandidate]) -> Int? {
        guard let uiApp, !candidates.isEmpty else { return nil }
        var picked: Int32 = -1
        withUTF8StringArray(candidates.map(\.displayLabel)) { ptr, count in
            picked = oc_win_ui_pick_option_dialog(
                uiApp,
                L10n.tr("cert.system.chooseTitle"),
                L10n.tr("cert.system.choosePrompt"),
                ptr,
                count,
                L10n.tr("btn.choose"),
                L10n.tr("btn.cancel")
            )
        }
        return picked >= 0 && Int(picked) < candidates.count ? Int(picked) : nil
    }

    public func setFormFields(profile: VPNProfile) {
        guard let uiApp else { return }
        let protoLabels = VPNProfile.supportedProtocols.map(\.label)
        let protoIdx = VPNProfile.supportedProtocols.firstIndex(where: { $0.id == profile.protocolName }) ?? 0
        setProtocols(labels: protoLabels, selectedIndex: protoIdx)

        let modeLabels = RoutingMode.selectableCases.map(\.displayName)
        let modeIdx = RoutingMode.selectableCases.firstIndex(of: profile.routingMode) ?? 0
        setRoutingModes(labels: modeLabels, selectedIndex: modeIdx)

        let certSourceLabels = ClientCertificateSource.selectableCases.map(\.displayName)
        let certSourceIdx = ClientCertificateSource.selectableCases.firstIndex(of: profile.clientCertificateSource) ?? 0
        setCertificateSources(labels: certSourceLabels, selectedIndex: certSourceIdx)

        oc_win_ui_set_field_utf8(uiApp, "name", profile.name)
        oc_win_ui_set_field_utf8(uiApp, "server", profile.server)
        oc_win_ui_set_field_utf8(uiApp, "backup", profile.backupServer)
        oc_win_ui_set_field_utf8(uiApp, "port", profile.port.map(String.init) ?? "")
        oc_win_ui_set_field_utf8(uiApp, "username", profile.username)
        oc_win_ui_set_field_utf8(uiApp, "authgroup", profile.authGroup)
        oc_win_ui_set_field_utf8(uiApp, "cert_path", profile.certificatePath)
        oc_win_ui_set_field_utf8(uiApp, "mtu", profile.mtu)
        oc_win_ui_set_field_utf8(uiApp, "custom_includes", profile.customIncludeRoutes.joined(separator: ", "))
        oc_win_ui_set_field_utf8(uiApp, "custom_excludes", profile.customExcludeRoutes.joined(separator: ", "))
        oc_win_ui_set_field_utf8(uiApp, "custom_domains", profile.customDNSDomains.joined(separator: ", "))
        oc_win_ui_set_checkbox(uiApp, "remember", profile.rememberPasswords ? 1 : 0)
        oc_win_ui_set_checkbox(uiApp, "cert_local_machine", profile.allowLocalMachineCertificateStore ? 1 : 0)
        oc_win_ui_set_checkbox(uiApp, "allow_extra_dns", profile.allowExtraDNSServerRoutes ? 1 : 0)
        oc_win_ui_set_checkbox(uiApp, "backup_consent", profile.isBackupCredentialsConsentValid ? 1 : 0)
    }

    public func setCheckbox(id: String, checked: Bool) {
        guard let uiApp else { return }
        oc_win_ui_set_checkbox(uiApp, id, checked ? 1 : 0)
    }

    public func setLanguageSelection(index: Int) {
        guard let uiApp else { return }
        oc_win_ui_set_language_selection(uiApp, Int32(index))
    }

    public func readField(_ id: String) -> String {
        guard let uiApp else { return "" }
        var buf = [CChar](repeating: 0, count: 4096)
        guard oc_win_ui_get_field_utf8(uiApp, id, &buf, Int32(buf.count)) == 0 else { return "" }
        return String(cString: buf)
    }

    public func clearSecrets() {
        guard let uiApp else { return }
        oc_win_ui_clear_secrets(uiApp)
    }

    public func expandSection(_ section: WindowsUISection, focusField: String?) {
        guard let uiApp else { return }
        withOptionalCString(focusField) { fPtr in
            oc_win_ui_expand_section_and_focus(uiApp, section.rawValue, fPtr)
        }
    }

    public func confirm(title: String, body: String, includeCancel: Bool) -> WindowsUIConfirmResult {
        guard let uiApp else { return .no }
        let style = includeCancel ? OC_WIN_CONFIRM_YES_NO_CANCEL : OC_WIN_CONFIRM_YES_NO
        let rc = oc_win_ui_confirm_dialog(uiApp, title, body, style)
        return WindowsUIConfirmResult(rawValue: rc) ?? .cancel
    }

    public func copyToClipboard(_ text: String) -> Bool {
        guard let uiApp else { return false }
        return oc_win_ui_copy_text_to_clipboard(uiApp, text) == 0
    }

    public func showWindow() {
        if let uiApp { oc_win_ui_show_window(uiApp) }
    }

    public func hideWindow() {
        if let uiApp { oc_win_ui_hide_window(uiApp) }
    }

    public func closeNow() {
        if let uiApp { oc_win_ui_close_now(uiApp) }
    }

    public func pickCertificatePath() -> String? {
        guard let uiApp else { return nil }
        var buf = [CChar](repeating: 0, count: 1024)
        guard oc_win_ui_pick_file_utf8(uiApp, nil, &buf, Int32(buf.count)) == 0 else { return nil }
        let s = String(cString: buf)
        return s.isEmpty ? nil : s
    }

    public func pickExportPath() -> String? {
        guard let uiApp else { return nil }
        var buf = [CChar](repeating: 0, count: 1024)
        guard oc_win_ui_save_file_utf8(uiApp, "openconnect-profiles.json", &buf, Int32(buf.count)) == 0 else { return nil }
        let s = String(cString: buf)
        return s.isEmpty ? nil : s
    }

    public func pickImportPath() -> String? {
        guard let uiApp else { return nil }
        var buf = [CChar](repeating: 0, count: 1024)
        guard oc_win_ui_pick_file_utf8(uiApp, nil, &buf, Int32(buf.count)) == 0 else { return nil }
        let s = String(cString: buf)
        return s.isEmpty ? nil : s
    }

    public func pickSaveLogPath() -> String? {
        guard let uiApp else { return nil }
        var buf = [CChar](repeating: 0, count: 1024)
        guard oc_win_ui_save_text_file_utf8(uiApp, "tunvireo-vpn.log", "log", &buf, Int32(buf.count)) == 0 else { return nil }
        let s = String(cString: buf)
        return s.isEmpty ? nil : s
    }

    public func promptCredentials(_ request: CredentialPromptRequest) -> CredentialPromptResponse? {
        guard let uiApp else { return nil }
        let titleKey: String
        let modeInt: Int32
        let submitKey: String
        let pwLabelKey: String
        switch request.mode {
        case .password:
            titleKey = "auth.prompt.title.password"
            modeInt = OC_WIN_CRED_MODE_PASSWORD
            submitKey = "auth.prompt.btn.submit"
            pwLabelKey = "auth.prompt.field.password"
        case .otp:
            titleKey = "auth.prompt.title.otp"
            modeInt = OC_WIN_CRED_MODE_OTP
            submitKey = "auth.prompt.btn.submit"
            pwLabelKey = "auth.prompt.field.password"
        case .passwordChange:
            titleKey = "auth.prompt.title.passwordChange"
            modeInt = OC_WIN_CRED_MODE_PASSWORD_CHANGE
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
        let infoText = infoLines.joined(separator: "\r\n")

        let title = L10n.tr(titleKey)
        let message = request.message ?? ""
        let lblPw = L10n.tr(pwLabelKey)
        let lblNew = L10n.tr("auth.prompt.field.newPassword")
        let lblConf = L10n.tr("auth.prompt.field.confirmPassword")
        let lblOTP = L10n.tr("auth.prompt.field.otp")
        let lblSave = L10n.tr("auth.prompt.checkbox.savePassword")
        let lblSubmit = L10n.tr(submitKey)
        let lblCancel = L10n.tr("btn.cancel")
        let lblMismatch = L10n.tr("auth.prompt.error.mismatch")
        let lblEmptyNew = L10n.tr("auth.prompt.error.emptyNewPassword")
        let tipShow = L10n.tr("win.tooltip.showPassword")
        let tipHide = L10n.tr("win.tooltip.hidePassword")

        let strs = [title, infoText, message, lblPw, lblNew, lblConf, lblOTP, lblSave, lblSubmit, lblCancel, lblMismatch, lblEmptyNew, tipShow, tipHide]
        let duped: [UnsafeMutablePointer<CChar>?] = strs.map { $0.withCString { _strdup($0) } }
        defer { for p in duped { if let p { free(p) } } }
        func p(_ i: Int) -> UnsafePointer<CChar>? { duped[i].map { UnsafePointer($0) } }

        var params = oc_win_ui_credential_prompt_params()
        params.mode = modeInt
        params.is_error = request.isError ? 1 : 0
        params.allow_save_password = request.allowSavePassword ? 1 : 0
        params.default_save_password = request.defaultSavePassword ? 1 : 0
        params.title_utf8 = p(0)
        params.info_utf8 = p(1)
        params.message_utf8 = p(2)
        params.lbl_password_utf8 = p(3)
        params.lbl_new_password_utf8 = p(4)
        params.lbl_confirm_password_utf8 = p(5)
        params.lbl_otp_utf8 = p(6)
        params.lbl_save_utf8 = p(7)
        params.lbl_submit_utf8 = p(8)
        params.lbl_cancel_utf8 = p(9)
        params.lbl_mismatch_utf8 = p(10)
        params.lbl_empty_new_utf8 = p(11)
        params.tip_show_utf8 = p(12)
        params.tip_hide_utf8 = p(13)

        var out = oc_win_ui_credential_prompt_result()
        let ok = oc_win_ui_prompt_credentials(uiApp, &params, &out)
        guard ok == 1 && out.submitted == 1 else {
            return .cancelledResponse()
        }

        func readCStr<T>(_ tuple: inout T) -> String {
            withUnsafeBytes(of: &tuple) { raw in
                guard let base = raw.baseAddress?.assumingMemoryBound(to: CChar.self) else { return "" }
                return String(cString: base)
            }
        }
        let pw = readCStr(&out.password_utf8)
        let newPw = readCStr(&out.new_password_utf8)
        let confPw = readCStr(&out.confirm_password_utf8)
        let otp = readCStr(&out.otp_utf8)
        defer {
            withUnsafeMutableBytes(of: &out) { raw in
                if let base = raw.baseAddress { memset(base, 0, raw.count) }
            }
        }
        return CredentialPromptResponse(
            vpnPassword: request.mode == .otp ? nil : pw,
            newPassword: request.mode == .passwordChange ? newPw : nil,
            confirmNewPassword: request.mode == .passwordChange ? confPw : nil,
            otp: request.mode == .otp ? otp : nil,
            savePassword: out.save_password != 0,
            cancelled: false
        )
    }

    public func closeCredentialPrompt() {
        guard let uiApp else { return }
        oc_win_ui_close_credential_prompt(uiApp)
    }
}

/// Explicit Windows dependency factory (no silent fallback to unavailable stubs).
public enum WindowsAppDependencies {
    @MainActor
    public static func makeController(
        sessionClient: VPNSessionClient = WindowsPipeSessionClient(),
        routeInspector: RouteTableInspecting = WindowsRouteInspector(),
        dnsInspector: DNSConfigInspecting = WindowsDNSInspector(),
        networkMonitor: NetworkMonitorProtocol = WindowsNetworkMonitor(),
        loginItemService: LoginItemServiceProtocol = WindowsLoginItemService(),
        defaults: UserDefaults = .standard,
        systemCertificateProvider: SystemCertificateEnumerating = WindowsSystemCertificateProvider(),
        systemCertificateChooser: (@MainActor ([SystemCertificateCandidate]) -> SystemCertificateCandidate?)? = nil
    ) -> VPNController {
        WindowsCertificateLoader.registerAsDefault()
        let verifier = WindowsTunnelVerifier(routeInspector: routeInspector, dnsInspector: dnsInspector)
        return VPNController(
            sessionClient: sessionClient,
            tunnelVerifier: verifier,
            networkMonitor: networkMonitor,
            loginItemService: loginItemService,
            routeInspector: routeInspector,
            dnsInspector: dnsInspector,
            defaults: defaults,
            certificateLoader: { WindowsCertificateLoader.loadCertificate(at: $0) },
            systemCertificateProvider: systemCertificateProvider,
            systemCertificateChooser: systemCertificateChooser
        )
    }

    @MainActor
    public static func makeProfileStore() -> ProfileStore {
        ProfileStore(
            persistence: WindowsProfilePersistence(),
            secretStore: WindowsCredentialStore()
        )
    }
}

private enum BannerActionMode: Equatable {
    case none
    case conflictRecovery
    case checkService
}

@MainActor
public final class WindowsApp {
    private let updateFlow = ReleaseUpdateFlow()
    public let store: ProfileStore
    public let vpn: VPNController
    public let localization: LocalizationStore
    public let view: WindowsAppViewProtocol
    public let sessionClient: VPNSessionClient
    public let routeInspector: RouteTableInspecting
    public let dnsInspector: DNSConfigInspecting
    public let loginItemService: LoginItemServiceProtocol

    public private(set) var draftProfile: VPNProfile
    public private(set) var loadedCredentialContext: String
    public private(set) var passwordEditor = ProfilePasswordEditorState()
    public var disconnectOnClose: Bool = true
    public private(set) var isDirty: Bool = false
    public private(set) var lastBanner: String = ""
    public private(set) var lastStateKind: WindowsUIStateKind = .disconnected

    private var bannerActionMode: BannerActionMode = .none
    private var uiApp: OpaquePointer?
    private var wasConnected: Bool = false
    private let minimizePrefKey = "win.minimizeToTray.v1"
    private let defaults: UserDefaults
    public let startInTray: Bool

    public init(
        store: ProfileStore? = nil,
        vpn: VPNController? = nil,
        localization: LocalizationStore? = nil,
        view: WindowsAppViewProtocol? = nil,
        sessionClient: VPNSessionClient? = nil,
        routeInspector: RouteTableInspecting? = nil,
        dnsInspector: DNSConfigInspecting? = nil,
        loginItemService: LoginItemServiceProtocol? = nil,
        defaults: UserDefaults = .standard,
        startInTray: Bool = false
    ) {
        let resolvedClient = sessionClient ?? WindowsPipeSessionClient()
        let resolvedRoutes = routeInspector ?? WindowsRouteInspector()
        let resolvedDNS = dnsInspector ?? WindowsDNSInspector()
        let resolvedLogin = loginItemService ?? WindowsLoginItemService()
        let resolvedStore = store ?? WindowsAppDependencies.makeProfileStore()
        let resolvedView = view ?? LiveWindowsAppView()
        let resolvedVPN = vpn ?? WindowsAppDependencies.makeController(
            sessionClient: resolvedClient,
            routeInspector: resolvedRoutes,
            dnsInspector: resolvedDNS,
            loginItemService: resolvedLogin,
            defaults: defaults,
            systemCertificateProvider: WindowsSystemCertificateProvider(),
            systemCertificateChooser: { [weak resolvedView] candidates in
                guard let resolvedView,
                      let idx = resolvedView.pickSystemCertificateCandidate(candidates: candidates),
                      candidates.indices.contains(idx) else {
                    return nil
                }
                return candidates[idx]
            }
        )
        let resolvedLoc = localization ?? LocalizationStore(
            loadLanguage: { defaults.string(forKey: "app.language.v1") },
            saveLanguage: {
                defaults.set($0, forKey: "app.language.v1")
                defaults.persistImmediately()
            }
        )

        self.defaults = defaults
        self.startInTray = startInTray
        self.sessionClient = resolvedClient
        self.routeInspector = resolvedRoutes
        self.dnsInspector = resolvedDNS
        self.loginItemService = resolvedLogin
        self.store = resolvedStore
        self.vpn = resolvedVPN
        self.localization = resolvedLoc
        self.view = resolvedView
        self.draftProfile = resolvedStore.selectedProfile ?? VPNProfile.emptyDefault()
        self.loadedCredentialContext = self.draftProfile.credentialContextKey
        if defaults.object(forKey: minimizePrefKey) != nil {
            self.disconnectOnClose = !defaults.bool(forKey: minimizePrefKey)
        } else {
            self.disconnectOnClose = true
        }

        self.vpn.onStateDidChange = { [weak self] in
            self?.renderState()
        }
        self.vpn.logBuffer.onChange = { [weak self] _ in
            self?.renderState()
        }
        self.vpn.credentialPrompter = { [weak self] req in
            guard let self else { return nil }
            return self.view.promptCredentials(req)
        }
        self.vpn.passwordSaver = { [weak self] profileID, newPassword in
            guard let self else { return .failure(.unknown("App unavailable")) }
            guard var target = self.store.profiles.first(where: { $0.id == profileID }) else {
                return .failure(.validationFailed("Profile not found"))
            }
            target.rememberPasswords = true
            switch self.store.save(profile: target, vpnPasswordUpdate: .replace(newPassword), certPasswordUpdate: .keepExisting) {
            case .success:
                if self.draftProfile.id == profileID {
                    self.draftProfile.rememberPasswords = true
                    self.updatePasswordPlaceholder()
                    self.view.setCheckbox(id: "remember", checked: true)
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

    public func run() -> Int32 {
        let rawSelf = Unmanaged.passUnretained(self).toOpaque()
        guard let app = oc_win_ui_create({ ctx, evt, intArg, _ in
            guard let ctx else { return }
            let instance = Unmanaged<WindowsApp>.fromOpaque(ctx).takeUnretainedValue()
            MainActor.assumeIsolated {
                instance.handleUIEvent(eventID: evt, intArg: intArg)
            }
        }, rawSelf) else {
            return 1
        }
        self.uiApp = app
        if let live = view as? LiveWindowsAppView { live.uiApp = app }
        oc_win_ui_set_start_in_tray(app, startInTray ? 1 : 0)
        WindowsMainLoopBridge.attach(to: app)
        defer {
            if let live = view as? LiveWindowsAppView { live.uiApp = nil }
            oc_win_ui_destroy(app)
            self.uiApp = nil
        }
        return oc_win_ui_run(app)
    }

    public func handleUIEvent(eventID: Int32, intArg: Int32) {
        switch eventID {
        case OC_WIN_UI_EVT_READY:
            if let winLogin = loginItemService as? WindowsLoginItemService {
                _ = winLogin.upgradeAutostartCommandIfNeeded()
            }
            syncLanguageIndex()
            view.applyLabels()
            view.setCheckbox(id: "minimize_to_tray", checked: !disconnectOnClose)
            view.setCheckbox(id: "minimize_on_connect", checked: vpn.minimizeToTrayOnConnect)
            view.setCheckbox(id: "autoconnect", checked: vpn.autoConnectOnLaunch)
            view.setCheckbox(id: "autostart", checked: loginItemService.mainAppStatus() == .enabled)
            loadProfilesUI()
            if let loadErr = store.loadError {
                setBanner(loadErr, severity: .error)
            }
            renderState()
            vpn.performAutoConnectIfNeeded(store: store)
            if view is LiveWindowsAppView {
                Task { await checkForUpdates(manual: false) }
            }
        case OC_WIN_UI_EVT_CHECK_UPDATES:
            Task { await checkForUpdates(manual: true) }
        case OC_WIN_UI_EVT_PRIMARY_ACTION:
            handlePrimaryAction()
        case OC_WIN_UI_EVT_CONNECT:
            handleConnect()
        case OC_WIN_UI_EVT_DISCONNECT:
            vpn.disconnect()
        case OC_WIN_UI_EVT_CANCEL:
            vpn.cancel()
        case OC_WIN_UI_EVT_SAVE:
            _ = saveDraft()
        case OC_WIN_UI_EVT_ADD_PROFILE:
            handleAddProfile()
        case OC_WIN_UI_EVT_DELETE_PROFILE:
            handleDeleteProfile()
        case OC_WIN_UI_EVT_PROFILE_SELECTED, OC_WIN_UI_EVT_TRAY_SELECT_PROFILE:
            handleSelectProfile(index: Int(intArg))
        case OC_WIN_UI_EVT_CHECK_CONFLICTS:
            handleCheckConflicts()
        case OC_WIN_UI_EVT_DIAGNOSTICS:
            handleDiagnostics()
        case OC_WIN_UI_EVT_PICK_CERT:
            if let p = view.pickCertificatePath() {
                _ = syncDraftFromView()
                draftProfile.certificatePath = p
                draftProfile.clientCertificateSource = .file
                isDirty = true
                view.setFormFields(profile: draftProfile)
            }
        case OC_WIN_UI_EVT_CERT_SOURCE_CHANGED:
            let idx = Int(intArg)
            if idx >= 0 && idx < ClientCertificateSource.selectableCases.count {
                _ = syncDraftFromView()
                draftProfile.clientCertificateSource = ClientCertificateSource.selectableCases[idx]
                if draftProfile.clientCertificateSource != .systemStoreAuto {
                    draftProfile.allowLocalMachineCertificateStore = false
                    vpn.clearPreferredSystemCertificate(for: draftProfile.id)
                }
                isDirty = true
                view.setFormFields(profile: draftProfile)
            }
        case OC_WIN_UI_EVT_TOGGLE_CERT_LM:
            draftProfile.allowLocalMachineCertificateStore = (intArg != 0)
            view.setCheckbox(id: "cert_local_machine", checked: draftProfile.allowLocalMachineCertificateStore)
            isDirty = true
        case OC_WIN_UI_EVT_TOGGLE_MIN_ON_CONNECT:
            vpn.minimizeToTrayOnConnect = (intArg != 0)
            view.setCheckbox(id: "minimize_on_connect", checked: vpn.minimizeToTrayOnConnect)
        case OC_WIN_UI_EVT_SHOW_ROUTES:
            handleShowRoutes()
        case OC_WIN_UI_EVT_CLEAR_LOGS:
            vpn.logBuffer.clear()
        case OC_WIN_UI_EVT_COPY_LOGS:
            handleCopyLogs()
        case OC_WIN_UI_EVT_SAVE_LOGS:
            if let p = view.pickSaveLogPath() { handleSaveLogs(toPath: p) }
        case OC_WIN_UI_EVT_EXPORT_PROFILES:
            if let p = view.pickExportPath() { handleExport(toPath: p) }
        case OC_WIN_UI_EVT_IMPORT_PROFILES:
            if let p = view.pickImportPath() { handleImport(fromPath: p) }
        case OC_WIN_UI_EVT_TOGGLE_REMEMBER:
            draftProfile.rememberPasswords = (intArg != 0)
            isDirty = true
            updatePasswordPlaceholder()
        case OC_WIN_UI_EVT_PROTO_CHANGED:
            let idx = Int(intArg)
            if idx >= 0 && idx < VPNProfile.supportedProtocols.count {
                draftProfile.protocolName = VPNProfile.supportedProtocols[idx].id
                isDirty = true
            }
        case OC_WIN_UI_EVT_MODE_CHANGED:
            let idx = Int(intArg)
            if idx >= 0 && idx < RoutingMode.selectableCases.count {
                draftProfile.routingMode = RoutingMode.selectableCases[idx]
                isDirty = true
                let message = draftProfile.routingMode == .serverRoutesOnly ? L10n.tr("win.routing.serverPriority") : ""
                view.setNetworkResult(text: message, isError: false)
            }
        case OC_WIN_UI_EVT_TOGGLE_EXTRA_DNS:
            draftProfile.allowExtraDNSServerRoutes = (intArg != 0)
            isDirty = true
        case OC_WIN_UI_EVT_TOGGLE_BACKUP_CONSENT:
            draftProfile.server = view.readField("server")
            draftProfile.backupServer = view.readField("backup")
            if case .success(let p) = ConnectionValidator.parsePortInput(view.readField("port")) {
                draftProfile.port = p
            }
            draftProfile.username = view.readField("username")
            if intArg != 0 {
                draftProfile.confirmBackupCredentialsForCurrentContext()
            } else {
                draftProfile.backupCredentialsConfirmed = false
                draftProfile.backupConsentContext = nil
            }
            view.setCheckbox(id: "backup_consent", checked: draftProfile.isBackupCredentialsConsentValid)
            isDirty = true
        case OC_WIN_UI_EVT_TOGGLE_DISC_CLOSE:
            disconnectOnClose = (intArg != 0)
            defaults.set(!disconnectOnClose, forKey: minimizePrefKey)
            defaults.persistImmediately()
            view.setCheckbox(id: "minimize_to_tray", checked: !disconnectOnClose)
        case OC_WIN_UI_EVT_TOGGLE_AUTOSTART:
            handleToggleAutostart(enabled: intArg != 0)
        case OC_WIN_UI_EVT_TOGGLE_AUTOCONN:
            vpn.autoConnectOnLaunch = (intArg != 0)
            view.setCheckbox(id: "autoconnect", checked: vpn.autoConnectOnLaunch)
        case OC_WIN_UI_EVT_LANG_CHANGED:
            handleLanguageChange(index: Int(intArg))
        case OC_WIN_UI_EVT_FORM_EDITED:
            isDirty = true
        case OC_WIN_UI_EVT_BANNER_ACTION_1:
            if bannerActionMode == .conflictRecovery {
                handleReloadFromDisk()
            } else if bannerActionMode == .checkService {
                handleDiagnostics()
            }
        case OC_WIN_UI_EVT_BANNER_ACTION_2:
            if bannerActionMode == .conflictRecovery {
                handleSaveDraftAsCopy()
            }
        case OC_WIN_UI_EVT_RELOAD_PROFILES:
            handleReloadFromDisk()
        case OC_WIN_UI_EVT_SAVE_AS_COPY:
            handleSaveDraftAsCopy()
        case OC_WIN_UI_EVT_CLOSE_REQUEST:
            if !disconnectOnClose {
                view.hideWindow()
            } else {
                handleQuit()
            }
        case OC_WIN_UI_EVT_QUIT_REQUEST:
            handleQuit()
        default:
            break
        }
    }

    public func handlePrimaryAction() {
        switch vpn.state {
        case .disconnected, .error:
            handleConnect()
        case .connected:
            vpn.disconnect()
        case .connecting, .waitingForNetwork, .waitingForRetry:
            vpn.cancel()
        case .disconnecting:
            break
        case .uncertain:
            Task { @MainActor [weak self] in
                await self?.vpn.checkUncertainSession()
            }
        }
    }

    public func syncDraftFromView() -> Result<Void, VPNError> {
        let portRaw = view.readField("port")
        let parsedPort: Int?
        switch ConnectionValidator.parsePortInput(portRaw) {
        case .success(let p): parsedPort = p
        case .failure(let err): return .failure(err)
        }
        draftProfile.name = view.readField("name")
        draftProfile.server = view.readField("server")
        draftProfile.backupServer = view.readField("backup")
        draftProfile.port = parsedPort
        draftProfile.username = view.readField("username")
        draftProfile.authGroup = view.readField("authgroup")
        draftProfile.certificatePath = view.readField("cert_path")
        draftProfile.mtu = view.readField("mtu")
        draftProfile.customIncludeRoutes = SessionPolicyCalculator.parseCommaOrLineList(view.readField("custom_includes"))
        draftProfile.customExcludeRoutes = SessionPolicyCalculator.parseCommaOrLineList(view.readField("custom_excludes"))
        draftProfile.customDNSDomains = SessionPolicyCalculator.parseCommaOrLineList(view.readField("custom_domains"))

        if !loadedCredentialContext.isEmpty && draftProfile.credentialContextKey != loadedCredentialContext {
            passwordEditor.resetForCredentialContextChange()
            if draftProfile.backupConsentContext != draftProfile.credentialContextKey {
                draftProfile.backupCredentialsConfirmed = false
                draftProfile.backupConsentContext = nil
            }
            loadedCredentialContext = draftProfile.credentialContextKey
            view.setCheckbox(id: "backup_consent", checked: draftProfile.isBackupCredentialsConsentValid)
        }
        return .success(())
    }

    private func focusFieldForError(_ message: String) {
        let lower = message.lowercased()
        if lower.contains("сертификат") || lower.contains("certificate") || lower.contains("pkcs") {
            view.expandSection(.certificate, focusField: "cert_path")
        } else if lower.contains("mtu") {
            view.expandSection(.network, focusField: "mtu")
        } else if lower.contains("резервн") || lower.contains("backup") || lower.contains("дополнительн") || lower.contains("additional") {
            view.expandSection(.network, focusField: "backup")
        } else if lower.contains("cidr") || lower.contains("маршрут") || lower.contains("route") {
            view.expandSection(.network, focusField: "custom_includes")
        } else if lower.contains("dns") || lower.contains("домен") || lower.contains("domain") {
            view.expandSection(.network, focusField: "custom_domains")
        }
    }

    @discardableResult
    public func saveDraft() -> Bool {
        if case .failure(let err) = syncDraftFromView() {
            setBanner(err.displayMessage, severity: .error)
            focusFieldForError(err.displayMessage)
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
            isDirty = false
            view.clearSecrets()
            setBanner(L10n.tr("win.banner.saved"), severity: .success)
            loadProfilesUI()
            return true
        case .failure(let err):
            let msg = err.displayMessage
            if msg.contains("Конфликт ревизии") || msg.lowercased().contains("revision conflict") {
                // Keep user's draft intact in the form and offer explicit reload or save-as-copy actions.
                bannerActionMode = .conflictRecovery
                setBanner(
                    L10n.tr("win.conflict.body", msg),
                    severity: .warning,
                    action1Title: L10n.tr("win.btn.reloadDisk"),
                    action2Title: L10n.tr("win.btn.saveCopy")
                )
            } else {
                setBanner(msg, severity: .error)
                focusFieldForError(msg)
            }
            return false
        }
    }

    public func handleReloadFromDisk() {
        view.clearSecrets()
        store.reloadFromPersistence()
        draftProfile = store.selectedProfile ?? VPNProfile.emptyDefault()
        loadedCredentialContext = draftProfile.credentialContextKey
        isDirty = false
        bannerActionMode = .none
        loadProfilesUI()
        setBanner(L10n.tr("win.banner.reloaded"), severity: .info)
    }

    @discardableResult
    public func handleSaveDraftAsCopy() -> Bool {
        if case .failure(let err) = syncDraftFromView() {
            setBanner(err.displayMessage, severity: .error)
            focusFieldForError(err.displayMessage)
            return false
        }
        let vpnPass = view.readField("vpn_password")
        let certPass = view.readField("cert_password")
        store.reloadFromPersistence()
        var copy = draftProfile
        copy.id = UUID()
        let baseName = copy.name.trimmingCharacters(in: .whitespacesAndNewlines)
        copy.name = baseName.isEmpty ? "Copy" : "\(baseName) (копия)"
        copy.secretVersion = nil
        copy.savedCredentialContext = nil
        let vpnUpd: SecretUpdate = vpnPass.isEmpty ? .clear : .replace(vpnPass)
        let certUpd: SecretUpdate = certPass.isEmpty ? .clear : .replace(certPass)
        switch store.save(profile: copy, vpnPasswordUpdate: vpnUpd, certPasswordUpdate: certUpd) {
        case .success:
            draftProfile = store.profiles.first(where: { $0.id == copy.id }) ?? copy
            loadedCredentialContext = draftProfile.credentialContextKey
            isDirty = false
            bannerActionMode = .none
            view.clearSecrets()
            loadProfilesUI()
            setBanner(L10n.tr("win.banner.savedCopy", draftProfile.name), severity: .success)
            return true
        case .failure(let err):
            setBanner(err.displayMessage, severity: .error)
            return false
        }
    }

    public func handleConnect() {
        guard !vpn.state.isBusy && !vpn.state.isConnected else { return }
        let typedVPN = view.readField("vpn_password")
        let typedCert = view.readField("cert_password")
        let otp = view.readField("otp")
        guard saveDraft() else { return }
        guard let saved = store.profiles.first(where: { $0.id == draftProfile.id }) else { return }
        var sendVPN = typedVPN
        var sendCert = typedCert
        var secretStoreError: String? = nil
        if saved.rememberPasswords {
            switch store.loadPasswords(for: saved.id) {
            case .success(let pair):
                if !pair.vpn.isEmpty { sendVPN = pair.vpn }
                if !pair.cert.isEmpty { sendCert = pair.cert }
            case .failure(let err):
                secretStoreError = err.displayMessage
                setBanner(err.displayMessage, severity: .warning)
            }
        }
        view.clearSecrets()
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

    public func handleAddProfile() {
        if isDirty {
            let answer = view.confirm(
                title: L10n.tr("win.confirm.unsavedTitle"),
                body: L10n.tr("win.confirm.unsavedBody", draftProfile.name),
                includeCancel: true
            )
            if answer == .cancel { return }
            if answer == .yes && !saveDraft() { return }
        }
        view.clearSecrets()
        passwordEditor.resetForCredentialContextChange()
        draftProfile = store.addProfile()
        loadedCredentialContext = draftProfile.credentialContextKey
        isDirty = false
        loadProfilesUI()
    }

    public func handleDeleteProfile() {
        guard store.profiles.count > 1 else { return }
        let name = draftProfile.name.isEmpty ? draftProfile.server : draftProfile.name
        let answer = view.confirm(
            title: L10n.tr("win.confirm.deleteTitle"),
            body: L10n.tr("win.confirm.deleteBody", name),
            includeCancel: false
        )
        guard answer == .yes else { return }
        let deletedID = draftProfile.id
        view.clearSecrets()
        if case .failure(let err) = store.deleteSelectedProfile() {
            setBanner(err.displayMessage, severity: .error)
            return
        }
        vpn.clearPreferredSystemCertificate(for: deletedID)
        draftProfile = store.selectedProfile ?? VPNProfile.emptyDefault()
        loadedCredentialContext = draftProfile.credentialContextKey
        isDirty = false
        setBanner(L10n.tr("win.banner.deleted"), severity: .info)
        loadProfilesUI()
    }

    public func handleSelectProfile(index: Int) {
        guard index >= 0 && index < store.profiles.count else { return }
        let target = store.profiles[index]
        if target.id == draftProfile.id { return }

        if isDirty {
            let answer = view.confirm(
                title: L10n.tr("win.confirm.unsavedTitle"),
                body: L10n.tr("win.confirm.unsavedBody", draftProfile.name),
                includeCancel: true
            )
            if answer == .cancel {
                loadProfilesUI()
                return
            }
            if answer == .yes && !saveDraft() {
                loadProfilesUI()
                return
            }
        }

        view.clearSecrets()
        passwordEditor.resetForCredentialContextChange()
        store.selectedProfileID = target.id
        draftProfile = target
        loadedCredentialContext = target.credentialContextKey
        isDirty = false
        loadProfilesUI()
    }

    public func handleCheckConflicts() {
        if case .failure(let err) = syncDraftFromView() {
            setBanner(err.displayMessage, severity: .error)
            focusFieldForError(err.displayMessage)
            return
        }
        let p = draftProfile
        Task { @MainActor [weak self] in
            guard let self else { return }
            let report = await self.vpn.runConflictPrecheck(for: p)
            self.view.setNetworkResult(text: report.summary, isError: !report.isCompatible)
        }
    }

    public func handleShowRoutes() {
        if !vpn.state.isConnected {
            _ = syncDraftFromView()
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

    public func handleDiagnostics() {
        let client = self.sessionClient
        let routes = self.routeInspector
        let dns = self.dnsInspector
        Task { @MainActor [weak self] in
            guard let self else { return }
            let health = await client.healthCheck()
            let svcStr: String
            let svcOk: Bool
            switch health {
            case .success(let msg):
                svcStr = L10n.tr("win.diag.serviceRunning", msg)
                svcOk = true
            case .failure(let err):
                svcStr = L10n.tr("win.diag.serviceDown", err.displayMessage)
                svcOk = false
            }
            let exeDir = (Bundle.main.executableURL?.deletingLastPathComponent().path) ?? ""
            let wintunPath = (exeDir as NSString).appendingPathComponent("wintun.dll")
            let wintunOk = FileManager.default.fileExists(atPath: wintunPath)
            let wintunStr = L10n.tr(wintunOk ? "win.diag.wintunPresent" : "win.diag.wintunMissing")

            let routeCount = routes.snapshot()?.entries.count ?? -1
            let dnsCount = dns.resolvers()?.count ?? -1
            let summary = L10n.tr("win.diag.ok", svcStr, wintunStr, routeCount, dnsCount)
            self.view.setNetworkResult(text: summary, isError: !svcOk || !wintunOk || routeCount < 0 || dnsCount < 0)
            self.vpn.logBuffer.append("\(L10n.tr("win.diag.header")): \(summary)")
        }
    }

    public func handleCopyLogs() {
        let safeText = SecretSanitizer.sanitize(vpn.logBuffer.text)
        if view.copyToClipboard(safeText) {
            setBanner(L10n.tr("win.banner.copiedLogs"), severity: .success)
        }
    }

    public func handleSaveLogs(toPath path: String) {
        let safeText = SecretSanitizer.sanitize(vpn.logBuffer.text)
        do {
            try safeText.write(to: URL(fileURLWithPath: path), atomically: true, encoding: .utf8)
            setBanner(L10n.tr("win.banner.savedLogs"), severity: .success)
        } catch {
            setBanner(L10n.tr("win.banner.logSaveFailed", error.localizedDescription), severity: .error)
        }
    }

    public func handleExport(toPath path: String) {
        switch ProfilePortability.exportProfiles(store.profiles) {
        case .failure(let err):
            setBanner(err.displayMessage, severity: .error)
        case .success(let exported):
            do {
                try exported.data.write(to: URL(fileURLWithPath: path), options: .atomic)
                setBanner(exported.warning, severity: .info)
            } catch {
                setBanner(error.localizedDescription, severity: .error)
            }
        }
    }

    public func handleImport(fromPath path: String) {
        view.clearSecrets()
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
            setBanner(L10n.tr("win.banner.importError"), severity: .error)
            return
        }
        switch ProfilePortability.importProfiles(from: data) {
        case .failure(let err):
            setBanner(err.displayMessage, severity: .error)
        case .success(let res):
            switch store.importProfiles(res.importedProfiles) {
            case .failure(let err):
                setBanner(err.displayMessage, severity: .error)
            case .success(let added):
                if let first = added.first {
                    draftProfile = first
                    loadedCredentialContext = first.credentialContextKey
                }
                isDirty = false
                loadProfilesUI()
                setBanner(res.warnings.joined(separator: " "), severity: .info)
            }
        }
    }

    private func handleToggleAutostart(enabled: Bool) {
        switch loginItemService.setMainAppEnabled(enabled) {
        case .success(let status):
            view.setCheckbox(id: "autostart", checked: status == .enabled)
        case .failure(let err):
            view.setCheckbox(id: "autostart", checked: !enabled)
            setBanner(err.displayMessage, severity: .error)
        }
    }

    private func handleLanguageChange(index: Int) {
        let lang: AppLanguage
        switch index {
        case 1: lang = .russian
        case 2: lang = .english
        case 3: lang = .chineseSimplified
        case 4: lang = .turkish
        case 5: lang = .german
        default: lang = .system
        }
        localization.language = lang
        view.setLanguageSelection(index: index)
        view.applyLabels()
        let modeIdx = RoutingMode.selectableCases.firstIndex(of: draftProfile.routingMode) ?? 0
        view.setRoutingModes(labels: RoutingMode.selectableCases.map(\.displayName), selectedIndex: modeIdx)
        let certSrcIdx = ClientCertificateSource.selectableCases.firstIndex(of: draftProfile.clientCertificateSource) ?? 0
        view.setCertificateSources(labels: ClientCertificateSource.selectableCases.map(\.displayName), selectedIndex: certSrcIdx)
        updatePasswordPlaceholder()
        renderState()
    }

    private func syncLanguageIndex() {
        let idx: Int
        switch localization.language {
        case .russian: idx = 1
        case .english: idx = 2
        case .chineseSimplified: idx = 3
        case .turkish: idx = 4
        case .german: idx = 5
        case .system: idx = 0
        }
        view.setLanguageSelection(index: idx)
    }

    private func readyForUpdate() async -> Bool {
        guard !isDirty, view.readField("vpn_password").isEmpty,
              view.readField("cert_password").isEmpty, view.readField("otp").isEmpty else { return false }
        return await vpn.isReadyForUpdate() && !isDirty
    }

    private func checkForUpdates(manual: Bool) async {
        await updateFlow.check(manual: manual, ready: { await self.readyForUpdate() },
            confirm: { message in
                self.view.confirm(title: L10n.tr("update.check"), body: message, includeCancel: false) == .yes
            }, install: { file, _ in
                guard self.vpn.beginUpdateInstallation() else { throw ReleaseUpdateError.installationFailed }
                guard file.path.withCString({ oc_win_ui_launch_installer($0) }) != 0 else {
                    self.vpn.endUpdateInstallation()
                    throw ReleaseUpdateError.installationFailed
                }
                self.view.closeNow()
            }, report: { self.setBanner($0, severity: $1 ? .error : .info) })
    }

    private func handleQuit() {
        if vpn.state.isActiveOrPending {
            vpn.disconnectForTermination { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.view.closeNow()
                }
            }
        } else {
            view.closeNow()
        }
    }

    private func setBanner(
        _ text: String,
        severity: WindowsUIBannerSeverity,
        action1Title: String? = nil,
        action2Title: String? = nil
    ) {
        lastBanner = text
        if action1Title == nil && action2Title == nil {
            bannerActionMode = .none
        }
        view.setBanner(text: text, severity: severity, action1Title: action1Title, action2Title: action2Title)
    }

    private func updatePasswordPlaceholder() {
        if draftProfile.rememberPasswords,
           case .success(let has) = store.hasStoredPasswords(for: draftProfile.id),
           has.vpn {
            view.setPasswordPlaceholder(L10n.tr("win.placeholder.passwordSaved"))
        } else {
            view.setPasswordPlaceholder(L10n.tr("win.placeholder.password"))
        }
    }

    private func loadProfilesUI() {
        let names = store.profiles.map { $0.name.isEmpty ? ($0.server.isEmpty ? L10n.tr("profile.unnamed") : $0.server) : $0.name }
        let idx = store.profiles.firstIndex(where: { $0.id == draftProfile.id }) ?? 0
        view.setProfiles(names: names, selectedIndex: idx)
        view.setFormFields(profile: draftProfile)
        updatePasswordPlaceholder()
    }

    private func renderState() {
        let kind: WindowsUIStateKind
        let title: String
        let sub: String
        let primaryTitle: String
        let primaryEnabled: Bool

        switch vpn.state {
        case .disconnected:
            kind = .disconnected
            title = L10n.tr("win.status.disconnected")
            sub = vpn.cleanupStatus.isUnconfirmed ? L10n.tr("status.cleanupUnconfirmed") : L10n.tr("win.status.ready")
            primaryTitle = L10n.tr("btn.connect")
            primaryEnabled = true
        case .connecting:
            kind = .connecting
            title = L10n.tr("win.status.connecting")
            let rawSrv = vpn.activeServerAddress ?? draftProfile.server
            sub = vpn.isUsingBackupServer && !rawSrv.isEmpty ? L10n.tr("log.connect.backup", rawSrv) : rawSrv
            primaryTitle = L10n.tr("btn.cancel")
            primaryEnabled = true
        case .connected(let s):
            kind = .connected
            title = L10n.tr("win.status.connected")
            let rawSrv = vpn.activeServerAddress ?? draftProfile.server
            let srv = s.isBackupServer && !rawSrv.isEmpty ? L10n.tr("log.connect.backup", rawSrv) : rawSrv
            sub = srv.isEmpty ? "\(s.interfaceName) · \(s.ipAddress)" : "\(s.ipAddress) · \(s.interfaceName) · \(srv)"
            primaryTitle = L10n.tr("btn.disconnect")
            primaryEnabled = true
        case .waitingForNetwork:
            kind = .noNetwork
            title = L10n.tr("win.status.noNetwork")
            sub = L10n.tr("win.status.noNetworkSub")
            primaryTitle = L10n.tr("btn.cancel")
            primaryEnabled = true
        case .waitingForRetry(let attempt, _):
            kind = .reconnecting
            title = L10n.tr("win.status.reconnecting")
            sub = L10n.tr("status.waitingForRetry", attempt)
            primaryTitle = L10n.tr("btn.cancel")
            primaryEnabled = true
        case .disconnecting:
            kind = .disconnecting
            title = L10n.tr("win.status.disconnecting")
            sub = L10n.tr("win.status.disconnectingSub")
            primaryTitle = L10n.tr("win.status.disconnecting")
            primaryEnabled = false
        case .uncertain(_, let reason):
            kind = .uncertain
            title = L10n.tr("win.status.uncertain")
            sub = reason
            primaryTitle = L10n.tr("win.btn.checkService")
            primaryEnabled = true
        case .error(let err):
            kind = .error
            title = L10n.tr("win.status.error")
            sub = err.displayMessage
            primaryTitle = L10n.tr("win.btn.retry")
            primaryEnabled = true
            bannerActionMode = .checkService
        }

        lastStateKind = kind
        let isConnectedNow = vpn.state.isConnected
        view.setConnectionState(
            kind: kind,
            title: title,
            subtitle: sub,
            primaryButtonTitle: primaryTitle,
            primaryEnabled: primaryEnabled
        )
        view.setLogs(SecretSanitizer.sanitize(vpn.logBuffer.text))
        if !wasConnected && isConnectedNow && vpn.minimizeToTrayOnConnect {
            view.hideWindow()
        }
        wasConnected = isConnectedNow
    }
}
