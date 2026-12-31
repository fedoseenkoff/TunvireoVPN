import SwiftUI
import AppKit
import TunvireoVPNCore

struct CredentialPromptView: View {
    let request: CredentialPromptRequest
    let onSubmit: (CredentialPromptResponse) -> Void
    let onCancel: () -> Void

    @State private var password: String = ""
    @State private var newPassword: String = ""
    @State private var confirmPassword: String = ""
    @State private var otpCode: String = ""
    @State private var savePassword: Bool
    @State private var revealPasswords: Bool = false
    @State private var localError: String?

    init(
        request: CredentialPromptRequest,
        onSubmit: @escaping (CredentialPromptResponse) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.request = request
        self.onSubmit = onSubmit
        self.onCancel = onCancel
        _savePassword = State(initialValue: request.defaultSavePassword)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(titleText)
                .font(.headline)

            VStack(alignment: .leading, spacing: 2) {
                let serverKey = request.isAdditionalServer ? "auth.prompt.subtitle.serverAdditional" : "auth.prompt.subtitle.server"
                Text(L10n.tr(serverKey, request.server))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if !request.username.isEmpty || !request.authGroup.isEmpty {
                    let parts = [
                        request.username.isEmpty ? nil : L10n.tr("auth.prompt.subtitle.user", request.username),
                        request.authGroup.isEmpty ? nil : L10n.tr("auth.prompt.subtitle.group", request.authGroup)
                    ].compactMap { $0 }
                    Text(parts.joined(separator: " • "))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if let displayMsg = localError ?? request.message, !displayMsg.isEmpty {
                Text(displayMsg)
                    .font(.caption)
                    .foregroundStyle((localError != nil || request.isError) ? .red : .secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            switch request.mode {
            case .otp:
                VStack(alignment: .leading, spacing: 4) {
                    Text(L10n.tr("auth.prompt.field.otp"))
                        .font(.caption)
                    TextField(L10n.tr("auth.prompt.field.otp"), text: $otpCode)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(submit)
                }
            case .password:
                VStack(alignment: .leading, spacing: 4) {
                    Text(L10n.tr("auth.prompt.field.password"))
                        .font(.caption)
                    HStack(spacing: 6) {
                        if revealPasswords {
                            TextField(L10n.tr("auth.prompt.field.password"), text: $password)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit(submit)
                        } else {
                            SecureField(L10n.tr("auth.prompt.field.password"), text: $password)
                                .textFieldStyle(.roundedBorder)
                                .onSubmit(submit)
                        }
                        Button {
                            revealPasswords.toggle()
                        } label: {
                            Image(systemName: revealPasswords ? "eye.slash" : "eye")
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(L10n.tr(revealPasswords ? "win.tooltip.hidePassword" : "win.tooltip.showPassword"))
                    }
                }
            case .passwordChange:
                VStack(alignment: .leading, spacing: 8) {
                    secretRow(label: L10n.tr("auth.prompt.field.currentPassword"), text: $password)
                    secretRow(label: L10n.tr("auth.prompt.field.newPassword"), text: $newPassword)
                    secretRow(label: L10n.tr("auth.prompt.field.confirmPassword"), text: $confirmPassword)
                    Toggle(L10n.tr(revealPasswords ? "win.tooltip.hidePassword" : "win.tooltip.showPassword"), isOn: $revealPasswords)
                        .toggleStyle(.checkbox)
                        .font(.caption)
                }
            }

            if request.allowSavePassword {
                Toggle(L10n.tr("auth.prompt.checkbox.savePassword"), isOn: $savePassword)
                    .toggleStyle(.checkbox)
            }

            HStack {
                Spacer()
                Button(L10n.tr("btn.cancel")) {
                    wipeFields()
                    onCancel()
                }
                .keyboardShortcut(.cancelAction)

                Button(submitButtonTitle) {
                    submit()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
            .padding(.top, 4)
        }
        .padding(18)
        .frame(width: 390)
    }

    @ViewBuilder
    private func secretRow(label: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.caption)
            if revealPasswords {
                TextField(label, text: text)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit(submit)
            } else {
                SecureField(label, text: text)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit(submit)
            }
        }
    }

    private var titleText: String {
        switch request.mode {
        case .password: return L10n.tr("auth.prompt.title.password")
        case .otp: return L10n.tr("auth.prompt.title.otp")
        case .passwordChange: return L10n.tr("auth.prompt.title.passwordChange")
        }
    }

    private var submitButtonTitle: String {
        switch request.mode {
        case .passwordChange: return L10n.tr("auth.prompt.btn.changePassword")
        case .password, .otp: return L10n.tr("auth.prompt.btn.submit")
        }
    }

    private func submit() {
        if request.mode == .passwordChange {
            if newPassword.isEmpty {
                localError = L10n.tr("auth.prompt.error.emptyNewPassword")
                return
            }
            if newPassword != confirmPassword {
                localError = L10n.tr("auth.prompt.error.mismatch")
                return
            }
        }
        localError = nil
        let resp = CredentialPromptResponse(
            vpnPassword: request.mode == .otp ? nil : password,
            newPassword: request.mode == .passwordChange ? newPassword : nil,
            confirmNewPassword: request.mode == .passwordChange ? confirmPassword : nil,
            otp: request.mode == .otp ? otpCode : nil,
            savePassword: request.allowSavePassword && savePassword,
            cancelled: false
        )
        wipeFields()
        onSubmit(resp)
    }

    private func wipeFields() {
        password = ""
        newPassword = ""
        confirmPassword = ""
        otpCode = ""
    }
}

@MainActor
final class MacCredentialPromptPresenter {
    static let shared = MacCredentialPromptPresenter()
    private var activePanel: NSPanel?
    private var activePanelDelegate: PanelCloseDelegate?
    private var activeContinuation: CheckedContinuation<CredentialPromptResponse?, Never>?

    func prompt(request: CredentialPromptRequest) async -> CredentialPromptResponse? {
        closeActivePanel()
        return await withCheckedContinuation { continuation in
            self.activeContinuation = continuation
            let view = CredentialPromptView(
                request: request,
                onSubmit: { [weak self] response in
                    self?.finish(with: response)
                },
                onCancel: { [weak self] in
                    self?.finish(with: .cancelledResponse())
                }
            )
            let hosting = NSHostingView(rootView: view)
            let panel = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: 390, height: request.mode == .passwordChange ? 350 : 250),
                styleMask: [.titled, .closable],
                backing: .buffered,
                defer: false
            )
            panel.contentView = hosting
            panel.level = .floating
            panel.isReleasedWhenClosed = false
            panel.center()
            let closeDelegate = PanelCloseDelegate { [weak self] in
                self?.finish(with: .cancelledResponse())
            }
            self.activePanelDelegate = closeDelegate
            panel.delegate = closeDelegate
            self.activePanel = panel
            NSApp.setActivationPolicy(.regular)
            NSApp.activate(ignoringOtherApps: true)
            panel.makeKeyAndOrderFront(nil)
        }
    }

    func closeActivePanel() {
        finish(with: .cancelledResponse())
    }

    private func finish(with response: CredentialPromptResponse?) {
        let panel = activePanel
        activePanel = nil
        panel?.delegate = nil
        activePanelDelegate = nil
        panel?.orderOut(nil)
        panel?.close()

        let cont = activeContinuation
        activeContinuation = nil
        cont?.resume(returning: response)
    }
}

private final class PanelCloseDelegate: NSObject, NSWindowDelegate {
    let onClose: @MainActor () -> Void
    init(onClose: @escaping @MainActor () -> Void) { self.onClose = onClose }
    func windowWillClose(_ notification: Notification) {
        MainActor.assumeIsolated { onClose() }
    }
}
