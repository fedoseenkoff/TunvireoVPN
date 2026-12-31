import Foundation

/// Step 8 / LNX-11: XDG Autostart manager (`~/.config/autostart/com.fedoseenkoff.TunvireoVPN.desktop`)
/// implementing the shared `LoginItemServiceProtocol` for Ubuntu/GNOME desktop sessions.
/// Queries actual `systemd` helper unit status instead of hardcoding `.enabled`.
public final class LinuxAutostartManager: LoginItemServiceProtocol, @unchecked Sendable {
    public let autostartDirectoryURL: URL
    public let desktopFileURL: URL
    public let executablePath: String
    public let serviceStatusProvider: @Sendable () -> ServiceRegistrationStatus

    public static let desktopFileName = "com.fedoseenkoff.TunvireoVPN.desktop"
    public static let helperUnitName = "tunvireo-vpn-helper.service"

    public static func defaultAutostartDirectory(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> URL {
        if let xdg = environment["XDG_CONFIG_HOME"]?.trimmingCharacters(in: .whitespacesAndNewlines),
           !xdg.isEmpty,
           xdg.hasPrefix("/") {
            return URL(fileURLWithPath: xdg, isDirectory: true)
                .appendingPathComponent("autostart", isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config", isDirectory: true)
            .appendingPathComponent("autostart", isDirectory: true)
    }

    /// Probes the actual `systemd` unit status (`is-active` and `is-enabled`) without root privileges.
    public static func probeSystemdHelperStatus(
        unitName: String = helperUnitName,
        runner: LinuxCommandExecuting = LiveLinuxCommandRunner()
    ) -> ServiceRegistrationStatus {
        let systemctlPath = FileManager.default.isExecutableFile(atPath: "/usr/bin/systemctl")
            ? "/usr/bin/systemctl"
            : "/bin/systemctl"
        guard FileManager.default.isExecutableFile(atPath: systemctlPath) else {
            return .notFound
        }
        let activeRes = runner.run(executable: systemctlPath, arguments: ["is-active", unitName], timeoutSeconds: 2.0)
        if activeRes.launchError != nil || activeRes.timedOut || activeRes.hasReadError || activeRes.stdoutTruncated {
            return .error("systemctl недоступен или вывод неполный")
        }
        let activeText = activeRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if activeRes.exitCode == 0 && activeText == "active" {
            return .enabled
        }
        let enabledRes = runner.run(executable: systemctlPath, arguments: ["is-enabled", unitName], timeoutSeconds: 2.0)
        if enabledRes.launchError != nil || enabledRes.timedOut || enabledRes.hasReadError || enabledRes.stdoutTruncated {
            return .error("systemctl is-enabled вернул неполный вывод")
        }
        let enabledText = enabledRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        if enabledRes.exitCode == 0 && (enabledText == "enabled" || enabledText == "static") {
            return .enabled
        }
        if enabledText == "disabled" || activeText == "inactive" || activeText == "failed" {
            return .notRegistered
        }
        if activeRes.stderr.contains("could not be found") || enabledText == "not-found" {
            return .notFound
        }
        return .error("Состояние службы \(unitName) не подтверждено (\(activeText.isEmpty ? "unknown" : activeText))")
    }

    public init(
        autostartDirectoryURL: URL = LinuxAutostartManager.defaultAutostartDirectory(),
        executablePath: String = "/usr/bin/tunvireo-vpn",
        serviceStatusProvider: @escaping @Sendable () -> ServiceRegistrationStatus = {
            LinuxAutostartManager.probeSystemdHelperStatus()
        }
    ) {
        self.autostartDirectoryURL = autostartDirectoryURL
        self.desktopFileURL = autostartDirectoryURL.appendingPathComponent(Self.desktopFileName)
        self.executablePath = executablePath
        self.serviceStatusProvider = serviceStatusProvider
    }

    public func mainAppStatus() -> ServiceRegistrationStatus {
        guard FileManager.default.fileExists(atPath: desktopFileURL.path),
              let content = try? String(contentsOf: desktopFileURL, encoding: .utf8) else {
            return .notRegistered
        }
        if content.contains("Hidden=true") || content.contains("X-GNOME-Autostart-enabled=false") {
            return .notRegistered
        }
        return .enabled
    }

    public func setMainAppEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> {
        let fm = FileManager.default
        if !enabled {
            if fm.fileExists(atPath: desktopFileURL.path) {
                do {
                    try fm.removeItem(at: desktopFileURL)
                } catch {
                    return .failure(.unknown("Не удалось отключить автозапуск XDG: \(error.localizedDescription)"))
                }
            }
            return .success(.notRegistered)
        }

        guard executablePath.hasPrefix("/"),
              executablePath.rangeOfCharacter(from: .newlines) == nil,
              !executablePath.contains("\0") else {
            return .failure(.validationFailed("Недопустимый путь к исполняемому файлу для автозапуска"))
        }

        do {
            try fm.createDirectory(at: autostartDirectoryURL, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let quotedExec = executablePath.contains(" ") ? "\"\(executablePath.replacingOccurrences(of: "\"", with: "\\\""))\"" : executablePath
            let entry = """
            [Desktop Entry]
            Type=Application
            Name=Tunvireo VPN
            Comment=Secure Access. Flexible Routing.
            Comment[ru]=Безопасный доступ. Гибкая маршрутизация.
            Exec=\(quotedExec)
            Icon=com.fedoseenkoff.TunvireoVPN
            Terminal=false
            Categories=Network;
            X-GNOME-Autostart-enabled=true
            """
            try (entry + "\n").write(to: desktopFileURL, atomically: true, encoding: .utf8)
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: desktopFileURL.path)
            return .success(.enabled)
        } catch {
            return .failure(.unknown("Не удалось включить автозапуск XDG: \(error.localizedDescription)"))
        }
    }

    public func helperDaemonStatus() -> ServiceRegistrationStatus {
        serviceStatusProvider()
    }

    public func setHelperDaemonEnabled(_ enabled: Bool) -> Result<ServiceRegistrationStatus, VPNError> {
        .failure(.helperUnavailable("Управление системной службой systemd выполняется при установке пакета (systemctl)."))
    }
}
