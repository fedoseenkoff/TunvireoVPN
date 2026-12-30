# Архитектура Windows 11 x64

## Компоненты и разделение привилегий

| Модуль | Процесс | Ответственность |
|---|---|---|
| `Sources/OpenConnectCore/` | оба | Единые модели, `VPNController`, `SessionPolicyCalculator`, `IPAddressCodec`, `ProfileStore`, `ProfilePortability`, `SecretSanitizer`, `L10n`. Без зависимостей от Win32/GTK/XPC. |
| `Sources/CWindowsPlatform/` | оба | Узкие C-обёртки над Win32: Known Folders, DACL, `LockFileEx`, `ReplaceFileW`, `GetProcessTimes`, Credential Manager, безопасное чтение сертификатов, Named Pipe, SCM, IP Helper, монитор изменений сети. |
| `Sources/CWindowsUI/` | GUI | Unicode окно Win32, Common Controls, трей (`Shell_NotifyIconW` + `TaskbarCreated`), диалоги выбора файлов, `PostMessageW`-мост к `MainActor`, Per-Monitor V2 DPI. |
| `Sources/OpenConnectWindowsPlatform/` | оба | `WindowsProfilePersistence`, `WindowsCredentialStore`, `WindowsCertificateLoader`, `WindowsLoginItemService`, `WindowsPipeSessionClient`, `WindowsRouteInspector`, `WindowsDNSInspector`, `WindowsNRPTManager`, `WindowsNetworkJournalStore`, `WindowsCoexistenceExecutor`, `WindowsTunnelVerifier`, `WindowsNetworkMonitor`. |
| `Sources/OpenConnectWindowsAppLib/` | GUI | Фабрика зависимостей Windows (без скрытых заглушек), `WindowsApp` и `WindowsAppViewProtocol`. |
| `Sources/OpenConnectVPNWindows/` | GUI (обычный пользователь) | Точка входа без повышения привилегий, `SetDefaultDllDirectories` hardening, single-instance mutex. |
| `Sources/OpenConnectVPNWindowsHelper/` | Служба SCM (`TunvireoVPNService`) | Восстановление журнала на старте, Named Pipe сервер `\\.\pipe\TunvireoVPN.v1`, `WindowsHelperSessionCoordinator`, `libopenconnect-5.dll` + `wintun.dll`. |
| `Sources/COpenConnect/` | Служба | Стабильный C-интерфейс к `libopenconnect`: `openconnect_shim_win32.c` (`CRITICAL_SECTION`, `SecureZeroMemory`, `SOCKET`-канал отмены `OC_CMD_CANCEL`, приватный каталог временных сертификатов с перезаписью нулями). |
