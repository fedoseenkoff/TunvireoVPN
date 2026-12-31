# Цифровая подпись Tunvireo VPN (Windows)

Скрипт [Packaging/windows/build.ps1](../../Packaging/windows/build.ps1) поддерживает подпись Authenticode для собственных исполняемых файлов и MSI-инсталлятора.

## Какие файлы подписываются

1. `TunvireoVPNWindows.exe` — графический клиент (до упаковки в MSI и до генерации `Legal\SBOM.spdx.json`, чтобы SHA-256 в инвентаре соответствовал подписанному файлу).
2. `TunvireoVPNWindowsHelper.exe` — привилегированная служба `TunvireoVPNService` (также до генерации `SBOM.spdx.json`).
3. `TunvireoVPN-<version>-x64.msi` — пакет установщика Windows Installer (после `wix build`).

Сторонние библиотеки (`wintun.dll`, DLL из OpenConnect/GnuTLS/MinGW и Swift runtime) не переподписываются скриптом: они сохраняют исходные подписи/контрольные суммы и учитываются в `Legal\SBOM.spdx.json`.

## Зачем нужна подпись

- **Windows SmartScreen и UAC:** вместо предупреждения «Неизвестный издатель» пользователь видит проверенное имя издателя.
- **Корпоративное развёртывание:** политики AppLocker / WDAC могут разрешать запуск только подписанных бинарников и служб.
- **Защита Named Pipe IPC:** в `WindowsPipeSessionClient` предусмотрен параметр `requireValidSignature` (выполняет `WinVerifyTrust` над исполняемым файлом службы). Для неподписанных dev-сборок он по умолчанию выключен (`false`), а для подписанных релизов его можно включить.

## Варианты сертификата для публичного релиза

| Вариант | Как хранится ключ | SmartScreen | Подходит для |
|---|---|---|---|
| **Microsoft Artifact Signing (Azure Trusted Signing)** | Облачный сервис Microsoft (без USB-токена) | Быстрое формирование репутации | CI/CD (GitHub Actions), независимые разработчики и компании в поддерживаемых регионах |
| **EV Code Signing** (DigiCert, Sectigo, GlobalSign, SSL.com) | Аппаратный USB-токен FIPS 140-2 Level 2+ или облачный HSM | Высокая репутация с первого выпуска (зависит от актуальной политики Microsoft) | Публичные релизы с минимальным трением при установке |
| **OV Code Signing** (те же УЦ) | USB-токен FIPS 140-2 Level 2+ или облачный HSM | Репутация накапливается по мере установок | Обычные релизы, корпоративное распространение |

По требованиям CA/B Forum коммерческие сертификаты OV/EV больше не выдаются в виде свободно экспортируемого `.pfx` с обычным файлом ключа — ключ защищается аппаратным токеном или HSM.

### Microsoft Artifact Signing (Trusted Signing)

Для облачной подписи через `signtool.exe` используется библиотека `Azure.CodeSigning.Dlib.dll` и JSON-метаданные учётной записи Artifact Signing:

```powershell
signtool.exe sign /v /fd SHA256 /tr http://timestamp.acs.microsoft.com /td SHA256 `
  /dlib "C:\path\to\Azure.CodeSigning.Dlib.dll" `
  /dmdf "C:\path\to\metadata.json" `
  "build\windows\TunvireoVPN-$((Get-Content -Raw VERSION).Trim())-x64.msi"
```

То же самое применяется к `TunvireoVPNWindows.exe` и `TunvireoVPNWindowsHelper.exe` перед упаковкой.

## Сборка с подписью через `build.ps1`

`build.ps1` автоматически ищет `signtool.exe` в `PATH`, а если не находит — берёт самую свежую версию из `C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe`.

### 1. Из хранилища сертификатов Windows / EV USB-токена / HSM

```powershell
pwsh -NoProfile -File Packaging/windows/build.ps1 `
  -Configuration Release -Architecture x64 `
  -SignCertThumbprint "THUMBPRINT_SHA1" `
  -TimestampUrl "http://timestamp.digicert.com"
```

Если сертификат установлен в хранилище компьютера (`LocalMachine\My`), добавьте ключ `-SignMachineStore` (передаёт `/sm` в `signtool`).

### 2. Из PFX-файла (только для внутренних/тестовых сертификатов)

Не передавайте пароль в истории команд или в репозитории — используйте переменную окружения:

```powershell
$env:TUNVIREO_SIGN_PFX_PASSWORD = Read-Host -AsSecureString | ConvertFrom-SecureString -AsPlainText
pwsh -NoProfile -File Packaging/windows/build.ps1 `
  -Configuration Release -Architecture x64 `
  -SignPfxPath "C:\certs\tunvireo-dev.pfx" `
  -TimestampUrl "http://timestamp.digicert.com"
Remove-Item Env:\TUNVIREO_SIGN_PFX_PASSWORD
```

`build.ps1` маскирует значение `/p` при выводе команды в консоль.

## Бесплатный самоподписанный сертификат для тестовой VM

Этот вариант подходит **только** для внутренней отладки на вашем стенде (на чужих ПК без установки корня доверия Windows всё равно покажет предупреждение):

```powershell
# 1. Создать сертификат подписи кода (локально)
$cert = New-SelfSignedCertificate `
  -Type CodeSigningCert `
  -Subject "CN=Tunvireo VPN Dev Test" `
  -KeyAlgorithm RSA -KeyLength 3072 `
  -CertStoreLocation "Cert:\CurrentUser\My" `
  -NotAfter (Get-Date).AddYears(1)

# 2. Экспортировать ТОЛЬКО публичную часть (.cer) для тестовой VM
Export-Certificate -Cert $cert -FilePath "C:\temp\tunvireo-dev-test.cer"

# 3. На тестовой VM (от имени администратора) добавить доверие к тестовому .cer
Import-Certificate -FilePath "C:\temp\tunvireo-dev-test.cer" -CertStoreLocation "Cert:\LocalMachine\Root"
Import-Certificate -FilePath "C:\temp\tunvireo-dev-test.cer" -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher"

# 4. Собрать и подписать пакет
pwsh -NoProfile -File Packaging/windows/build.ps1 `
  -Configuration Release -Architecture x64 `
  -SignCertThumbprint $cert.Thumbprint `
  -TimestampUrl "" `
  -SkipSignVerify
```

Для реальных релизов всегда используйте метку времени RFC 3161 (`-TimestampUrl "http://timestamp.digicert.com"`) и **не** передавайте `-SkipSignVerify`.

## Проверка подписи

```powershell
signtool.exe verify /pa /v "build\windows\TunvireoVPN-$((Get-Content -Raw VERSION).Trim())-x64.msi"
Get-AuthenticodeSignature "build\windows\TunvireoVPN-$((Get-Content -Raw VERSION).Trim())-x64.msi" | Format-List Status, StatusMessage, SignerCertificate
```

## Другие платформы (кратко)

- **macOS:** требуется сертификат `Developer ID Application` из Apple Developer Program (`SIGN_IDENTITY="Developer ID Application: ..." bash build_app.sh`), затем нотаризация через `xcrun notarytool` и `xcrun stapler`.
- **Ubuntu (`.deb`):** пакеты распространяются через APT-репозиторий с GPG-подписью файла `InRelease`/`Release.gpg` (опционально `debsigs`).
