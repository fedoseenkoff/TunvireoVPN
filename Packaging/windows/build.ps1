#Requires -Version 7.0
param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",
    [ValidateSet("x64")]
    [string]$Architecture = "x64",
    [string]$Version = "",
    [int]$BuildNumber = 0,
    [string]$SignCertThumbprint = "",
    [string]$SignPfxPath = "",
    [string]$SignPfxPassword = "",
    [switch]$SignMachineStore,
    [string]$SignDescription = "Tunvireo VPN",
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [switch]$SkipSignVerify
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$env:Path = $env:Path + ";" + [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
if (-not $env:SDKROOT) {
    $env:SDKROOT = [System.Environment]::GetEnvironmentVariable("SDKROOT","Machine")
    if (-not $env:SDKROOT) { $env:SDKROOT = [System.Environment]::GetEnvironmentVariable("SDKROOT","User") }
}

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
if (-not $Version) {
    $verFile = Join-Path $repoRoot "VERSION"
    $Version = if (Test-Path $verFile) { (Get-Content -Raw $verFile).Trim() } else { "1.0.0" }
}
$verParts = $Version.Split('.')
while ($verParts.Count -lt 3) { $verParts += "0" }
$msiVersion = "$($verParts[0]).$($verParts[1]).$($verParts[2]).$BuildNumber"
$stageDir = Join-Path $repoRoot "build\windows\stage-$Configuration-$Architecture"
$msiOut = Join-Path $repoRoot "build\windows\TunvireoVPN-$Version-$Architecture.msi"
$wixCommand = Get-Command wix.exe -ErrorAction SilentlyContinue
$wixExe = if ($wixCommand) { $wixCommand.Source } else { Join-Path $env:ProgramFiles "WiX Toolset v7.0/bin/wix.exe" }
$swiftCfg = $Configuration.ToLowerInvariant()

function Invoke-Checked {
    param(
        [string]$File,
        [string[]]$CommandArgs,
        [string[]]$RedactAfter = @()
    )
    $displayArgs = @()
    $redactNext = $false
    foreach ($arg in $CommandArgs) {
        if ($redactNext) {
            $displayArgs += "***"
            $redactNext = $false
            continue
        }
        $displayArgs += $arg
        if ($RedactAfter -contains $arg) {
            $redactNext = $true
        }
    }
    Write-Host ">> $File $($displayArgs -join ' ')"
    & $File @CommandArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code ${LASTEXITCODE}: $File"
    }
}

function Resolve-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $kitsRoot = "C:\Program Files (x86)\Windows Kits\10\bin"
    if (Test-Path $kitsRoot) {
        $found = Get-ChildItem $kitsRoot -Directory |
            Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName "x64\signtool.exe" } |
            Where-Object { Test-Path $_ } |
            Select-Object -First 1
        if ($found) { return $found }
    }
    throw "signtool.exe not found in PATH or Windows 10/11 SDK."
}

function Invoke-CodeSign {
    param([string]$TargetPath)
    if ($SignCertThumbprint -and $SignPfxPath) {
        throw "Specify either -SignCertThumbprint or -SignPfxPath, not both."
    }
    if (-not $SignCertThumbprint -and -not $SignPfxPath) { return }

    $signtoolExe = Resolve-SignTool
    $signArgs = @("sign", "/fd", "SHA256", "/d", $SignDescription)
    if ($SignCertThumbprint) {
        $signArgs += @("/sha1", $SignCertThumbprint)
        if ($SignMachineStore) { $signArgs += "/sm" }
    } else {
        if (-not (Test-Path $SignPfxPath)) {
            throw "PFX file not found: $SignPfxPath"
        }
        $signArgs += @("/f", $SignPfxPath)
        $resolvedPfxPassword = if ($SignPfxPassword) { $SignPfxPassword } else { $env:TUNVIREO_SIGN_PFX_PASSWORD }
        if ($resolvedPfxPassword) {
            $signArgs += @("/p", $resolvedPfxPassword)
        }
    }
    if ($TimestampUrl) {
        $signArgs += @("/tr", $TimestampUrl, "/td", "SHA256")
    }
    $signArgs += $TargetPath

    Invoke-Checked $signtoolExe $signArgs -RedactAfter @("/p")
    if (-not $SkipSignVerify) {
        Invoke-Checked $signtoolExe @("verify", "/pa", "/v", $TargetPath)
    }
}

Push-Location $repoRoot
try {
    & "$PSScriptRoot/prepare_dependencies.ps1"
    $resScript = Join-Path $PSScriptRoot "generate_resources.ps1"
    $resFile = Join-Path $PSScriptRoot "resources\TunvireoVPN.res"
    $helperResFile = Join-Path $PSScriptRoot "resources\TunvireoVPNHelper.res"
    $bannerBmp = Join-Path $PSScriptRoot "resources\WixBanner.bmp"
    $dialogBmp = Join-Path $PSScriptRoot "resources\WixDialog.bmp"
    $resVersionStamp = Join-Path $PSScriptRoot "resources\TunvireoVPN.version"
    $srcIcon = Join-Path $repoRoot "Packaging\linux\com.fedoseenkoff.TunvireoVPN.png"
    $verFile = Join-Path $repoRoot "VERSION"
    $currentStamp = if (Test-Path $resVersionStamp) { (Get-Content -Raw $resVersionStamp).Trim() } else { "" }
    $needsRegen = (-not (Test-Path $resFile)) -or
        (-not (Test-Path $helperResFile)) -or
        (-not (Test-Path $bannerBmp)) -or
        (-not (Test-Path $dialogBmp)) -or
        ($currentStamp -ne $msiVersion) -or
        ((Get-Item $srcIcon).LastWriteTimeUtc -gt (Get-Item $resFile).LastWriteTimeUtc) -or
        ((Get-Item $resScript).LastWriteTimeUtc -gt (Get-Item $resFile).LastWriteTimeUtc) -or
        ((Test-Path $verFile) -and ((Get-Item $verFile).LastWriteTimeUtc -gt (Get-Item $resFile).LastWriteTimeUtc))
    if ($needsRegen) {
        Invoke-Checked "powershell.exe" @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $resScript, "-Version", $msiVersion)
    }

    Invoke-Checked "swift" @("build", "-c", $swiftCfg, "--product", "TunvireoVPNWindows", "-Xswiftc", "-strict-concurrency=complete")
    Invoke-Checked "swift" @("build", "-c", $swiftCfg, "--product", "TunvireoVPNWindowsHelper", "-Xswiftc", "-strict-concurrency=complete")

    $binPath = (& swift build -c $swiftCfg --show-bin-path).Trim()
    if (-not (Test-Path $binPath)) {
        throw "Swift bin path not found: $binPath"
    }
    Write-Host "Swift bin path: $binPath"

    if (Test-Path $stageDir) {
        $resolvedStage = (Resolve-Path -LiteralPath $stageDir).Path
        $expectedStage = [IO.Path]::GetFullPath([string]$stageDir)
        if ($resolvedStage -ne $expectedStage -or (Get-Item -LiteralPath $resolvedStage).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
            throw "Unexpected staging directory: $resolvedStage"
        }
        Remove-Item -LiteralPath $resolvedStage -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

    Copy-Item (Join-Path $binPath "TunvireoVPNWindows.exe") $stageDir -Force
    Copy-Item (Join-Path $binPath "TunvireoVPNWindowsHelper.exe") $stageDir -Force
    Copy-Item (Join-Path $repoRoot "Vendor\windows\openconnect\bin\*.dll") $stageDir -Force
    Copy-Item (Join-Path $repoRoot "Vendor\windows\wintun\wintun.dll") $stageDir -Force

    # Copy Swift runtime DLLs so MSI runs on clean Windows 11 without Swift SDK installed
    $swiftRuntimesRoot = Join-Path $env:LOCALAPPDATA "Programs\Swift\Runtimes"
    if (Test-Path $swiftRuntimesRoot) {
        $swiftVersionOutput = (& swift --version | Out-String)
        if ($swiftVersionOutput -notmatch 'Swift version (\d+\.\d+\.\d+)') { throw "Swift runtime version cannot be determined" }
        $latestRuntimeBin = Join-Path $swiftRuntimesRoot "$($Matches[1])/usr/bin"
        if ($latestRuntimeBin -and (Test-Path $latestRuntimeBin)) {
            Write-Host "Staging Swift runtime DLLs from: $latestRuntimeBin"
            Copy-Item (Join-Path $latestRuntimeBin "*.dll") $stageDir -Force
        } else { throw "Matching Swift runtime not found: $latestRuntimeBin" }
    } else { throw "Swift runtime directory not found" }

    # Copy only the current TunvireoVPN localized resource bundle (en/ru/zh-Hans/tr/de .lproj)
    Get-ChildItem $binPath -Directory | Where-Object {
        $_.Name -eq "TunvireoVPN_OpenConnectCore.bundle" -or $_.Name -eq "TunvireoVPN_OpenConnectCore.resources"
    } | ForEach-Object {
        Copy-Item $_.FullName -Destination $stageDir -Recurse -Force
    }

    $requiredLocales = @("en.lproj", "ru.lproj", "zh-Hans.lproj", "tr.lproj", "de.lproj")
    foreach ($lproj in $requiredLocales) {
        $foundStrings = Get-ChildItem $stageDir -Recurse -File -Filter "Localizable.strings" | Where-Object { $_.Directory.Name -eq $lproj }
        if (-not $foundStrings) {
            throw "Missing localized $lproj/Localizable.strings in staging directory ($stageDir)"
        }
    }

    if ($SignCertThumbprint -or $SignPfxPath) {
        foreach ($name in @("TunvireoVPNWindows.exe", "TunvireoVPNWindowsHelper.exe")) {
            Invoke-CodeSign (Join-Path $stageDir $name)
        }
    }
    Set-Content -LiteralPath (Join-Path $stageDir "AppVersion.txt") -Value $Version -Encoding utf8NoBOM

    Invoke-Checked "python" @((Join-Path $repoRoot "scripts\package_licenses.py"), "--stage", $stageDir, "--destination", (Join-Path $stageDir "Legal"), "--platform", "windows")
    Invoke-Checked "python" @((Join-Path $repoRoot "scripts\verify_package.py"), "--stage", $stageDir, "--legal", (Join-Path $stageDir "Legal"), "--platform", "windows")

    $wxs = Join-Path $PSScriptRoot "TunvireoVPN.wxs"
    $iconPath = Join-Path $PSScriptRoot "resources\TunvireoVPN.ico"
    $licenseRtfPath = Join-Path $PSScriptRoot "resources\License.rtf"
    if (-not (Test-Path $licenseRtfPath)) {
        throw "Installer license file not found: $licenseRtfPath"
    }
    New-Item -ItemType Directory -Force -Path (Split-Path $msiOut) | Out-Null
    Invoke-Checked $wixExe @(
        "build", $wxs,
        "-arch", $Architecture,
        "-ext", "WixToolset.UI.wixext",
        "-d", "StageDir=$stageDir",
        "-d", "IconPath=$iconPath",
        "-d", "LicenseRtfPath=$licenseRtfPath",
        "-d", "BannerBmpPath=$bannerBmp",
        "-d", "DialogBmpPath=$dialogBmp",
        "-d", "ProductVersion=$msiVersion",
        "-o", $msiOut
    )

    if ($SignCertThumbprint -or $SignPfxPath) {
        Invoke-CodeSign $msiOut
    }

    $hash = (Get-FileHash $msiOut -Algorithm SHA256).Hash
    "$hash  $(Split-Path -Leaf $msiOut)" | Set-Content -Encoding UTF8 (Join-Path (Split-Path $msiOut) "SHA256SUMS.txt")
    Write-Host "MSI built: $msiOut (SHA-256: $hash)"
} finally {
    Pop-Location
}
