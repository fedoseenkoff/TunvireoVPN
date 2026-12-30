#Requires -Version 7.0
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Write-Host "=== Tunvireo VPN Windows x64 Toolchain Probe ==="
Write-Host "OS: $([System.Environment]::OSVersion.VersionString)"
Write-Host "Arch: $env:PROCESSOR_ARCHITECTURE"

try {
    $sac = Get-ItemPropertyValue "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy" -Name VerifiedAndReputablePolicyState -ErrorAction Stop
    Write-Host "Smart App Control VerifiedAndReputablePolicyState: $sac"
} catch {
    Write-Host "Smart App Control status unavailable: $($_.Exception.Message)"
}

$failed = 0

# Swift
$swiftCmd = Get-Command swift -ErrorAction SilentlyContinue
if (-not $swiftCmd) {
    $fallbackSwift = "$env:LOCALAPPDATA\Programs\Swift\Toolchains\6.4.4+Asserts\usr\bin\swift.exe"
    if (Test-Path $fallbackSwift) { $swiftExe = $fallbackSwift } else { $swiftExe = $null }
} else {
    $swiftExe = $swiftCmd.Source
}
if ($swiftExe) {
    Write-Host "Swift: $swiftExe"
    $sig = Get-AuthenticodeSignature $swiftExe
    Write-Host "  Signature: $($sig.Status)"
    & $swiftExe --version 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "swift.exe failed with exit code $LASTEXITCODE (if Smart App Control is ON, unsigned swift.exe is blocked with 0xC0E90002)."
        $failed = 1
    }
} else {
    Write-Warning "Swift toolchain not found."
    $failed = 1
}

# MSVC vcvars64.bat
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = if (Test-Path $vswhere) { & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath } else { "" }
$vcvars = Join-Path "${vsPath}" "VC/Auxiliary/Build/vcvars64.bat"
if (Test-Path $vcvars) {
    Write-Host "MSVC vcvars64.bat: OK ($vcvars)"
} else {
    Write-Warning "MSVC Build Tools vcvars64.bat not found."
    $failed = 1
}

# Signed WiX CLI v7
$wixCommand = Get-Command wix.exe -ErrorAction SilentlyContinue
$wixExe = if ($wixCommand) { $wixCommand.Source } else { Join-Path $env:ProgramFiles "WiX Toolset v7.0/bin/wix.exe" }
if (Test-Path $wixExe) {
    $wixVer = & $wixExe --version 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "WiX v7: OK ($wixVer)"
    } else {
        Write-Warning "WiX v7 failed with exit code $LASTEXITCODE"
        $failed = 1
    }
} else {
    Write-Warning "Signed WiX v7 not found at $wixExe"
    $failed = 1
}

# Vendor libopenconnect & wintun
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$ocDll = Join-Path $repoRoot "Vendor\windows\openconnect\bin\libopenconnect-5.dll"
$ocLib = Join-Path $repoRoot "Vendor\windows\openconnect\lib\openconnect.lib"
$ocHdr = Join-Path $repoRoot "Vendor\windows\openconnect\include\openconnect.h"
$wintun = Join-Path $repoRoot "Vendor\windows\wintun\wintun.dll"

foreach ($f in @($ocDll, $ocLib, $ocHdr, $wintun)) {
    if (Test-Path $f) {
        $h = (Get-FileHash $f -Algorithm SHA256).Hash
        Write-Host "OK: $f ($h)"
    } else {
        Write-Warning "Missing vendor asset: $f"
        $failed = 1
    }
}

exit $failed
