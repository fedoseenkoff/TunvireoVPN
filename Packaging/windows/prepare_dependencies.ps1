#Requires -Version 7.0
param(
    [string]$InstallerPath = "",
    [string]$SourceArchivePath = "",
    [string]$WintunArchivePath = ""
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
$vendor = Join-Path $root "Vendor/windows/openconnect"
$manifest = Join-Path $PSScriptRoot "dependencies/SHA256SUMS.txt"
$expected = & "$PSScriptRoot/dependencies/read_manifest.ps1"
function Test-DependencyHash([string]$Path, [string]$Hash) {
    (Test-Path -LiteralPath $Path -PathType Leaf) -and ((Get-FileHash -LiteralPath $Path).Hash -eq $Hash)
}
function Get-VerifiedDownload([string]$Path, [string[]]$Urls, [string]$Hash) {
    if (Test-Path -LiteralPath $Path) {
        if (-not (Test-DependencyHash $Path $Hash)) { throw "Unexpected SHA-256 for $Path" }
        return
    }

    $partial = "$Path.$([guid]::NewGuid()).part"
    try {
        foreach ($url in $Urls) {
            try {
                Invoke-WebRequest -Uri $url -OutFile $partial -TimeoutSec 90 -ErrorAction Stop
            } catch {
                Write-Warning "Download failed from $url"
                continue
            }
            if (-not (Test-DependencyHash $partial $Hash)) { throw "Unexpected SHA-256 from $url" }
            Move-Item -LiteralPath $partial -Destination $Path
            return
        }
        throw "All download sources failed for $Path"
    } finally {
        Remove-Item -LiteralPath $partial -Force -ErrorAction SilentlyContinue
    }
}
$cache = Join-Path $root "build/downloads"
New-Item -ItemType Directory -Force $cache, "$vendor/bin", "$vendor/include", "$vendor/lib", "$root/Vendor/windows/wintun" | Out-Null
$installerDlls = @($expected.Keys | Where-Object { $_ -ne "wintun.dll" })
$missing = @($installerDlls | Where-Object { -not (Test-DependencyHash "$vendor/bin/$_" $expected[$_]) })
if ($missing.Count) {
    if (-not $InstallerPath) { $InstallerPath = Join-Path $cache "openconnect-gui-1.6.2-win64.exe" }
    Get-VerifiedDownload $InstallerPath @(
        "https://www.infradead.org/openconnect-gui/download/openconnect-gui-1.6.2-win64.exe"
        "https://gitlab.com/api/v4/projects/12274423/jobs/7036542135/artifacts/build/openconnect-gui-1.6.2-win64.exe"
    ) "DE08D8968E40E219932D01025521F879178EC99246802DB488C0FDAC9FCEF11A"
    $sevenZip = Get-Command 7z.exe -ErrorAction SilentlyContinue
    $sevenZipPath = if ($sevenZip) { $sevenZip.Source } else { Join-Path $env:ProgramFiles "7-Zip/7z.exe" }
    if (-not (Test-Path $sevenZipPath)) { throw "7-Zip is required to extract the verified installer" }
    $extract = Join-Path $cache ([guid]::NewGuid().ToString())
    New-Item -ItemType Directory $extract | Out-Null
    try {
        & $sevenZipPath e $InstallerPath "-o$extract" @installerDlls -y | Out-Host
        if ($LASTEXITCODE) { throw "Dependency extraction failed" }
        foreach ($name in $installerDlls) {
            if (-not (Test-DependencyHash "$extract/$name" $expected[$name])) { throw "Unexpected hash for extracted $name" }
        }
        foreach ($name in $installerDlls) { Copy-Item -LiteralPath "$extract/$name" -Destination "$vendor/bin/$name" -Force }
    } finally {
        Remove-Item -LiteralPath $extract -Recurse -Force -ErrorAction SilentlyContinue
    }
}
$headerHash = "72E540494E210B2A31E697CFF97E5F0F1BEA5CB1D7F4A146732DA984335F8CBF"
if (-not (Test-DependencyHash "$vendor/include/openconnect.h" $headerHash)) {
    if (-not $SourceArchivePath) { $SourceArchivePath = Join-Path $cache "openconnect-9.12.tar.gz" }
    Get-VerifiedDownload $SourceArchivePath @(
        "https://www.infradead.org/openconnect/download/openconnect-9.12.tar.gz"
        "https://distfiles.macports.org/openconnect/openconnect-9.12.tar.gz"
    ) "A2BEDCE3AA4DFE75E36E407E48E8E8BC91D46DEF5335AC9564FBF91BD4B2413E"
    & tar.exe -xf $SourceArchivePath -C $cache openconnect-9.12/openconnect.h
    if ($LASTEXITCODE) { throw "Header extraction failed" }
    $header = Join-Path $cache "openconnect-9.12/openconnect.h"
    # The vendor snapshot uses identical contents with Windows line endings.
    $headerText = [IO.File]::ReadAllText($header).Replace("`r`n", "`n").Replace("`n", "`r`n")
    [IO.File]::WriteAllText("$vendor/include/openconnect.h", $headerText, [Text.UTF8Encoding]::new($false))
    if (-not (Test-DependencyHash "$vendor/include/openconnect.h" $headerHash)) {
        # Some archives retain the upstream LF form.
        Copy-Item $header "$vendor/include/openconnect.h" -Force
        if (-not (Test-DependencyHash "$vendor/include/openconnect.h" $headerHash)) { throw "Unexpected OpenConnect header hash" }
    }
}
Copy-Item "$PSScriptRoot/dependencies/distributor-LICENSE.txt" "$vendor/LICENSE.txt" -Force
Copy-Item $manifest "$vendor/SHA256SUMS.txt" -Force
# Wintun is redistributed under its official prebuilt binary license. Obtain
# the original signed DLL separately from the verified release archive.
$wintunTargetBin = "$vendor/bin/wintun.dll"
$wintunTargetCopy = "$root/Vendor/windows/wintun/wintun.dll"
if (-not (Test-DependencyHash $wintunTargetBin $expected["wintun.dll"]) -or -not (Test-DependencyHash $wintunTargetCopy $expected["wintun.dll"])) {
    if (-not $WintunArchivePath) { $WintunArchivePath = Join-Path $cache "wintun-0.14.1.zip" }
    Get-VerifiedDownload $WintunArchivePath @(
        "https://www.wintun.net/builds/wintun-0.14.1.zip"
        "https://pkgs.netbird.io/wintun/wintun-0.14.1.zip"
    ) "07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51"
    $wintunExtract = Join-Path $cache ([guid]::NewGuid().ToString())
    try {
        Expand-Archive -LiteralPath $WintunArchivePath -DestinationPath $wintunExtract
        $wintunDll = Join-Path $wintunExtract "wintun/bin/amd64/wintun.dll"
        if (-not (Test-DependencyHash $wintunDll $expected["wintun.dll"])) { throw "Unexpected official Wintun DLL hash" }
        Copy-Item -LiteralPath $wintunDll -Destination $wintunTargetBin -Force
        Copy-Item -LiteralPath $wintunDll -Destination $wintunTargetCopy -Force
    } finally {
        Remove-Item -LiteralPath $wintunExtract -Recurse -Force -ErrorAction SilentlyContinue
    }
}
$definition = Join-Path $PSScriptRoot "dependencies/openconnect.def"
if (-not (Test-Path "$vendor/lib/openconnect.lib")) {
    $lib = Get-Command lib.exe -ErrorAction SilentlyContinue
    $libPath = if ($lib) { $lib.Source } else { $null }
    if (-not $libPath) {
        $vswhere = "${env:ProgramFiles(x86)}/Microsoft Visual Studio/Installer/vswhere.exe"
        $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        $libPath = Get-ChildItem "$vs/VC/Tools/MSVC" -Directory | Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName "bin/Hostx64/x64/lib.exe" } |
            Where-Object { Test-Path $_ } | Select-Object -First 1
    }
    if (-not $libPath) { throw "MSVC lib.exe not found" }
    & $libPath "/def:$definition" /machine:x64 "/out:$vendor/lib/openconnect.lib"
    if ($LASTEXITCODE) { throw "Import library generation failed" }
}
if (-not (Test-Path "$PSScriptRoot/resources/TunvireoVPN.res")) {
    & "$PSScriptRoot/generate_resources.ps1"
}
Write-Host "Verified $($expected.Count) dependency DLLs and prepared x64 build inputs"
