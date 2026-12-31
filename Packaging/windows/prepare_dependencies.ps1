#Requires -Version 7.0
param(
    [string]$SourceBundleDir = ""
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
$vendor = Join-Path $root "Vendor/windows/openconnect"
$wintunDir = Join-Path $root "Vendor/windows/wintun"
$expectedHeaderHash = "3B3E444845B47653DBCF6AA67F4A82C99AB4603393560E3EDC47906F41E6E029"
$expectedWintunHash = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE"

function Test-DependencyHash([string]$Path, [string]$Hash) {
    (Test-Path -LiteralPath $Path -PathType Leaf) -and ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant() -eq $Hash.ToUpperInvariant())
}

if ($SourceBundleDir) {
    $resolvedBundle = (Resolve-Path -LiteralPath $SourceBundleDir).Path
    New-Item -ItemType Directory -Force $vendor, $wintunDir | Out-Null
    Copy-Item -LiteralPath (Join-Path $resolvedBundle "openconnect/*") -Destination $vendor -Recurse -Force
    Copy-Item -LiteralPath (Join-Path $resolvedBundle "wintun/wintun.dll") -Destination (Join-Path $wintunDir "wintun.dll") -Force
}

$manifest = Join-Path $vendor "SHA256SUMS.txt"
$provenance = Join-Path $vendor "provenance.json"
if (-not (Test-Path -LiteralPath $manifest -PathType Leaf) -or -not (Test-Path -LiteralPath $provenance -PathType Leaf)) {
    throw "Controlled source-built Windows dependencies not found under $vendor. Run Packaging/windows/build_source_probe.sh --vendor-dir Vendor/windows inside MSYS2 MINGW64 (or pass -SourceBundleDir)."
}

$expected = & "$PSScriptRoot/dependencies/read_manifest.ps1" -ManifestPath $manifest
if ($expected["wintun.dll"] -ne $expectedWintunHash) {
    throw "Unexpected Wintun DLL hash in manifest: $($expected['wintun.dll'])"
}

foreach ($name in $expected.Keys) {
    $dllPath = Join-Path "$vendor/bin" $name
    if (-not (Test-DependencyHash $dllPath $expected[$name])) {
        throw "Missing or hash-mismatched dependency DLL: $dllPath"
    }
}

$wintunCopy = Join-Path $wintunDir "wintun.dll"
New-Item -ItemType Directory -Force $wintunDir, "$vendor/lib" | Out-Null
if (-not (Test-DependencyHash $wintunCopy $expectedWintunHash)) {
    Copy-Item -LiteralPath (Join-Path "$vendor/bin" "wintun.dll") -Destination $wintunCopy -Force
}
if (-not (Test-DependencyHash $wintunCopy $expectedWintunHash)) {
    throw "Unexpected Wintun DLL hash at $wintunCopy"
}

$headerPath = Join-Path "$vendor/include" "openconnect.h"
if (-not (Test-DependencyHash $headerPath $expectedHeaderHash)) {
    throw "Missing or unexpected OpenConnect 9.21 header at $headerPath"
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
Write-Host "Verified $($expected.Count) controlled source-built dependency DLLs and prepared x64 build inputs"
