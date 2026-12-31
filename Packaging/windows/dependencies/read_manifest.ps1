#Requires -Version 7.0
param(
    [string]$ManifestPath = ""
)
$ErrorActionPreference = "Stop"
if (-not $ManifestPath) {
    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "../../..")).Path
    $ManifestPath = Join-Path $repoRoot "Vendor/windows/openconnect/SHA256SUMS.txt"
}
if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
    throw "Dependency manifest not found at $ManifestPath. Run Packaging/windows/build_source_probe.sh --vendor-dir Vendor/windows inside MSYS2 MINGW64 first."
}
$expected = @{}
foreach ($line in Get-Content -LiteralPath $ManifestPath) {
    if ($line -notmatch '^([A-Fa-f0-9]{64})\s+([A-Za-z0-9_.+-]+\.dll)\s+\d+$') { throw "Invalid dependency manifest line: $line" }
    if ($expected.ContainsKey($Matches[2])) { throw "Duplicate DLL in dependency manifest: $($Matches[2])" }
    $expected[$Matches[2]] = $Matches[1].ToUpperInvariant()
}
if (-not $expected.ContainsKey("wintun.dll") -or -not $expected.ContainsKey("libopenconnect-5.dll") -or -not $expected.ContainsKey("libgnutls-30.dll")) {
    throw "Required DLL missing from dependency manifest"
}
return $expected
