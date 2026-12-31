#Requires -Version 7.0
param([Parameter(Mandatory)][string]$StageDir)
$ErrorActionPreference = "Stop"
$vendorRoot = Join-Path $PSScriptRoot "../../Vendor/windows/openconnect"
$bin = Join-Path $vendorRoot "bin"
$manifest = Join-Path $vendorRoot "SHA256SUMS.txt"
$expected = & "$PSScriptRoot/dependencies/read_manifest.ps1" -ManifestPath $manifest
foreach ($name in $expected.Keys) {
    $destination = Join-Path $StageDir $name
    Copy-Item -LiteralPath (Join-Path $bin $name) -Destination $destination -Force
    if ((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToUpperInvariant() -ne $expected[$name]) {
        throw "Unexpected SHA-256 for staged dependency $name"
    }
}
