#Requires -Version 7.0
param([Parameter(Mandatory)][string]$StageDir)
$ErrorActionPreference = "Stop"
$bin = Join-Path $PSScriptRoot "../../Vendor/windows/openconnect/bin"
$expected = & "$PSScriptRoot/dependencies/read_manifest.ps1"
foreach ($name in $expected.Keys) {
    $destination = Join-Path $StageDir $name
    Copy-Item -LiteralPath (Join-Path $bin $name) -Destination $destination -Force
    if ((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ne $expected[$name]) {
        throw "Unexpected SHA-256 for staged dependency $name"
    }
}
