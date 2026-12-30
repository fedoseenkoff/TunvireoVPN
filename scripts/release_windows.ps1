#Requires -Version 7.0
$ErrorActionPreference = "Stop"
$parameters = @{ Configuration = "Release"; Architecture = "x64" }
$certificate = Join-Path $env:RUNNER_TEMP "tunvireo-signing.pfx"
try {
    if ($env:WINDOWS_CERTIFICATE_BASE64) {
        [IO.File]::WriteAllBytes($certificate, [Convert]::FromBase64String($env:WINDOWS_CERTIFICATE_BASE64))
        $parameters.SignPfxPath = $certificate
    } elseif ($env:REQUIRE_RELEASE_SIGNING -eq "true") {
        throw "Windows signing required"
    }
    & "$PSScriptRoot/../Packaging/windows/build.ps1" @parameters
    New-Item -ItemType Directory -Force release-assets | Out-Null
    Copy-Item build/windows/TunvireoVPN-*-x64.msi release-assets/
    Copy-Item build/windows/stage-Release-x64/Legal/SBOM.spdx.json release-assets/windows-x64.spdx.json
} finally {
    Remove-Item -LiteralPath $certificate -Force -ErrorAction SilentlyContinue
}
