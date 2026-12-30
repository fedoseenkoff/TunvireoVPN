#Requires -Version 7.0
param(
    [ValidateSet("Unit", "Integration", "Recovery", "Installer")]
    [string]$Suite = "Unit",
    [string]$OutputJson = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$ocBin = Join-Path $repoRoot "Vendor\windows\openconnect\bin"
$env:Path = "$ocBin;" + $env:Path + ";" + [System.Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path","User")
if (-not $env:SDKROOT) {
    $env:SDKROOT = [System.Environment]::GetEnvironmentVariable("SDKROOT","Machine")
    if (-not $env:SDKROOT) { $env:SDKROOT = [System.Environment]::GetEnvironmentVariable("SDKROOT","User") }
}

function Write-TestReport([string]$suiteName, [string]$status, [string]$reason, [int]$exitCode) {
    $report = [ordered]@{
        suite     = $suiteName
        status    = $status
        reason    = $reason
        exitCode  = $exitCode
        timestamp = (Get-Date).ToUniversalTime().ToString("o")
        host      = $env:COMPUTERNAME
        os        = [System.Environment]::OSVersion.VersionString
    }
    if ($OutputJson) {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $OutputJson) | Out-Null
        $report | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 -Path $OutputJson
    }
}

Push-Location $repoRoot
try {
    switch ($Suite) {
        "Unit" {
            & "$PSScriptRoot/prepare_dependencies.ps1"
            $testOutput = & swift test -Xswiftc -strict-concurrency=complete 2>&1 | ForEach-Object { "$_" }
            $rc = $LASTEXITCODE
            $testOutput | Write-Host
            $executed = $testOutput | Where-Object { $_ -match 'Executed [1-9][0-9]* tests?' }
            if ($rc -eq 0 -and -not $executed) {
                Write-Warning "No XCTest tests were reported"
                $rc = 1
            }
            Write-TestReport "Unit" ($(if ($rc -eq 0) { "passed" } else { "failed" })) "swift test exit=$rc" $rc
            if ($rc -ne 0) { exit $rc }
        }
        "Integration" {
            $reason = "Integration suite requires a dedicated Windows 11 VM with installed MSI and test VPN server."
            Write-Host "SKIPPED (no stand): $reason"
            Get-NetAdapter | Format-Table Name, InterfaceDescription, Status, ifIndex
            Get-DnsClientNrptPolicy -Effective | Format-List
            Write-TestReport "Integration" "skipped_no_stand" $reason 2
            exit 2
        }
        "Recovery" {
            $reason = "Recovery suite requires a dedicated Windows 11 VM with TunvireoVPNService installed."
            Write-Host "SKIPPED (no stand): $reason"
            Write-TestReport "Recovery" "skipped_no_stand" $reason 2
            exit 2
        }
        "Installer" {
            $reason = "Installer suite requires a clean Windows 11 VM (install, upgrade, rollback, repair, uninstall)."
            Write-Host "SKIPPED (no stand): $reason"
            Write-TestReport "Installer" "skipped_no_stand" $reason 2
            exit 2
        }
    }
} finally {
    Pop-Location
}
