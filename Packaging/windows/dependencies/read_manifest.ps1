#Requires -Version 7.0
$ErrorActionPreference = "Stop"
$manifest = Join-Path $PSScriptRoot "SHA256SUMS.txt"
$expected = @{}
foreach ($line in Get-Content $manifest) {
    if ($line -notmatch '^([A-Fa-f0-9]{64})\s+([A-Za-z0-9_.+-]+\.dll)\s+\d+$') { throw "Invalid dependency manifest" }
    if ($expected.ContainsKey($Matches[2])) { throw "Duplicate DLL in dependency manifest" }
    $expected[$Matches[2]] = $Matches[1]
}
if (-not $expected.ContainsKey("wintun.dll") -or -not $expected.ContainsKey("libopenconnect-5.dll")) {
    throw "Required DLL missing from dependency manifest"
}
return $expected
