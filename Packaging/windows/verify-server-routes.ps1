#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [uint32]$OpenConnectInterfaceIndex,
    [Parameter(Mandatory)]
    [string[]]$ProtectedAddress,
    [string[]]$OtherAddress = @(),
    [uint32]$OtherInterfaceIndex = 0,
    [ValidateRange(1, 3600)]
    [int]$Samples = 1,
    [ValidateRange(100, 60000)]
    [int]$IntervalMs = 250
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($OtherAddress.Count -gt 0 -and
    ($OtherInterfaceIndex -eq 0 -or $OtherInterfaceIndex -eq $OpenConnectInterfaceIndex)) {
    throw 'Specify a distinct OtherInterfaceIndex for the control addresses.'
}

function Test-SelectedRoute {
    param([string]$Address, [uint32]$ExpectedInterfaceIndex)

    [void][System.Net.IPAddress]::Parse($Address)
    $route = Find-NetRoute -RemoteIPAddress $Address -ErrorAction Stop |
        Where-Object { $_.PSObject.Properties.Name -contains 'DestinationPrefix' } |
        Select-Object -First 1
    if (!$route) { throw "Windows did not return a route for $Address" }

    [pscustomobject]@{
        Timestamp = [DateTimeOffset]::Now
        Destination = $Address
        Prefix = $route.DestinationPrefix
        InterfaceIndex = $route.InterfaceIndex
        ExpectedInterfaceIndex = $ExpectedInterfaceIndex
        Match = $route.InterfaceIndex -eq $ExpectedInterfaceIndex
    }
}

$failures = 0
for ($sample = 0; $sample -lt $Samples; $sample++) {
    foreach ($address in $ProtectedAddress) {
        $result = Test-SelectedRoute -Address $address -ExpectedInterfaceIndex $OpenConnectInterfaceIndex
        if (!$result.Match) { $failures++ }
        Write-Output $result
    }
    foreach ($address in $OtherAddress) {
        $result = Test-SelectedRoute -Address $address -ExpectedInterfaceIndex $OtherInterfaceIndex
        if (!$result.Match) { $failures++ }
        Write-Output $result
    }
    if ($sample + 1 -lt $Samples) { Start-Sleep -Milliseconds $IntervalMs }
}

if ($failures -gt 0) { throw "$failures route selection checks failed." }
