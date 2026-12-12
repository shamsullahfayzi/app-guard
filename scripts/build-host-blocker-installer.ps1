#Requires -Version 7
[CmdletBinding()]
param([switch]$CountryVpnCandidate)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$workspaceSdk = Join-Path $root '.tools/dotnet/dotnet.exe'
$dotnet = if (Test-Path -LiteralPath $workspaceSdk) { $workspaceSdk } else { (Get-Command dotnet -ErrorAction Stop).Source }
$wix = Join-Path $root '.tools/wix/wix.exe'
if (!(Test-Path -LiteralPath $wix)) { throw 'Restore the pinned workspace WiX tool using INSTALLATION.md.' }

$output = if ($CountryVpnCandidate) {
    Join-Path $root 'artifacts/country-allow-candidate'
} else {
    Join-Path $root 'artifacts/host-blocker'
}
$desktop = Join-Path $output 'App'
$package = Join-Path $output 'AppGuard-Host-Blocker-Preview-x64.msi'

Push-Location -LiteralPath $root
try {
    & $dotnet build 'src/AppGuard.Desktop/AppGuard.Desktop.csproj' --configuration Release --no-restore --output $desktop
    if ($LASTEXITCODE) { throw 'The Host Blocker desktop payload did not build.' }
    $env:DOTNET_ROOT = Split-Path -Parent $dotnet
    $env:DOTNET_ROLL_FORWARD = 'Major'
    $helper = Join-Path $PSScriptRoot 'block-host-apps.ps1'
    $definitions = @('-d', "DesktopSource=$desktop", '-d', "FirewallSource=$helper")
    if ($CountryVpnCandidate) {
        $worker = Join-Path $output 'Worker'
        & $dotnet build 'src/AppGuard.Service/AppGuard.Service.csproj' --configuration Release --no-restore --output $worker
        if ($LASTEXITCODE) { throw 'The country and VPN worker did not build.' }
        $definitions += @('-d', "CountryWorkerSource=$worker", '-d', 'HostBlockerVersion=0.16.1')
    } else {
        $definitions += @('-d', 'HostBlockerVersion=0.14.1')
    }
    & $wix build -arch x64 -o $package @definitions 'installer/HostBlocker.wxs'
    if ($LASTEXITCODE) { throw 'WiX did not build the host blocker MSI.' }
    Get-FileHash -LiteralPath $package -Algorithm SHA256
} finally { Pop-Location }
