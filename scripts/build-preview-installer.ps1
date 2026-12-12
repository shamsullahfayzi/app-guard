#Requires -Version 7
[CmdletBinding()]
param(
    [ValidatePattern('^\d+\.\d+\.\d+$')][string] $Version = '0.13.2',
    [switch] $RollbackProbe
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$sdk = Join-Path $root '.tools/dotnet/dotnet.exe'
$dotnet = if (Test-Path -LiteralPath $sdk) { $sdk } else { (Get-Command dotnet -ErrorAction Stop).Source }
$wixRoot = Join-Path $root '.tools/wix'
$wix = Join-Path $wixRoot 'wix.exe'
if (!(Test-Path -LiteralPath $wix)) { throw 'Restore the pinned workspace WiX tool using INSTALLATION.md.' }
$suffix = if ($RollbackProbe) { '-rollback-test' } else { '' }
$output = Join-Path $root "artifacts/phase13/$Version$suffix"
$serviceSource = Join-Path $output 'Service'
$desktopSource = Join-Path $output 'Desktop'
$package = Join-Path $output "AppGuard-Lab-Preview-$Version$suffix-x64.msi"

Push-Location -LiteralPath $root
try {
    foreach ($component in 'Service','Desktop') {
        $destination = Join-Path $output $component
        & $dotnet build "src/AppGuard.$component/AppGuard.$component.csproj" --configuration Release --no-restore -p:Version=$Version --output $destination
        if ($LASTEXITCODE) { throw "The $component package payload did not build." }
    }
    $env:DOTNET_ROOT = Split-Path -Parent $dotnet
    $env:DOTNET_ROLL_FORWARD = 'Major'
    $rollback = if ($RollbackProbe) { 'yes' } else { 'no' }
    $arguments = @('build','-arch','x64','-o',$package,'-d',"PreviewVersion=$Version",'-d',"ServiceSource=$serviceSource",
        '-d',"DesktopSource=$desktopSource",'-d',"RollbackProbe=$rollback")
    if ($RollbackProbe) { $arguments += @('-ext','WixToolset.Util.wixext/6.0.2') }
    & $wix @arguments 'installer/LabPreview.wxs'
    if ($LASTEXITCODE) { throw 'WiX did not build the lab-preview MSI.' }
    Get-FileHash -LiteralPath $package -Algorithm SHA256
} finally { Pop-Location }
