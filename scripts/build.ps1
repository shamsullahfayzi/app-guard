#Requires -Version 7
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string] $Configuration = 'Release',
    [switch] $NoRestore
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$workspaceSdk = Join-Path $root '.tools/dotnet/dotnet.exe'
$dotnet = 'dotnet'
if (Test-Path -LiteralPath $workspaceSdk -PathType Leaf) {
    $dotnet = $workspaceSdk
}

Push-Location -LiteralPath $root
try {
    $buildArguments = @('build', 'AppGuard.slnx', '--configuration', $Configuration)
    if ($NoRestore) { $buildArguments += '--no-restore' }
    & $dotnet @buildArguments
    if ($LASTEXITCODE -ne 0) { throw "Build failed ($LASTEXITCODE)." }

    & $dotnet test AppGuard.slnx --configuration $Configuration --no-build --no-restore --logger 'trx' --results-directory TestResults
    if ($LASTEXITCODE -ne 0) { throw "Tests failed ($LASTEXITCODE)." }
}
finally {
    Pop-Location
}
