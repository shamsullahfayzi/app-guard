#Requires -Version 7
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$desktop = Join-Path $root 'src/AppGuard.Desktop/bin/Release/net10.0-windows/AppGuard.Desktop.exe'
$service = Join-Path $root 'src/AppGuard.Service/bin/Release/net10.0-windows/AppGuard.Service.exe'
$pin = (Get-FileHash -LiteralPath $service).Hash
$assemblyPin = (Get-FileHash -LiteralPath ([IO.Path]::ChangeExtension($service, '.dll'))).Hash
$log = Join-Path $root ('artifacts/phase9-desktop-' + [guid]::NewGuid().ToString('N') + '.txt')
$child = Start-Process -FilePath $desktop -ArgumentList "--verify-desktop `"$service`" $pin $assemblyPin `"$log`"" -PassThru -WindowStyle Normal
if (!$child.WaitForExit(30000)) { throw 'The desktop checks have not finished.' }
$log
if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log }
if ($child.ExitCode) { throw "The desktop checks failed ($($child.ExitCode))." }
