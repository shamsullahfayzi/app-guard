#Requires -Version 7
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$desktop = Join-Path $root 'src/AppGuard.Desktop/bin/Release/net10.0-windows/AppGuard.Desktop.exe'
$service = Join-Path $root 'src/AppGuard.Service/bin/Release/net10.0-windows/AppGuard.Service.exe'
$pin = (Get-FileHash -LiteralPath $service).Hash
$assemblyPin = (Get-FileHash -LiteralPath ([IO.Path]::ChangeExtension($service, '.dll'))).Hash
$run = Join-Path $root ("artifacts/AppGuard-Desktop-Performance-" + [guid]::NewGuid().ToString('N'))
$events = "$run-events.txt"
$samples = "$run.txt"
. (Join-Path $PSScriptRoot 'measure-preview-process.ps1')

$desktopHash = (Get-FileHash -LiteralPath ([IO.Path]::ChangeExtension($desktop, '.dll'))).Hash
"PERF desktop assembly SHA256 $desktopHash" | Tee-Object -FilePath $samples
"PERF status server assembly SHA256 $assemblyPin" | Tee-Object -FilePath $samples -Append
$process = Start-Process -FilePath $desktop -ArgumentList "--profile-desktop `"$service`" $pin $assemblyPin `"$events`"" -WindowStyle Normal -PassThru
try {
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    while (!(Select-String -LiteralPath $events -Pattern '^PERF desktop ready$' -Quiet -ErrorAction SilentlyContinue)) {
        if ($process.HasExited -or [DateTime]::UtcNow -ge $deadline) { throw 'The authenticated desktop preview did not become ready.' }
        Start-Sleep -Milliseconds 200
    }
    Measure-PreviewProcess $process.Id $desktop "$events.request" $events 'authenticated-refresh' 150 |
        Tee-Object -FilePath $samples -Append
} catch {
    "PERF desktop incomplete: $($_.Exception.Message)" | Tee-Object -FilePath $samples -Append
    throw
} finally {
    if (!$process.HasExited -and (!$process.CloseMainWindow() -or !$process.WaitForExit(10000))) {
        throw 'The measured desktop did not exit through its window close.'
    }
    if ($process.ExitCode) { throw "The measured desktop exited with code $($process.ExitCode)." }
    $process.Dispose()
    'PERF desktop and authenticated status server exited.' | Tee-Object -FilePath $samples -Append
}
