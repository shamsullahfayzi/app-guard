param([ValidateSet('Start','Stop')][string]$Action, [ValidatePattern('^[a-z0-9-]+$')][string]$Run)
$ErrorActionPreference = 'Stop'
if ($Action -eq 'Start') {
    Get-NetIPAddress -InterfaceAlias AppGuardLab -IPAddress 'fd42:6170:7067:73::20' -AddressState Preferred | Out-Null
    $global:labCaptureBefore = Get-NetAdapterStatistics -Name AppGuardLab
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = 'C:\Program Files\AppGuard-Coexistence\AppGuard.PeerCapture.exe'
    $psi.Arguments = "C:\Temp\$Run.pcapng"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $global:labCaptureProcess = [Diagnostics.Process]::Start($psi)
    try {
        $ready = $labCaptureProcess.StandardOutput.ReadLineAsync()
        if (!$ready.Wait(15000) -or $ready.Result -ne 'READY') {
            if ($labCaptureProcess.HasExited) { throw "Peer capture startup failed: $($labCaptureProcess.StandardError.ReadToEnd())" }
            throw 'Peer capture readiness timed out.'
        }
        'Read-only fixture capture ready.'
    } catch {
        $labCaptureProcess.StandardInput.Close()
        $labCaptureProcess.Dispose()
        throw
    }
} else {
    try {
        $labCaptureProcess.StandardInput.Close()
        if (!$labCaptureProcess.WaitForExit(10000)) { throw 'Peer capture drain timed out.' }
        if ($labCaptureProcess.ExitCode) { throw "Peer capture failed: $($labCaptureProcess.StandardError.ReadToEnd())" }
        $result = $labCaptureProcess.StandardOutput.ReadToEnd().Trim()
        if ($result -notmatch '(?m)^Drained sent=(\d+) received=(\d+)\s*$') { throw 'Peer capture drain record missing.' }
        $after = Get-NetAdapterStatistics -Name AppGuardLab
        $sent = $after.SentUnicastPackets - $labCaptureBefore.SentUnicastPackets
        $received = $after.ReceivedUnicastPackets - $labCaptureBefore.ReceivedUnicastPackets
        "$result; tunnel adapter sent=$sent received=$received"
    } finally { $labCaptureProcess.Dispose() }
}
