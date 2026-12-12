#Requires -Version 7
#Requires -RunAsAdministrator
param([switch] $ReleaseOldTargetMemory)
$ErrorActionPreference = 'Stop'
$log = Join-Path $PSScriptRoot '../artifacts/phase10-bfe-vm-setup.txt'
function Record($message) { $message | Tee-Object -FilePath $log -Append }
$name = 'AppGuard-BFE-Disposable'
try {
    $vm = Get-VM -Name $name
    $nics = @(Get-VMNetworkAdapter -VMName $name)
    if ($nics.Count -ne 1 -or $nics[0].SwitchName -ne 'AppGuard-BFE-Private' -or
        (Get-VMSwitch -Name 'AppGuard-BFE-Private').SwitchType -ne 'Private') { throw 'The disposable VM is not isolated.' }
    if ($vm.State -ne 'Running') {
        if ($ReleaseOldTargetMemory) {
            $old = Get-VM -Name 'AppGuar-Target'
            if ($old.State -eq 'Running') {
                $job = Stop-VM -VM $old -AsJob
                if (!(Wait-Job -Job $job -Timeout 60)) { throw 'The existing target did not confirm graceful shutdown.' }
                Receive-Job -Job $job -ErrorAction Stop | Out-Null
                if ((Get-VM -Name $old.Name).State -ne 'Off') { throw 'The existing target did not reach Off.' }
                Record 'The earlier AppGuar-Target VM shut down gracefully to free installer RAM. The peer remained available.'
                Start-Sleep -Seconds 4
            }
        }
        Start-VM -VM $vm | Out-Null
    }
    $console = Start-Process -FilePath "$env:SystemRoot\System32\vmconnect.exe" -ArgumentList "localhost $name" -PassThru -WindowStyle Normal
    Start-Sleep -Seconds 2
    $console.Refresh()
    if ($console.HasExited -or $console.MainWindowHandle -eq [IntPtr]::Zero) { throw 'The VM is running, but its console was not confirmed visible.' }
    Record 'Windows installer VM running. Virtual Machine Connection window confirmed in the Windows session.'
} catch {
    Record "Start stopped: $($_.Exception.Message)"
    throw
}
