#Requires -Version 7
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$log = Join-Path $PSScriptRoot '../artifacts/phase10-existing-bfe-lab.txt'
try {
    $names = 'AppGuar-Target','AppGuard-Peer'
    $adapters = @(Get-VMNetworkAdapter -VMName $names)
    if ($adapters.Count -ne 2 -or $adapters[0].VMName -eq $adapters[1].VMName -or
        $adapters[0].SwitchName -ne 'AppGuard-Phase3' -or $adapters[1].SwitchName -ne 'AppGuard-Phase3' -or
        (Get-VMSwitch -Name 'AppGuard-Phase3').SwitchType -ne 'Private' -or
        @(Get-VMNetworkAdapter -All | Where-Object SwitchName -EQ 'AppGuard-Phase3').Count -ne 2) {
        throw 'The existing lab guests do not exclusively share the expected private switch.'
    }
    'Existing target and peer verified on their two-guest private switch.' | Tee-Object -FilePath $log -Append
    $disposable = Get-VM -Name AppGuard-BFE-Disposable -ErrorAction SilentlyContinue
    $target = Get-VM -Name $names[0]
    if ($target.State -ne 'Running' -and $disposable.State -eq 'Running') {
        Save-VM -VM $disposable
        if ((Get-VM -Name $disposable.Name).State -ne 'Saved') { throw 'The disposable setup VM did not reach Saved state.' }
        'Saved the disposable setup VM to free memory without discarding its state.' | Tee-Object -FilePath $log -Append
    }
    foreach ($vm in Get-VM -Name $names) {
        if ($vm.State -in 'Off','Saved') { Start-VM -VM $vm | Out-Null }
        if ((Get-VM -Name $vm.Name).State -ne 'Running') { throw "The lab guest $($vm.Name) is not running." }
    }
    'Both existing lab guests are running.' | Tee-Object -FilePath $log -Append
} catch {
    "Startup incomplete: $($_.Exception.Message)" | Tee-Object -FilePath $log -Append
    throw
}
