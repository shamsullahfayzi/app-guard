#Requires -RunAsAdministrator
param(
    [switch] $RecoverTarget, [switch] $LateStart, [switch] $TestRecovery, [switch] $Coexistence,
    [pscredential] $TargetCredential, [pscredential] $PeerCredential,
    [ValidateSet('IPv4','IPv6')][string[]] $AddressFamily = @('IPv4','IPv6')
)
$ErrorActionPreference = 'Stop'
$vm = 'AppGuar-Target'
$root = Split-Path -Parent $PSScriptRoot
$log = Join-Path $root ("artifacts/phase3-driver/firmware-" + [guid]::NewGuid().ToString('N') + '.txt')
if ($RecoverTarget) {
    $state = (Get-VM -Name $vm).State.ToString()
    "Recovery entry state $state, D free $((Get-PSDrive D).Free) bytes" | Out-File $log
    switch ($state) {
        'PausedCritical' { Resume-VM -Name $vm }
        'Paused' { Resume-VM -Name $vm }
        'Off' { Start-VM -Name $vm }
        'Running' { }
        default { throw "Unexpected recovery state $state." }
    }
}
$target = if ($TargetCredential) { $TargetCredential } else { Get-Credential -Message "Sign in to $vm for the driver trials and boot verification" }
$peer = if ($PeerCredential) { $PeerCredential } else { Get-Credential -Message 'Sign in to AppGuard-Peer for both trials' }
function Wait-Guest {
    $deadline = [datetime]::UtcNow.AddMinutes(5)
    do {
        try {
            Invoke-Command -VMName $vm -Credential $target { Get-Date -Format o } -ErrorAction Stop | Out-Null
            return
        } catch { Start-Sleep 3 }
    } until ([datetime]::UtcNow -gt $deadline)
    throw 'Target did not return to PowerShell Direct.'
}
function Set-TargetBoot([string]$mode) {
    if ((Get-VM -Name $vm).State -eq 'Running') { Stop-VM -Name $vm -Confirm:$false }
    if ((Get-VM -Name $vm).State -ne 'Off') { throw 'Target must be off for firmware configuration.' }
    Set-VMFirmware -VMName $vm -EnableSecureBoot $mode
    $actual = (Get-VMFirmware -VMName $vm).SecureBoot.ToString()
    "Hyper-V Secure Boot $actual" | Out-File $log -Append
    if ($actual -ne $mode) { throw 'Firmware readback mismatch.' }
    Start-VM -Name $vm
    Wait-Guest
}
$entryBoot = (Get-VMFirmware -VMName $vm).SecureBoot.ToString()
if ($entryBoot -ne 'On' -and !$RecoverTarget) { throw 'Expected target Secure Boot on at entry.' }
Wait-Guest
try { Invoke-Command -VMName $vm -Credential $target {
    $volume = Get-CimInstance -Namespace root/cimv2/security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='C:'" -ErrorAction Stop
    if (!$volume -or $volume.ProtectionStatus -ne 0) { throw 'OS volume protection requires review before firmware changes.' }
    if ((Confirm-SecureBootUEFI) -ne ($using:entryBoot -eq 'On')) { throw 'Guest firmware readback mismatch at entry.' }
} } catch {
    "Guest preflight failed before firmware changes: $($_.Exception.Message)" | Out-File $log -Append
    throw
}
try {
    if ($entryBoot -eq 'On') { Set-TargetBoot Off }
    & (Join-Path $PSScriptRoot 'test-wfp-stream-driver.ps1') -TargetCredential $target -PeerCredential $peer -LateStart:$LateStart -TestRecovery:$TestRecovery -Coexistence:$Coexistence -AddressFamily $AddressFamily
} catch { "Trial error: $($_.Exception.Message)" | Out-File $log -Append; throw }
finally {
    Set-TargetBoot On
    Invoke-Command -VMName $vm -Credential $target {
        if (!(Confirm-SecureBootUEFI)) { throw 'Guest Secure Boot verification failed.' }
        $state = bcdedit /enum '{current}' | Out-String
        if ($LASTEXITCODE -or $state -match '(?im)^testsigning\s+Yes\s*$') { throw 'Target signing mode verification failed.' }
        if (Get-Service AppGuardStreamLab -ErrorAction SilentlyContinue) { throw 'Driver service remains installed.' }
        'Guest confirmed Secure Boot on, test signing disabled and driver service absent.'
    } | Out-File $log -Append
}
