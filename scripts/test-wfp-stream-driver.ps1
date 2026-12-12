#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [pscredential] $TargetCredential, [pscredential] $PeerCredential,
    [switch] $LateStart, [switch] $TestRecovery, [switch] $Coexistence,
    [ValidateSet('IPv4','IPv6')][string[]] $AddressFamily = @('IPv4','IPv6')
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$build = Join-Path $root 'artifacts/phase3-driver'
$vm = 'AppGuar-Target'
if (!$targetCredential) { $targetCredential = Get-Credential -Message "Sign in to $vm for the signed driver trials" }
if (!$peerCredential) { $peerCredential = Get-Credential -Message 'Sign in to AppGuard-Peer for both TCP trials' }
$name = 'AppGuardStreamLab'
$directory = 'C:\Program Files\AppGuard-Phase3\Driver-' + [guid]::NewGuid().ToString('N')
$session = $null
$restoreBoot = $false
$installed = $false
function Connect-Target {
    New-PSSession -VMName $vm -Credential $targetCredential -ErrorAction Stop
}
function Restart-Target {
    $boot = Invoke-Command -Session $script:session { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks }
    Invoke-Command -Session $script:session { shutdown.exe /r /t 2; if ($LASTEXITCODE) { throw 'Target reboot request failed.' } }
    Remove-PSSession $script:session
    $script:session = $null
    $deadline = [datetime]::UtcNow.AddMinutes(4)
    do {
        Start-Sleep 4
        try {
            $candidate = Connect-Target
            $nowBoot = Invoke-Command -Session $candidate { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks }
            if ($nowBoot -ne $boot) { $script:session = $candidate; return }
            Remove-PSSession $candidate
        } catch { Write-Verbose $_ }
    } until ([datetime]::UtcNow -gt $deadline)
    throw 'PowerShell Direct did not confirm the target reboot.'
}
$log = Join-Path $build ('deployment-' + [guid]::NewGuid().ToString('N') + '.txt')
try {
    $session = Connect-Target
    $bootState = Invoke-Command -Session $session -ArgumentList $directory,$name {
        param($dir,$service)
        if (Get-Service $service -ErrorAction SilentlyContinue) { throw 'Lab service already exists.' }
        if (!(Test-Path 'C:\Program Files\AppGuard-Phase3\Enrolled\AppGuard.WfpLab.exe')) { throw 'Missing lab fixture.' }
        New-Item -ItemType Directory $dir | Out-Null
        $state = bcdedit /enum '{current}' | Out-String
        if ($LASTEXITCODE) { throw 'Could not read target boot state.' }
        $state -match '(?im)^testsigning\s+Yes\s*$'
    }
    $sys = Join-Path $build 'AppGuardStreamLab.sys'
    $hash = (Get-FileHash $sys).Hash
    Copy-Item -LiteralPath $sys -Destination $directory -ToSession $session
    Invoke-Command -Session $session -ArgumentList $directory,$hash {
        param($dir,$expected)
        if ((Get-FileHash (Join-Path $dir 'AppGuardStreamLab.sys')).Hash -ne $expected) { throw 'Driver copy hash mismatch.' }
    }
    if (!$bootState) {
        Invoke-Command -Session $session {
            $detail = bcdedit /set '{current}' testsigning on | Out-String
            if ($LASTEXITCODE) { throw "Guest BCDEdit returned $LASTEXITCODE. $detail" }
        }
        $restoreBoot = $true
        Restart-Target
    }
    Invoke-Command -Session $session -ArgumentList $name,$directory {
        param($service,$dir)
        $driverPath = '\??\' + (Join-Path $dir 'AppGuardStreamLab.sys')
        sc.exe create $service type= kernel start= demand binPath= $driverPath
        if ($LASTEXITCODE) { throw 'Could not create the lab driver service.' }
    }
    $installed = $true
    if (!$LateStart) {
        Invoke-Command -Session $session -ArgumentList $name {
            param($service)
            sc.exe start $service
            if ($LASTEXITCODE) { throw "Driver startup failed ($LASTEXITCODE)." }
        } | Tee-Object -FilePath $log
    }
    $failedFamilies = @()
    foreach ($family in $AddressFamily) {
        try {
            if ($LateStart -and $family -eq 'IPv6') { Restart-Target }
            & (Join-Path $PSScriptRoot 'test-wfp-inbound.ps1') -TargetCredential $targetCredential -PeerCredential $peerCredential -AddressFamily $family -Transport TCP -EnrolledPort 52100 -TraceTargetWfp -GateAfterReadback -LabStreamCallout -LateStart:$LateStart -TestRecovery:$TestRecovery -Coexistence:$Coexistence | Tee-Object -FilePath $log -Append
        } catch {
            $failedFamilies += $family
            "Trial $family failed: $($_.Exception.Message)" | Out-File $log -Append
        }
    }
    if ($failedFamilies.Count) { throw "Gated TCP trials failed for $($failedFamilies -join ' and ')." }
} catch { "Deployment error: $($_.Exception.Message)" | Out-File $log -Append; throw }
finally {
    try {
        if ($session -and $installed) {
            Invoke-Command -Session $session -ArgumentList $name { param($service) sc.exe delete $service; if ($LASTEXITCODE) { throw 'Lab service deletion failed.' } }
        }
        if ($session -and $restoreBoot) {
            Invoke-Command -Session $session { bcdedit /set '{current}' testsigning off; if ($LASTEXITCODE) { throw 'Guest boot setting restore failed.' } }
        }
        if ($session -and ($restoreBoot -or $installed)) {
            Restart-Target
            Invoke-Command -Session $session -ArgumentList $name { param($service) if (Get-Service $service -ErrorAction SilentlyContinue) { throw 'Unexpected lab service after reboot.' }; bcdedit /enum '{current}' | Select-String testsigning }
            'Target rebooted after cleanup.' | Out-File $log -Append
        }
    } finally { if ($session) { Remove-PSSession $session } }
}
