#Requires -Version 7
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [pscredential] $TargetCredential,
    [pscredential] $PeerCredential,
    [string] $RuntimeInstaller,
    [switch] $VerifyBootAndBfe,
    [switch] $Phase11Preview,
    [switch] $PreviewPerformance,
    [ValidatePattern('^AppGuard-Lifecycle-[a-f0-9]{32}$')][string] $RecoverPerformanceRun
)

$ErrorActionPreference = 'Stop'
$targetName = 'AppGuard-BFE-Disposable'
$peerName = 'AppGuard-Peer'
$privateSwitch = 'AppGuard-BFE-Private'
$log = Join-Path $PSScriptRoot "../artifacts/AppGuard-Disposable-BFE-$([guid]::NewGuid().ToString('N')).txt"
function Record($message) { $message | Tee-Object -FilePath $log -Append }

try {
    if (@($VerifyBootAndBfe,$Phase11Preview,$PreviewPerformance).Where({ $_ }).Count -gt 1) { throw 'Select only one disposable lab trial mode.' }
    if ($RecoverPerformanceRun -and !$PreviewPerformance) { throw 'Performance recovery requires a performance retry.' }
    $guests = @(Get-VM -Name $targetName,$peerName)
    if ($guests.Count -ne 2 -or @($guests | Where-Object State -NE Running).Count) {
        throw 'The disposable target and lab peer must both be running.'
    }
    $targetNic = @(Get-VMNetworkAdapter -VMName $targetName)
    $peerNic = @(Get-VMNetworkAdapter -VMName $peerName)
    $attachments = @(Get-VMNetworkAdapter -All | Where-Object SwitchName -EQ $privateSwitch)
    if ($targetNic.Count -ne 1 -or $targetNic[0].SwitchName -ne $privateSwitch -or
        (Get-VMSwitch -Name $privateSwitch).SwitchType -ne 'Private' -or
        $peerNic.Count -ne 1 -or @($attachments | Where-Object VMName -NotIn $targetName,$peerName).Count) {
        throw 'The disposable lab isolation check failed.'
    }

    $originalSwitch = $peerNic[0].SwitchName
    if (!$originalSwitch -or (Get-VMSwitch -Name $originalSwitch).SwitchType -ne 'Private') {
        throw 'The lab peer must start on a private switch.'
    }
    Record 'Waiting for disposable target and peer sign-in.'
    if (!$TargetCredential) { $TargetCredential = Get-Credential -Message "Sign in to $targetName for the BFE lab" }
    if (!$PeerCredential) { $PeerCredential = Get-Credential -Message "Sign in to $peerName for the BFE lab" }
    if (!$TargetCredential -or !$PeerCredential) { throw 'Both guest sign-ins are required.' }

    $targetSession = New-PSSession -VMName $targetName -Credential $TargetCredential
    try {
        if ($RuntimeInstaller) {
            $signature = Get-AuthenticodeSignature -LiteralPath $RuntimeInstaller
            if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?:^|, )O=Microsoft Corporation(?:,|$)') {
                throw 'The offline .NET runtime installer must have a valid Microsoft signature.'
            }
            $hash = (Get-FileHash -LiteralPath $RuntimeInstaller -Algorithm SHA512).Hash
            $guestInstaller = "C:\Program Files\AppGuard-Runtime-$([guid]::NewGuid().ToString('N')).exe"
            try {
                Copy-Item -LiteralPath $RuntimeInstaller -Destination $guestInstaller -ToSession $targetSession
                Invoke-Command -Session $targetSession -ArgumentList $guestInstaller,$hash {
                    param($installer,$expectedHash)
                    if ((Get-FileHash -LiteralPath $installer -Algorithm SHA512).Hash -ne $expectedHash) {
                        throw 'The staged runtime installer did not match the verified host copy.'
                    }
                    $install = Start-Process -FilePath $installer -ArgumentList '/install','/quiet','/norestart' -WindowStyle Hidden -Wait -PassThru
                    if ($install.ExitCode -ne 0) { throw "Offline runtime install returned $($install.ExitCode)." }
                }
            } finally {
                Invoke-Command -Session $targetSession -ArgumentList $guestInstaller {
                    param($installer)
                    if (Test-Path -LiteralPath $installer) { Remove-Item -LiteralPath $installer -Force -ErrorAction Stop }
                }
            }
            Record "Microsoft runtime installer installed in the disposable guest. SHA512 $hash."
        }
        Invoke-Command -Session $targetSession {
            $dotnet = Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
            if (!(Test-Path -LiteralPath $dotnet) -or !((& $dotnet --list-runtimes) -match '^Microsoft\.NETCore\.App 10\.0\.')) {
                throw 'The disposable guest requires the x64 .NET 10 runtime. Supply a signed installer with -RuntimeInstaller.'
            }
            $adapter = @(Get-NetAdapter | Where-Object Status -EQ Up)
            if ($adapter.Count -ne 1) { throw 'Expected the disposable target to have one active network adapter.' }
            $addresses = @(Get-NetIPAddress -InterfaceIndex $adapter[0].InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)
            if (@($addresses | Where-Object { $_.IPAddress -ne '192.0.2.10' -and $_.IPAddress -notlike '169.254.*' }).Count) {
                throw 'The disposable target already has a non-fixture IPv4 address.'
            }
            if (!($addresses | Where-Object IPAddress -EQ '192.0.2.10')) {
                New-NetIPAddress -InterfaceIndex $adapter[0].InterfaceIndex -IPAddress '192.0.2.10' -PrefixLength 24 | Out-Null
            }
            for ($attempt = 0; $attempt -lt 20; $attempt++) {
                if (Get-NetIPAddress -InterfaceIndex $adapter[0].InterfaceIndex -IPAddress '192.0.2.10' -ErrorAction SilentlyContinue |
                    Where-Object { $_.PrefixLength -eq 24 -and $_.AddressState -eq 'Preferred' }) {
                    $os = Get-CimInstance Win32_OperatingSystem
                    $patch = Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' UBR
                    "Disposable target OS: $($os.Caption), build $($os.BuildNumber).$patch."
                    return
                }
                Start-Sleep -Milliseconds 500
            }
            throw 'The disposable target fixture address could not be verified.'
        } | Tee-Object -FilePath $log -Append
    } finally { Remove-PSSession $targetSession }
    Record 'Disposable target .NET 10 runtime and fixture address 192.0.2.10/24 verified.'

    try {
        if ($originalSwitch -ne $privateSwitch) {
            Connect-VMNetworkAdapter -VMNetworkAdapter $peerNic[0] -SwitchName $privateSwitch
            Record 'Lab peer moved to the disposable private switch for this trial.'
        }
        $lab = @{
            TargetCredential = $TargetCredential
            PeerCredential = $PeerCredential
            DisposableBfeLab = $true
        }
        $runner = Join-Path $PSScriptRoot 'test-service-lifecycle.ps1'
        if ($PreviewPerformance) {
            if ($RecoverPerformanceRun) {
                & (Join-Path $PSScriptRoot 'complete-pre-bfe-cleanup.ps1') -RunName $RecoverPerformanceRun -DisposablePerformance -TargetCredential $TargetCredential -PeerCredential $PeerCredential |
                    Tee-Object -FilePath $log -Append
            }
            & $runner @lab -InstalledFaultsOnly -PreviewPerformance | Tee-Object -FilePath $log -Append
            return
        }
        if ($Phase11Preview) {
            foreach ($binary in '../src/AppGuard.Service/bin/Release/net10.0-windows/AppGuard.Service.dll',
                '../tests/AppGuard.WfpLab/bin/Release/net10.0-windows/AppGuard.WfpLab.dll') {
                $hash = Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $binary) -Algorithm SHA256
                Record "$(Split-Path $hash.Path -Leaf) SHA256 $($hash.Hash)."
            }
            foreach ($round in 1..3) {
                Record "Phase 11 lab preview round $round of 3."
                & $runner @lab -InstalledFaultsOnly -ManagedRebootOnly | Tee-Object -FilePath $log -Append | Tee-Object -Variable reboot
                & $runner @lab -LaunchRecoveryOnly | Tee-Object -FilePath $log -Append | Tee-Object -Variable recovery
                if (!($reboot -match '^MANAGED REBOOT PASS:') -or !($recovery -match '^INJECTED RECOVERY PASS:')) {
                    throw "The Phase 11 lab preview did not pass round $round."
                }
                Record "Phase 11 lab preview round $round passed both peer-backed trials."
            }
            Record 'PHASE 11 LAB PREVIEW PASS: three consecutive managed reboot and injected recovery pairs passed.'
            return
        }
        & $runner @lab -InstalledFaultsOnly -BfeRestartPreflight | Tee-Object -FilePath $log -Append | Tee-Object -Variable preflight
        if ($VerifyBootAndBfe) {
            if (!($preflight -match '^BFE restart preflight passed;')) {
                throw 'Live restart remains blocked by the disposable guest SCM preflight.'
            }
            $checkpointName = 'AppGuard-before-live-BFE-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
            $checkpoint = Checkpoint-VM -Name $targetName -SnapshotName $checkpointName -Passthru
            if (!$checkpoint -or $checkpoint.Name -ne $checkpointName) { throw 'The disposable guest checkpoint was not verified.' }
            Record "Disposable guest recovery checkpoint verified: $checkpointName."
            & $runner @lab -InstalledFaultsOnly -VerifyBootAndBfe | Tee-Object -FilePath $log -Append
        }
    } finally {
        if ($originalSwitch -ne $privateSwitch) {
            $currentNic = @(Get-VMNetworkAdapter -VMName $peerName)
            if ($currentNic.Count -ne 1 -or $currentNic[0].Id -ne $peerNic[0].Id -or
                $currentNic[0].SwitchName -notin $privateSwitch,$originalSwitch) {
                throw 'The peer adapter changed unexpectedly. Its original network attachment could not be restored.'
            }
            if ($currentNic[0].SwitchName -eq $privateSwitch) {
                Connect-VMNetworkAdapter -VMNetworkAdapter $currentNic[0] -SwitchName $originalSwitch
            }
            if ((Get-VMNetworkAdapter -VMName $peerName).SwitchName -ne $originalSwitch) {
                throw 'The original lab peer attachment could not be verified.'
            }
            Record 'Original lab peer switch attachment verified.'
        }
    }
} catch {
    Record "Disposable lab trial incomplete: $($_.Exception.Message)"
    throw
}
