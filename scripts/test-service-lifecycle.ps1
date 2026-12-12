#Requires -RunAsAdministrator
[CmdletBinding()]
param([pscredential] $TargetCredential, [pscredential] $PeerCredential, [switch] $LogoffOnly, [switch] $NetworkEvidenceOnly, [switch] $IdentityOnly, [switch] $WatchdogOnly, [switch] $IpcOnly, [switch] $HardeningOnly, [switch] $InstalledFaultsOnly, [switch] $LaunchRecoveryOnly,
    [ValidatePattern('^AppGuard-Lifecycle-[a-f0-9]{32}$')][string] $RecoverFaultRun,
    [ValidatePattern('^AppGuard-Lifecycle-[a-f0-9]{32}$')][string] $CleanFaultRun,
    [switch] $RecoverLabAddress, [switch] $VerifyBootAndBfe, [switch] $SafeBfePreflight, [switch] $LivePreBfe, [switch] $GuardPreBfe,
    [switch] $ProtectDirectPreBfe, [switch] $BfeRestartPreflight, [switch] $DisposableBfeLab, [switch] $ManagedRebootOnly, [switch] $PreviewPerformance,
    [ValidatePattern('^AppGuard-Lifecycle-[a-f0-9]{32}$')][string] $PreviousTargetStage)
$ErrorActionPreference = 'Stop'
if (@($LogoffOnly,$NetworkEvidenceOnly,$IdentityOnly,$WatchdogOnly,$IpcOnly,$HardeningOnly,$InstalledFaultsOnly,$LaunchRecoveryOnly).Where({ $_ }).Count -gt 1) { throw 'Select only one trial mode.' }
if ($RecoverLabAddress -and !$NetworkEvidenceOnly) { throw 'Address recovery requires the network evidence trial.' }
if ($VerifyBootAndBfe -and (!$InstalledFaultsOnly -or $RecoverFaultRun)) { throw 'The boot and BFE replay requires a new installed fault trial.' }
if ($SafeBfePreflight -and (!$InstalledFaultsOnly -or $RecoverFaultRun -or $VerifyBootAndBfe)) { throw 'The safe preflight requires a new installed fault trial.' }
if ($LivePreBfe -and (!$InstalledFaultsOnly -or $RecoverFaultRun -or $VerifyBootAndBfe -or $SafeBfePreflight)) { throw 'The live boot window requires a new isolated installed fault trial.' }
if ($GuardPreBfe -and !$LivePreBfe) { throw 'The managed launch check requires the live pre-BFE trial.' }
if ($ProtectDirectPreBfe -and !$GuardPreBfe) { throw 'The direct launch ACL check requires the managed live pre-BFE trial.' }
if ($BfeRestartPreflight -and (!$InstalledFaultsOnly -or $RecoverFaultRun -or $CleanFaultRun -or $VerifyBootAndBfe -or $SafeBfePreflight -or $LivePreBfe)) {
    throw 'BFE restart preflight requires a fresh installed fault fixture.'
}
if ($ManagedRebootOnly -and (!$InstalledFaultsOnly -or $BfeRestartPreflight -or $VerifyBootAndBfe -or
    $LivePreBfe -or $SafeBfePreflight -or $RecoverFaultRun -or $CleanFaultRun)) {
    throw 'Managed reboot requires a fresh installed fault fixture.'
}
if ($PreviewPerformance -and (!$DisposableBfeLab -or !$InstalledFaultsOnly -or $ManagedRebootOnly -or
    $BfeRestartPreflight -or $VerifyBootAndBfe -or $LivePreBfe -or $SafeBfePreflight -or $RecoverFaultRun -or $CleanFaultRun)) {
    throw 'Preview performance requires a fresh installed fixture on the disposable lab.'
}
if ($DisposableBfeLab -and (!$LaunchRecoveryOnly -and
    (!$InstalledFaultsOnly -or (!$BfeRestartPreflight -and !$VerifyBootAndBfe -and !$ManagedRebootOnly -and !$PreviewPerformance) -or $CleanFaultRun))) {
    throw 'Select a disposable BFE or managed launch trial.'
}
$names = if ($DisposableBfeLab) { 'AppGuard-BFE-Disposable','AppGuard-Peer' } else { 'AppGuar-Target','AppGuard-Peer' }
$nics = @(Get-VMNetworkAdapter -VMName $names)
if ($nics.Count -ne 2 -or $nics[0].VMName -eq $nics[1].VMName -or $nics[0].SwitchName -ne $nics[1].SwitchName -or
    ($DisposableBfeLab -and $nics[0].SwitchName -ne 'AppGuard-BFE-Private') -or
    (Get-VMSwitch -Name $nics[0].SwitchName).SwitchType -ne 'Private' -or
    @(Get-VMNetworkAdapter -All | Where-Object SwitchName -eq $nics[0].SwitchName).Count -ne 2) { throw 'Expected the isolated two-guest switch.' }
$run = 'AppGuard-Lifecycle-' + [guid]::NewGuid().ToString('N')
$log = Join-Path $PSScriptRoot "../artifacts/$run.txt"
$targetRun = $run
$bfeRecoveryPending = $false
if ($RecoverFaultRun) {
    if (!$InstalledFaultsOnly -or !(Select-String -LiteralPath (Join-Path $PSScriptRoot "../artifacts/$RecoverFaultRun.txt") -Pattern '^Hyper-V verified target state Off after Stop-VM -TurnOff\.$' -Quiet)) {
        throw 'Recovery requires evidence that this isolated trial powered the target off.'
    }
    $targetRun = $RecoverFaultRun
}
$dir = "C:\Program Files\$targetRun"
$peerDir = "C:\Program Files\$run"
$fixture = 'C:\Program Files\AppGuard-Phase3\Enrolled\AppGuard.WfpLab.exe'
$control = 'C:\Program Files\AppGuard-Phase3\Control\AppGuard.WfpLab.exe'
$newFixturePath=$IdentityOnly -or $WatchdogOnly -or $HardeningOnly -or $InstalledFaultsOnly -or $LaunchRecoveryOnly
if ($newFixturePath) {
    $fixture = "$dir\Enrolled\AppGuard.WfpLab.exe"
    $control = "$dir\lab\AppGuard.WfpLab.exe"
}
if ($InstalledFaultsOnly) {
    $control = "$dir\Control\AppGuard.WfpLab.exe"
    . (Join-Path $PSScriptRoot 'installed-fault-checks.ps1')
}
$client = "$dir\lab\AppGuard.WfpLab.exe"
$bin = Join-Path $PSScriptRoot '../src/AppGuard.Service/bin/Release/net10.0-windows'
$archive=Join-Path $PSScriptRoot '../artifacts/phase3-diagnostics/AppGuard-WfpLab-Diagnostics.zip'
function Record($message) { $message | Tee-Object -FilePath $log -Append }
function Get-PeerFixtureReceipts([int]$Offset = 0) {
    Invoke-Command -Session $peer -ArgumentList $Offset {
        param($offset)
        Get-Content -LiteralPath $global:lifecyclePeerStdout | Select-Object -Skip $offset |
            Where-Object { $_ -match ' Received \d+$' }
    }
}
$probe = {
    param($fixture,$control,$restricted)
    $ErrorActionPreference='Continue'
    foreach ($exe in $fixture,$control) {
        $lines=@(& $exe probe tcp 192.0.2.20 52000 3 100 2>&1)
        $code=$LASTEXITCODE
        $echoes=@($lines | Select-String ' Confirmed (\d+)$' | ForEach-Object { $_.Matches[0].Groups[1].Value })
        if ($exe -eq $fixture -and $restricted) {
            if ($code -ne 2 -or $echoes.Count -or ($lines -join ' ') -notmatch 'access permissions|forbidden|10013') { throw "Expected explicit socket access denial, got exit $code with $($echoes.Count) echoes." }
        } elseif ($code -or ($echoes -join ',') -ne '1,2,3') { throw "Reachability control failed ($code)." }
    }
}
function Check-Restriction([string]$event) {
    Invoke-Command -Session $target -ArgumentList $client,$fixture {
        param($control,$fixture)
        & $control status $fixture | Out-Null
        if ($LASTEXITCODE) { throw 'Persistent filter readback failed.' }
    }
    Invoke-Command -Session $target -ScriptBlock $probe -ArgumentList $fixture,$control,$true
    Record "$event verified: four filters, enrolled TCP access denied, control echoes 1,2,3."
}
try {
    Record "Isolated private switch $($nics[0].SwitchName) verified for $($names -join ' and ')."
    Record 'Waiting for isolated guest sign-in.'
    $trial = if ($BfeRestartPreflight) { 'the Phase 10 BFE restart preflight' } else { 'the AppGuard lifecycle trial' }
    if (!$TargetCredential) { $TargetCredential=Get-Credential -Message "Sign in to $($names[0]) for $trial" }
    if (!$PeerCredential) { $PeerCredential=Get-Credential -Message "Sign in to $($names[1]) for $trial" }
    if (!$RecoverFaultRun) { $target=New-PSSession -VMName $names[0] -Credential $TargetCredential }
    $peer=New-PSSession -VMName $names[1] -Credential $PeerCredential
    if ($InstalledFaultsOnly -and $CleanFaultRun) {
        if (!(Select-String -LiteralPath (Join-Path $PSScriptRoot "../artifacts/$CleanFaultRun.txt") -Pattern '^Trial cleanup incomplete:' -Quiet)) {
            throw 'No cleanup failure is recorded for the named old fault run.'
        }
        Invoke-Command -Session $peer -ArgumentList $CleanFaultRun {
            param($oldRun)
            $ErrorActionPreference='Stop'
            if ($oldRun -notmatch '^AppGuard-Lifecycle-[a-f0-9]{32}$') { throw 'Unexpected previous peer stage name.' }
            $oldDir="C:\Program Files\$oldRun"
            $exe="$oldDir\lab\AppGuard.WfpLab.exe"
            foreach ($listener in Get-NetTCPConnection -LocalAddress 192.0.2.20 -LocalPort 52000 -State Listen -ErrorAction SilentlyContinue) {
                $process=Get-Process -Id $listener.OwningProcess -ErrorAction Stop
                try {
                    $null=$process.SafeHandle
                    if ($process.Path -ne $exe) { throw 'Port 52000 belongs to an unrelated process.' }
                    $process.Kill()
                    if (!$process.WaitForExit(5000)) { throw 'Previous peer listener did not exit.' }
                } finally { $process.Dispose() }
            }
            $rule=Get-NetFirewallRule -Name $oldRun -ErrorAction SilentlyContinue
            if ($rule) {
                if (($rule | Get-NetFirewallApplicationFilter).Program -ne $exe) { throw 'Previous peer rule has an unexpected application.' }
                Remove-NetFirewallRule -Name $oldRun
            }
            if (Test-Path -LiteralPath $oldDir) {
                $item=Get-Item -LiteralPath $oldDir -Force
                if (!$item.PSIsContainer -or $item.FullName -ne $oldDir -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                    (Get-ChildItem -LiteralPath $oldDir -Force -Recurse -Attributes ReparsePoint | Select-Object -First 1)) { throw 'Unexpected previous peer staging tree.' }
                Remove-Item -LiteralPath $item.FullName -Recurse -Force
            }
            'Previous owned peer listener, rule and staging directory cleanup verified.'
        } | Tee-Object -FilePath $log -Append
    }
    Invoke-Command -Session $peer -ArgumentList $peerDir { param($dir) New-Item -Path $dir -ItemType Directory -ErrorAction Stop | Out-Null }
    $peerStaged=$true
    Copy-Item -LiteralPath $archive -Destination $peerDir -ToSession $peer
    Invoke-Command -Session $peer -ArgumentList $peerDir,$run {
        param($dir,$run)
        $ErrorActionPreference='Stop'
        Get-NetIPAddress -IPAddress 192.0.2.20 -AddressState Preferred | Out-Null
        Expand-Archive -LiteralPath "$dir\AppGuard-WfpLab-Diagnostics.zip" -DestinationPath "$dir\lab"
        $exe="$dir\lab\AppGuard.WfpLab.exe"
        if (Get-NetTCPConnection -State Listen -LocalPort 52000 -ErrorAction SilentlyContinue) { throw 'The peer fixture port is occupied.' }
        New-NetFirewallRule -Name $run -DisplayName $run -Direction Inbound -Action Allow -Program $exe -Protocol TCP -LocalAddress 192.0.2.20 -RemoteAddress 192.0.2.10 -LocalPort 52000 | Out-Null
        $global:lifecycleRule=$run
        $global:lifecycleListener=Start-Process $exe -ArgumentList 'listen tcp 192.0.2.20 52000' -WindowStyle Hidden -PassThru -RedirectStandardOutput "$dir\listener.out" -RedirectStandardError "$dir\listener.err"
        $global:lifecyclePeerStdout="$dir\listener.out"
        for ($i=0; $i -lt 50; $i++) {
            if ($global:lifecycleListener.HasExited) { throw "Listener exited $($global:lifecycleListener.ExitCode): $(Get-Content -LiteralPath "$dir\listener.err" -Raw)" }
            if (Get-NetTCPConnection -LocalAddress 192.0.2.20 -State Listen -LocalPort 52000 -OwningProcess $global:lifecycleListener.Id -ErrorAction SilentlyContinue) { return }
            Start-Sleep -Milliseconds 100
        }
        throw 'Peer listener failed to bind.'
    }
    if ($RecoverFaultRun) {
        $applied=$true
        $staged=$true
        Invoke-InstalledFaultChecks -Recover
        return
    }
    if (!$newFixturePath) {
        Invoke-Command -Session $target -ScriptBlock $probe -ArgumentList $fixture,$control,$false
        Record 'Baseline verified: both fixture paths echoed 1,2,3.'
    }
    Invoke-Command -Session $target -ArgumentList $dir {
        param($dir)
        New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null
    }
    $staged=$true
    Copy-Item -LiteralPath $archive -Destination $dir -ToSession $target
    Invoke-Command -Session $target -ArgumentList $dir,$client,$fixture,$newFixturePath {
        param($dir,$client,$fixture,$useNewFixture)
        Expand-Archive -LiteralPath "$dir\AppGuard-WfpLab-Diagnostics.zip" -DestinationPath "$dir\lab"
        if (!$useNewFixture) {
            & $client status $fixture | Out-Null
            if ($LASTEXITCODE -ne 3) { throw 'Expected a clean lab policy.' }
        }
    }
    if ($IpcOnly) {
        foreach ($file in Get-ChildItem -LiteralPath $bin -File | Where-Object Extension -In '.exe','.dll','.json') {
            Copy-Item -LiteralPath $file.FullName -Destination $dir -ToSession $target
        }
        $applied=$true
        Invoke-Command -Session $target -ArgumentList $dir,$client,$fixture {
            param($dir,$client,$fixture)
            & $client apply $fixture | Out-Null
            if ($LASTEXITCODE) { throw 'Could not stage the restricted IPC fixture.' }
            & "$dir\AppGuard.Service.exe" --ipc-lab
            if ($LASTEXITCODE) { throw "IPC fixture failed ($LASTEXITCODE)." }
        } | Tee-Object -FilePath $log -Append
        Check-Restriction 'After IPC access and request checks'
        return
    }
    if ($WatchdogOnly -or $HardeningOnly -or $InstalledFaultsOnly -or $LaunchRecoveryOnly) {
        $fixtureBin=Join-Path $PSScriptRoot '../tests/AppGuard.WfpLab/bin/Release/net10.0-windows'
        $pin=(Get-FileHash -LiteralPath (Join-Path $fixtureBin 'AppGuard.WfpLab.exe') -Algorithm SHA256).Hash
        foreach ($file in Get-ChildItem -LiteralPath $bin -File | Where-Object Extension -In '.exe','.dll','.json') {
            Copy-Item -LiteralPath $file.FullName -Destination $dir -ToSession $target
        }
        if ($InstalledFaultsOnly -and $CleanFaultRun) {
            if (!(Select-String -LiteralPath (Join-Path $PSScriptRoot "../artifacts/$CleanFaultRun.txt") -Pattern '^Trial cleanup incomplete:' -Quiet)) {
                throw 'No cleanup failure is recorded for the named old fault run.'
            }
            Invoke-Command -Session $target -ArgumentList $dir,$client,$CleanFaultRun {
                param($dir,$client,$oldRun)
                $ErrorActionPreference='Stop'
                if ($oldRun -notmatch '^AppGuard-Lifecycle-[a-f0-9]{32}$') { throw 'Unexpected previous stage name.' }
                $oldDir="C:\Program Files\$oldRun"
                if (!(Test-Path -LiteralPath $oldDir)) { return }
                $old=Get-Item -LiteralPath $oldDir -Force
                if (!$old.PSIsContainer -or $old.FullName -ne $oldDir -or
                    ($old.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                    (Get-ChildItem -LiteralPath $oldDir -Force -Recurse -Attributes ReparsePoint | Select-Object -First 1)) {
                    throw 'Unexpected previous fault staging tree.'
                }
                $oldService="AppGuardFault$($oldRun.Substring($oldRun.Length-32))"
                if (Get-CimInstance Win32_Service -Filter "Name='$oldService'") { throw 'Previous test service is still installed.' }
                $oldImage="$oldDir\Enrolled\AppGuard.WfpLab.exe"
                $saved=(Get-Item -LiteralPath "$oldDir\State\policy-checkpoint.json" -ErrorAction SilentlyContinue)
                if ($saved) {
                    "Previous post-cut checkpoint length: $($saved.Length) bytes."
                    $ErrorActionPreference='Continue'
                    $recovery = @(& "$dir\AppGuard.Service.exe" --read-fault-checkpoint $oldDir 2>&1)
                    $exit=$LASTEXITCODE
                    $ErrorActionPreference='Stop'
                    if (!$exit) { $recovery; 'The earlier post-cut checkpoint was recovered with the fresh reader.' }
                    else { "The earlier post-cut checkpoint failed verification (exit $exit)." }
                }
                & $client remove $oldImage | Out-Null
                if ($LASTEXITCODE) { throw 'Could not remove the previous owned filters using the fresh client.' }
                & $client status $oldImage | Out-Null
                if ($LASTEXITCODE -ne 3) { throw 'Could not verify absence of the previous filters.' }
                Remove-Item -LiteralPath $old.FullName -Recurse -Force
                if (Test-Path -LiteralPath $oldDir) { throw 'Previous staging directory still present.' }
                'Previous fault stage and its owned WFP restriction verified absent.'
            } | Tee-Object -FilePath $log -Append
        }
        $destination=Invoke-Command -Session $target -ArgumentList $dir {
            param($dir)
            $ErrorActionPreference='Stop'
            icacls $dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
            if ($LASTEXITCODE) { throw 'Could not restrict writes to the staged watchdog fixtures.' }
            (New-Item -ItemType Directory -Path "$dir\Enrolled" -ErrorAction Stop).FullName
        }
        foreach ($file in Get-ChildItem -LiteralPath $fixtureBin -File | Where-Object Extension -In '.exe','.dll','.json') {
            Copy-Item -LiteralPath $file.FullName -Destination $destination -ToSession $target
        }
        Invoke-Command -Session $target -ArgumentList $dir,([bool]($HardeningOnly -or $InstalledFaultsOnly)) {
            param($dir,$hardening)
            $ErrorActionPreference='Stop'
            Copy-Item -LiteralPath "$dir\Enrolled" -Destination "$dir\Control" -Recurse
            if ($hardening) { New-Item -ItemType Directory -Path "$dir\State" | Out-Null }
            icacls $dir /setowner '*S-1-5-32-544' /T | Out-Null
            if ($LASTEXITCODE) { throw 'Could not set administrator ownership on the watchdog fixtures.' }
        }
        if ($InstalledFaultsOnly) {
            Invoke-Command -Session $target -ScriptBlock $probe -ArgumentList $fixture,$control,$false
            Record 'Installed fault fixture baseline passed: enrolled and control received echoes 1,2,3.'
            $applied=$true
            Invoke-InstalledFaultChecks
            return
        }
        $applied=$true
        $mode=if ($HardeningOnly) { '--hardening-lab' } elseif ($LaunchRecoveryOnly) { '--launch-recovery-lab' } else { '--watchdog-lab' }
        Invoke-Command -Session $target -ArgumentList $dir,$pin,$mode {
            param($dir,$pin,$mode)
            & "$dir\AppGuard.Service.exe" $mode $dir $pin
            if ($LASTEXITCODE) { throw "Service fixture failed ($LASTEXITCODE)." }
        } | Tee-Object -FilePath $log -Append
        if ($LaunchRecoveryOnly) {
            $receipts = @(Get-PeerFixtureReceipts)
            $receipts | Tee-Object -FilePath $log -Append
            if ($receipts.Count -ne 9) { throw "Injected recovery expected nine control payloads; peer recorded $($receipts.Count)." }
            Record 'INJECTED RECOVERY PASS: the peer recorded exactly nine payloads from the three known control checks.'
        }
        return
    }
    if ($IdentityOnly) {
        foreach ($file in Get-ChildItem -LiteralPath $bin -File | Where-Object Extension -In '.exe','.dll','.json') {
            Copy-Item -LiteralPath $file.FullName -Destination $dir -ToSession $target
        }
        $zip=[IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $archive).Path)
        try {
            $image=$zip.GetEntry('AppGuard.WfpLab.exe').Open()
            try { $pin=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($image)) }
            finally { $image.Dispose() }
        } finally { $zip.Dispose() }
        Invoke-Command -Session $target -ArgumentList $dir {
            param($dir)
            $ErrorActionPreference='Stop'
            icacls $dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
            if ($LASTEXITCODE) { throw 'Could not restrict writes to the staged fixtures.' }
            Copy-Item -LiteralPath "$dir\lab" -Destination "$dir\Enrolled" -Recurse
            icacls $dir /setowner '*S-1-5-32-544' /T | Out-Null
            if ($LASTEXITCODE) { throw 'Could not set administrator ownership on the fixture.' }
        }
        Invoke-Command -Session $target -ScriptBlock $probe -ArgumentList $fixture,$control,$false
        Record 'Identity baseline verified: both fixture paths echoed 1,2,3.'
        $applied=$true
        Invoke-Command -Session $target -ArgumentList $dir,$client,$fixture,$control,$pin,$probe.ToString() {
            param($dir,$client,$fixture,$control,$pin,$probeSource)
            $ErrorActionPreference='Stop'
            function Confirm-Identity($hash,$mode,$status,$reason) {
                $line = & "$dir\AppGuard.Service.exe" --check-identity-lab $fixture $hash $mode
                if ($LASTEXITCODE -or $line -cne "Lab image identity: $status. Policy intent: $reason.") { throw "Identity check expected $status and $reason. Observed: $line" }
                & $client status $fixture | Out-Null
                if ($LASTEXITCODE) { throw 'Persistent filter readback failed.' }
                & ([scriptblock]::Create($probeSource)) $fixture $control $true
                "$line Four filters verified, enrolled TCP access denied, control echoes 1,2,3."
            }
            & $client status $fixture | Out-Null
            if ($LASTEXITCODE -ne 3) { throw 'Expected a clean identity fixture policy.' }
            & $client apply $fixture | Out-Null
            if ($LASTEXITCODE) { throw 'Restriction installation failed.' }
            Confirm-Identity $pin Dedicated Verified ConditionsSatisfied
            Confirm-Identity ('0' * 64) Dedicated HashMismatch UnknownIdentity
            Confirm-Identity $pin SharedOrBrokered Ambiguous UnknownIdentity
            $link="$dir\Enrolled\alias.exe"
            try {
                New-Item -ItemType HardLink -Path $link -Target $fixture | Out-Null
                Confirm-Identity $pin Dedicated Ambiguous UnknownIdentity
            } finally { if (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link } }
            $acl=Get-Acl -LiteralPath $fixture
            try {
                icacls $fixture /grant '*S-1-5-32-545:(M)' | Out-Null
                if ($LASTEXITCODE) { throw 'Could not stage a user-writable fixture.' }
                Confirm-Identity $pin Dedicated Mutable UnknownIdentity
            } finally { Set-Acl -LiteralPath $fixture -AclObject $acl }
            Confirm-Identity $pin Dedicated Verified ConditionsSatisfied
        } | Tee-Object -FilePath $log -Append
        return
    }
    if ($LogoffOnly) {
        $applied=$true
        Invoke-Command -Session $target -ArgumentList $client,$fixture {
            param($client,$fixture)
            & $client apply $fixture | Out-Null
            if ($LASTEXITCODE) { throw 'Restriction installation failed.' }
        }
        Check-Restriction 'Before interactive logoff'
    } else {
    foreach ($file in Get-ChildItem -LiteralPath $bin -File | Where-Object Extension -In '.exe','.dll','.json') {
        Copy-Item -LiteralPath $file.FullName -Destination $dir -ToSession $target
    }
    $applied=$true
    $workerMode=if ($NetworkEvidenceOnly) { '--network-evidence-lab-worker' } else { '--restricted-lab-worker' }
    Invoke-Command -Session $target -ArgumentList $dir,$workerMode {
        param($dir,$workerMode)
        $global:lifecycleWorker=Start-Process (Join-Path $dir AppGuard.Service.exe) -ArgumentList $workerMode -WindowStyle Hidden -PassThru -RedirectStandardOutput "$dir\worker.out" -RedirectStandardError "$dir\worker.err"
        for ($i=0; $i -lt 60; $i++) {
            if ($global:lifecycleWorker.HasExited) { throw "Worker failed during startup: $(Get-Content -LiteralPath "$dir\worker.err" -Raw)" }
            if (Select-String -LiteralPath "$dir\worker.out" -Pattern '^Restricted worker ready\.$' -Quiet) { return }
            Start-Sleep -Milliseconds 200
        }
        throw 'Worker readiness timed out.'
    }
    if ($NetworkEvidenceOnly) {
        Check-Restriction 'Before network transitions'
        Record 'Target guest sleep capability (powercfg /a):'
        Invoke-Command -Session $target { powercfg.exe /a } | Tee-Object -FilePath $log -Append
        foreach ($change in 'Route','Address') {
            Invoke-Command -Session $target -ArgumentList $dir,$change,$probe.ToString(),$fixture,$control,([bool]$RecoverLabAddress) {
                param($dir,$change,$probeSource,$fixture,$control,$recoverAddress)
                $ErrorActionPreference='Stop'
                $index=(Get-NetIPAddress -IPAddress 192.0.2.10 -AddressState Preferred).InterfaceIndex
                $path="$dir\worker.out"
                $offset=@(Get-Content -LiteralPath $path).Count
                $route=$null
                $address=$null
                try {
                    if ($change -eq 'Route') {
                        if (Get-NetRoute -DestinationPrefix '198.51.100.77/32' -ErrorAction SilentlyContinue) { throw 'Test prefix already in use.' }
                        $route=New-NetRoute -DestinationPrefix '198.51.100.77/32' -InterfaceIndex $index -NextHop '0.0.0.0' -PolicyStore ActiveStore
                    } else {
                        $existing=@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -EQ '192.0.2.77')
                        if ($existing.Count) {
                            if (!$recoverAddress -or $existing.Count -ne 1 -or $existing[0].InterfaceIndex -ne $index -or
                                $existing[0].PrefixLength -ne 32 -or !$existing[0].SkipAsSource) { throw 'Test address already in use.' }
                            netsh.exe interface ipv4 delete address "name=$index" address=192.0.2.77 store=active | Out-Null
                            if ($LASTEXITCODE -or (Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -EQ '192.0.2.77')) {
                                throw 'Previous temporary address remains.'
                            }
                            'Previous temporary address removal verified.'
                            $offset=@(Get-Content -LiteralPath $path).Count
                        }
                        $address=New-NetIPAddress -InterfaceIndex $index -IPAddress 192.0.2.77 -PrefixLength 32 -SkipAsSource $true -PolicyStore ActiveStore
                    }
                    for ($i=0; $i -lt 40; $i++) {
                        if ($global:lifecycleWorker.HasExited) { throw "Worker exited: $(Get-Content -LiteralPath "$dir\worker.err" -Raw)" }
                        $lines=Get-Content -LiteralPath $path | Select-Object -Skip $offset
                        $match=$lines | Where-Object { $_ -match "^Generation \d+: .*\b$change\b.*; stale completion rejected; four filters verified\.$" } | Select-Object -First 1
                        if ($match) {
                            $match
                            & ([scriptblock]::Create($probeSource)) $fixture $control $true
                            "$change transition verified with the changed configuration active: enrolled TCP access denied, control echoes 1,2,3."
                            return
                        }
                        Start-Sleep -Milliseconds 250
                    }
                    throw "No $change invalidation observed."
                } finally {
                    if ($route) {
                        try { $route | Remove-NetRoute -Confirm:$false }
                        catch {
                            if (Get-NetRoute -InterfaceIndex $index | Where-Object DestinationPrefix -EQ '198.51.100.77/32') { throw }
                        }
                    }
                    if ($address) {
                        netsh.exe interface ipv4 delete address "name=$index" address=192.0.2.77 store=active | Out-Null
                    }
                    if ($route -and (Get-NetRoute -InterfaceIndex $index | Where-Object DestinationPrefix -EQ '198.51.100.77/32')) {
                        throw 'Temporary route still present.'
                    }
                    if ($address -and (Get-NetIPAddress -InterfaceIndex $index | Where-Object IPAddress -EQ '192.0.2.77')) {
                        throw 'Temporary address still present.'
                    }
                    if ($route -or $address) { "$change cleanup verified." }
                }
            } | Tee-Object -FilePath $log -Append
        }
        return
    }
    Check-Restriction 'Before crash'
    Invoke-Command -Session $target -ArgumentList $dir {
        param($dir)
        if ($global:lifecycleWorker.HasExited -or $global:lifecycleWorker.Path -ne "$dir\AppGuard.Service.exe") { throw 'Unexpected worker identity.' }
        $global:lifecycleWorker.Kill()
        if (!$global:lifecycleWorker.WaitForExit(5000)) { throw 'Worker exit unconfirmed.' }
    }
    Check-Restriction 'Worker crash'
    # Use the diagnostics client that implements the staged-deletion fault.
    Invoke-Command -Session $target -ArgumentList $dir,$fixture {
        param($dir,$fixture)
        & "$dir\lab\AppGuard.WfpLab.exe" reject-update $fixture
        if ($LASTEXITCODE) { throw 'Staged update fault failed.' }
    } | Tee-Object -FilePath $log -Append
    Check-Restriction 'Failed update'
    }
    Record 'Checking the interactive target lab session.'
    $logoff=Invoke-Command -Session $target {
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $deadline=[DateTime]::UtcNow.AddMinutes(5)
        do {
        $shells=@(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Where-Object {
            $_.SessionId -gt 0 -and (Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid -eq $sid
        })
        $ids=@($shells.SessionId | Where-Object { $_ } | Sort-Object -Unique)
        if ($ids.Count -eq 1) { break }
        if ($ids.Count -gt 1) { return 'Pending: multiple interactive lab-user sessions.' }
        Start-Sleep -Seconds 2
        } while ([DateTime]::UtcNow -lt $deadline)
        if ($ids.Count -ne 1) { return 'Pending: target lab account desktop sign-in timed out.' }
        $id=$ids[0]
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class AppGuardLabSession
{
    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WTSLogoffSession(IntPtr server, int sessionId,
        [MarshalAs(UnmanagedType.Bool)] bool wait);

    [DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Query(IntPtr server, int sessionId, int info,
        out IntPtr buffer, out int bytes);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr buffer);

    public static bool HasUser(int sessionId)
    {
        const int userName = 5;
        IntPtr buffer;
        int bytes;
        if (!Query(IntPtr.Zero, sessionId, userName, out buffer, out bytes))
        {
            int error = Marshal.GetLastWin32Error();
            if (error == 7022) return false; // ERROR_CTX_WINSTATION_NOT_FOUND
            throw new System.ComponentModel.Win32Exception(error);
        }
        try { return !String.IsNullOrEmpty(Marshal.PtrToStringUni(buffer)); }
        finally { WTSFreeMemory(buffer); }
    }
}
'@
        if (![AppGuardLabSession]::WTSLogoffSession([IntPtr]::Zero, $id, $true)) {
            $code=[Runtime.InteropServices.Marshal]::GetLastWin32Error()
            throw "Interactive guest logoff failed (Win32 $code)."
        }
        for ($i=0; $i -lt 30; $i++) {
            if (![AppGuardLabSession]::HasUser($id)) { return 'Logged off' }
            Start-Sleep -Milliseconds 500
        }
        throw 'The lab account is still assigned to the desktop session.'
    }
    if ($logoff -eq 'Logged off') { Check-Restriction 'Interactive logoff' } else { Record $logoff }
    if ($LogoffOnly) { return }
    $before=Invoke-Command -Session $target { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks }
    Invoke-Command -Session $target { shutdown.exe /r /t 5; if ($LASTEXITCODE) { throw 'Guest restart request failed.' } }
    Remove-PSSession $target
    $target=$null
    $deadline=[DateTime]::UtcNow.AddMinutes(4)
    do {
        Start-Sleep -Seconds 5
        $candidate=$null
        try {
            $candidate=New-PSSession -VMName $names[0] -Credential $TargetCredential -ErrorAction Stop
            $after=Invoke-Command -Session $candidate { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks }
            if ($after -gt $before) { $target=$candidate; break }
        } catch { Write-Verbose 'Target is restarting.' }
        if ($candidate) { Remove-PSSession $candidate }
    } until ([DateTime]::UtcNow -ge $deadline)
    if (!$target) { throw 'Target reboot or reconnection unconfirmed.' }
    Check-Restriction 'After verified target reboot'
    if ($PreviousTargetStage) {
        Invoke-Command -Session $target -ArgumentList $PreviousTargetStage {
            param($name)
            $ErrorActionPreference='Stop'
            if ($name -notmatch '^AppGuard-Lifecycle-[a-f0-9]{32}$') { throw 'Unexpected old staging name.' }
            $path=Join-Path 'C:\Program Files' $name
            if (Test-Path -LiteralPath $path) {
                $entry=Get-Item -Force -LiteralPath $path
                if (!$entry.PSIsContainer -or $entry.FullName -ne $path -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected old staging path.' }
                if (Get-ChildItem -LiteralPath $path -Recurse -Force -Attributes ReparsePoint | Select-Object -First 1) { throw 'Reparse point in old staging directory.' }
                Remove-Item -LiteralPath $entry.FullName -Force -Recurse
            }
            if (Test-Path -LiteralPath $path) { throw 'Old staging directory remains.' }
        }
        Record "Previous target staging directory verified absent: $PreviousTargetStage."
    }
} catch { Record "Trial incomplete: $($_.Exception.Message)"; throw }
finally {
    try {
        if ($bfeRecoveryPending) { throw 'BFE recovery remains unverified. Preserve the installed service, filters and stage.' }
        if ($target -and $applied) {
            if ($LivePreBfe) {
                Invoke-Command -Session $target -ArgumentList $dir,$targetRun {
                    param($dir,$run)
                    $task="AppGuardBootRestore$($run.Substring($run.Length-32))"
                    $directTask="AppGuardBootDirect$($run.Substring($run.Length-32))"
                    $taskTree='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree'
                    if ((Get-Service BFE).Status -ne 'Running' -or
                        (Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Services\BFE' Start) -ne 2 -or
                        (Test-Path -LiteralPath "$dir\State\boot-test-armed") -or
                        (Test-Path -LiteralPath (Join-Path $taskTree $task)) -or (Test-Path -LiteralPath (Join-Path $taskTree $directTask))) {
                        throw 'Recovery has not been verified. Preserve the fault stage and installed filters.'
                    }
                }
            }
            if ($NetworkEvidenceOnly) {
                Invoke-Command -Session $target -ArgumentList $dir {
                    param($dir)
                    if ($global:lifecycleWorker -and !$global:lifecycleWorker.HasExited) {
                        if ($global:lifecycleWorker.Path -ne "$dir\AppGuard.Service.exe") { throw 'Unexpected worker identity during cleanup.' }
                        $global:lifecycleWorker.Kill()
                        if (!$global:lifecycleWorker.WaitForExit(5000)) { throw 'Worker exit unconfirmed.' }
                    }
                }
            }
            Invoke-Command -Session $target -ArgumentList $client,$fixture {
                param($control,$fixture)
                & $control remove $fixture | Out-Null
                if ($LASTEXITCODE) { throw 'Owned WFP cleanup failed.' }
                & $control status $fixture | Out-Null
                if ($LASTEXITCODE -ne 3) { throw 'Owned filter absence unverified.' }
            }
            Record 'Owned WFP cleanup verified.'
        }
        if ($target -and $staged) {
            Invoke-Command -Session $target -ArgumentList $dir,$targetRun {
                param($dir,$run)
                if ($run -notmatch '^AppGuard-Lifecycle-[a-f0-9]{32}$' -or !(Test-Path -LiteralPath $dir)) { return }
                if ((Resolve-Path -LiteralPath $dir).Path -ne "C:\Program Files\$run") { throw 'Unexpected worker staging path.' }
                Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Stop
            }
        }
    } catch { Record "Trial cleanup incomplete: $($_.Exception.Message)"; throw }
    finally {
        try {
            if ($peer -and $peerStaged) { Invoke-Command -Session $peer -ArgumentList $peerDir,$run {
                param($dir,$run)
                if ($global:lifecycleListener -and !$global:lifecycleListener.HasExited) {
                    $global:lifecycleListener.Kill()
                    if (!$global:lifecycleListener.WaitForExit(5000)) { throw 'Peer listener did not exit.' }
                }
                if ($global:lifecycleRule -eq $run) { Remove-NetFirewallRule -Name $run -ErrorAction Stop }
                if ($run -notmatch '^AppGuard-Lifecycle-[a-f0-9]{32}$' -or (Resolve-Path -LiteralPath $dir).Path -ne "C:\Program Files\$run") { throw 'Unexpected listener staging path.' }
                Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Stop
            } }
        } catch { Record "Peer cleanup incomplete: $($_.Exception.Message)"; throw }
        finally { foreach ($session in $target,$peer) { if ($session) { Remove-PSSession $session } } }
    }
}
