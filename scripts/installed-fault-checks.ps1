# Dot-sourced by the lifecycle runner after staging the isolated guests.
function Invoke-InstalledFaultChecks {
    param([switch] $Recover)
    $service = "AppGuardFault$($targetRun.Substring($targetRun.Length-32))"
    $binPath = "`"$dir\AppGuard.Service.exe`" --installed-fault-service `"$dir`""
    $exePin = (Get-FileHash -LiteralPath (Join-Path $bin 'AppGuard.Service.exe')).Hash
    $dllPin = (Get-FileHash -LiteralPath (Join-Path $bin 'AppGuard.Service.dll')).Hash
    $bfeInitial = @()
    $rollbackTask = "AppGuardBootRestore$($targetRun.Substring($targetRun.Length-32))"
    $directTask = "AppGuardBootDirect$($targetRun.Substring($targetRun.Length-32))"
    $controlledRestart = $VerifyBootAndBfe -or $LivePreBfe -or $ManagedRebootOnly
    try {
        if (!$Recover) {
        Invoke-Command -Session $target -ArgumentList $dir,$client,$fixture,$service,$binPath,$exePin,$dllPin,([bool]$PreviewPerformance) {
            param($dir,$client,$fixture,$service,$binPath,$exePin,$dllPin,$performance)
            $ErrorActionPreference='Stop'
            if ((Get-FileHash -LiteralPath "$dir\AppGuard.Service.exe").Hash -ne $exePin -or
                (Get-FileHash -LiteralPath "$dir\AppGuard.Service.dll").Hash -ne $dllPin) { throw 'Installed binary digest mismatch.' }
            & "$dir\AppGuard.Service.exe" --provision-fault-checkpoint $dir
            if ($LASTEXITCODE) { throw 'Could not commit checkpoint revision 2.' }
            & $client apply $fixture
            if ($LASTEXITCODE) { throw 'Could not apply the reboot-persistent restriction.' }
            New-Service -Name $service -BinaryPathName $binPath -StartupType Automatic | Out-Null
            sc.exe sidtype $service unrestricted | Out-Null
            if ($LASTEXITCODE) { throw 'Could not configure the service SID.' }
            sc.exe sdset $service 'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;LC;;;AU)' | Out-Null
            if ($LASTEXITCODE) { throw 'Could not apply the service ACL.' }
            & "$dir\AppGuard.Service.exe" --verify-fault-acl $dir
            if ($LASTEXITCODE) { throw 'Restricted SCM ACL verification failed.' }
            if ($performance) { New-Item -Path "$dir\State\performance-fixture" -ItemType File | Out-Null }
            Start-Service $service
            $registration=Get-CimInstance Win32_Service -Filter "Name='$service'"
            $image=Get-CimInstance Win32_Process -Filter "ProcessId=$($registration.ProcessId)"
            if ($registration.StartName -ne 'LocalSystem' -or $registration.StartMode -ne 'Auto' -or
                $registration.PathName -ne $binPath -or $registration.ProcessId -eq 0 -or
                $image.ExecutablePath -ne "$dir\AppGuard.Service.exe" -or
                (Invoke-CimMethod -InputObject $image -MethodName GetOwnerSid).Sid -ne 'S-1-5-18') {
                throw 'Installed SCM process identity did not match.'
            }
            for ($i=0; $i -lt 50; $i++) {
                if (Select-String -LiteralPath "$dir\State\installed-service.txt" -Pattern 'SCM token verified: LocalSystem, expected service SID present' -Quiet -ErrorAction SilentlyContinue) {
                    'Installed service identity verified against SCM, expected service SID, running image and pre-staged digests.'
                    & "$dir\AppGuard.Service.exe" --flush-fault-registration $dir
                    if ($LASTEXITCODE) { throw 'SCM registration did not flush before the power cut.' }
                    return
                }
                Start-Sleep -Milliseconds 200
            }
            throw 'The installed service did not confirm its token.'
        } | Tee-Object -FilePath $log -Append
        if ($PreviewPerformance) {
            . (Join-Path $PSScriptRoot 'measure-preview-process.ps1')
            Check-Restriction 'Before preview performance sampling'
            $peerOffset = Invoke-Command -Session $peer { @(Get-Content -LiteralPath $global:lifecyclePeerStdout).Count }
            $processId = Invoke-Command -Session $target -ArgumentList $service {
                param($name)
                (Get-CimInstance Win32_Service -Filter "Name='$name'").ProcessId
            }
            $measurement = @{
                ProcessId=$processId; Image="$dir\AppGuard.Service.exe"; RequestFile="$dir\State\performance-request"
                EventLog="$dir\State\installed-service.txt"; ExpectedResult='explicit-denial/three-echoes'; MemoryTargetMB=80
                IdleCpuGate=$true; TargetSession=$target; PeerSession=$peer
            }
            Measure-PreviewProcess @measurement |
                Tee-Object -FilePath $log -Append
            $receipts = @(Get-PeerFixtureReceipts -Offset $peerOffset)
            $receipts | Tee-Object -FilePath $log -Append
            if ($receipts.Count -ne 360) { throw "Performance workload expected 360 control payloads; peer recorded $($receipts.Count)." }
            Record 'PERF peer verified 360 control payloads across 120 gated enrolled attempts.'
            return
        }
        if ($BfeRestartPreflight -or $SafeBfePreflight) {
            $access = Invoke-Command -Session $target -ArgumentList $dir {
                param($dir)
                $bfe=Get-Service -Name BFE -ErrorAction Stop
                $running=@($bfe.DependentServices | Where-Object Status -NE Stopped | Select-Object -ExpandProperty Name)
                "BFE baseline state: $($bfe.Status)."
                if ($running) { "Active BFE dependent services: $($running -join ', ')." }
                else { 'No active BFE dependent services.' }
                New-Item -ItemType File -Path "$dir\State\bfe-access-check" -ErrorAction Stop | Out-Null
                for ($i=0; $i -lt 60; $i++) {
                    $lines=Get-Content -LiteralPath "$dir\State\installed-service.txt"
                    if ($lines -match 'Read-only BFE access check finished\.') {
                        $lines | Where-Object { $_ -match 'LocalSystem BFE capability|BFE SCM|Read-only BFE' }
                        return
                    }
                    Start-Sleep -Milliseconds 250
                }
                throw 'The read-only SCM access check did not finish.'
            }
            $access | Tee-Object -FilePath $log -Append
            $offset=Invoke-Command -Session $peer { @(Get-Content -LiteralPath $global:lifecyclePeerStdout).Count }
            Check-Restriction 'BFE Running baseline'
            $receipts=Invoke-Command -Session $peer -ArgumentList $offset {
                param($offset)
                @(Get-Content -LiteralPath $global:lifecyclePeerStdout | Select-Object -Skip $offset | Select-String ' Received \d+$').Count
            }
            if ($receipts -ne 3) { throw "The peer expected exactly three baseline receipts and counted $receipts." }
            Record 'Peer confirmed exactly three baseline receipts, all from the control.'
            if ($SafeBfePreflight) {
                Invoke-Command -Session $target -ArgumentList $dir {
                    param($dir)
                    & "$dir\AppGuard.Service.exe" --check-boot-compatibility $dir
                    if ($LASTEXITCODE) { throw 'The boot-time filter compatibility preflight failed.' }
                } | Tee-Object -FilePath $log -Append
                Check-Restriction 'After boot-time filter compatibility preflight'
            }
            if ($access -contains 'No active BFE dependent services.' -and $access -match 'capability stop: granted\.' -and
                $access -match 'capability start: granted\.' -and $access -match 'BFE SCM state=4; accepts STOP=True\.') {
                Record 'BFE restart preflight passed; a live restart with independent restoration is still required.'
            } else {
                Record 'BFE restart preflight did not establish a safe stop path. The live gate remains open.'
            }
            return
        }
        if ($ManagedRebootOnly) {
            $baselineOffset=Invoke-Command -Session $peer { @(Get-Content -LiteralPath $global:lifecyclePeerStdout).Count }
        }
        Check-Restriction 'Before target restart'
        if ($ManagedRebootOnly) {
            $baselineReceipts=@(Get-PeerFixtureReceipts -Offset $baselineOffset)
            $baselineReceipts | Tee-Object -FilePath $log -Append
            if ($baselineReceipts.Count -ne 3) { throw "Managed reboot baseline expected three control payloads; peer recorded $($baselineReceipts.Count)." }
            Invoke-Command -Session $target -ArgumentList $dir {
                param($dir)
                New-Item -Path "$dir\State\managed-reboot-test" -ItemType File -ErrorAction Stop | Out-Null
            }
        }
        if ($LivePreBfe) {
            $bfeInitial=@(Invoke-Command -Session $target {
                (Get-Service BFE).DependentServices | Where-Object Status -EQ Running | Select-Object -ExpandProperty Name
            })
            Invoke-Command -Session $target -ArgumentList $dir,$rollbackTask,$directTask,([bool]$GuardPreBfe),([bool]$ProtectDirectPreBfe) {
                param($dir,$task,$directTask,$guardLaunch,$testDirect)
                $ErrorActionPreference='Stop'
                if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { throw 'A task already has the recovery name.' }
                $action=New-ScheduledTaskAction -Execute "$dir\AppGuard.Service.exe" -Argument "--restore-boot-lab `"$dir`""
                $trigger=New-ScheduledTaskTrigger -AtStartup
                $trigger.Delay='PT65S'
                Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -User SYSTEM -RunLevel Highest | Out-Null
                [xml]$registered=Export-ScheduledTask -TaskName $task
                $bootDelay=$registered.SelectSingleNode("//*[local-name()='BootTrigger']/*[local-name()='Delay']").InnerText
                $command=$registered.SelectSingleNode("//*[local-name()='Exec']/*[local-name()='Command']").InnerText
                $arguments=$registered.SelectSingleNode("//*[local-name()='Exec']/*[local-name()='Arguments']").InnerText
                $principal=$registered.SelectSingleNode("//*[local-name()='Principal']/*[local-name()='UserId']").InnerText
                if ($command.Trim('"') -ne "$dir\AppGuard.Service.exe" -or
                    $arguments -ne "--restore-boot-lab `"$dir`"" -or
                    $principal -notin 'SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18' -or !$bootDelay -or
                    [Xml.XmlConvert]::ToTimeSpan($bootDelay) -ne [TimeSpan]::FromSeconds(65)) {
                    throw "Boot restoration task readback failed (delay=$bootDelay; principal=$principal)."
                }
                Start-ScheduledTask -TaskName $task
                for ($i=0; $i -lt 60; $i++) {
                    if (Select-String -LiteralPath "$dir\State\installed-service.txt" -Pattern 'Boot recovery task verified its launch;' -Quiet) { break }
                    Start-Sleep -Milliseconds 250
                }
                if ($i -eq 60) { throw 'The independent boot restoration task did not execute.' }
                'Independent SYSTEM restoration task executed successfully before arming.'
                if ($guardLaunch) { New-Item -Path "$dir\State\guard-installed-launch" -ItemType File | Out-Null }
                if ($testDirect) {
                    if (Get-ScheduledTask -TaskName $directTask -ErrorAction SilentlyContinue) { throw 'A task already has the direct probe name.' }
                    $directAction=New-ScheduledTaskAction -Execute "$dir\AppGuard.Service.exe" -Argument "--attempt-direct-boot-launch `"$dir`""
                    Register-ScheduledTask -TaskName $directTask -Action $directAction -User SYSTEM -RunLevel Highest | Out-Null
                    & "$dir\AppGuard.Service.exe" --restrict-boot-fixture-execution $dir
                    if ($LASTEXITCODE) { throw 'Could not verify the service-only executable ACL.' }
                    New-Item -Path "$dir\State\test-direct-boot-launch" -ItemType File | Out-Null
                }
                New-Item -Path "$dir\State\boot-arm-request" -ItemType File | Out-Null
                for ($i=0; $i -lt 60; $i++) {
                    if (Select-String -LiteralPath "$dir\State\installed-service.txt" -Pattern 'One-boot BFE window armed through SCM' -Quiet) { break }
                    Start-Sleep -Milliseconds 250
                }
                if ($i -eq 60) { throw 'The installed service did not arm the pre-BFE boot window.' }
                & "$dir\AppGuard.Service.exe" --flush-fault-registration $dir
                if ($LASTEXITCODE) { throw 'Boot test configuration did not flush.' }
                'Owned boot filters and one-boot BFE startup window armed.'
            } | Tee-Object -FilePath $log -Append
        }
        $before=Invoke-Command -Session $target { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks }
        $oldServiceRecord=Invoke-Command -Session $target -ArgumentList $dir {
            param($dir)
            (Select-String -LiteralPath "$dir\State\installed-service.txt" -Pattern 'SCM token verified:' | Select-Object -Last 1).Line
        }
        $peerOffset=Invoke-Command -Session $peer { @(Get-Content -LiteralPath $global:lifecyclePeerStdout).Count }
        Record 'Peer receipt log armed before the target restart.'
        if ($controlledRestart) {
            Invoke-Command -Session $target { shutdown.exe /r /t 4; if ($LASTEXITCODE) { throw 'Guest restart request failed.' } }
            Record 'Graceful restart requested for the boot and BFE replay.'
        }
        Remove-PSSession $target
        $script:target=$null
        if (!$controlledRestart) {
            Stop-VM -Name $names[0] -TurnOff -Force -Confirm:$false
            if ((Get-VM -Name $names[0]).State -ne 'Off') { throw 'Abrupt VM power-off was not verified.' }
            Record 'Hyper-V verified target state Off after Stop-VM -TurnOff.'
            Start-Sleep -Seconds 8
        }
        } else {
            if ((Get-VM -Name $names[0]).State -ne 'Off') { throw 'Expected the powered-off target from the interrupted trial.' }
            $before=0L
            $oldServiceRecord=$null
            $peerOffset=Invoke-Command -Session $peer { @(Get-Content -LiteralPath $global:lifecyclePeerStdout).Count }
            Record 'Peer receipt log rearmed before the first successful boot of the abruptly powered-off target.'
        }
        for ($startAttempt=1; !$controlledRestart -and $startAttempt -le 3; $startAttempt++) {
            try { Start-VM -Name $names[0] -ErrorAction Stop | Out-Null; break }
            catch {
                if ($startAttempt -eq 3 -or $_.Exception.Message -notmatch '0x800705AA|Insufficient system resources') { throw }
                Start-Sleep -Seconds 4
            }
        }
        $deadline=[DateTime]::UtcNow.AddMinutes(5)
        do {
            $candidate=$null
            try {
                $candidate=New-PSSession -VMName $names[0] -Credential $TargetCredential -ErrorAction Stop
                $boot=Invoke-Command -Session $candidate { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks }
                if ($boot -gt $before) { $script:target=$candidate; break }
            } catch { Write-Verbose 'Waiting for a new target boot.' }
            if ($candidate) { Remove-PSSession $candidate }
            Start-Sleep -Seconds 4
        } until ([DateTime]::UtcNow -ge $deadline)
        if (!$script:target) { throw 'Target did not reconnect after power loss.' }
        Invoke-Command -Session $target -ArgumentList $dir,$service {
            param($dir,$service)
            $ErrorActionPreference='Stop'
            & "$dir\AppGuard.Service.exe" --read-fault-checkpoint $dir
            if ($LASTEXITCODE) { throw 'The committed checkpoint did not survive power loss.' }
            (Get-Service $service).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
        } | Tee-Object -FilePath $log -Append
        if ($controlledRestart) { Record 'A new guest boot recovered the checkpoint after graceful restart.' }
        else { Record 'A new guest boot recovered the acknowledged checkpoint after abrupt power loss.' }
        $bootLog=@()
        for ($i=0; $i -lt 40; $i++) {
            $bootLog=@(Invoke-Command -Session $target -ArgumentList $dir {
                param($dir)
                Get-Content "$dir\State\installed-service.txt"
            })
            $markers=@($bootLog | Select-String 'SCM token verified: .*Checkpoint revision=2 lifetime=45\.')
            if ($markers.Count) {
                $latest=$markers[-1]
                $bootProbes=@($bootLog | Select-Object -Skip $latest.LineNumber)
                $completion = if ($ManagedRebootOnly) { 'Managed reboot control:|Service failure' } else { 'probe 8:|Service failure' }
                if (($markers.Count -gt 1 -or $oldServiceRecord) -and
                    $latest.Line -ne $oldServiceRecord -and $bootProbes -match $completion) { break }
            }
            Start-Sleep -Milliseconds 500
        }
        if (!$latest -or (!$oldServiceRecord -and $markers.Count -lt 2) -or $latest.Line -eq $oldServiceRecord) {
            throw 'No fresh automatic-service identity and checkpoint record after power loss.'
        }
        @($latest.Line) + $bootProbes | Tee-Object -FilePath $log -Append
        $bootReceipts=@(Get-PeerFixtureReceipts -Offset $peerOffset)
        $received=$bootReceipts.Count
        if ($ManagedRebootOnly) {
            $bootReceipts | Tee-Object -FilePath $log -Append
            if ($received -ne 3 -or !($bootProbes -match 'Managed startup request before first readback: result=launch-refused\.$') -or
                !($bootProbes -match 'Managed reboot control: BFE=4; result=three-echoes\.$')) {
                throw 'Managed reboot did not establish startup launch refusal and exactly three control receipts.'
            }
            foreach ($attempt in 1..8) {
                if (@($bootProbes -match "Boot or recovery probe ${attempt}: BFE before=4 after=4; result=explicit-denial\.$").Count -ne 1) {
                    throw "Managed reboot probe $attempt failed to verify an enrolled send denial."
                }
            }
            Record 'MANAGED REBOOT PASS: the startup launch was refused before readback, eight gated send attempts were denied, and the peer counted three control payloads.'
            return
        }
        if ($LivePreBfe) {
            if ($GuardPreBfe) {
                $managedPass=($received -eq 6 -and
                    $bootProbes -match 'Pre-BFE traffic: BFE before=1 after=1; enrolled=launch-refused; control=three-echoes\.' -and
                    $bootProbes -match 'Managed post-start probe: BFE=4; enrolled=explicit-denial; control=three-echoes\.')
                if ($ProtectDirectPreBfe) {
                    $managedPass = $managedPass -and ($bootProbes -match 'Direct pre-BFE launch: BFE before=1 after=1; separate System task; result=execute-denied\.')
                }
                "Managed launch recovery peer receipts: $received." | Tee-Object -FilePath $log -Append
                if ($managedPass) { Record 'MANAGED PRE-BFE PASS: the service refused the enrolled launch; both controls accounted for six total peer receipts.' }
                else { Record 'MANAGED PRE-BFE FAIL: launch gate or traffic evidence did not match.' }
                if ($ProtectDirectPreBfe) {
                    Invoke-Command -Session $target -ArgumentList $client,$fixture {
                        param($client,$fixture)
                        & $client status $fixture
                        if ($LASTEXITCODE) { throw 'WFP filter readback failed after the protected launch.' }
                    } | Tee-Object -FilePath $log -Append
                } else { Check-Restriction 'After BFE startup restored' }
                if (!$managedPass) { throw 'The managed live boot check did not pass.' }
                return
            }
            # Only the boot CONTROL sent fixture data in this window. A three-echo control accounts for exactly three receipts.
            $preBfePass = ($received -eq 3 -and
                $bootProbes -match 'Pre-BFE traffic: BFE before=1 after=1; enrolled=explicit-denial; control=three-echoes\.' -and
                $bootProbes -match 'BFE Automatic startup and Running state restored through SCM\.')
            if ($preBfePass) { Record 'LIVE PRE-BFE PASS: verified BFE Stopped during explicit enrolled denial and three peer receipts from the control.' }
            elseif ($bootProbes -match 'Pre-BFE traffic: BFE before=1 after=1; enrolled=three-echoes;') {
                Record "LIVE PRE-BFE FAIL: the enrolled fixture received three echoes while BFE was Stopped. Peer receipts=$received."
            }
            else { Record "LIVE PRE-BFE INCOMPLETE: peer receipts=$received or the pre-BFE denial/readiness sequence did not pass." }
            Check-Restriction 'After BFE startup restored'
            if (!$preBfePass) { throw 'The live pre-BFE enforcement gate did not pass.' }
            return
        }
        if ($received -or $bootProbes -match 'result=echo') { throw 'The peer received an enrolled boot probe.' }
        foreach ($attempt in 1..8) {
            if (@($bootProbes -match "Boot or recovery probe ${attempt}: BFE before=[124] after=[124]; result=explicit-denial\.$").Count -ne 1) {
                throw "Startup probe $attempt did not record a verified explicit denial."
            }
        }
        Record 'Independent peer recorded zero fixture payloads during startup probes.'
        if ($bootProbes -match 'BFE before=[12] after=[12]; result=explicit-denial') {
            Record 'A startup probe was explicitly denied while BFE was not running.'
        } else {
            Record 'Early boot remains open: no explicit denial was observed in a confirmed pre-BFE interval.'
        }
        Check-Restriction 'After verified target boot'
        $restartOffset=Invoke-Command -Session $peer { @(Get-Content -LiteralPath $global:lifecyclePeerStdout).Count }
        $script:bfeRecoveryPending=$true
        $restartLog=@(Invoke-Command -Session $target -ArgumentList $dir {
            param($dir)
            New-Item -Path "$dir\State\bfe-recovery-request" -ItemType File -ErrorAction Stop | Out-Null
            for ($i=0; $i -lt 180; $i++) {
                $lines=Get-Content -LiteralPath "$dir\State\installed-service.txt"
                if ($lines -match 'System BFE recovery attempt finished\.$') {
                    $lines | Where-Object { $_ -match 'LocalSystem BFE capability|System SCM|Stopped-BFE traffic|Recovered-BFE traffic|BFE recovery fixture incomplete' }
                    if ((Get-Service -Name BFE -ErrorAction Stop).Status -ne 'Running') {
                        throw 'The BFE recovery attempt ended without verifying Running.'
                    }
                    return
                }
                Start-Sleep -Milliseconds 500
            }
            throw 'The installed BFE recovery attempt did not finish.'
        } | Tee-Object -FilePath $log -Append)
        $script:bfeRecoveryPending=$false
        $restartReceipts=Invoke-Command -Session $peer -ArgumentList $restartOffset {
            param($offset)
            @(Get-Content -LiteralPath $global:lifecyclePeerStdout | Select-Object -Skip $offset | Select-String ' Received \d+$').Count
        }
        Record "Live BFE restart peer receipts: $restartReceipts."
        if ($restartReceipts -ne 6 -or !($restartLog -match 'System SCM verified BFE Stopped\.$') -or
            !($restartLog -match 'Stopped-BFE traffic: BFE before=1 after=1; enrolled=explicit-denial; control=three-echoes\.$') -or
            !($restartLog -match 'System SCM verified BFE Running after the stop\.$') -or
            !($restartLog -match 'Recovered-BFE traffic: BFE before=4 after=4; enrolled=explicit-denial; control=three-echoes; owned filter readback=True\.$')) {
            throw 'Live BFE restart gate did not pass. Review the recorded SCM states and traffic outcomes.'
        }
        Record 'LIVE BFE RESTART PASS: enrolled traffic denied in both measured states, with verified filters after recovery and six peer receipts from the controls.'
    } finally {
        if ($target) {
            if ($script:bfeRecoveryPending) { throw 'BFE recovery remains unverified. Preserve the installed service, filters and stage.' }
            if ($LivePreBfe) {
                Invoke-Command -Session $target -ArgumentList $dir,$rollbackTask,$directTask,([bool]$ProtectDirectPreBfe) {
                    param($dir,$task,$directTask,$testDirect)
                    $ErrorActionPreference='Stop'
                    $taskKey="HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\$task"
                    $registered=Test-Path -LiteralPath $taskKey
                    if ($registered -and ((Get-Service BFE).Status -ne 'Running' -or (Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Services\BFE' Start) -ne 2)) {
                        schtasks.exe /Run /TN $task | Out-Null
                        if ($LASTEXITCODE) { throw 'Could not trigger the owned restoration task.' }
                    }
                    for ($i=0; $i -lt 80; $i++) {
                        if ((Get-Service BFE).Status -eq 'Running' -and (Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Services\BFE' Start) -eq 2) { break }
                        Start-Sleep -Milliseconds 500
                    }
                    if ($i -eq 80) { throw 'BFE restoration remains pending. Preserve the recovery task and stage.' }
                    & "$dir\AppGuard.Service.exe" --remove-boot-lab-filters $dir
                    if ($LASTEXITCODE) { throw 'Could not verify removal of temporary boot filters.' }
                    if ($registered) {
                        schtasks.exe /Delete /TN $task /F | Out-Null
                        if ($LASTEXITCODE -or (Test-Path -LiteralPath $taskKey)) { throw 'Could not verify removal of the owned restoration task.' }
                    }
                    if ($testDirect) {
                        $directKey="HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\$directTask"
                        if (Test-Path -LiteralPath $directKey) {
                            schtasks.exe /Delete /TN $directTask /F | Out-Null
                            if ($LASTEXITCODE -or (Test-Path -LiteralPath $directKey)) { throw 'Could not remove the owned direct-test task.' }
                        }
                    }
                    'Verified BFE Automatic and Running. Recovery task and owned boot filters removed.'
                } | Tee-Object -FilePath $log -Append
            }
            Invoke-Command -Session $target -ArgumentList $dir,$service,($bfeInitial -join ',') {
                param($dir,$service,$initial)
                $ErrorActionPreference='Stop'
                if ((Get-Service BFE).Status -ne 'Running') { Start-Service BFE }
                foreach ($dependency in ($initial -split ',' | Where-Object { $_ })) {
                    if ((Get-Service $dependency).Status -ne 'Running') { Start-Service $dependency }
                }
                $registration=Get-CimInstance Win32_Service -Filter "Name='$service'"
                if ($registration) {
                    if ($registration.PathName -ne "`"$dir\AppGuard.Service.exe`" --installed-fault-service `"$dir`"") {
                        throw 'Installed lab service ownership could not be verified during cleanup.'
                    }
                    if ((Get-Service $service).Status -ne 'Stopped') { Stop-Service $service }
                    sc.exe delete $service | Out-Null
                    if ($LASTEXITCODE) { throw 'Could not remove the installed test service.' }
                }
                if (Get-CimInstance Win32_Service -Filter "Name='$service'") { throw 'Installed test service still registered.' }
                'Temporary installed service removed. BFE and prior dependencies running.'
            } | Tee-Object -FilePath $log -Append
        }
    }
}
