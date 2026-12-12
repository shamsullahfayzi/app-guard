#Requires -Version 7
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][ValidatePattern('^AppGuard-Lifecycle-[a-f0-9]{32}$')][string] $RunName,
    [pscredential] $TargetCredential, [pscredential] $PeerCredential, [switch] $DisposablePerformance
)
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot "../artifacts/$RunName.txt"
$log=Join-Path $PSScriptRoot "../artifacts/$RunName-cleanup.txt"
if ($DisposablePerformance) {
    if (!(Select-String -LiteralPath $source -Pattern '^Before preview performance sampling verified:' -Quiet) -or
        !(Select-String -LiteralPath $source -Pattern '^Trial cleanup incomplete:' -Quiet)) {
        throw 'The source must identify an interrupted disposable performance trial.'
    }
} elseif (!(Select-String -LiteralPath $source -Pattern '^After BFE startup restored verified:' -Quiet)) {
    throw 'The source trial must confirm that the target restored BFE.'
}
$targetName=if ($DisposablePerformance) { 'AppGuard-BFE-Disposable' } else { 'AppGuar-Target' }
$switchName=if ($DisposablePerformance) { 'AppGuard-BFE-Private' } else { 'AppGuard-Phase3' }
$switch=Get-VMSwitch -Name $switchName
$adapters=@(Get-VMNetworkAdapter -All | Where-Object SwitchName -EQ $switch.Name)
if ($switch.SwitchType -ne 'Private' -or $adapters.Count -ne 2 -or
    $targetName -notin $adapters.VMName -or 'AppGuard-Peer' -notin $adapters.VMName) {
    throw 'Unexpected target and peer isolation.'
}
'Waiting for the target guest credential.' | Tee-Object -FilePath $log -Append
if (!$TargetCredential) { $TargetCredential=Get-Credential -Message "Sign in to $targetName to confirm trial cleanup" }
try {
    Invoke-Command -VMName $targetName -Credential $TargetCredential -ArgumentList $RunName,([bool]$DisposablePerformance) {
        param($run,$performance)
        $ErrorActionPreference='Stop'
        $dir="C:\Program Files\$run"
        $task="AppGuardBootRestore$($run.Substring($run.Length-32))"
        $service="AppGuardFault$($run.Substring($run.Length-32))"
        $restoreMarker=Join-Path $dir 'State/boot-test-armed'
        if ((Get-Service BFE).Status -ne 'Running' -or
            (Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Services\BFE' Start) -ne 2 -or
            (Test-Path -LiteralPath $restoreMarker)) { throw 'BFE restoration is not verified. Keep the recovery task and stage.' }
        'Verified BFE Running with Automatic startup and no armed recovery marker.'
        if (Test-Path -LiteralPath $dir) {
            $stage=Get-Item -LiteralPath $dir -Force
            if (!$stage.PSIsContainer -or $stage.FullName -ne $dir -or
                ($stage.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected fault stage path.' }
            $fixture="$dir\Enrolled\AppGuard.WfpLab.exe"
            $client="$dir\lab\AppGuard.WfpLab.exe"
            if ($performance) {
                $registration=Get-CimInstance Win32_Service -Filter "Name='$service'"
                if ($registration) {
                    if ($registration.PathName -ne ('"{0}\AppGuard.Service.exe" --installed-fault-service "{0}"' -f $dir)) { throw 'Unexpected performance service registration.' }
                    if ($registration.State -ne 'Stopped') {
                        & $client status $fixture | Out-Null
                        if ($LASTEXITCODE) { throw 'The owned performance restriction could not be verified before service shutdown.' }
                        Stop-Service -Name $service
                    }
                }
            } else {
                & "$dir\AppGuard.Service.exe" --remove-boot-lab-filters $dir
                if ($LASTEXITCODE) { throw 'Could not verify removal of the owned boot filters.' }
            }
            & $client remove $fixture | Out-Null
            if ($LASTEXITCODE) { throw 'Could not remove the owned persistent filters.' }
            & $client status $fixture | Out-Null
            if ($LASTEXITCODE -ne 3) { throw 'Could not verify absence of the owned persistent filters.' }
            'Owned persistent filters verified absent.'
        }
        $serviceKey="HKLM:\SYSTEM\CurrentControlSet\Services\$service"
        if (Test-Path -LiteralPath $serviceKey) {
            $image=Get-ItemPropertyValue -LiteralPath $serviceKey -Name ImagePath
            if ($image -ne "`"$dir\AppGuard.Service.exe`" --installed-fault-service `"$dir`"") { throw 'Unexpected service executable.' }
            if ((Get-Service $service).Status -ne 'Stopped') { Stop-Service -Name $service }
            sc.exe delete $service | Out-Null
            if ($LASTEXITCODE) { throw 'Could not remove the owned test service.' }
        }
        $ErrorActionPreference='Continue'
        $taskXmlText=@(schtasks.exe /Query /TN $task /XML 2>$null)
        $result=$LASTEXITCODE
        $ErrorActionPreference='Stop'
        if (!$result) {
            [xml]$taskXml=$taskXmlText -join [Environment]::NewLine
            $command=$taskXml.SelectSingleNode("//*[local-name()='Exec']/*[local-name()='Command']").InnerText
            $arguments=$taskXml.SelectSingleNode("//*[local-name()='Exec']/*[local-name()='Arguments']").InnerText
            if ($command.Trim('"') -ne "$dir\AppGuard.Service.exe" -or $arguments -ne "--restore-boot-lab `"$dir`"") {
                throw 'Unexpected recovery task action.'
            }
            schtasks.exe /Delete /TN $task /F | Out-Null
            if ($LASTEXITCODE) { throw 'Could not remove the owned recovery task.' }
        }
        if ((Get-Service $service -ErrorAction SilentlyContinue) -or
            (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\$task")) {
            throw 'Owned service or recovery task is still registered.'
        }
        if (Test-Path -LiteralPath $dir) {
            if ((Resolve-Path -LiteralPath $dir).Path -ne "C:\Program Files\$run" -or
                (Get-ChildItem -LiteralPath $dir -Recurse -Force -Attributes ReparsePoint | Select-Object -First 1)) {
                throw 'Unexpected staging tree during cleanup.'
            }
            Remove-Item -LiteralPath $dir -Recurse -Force
        }
        if (Test-Path -LiteralPath $dir) { throw 'Owned staging directory remains.' }
        'Owned service, recovery task and target stage verified absent.'
    } | Tee-Object -FilePath $log -Append
    if (!$PeerCredential) { $PeerCredential=Get-Credential -Message 'Sign in to AppGuard-Peer to confirm pre-BFE trial cleanup' }
    Invoke-Command -VMName AppGuard-Peer -Credential $PeerCredential -ArgumentList $RunName {
        param($run)
        $ErrorActionPreference='Stop'
        $dir="C:\Program Files\$run"
        $exe="$dir\lab\AppGuard.WfpLab.exe"
        foreach ($listener in Get-NetTCPConnection -LocalAddress 192.0.2.20 -LocalPort 52000 -State Listen -ErrorAction SilentlyContinue) {
            $process=Get-Process -Id $listener.OwningProcess -ErrorAction Stop
            try {
                $null=$process.SafeHandle
                if ($process.Path -ne $exe) { continue }
                $process.Kill()
                if (!$process.WaitForExit(5000)) { throw 'Trial listener did not exit.' }
            } finally { $process.Dispose() }
        }
        $rule=Get-NetFirewallRule -Name $run -ErrorAction SilentlyContinue
        if ($rule) {
            if (($rule | Get-NetFirewallApplicationFilter).Program -ne $exe) { throw 'Unexpected peer rule application.' }
            Remove-NetFirewallRule -Name $run
        }
        if (Test-Path -LiteralPath $dir) {
            $item=Get-Item -LiteralPath $dir -Force
            if (!$item.PSIsContainer -or $item.FullName -ne $dir -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                (Get-ChildItem -LiteralPath $dir -Force -Recurse -Attributes ReparsePoint | Select-Object -First 1)) { throw 'Unexpected peer staging tree.' }
            Remove-Item -LiteralPath $item.FullName -Recurse -Force
        }
        if ((Test-Path -LiteralPath $dir) -or (Get-NetFirewallRule -Name $run -ErrorAction SilentlyContinue)) { throw 'Peer cleanup did not verify.' }
        'Owned peer listener, firewall rule and staging directory cleaned up.'
    } | Tee-Object -FilePath $log -Append
} catch {
    "Cleanup incomplete: $($_.Exception.Message)" | Tee-Object -FilePath $log -Append
    throw
}
