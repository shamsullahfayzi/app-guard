#Requires -Version 7
#Requires -RunAsAdministrator
param([pscredential] $PeerCredential,
    [ValidatePattern('^AppGuard-Power-[a-f0-9]{32}$')][string] $RecoverSwitch)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$name = 'AppGuard-Power-' + [guid]::NewGuid().ToString('N')
$log = Join-Path $root "artifacts/$name.txt"
$stage = 'C:\Program Files\AppGuard-PowerLab'
$hostIp = '198.18.74.1'
$peerIp = '198.18.74.2'
$port = 52520
$build = Join-Path $root 'src/AppGuard.Service/bin/Release/net10.0-windows'
$fixtureBuild = Join-Path $root 'tests/AppGuard.WfpLab/bin/Release/net10.0-windows'
$archive = Join-Path $root 'artifacts/phase3-diagnostics/AppGuard-WfpLab-Diagnostics.zip'
$enrolled = Join-Path $stage 'Enrolled/AppGuard.WfpLab.exe'
$control = Join-Path $stage 'Control/AppGuard.WfpLab.exe'
function Record($message) { $message | Tee-Object -FilePath $log -Append }
function Check-Traffic([bool] $restricted) {
    $ErrorActionPreference = 'Continue'
    foreach ($exe in $enrolled,$control) {
        $lines = @(& $exe probe tcp $peerIp $port 3 100 2>&1)
        $code = $LASTEXITCODE
        $echoes = @($lines | Select-String ' Confirmed (\d+)$' | ForEach-Object { $_.Matches[0].Groups[1].Value })
        if ($restricted -and $exe -eq $enrolled) {
            if ($code -ne 2 -or $echoes.Count -or ($lines -join ' ') -notmatch 'access permissions|forbidden|10013') { throw 'Enrolled TCP access denial missing.' }
        } else {
            if ($code -or ($echoes -join ',') -ne '1,2,3' -or ($lines -join ' ') -notmatch "TCP connected from $([regex]::Escape($hostIp)):") {
                throw 'Three echoes over the isolated host address were not observed.'
            }
        }
    }
}
try {
    if (Test-Path -LiteralPath $stage) { throw 'Previous workstation power staging directory exists.' }
    if (!(Test-Path -LiteralPath (Join-Path $build 'AppGuard.Service.exe'))) { throw 'Build the service before running this test.' }
    $nic = @(Get-VMNetworkAdapter -VMName AppGuard-Peer)
    if ($RecoverSwitch) {
        $original = Get-VMSwitch -Name 'AppGuard-Phase3'
        $abandoned = Get-VMSwitch | Where-Object Name -EQ $RecoverSwitch
        if ($original.SwitchType -ne 'Private' -or $nic.Count -ne 1 -or
            $nic[0].SwitchName -notin 'AppGuard-Phase3',$RecoverSwitch) { throw 'Unexpected peer attachment during recovery.' }
        if ($abandoned) {
            $guests = @(Get-VMNetworkAdapter -All | Where-Object { $_.SwitchName -eq $RecoverSwitch -and $_.VMName })
            if ($abandoned.SwitchType -ne 'Internal' -or ($guests | Where-Object VMName -NE 'AppGuard-Peer')) {
                throw 'Unexpected attachment on the previous trial switch.'
            }
            if ($nic[0].SwitchName -eq $RecoverSwitch) { Connect-VMNetworkAdapter -VMNetworkAdapter $nic[0] -SwitchName $original.Name }
            $nic = @(Get-VMNetworkAdapter -VMName AppGuard-Peer)
            if ($nic.Count -ne 1 -or $nic[0].SwitchName -ne $original.Name) { throw 'Previous peer attachment restoration unverified.' }
            Remove-VMSwitch -Name $RecoverSwitch -Force
            if (Get-VMSwitch | Where-Object Name -EQ $RecoverSwitch) { throw 'Previous trial switch still present.' }
        }
        Record 'Previous trial switch is absent and the peer is on its original private switch.'
    }
    if ($nic.Count -ne 1 -or $nic[0].SwitchName -ne 'AppGuard-Phase3' -or (Get-VMSwitch -Name $nic[0].SwitchName).SwitchType -ne 'Private') {
        throw 'Expected the original private switch and one peer adapter.'
    }
    if (Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -Like '198.18.74.*') { throw 'The lab subnet is already in use on the workstation.' }
    Record 'Waiting for AppGuard-Peer credentials.'
    if (!$PeerCredential) { $PeerCredential = Get-Credential -Message 'Sign in to AppGuard-Peer for the live power trial' }
    $peer = New-PSSession -VMName AppGuard-Peer -Credential $PeerCredential
    New-VMSwitch -Name $name -SwitchType Internal | Out-Null
    $switchCreated = $true
    Connect-VMNetworkAdapter -VMNetworkAdapter $nic[0] -SwitchName $name
    $peerMoved = $true
    $attached = @(Get-VMNetworkAdapter -All | Where-Object SwitchName -EQ $name)
    if (@($attached | Where-Object VMName -EQ 'AppGuard-Peer').Count -ne 1 -or
        @($attached | Where-Object VMName -NE 'AppGuard-Peer' | Where-Object VMName).Count) { throw 'Unexpected VM on the internal lab switch.' }
    $hostNic = Get-NetAdapter -Name "vEthernet ($name)"
    New-NetIPAddress -InterfaceIndex $hostNic.InterfaceIndex -IPAddress $hostIp -PrefixLength 30 -PolicyStore ActiveStore | Out-Null
    for ($i = 0; $i -lt 40; $i++) {
        if (Get-NetIPAddress -InterfaceIndex $hostNic.InterfaceIndex -IPAddress $hostIp -AddressState Preferred -PolicyStore ActiveStore -ErrorAction SilentlyContinue) { break }
        Start-Sleep -Milliseconds 250
    }
    if ($i -eq 40) { throw 'The workstation test address never became preferred.' }
    $ipInterface = Get-NetIPInterface -InterfaceIndex $hostNic.InterfaceIndex -AddressFamily IPv4 -PolicyStore ActiveStore
    if ($ipInterface.Forwarding -ne 'Disabled') { throw 'Workstation lab adapter is forwarding traffic.' }
    if (!(Get-NetRoute -InterfaceIndex $hostNic.InterfaceIndex -DestinationPrefix '198.18.74.0/30' -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) {
        throw 'The isolated on-link route is missing.'
    }
    $peerStage = Invoke-Command -Session $peer -ArgumentList $name {
        param($name)
        (New-Item -ItemType Directory -Path (Join-Path $env:TEMP $name) -ErrorAction Stop).FullName
    }
    Copy-Item -LiteralPath $archive -ToSession $peer -Destination $peerStage
    Invoke-Command -Session $peer -ArgumentList $name,$peerStage,$peerIp,$hostIp,$port {
        param($name,$directory,$peerIp,$hostIp,$port)
        $ErrorActionPreference = 'Stop'
        $ip = @(Get-NetIPAddress -IPAddress 192.0.2.20)
        if ($ip.Count -ne 1) { throw 'Peer lab adapter missing.' }
        $index = $ip[0].InterfaceIndex
        if ((Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore ActiveStore).Forwarding -ne 'Disabled') {
            throw 'Peer lab adapter is forwarding traffic.'
        }
        if (Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -Like '198.18.74.*') { throw 'The lab subnet is already used on the peer.' }
        New-NetIPAddress -InterfaceIndex $index -IPAddress $peerIp -PrefixLength 30 -PolicyStore ActiveStore | Out-Null
        $global:powerLabIfIndex = $index
        for ($i = 0; $i -lt 40; $i++) {
            if (Get-NetIPAddress -InterfaceIndex $index -IPAddress $peerIp -AddressState Preferred -ErrorAction SilentlyContinue) { break }
            Start-Sleep -Milliseconds 250
        }
        if ($i -eq 40) { throw 'The peer test address never became preferred.' }
        Expand-Archive -LiteralPath (Join-Path $directory 'AppGuard-WfpLab-Diagnostics.zip') -DestinationPath $directory
        $exe = Join-Path $directory 'AppGuard.WfpLab.exe'
        New-NetFirewallRule -Name $name -DisplayName $name -Direction Inbound -Action Allow -Program $exe -Protocol TCP -LocalPort $port -LocalAddress $peerIp -RemoteAddress $hostIp -InterfaceAlias $ip[0].InterfaceAlias | Out-Null
        $global:powerLabRule = $name
        $global:powerLabListener = Start-Process -FilePath $exe -ArgumentList "listen tcp $peerIp $port" -PassThru -WindowStyle Hidden
        for ($i = 0; $i -lt 50; $i++) {
            if ($global:powerLabListener.HasExited) { throw 'Peer listener exited.' }
            if (Get-NetTCPConnection -LocalAddress $peerIp -LocalPort $port -State Listen -OwningProcess $global:powerLabListener.Id -ErrorAction SilentlyContinue) { return }
            Start-Sleep -Milliseconds 200
        }
        throw 'Peer listener did not bind.'
    }
    [void](New-Item -ItemType Directory -Path $stage)
    $staged = $true
    foreach ($kind in 'Enrolled','Control') {
        $destination = (New-Item -ItemType Directory -Path (Join-Path $stage $kind)).FullName
        Get-ChildItem -LiteralPath $fixtureBuild -File | Where-Object Extension -In '.exe','.dll','.json' |
            Copy-Item -Destination $destination
    }
    $kit = Join-Path $root '.tools/dotnet'
    if (Test-Path -LiteralPath (Join-Path $kit 'dotnet.exe')) { $env:DOTNET_ROOT_X64 = $kit }
    & $control status $enrolled | Out-Null
    if ($LASTEXITCODE -ne 3) { throw 'Expected no existing restriction for the power fixture.' }
    Check-Traffic $false
    Record 'Isolated baseline passed. Both paths received echoes 1,2,3.'
    $applyAttempted = $true
    $workerOut = Join-Path $stage 'worker.out'
    $workerError = Join-Path $stage 'worker.err'
    $worker = Start-Process -FilePath (Join-Path $build 'AppGuard.Service.exe') -ArgumentList '--power-evidence-lab-worker' -WindowStyle Hidden -PassThru -RedirectStandardOutput $workerOut -RedirectStandardError $workerError
    for ($i = 0; $i -lt 60; $i++) {
        if ($worker.HasExited) { throw "Worker exited during startup: $(Get-Content -LiteralPath $workerError -Raw)" }
        if (Select-String -LiteralPath $workerOut -Pattern '^Restricted worker ready\.$' -Quiet) { break }
        Start-Sleep -Milliseconds 200
    }
    if ($i -eq 60) { throw 'Power worker readiness timed out.' }
    Check-Traffic $true
    Record 'Before sleep, enrolled TCP access was denied and the control received echoes 1,2,3.'
    $offset = @(Get-Content -LiteralPath $workerOut).Count
    Record 'READY: Put the workstation to sleep using Windows Start > Power > Sleep, wait at least 15 seconds, then wake it.'
    $deadline = [DateTime]::UtcNow.AddMinutes(8)
    do {
        if ($worker.HasExited) { throw "Worker exited: $(Get-Content -LiteralPath $workerError -Raw)" }
        $observed = @(Get-Content -LiteralPath $workerOut | Select-Object -Skip $offset | Where-Object {
            $_ -match '^Generation \d+: .*; stale completion rejected; four filters verified\.$'
        })
        if (($observed -match '\bPowerSuspend\b') -and ($observed -match '\bPowerResume\b')) { break }
        Start-Sleep -Seconds 1
    } while ([DateTime]::UtcNow -lt $deadline)
    $observed | ForEach-Object { Record $_ }
    if (!(($observed -match '\bPowerSuspend\b') -and ($observed -match '\bPowerResume\b'))) { throw 'Both native suspend and resume notifications are required.' }
    & $control status $enrolled | Out-Null
    if ($LASTEXITCODE) { throw 'Post-resume WFP readback failed.' }
    Check-Traffic $true
    Record 'PASS: Real suspend and resume advanced the evidence generation. Stale evidence was rejected, all four WFP filters survived and the post-resume control received echoes 1,2,3.'
} catch {
    Record "Trial incomplete: $($_.Exception.Message)"
    throw
} finally {
    try {
        if ($worker -and !$worker.HasExited) {
            $worker.Kill()
            if (!$worker.WaitForExit(5000)) { throw 'Could not stop the trial worker.' }
        }
        if ($applyAttempted) {
            & $control remove $enrolled | Out-Null
            if ($LASTEXITCODE) { throw 'Owned filter removal failed.' }
            & $control status $enrolled | Out-Null
            if ($LASTEXITCODE -ne 3) { throw 'Owned filter absence unverified.' }
            Record 'Owned filter cleanup verified.'
        }
        if ($staged -and (Resolve-Path -LiteralPath $stage).Path -eq 'C:\Program Files\AppGuard-PowerLab') {
            Remove-Item -LiteralPath $stage -Recurse -Force
        }
    } finally {
        try {
            if ($peerStage) {
                Invoke-Command -Session $peer -ArgumentList $name,$peerStage,$peerIp {
                    param($name,$directory,$peerIp)
                    $ErrorActionPreference = 'Stop'
                    if ($global:powerLabListener -and !$global:powerLabListener.HasExited) {
                        $global:powerLabListener.Kill()
                        if (!$global:powerLabListener.WaitForExit(5000)) { throw 'Could not stop the peer listener.' }
                    }
                    if ($global:powerLabRule -eq $name) { Remove-NetFirewallRule -Name $name }
                    if ($global:powerLabIfIndex) {
                        netsh.exe interface ipv4 delete address "name=$($global:powerLabIfIndex)" "address=$peerIp" store=active | Out-Null
                        if (Get-NetIPAddress -InterfaceIndex $global:powerLabIfIndex | Where-Object IPAddress -EQ $peerIp) { throw 'Temporary peer address still present.' }
                    }
                    if ($name -match '^AppGuard-Power-[a-f0-9]{32}$' -and (Resolve-Path -LiteralPath $directory).Path -eq (Join-Path $env:TEMP $name)) {
                        Remove-Item -LiteralPath $directory -Recurse -Force
                    }
                }
            }
        } finally {
            if ($peerMoved) {
                Connect-VMNetworkAdapter -VMNetworkAdapter $nic[0] -SwitchName 'AppGuard-Phase3'
                if ((Get-VMNetworkAdapter -VMName AppGuard-Peer).SwitchName -ne 'AppGuard-Phase3') { throw 'Peer switch restoration unverified.' }
            }
            if ($switchCreated) { Remove-VMSwitch -Name $name -Force }
            if ($peer) { Remove-PSSession $peer }
            Record 'Temporary switch removed and peer attachment restored.'
        }
    }
}
