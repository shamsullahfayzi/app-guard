#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string] $TargetVm = 'AppGuar-Target',
    [string] $PeerVm = 'AppGuard-Peer',
    [pscredential] $TargetCredential,
    [pscredential] $PeerCredential,
    [ValidateSet('IPv4', 'IPv6')]
    [string] $AddressFamily = 'IPv4',
    [ValidateSet('TCP', 'UDP')]
    [string] $Transport = 'TCP',
    [ValidateRange(1024, 65534)]
    [int] $EnrolledPort = 52000,
    [switch] $GateAfterReadback,
    [switch] $TraceTargetWfp,
    [switch] $LabStreamCallout,
    [switch] $LateStart,
    [switch] $TestRecovery, [switch] $Coexistence,
    [ValidatePattern('^inbound-ipv[46]-(tcp|udp)-[0-9a-f]{32}$')]
    [string[]] $RecoverRunEvidence
)

$ErrorActionPreference = 'Stop'
if ($TestRecovery -and !($GateAfterReadback -and $LateStart -and $LabStreamCallout -and $Transport -eq 'TCP' -and $EnrolledPort -le 65533)) {
    throw 'Recovery trials require gated late-start TCP and three available ports.'
}
$adapters = @(Get-VMNetworkAdapter -VMName $TargetVm, $PeerVm)
if ($adapters.Count -ne 2 -or $adapters[0].VMName -eq $adapters[1].VMName -or
    -not $adapters[0].SwitchName -or $adapters[0].SwitchName -ne $adapters[1].SwitchName -or
    (Get-VMSwitch -Name $adapters[0].SwitchName).SwitchType -ne 'Private' -or
    @(Get-VMNetworkAdapter -All | Where-Object SwitchName -eq $adapters[0].SwitchName).Count -ne 2) {
    throw 'The trial requires two guests and only those guests on the same private switch.'
}

$targetAddress = '192.0.2.10'
$peerAddress = '192.0.2.20'
if ($AddressFamily -eq 'IPv6') {
    $targetAddress = 'fd42:6170:7067:3::10'
    $peerAddress = 'fd42:6170:7067:3::20'
}
if ($Coexistence) {
    if ($AddressFamily -eq 'IPv6') { $targetAddress='fd42:6170:7067:73::10'; $peerAddress='fd42:6170:7067:73::20' }
    else { $targetAddress='198.18.73.10'; $peerAddress='198.18.73.20' }
}
$protocol = $Transport.ToLowerInvariant()
$run = "inbound-$($AddressFamily.ToLowerInvariant())-$protocol-$([Guid]::NewGuid().ToString('N'))"
$root = Split-Path -Parent $PSScriptRoot
$archive = Join-Path $root 'artifacts/phase3-diagnostics/AppGuard-WfpLab-Diagnostics.zip'
if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) { throw 'The current lab fixture ZIP is missing.' }
$output = Join-Path $root "artifacts/phase3-diagnostics/$run"
New-Item -ItemType Directory -Path $output | Out-Null
$controlPort = $EnrolledPort + 1
@{ enrolled = $EnrolledPort; control = $controlPort } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output 'ports.json') -Encoding Ascii
$target = $null
$peer = $null
$captureStarted = $false
$outerCaptureStarted = $false
$splitTunnelCapture = $Coexistence -and $AddressFamily -eq 'IPv6'
$targetTraceStarted = $false
$stage = 'connecting to the target and peer VMs'
try {
    if (-not $TargetCredential) { $TargetCredential = Get-Credential -Message "Sign in to $TargetVm" }
    if (-not $PeerCredential) { $PeerCredential = Get-Credential -Message "Sign in to $PeerVm" }
    $target = New-PSSession -VMName $TargetVm -Credential $TargetCredential
    $peer = New-PSSession -VMName $PeerVm -Credential $PeerCredential
    if ($Coexistence) {
        $stage = 'verifying simplewall filters and WireGuard tunnel routes'
        Invoke-Command -Session $target -FilePath (Join-Path $PSScriptRoot 'verify-coexistence-firewall.ps1') |
            Tee-Object -FilePath (Join-Path $output 'simplewall.txt')
        foreach ($node in $target,$peer) {
            $local = if ($node.InstanceId -eq $target.InstanceId) { $targetAddress } else { $peerAddress }
            $destination = if ($local -eq $targetAddress) { $peerAddress } else { $targetAddress }
            Invoke-Command -Session $node -ArgumentList $local,$destination {
                param($local,$destination)
                $ErrorActionPreference='Stop'
                Get-NetIPAddress -InterfaceAlias AppGuardLab -IPAddress $local -AddressState Preferred | Select-Object InterfaceAlias,IPAddress
                $routes = @(Find-NetRoute -RemoteIPAddress $destination -LocalIPAddress $local -ErrorAction Stop)
                if ('AppGuardLab' -notin $routes.InterfaceAlias) { throw 'The lab destination is not routed through WireGuard.' }
                if ((Get-Service 'WireGuardTunnel$AppGuardLab').Status -ne 'Running') { throw 'WireGuard tunnel is down.' }
            } | Out-File (Join-Path $output 'wireguard.txt') -Append
        }
    }
    foreach ($prior in $RecoverRunEvidence) {
        $stage = "recovering guest files for $prior"
        $destination = New-Item -ItemType Directory -Path (Join-Path $output "recovered-$prior")
        foreach ($side in 'target', 'peer') {
            $session = if ($side -eq 'target') { $target } else { $peer }
            $files = Invoke-Command -Session $session -ArgumentList $prior, $side -ScriptBlock {
                param($name, $side)
                if ($side -eq 'target') {
                    $directory = Join-Path $env:TEMP $name
                    $paths = @('enrolled-listener.err','enrolled-listener.out','control-listener.err','control-listener.out') |
                        ForEach-Object { Join-Path $directory $_ }
                    $paths += "C:\Temp\$name-wfp.cab"
                } else {
                    $paths = @("C:\Temp\$name.pcapng", "C:\Temp\$name.etl", "C:\Temp\$name-active.out", "C:\Temp\$name-active.err")
                }
                foreach ($path in $paths) {
                    if (Test-Path -LiteralPath $path -PathType Leaf) { $path }
                }
            }
            foreach ($file in $files) {
                Copy-Item -LiteralPath $file -FromSession $session -Destination $destination.FullName -ErrorAction Continue
            }
        }
    }
    if ($GateAfterReadback) {
        $stage = 'staging the gated peer fixture'
        $peerDirectory = Invoke-Command -Session $peer -ArgumentList $run -ScriptBlock {
            param($name)
            (New-Item -Path (Join-Path $env:TEMP $name) -ItemType Directory -ErrorAction Stop).FullName
        }
        Copy-Item -LiteralPath $archive -Destination $peerDirectory -ToSession $peer
        Invoke-Command -Session $peer -ArgumentList $peerDirectory -ScriptBlock {
            param($directory)
            Expand-Archive -LiteralPath (Join-Path $directory 'AppGuard-WfpLab-Diagnostics.zip') -DestinationPath $directory
            $global:AppGuardInboundPeerFixture = Join-Path $directory 'AppGuard.WfpLab.exe'
            $global:AppGuardInboundRelease = Join-Path $directory 'release-sequence-4'
        }
    }
    $stage = 'staging target listeners'
    $targetDirectory = Invoke-Command -Session $target -ArgumentList $run -ScriptBlock {
        param($name)
        (New-Item -Path (Join-Path $env:TEMP $name) -ItemType Directory -ErrorAction Stop).FullName
    }
    Copy-Item -LiteralPath $archive -Destination $targetDirectory -ToSession $target
    if ($LabStreamCallout) { Copy-Item -LiteralPath (Join-Path $root 'tests/AppGuard.WfpLab.Driver/LabStreamControl.cs') -Destination $targetDirectory -ToSession $target }
    Invoke-Command -Session $target -ArgumentList $run, $targetDirectory, $targetAddress, $peerAddress, $protocol, $EnrolledPort, $controlPort, $LabStreamCallout.IsPresent -ScriptBlock {
        param($name, $directory, $address, $remoteAddress, $transport, $enrolledPort, $controlPort, $useStream)
        $global:AppGuardUseLabStream = $useStream
        if ($useStream) {
            Add-Type -Path (Join-Path $directory 'LabStreamControl.cs')
        }
        $ErrorActionPreference = 'Stop'
        Get-NetIPAddress -IPAddress $address -AddressState Preferred -ErrorAction Stop | Out-Null
        Expand-Archive -LiteralPath (Join-Path $directory 'AppGuard-WfpLab-Diagnostics.zip') -DestinationPath $directory
        $global:AppGuardInboundLab = Join-Path $directory 'AppGuard.WfpLab.exe'
        $global:AppGuardInboundEnrolled = 'C:\Program Files\AppGuard-Phase3\Enrolled\AppGuard.WfpLab.exe'
        $control = 'C:\Program Files\AppGuard-Phase3\Control\AppGuard.WfpLab.exe'
        $global:AppGuardInboundListeners = @()
        $global:AppGuardInboundFirewallRules = @()
        $global:AppGuardInboundApplyAttempted = $false
        & $global:AppGuardInboundLab status $global:AppGuardInboundEnrolled
        if ($LASTEXITCODE -ne 3) { throw 'Expected a clean lab restriction before starting.' }

        $fixtures = @(@{ Label = 'enrolled'; Path = $global:AppGuardInboundEnrolled; Port = $enrolledPort },
            @{ Label = 'control'; Path = $control; Port = $controlPort })
        foreach ($fixture in $fixtures) {
            $rule = "AppGuard-$name-$($fixture.Label)"
            New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Inbound -Action Allow `
                -Program $fixture.Path -Protocol $transport -LocalPort $fixture.Port `
                -LocalAddress $address -RemoteAddress $remoteAddress -Profile Any | Out-Null
            $global:AppGuardInboundFirewallRules += $rule
            $stdout = Join-Path $directory "$($fixture.Label)-listener.out"
            $stderr = Join-Path $directory "$($fixture.Label)-listener.err"
            $listener = Start-Process -FilePath $fixture.Path -ArgumentList "listen $transport $address $($fixture.Port)" `
                -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
            $global:AppGuardInboundListeners += $listener
            $deadline = [DateTime]::UtcNow.AddSeconds(10)
            do {
                $ready = Select-String -LiteralPath $stdout -Pattern '^Listening on ' -ErrorAction SilentlyContinue
                if (-not $ready -and -not $listener.HasExited) { Start-Sleep -Milliseconds 100 }
            } until ($ready -or $listener.HasExited -or [DateTime]::UtcNow -ge $deadline)
            if (-not $ready -or $listener.HasExited) {
                $detail = Get-Content -LiteralPath $stderr -ErrorAction SilentlyContinue
                $owners = if ($transport -eq 'tcp') {
                    Get-NetTCPConnection -LocalPort $fixture.Port -State Listen -ErrorAction SilentlyContinue
                } else {
                    Get-NetUDPEndpoint -LocalPort $fixture.Port -ErrorAction SilentlyContinue
                }
                $bindings = @($owners | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) PID=$($_.OwningProcess)" })
                throw "The $($fixture.Label) listener did not start. Fixture stderr: $detail. Current bindings: $bindings"
            }
        }
    } | Tee-Object -FilePath (Join-Path $output 'target-start.txt')

    if ($TraceTargetWfp) {
        $stage = 'starting the target WFP event trace'
        Invoke-Command -Session $target -ArgumentList $run -ScriptBlock {
            param($name)
            # The manifest's Dropped keyword includes classify-drop event 1001 and its reauthorization fields.
            logman create trace "AppGuard-$name" -p Microsoft-Windows-WFP 0x10000000000 5 -o "C:\Temp\$name-wfp.etl" -ets
            if ($LASTEXITCODE -ne 0) { throw "Could not start a dedicated WFP trace ($LASTEXITCODE)." }
        } | Tee-Object -FilePath (Join-Path $output 'target-wfp-trace-start.txt')
        $targetTraceStarted = $true
    }

    if ($splitTunnelCapture) {
        $stage = 'starting the target WireGuard outer capture'
        Invoke-Command -Session $target -ArgumentList $run -ScriptBlock {
            param($name)
            $status = pktmon status | Out-String
            if ($LASTEXITCODE -or $status -notmatch '(?im)^[ \t]*Packet (?:Monitor|monitoring) is not running\.?[ \t]*\r?$') {
                throw "Target Packet Monitor must be idle. $status"
            }
            $filters = pktmon filter list | Out-String
            if ($LASTEXITCODE -or $filters -match '(?m)^\s*\d+\s+') {
                throw 'Target Packet Monitor must have no existing capture filters.'
            }
            $filter = 'AppGuardOuter-' + $name.Substring($name.Length - 10)
            pktmon filter add $filter -d IPv4 -i 192.0.2.10 192.0.2.20 -t UDP -p 51873
            if ($LASTEXITCODE) { throw 'Could not select encrypted tunnel packets on the target.' }
            pktmon start --capture --comp nics --pkt-size 0 --file-name "C:\Temp\$name-outer.etl"
            if ($LASTEXITCODE) {
                pktmon filter remove $filter
                throw 'Could not start the target WireGuard outer capture.'
            }
        } | Tee-Object -FilePath (Join-Path $output 'target-outer-capture-start.txt')
        $outerCaptureStarted = $true
    }

    $stage = 'starting the peer capture'
    if ($splitTunnelCapture) {
        Invoke-Command -Session $peer -FilePath (Join-Path $PSScriptRoot 'peer-ipv6-capture.ps1') -ArgumentList 'Start',$run | Out-File (Join-Path $output 'peer-capture-start.txt')
    } else {
        Invoke-Command -Session $peer -ArgumentList $run, $AddressFamily, $protocol, $targetAddress, $peerAddress -ScriptBlock {
            param($name, $family, $transport, $destination, $source)
            Get-NetIPAddress -IPAddress $source -AddressState Preferred -ErrorAction Stop | Out-Null
            $status = pktmon status | Out-String
            if ($status -notmatch '(?im)^[ \t]*Packet (?:Monitor|monitoring) is not running\.?[ \t]*\r?$') {
                throw "Packet Monitor must be idle before the inbound trial. $status"
            }
            $isTunnel = $source -in '198.18.73.20','fd42:6170:7067:73::20'
            $filters = pktmon filter list | Out-String
            if ($LASTEXITCODE -ne 0) { throw 'Could not list existing capture filters.' }
            $filterName = "AppGuard-Inbound-v$($family.Substring(3))-$transport"
            if ($isTunnel) { $filterName += '-wg' }
            if ($filters -notmatch "(?m)^[ \t]*\d+[ \t]+$filterName[ \t]") {
                pktmon filter add $filterName -d $family -i $source $destination -t $transport
                if ($LASTEXITCODE -ne 0) { throw 'Could not add the inbound lab capture filter.' }
                if ($isTunnel) { $global:AppGuardCoexistenceCaptureFilters = @($filterName) }
            }
            if ($isTunnel) {
                $outer = 'AppGuardWG-' + $name.Substring($name.Length - 10)
                pktmon filter add $outer -d IPv4 -i 192.0.2.10 192.0.2.20 -t UDP -p 51873
                if ($LASTEXITCODE -ne 0) { throw 'Could not select encrypted tunnel packets.' }
                $global:AppGuardCoexistenceCaptureFilters += @($outer)
            }
            pktmon start --capture --comp nics --pkt-size 0 --file-name "C:\Temp\$name.etl"
            if ($LASTEXITCODE -ne 0) { throw 'Could not start the inbound lab capture.' }
        } | Tee-Object -FilePath (Join-Path $output 'peer-capture-start.txt')
    }
    $captureStarted = $true

    $stage = 'running baseline and active inbound probes from the peer'
    Invoke-Command -Session $peer -ArgumentList $run, $targetAddress, $protocol, $EnrolledPort, $controlPort -ScriptBlock {
        param($name, $address, $transport, $enrolledPort, $controlPort)
        $ErrorActionPreference = 'Stop'
        $fixture = if ($global:AppGuardInboundPeerFixture) { $global:AppGuardInboundPeerFixture } else { 'C:\Temp\AppGuard.WfpLab.exe' }
        foreach ($port in $enrolledPort, $controlPort) {
            "Baseline probe to port $port"
            & $fixture probe $transport $address $port 3 200
            if ($LASTEXITCODE -ne 0) { throw "The unrestricted baseline failed on port $port." }
        }
        $global:AppGuardInboundProbeOut = "C:\Temp\$name-active.out"
        $global:AppGuardInboundProbeErr = "C:\Temp\$name-active.err"
        $probeArguments = "probe $transport $address $enrolledPort 160 250"
        $readyPattern = ' Confirmed 3$'
        if ($global:AppGuardInboundRelease) {
            $probeArguments += ' "' + $global:AppGuardInboundRelease + '"'
            $readyPattern = ' Waiting before sending 4$'
        }
        $global:AppGuardInboundProbe = Start-Process -FilePath $fixture -ArgumentList $probeArguments `
            -WindowStyle Hidden -RedirectStandardOutput $global:AppGuardInboundProbeOut `
            -RedirectStandardError $global:AppGuardInboundProbeErr -PassThru
        $null = $global:AppGuardInboundProbe.Handle
        $deadline = [DateTime]::UtcNow.AddSeconds(10)
        do {
            $ready = Select-String -LiteralPath $global:AppGuardInboundProbeOut -Pattern $readyPattern -ErrorAction SilentlyContinue
            if (-not $ready -and -not $global:AppGuardInboundProbe.HasExited) { Start-Sleep -Milliseconds 100 }
        } until ($ready -or $global:AppGuardInboundProbe.HasExited -or [DateTime]::UtcNow -ge $deadline)
        if (-not $ready -or $global:AppGuardInboundProbe.HasExited) { throw 'The active inbound flow did not establish.' }
    } | Tee-Object -FilePath (Join-Path $output 'peer-trial.txt')

    $stage = 'applying and verifying the WFP restriction on the target'
    Invoke-Command -Session $target -ArgumentList $LateStart.IsPresent -ScriptBlock {
        param($late)
        $global:AppGuardInboundApplyAttempted = $true
        "Apply start UTC: $([DateTimeOffset]::UtcNow.ToString('O'))"
        if ($global:AppGuardUseLabStream) {
            if ($late) {
                if ((Get-Service AppGuardStreamLab).Status -ne 'Stopped') { throw 'Expected the driver stopped with the peer gated.' }
                'Driver stopped with the established peer gated before sequence 4.'
                Start-Service AppGuardStreamLab -ErrorAction Stop
                "Driver started UTC: $([DateTimeOffset]::UtcNow.ToString('O'))"
            }
            try {
                if ($late) { "Enrolled established TCP entries captured: $([AppGuardLabStream]::ActivateExisting($global:AppGuardInboundEnrolled))" } else { [AppGuardLabStream]::SetDeny($true) }
                "Stream receive restriction acknowledged UTC: $([DateTimeOffset]::UtcNow.ToString('O'))"
            } catch {
                if (!$late) { throw }
                "Stream activation failed: $($_.Exception.GetBaseException().Message). Continuing isolated diagnostic through ALE readback."
            }
        }
        & $global:AppGuardInboundLab apply $global:AppGuardInboundEnrolled
        if ($LASTEXITCODE -ne 0) { throw 'WFP apply/readback failed.' }
        "Apply returned UTC: $([DateTimeOffset]::UtcNow.ToString('O'))"
    } | Tee-Object -FilePath (Join-Path $output 'target-apply.txt')

    if ($TestRecovery) {
        $stage = 'cancelling a staged policy change and reconciling the prior restriction'
        Invoke-Command -Session $target {
            & $global:AppGuardInboundLab reject-update $global:AppGuardInboundEnrolled
            if ($LASTEXITCODE -ne 0) { throw "Policy rollback verification failed ($LASTEXITCODE)." }
        } | Tee-Object -FilePath (Join-Path $output 'target-update.txt')
    }
    $stage = 'checking active, new and control inbound probes'
    Invoke-Command -Session $peer -ArgumentList $targetAddress, $protocol, $EnrolledPort, $controlPort -ScriptBlock {
        param($address, $transport, $enrolledPort, $controlPort)
        if ($global:AppGuardInboundRelease) {
            "Peer releases sequence 4 UTC: $([DateTimeOffset]::UtcNow.ToString('O'))"
            New-Item -Path $global:AppGuardInboundRelease -ItemType File -ErrorAction Stop | Out-Null
        }
        if (-not $global:AppGuardInboundProbe.WaitForExit(8000)) {
            throw 'The existing enrolled probe was still active eight seconds after apply.'
        }
        "Active enrolled probe exit code: $($global:AppGuardInboundProbe.ExitCode)"
        Get-Content -LiteralPath $global:AppGuardInboundProbeOut, $global:AppGuardInboundProbeErr
        $fixture = if ($global:AppGuardInboundPeerFixture) { $global:AppGuardInboundPeerFixture } else { 'C:\Temp\AppGuard.WfpLab.exe' }
        $ErrorActionPreference = 'Continue'
        foreach ($port in $enrolledPort, $controlPort) {
            "Post-apply probe to port $port"
            & $fixture probe $transport $address $port 3 200 2>&1 | ForEach-Object { $_.ToString() }
            "Post-apply port $port exit code: $LASTEXITCODE"
        }
    } | Tee-Object -FilePath (Join-Path $output 'peer-trial.txt') -Append
    if ($TestRecovery) {
        $trialLog = Get-Content -LiteralPath (Join-Path $output 'peer-trial.txt') -Raw
        if ($trialLog -notmatch '(?m)^Active enrolled probe exit code: 2\r?$' -or
            $trialLog -notmatch "(?m)^Post-apply port $EnrolledPort exit code: 2\r?$") {
            throw 'Expected denial of both the established and new enrolled probes before endpoint handoff.'
        }
        $stage = 'moving the original TCP endpoint to the control under active policy'
        Invoke-Command -Session $target -ArgumentList $targetDirectory,$run,$targetAddress,$peerAddress,$EnrolledPort {
            param($directory,$name,$address,$remote,$port)
            $ErrorActionPreference = 'Stop'
            $old = $global:AppGuardInboundListeners[0]
            if ($old.HasExited -or $old.MainModule.FileName -ne $global:AppGuardInboundEnrolled) { throw 'Original enrolled listener identity mismatch.' }
            $receipts = @(Select-String -LiteralPath (Join-Path $directory 'enrolled-listener.out') -Pattern ' Received (\d+)\s*$' |
                ForEach-Object { $_.Matches[0].Groups[1].Value })
            if (($receipts -join ',') -ne '1,2,3,1,2,3') { throw 'Enrolled listener failed the delivery check before endpoint handoff.' }
            $old.Kill()
            if (!$old.WaitForExit(3000)) { throw 'Original endpoint is still occupied.' }
            $controlPath = 'C:\Program Files\AppGuard-Phase3\Control\AppGuard.WfpLab.exe'
            foreach ($label in 'enrolled-retry','control-reuse') {
                $path = if ($label -eq 'control-reuse') { $controlPath } else { $global:AppGuardInboundEnrolled }
                $listenPort = if ($label -eq 'control-reuse') { $port } else { $port + 2 }
                $rule = "AppGuard-$name-$label"
                New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Inbound -Action Allow -Program $path -Protocol TCP -LocalPort $listenPort -LocalAddress $address -RemoteAddress $remote -Profile Any | Out-Null
                $global:AppGuardInboundFirewallRules += $rule
                $log = Join-Path $directory "$label.out"
                $listener = Start-Process -FilePath $path -ArgumentList "listen tcp $address $listenPort" -WindowStyle Hidden -PassThru -RedirectStandardOutput $log -RedirectStandardError (Join-Path $directory "$label.err")
                $global:AppGuardInboundListeners += $listener
                $deadline = [DateTime]::UtcNow.AddSeconds(5)
                while (!$listener.HasExited -and [DateTime]::UtcNow -lt $deadline -and !(Select-String -LiteralPath $log -Pattern '^Listening on ' -Quiet)) { Start-Sleep -Milliseconds 50 }
                if ($listener.HasExited -or !(Select-String -LiteralPath $log -Pattern '^Listening on ' -Quiet)) { throw "$label did not bind." }
            }
        }
        $stage = 'probing the enrolled image concurrently with exact endpoint reuse by the control'
        Invoke-Command -Session $peer -ArgumentList $targetAddress,$peerAddress,$EnrolledPort {
            param($address,$source,$port)
            $ErrorActionPreference = 'Stop'
            $connection = Select-String -LiteralPath $global:AppGuardInboundProbeOut -Pattern 'TCP connected from (.+):(\d+) to (.+)\.' | Select-Object -First 1
            if (!$connection) { throw 'Original connected endpoint unavailable.' }
            $sourcePort = $connection.Matches[0].Groups[2].Value
            $fixture = $global:AppGuardInboundPeerFixture
            $log = "$global:AppGuardInboundProbeOut.retry"
            $probe = Start-Process -FilePath $fixture -ArgumentList "probe tcp $address $($port+2) 3 200" -RedirectStandardOutput $log -RedirectStandardError "$log.err" -WindowStyle Hidden -PassThru
            try {
                $null = $probe.Handle
                $deadline = [datetime]::UtcNow.AddSeconds(2)
                do {
                    $pending = Get-NetTCPConnection -OwningProcess $probe.Id -RemotePort ($port+2) -State SynSent -ErrorAction SilentlyContinue
                } until ($pending -or $probe.HasExited -or [datetime]::UtcNow -gt $deadline)
                if (!$pending) { throw 'No concurrent enrolled SYN observed.' }
                $connection.Line
                $echoes = @(& $fixture reuse $address $port $source $sourcePort)
                $exit = $LASTEXITCODE
                $echoes
                if ($exit -ne 0 -or (($echoes -match ' Confirmed ' | ForEach-Object { ($_ -split ' ')[-1] }) -join ',') -ne '1,2,3') { throw 'Reused control endpoint failed.' }
                if (!$probe.WaitForExit(6000) -or $probe.ExitCode -ne 2 -or (Select-String -LiteralPath $log -Pattern 'Confirmed|connected')) { throw 'Concurrent enrolled denial failed.' }
                "Concurrent enrolled probe from port $($pending.LocalPort) to $($port+2) exited $($probe.ExitCode)."
            } finally { if (!$probe.HasExited) { $probe.Kill() }; $probe.Dispose() }
        } | Tee-Object -FilePath (Join-Path $output 'peer-reuse.txt')
        Invoke-Command -Session $target -ArgumentList $targetDirectory {
            param($directory)
            foreach ($label in 'control-reuse','enrolled-retry') {
                $lines = @(Get-Content -LiteralPath (Join-Path $directory "$label.out"))
                $label
                $lines
                $seq = ($lines -match ' Received ' | ForEach-Object { ($_ -split ' ')[-1] }) -join ','
                if (($label -eq 'control-reuse' -and $seq -ne '1,2,3') -or ($label -eq 'enrolled-retry' -and $seq)) { throw "$label unexpected receipts." }
            }
        } | Tee-Object -FilePath (Join-Path $output 'target-reuse.txt')
    }
    if ($TraceTargetWfp) {
        $stage = 'mapping the installed WFP filter IDs'
        Invoke-Command -Session $target -ArgumentList $targetDirectory -ScriptBlock {
            param($directory)
            $file = Join-Path $directory 'filters.xml'
            netsh wfp show filters "file=$file" "appid=$global:AppGuardInboundEnrolled" verbose=on | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Could not query installed filter IDs.' }
            [xml] $filters = Get-Content -LiteralPath $file -Raw
            $owned = @($filters.SelectNodes('//*[filterId and filterKey and providerKey]') | Where-Object {
                ([string]$_.providerKey).Trim('{}') -eq '784a521e-306f-446a-a47f-7bd1e1bf43a9'
            })
            foreach ($filter in $owned) { "id=$($filter.filterId) key=$($filter.filterKey) layer=$($filter.layerKey)" }
            "AppGuard filter IDs returned: $($owned.Count)"
        } | Tee-Object -FilePath (Join-Path $output 'target-filter-ids.txt')
        $stage = 'reading WFP decisions for the two fixture ports'
        Invoke-Command -Session $target -ArgumentList $targetAddress, $peerAddress, $protocol, $EnrolledPort, $controlPort, $targetDirectory -ScriptBlock {
            param($local, $remote, $transport, $enrolledPort, $controlPort, $directory)
            $number = if ($transport -eq 'tcp') { 6 } else { 17 }
            foreach ($port in $enrolledPort, $controlPort) {
                $file = Join-Path $directory "events-$port.xml"
                netsh wfp show netevents "file=$file" "protocol=$number" "localaddr=$local" "remoteaddr=$remote" "localport=$port" timewindow=60 | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "WFP event query for port $port failed ($LASTEXITCODE)." }
                [xml]$events = Get-Content -LiteralPath $file -Raw
                $records = @($events.SelectNodes('//*[header and type]'))
                "Port $port records in last 60 seconds: $($records.Count)"
                foreach ($record in $records) {
                    $header = $record.header
                    $decision = $record.SelectSingleNode('./*[filterId]')
                    "$($header.timeStamp) local=$($header.localPort) remote=$($header.remotePort) type=$($record.type) filter=$($decision.filterId) layer=$($decision.layerId) reauth=$($decision.reauthReason) direction=$($decision.msFwpDirection)"
                }
            }
        } | Tee-Object -FilePath (Join-Path $output 'target-netevents.txt')
    }
}
catch {
    "Trial stopped while ${stage}. $($_.Exception.Message)" | Set-Content -LiteralPath (Join-Path $output 'trial-error.txt')
    throw
}
finally {
    try {
        if ($captureStarted -and $splitTunnelCapture) {
            Invoke-Command -Session $peer -FilePath (Join-Path $PSScriptRoot 'peer-ipv6-capture.ps1') -ArgumentList 'Stop',$run | Out-File (Join-Path $output 'peer-capture.txt')
            Copy-Item -FromSession $peer -LiteralPath "C:\Temp\$run.pcapng" -Destination $output
        } elseif ($captureStarted) {
            Invoke-Command -Session $peer -ArgumentList $run -ScriptBlock {
                param($name)
                pktmon stop
                if ($LASTEXITCODE -ne 0) { throw 'Packet Monitor stop failed.' }
                pktmon etl2pcap "C:\Temp\$name.etl" --out "C:\Temp\$name.pcapng"
                if ($LASTEXITCODE -ne 0) { throw 'Packet conversion failed.' }
            } | Tee-Object -FilePath (Join-Path $output 'peer-capture.txt')
            Copy-Item -LiteralPath "C:\Temp\$run.pcapng" -Destination $output -FromSession $peer
        }
    }
    finally {
        try {
            if ($outerCaptureStarted) {
                try {
                    Invoke-Command -Session $target -ArgumentList $run -ScriptBlock {
                        param($name)
                        pktmon stop
                        if ($LASTEXITCODE) { throw 'Target Packet Monitor stop failed.' }
                        pktmon etl2pcap "C:\Temp\$name-outer.etl" --out "C:\Temp\$name-outer.pcapng"
                        if ($LASTEXITCODE) { throw 'Target WireGuard capture conversion failed.' }
                    } | Tee-Object -FilePath (Join-Path $output 'target-outer-capture.txt')
                    Copy-Item -LiteralPath "C:\Temp\$run-outer.pcapng" -Destination $output -FromSession $target
                } finally {
                    Invoke-Command -Session $target -ArgumentList $run -ScriptBlock {
                        param($name)
                        pktmon filter remove ('AppGuardOuter-' + $name.Substring($name.Length - 10))
                        if ($LASTEXITCODE) { throw 'Could not remove the target WireGuard capture filter.' }
                    } | Out-File (Join-Path $output 'target-outer-filter-cleanup.txt')
                }
            }
        } finally {
            try {
                if ($target) {
                    Invoke-Command -Session $target -ArgumentList $targetDirectory -ScriptBlock {
                        param($directory)
                        $ErrorActionPreference = 'Continue'
                        foreach ($listener in $global:AppGuardInboundListeners) {
                            if (-not $listener.HasExited) { $listener.Kill(); $null = $listener.WaitForExit(3000) }
                            $listener.Dispose()
                        }
                        if ($global:AppGuardInboundApplyAttempted) {
                            & $global:AppGuardInboundLab remove $global:AppGuardInboundEnrolled 2>&1 | ForEach-Object { $_.ToString() }
                            "Owned removal exit code: $LASTEXITCODE"
                            & $global:AppGuardInboundLab status $global:AppGuardInboundEnrolled 2>&1 | ForEach-Object { $_.ToString() }
                            "Post-cleanup status exit code: $LASTEXITCODE"
                            if ($global:AppGuardUseLabStream -and $LASTEXITCODE -eq 3) { [AppGuardLabStream]::SetDeny($false) }
                        }
                        foreach ($rule in $global:AppGuardInboundFirewallRules) {
                            Remove-NetFirewallRule -Name $rule -ErrorAction Stop
                        }
                        if ($directory) {
                            foreach ($label in 'enrolled', 'control') {
                                $log = Join-Path $directory "$label-listener.out"
                                if (Test-Path -LiteralPath $log -PathType Leaf) {
                                    "$label listener log:"
                                    Get-Content -LiteralPath $log
                                }
                            }
                        }
                    } | Tee-Object -FilePath (Join-Path $output 'target-cleanup.txt')
                }
            }
            finally {
                try {
                    if ($targetTraceStarted) {
                        Invoke-Command -Session $target -ArgumentList $run -ScriptBlock {
                            param($name)
                            logman stop "AppGuard-$name" -ets
                            if ($LASTEXITCODE -ne 0) { throw "Could not stop the dedicated WFP trace ($LASTEXITCODE)." }
                        } | Tee-Object -FilePath (Join-Path $output 'target-wfp-trace-stop.txt')
                        Copy-Item -LiteralPath "C:\Temp\$run-wfp.etl" -Destination $output -FromSession $target
                    }
                }
                finally {
                    if ($target) { Remove-PSSession -Session $target }
                    if ($peer) {
                        try {
                            if ($Coexistence -and !$splitTunnelCapture) {
                                Invoke-Command -Session $peer {
                                    foreach ($filter in $global:AppGuardCoexistenceCaptureFilters) {
                                        pktmon filter remove $filter
                                        if ($LASTEXITCODE) { throw "Could not remove capture filter $filter." }
                                    }
                                } | Out-File (Join-Path $output 'capture-filter-cleanup.txt')
                            }
                        } finally { Remove-PSSession -Session $peer }
                    }
                    "Evidence directory: $output"
                }
                }
        }
    }
}

if ($GateAfterReadback) {
    $cleanup = Get-Content -LiteralPath (Join-Path $output 'target-cleanup.txt') -Raw
    $listeners = [regex]::Match($cleanup, '(?ms)^enrolled listener log:\r?\n(?<enrolled>.*?)^control listener log:\r?\n(?<control>.*)$')
    if (-not $listeners.Success) { throw 'Incomplete target listener evidence.' }
    $receipts = [regex]::Matches($listeners.Groups['enrolled'].Value, '(?m) Received (\d+)\r?$')
    $sequences = @($receipts | ForEach-Object { $_.Groups[1].Value })
    if ($sequences -contains '4') { throw 'Established inbound restriction failed: enrolled listener received gated sequence 4.' }
    if ($LateStart -and !(Select-String -LiteralPath (Join-Path $output 'target-apply.txt') -Pattern '^Stream receive restriction acknowledged UTC:')) { throw 'The stream restriction was not acknowledged.' }
    if (($sequences -join ',') -ne '1,2,3,1,2,3') { throw 'Unexpected enrolled baseline or established-flow receipts.' }
    $peerLog = Get-Content -LiteralPath (Join-Path $output 'peer-trial.txt') -Raw
    $control = [regex]::Match($peerLog, "(?ms)^Post-apply probe to port $controlPort\r?\n(?<probe>.*?)^Post-apply port $controlPort exit code: 0\r?$")
    $echoes = [regex]::Matches($control.Groups['probe'].Value, '(?m) Confirmed (\d+)\r?$')
    if (($echoes.ForEach({ $_.Groups[1].Value }) -join ',') -ne '1,2,3') { throw 'Missing one or more post-apply control echoes.' }
    if ($Coexistence) {
        & (Join-Path $PSScriptRoot 'verify-wfp-coexistence-capture.ps1') -Directory $output -Family $AddressFamily -RequireSplitCapture:$splitTunnelCapture |
            Tee-Object -FilePath (Join-Path $output 'wire-verification.txt')
    }
}
