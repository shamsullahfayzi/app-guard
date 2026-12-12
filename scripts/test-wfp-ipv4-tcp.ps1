#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string] $TargetVm = 'AppGuar-Target',
    [string] $PeerVm = 'AppGuard-Peer',
    [ValidateSet('IPv4', 'IPv6')]
    [string] $AddressFamily = 'IPv4',
    [ValidateSet('TCP', 'UDP')]
    [string] $Transport = 'TCP',
    [switch] $HostFirewallFirstRequest
)

$ErrorActionPreference = 'Stop'
if ($HostFirewallFirstRequest -and ($AddressFamily -ne 'IPv4' -or $Transport -ne 'TCP')) {
    throw 'The Windows Firewall first-request trial requires IPv4 TCP.'
}
$adapters = @(Get-VMNetworkAdapter -VMName $TargetVm, $PeerVm)
if ($adapters.Count -ne 2 -or $adapters[0].VMName -eq $adapters[1].VMName -or
    -not $adapters[0].SwitchName -or $adapters[0].SwitchName -ne $adapters[1].SwitchName -or
    (Get-VMSwitch -Name $adapters[0].SwitchName).SwitchType -ne 'Private' -or
    @(Get-VMNetworkAdapter -All | Where-Object SwitchName -eq $adapters[0].SwitchName).Count -ne 2) {
    throw 'The trial requires two guests and only those guests on the same private switch.'
}

$root = Split-Path -Parent $PSScriptRoot
$archive = Join-Path $root 'artifacts/phase3-diagnostics/AppGuard-WfpLab-Diagnostics.zip'
if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) { throw 'The current lab fixture ZIP is missing.' }

$targetAddress = '192.0.2.10'
$peerAddress = '192.0.2.20'
if ($AddressFamily -eq 'IPv6') {
    $targetAddress = 'fd42:6170:7067:3::10'
    $peerAddress = 'fd42:6170:7067:3::20'
}
$protocol = $Transport.ToLowerInvariant()
$run = "$($AddressFamily.ToLowerInvariant())-$protocol-$([Guid]::NewGuid().ToString('N'))"
if ($HostFirewallFirstRequest) { $run = "first-request-$run" }
$output = Join-Path $root "artifacts/phase3-diagnostics/$run"
New-Item -ItemType Directory -Path $output | Out-Null
$target = $null
$peer = $null
$captureStarted = $false
$stage = 'connecting to the target VM'
$completed = $false
try {
    $target = New-PSSession -VMName $TargetVm -Credential (Get-Credential -Message "Sign in to $TargetVm")
    $stage = 'connecting to the peer VM'
    $peer = New-PSSession -VMName $PeerVm -Credential (Get-Credential -Message "Sign in to $PeerVm")
    $stage = 'staging the fixture on the target'
    $targetDirectory = Invoke-Command -Session $target -ArgumentList $run -ScriptBlock {
        param($name)
        (New-Item -Path (Join-Path $env:TEMP $name) -ItemType Directory -ErrorAction Stop).FullName
    }
    Copy-Item -LiteralPath $archive -Destination $targetDirectory -ToSession $target
    if ($HostFirewallFirstRequest) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'block-host-apps.ps1') -Destination $targetDirectory -ToSession $target
    }

    $stage = 'checking and staging the peer listener'
    $peerDirectory = Invoke-Command -Session $peer -ArgumentList $run, $peerAddress, $protocol -ScriptBlock {
        param($name, $address, $transport)
        Get-NetIPAddress -IPAddress $address -AddressState Preferred -ErrorAction Stop | Out-Null
        $listener = if ($transport -eq 'tcp') {
            Get-NetTCPConnection -LocalAddress $address -LocalPort 52000 -State Listen -ErrorAction SilentlyContinue
        }
        else {
            Get-NetUDPEndpoint -LocalAddress $address -LocalPort 52000 -ErrorAction SilentlyContinue
        }
        if ($listener) { throw 'Stop the manually started listener on AppGuard-Peer with Ctrl+C. The runner starts its own.' }
        if (-not (Test-Path -LiteralPath 'C:\Temp\AppGuard.WfpLab.exe' -PathType Leaf)) { throw 'The peer fixture is missing.' }
        (New-Item -Path (Join-Path $env:TEMP $name) -ItemType Directory -ErrorAction Stop).FullName
    }
    Copy-Item -LiteralPath $archive -Destination $peerDirectory -ToSession $peer

    $stage = 'starting the peer listener and packet capture'
    Invoke-Command -Session $peer -ArgumentList $run, $peerDirectory, $AddressFamily, $targetAddress, $peerAddress, $protocol -ScriptBlock {
        param($name, $directory, $family, $sourceAddress, $address, $transport)
        Expand-Archive -LiteralPath (Join-Path $directory 'AppGuard-WfpLab-Diagnostics.zip') -DestinationPath $directory
        Copy-Item -LiteralPath (Join-Path $directory 'AppGuard.WfpLab.dll') `
            -Destination 'C:\Temp\AppGuard.WfpLab.dll' -Force -ErrorAction Stop
        $stdout = Join-Path $directory 'listener.out'
        $stderr = Join-Path $directory 'listener.err'
        if ($transport -eq 'udp') {
            $ruleName = "AppGuard-$name"
            New-NetFirewallRule -Name $ruleName -DisplayName $ruleName -Direction Inbound -Action Allow `
                -Program 'C:\Temp\AppGuard.WfpLab.exe' -Protocol UDP -LocalPort 52000 `
                -LocalAddress $address -RemoteAddress $sourceAddress -Profile Any -ErrorAction Stop | Out-Null
            $global:AppGuardTrialUdpRule = $ruleName
        }
        $global:AppGuardTrialListener = Start-Process -FilePath 'C:\Temp\AppGuard.WfpLab.exe' `
            -ArgumentList "listen $transport $address 52000" -WindowStyle Hidden `
            -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru -ErrorAction Stop
        $deadline = [DateTime]::UtcNow.AddSeconds(10)
        do {
            $ready = Select-String -LiteralPath $stdout -Pattern '^Listening on ' -ErrorAction SilentlyContinue
            if (-not $ready -and -not $global:AppGuardTrialListener.HasExited) { Start-Sleep -Milliseconds 100 }
        } until ($ready -or $global:AppGuardTrialListener.HasExited -or [DateTime]::UtcNow -ge $deadline)
        if (-not $ready -or $global:AppGuardTrialListener.HasExited) {
            Get-Content -LiteralPath $stderr
            throw 'The updated peer fixture did not start listening.'
        }
        $status = pktmon status | Out-String
        if ($status -notmatch '(?im)^[ \t]*Packet (?:Monitor|monitoring) is not running\.?[ \t]*\r?$') {
            $filters = [regex]::Matches($status, '(?m)^\s*\d+ +(?<name>\S+) +(?<protocol>\S+) +192\.0\.2\.10 +52000[ \t]*\r?$')
            $filterRows = [regex]::Matches($status, '(?m)^[ \t]*\d+ +\S+ +\S+')
            $otherFilters = @($filters | Where-Object {
                $_.Groups['name'].Value -ne 'AppGuard-Phase3-v4' -or $_.Groups['protocol'].Value -ne 'TCP'
            })
            $previousCapture = $status -match '(?im)^[ \t]*Log file:[ \t]+C:\\Temp\\AppGuard-v4-tcp\.etl[ \t]*\r?$'
            if (-not $previousCapture -or $filters.Count -eq 0 -or $filters.Count -ne $filterRows.Count -or
                $otherFilters.Count -ne 0 -or $status -notmatch '(?m)^[ \t]+192\.0\.2\.20[ \t]*\r?$') {
                throw "An unrecognized Packet Monitor capture is active. $status"
            }

            'Stopping the previous AppGuard IPv4 lab capture. Its ETL is retained.'
            pktmon stop
            if ($LASTEXITCODE -ne 0) { throw "Stopping the previous lab capture failed ($LASTEXITCODE)." }
        }
        if ($family -eq 'IPv6' -or $transport -eq 'udp') {
            $filterName = "AppGuard-Phase3-v$($family.Substring(3))-$transport"
            $filterList = pktmon filter list | Out-String
            if ($LASTEXITCODE -ne 0) { throw "Could not read Packet Monitor filters ($LASTEXITCODE)." }
            if ($filterList -notmatch "(?m)^[ \t]*\d+[ \t]+$filterName[ \t]") {
                pktmon filter add $filterName -d $family -i $sourceAddress $address -t $transport -p 52000
                if ($LASTEXITCODE -ne 0) { throw "Could not register the $family $transport lab capture filter ($LASTEXITCODE)." }
            }
        }
        "Peer capture start UTC: $([DateTimeOffset]::UtcNow.ToString('O'))"
        pktmon filter list
        pktmon start --capture --comp nics --pkt-size 0 --file-name "C:\Temp\$name.etl"
        if ($LASTEXITCODE -ne 0) { throw "Packet Monitor start failed ($LASTEXITCODE)." }
    } | Tee-Object -FilePath (Join-Path $output 'peer-capture-start.txt')
    $captureStarted = $true

    $stage = 'running the target probes and applying the lab restriction'
    Invoke-Command -Session $target -ArgumentList $targetDirectory, $targetAddress, $peerAddress, $protocol, ([bool]$HostFirewallFirstRequest) -ScriptBlock {
        param($directory, $sourceAddress, $address, $transport, $firstRequest)
        $ErrorActionPreference = 'Stop'
        Get-NetIPAddress -IPAddress $sourceAddress -AddressState Preferred -ErrorAction Stop | Out-Null
        Expand-Archive -LiteralPath (Join-Path $directory 'AppGuard-WfpLab-Diagnostics.zip') -DestinationPath $directory
        $lab = Join-Path $directory 'AppGuard.WfpLab.exe'
        $enrolled = 'C:\Program Files\AppGuard-Phase3\Enrolled\AppGuard.WfpLab.exe'
        $control = 'C:\Program Files\AppGuard-Phase3\Control\AppGuard.WfpLab.exe'

        function Invoke-Fixture {
            param([string] $Executable, [string[]] $Arguments)

            $ErrorActionPreference = 'Continue'
            & $Executable @Arguments 2>&1 | ForEach-Object { $_.ToString() }
            "Exit code: $LASTEXITCODE"
        }

        if ($firstRequest) {
            $pwsh = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell\7\pwsh.exe'
            if (!(Test-Path -LiteralPath $pwsh -PathType Leaf)) { throw 'Install PowerShell 7 in Program Files inside the target VM.' }
            function Test-FirstProbe([string]$image, [bool]$expectDenied) {
                "Probe start UTC: $([DateTimeOffset]::UtcNow.ToString('O')); executable: $image; expect denial: $expectDenied"
                $lines = @(Invoke-Fixture $image @('probe', 'tcp', $address, '52000', '1', '200'))
                $code = $LASTEXITCODE
                $lines
                $echoes = @($lines -match ' Confirmed 1$')
                if ($expectDenied) {
                    if ($code -ne 2 -or $echoes.Count -or ($lines -join ' ') -notmatch 'access permissions|forbidden|10013') {
                        throw 'Expected explicit socket access denial and no confirmed echo on the first attempt.'
                    }
                } elseif ($code -ne 0 -or $echoes.Count -ne 1) {
                    throw 'Expected one confirmed echo from the unrestricted fixture.'
                }
            }

            Test-FirstProbe $enrolled $false
            Test-FirstProbe $control $false
            $lines = @(& $pwsh -NoProfile -NonInteractive -File (Join-Path $directory 'block-host-apps.ps1') -Program $enrolled)
            $code = $LASTEXITCODE
            $lines
            $created = @($lines -match '^Created HostAppBlock-[a-f0-9]{32} for ')
            if ($code -ne 0 -or $created.Count -ne 1 -or
                !($lines -match '^Verified all requested outbound blocks in the effective Windows Firewall policy\.$')) {
                throw 'Effective policy readback failed. Any block created by the script remains installed in the target lab VM.'
            }
            "Effective policy verified UTC: $([DateTimeOffset]::UtcNow.ToString('O'))"
            Test-FirstProbe $enrolled $true
            Test-FirstProbe $control $false
            return
        }

        'Initial WFP status'
        Invoke-Fixture $lab @('status', $enrolled)
        if ($LASTEXITCODE -ne 3) { throw 'Expected a clean lab restriction before starting.' }

        foreach ($probe in $control, $enrolled) {
            "Baseline: $probe"
            Invoke-Fixture $probe @('probe', $transport, $address, '52000', '3', '200')
            if ($LASTEXITCODE -ne 0) { throw 'The unrestricted baseline must succeed for both target paths.' }
        }

        $stdout = Join-Path $directory 'established.out'
        $stderr = Join-Path $directory 'established.err'
        $applyAttempted = $false
        $flow = Start-Process -FilePath $enrolled -ArgumentList "probe $transport $address 52000 160 250" `
            -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
        try {
            $null = $flow.Handle
            $deadline = [DateTime]::UtcNow.AddSeconds(10)
            do {
                $ready = Select-String -LiteralPath $stdout -Pattern ' Confirmed 3$' -ErrorAction SilentlyContinue
                if (-not $ready -and -not $flow.HasExited) { Start-Sleep -Milliseconds 100 }
            } until ($ready -or $flow.HasExited -or [DateTime]::UtcNow -ge $deadline)
            if (-not $ready -or $flow.HasExited) { throw 'The long-running enrolled flow did not establish.' }

            $applyAttempted = $true
            "Apply start UTC: $([DateTimeOffset]::UtcNow.ToString('O'))"
            Invoke-Fixture $lab @('apply', $enrolled)
            if ($LASTEXITCODE -ne 0) { throw 'WFP apply/readback did not succeed.' }
            "Apply returned UTC: $([DateTimeOffset]::UtcNow.ToString('O'))"
            if (-not $flow.WaitForExit(8000)) {
                throw 'The established probe stayed active for eight seconds after readback. Review the capture.'
            }
            "Established probe exit code: $($flow.ExitCode)"

            'New enrolled probe'
            Invoke-Fixture $enrolled @('probe', $transport, $address, '52000', '3', '200')
            'Unenrolled control after apply'
            Invoke-Fixture $control @('probe', $transport, $address, '52000', '3', '200')
        }
        finally {
            try {
                if ($applyAttempted) {
                    'Ownership-checked cleanup'
                    Invoke-Fixture $lab @('remove', $enrolled)
                    'Post-cleanup WFP status'
                    Invoke-Fixture $lab @('status', $enrolled)
                }
            }
            finally {
                'Established probe stdout:'
                Get-Content -LiteralPath $stdout
                'Established probe stderr:'
                Get-Content -LiteralPath $stderr
                $flow.Dispose()
            }
        }
    } 2>&1 | Tee-Object -FilePath (Join-Path $output 'target-trial.txt')
    if ($HostFirewallFirstRequest) {
        $stage = 'verifying the independent peer receipts'
        $peerLog = Join-Path $output 'peer-listener.txt'
        Copy-Item -Path "$peerDirectory\listener.out" -Destination $peerLog -FromSession $peer
        $receipts = @(Get-Content -LiteralPath $peerLog | Where-Object { $_ -match ' Received \d+$' })
        if ($receipts.Count -ne 3 -or @($receipts -match ' Received 1$').Count -ne 3) {
            throw 'Expected exactly three peer receipts for the two baseline probes and the final control.'
        }
        $stage = 'removing the verified trial rule'
        $created = @(Get-Content -LiteralPath (Join-Path $output 'target-trial.txt') | Where-Object {
            $_ -match '^Created HostAppBlock-[a-f0-9]{32} for '
        })
        if ($created.Count -ne 1) { throw 'No unique rule name was recorded for cleanup.' }
        $ruleName = ($created[0] -split ' ', 4)[1]
        Invoke-Command -Session $target -ArgumentList $ruleName -ScriptBlock {
            param($name)
            $enrolled = 'C:\Program Files\AppGuard-Phase3\Enrolled\AppGuard.WfpLab.exe'
            $rule = Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction Stop
            if ($rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block' -or
                $rule.DisplayName -ne "Host outbound block: $([IO.Path]::GetFileName($enrolled))" -or
                ($rule | Get-NetFirewallApplicationFilter -ErrorAction Stop).Program -ne $enrolled) {
                throw 'The exact rule created by this trial could not be verified for removal.'
            }
            $rule | Remove-NetFirewallRule -ErrorAction Stop
            if (Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object Name -EQ $name) {
                throw 'The trial block remains in the persistent store.'
            }
            "Removed the verified trial rule $name."
        } | Tee-Object -FilePath (Join-Path $output 'target-trial.txt') -Append
        'FIRST REQUEST PASS: explicit denial, no enrolled echo, and exactly three expected peer receipts.' |
            Tee-Object -FilePath (Join-Path $output 'first-request-result.txt')
    }
    $completed = $true
}
catch {
    "Trial stopped while ${stage}. $($_.Exception.Message)" |
        Tee-Object -FilePath (Join-Path $output 'trial-error.txt')
    throw
}
finally {
    try {
        if ($captureStarted) {
            Invoke-Command -Session $peer -ArgumentList $run -ScriptBlock {
                param($name)
                pktmon stop
                if ($LASTEXITCODE -ne 0) { throw "Packet Monitor stop failed ($LASTEXITCODE)." }
                pktmon etl2pcap "C:\Temp\$name.etl" --out "C:\Temp\$name.pcapng"
                if ($LASTEXITCODE -ne 0) { throw "Packet conversion failed ($LASTEXITCODE)." }
            } | Tee-Object -FilePath (Join-Path $output 'peer-capture.txt')
            Copy-Item -LiteralPath "C:\Temp\$run.pcapng" -Destination $output -FromSession $peer
            if ($HostFirewallFirstRequest) {
                Copy-Item -Path "$peerDirectory\listener.out" -Destination (Join-Path $output 'peer-listener.txt') -FromSession $peer
            }
        }
    }
    catch {
        "Capture finalization failed. $($_.Exception.Message)" |
            Tee-Object -FilePath (Join-Path $output 'capture-error.txt')
        $completed = $false
        throw
    }
    finally {
        if ($target) { Remove-PSSession -Session $target }
        if ($peer) {
            try {
                Invoke-Command -Session $peer -ScriptBlock {
                    try {
                        if ($global:AppGuardTrialListener) {
                            if (-not $global:AppGuardTrialListener.HasExited) { $global:AppGuardTrialListener.Kill() }
                            $global:AppGuardTrialListener.Dispose()
                        }
                    }
                    finally {
                        if ($global:AppGuardTrialUdpRule) {
                            Remove-NetFirewallRule -Name $global:AppGuardTrialUdpRule -ErrorAction Stop
                            'Removed the temporary UDP listener rule.'
                        }
                    }
                }
            }
            finally {
                Remove-PSSession -Session $peer
            }
        }
        if ($completed) { 'Trial commands completed. Evidence still needs review.' }
        else { 'Trial stopped before all evidence could be collected.' }
        "Evidence directory: $output"
    }
}
