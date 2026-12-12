function Measure-PreviewProcess {
    param(
        [int] $ProcessId, [string] $Image, [string] $RequestFile, [string] $EventLog,
        [string] $ExpectedResult, [int] $MemoryTargetMB, [bool] $IdleCpuGate,
        [System.Management.Automation.Runspaces.PSSession] $TargetSession,
        [System.Management.Automation.Runspaces.PSSession] $PeerSession
    )

    $ErrorActionPreference = 'Stop'
    if ($TargetSession) {
        Measure-RemotePreviewProcess $ProcessId $Image $RequestFile $EventLog $ExpectedResult $MemoryTargetMB $TargetSession $PeerSession
        return
    }
    $process = Get-Process -Id $ProcessId
    try {
        if ($process.Path -ne $Image) { throw 'Unexpected performance fixture process image.' }
        $cores = [Environment]::ProcessorCount
        $os = Get-CimInstance Win32_OperatingSystem
        $patch = Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' UBR
        $machine = Get-CimInstance Win32_ComputerSystem
        "PERF profile image=$([IO.Path]::GetFileName($Image)) Windows=$($os.BuildNumber).$patch logicalCpu=$cores RAMBytes=$($machine.TotalPhysicalMemory)"
        Start-Sleep -Seconds 30
        $healthy = $true
        foreach ($phase in 'idle','active','extended-idle') {
            $duration = if ($phase -eq 'extended-idle') { 900 } else { 600 }
            "PERF start phase=$phase durationSeconds=$duration intervalSeconds=5"
            $ioBefore = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId"
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $peak = 0L
            $latencies = [Collections.Generic.List[double]]::new()
            for ($seconds=0; $seconds -le $duration; $seconds+=5) {
                $remaining = $seconds - $clock.Elapsed.TotalSeconds
                if ($remaining -gt 0) { Start-Sleep -Milliseconds ([int]($remaining * 1000)) }
                $process.Refresh()
                if ($process.HasExited -or $process.Path -ne $Image) { throw 'The profiled process changed during sampling.' }
                $now = $clock.Elapsed.TotalSeconds
                $cpu = $process.TotalProcessorTime.TotalSeconds
                if ($seconds -eq 0) { $firstSecond = $now; $firstCpu = $cpu }
                $workingSet = $process.WorkingSet64
                $peak = [Math]::Max($peak, $workingSet)
                "PERF sample phase=$phase elapsed=$now cpuSeconds=$cpu workingSet=$workingSet privateBytes=$($process.PrivateMemorySize64) handles=$($process.HandleCount) threads=$($process.Threads.Count)"
                if ($phase -eq 'active' -and $seconds -lt $duration) {
                    New-Item -Path $RequestFile -ItemType File -ErrorAction Stop | Out-Null
                    $response = $null
                    do {
                        $events = @(Select-String -LiteralPath $EventLog -Pattern '^.*?PERF event result=')
                        if ($events.Count -gt $latencies.Count) { $response = $events[-1].Line; break }
                        Start-Sleep -Milliseconds 100
                    } while ($clock.Elapsed.TotalSeconds -lt ($seconds + 5))
                    if ($response -notmatch "PERF event result=$([regex]::Escape($ExpectedResult)) ms=([0-9.]+)$") {
                        throw "The $phase event $($latencies.Count + 1) did not complete successfully within five seconds."
                    }
                    $latencies.Add([double]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture))
                    $response
                }
            }
            $ioAfter = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId"
            $cpuPercent = 100 * ($cpu - $firstCpu) / (($now - $firstSecond) * $cores)
            $peakMB = $peak / 1e6
            $passes = $peakMB -le $MemoryTargetMB -and (!$IdleCpuGate -or $phase -eq 'active' -or $cpuPercent -lt 0.5)
            $healthy = $healthy -and $passes
            "PERF summary phase=$phase elapsedSeconds=$($now - $firstSecond) cpuPercent=$cpuPercent peakWorkingSetMB=$peakMB memoryTargetMB=$MemoryTargetMB platformWriteTransferBytes=$([decimal]$ioAfter.WriteTransferCount - [decimal]$ioBefore.WriteTransferCount) pass=$passes"
            if ($latencies.Count) {
                $ordered = @($latencies | Sort-Object)
                $p50 = $ordered[[int][Math]::Ceiling($ordered.Count * 0.50) - 1]
                $p95 = $ordered[[int][Math]::Ceiling($ordered.Count * 0.95) - 1]
                "PERF latency samples=$($ordered.Count) p50Ms=$p50 p95Ms=$p95 maxMs=$($ordered[-1])"
            }
        }
        "PERF targets pass=$healthy"
    } finally { $process.Dispose() }
}

function Measure-RemotePreviewProcess {
    param($ProcessId,$Image,$RequestFile,$EventLog,$ExpectedResult,$MemoryTargetMB,$TargetSession,$PeerSession)

    $profile = Invoke-Command -Session $TargetSession {
        $os = Get-CimInstance Win32_OperatingSystem
        $patch = Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' UBR
        $machine = Get-CimInstance Win32_ComputerSystem
        [pscustomobject]@{ Windows="$($os.BuildNumber).$patch"; Cores=[int]$machine.NumberOfLogicalProcessors; RAM=$machine.TotalPhysicalMemory }
    }
    "PERF profile image=$([IO.Path]::GetFileName($Image)) Windows=$($profile.Windows) logicalCpu=$($profile.Cores) RAMBytes=$($profile.RAM)"
    $sample = {
        param($processId,$image,$boundary)
        $ErrorActionPreference = 'Stop'
        $process = Get-Process -Id $processId
        try {
            if ($process.Path -ne $image -or $process.HasExited) { throw 'Unexpected installed performance process.' }
            $io = if ($boundary) { (Get-CimInstance Win32_Process -Filter "ProcessId=$processId").WriteTransferCount }
            [pscustomobject]@{
                Start=$process.StartTime.ToUniversalTime().Ticks; Clock=[Diagnostics.Stopwatch]::GetTimestamp()
                Frequency=[Diagnostics.Stopwatch]::Frequency; Cpu=$process.TotalProcessorTime.TotalSeconds
                WorkingSet=$process.WorkingSet64; PrivateBytes=$process.PrivateMemorySize64
                Handles=$process.HandleCount; Threads=$process.Threads.Count; WriteBytes=$io
            }
        } finally { $process.Dispose() }
    }
    Start-Sleep -Seconds 30
    $healthy = $true
    foreach ($phase in 'idle','active','extended-idle') {
        $duration = if ($phase -eq 'extended-idle') { 900 } else { 600 }
        "PERF start phase=$phase durationSeconds=$duration intervalSeconds=5"
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $peak = 0L
        $latencies = [Collections.Generic.List[double]]::new()
        for ($seconds=0; $seconds -le $duration; $seconds+=5) {
            $remaining = $seconds - $clock.Elapsed.TotalSeconds
            if ($remaining -gt 0) { Start-Sleep -Milliseconds ([int]($remaining * 1000)) }
            $current = Invoke-Command -Session $TargetSession -ScriptBlock $sample -ArgumentList $ProcessId,$Image,($seconds -in 0,$duration)
            if ($seconds -eq 0) { $first = $current }
            if ($current.Start -ne $first.Start) { throw 'The installed service restarted during sampling.' }
            $elapsed = ($current.Clock - $first.Clock) / $current.Frequency
            $peak = [Math]::Max($peak, [long]$current.WorkingSet)
            "PERF sample phase=$phase elapsed=$elapsed cpuSeconds=$($current.Cpu) workingSet=$($current.WorkingSet) privateBytes=$($current.PrivateBytes) handles=$($current.Handles) threads=$($current.Threads)"
            if ($seconds % 30 -eq 0) {
                Invoke-Command -Session $PeerSession {
                    if (!$global:lifecycleListener -or $global:lifecycleListener.HasExited) { throw 'The isolated peer listener exited.' }
                }
            }
            if ($phase -eq 'active' -and $seconds -lt $duration) {
                $response = Invoke-Command -Session $TargetSession -ArgumentList $RequestFile,$EventLog,$latencies.Count {
                    param($request,$log,$prior)
                    $ErrorActionPreference = 'Stop'
                    New-Item -Path $request -ItemType File | Out-Null
                    $deadline = [DateTime]::UtcNow.AddSeconds(4)
                    do {
                        $events = @(Select-String -LiteralPath $log -Pattern 'PERF event result=')
                        if ($events.Count -gt $prior) { return $events[-1].Line }
                        Start-Sleep -Milliseconds 100
                    } while ([DateTime]::UtcNow -lt $deadline)
                    throw 'The measured service did not finish the requested event.'
                }
                if ($response -notmatch "PERF event result=$([regex]::Escape($ExpectedResult)) ms=([0-9.]+)$") {
                    throw "The active service event $($latencies.Count + 1) failed verification."
                }
                $latencies.Add([double]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture))
                $response
            }
        }
        $cpuPercent = 100 * ($current.Cpu - $first.Cpu) / ($elapsed * $profile.Cores)
        $peakMB = $peak / 1e6
        $passes = $peakMB -le $MemoryTargetMB -and ($phase -eq 'active' -or $cpuPercent -lt 0.5)
        $healthy = $healthy -and $passes
        "PERF summary phase=$phase elapsedSeconds=$elapsed cpuPercent=$cpuPercent peakWorkingSetMB=$peakMB memoryTargetMB=$MemoryTargetMB platformWriteTransferBytes=$([decimal]$current.WriteBytes - [decimal]$first.WriteBytes) pass=$passes"
        if ($latencies.Count) {
            $ordered = @($latencies | Sort-Object)
            $p50 = $ordered[[int][Math]::Ceiling($ordered.Count * 0.50) - 1]
            $p95 = $ordered[[int][Math]::Ceiling($ordered.Count * 0.95) - 1]
            "PERF latency samples=$($ordered.Count) p50Ms=$p50 p95Ms=$p95 maxMs=$($ordered[-1])"
        }
    }
    "PERF targets pass=$healthy"
}
