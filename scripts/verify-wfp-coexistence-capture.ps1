param(
    [Parameter(Mandatory)][string] $Directory,
    [Parameter(Mandatory)][ValidateSet('IPv4','IPv6')][string] $Family,
    [switch] $RequireSplitCapture,
    [ValidateRange(1,65535)][int] $PreflightPort
)
$ErrorActionPreference = 'Stop'
$captures = @(Get-ChildItem -LiteralPath $Directory -Filter '*.pcapng' -File)
$peerCapture = @($captures | Where-Object BaseName -NotLike '*-outer')
if ($peerCapture.Count -ne 1) { throw 'Expected one peer capture.' }
$outerCapture = @($captures | Where-Object BaseName -EQ ($peerCapture[0].BaseName + '-outer'))
if ($captures.Count -ne (1 + $outerCapture.Count) -or ($RequireSplitCapture -and $outerCapture.Count -ne 1)) {
    throw 'Expected a peer capture and, for a split trial, its matching target outer capture.'
}
$counterDifference = $null
if ($outerCapture.Count) {
    foreach ($logName in 'peer-capture.txt','target-outer-capture.txt') {
        $ndisSummary = Join-Path $Directory 'peer-ndis-summary.txt'
        if ($logName -eq 'peer-capture.txt' -and (Test-Path -LiteralPath $ndisSummary)) {
            if ((Get-Content -LiteralPath $ndisSummary -Raw) -notmatch '(?m)^Total Events\s+Lost\s+0[ \t]*\r?$') {
                throw 'Peer NDIS capture lacks a zero-loss ETW summary.'
            }
            continue
        }
        $log = Get-Content -LiteralPath (Join-Path $Directory $logName) -Raw
        if ($logName -eq 'peer-capture.txt' -and $log -match '(?m)^Drained sent=(\d+) received=(\d+); tunnel adapter sent=(\d+) received=(\d+)\s*$') {
            $innerSent=[long]$Matches[1]; $innerReceived=[long]$Matches[2]
            $adapterSent=[long]$Matches[3]; $adapterReceived=[long]$Matches[4]
            if ($log -match '(?m)^Outside IPv6 fixture TCP sent=(\d+) received=(\d+)\s*$') {
                if ($innerSent -ne $adapterSent -or $innerReceived -ne $adapterReceived) { throw 'All-IP capture counts differ from the tunnel adapter.' }
            } elseif ($innerSent -ne $adapterSent -or $innerReceived -ne $adapterReceived) {
                $counterDifference = @{ Inner = @($innerSent,$innerReceived); Outer = @($adapterSent,$adapterReceived) }
                if ($Family -ne 'IPv6') { throw 'Unreconciled adapter counts.' }
            }
            continue
        }
        if ($log -notmatch '\(No events lost\)' -or $log -notmatch '(?m)^Packet drop count:[ \t]+0[ \t]*\r?$') {
            throw "Clean capture completion is missing in $logName."
        }
    }
}
if ($PreflightPort) {
    if ($RequireSplitCapture -or $outerCapture.Count) { throw 'Preflight expects only the peer capture.' }
    $ports = @{ enrolled=52100 }
    $sourcePort = $PreflightPort
} else {
    $ports = Get-Content (Join-Path $Directory 'ports.json') -Raw | ConvertFrom-Json
    $reuse = @(Select-String -LiteralPath (Join-Path $Directory 'peer-reuse.txt') -Pattern '^TCP connected from (.+):(\d+) to (.+)\.$')
    if ($reuse.Count -ne 2 -or $reuse[0].Line -ne $reuse[1].Line) { throw 'Missing matching original and reused endpoints.' }
    $sourcePort = [int]$reuse[0].Matches[0].Groups[2].Value
}
$target = '198.18.73.10'
$peer = '198.18.73.20'
if ($Family -eq 'IPv6') { $target='fd42:6170:7067:73::10'; $peer='fd42:6170:7067:73::20' }
function U16([int]$p) { return 256 * [int]$data[$p] + $data[$p+1] }
function Address([int]$start,[int]$size) { return [ipaddress]::new([byte[]]$data[$start..($start+$size-1)]).ToString() }
function Test-RawTunnelPacket([int]$start, [int]$size) {
    # Pktmon can export raw tunnel IP and physical Ethernet in the same Ethernet interface.
    $version = $data[$start] -shr 4
    if ($version -eq 4 -and $Family -eq 'IPv4' -and $size -ge 20) {
        $src = Address ($start+12) 4
        $dst = Address ($start+16) 4
    } elseif ($version -eq 6 -and $Family -eq 'IPv6' -and $size -ge 40) {
        $src = Address ($start+8) 16
        $dst = Address ($start+24) 16
    } else { return $false }
    return ($src -eq $peer -and $dst -eq $target) -or ($src -eq $target -and $dst -eq $peer)
}
$sessions = @()
$session = $null
$outerTx=0
$outerRx=0
$innerSizes = @(@{}, @{})
$outerSizes = @(@{}, @{})
function Add-Size($counts, [int]$size) { $counts[$size] = 1 + $counts[$size] }
foreach ($capture in ($peerCapture + $outerCapture)) {
    $data = [IO.File]::ReadAllBytes($capture.FullName)
    $interfaces = @()
    $isPeerCapture = $capture.FullName -eq $peerCapture[0].FullName
    $checkOuter = !$isPeerCapture -or $outerCapture.Count -eq 0
    for ($o=0; $o -lt $data.Length; $o+=$length) {
        $type=[BitConverter]::ToUInt32($data,$o)
        $length=[BitConverter]::ToUInt32($data,$o+4)
        if ($length -lt 12 -or $o+$length -gt $data.Length -or [BitConverter]::ToUInt32($data,$o+$length-4) -ne $length) { throw 'Malformed capture block.' }
        if ($type -eq 1) { $interfaces += [BitConverter]::ToUInt16($data,$o+8); continue }
        if ($type -ne 6) { continue }
        $link=$interfaces[[BitConverter]::ToUInt32($data,$o+8)]
        $cap=[BitConverter]::ToUInt32($data,$o+20)
        if ($cap -ne [BitConverter]::ToUInt32($data,$o+24) -or $cap -gt $length-32) { throw 'Incomplete packet record.' }
        $frame=$o+28
        if ($cap -eq 0) { throw 'Empty packet record.' }
        if ($link -eq 1) {
            if (Test-RawTunnelPacket $frame $cap) { $ip=$frame }
            elseif ($cap -ge 14 -and (U16 ($frame+12)) -in 0x0800,0x86dd) { $ip=$frame+14 }
            else { continue }
        }
        elseif ($link -in 101,228,229) { $ip=$frame }
        else { continue }
        $available=$frame+$cap-$ip
        if ($available -lt 1) { throw 'Missing IP header.' }
        $v=$data[$ip] -shr 4
        if ($v -eq 4) {
            if ($available -lt 20 -or ($data[$ip] -band 15) -lt 5) { throw 'Incomplete IPv4 header.' }
            $src=Address ($ip+12) 4; $dst=Address ($ip+16) 4
            $proto=$data[$ip+9]; $tcp=$ip+4*($data[$ip] -band 15); $end=$ip+(U16 ($ip+2))
        } elseif ($v -eq 6) {
            if ($available -lt 40) { throw 'Incomplete IPv6 header.' }
            $src=Address ($ip+8) 16; $dst=Address ($ip+24) 16
            $proto=$data[$ip+6]; $tcp=$ip+40; $end=$tcp+(U16 ($ip+4))
        } else { continue }
        if ($end -gt $frame+$cap -or $end -lt $tcp) { throw 'Incomplete IP record.' }
        if ($proto -notin 6,17) { continue }
        if ($tcp+4 -gt $end) { throw 'Incomplete transport header.' }
        $sp=U16 $tcp; $dp=U16 ($tcp+2)
        if ($checkOuter -and $proto -eq 17 -and $sp -eq 51873 -and $dp -eq 51873) {
            if ($src -eq '192.0.2.20' -and $dst -eq '192.0.2.10') { $outerTx++ }
            if ($src -eq '192.0.2.10' -and $dst -eq '192.0.2.20') { $outerRx++ }
            if ($counterDifference) {
                if ($src -eq '192.0.2.20' -and $dst -eq '192.0.2.10') { $direction=0 }
                elseif ($src -eq '192.0.2.10' -and $dst -eq '192.0.2.20') { $direction=1 }
                else { continue }
                if ($end-$tcp -lt 40 -or (U16 ($tcp+4)) -ne $end-$tcp -or [BitConverter]::ToUInt32($data,$tcp+8) -ne 4) { throw 'Expected a complete WireGuard transport-data record.' }
                Add-Size $outerSizes[$direction] ($end-$tcp-40)
            }
        }
        if (!$isPeerCapture -or $proto -ne 6) { continue }
        if ($counterDifference) {
            if ($src -eq $peer -and $dst -eq $target) { $direction=0 }
            elseif ($src -eq $target -and $dst -eq $peer) { $direction=1 }
            else { continue }
            Add-Size $innerSizes[$direction] ([int](16*[math]::Ceiling(($end-$ip)/16.0)))
        }
        $forward=$src -eq $peer -and $dst -eq $target -and $dp -eq $ports.enrolled -and $sp -eq $sourcePort
        $reverse=$src -eq $target -and $dst -eq $peer -and $sp -eq $ports.enrolled -and $dp -eq $sourcePort
        if (!$forward -and !$reverse) { continue }
        if ($tcp+20 -gt $end -or ($data[$tcp+12] -shr 4) -lt 5) { throw 'Incomplete TCP header.' }
        $flags=$data[$tcp+13]
        if ($forward -and ($flags -band 18) -eq 2) {
            $isn=[BitConverter]::ToUInt32($data,$tcp+4)
            if (!$session -or $isn -ne $session.ISN) {
                $session=@{ ISN=$isn; Requests=@(); Replies=@() }
                $sessions+=$session
            }
        }
        $payload=$tcp+4*($data[$tcp+12] -shr 4)
        if ($payload -gt $end) { throw 'Incomplete TCP options.' }
        if ($counterDifference -and $end-$payload -notin 0,8) { throw 'Partial or coalesced fixture data needs stream reassembly.' }
        if ($session -and $end-$payload -eq 8) {
            $bytes=[byte[]]$data[$payload..($end-1)]
            [array]::Reverse($bytes)
            $seq=[BitConverter]::ToInt64($bytes,0)
            if ($forward) { $session.Requests += $seq } else { $session.Replies += $seq }
        }
    }
}
if ($PreflightPort) {
    if ($sessions.Count -ne 1 -or 1 -notin $sessions[0].Requests -or 1 -notin $sessions[0].Replies) {
        throw 'Inner IPv6 capture preflight failed: missing fixture SYN, request or echo. Enforcement replay withheld.'
    }
    "Inner IPv6 capture preflight passed: SYN, request 1 and echo 1 on peer port $sourcePort. SHA-256 $((Get-FileHash $peerCapture[0].FullName).Hash)."
    return
}
if (!$outerTx -or !$outerRx) { throw 'Encrypted WireGuard traffic missing in one or both directions.' }
if ($counterDifference) {
    foreach ($direction in 0,1) {
        $inner=$innerSizes[$direction]; $outer=$outerSizes[$direction]
        if (($inner.Values | Measure-Object -Sum).Sum -ne $counterDifference.Inner[$direction] -or
            ($outer.Values | Measure-Object -Sum).Sum -ne $counterDifference.Outer[$direction]) { throw 'Capture totals do not reconcile with the tunnel counters.' }
        $possibleBytes=0
        foreach ($size in @(@($inner.Keys) + @($outer.Keys) | Sort-Object -Unique)) {
            $extra=$outer[$size]-$inner[$size]
            if ($extra -lt 0) { throw 'Missing outer evidence for recorded inner packet lengths.' }
            # Even with minimum IPv6 and TCP headers, a 64-byte plaintext carries at most four data bytes.
            $possibleBytes += $extra*[Math]::Max(0, [int]$size-60)
        }
        if ($possibleBytes -ge 8) { throw 'Unaccounted tunnel data could contain an eight-byte fixture record.' }
        "Direction $direction has at most $possibleBytes unaccounted IPv6 TCP payload bytes."
    }
}
if ($sessions.Count -ne 2) { throw "Capture has $($sessions.Count) of two expected TCP handshakes on the reused $Family tunnel endpoint." }
if (4 -notin $sessions[0].Requests -or (($sessions[0].Replies | Select-Object -Unique) -join ',') -ne '1,2,3') { throw 'Established enrolled wire evidence failed.' }
foreach ($field in 'Requests','Replies') {
    if ((($sessions[1][$field] | Select-Object -Unique) -join ',') -ne '1,2,3') { throw "Reused control $field did not match sequences 1,2,3." }
}
$attempts = @($sessions[0].Requests | Where-Object { $_ -eq 4 }).Count
"$Family peer capture $((Get-FileHash -LiteralPath $peerCapture[0].FullName).Hash): outer packets $outerTx/$outerRx, enrolled sequence 4 sent $attempts times without echo, control echoed 1,2,3 on reused peer port $sourcePort."
if ($outerCapture.Count) {
    "Matching target outer capture SHA-256: $((Get-FileHash -LiteralPath $outerCapture[0].FullName).Hash)."
}
