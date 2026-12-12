param(
    [Parameter(Mandatory)][string] $Directory,
    [Parameter(Mandatory)][ValidateSet('IPv4','IPv6')][string] $Family
)
$ErrorActionPreference = 'Stop'
# test-wfp-inbound writes this timestamp only after the native apply client exits zero.
$apply = Get-Content -LiteralPath (Join-Path $Directory 'target-apply.txt') -Raw
if ($apply -notmatch '(?m)^Apply returned UTC: (\S+)\s*$') { throw 'No completed apply client in target evidence.' }
$exitTime = [DateTimeOffset]::Parse($Matches[1])
$connection = Select-String -LiteralPath (Join-Path $Directory 'peer-reuse.txt') -Pattern '^TCP connected from .+:(\d+) to .+:(\d+)\.$' | Select-Object -First 1
if (!$connection) { throw 'Missing original fixture endpoint.' }
$remote = $connection.Matches[0].Groups[1].Value
$local = $connection.Matches[0].Groups[2].Value
$layer = if ($Family -eq 'IPv6') { 22 } else { 20 }
$pattern = "^(\S+) local=$local remote=$remote type=FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP filter=\d+ layer=$layer "
$drops = Select-String -LiteralPath (Join-Path $Directory 'target-netevents.txt') -Pattern $pattern
$after = $drops | Where-Object { [DateTimeOffset]::Parse($_.Matches[0].Groups[1].Value) -gt $exitTime } | Select-Object -First 1
if (!$after) { throw 'Missing target stream drop after apply-client exit.' }
& "$PSScriptRoot/verify-wfp-coexistence-capture.ps1" -Directory $Directory -Family $Family -RequireSplitCapture:($Family -eq 'IPv6')
"$Family lab apply client exited by $($exitTime.ToString('O')). Target stream drop at $($after.Matches[0].Groups[1].Value)."
