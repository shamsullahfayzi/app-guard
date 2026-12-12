#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string] $TargetVm = 'AppGuar-Target',
    [string] $PeerVm = 'AppGuard-Peer',
    [switch] $RecoverFixture
)

$ErrorActionPreference = 'Stop'
if ($TargetVm -eq $PeerVm) { throw 'Use separate target and peer VMs.' }

if ($RecoverFixture) {
    $adapters = @(Get-VMNetworkAdapter -VMName $TargetVm, $PeerVm)
    if ($adapters.Count -ne 2 -or $adapters[0].VMName -eq $adapters[1].VMName -or
        -not $adapters[0].SwitchName -or $adapters[0].SwitchName -ne $adapters[1].SwitchName -or
        (Get-VMSwitch -Name $adapters[0].SwitchName).SwitchType -ne 'Private') {
        throw 'Recovery requires one adapter per guest on the same private Hyper-V switch.'
    }

    $switchMembers = @(Get-VMNetworkAdapter -All | Where-Object SwitchName -eq $adapters[0].SwitchName)
    if ($switchMembers.Count -ne 2) { throw 'Only the two lab guests may be attached to the private switch.' }
}

$root = Split-Path -Parent $PSScriptRoot
$archive = Join-Path $root 'artifacts/phase3-diagnostics/AppGuard-WfpLab-Diagnostics.zip'
if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) {
    throw 'The Phase 3 diagnostics ZIP is missing from artifacts/phase3-diagnostics.'
}

$output = Join-Path $root "artifacts/phase3-diagnostics/guest-$([Guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $output | Out-Null

$target = New-PSSession -VMName $TargetVm -Credential (Get-Credential -Message "Sign in to $TargetVm")
try {
    $guestDirectory = Invoke-Command -Session $target -ScriptBlock {
        $directory = Join-Path $env:TEMP "AppGuard-Diagnostics-$([Guid]::NewGuid().ToString('N'))"
        (New-Item -ItemType Directory -Path $directory).FullName
    }
    Copy-Item -LiteralPath $archive -Destination $guestDirectory -ToSession $target
    $result = Invoke-Command -Session $target -ArgumentList $guestDirectory, $RecoverFixture.IsPresent -ScriptBlock {
        param($directory, $recover)

        $zip = Join-Path $directory 'AppGuard-WfpLab-Diagnostics.zip'
        Expand-Archive -LiteralPath $zip -DestinationPath $directory
        $lab = Join-Path $directory 'AppGuard.WfpLab.exe'
        $enrolled = 'C:\Program Files\AppGuard-Phase3\Enrolled\AppGuard.WfpLab.exe'

        # Capture native stderr as evidence without treating the diagnostic exit as a script error.
        $ErrorActionPreference = 'Continue'
        & $lab status $enrolled 2>&1 | ForEach-Object { $_.ToString() }
        $status = $LASTEXITCODE
        "Initial WFP status exit code: $status"
        if ($recover) {
            & $lab remove $enrolled 2>&1 | ForEach-Object { $_.ToString() }
            $removal = $LASTEXITCODE
            "Owned fixture removal exit code: $removal"
            if ($removal -eq 0) {
                & $lab status $enrolled 2>&1 | ForEach-Object { $_.ToString() }
                $postRemoval = $LASTEXITCODE
                "Post-removal WFP status exit code: $postRemoval"
                if ($postRemoval -eq 3) {
                    $control = 'C:\Program Files\AppGuard-Phase3\Control\AppGuard.Network.dll'
                    if (Test-Path -LiteralPath $control -PathType Leaf) {
                        Copy-Item -LiteralPath (Join-Path $directory 'AppGuard.Network.dll') -Destination $control -Force -ErrorAction Stop
                        'Updated the lab Control copy for the next test.'
                    }
                    $controlExe = 'C:\Program Files\AppGuard-Phase3\Control\AppGuard.WfpLab.exe'
                    foreach ($probe in $controlExe, $enrolled) {
                        "IPv4 baseline for $probe"
                        & $probe probe tcp 192.0.2.20 52000 3 200 2>&1 | ForEach-Object { $_.ToString() }
                        "Baseline probe exit code: $LASTEXITCODE"
                    }
                }
            }
        }
    }
    $result | Tee-Object -FilePath (Join-Path $output 'target-wfp-status.txt')
}
finally {
    Remove-PSSession -Session $target
}

$peer = New-PSSession -VMName $PeerVm -Credential (Get-Credential -Message "Sign in to $PeerVm")
try {
    $capture = 'C:\Temp\AppGuard-v4-tcp.pcapng'
    $captureExists = Invoke-Command -Session $peer -ArgumentList $capture -ScriptBlock {
        param($path)
        Test-Path -LiteralPath $path -PathType Leaf
    }
    if ($captureExists) {
        Copy-Item -LiteralPath $capture -Destination $output -FromSession $peer
    }
    else {
        Write-Warning "The peer capture was not found at $capture."
    }
}
finally {
    Remove-PSSession -Session $peer
}

"Evidence directory: $output"
