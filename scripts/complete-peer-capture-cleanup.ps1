#Requires -RunAsAdministrator
param([pscredential] $PeerCredential)
$ErrorActionPreference = 'Stop'
$log = Join-Path $PSScriptRoot "../artifacts/peer-cleanup-$([guid]::NewGuid().ToString('N')).txt"
try {
    $peer = Get-VM -Name AppGuard-Peer
    if ($peer.State -ne 'Running') { throw 'Peer is not running.' }
    'Waiting for peer guest sign-in.' | Tee-Object -FilePath $log
    if (!$PeerCredential) { $PeerCredential = Get-Credential -Message 'Sign in to AppGuard-Peer to finish capture cleanup' }
    Invoke-Command -VMName $peer.Name -Credential $PeerCredential {
        $ErrorActionPreference = 'Stop'
        $dir = 'C:\Program Files\AppGuard-Coexistence'
        $driver = Join-Path $dir 'WinDivert64.sys'
        $services = @(Get-CimInstance Win32_SystemDriver -Filter "Name LIKE 'WinDivert%'")
        if (Test-Path -LiteralPath $dir) {
            $entry = Get-Item -LiteralPath $dir -Force
            if (!$entry.PSIsContainer -or $entry.FullName -ne $dir -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected staging path.' }
            $files = @(Get-ChildItem -LiteralPath $dir -Force)
            foreach ($file in $files) {
                if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                    $file.Name -notmatch '^(WinDivert64\.sys|WinDivert\.dll|AppGuardLab\.conf|private|wireguard-amd64-1\.1\.1\.msi|AppGuard\.PeerCapture\.(exe|dll|deps\.json|runtimeconfig\.json))$') { throw 'Unexpected item in the peer staging directory.' }
            }
        }
        foreach ($svc in $services) {
            $image = $svc.PathName.Trim('"') -replace '^\\\?\?\\',''
            if ($image -ne $driver -or (Get-FileHash -LiteralPath $driver).Hash -ne '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2') { throw 'Capture driver ownership could not be verified.' }
            sc.exe stop $svc.Name | Out-Null
            if ($LASTEXITCODE -notin 0,1060,1062,1072) { throw "Driver stop failed ($LASTEXITCODE)." }
            sc.exe delete $svc.Name | Out-Null
            if ($LASTEXITCODE -notin 0,1060,1072) { throw "Driver removal failed ($LASTEXITCODE)." }
        }
        for ($i=0; $i -lt 20; $i++) {
            if (!(Get-CimInstance Win32_SystemDriver -Filter "Name LIKE 'WinDivert%'")) { break }
            Start-Sleep -Milliseconds 500
        }
        if (Get-CimInstance Win32_SystemDriver -Filter "Name LIKE 'WinDivert%'") { throw 'WinDivert driver service still present.' }
        foreach ($file in $files) { Remove-Item -LiteralPath $file.FullName -Force }
        if (Test-Path -LiteralPath $dir) { [IO.Directory]::Delete($dir, $false) }
        if ((Test-Path -LiteralPath $driver) -or (Test-Path -LiteralPath $dir) -or
            (Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Services | Where-Object PSChildName -Like 'WinDivert*')) { throw 'Peer cleanup readback failed.' }
        'PASS: WinDivert driver service, registration, staged driver image and AppGuard-Coexistence directory absent.'
    } | Tee-Object -FilePath $log -Append
} catch {
    "Cleanup incomplete: $($_.Exception.Message)" | Tee-Object -FilePath $log -Append
    throw
}
