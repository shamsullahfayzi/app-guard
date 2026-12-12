#Requires -RunAsAdministrator
param(
    [pscredential] $TargetCredential, [pscredential] $PeerCredential,
    [ValidateSet('IPv4','IPv6')][string[]] $AddressFamily = @('IPv4','IPv6')
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$packages = Join-Path $root 'artifacts/phase3-coexistence/packages'
$msi = Join-Path $packages 'wireguard-amd64-1.1.1.msi'
$simplewall = Join-Path $packages 'simplewall/64'
$out = New-Item -ItemType Directory -Path (Join-Path $root ('artifacts/phase3-coexistence/trial-' + [guid]::NewGuid().ToString('N')))
$log = Join-Path $out 'trial.txt'
function Record([string]$message) { $message | Tee-Object -FilePath $log -Append }
if ((Get-FileHash $msi).Hash -ne '7BFED60AD61B785C914B38B61555A975488E1D3EC472DBFB2FCDF498FCA75242' -or
    (Get-AuthenticodeSignature $msi).Status -ne 'Valid') { throw 'Unexpected WireGuard package.' }
Record 'Verified WireGuard 1.1.1 MSI hash and Authenticode signature.'
$names = 'AppGuar-Target','AppGuard-Peer'
$adapters = @(Get-VMNetworkAdapter -VMName $names)
if ($adapters.Count -ne 2 -or $adapters[0].VMName -eq $adapters[1].VMName -or
    $adapters[0].SwitchName -ne $adapters[1].SwitchName -or (Get-VMSwitch $adapters[0].SwitchName).SwitchType -ne 'Private' -or
    @(Get-VMNetworkAdapter -All | Where-Object SwitchName -eq $adapters[0].SwitchName).Count -ne 2) { throw 'Expected an isolated two-guest switch.' }
if (!$TargetCredential) { $TargetCredential = Get-Credential -Message 'Sign in to AppGuar-Target for firewall and VPN trials' }
if (!$PeerCredential) { $PeerCredential = Get-Credential -Message 'Sign in to AppGuard-Peer for the VPN trials' }
$creds = $TargetCredential,$PeerCredential
$dir = 'C:\Program Files\AppGuard-Coexistence'
$created = @()
$sessions = @()
$cleanupFailures = @()
try {
    foreach ($i in 0,1) {
        $s = New-PSSession -VMName $names[$i] -Credential $creds[$i]
        $sessions += $s
        Invoke-Command -Session $s -ArgumentList $dir {
            param($dir)
            $ErrorActionPreference='Stop'
            if ((Test-Path $dir) -or (Test-Path "$env:ProgramFiles\WireGuard") -or (Get-Service '*WireGuard*' -ErrorAction SilentlyContinue) -or
                (Get-NetFirewallRule -Name AppGuard-Coexistence-WG -ErrorAction SilentlyContinue)) { throw 'A previous lab installation or WireGuard installation exists.' }
            $state=Join-Path $env:TEMP ("appguard-provider-" + [guid]::NewGuid() + '.xml')
            try {
                netsh wfp show state "file=$state" | Out-Null
                if ($LASTEXITCODE -or (Select-String -LiteralPath $state -SimpleMatch 'b0d553e2-c6a0-4a9a-aeb8-c752483ed62f' -Quiet)) { throw 'Firewall provider state unavailable or simplewall already present.' }
            } finally { if (Test-Path $state) { Remove-Item -LiteralPath $state } }
        }
    }
    if ('IPv6' -in $AddressFamily) {
        $native = Join-Path $packages 'divert/WinDivert-2.2.2-A/x64'
        $driver = Join-Path $native 'WinDivert64.sys'
        if ((Get-FileHash $driver).Hash -ne '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2' -or
            (Get-AuthenticodeSignature $driver).Status -ne 'Valid' -or
            (Get-FileHash (Join-Path $native 'WinDivert.dll')).Hash -ne 'C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2') {
            throw 'Peer capture package verification failed.'
        }
        Invoke-Command -Session $sessions[1] {
            if (Get-Service 'WinDivert*' -ErrorAction SilentlyContinue) { throw 'A pre-existing peer capture driver is present.' }
        }
        $peerSession = $sessions[1]
        $storage = Invoke-Command -Session $peerSession {
            $temp = Get-Item -LiteralPath 'C:\Temp' -ErrorAction Stop
            if ($temp.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected peer capture directory.' }
            $free = [IO.DriveInfo]::new('C').AvailableFreeSpace
            $files = @(Get-ChildItem -LiteralPath $temp.FullName -File -Filter 'inbound-*.etl' |
                Where-Object { $_.Name -match '^inbound-ipv[46]-(tcp|udp)-[a-f0-9]{32}\.etl$' -and
                    !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Sort-Object Length -Descending |
                Select-Object -ExpandProperty Name)
            [pscustomobject]@{ Free = $free; Files = $files }
        }
        $free = $storage.Free
        Record "Peer capture volume free before staging: $free bytes."
        foreach ($file in $storage.Files) {
            # Reserve room for ETW on the system volume and the fixture installation.
            if ($free -ge 384MB) { break }
            if ($file -notmatch '^inbound-ipv[46]-(tcp|udp)-[a-f0-9]{32}\.etl$') { throw 'Unexpected capture name.' }
            $source = Join-Path 'C:\Temp' $file
            $archive = Join-Path $out.FullName $file
            Copy-Item -FromSession $peerSession -LiteralPath $source -Destination $archive -ErrorAction Stop
            $hash = (Get-FileHash -LiteralPath $archive -ErrorAction Stop).Hash
            $free = Invoke-Command -Session $peerSession -ArgumentList $source,$hash {
                param($source,$hash)
                $info = Get-Item -LiteralPath $source -ErrorAction Stop
                if ($info.Attributes -band [IO.FileAttributes]::ReparsePoint -or
                    (Get-FileHash -LiteralPath $source -ErrorAction Stop).Hash -ne $hash) { throw 'Peer archive verification failed.' }
                Remove-Item -LiteralPath $source -ErrorAction Stop
                [IO.DriveInfo]::new('C').AvailableFreeSpace
            }
            Record "Archived $file SHA-256 $hash. Peer free: $free bytes."
        }
    }
    $keys = @()
    foreach ($i in 0,1) {
        $s = $sessions[$i]
        Invoke-Command -Session $s -ArgumentList $dir {
            param($dir)
            $null=New-Item -ItemType Directory -Path $dir -ErrorAction Stop
        }
        $created += $i
        Copy-Item -LiteralPath $msi -Destination $dir -ToSession $s
        if ($i -eq 0) {
            foreach ($name in 'simplewall.exe','portable.dat') { Copy-Item -LiteralPath (Join-Path $simplewall $name) -Destination $dir -ToSession $s }
        }
        $keys += Invoke-Command -Session $s -ArgumentList $dir,$i {
            param($dir,$i)
            $ErrorActionPreference='Stop'
            icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
            if ($LASTEXITCODE) { throw 'Could not protect tunnel data.' }
            $pkg = Join-Path $dir 'wireguard-amd64-1.1.1.msi'
            if ((Get-FileHash $pkg).Hash -ne '7BFED60AD61B785C914B38B61555A975488E1D3EC472DBFB2FCDF498FCA75242') { throw 'Guest MSI hash mismatch.' }
            $p = Start-Process msiexec.exe -ArgumentList "/i `"$pkg`" /qn /norestart DO_NOT_LAUNCH=1" -PassThru -Wait
            if ($p.ExitCode -ne 0) { throw "WireGuard MSI returned $($p.ExitCode)." }
            $wg = "$env:ProgramFiles\WireGuard\wg.exe"
            $private = & $wg genkey
            if ($LASTEXITCODE -or $private -notmatch '^[A-Za-z0-9+/]{43}=$') { throw 'Guest key generation failed.' }
            $private | Set-Content -Encoding Ascii (Join-Path $dir 'private')
            $public = $private | & $wg pubkey
            if ($LASTEXITCODE -or $public -notmatch '^[A-Za-z0-9+/]{43}=$') { throw 'Guest public key generation failed.' }
            if ($i -eq 0) {
                '<root version="5" type="3"><apps><item path="System" is_enabled="1"/><item path="C:\Program Files\WireGuard\wireguard.exe" is_enabled="1"/><item path="C:\Program Files\AppGuard-Phase3\Enrolled\AppGuard.WfpLab.exe" is_enabled="1"/><item path="C:\Program Files\AppGuard-Phase3\Control\AppGuard.WfpLab.exe" is_enabled="1"/></apps></root>' | Set-Content -Encoding UTF8 (Join-Path $dir 'profile.xml')
            }
            $public
        }
    }
    foreach ($i in 0,1) {
        Invoke-Command -Session $sessions[$i] -ArgumentList $dir,$i,$keys[1-$i] {
            param($dir,$i,$public)
            $ErrorActionPreference='Stop'
            $me=@('10','20')[$i]
            $other=@('20','10')[$i]
            $private = Get-Content (Join-Path $dir 'private')
            $config = Join-Path $dir 'AppGuardLab.conf'
            @('[Interface]',"PrivateKey = $private","Address = 198.18.73.$me/32, fd42:6170:7067:73::$me/128",'ListenPort = 51873','[Peer]',"PublicKey = $public","AllowedIPs = 198.18.73.$other/32, fd42:6170:7067:73::$other/128","Endpoint = 192.0.2.${other}:51873",'PersistentKeepalive = 5') | Set-Content -Encoding Ascii $config
            Remove-Item -LiteralPath (Join-Path $dir 'private')
            New-NetFirewallRule -Name AppGuard-Coexistence-WG -DisplayName AppGuard-Coexistence-WG -Direction Inbound -Action Allow -Protocol UDP -LocalPort 51873 -LocalAddress "192.0.2.$me" -RemoteAddress "192.0.2.$other" -Profile Any | Out-Null
            $p = Start-Process "$env:ProgramFiles\WireGuard\wireguard.exe" -ArgumentList "/installtunnelservice `"$config`"" -Wait -PassThru
            if ($p.ExitCode) { throw "Tunnel installation returned $($p.ExitCode)." }
        }
    }
    Start-Sleep -Seconds 6
    foreach ($s in $sessions) {
        Invoke-Command -Session $s {
            $stamp = (& "$env:ProgramFiles\WireGuard\wg.exe" show AppGuardLab latest-handshakes) -split '\s+'
            if ($LASTEXITCODE -or [long]$stamp[-1] -le 0) { throw 'No authenticated WireGuard handshake.' }
            "WireGuard authenticated handshake Unix time $($stamp[-1])"
        } | Tee-Object -FilePath $log -Append
    }
    if ('IPv6' -in $AddressFamily) {
        $bin = Join-Path $root 'tests/AppGuard.PeerCapture/bin/Release/net10.0-windows'
        foreach ($suffix in 'exe','dll','runtimeconfig.json','deps.json') {
            Copy-Item -ToSession $sessions[1] -LiteralPath (Join-Path $bin "AppGuard.PeerCapture.$suffix") -Destination $dir -ErrorAction Stop
        }
        foreach ($file in 'WinDivert64.sys','WinDivert.dll') {
            Copy-Item -ToSession $sessions[1] -LiteralPath (Join-Path $native $file) -Destination $dir -ErrorAction Stop
        }
        & (Join-Path $PSScriptRoot 'test-inner-ipv6-capture.ps1') -Target $sessions[0] -Peer $sessions[1] -Directory $out.FullName | Tee-Object -FilePath $log -Append
    }
    & (Join-Path $PSScriptRoot 'test-wfp-secureboot-trial.ps1') -LateStart -TestRecovery -Coexistence -AddressFamily $AddressFamily -TargetCredential $TargetCredential -PeerCredential $PeerCredential
    Record "Gated trials finished for $($AddressFamily -join ', ')."
} catch { Record "Trial error: $($_.Exception.Message)"; throw }
finally {
    foreach ($s in $sessions) { Remove-PSSession $s -ErrorAction SilentlyContinue }
    foreach ($i in $created) {
        try {
            Invoke-Command -VMName $names[$i] -Credential $creds[$i] -ArgumentList $dir {
                param($dir)
                $ErrorActionPreference='Stop'
                $exe = "$env:ProgramFiles\WireGuard\wireguard.exe"
                if (Get-Service 'WireGuardTunnel$AppGuardLab' -ErrorAction SilentlyContinue) {
                    $stats = (& "$env:ProgramFiles\WireGuard\wg.exe" show AppGuardLab transfer) -split '\s+'
                    if (!$LASTEXITCODE) { "WireGuard transfer bytes received=$($stats[-2]) sent=$($stats[-1])" }
                    $p=Start-Process $exe -ArgumentList '/uninstalltunnelservice AppGuardLab' -Wait -PassThru
                    if ($p.ExitCode) { throw 'Could not remove lab tunnel.' }
                }
                if (Get-NetFirewallRule -Name AppGuard-Coexistence-WG -ErrorAction SilentlyContinue) { Remove-NetFirewallRule -Name AppGuard-Coexistence-WG }
                if (Test-Path $exe) {
                    $pkg = Join-Path $dir 'wireguard-amd64-1.1.1.msi'
                    $p=Start-Process msiexec.exe -ArgumentList "/x `"$pkg`" /qn /norestart" -Wait -PassThru
                    if ($p.ExitCode) { throw 'Could not remove trial MSI.' }
                }
                if ((Resolve-Path -LiteralPath $dir).Path -ne 'C:\Program Files\AppGuard-Coexistence') { throw 'Unexpected lab directory.' }
                if (Test-Path -LiteralPath (Join-Path $dir 'WinDivert64.sys')) {
                    foreach ($service in Get-CimInstance Win32_SystemDriver -Filter "Name LIKE 'WinDivert%'") {
                        $image = $service.PathName.Trim('"') -replace '^\\\?\?\\',''
                        if ($image -ne (Join-Path $dir 'WinDivert64.sys')) { throw 'Unexpected capture driver path during cleanup.' }
                        if ($service.State -ne 'Stopped') {
                            sc.exe stop $service.Name
                            if ($LASTEXITCODE -notin 0,1060,1062,1072) { throw 'Could not stop the verified lab capture driver service.' }
                        }
                        sc.exe delete $service.Name
                        if ($LASTEXITCODE -notin 0,1060,1072) { throw 'Could not remove the verified lab capture driver service.' }
                    }
                }
                Remove-Item -LiteralPath $dir -Recurse -Force
                'Lab tunnel, package, dedicated firewall rule and run directory cleaned up.'
            } | Tee-Object -FilePath $log -Append
        } catch { $cleanupFailures += $names[$i]; Record "Cleanup error for $($names[$i]): $($_.Exception.Message)" }
    }
    if ($cleanupFailures.Count) { throw "Cleanup incomplete on $($cleanupFailures -join ', ')." }
}
