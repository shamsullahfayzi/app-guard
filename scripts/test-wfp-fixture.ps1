#Requires -Version 7
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$lab = Join-Path $root 'tests/AppGuard.WfpLab/bin/Release/net10.0-windows/AppGuard.WfpLab.exe'
if (-not (Test-Path -LiteralPath $lab -PathType Leaf)) { throw "The release lab fixture must be built first." }
$logRoot = Join-Path $root "artifacts/loopback-$([Guid]::NewGuid())"
New-Item -Path $logRoot -ItemType Directory | Out-Null
foreach ($hostAddress in @([Net.IPAddress]::Loopback, [Net.IPAddress]::IPv6Loopback)) {
    foreach ($protocol in @('tcp', 'udp')) {
        if ($protocol -eq 'tcp') {
            $reservation = [Net.Sockets.TcpListener]::new($hostAddress, 0)
            $reservation.Start()
            $port = $reservation.LocalEndpoint.Port
            $reservation.Stop()
        }
        else {
            $reservation = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($hostAddress, 0))
            $port = $reservation.Client.LocalEndPoint.Port
            $reservation.Dispose()
        }
        $stem = Join-Path $logRoot "$($hostAddress.AddressFamily)-$protocol"
        $peer = Start-Process -FilePath $lab -ArgumentList 'listen', $protocol, "$hostAddress", "$port" -PassThru -WindowStyle Hidden -RedirectStandardOutput "$stem.out" -RedirectStandardError "$stem.err"
        $idleConnection = $null
        try {
            $deadline = (Get-Date).AddSeconds(15)
            do {
                $peer.Refresh()
                if ($peer.HasExited) { throw (Get-Content -LiteralPath "$stem.err" -Raw) }
                $ready = Select-String -LiteralPath "$stem.out" -Pattern '^Listening on '
                if (-not $ready) { Start-Sleep -Milliseconds 100 }
            } until ($ready -or (Get-Date) -ge $deadline)
            if (-not $ready) { throw "Peer did not start for $hostAddress $protocol." }

            if ($protocol -eq 'tcp') {
                $idleConnection = [Net.Sockets.TcpClient]::new($hostAddress.AddressFamily)
                $idleConnection.Connect($hostAddress, $port)
            }

            & $lab probe $protocol "$hostAddress" "$port" 3 50
            if ($LASTEXITCODE) { throw "Probe failed for $hostAddress $protocol." }
            $sequences = @(Select-String -LiteralPath "$stem.out" -Pattern '\sReceived\s[123]$')
            if ($sequences.Count -ne 3) { throw "Expected three recorded sequences for $hostAddress $protocol." }
            "Passed fixture smoke test for $hostAddress $protocol."
        }
        finally {
            if ($idleConnection) { $idleConnection.Dispose() }
            $peer.Refresh()
            if (-not $peer.HasExited) { Stop-Process -Id $peer.Id }
            $peer.Dispose()
        }
    }
}
