param($Target, $Peer, [string]$Directory)
$ErrorActionPreference = 'Stop'
$run = 'preflight-' + [guid]::NewGuid().ToString('N')
$capture = Join-Path $PSScriptRoot 'peer-ipv6-capture.ps1'
$evidence = (New-Item -ItemType Directory -Path (Join-Path $Directory $run)).FullName
$started = $false
try {
    Invoke-Command -Session $Target -ArgumentList $run {
        param($name)
        $ip = [ipaddress]'fd42:6170:7067:73::10'
        $global:preflightListener = [Net.Sockets.TcpListener]::new($ip,52100)
        $global:preflightListener.Start()
        New-NetFirewallRule -Name $name -DisplayName $name -Direction Inbound -Action Allow -Protocol TCP -LocalAddress $ip.ToString() -LocalPort 52100 -RemoteAddress 'fd42:6170:7067:73::20' -InterfaceAlias AppGuardLab -ErrorAction Stop | Out-Null
    }
    Invoke-Command -Session $Peer -FilePath $capture -ArgumentList 'Start',$run | Out-File (Join-Path $evidence 'peer-capture-start.txt')
    $started = $true
    $port = Invoke-Command -Session $Peer {
        $global:preflightClient = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetworkV6)
        $preflightClient.Client.Bind([net.ipendpoint]::new([ipaddress]'fd42:6170:7067:73::20',0))
        if (!$preflightClient.ConnectAsync([ipaddress]'fd42:6170:7067:73::10',52100).Wait(5000)) { throw 'Preflight TCP connect timed out.' }
        $preflightClient.GetStream().Write([byte[]](0,0,0,0,0,0,0,1),0,8)
        $preflightClient.Client.LocalEndPoint.Port
    }
    Invoke-Command -Session $Target {
        if (!$preflightListener.Pending()) { throw 'Preflight connection missing.' }
        $client = $preflightListener.AcceptTcpClient()
        try {
            $client.ReceiveTimeout = 5000
            $stream = $client.GetStream()
            $buf = [byte[]]::new(8)
            for ($i=0; $i -lt 8; $i++) { $value=$stream.ReadByte(); if ($value -lt 0) { throw 'Short probe.' }; $buf[$i]=$value }
            if ([BitConverter]::ToString($buf) -ne '00-00-00-00-00-00-00-01') { throw 'Unexpected probe.' }
            $stream.Write($buf,0,8)
        } finally { $client.Dispose() }
    }
    Invoke-Command -Session $Peer {
        $preflightClient.ReceiveTimeout = 5000
        $stream=$preflightClient.GetStream()
        foreach ($expected in 0,0,0,0,0,0,0,1) { if ($stream.ReadByte() -ne $expected) { throw 'Preflight echo mismatch.' } }
    }
} finally {
    try {
        if ($started) {
            Invoke-Command -Session $Peer -FilePath $capture -ArgumentList 'Stop',$run | Out-File (Join-Path $evidence 'peer-capture.txt')
            Copy-Item -FromSession $Peer -LiteralPath "C:\Temp\$run.pcapng" -Destination $evidence
        }
    } finally {
        try { Invoke-Command -Session $Peer { if ($preflightClient) { $preflightClient.Dispose() } } }
        finally { Invoke-Command -Session $Target -ArgumentList $run {
            param($name)
            if ($preflightListener) { $preflightListener.Stop() }
            Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop
        } }
    }
}
& (Join-Path $PSScriptRoot 'verify-wfp-coexistence-capture.ps1') -Directory $evidence -Family IPv6 -PreflightPort $port
