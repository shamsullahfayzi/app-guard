# Executed inside the isolated target after each late-start reboot.
$ErrorActionPreference = 'Stop'
$dir = 'C:\Program Files\AppGuard-Coexistence'
$binary = Join-Path $dir 'simplewall.exe'
if ((Get-FileHash $binary).Hash -ne '771DDEB26F40E9A77F07DE02CCA06E1C160254609B6E0E714654FB7DA009EAC3') { throw 'Unexpected firewall binary.' }
$install = Start-Process $binary -ArgumentList '-install','-temp','-silent' -WindowStyle Hidden -PassThru
if (!$install.WaitForExit(20000)) { throw 'simplewall did not return from temporary filter setup within 20 seconds.' }
"simplewall setup exit code $($install.ExitCode). Checking installed WFP filters."
$provider = 'b0d553e2-c6a0-4a9a-aeb8-c752483ed62f'
foreach ($kind in 'Control','Enrolled') {
    $path = "C:\Program Files\AppGuard-Phase3\$kind\AppGuard.WfpLab.exe"
    $xmlPath = Join-Path $dir "$kind-filters.xml"
    netsh wfp show filters "file=$xmlPath" "appid=$path" verbose=on | Out-Null
    if ($LASTEXITCODE) { throw 'Could not enumerate coexisting filters.' }
    [xml]$xml = Get-Content -LiteralPath $xmlPath -Raw
    $permits = @($xml.SelectNodes('//*[filterKey and layerKey and providerKey]') | Where-Object {
        ([string]$_.providerKey).Trim('{}') -eq $provider -and $_.action.type -eq 'FWP_ACTION_PERMIT' -and
        $_.filterCondition.InnerText -match 'ALE_APP_ID'
    })
    $layers = @($permits | ForEach-Object { [string]$_.layerKey } | Sort-Object -Unique)
    foreach ($family in 'V4','V6') {
        if ("FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_$family" -notin $layers) { throw "Missing simplewall inbound $family permit for $kind." }
    }
    "simplewall 3.8.7 provider $provider, $kind app-ID permits: $($layers -join ', ')"
}
