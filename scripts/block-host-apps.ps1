#Requires -Version 7
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string[]] $Program
)

$ErrorActionPreference = 'Stop'
$programPaths = foreach ($path in $Program) {
    if ($path -notmatch '^[a-zA-Z]:[\\/]' -or $path.Contains('%')) {
        throw "Enter a full local executable path without environment variables: $path"
    }
    $file = Get-Item -LiteralPath $path
    if ($file -isnot [IO.FileInfo] -or $file.Extension -ne '.exe') {
        throw "Expected an existing .exe file: $path"
    }
    $file.FullName
}

$services = Get-Service -Name BFE,mpssvc
if ($services.Status -ne 'Running') {
    throw 'Start Base Filtering Engine and Windows Defender Firewall before applying these rules.'
}
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
if ($profiles.Count -ne 3 -or ($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False' })) {
    throw 'Effective firewall policy must enable the firewall and accept local rules on Domain, Private and Public profiles.'
}

$rules = foreach ($path in ($programPaths | Sort-Object -Unique)) {
    $name = 'HostAppBlock-' + [Guid]::NewGuid().ToString('N')
    $null = New-NetFirewallRule -PolicyStore PersistentStore -Name $name -DisplayName "Host outbound block: $([IO.Path]::GetFileName($path))" `
        -Program $path -Direction Outbound -Action Block -Enabled True -Profile Any
    Write-Host "Created $name for $path"
    [pscustomobject]@{ Name = $name; Program = $path }
}

foreach ($rule in $rules) {
    $active = Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore -Name $rule.Name
    if ($active.Enabled -ne 'True' -or $active.Direction -ne 'Outbound' -or $active.Action -ne 'Block' -or
        $active.Profile -ne 'Any' -or $active.PrimaryStatus -ne 'OK' -or $active.PolicyStoreSourceType -ne 'Local' -or
        ($active | Get-NetFirewallApplicationFilter).Program -ne $rule.Program) {
        throw "Could not verify effective outbound rule $($rule.Name) for $($rule.Program). Keep the target apps closed."
    }
}

Write-Host 'Verified all requested outbound blocks in the effective Windows Firewall policy.'
$rules
