#Requires -Version 7
#Requires -RunAsAdministrator
[CmdletBinding()]
param([pscredential] $TargetCredential, [string] $RuntimeInstaller, [switch] $CheckpointRecovery, [switch] $AuditChecks,
    [ValidatePattern('^AppGuard-Lifecycle-[a-f0-9]{32}$')][string] $RecoverTrial,
    [ValidatePattern('^AppGuard-Lifecycle-[a-f0-9]{32}$')][string] $ResumeStatusAudit,
    [int] $StalledAuditProcessId, [switch] $InteractiveStatusAudit)

$ErrorActionPreference = 'Stop'
if ($ResumeStatusAudit -and ($RecoverTrial -or $RuntimeInstaller)) {
    throw 'A resumed status audit uses the verified packages already staged by its original trial.'
}
if ($InteractiveStatusAudit) { $AuditChecks = $true }
if ($AuditChecks) { $CheckpointRecovery = $true }
$root = Split-Path -Parent $PSScriptRoot
$vm = 'AppGuard-BFE-Disposable'
$switch = 'AppGuard-BFE-Private'
$run = 'AppGuard-Lifecycle-' + [Guid]::NewGuid().ToString('N')
$dir = "C:\Program Files\$run"
$output = Join-Path $root "artifacts/phase13/$run"
New-Item -ItemType Directory -Path $output | Out-Null
$summary = Join-Path $output 'results.txt'
function Record($message) { $message | Tee-Object -FilePath $summary -Append }
Write-Host "Audit evidence directory: $output"

$packages = [ordered]@{
    Baseline = '0.13.0/AppGuard-Lab-Preview-0.13.0-x64.msi'
    Upgrade = '0.13.1/AppGuard-Lab-Preview-0.13.1-x64.msi'
    Rollback = '0.13.2-rollback-test/AppGuard-Lab-Preview-0.13.2-rollback-test-x64.msi'
}
if ($CheckpointRecovery -or $ResumeStatusAudit) {
    $packages.Baseline = '0.13.1/AppGuard-Lab-Preview-0.13.1-x64.msi'
    $packages.Upgrade = '0.13.2/AppGuard-Lab-Preview-0.13.2-x64.msi'
    $packages.Rollback = '0.13.3-rollback-test/AppGuard-Lab-Preview-0.13.3-rollback-test-x64.msi'
}
$expected = @{}
try {
    $nic = @(Get-VMNetworkAdapter -VMName $vm)
    $attached = @(Get-VMNetworkAdapter -All | Where-Object SwitchName -EQ $switch)
    if ($nic.Count -ne 1 -or $nic[0].SwitchName -ne $switch -or $attached.Count -ne 1 -or $attached[0].VMName -ne $vm -or
        (Get-VMSwitch -Name $switch).SwitchType -ne 'Private' -or (Get-VM -Name $vm).State -ne 'Running') {
        throw 'The running disposable VM must be the sole attachment to its private switch.'
    }
    Record 'Verified the running disposable VM is the sole attachment to the private switch.'
    if (!$TargetCredential) { $TargetCredential = Get-Credential -Message 'Sign in to the disposable AppGuard installer-test VM' }
    if (!$TargetCredential) { throw 'The guest sign-in is required.' }
    if ($InteractiveStatusAudit) {
        $interactivePassword = Read-Host 'Set a disposable password for .\AGStatusAudit (use this only at the VM sign-in)' -AsSecureString
        if ($interactivePassword.Length -lt 12) { throw 'Set a disposable password of at least 12 characters.' }
    }
    $session = New-PSSession -VMName $vm -Credential $TargetCredential
    if ($ResumeStatusAudit) {
        $previous = Get-Content -LiteralPath (Join-Path $root "artifacts/phase13/$ResumeStatusAudit/results.txt")
        $resumePolicyHash = [regex]::Match(($previous -match '^Baseline checkpoint SHA256 '), '[A-F0-9]{64}').Value
        $resumeKeys = @($previous -match '^[a-f0-9-]{36} present$')
        $resumeForeign = ($previous -match '^Unrelated WFP filter baseline: ') -replace '^Unrelated WFP filter baseline: '
        $ownedPackage = [regex]::Match(($previous -match '^Upgrade MSI SHA256 '), '[A-F0-9]{64}').Value
        if (!$resumePolicyHash -or $resumeKeys.Count -ne 4 -or !$resumeForeign -or !$ownedPackage -or
            !($previous -match '^Verified 0\.13\.2 SCM,') -or ($previous -match '^uninstall exit code|^Guest fixture stage removed')) {
            throw 'The interrupted upgrade and its policy and WFP baselines could not be established.'
        }
        $run = $ResumeStatusAudit
        $dir = "C:\Program Files\$run"
        Invoke-Command -Session $session -ArgumentList $dir,$resumePolicyHash {
            param($dir,$policyHash)
            $state = 'C:\Program Files\AppGuard Lab Preview\State\policy-checkpoint.json'
            if ((Get-FileHash -LiteralPath $state -ErrorAction Stop).Hash -ne $policyHash -or
                (Get-Process -Name AppGuard.Desktop,AppGuard.WfpLab -ErrorAction SilentlyContinue) -or
                (Get-ChildItem -LiteralPath $dir -Filter '*rollback.msi.log' -File |
                    Where-Object Name -ne 'fresh-rollback.msi.log')) {
                throw 'The suspended trial has active probes, pending installer work or an unrestored checkpoint.'
            }
        }
        if ($StalledAuditProcessId) {
            $stale = Get-CimInstance Win32_Process -Filter "ProcessId=$StalledAuditProcessId"
            if ($stale) {
                $scriptPath = Join-Path $PSScriptRoot 'test-preview-installer.ps1'
                if ($stale.Name -ne 'pwsh.exe' -or $stale.CommandLine -notlike "*$scriptPath*" -or
                    $stale.CommandLine -notmatch '-AuditChecks\s+-RecoverTrial\s+AppGuard-Lifecycle-[a-f0-9]{32}$' -or
                    $stale.CreationDate -ge (Get-Item -LiteralPath (Join-Path $root "artifacts/phase13/$ResumeStatusAudit/results.txt")).LastWriteTime) {
                    throw 'The old host process did not match the interrupted audit.'
                }
                Stop-Process -Id $StalledAuditProcessId -ErrorAction Stop
                Wait-Process -Id $StalledAuditProcessId -Timeout 10 -ErrorAction SilentlyContinue
                if (Get-Process -Id $StalledAuditProcessId -ErrorAction SilentlyContinue) { throw 'The interrupted host process remains.' }
                Record 'Closed the interrupted host audit after verifying the guest checkpoint and absence of active probes.'
            }
        }
        Record "Resuming installed status and cleanup checks for $run."
        $staged = $true
    }
    if ($RecoverTrial) {
        $previous = Join-Path $root "artifacts/phase13/$RecoverTrial/results.txt"
        $previousLines = Get-Content -LiteralPath $previous
        if (!($previousLines -match '^Installer trial incomplete:')) { throw 'Recovery requires a recorded incomplete installer trial.' }
        $perKey = $false
        if (($previousLines -match '^Verified 0\.13\.2 SCM,') -and ($previousLines -match '^upgrade exit code 0\.') -and
            ($previousLines -match '^PER-KEY CLEANUP PASS:') -and ($previousLines -match '^Temporary standard-user account removal verified\.$') -and
            !($previousLines -match '^upgrade-rollback exit code|^uninstall exit code')) {
            $oldVersion = '0.13.2'
            $msiLabel = 'Upgrade'
            $perKey = $true
        } elseif (($previousLines -match '^Verified 0\.13\.0 SCM,') -and !($previousLines -match '^upgrade exit code 0\.')) {
            $oldVersion = '0.13.0'
            $msiLabel = 'Baseline'
        } else { throw 'The previous installer trial does not identify a recoverable package.' }
        $oldMsi = [regex]::Match(($previousLines -match "^$msiLabel MSI SHA256 "), '[A-F0-9]{64}').Value
        $oldPolicy = [regex]::Match(($previousLines -match '^Baseline checkpoint SHA256 '), '[A-F0-9]{64}').Value
        if (!$oldMsi -or !$oldPolicy) { throw 'The prior trial installation digests are unavailable.' }
        Invoke-Command -Session $session -ArgumentList $RecoverTrial,$oldVersion,$oldMsi,$oldPolicy,$perKey {
            param($previous,$version,$msiHash,$policyHash,$perKey)
            $ErrorActionPreference = 'Stop'
            $dir = "C:\Program Files\$previous"
            $install = 'C:\Program Files\AppGuard Lab Preview'
            $image = "$install\Service\AppGuard.Service.exe"
            $state = "$install\State\policy-checkpoint.json"
            $msi = "$dir\AppGuard-Lab-Preview-$version-x64.msi"
            $active = Get-CimInstance Win32_Service -Filter "Name='AppGuardLabPreview'"
            if ($active.PathName -ne ('"{0}" --installed-preview-service' -f $image) -or
                (Get-FileHash -LiteralPath $msi).Hash -ne $msiHash -or (Get-FileHash -LiteralPath $state).Hash -ne $policyHash) {
                throw 'The previous installer and checkpoint ownership could not be verified.'
            }
            'Interrupted trial current checkpoint bytes matched the pre-repair digest.'
            "Interrupted trial current checkpoint ACL: $((Get-Acl -LiteralPath $state).Sddl)"
            "Interrupted trial current executable ACL: $((Get-Acl -LiteralPath $image).Sddl)"
            sc.exe sdshow AppGuardLabPreview
            if ($LASTEXITCODE) { throw 'Could not query the interrupted trial service ACL.' }
            $fixture = "$dir\fixture\AppGuard.WfpLab.exe"
            if ($perKey) {
                $keys = @(& $fixture keys $fixture)
                $networkClean = $LASTEXITCODE -eq 0 -and @($keys -match '^[a-f0-9-]{36} absent$').Count -eq 4
            } else {
                & $fixture status $fixture | Out-Null
                $networkClean = $LASTEXITCODE -eq 3
            }
            if (!$networkClean -or (Get-NetFirewallRule -Name $previous -ErrorAction SilentlyContinue)) {
                throw 'The previous trial network cleanup could not be confirmed.'
            }
            $recover = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList '/x',('"{0}"' -f $msi),'/qn','/norestart' -Wait -PassThru -WindowStyle Hidden
            if ($recover.ExitCode -or (Get-Service AppGuardLabPreview -ErrorAction SilentlyContinue) -or
                (Get-FileHash -LiteralPath $state).Hash -ne $policyHash) { throw 'Uninstall of the exact previous package was not verified.' }
            Remove-Item -LiteralPath $state
            [IO.Directory]::Delete("$install\State")
            [IO.Directory]::Delete($install)
            'Recovered the owned interrupted installation, verified its uninstall and removed its confirmed policy fixture.'
        } | Tee-Object -FilePath $summary -Append
    }
    if (!$ResumeStatusAudit) {
    Invoke-Command -Session $session {
        $ErrorActionPreference='Stop'
        $os = Get-CimInstance Win32_OperatingSystem
        $patch = Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' UBR
        "Guest: $($os.Caption), build $($os.BuildNumber).$patch."
        $install = 'C:\Program Files\AppGuard Lab Preview'
        $existing = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
            Where-Object DisplayName -EQ 'AppGuard Lab Preview'
        if ($existing -or (Get-Service AppGuardLabPreview -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $install)) {
            throw 'The disposable VM must start without an existing preview installation or preserved policy.'
        }
    } | Tee-Object -FilePath $summary -Append
    Remove-PSSession $session
    $session = $null
    $checkpoint = Checkpoint-VM -Name $vm -SnapshotName "$run-before-msi" -Passthru
    if ($checkpoint.Name -ne "$run-before-msi") { throw 'The pre-test guest checkpoint could not be verified.' }
    Record "Pre-test guest checkpoint verified: $($checkpoint.Name)."
    for ($attempt = 1; $attempt -le 10; $attempt++) {
        try { $session = New-PSSession -VMName $vm -Credential $TargetCredential -ErrorAction Stop; break }
        catch {
            if ($attempt -eq 10) { throw }
            Start-Sleep -Seconds 2
        }
    }

    Invoke-Command -Session $session -ArgumentList $dir {
        param($dir)
        New-Item -Path $dir -ItemType Directory -ErrorAction Stop | Out-Null
        New-Item -Path "$dir\fixture" -ItemType Directory -ErrorAction Stop | Out-Null
    }
    $staged = $true
    }
    foreach ($entry in $packages.GetEnumerator()) {
        $source = Join-Path $root "artifacts/phase13/$($entry.Value)"
        $hash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
        $name = Split-Path $source -Leaf
        $version = [regex]::Match($name, '\d+\.\d+\.\d+').Value
        $payload = Split-Path $source -Parent
        $expected[$entry.Key] = @{
            File = $name; Msi = $hash; Version = $version
            Service = (Get-FileHash -LiteralPath (Join-Path $payload 'Service/AppGuard.Service.dll')).Hash
            Desktop = (Get-FileHash -LiteralPath (Join-Path $payload 'Desktop/AppGuard.Desktop.dll')).Hash
        }
        if (!$ResumeStatusAudit) { Copy-Item -LiteralPath $source -Destination $dir -ToSession $session }
        Record "$($entry.Key) MSI SHA256 $hash."
    }
    if ($ResumeStatusAudit -and $expected.Upgrade.Msi -ne $ownedPackage) { throw 'The audited upgrade MSI digest changed.' }
    $fixtureBin = Join-Path $root 'tests/AppGuard.WfpLab/bin/Release/net10.0-windows'
    foreach ($file in Get-ChildItem -LiteralPath $fixtureBin -File | Where-Object Extension -In '.exe','.dll','.json') {
        Copy-Item -LiteralPath $file.FullName -Destination "$dir\fixture" -ToSession $session
    }
    if ($RuntimeInstaller) {
        $signature = Get-AuthenticodeSignature -LiteralPath $RuntimeInstaller
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?:^|, )O=Microsoft Corporation(?:,|$)') {
            throw 'The desktop runtime installer must have a valid Microsoft signature.'
        }
        $runtimeHash = (Get-FileHash -LiteralPath $RuntimeInstaller -Algorithm SHA512).Hash
        Copy-Item -LiteralPath $RuntimeInstaller -Destination "$dir\desktop-runtime.exe" -ToSession $session
        Invoke-Command -Session $session -ArgumentList $dir,$runtimeHash {
            param($dir,$hash)
            $ErrorActionPreference='Stop'
            $dotnet = 'C:\Program Files\dotnet\dotnet.exe'
            if ((Test-Path -LiteralPath $dotnet) -and ((& $dotnet --list-runtimes) -match '^Microsoft\.WindowsDesktop\.App 10\.0\.')) {
                'Desktop runtime already present.'
                return
            }
            if ((Get-FileHash -LiteralPath "$dir\desktop-runtime.exe" -Algorithm SHA512).Hash -ne $hash) { throw 'Runtime copy digest mismatch.' }
            $installer = Start-Process -FilePath "$dir\desktop-runtime.exe" -ArgumentList '/install','/quiet','/norestart' -WindowStyle Hidden -Wait -PassThru
            if ($installer.ExitCode) { throw "Desktop runtime install failed ($($installer.ExitCode))." }
            'Microsoft desktop runtime installed offline.'
        } | Tee-Object -FilePath $summary -Append
    }
    Invoke-Command -Session $session -ArgumentList $dir,$run,$expected,([bool]$CheckpointRecovery),([bool]$AuditChecks),$ResumeStatusAudit,$resumePolicyHash,$resumeKeys,$resumeForeign,$interactivePassword {
        param($dir,$run,$expected,$checkpointRecovery,$auditChecks,$resume,$resumePolicyHash,$resumeKeys,$resumeForeign,$interactivePassword)
        $ErrorActionPreference = 'Stop'
        $service = 'AppGuardLabPreview'
        $install = 'C:\Program Files\AppGuard Lab Preview'
        $image = "$install\Service\AppGuard.Service.exe"
        $desktop = "$install\Desktop\AppGuard.Desktop.exe"
        $state = "$install\State\policy-checkpoint.json"
        $fixture = "$dir\fixture\AppGuard.WfpLab.exe"
        $dotnet = 'C:\Program Files\dotnet\dotnet.exe'
        if (!(Test-Path -LiteralPath $dotnet) -or !((& $dotnet --list-runtimes) -match '^Microsoft\.WindowsDesktop\.App 10\.0\.')) {
            throw 'The x64 .NET 10 Desktop Runtime is required.'
        }
        foreach ($item in $expected.Values) {
            if ((Get-FileHash -LiteralPath "$dir\$($item.File)").Hash -ne $item.Msi) { throw 'Staged MSI digest mismatch.' }
        }

        function Get-PackageRegistration {
            Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
                Where-Object DisplayName -EQ 'AppGuard Lab Preview'
        }
        function Invoke-Msi($operation,$package,$label,[switch]$fault) {
            $log = "$dir\$label.msi.log"
            $args = @($operation, ('"{0}\{1}"' -f $dir,$package.File), '/qn','/norestart','/l*v',('"{0}"' -f $log),'LABPREVIEW=1')
            if ($fault) { $args += 'WIXFAILWHENDEFERRED=1' }
            $process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $args -Wait -WindowStyle Hidden -PassThru
            try { $code = $process.ExitCode } finally { $process.Dispose() }
            "$label exit code $code."
            if ($fault) {
                if ($code -ne 1603 -or !(Select-String -LiteralPath $log -Pattern 'FailWhenDeferred' -Quiet) -or
                    !(Select-String -LiteralPath $log -Pattern 'Executing op: RollbackInfo|Rollback: ' -Quiet)) {
                    throw "$label did not produce the expected deferred failure and rollback."
                }
            } elseif ($code -ne 0) { throw "$label failed ($code)." }
        }
        function Read-ServiceAcl {
            $lines = @(sc.exe sdshow $service)
            if ($LASTEXITCODE -or !($lines -match '^D:')) { throw 'Service ACL query failed.' }
            $lines -match '^D:'
        }
        function Read-ImageAccess {
            $acl = Get-Acl -LiteralPath $image
            $type = [System.Security.Principal.SecurityIdentifier]
            $owner = $acl.GetOwner($type).Value
            if ($owner -notin 'S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') {
                throw 'The executable owner is outside the trusted system owners.'
            }
            $rules = $acl.GetAccessRules($true,$true,$type) | ForEach-Object {
                "$($_.IdentityReference.Value)|$($_.AccessControlType)|$($_.FileSystemRights)|$($_.IsInherited)|$($_.InheritanceFlags)|$($_.PropagationFlags)"
            } | Sort-Object
            "$($acl.AreAccessRulesProtected)|$($rules -join ';')"
        }
        function Invoke-DesktopCheck($mode,$log) {
            $view = Start-Process -FilePath $desktop -ArgumentList ('{0} "{1}"' -f $mode,$log) -WindowStyle Normal -PassThru
            try {
                if (!$view.WaitForExit(20000)) { throw "The installed desktop diagnostic did not exit ($mode)." }
                $view.ExitCode
            } finally { $view.Dispose() }
        }
        function Assert-Package($package,[int]$revision) {
            $version = $package.Version
            $registration = @(Get-PackageRegistration)
            if ($registration.Count -ne 1 -or $registration[0].DisplayVersion -ne $version) { throw "Expected sole product registration $version." }
            $scm = Get-CimInstance Win32_Service -Filter "Name='$service'"
            if ($scm.State -ne 'Running' -or $scm.StartMode -ne 'Auto' -or $scm.StartName -ne 'LocalSystem' -or
                $scm.PathName -ne ('"{0}" --installed-preview-service' -f $image)) { throw 'The preview SCM configuration did not match.' }
            $active = Get-CimInstance Win32_Process -Filter "ProcessId=$($scm.ProcessId)"
            if ($active.ExecutablePath -ne $image -or (Invoke-CimMethod -InputObject $active -MethodName GetOwnerSid).Sid -ne 'S-1-5-18') {
                throw 'The installed service process identity did not match.'
            }
            if ((Get-FileHash -LiteralPath "$install\Service\AppGuard.Service.dll").Hash -ne $package.Service -or
                (Get-FileHash -LiteralPath "$install\Desktop\AppGuard.Desktop.dll").Hash -ne $package.Desktop) { throw 'The installed binary digests did not match.' }
            $desktopLog = "$dir\desktop-$([Guid]::NewGuid().ToString('N')).log"
            $desktopExit = Invoke-DesktopCheck '--check-installed-preview' $desktopLog
            $policy = if (Test-Path -LiteralPath $desktopLog) { Get-Content -LiteralPath $desktopLog -Raw }
            $lifetime = if ($revision -eq 1) { 30 } else { 45 }
            if ($desktopExit -or $policy -notmatch "^Policy revision $revision.*Evidence lifetime $lifetime seconds") {
                throw "The installed desktop did not display authenticated revision $revision (exit $desktopExit, result $policy)."
            }
            "Verified $version SCM, service identity, both payload digests and authenticated desktop policy revision $revision."
        }
        function Assert-Absent {
            if ((Get-PackageRegistration) -or (Get-Service $service -ErrorAction SilentlyContinue) -or
                (Test-Path -LiteralPath "$install\Service") -or (Test-Path -LiteralPath "$install\Desktop")) {
                throw 'Preview MSI registration, service or payload remained.'
            }
            'Verified preview registration, SCM service and both payload directories absent.'
        }
        function Read-ForeignFilters {
            $xmlFile = "$dir\foreign-filter-check.xml"
            try {
                & netsh.exe wfp show filters "file=$xmlFile" | Out-Null
                if ($LASTEXITCODE -or !(Test-Path -LiteralPath $xmlFile)) { throw 'Native WFP snapshot failed.' }
                [xml]$snapshot = Get-Content -LiteralPath $xmlFile -Raw
                $snapshot.SelectNodes("//*[local-name()='displayData']/*[local-name()='name' and text()='$run']/../..") |
                    ForEach-Object {
                        if ($_.filterKey) { "$($_.filterKey)|$($_.providerKey)|$($_.layerKey)|$($_.action.type)" }
                    } | Sort-Object
            } finally {
                if (Test-Path -LiteralPath $xmlFile) { Remove-Item -LiteralPath $xmlFile }
            }
        }
        function Assert-NetworkObjects {
            & $fixture status $fixture
            if ($LASTEXITCODE) { throw 'Independent AppGuard-owned WFP fixture changed.' }
            if (((Read-ForeignFilters) -join ';') -ne $foreign -or !(Get-NetFirewallRule -Name $run -ErrorAction SilentlyContinue)) {
                throw 'The unrelated Windows Firewall rule or its native WFP filters changed.'
            }
            'Independent AppGuard and unrelated native WFP filters matched the baseline.'
        }
        function Assert-PolicyAndAcl {
            if ((Get-FileHash -LiteralPath $state).Hash -ne $policyHash) { throw 'The checkpoint bytes changed.' }
            if ((Get-Acl -LiteralPath $state).Sddl -ne $policyAcl) { throw 'The checkpoint ACL changed.' }
            $observedImageAcl = (Get-Acl -LiteralPath $image).Sddl
            if ($observedImageAcl -ne $imageAcl) { "Observed installed executable ACL: $observedImageAcl" }
            if ((Read-ImageAccess) -ne $imageAccess) { throw 'The executable access rules changed.' }
            $observedServiceAcl = Read-ServiceAcl
            if ($observedServiceAcl -ne $serviceAcl) { throw "The SCM ACL changed: $observedServiceAcl" }
            'Checkpoint bytes, its ACL, executable access rules and service ACL matched the baseline.'
        }
        function Assert-CheckpointRecovery {
            $original = [IO.File]::ReadAllBytes($state)
            $policy = [Text.Encoding]::UTF8.GetString($original) | ConvertFrom-Json
            $policy.Revision = 0
            $invalidRevision = $policy | ConvertTo-Json -Compress
            $processId = (Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId
            $started = (Get-Process -Id $processId -ErrorAction Stop).StartTime
            function Assert-SameService {
                $current = Get-CimInstance Win32_Service -Filter "Name='$service'"
                if ($current.State -ne 'Running' -or $current.ProcessId -ne $processId -or
                    (Get-Process -Id $current.ProcessId -ErrorAction Stop).StartTime -ne $started) {
                    throw 'The installed service stopped or restarted during the checkpoint test.'
                }
            }
            try {
                foreach ($case in 'empty','invalid-revision') {
                    if ($case -eq 'empty') { [IO.File]::WriteAllBytes($state, [byte[]]@()) }
                    else { [IO.File]::WriteAllText($state, $invalidRevision) }
                    $badHash = (Get-FileHash -LiteralPath $state).Hash
                    $desktopLog = "$dir\desktop-checkpoint-$case.log"
                    $desktopExit = Invoke-DesktopCheck '--check-installed-preview-unavailable' $desktopLog
                    if ($desktopExit -or (Get-Content -LiteralPath $desktopLog -Raw).Trim() -ne 'Service unavailable. Protection unverified.') {
                        throw "The installed desktop did not observe authenticated unavailable status for $case."
                    }
                    Assert-SameService
                    if ((Get-FileHash -LiteralPath $state).Hash -ne $badHash) { throw 'The service rewrote the invalid checkpoint.' }
                    "Checkpoint $case verified. The authenticated desktop showed unverified protection and the original service stayed Running (PID $processId)."
                }
            } finally { [IO.File]::WriteAllBytes($state, $original) }
            Assert-Package $expected.Upgrade 2
            Assert-SameService
            Assert-PolicyAndAcl
            'CHECKPOINT RECOVERY PASS: original service returned authenticated revision 2 after restoring the original bytes.'
        }

        function Invoke-StandardUserAudit {
            $name = if ($interactivePassword) { 'AGStatusAudit' } else { 'AGLab' + [Guid]::NewGuid().ToString('N').Substring(0,12) }
            $password = if ($interactivePassword) { $interactivePassword } else {
                ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + 'aZ!7') -AsPlainText -Force
            }
            $guestUser = New-LocalUser -Name $name -Password $password -Description 'Temporary AppGuard installer audit account'
            $sid = $guestUser.SID.Value
            $userOutput = Join-Path $dir "standard-user-$sid"
            function Get-AuditDesktopSession {
                Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" |
                    Where-Object { (Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid -eq $sid } |
                    Select-Object -ExpandProperty SessionId -Unique
            }
            try {
                $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
                if ($guestUser.SID -notin (Get-LocalGroupMember -SID $users).SID) {
                    Add-LocalGroupMember -SID $users -Member $guestUser
                }
                New-Item -Path $userOutput -ItemType Directory | Out-Null
                icacls.exe $userOutput /grant:r ('*{0}:(OI)(CI)M' -f $guestUser.SID.Value) | Out-Null
                if ($LASTEXITCODE) { throw 'Could not scope the standard-user evidence directory.' }
                if ($interactivePassword) {
                    'Interactive sign-in ready for .\AGStatusAudit in the disposable VM.'
                    $expires = (Get-Date).AddMinutes(4)
                    do {
                        $desktopSessions = @(Get-AuditDesktopSession)
                        if ($desktopSessions.Count -eq 1) { break }
                        Start-Sleep -Seconds 2
                    } while ((Get-Date) -lt $expires)
                    if ($desktopSessions.Count -ne 1) { throw 'The temporary user did not start one interactive desktop session.' }
                    'Verified the interactive desktop of the temporary standard user.'
                }
                function Invoke-UserCheck([switch]$Decoy) {
                    $mode = if ($Decoy) { 'decoy' } else { 'connected' }
                    $result = Join-Path $userOutput "standard-$mode.log"
                    if (Test-Path -LiteralPath $result) { Remove-Item -LiteralPath $result }
                    $arguments = 'installed-preview-user-check {0} "{1}" {2}' -f $sid,$userOutput,$mode
                    if ($interactivePassword) {
                        $task = "$run-$mode-$([Guid]::NewGuid().ToString('N'))"
                        $action = New-ScheduledTaskAction -Execute $fixture -Argument $arguments -WorkingDirectory $userOutput
                        $principal = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$name" -LogonType Interactive -RunLevel Limited
                        Register-ScheduledTask -TaskName $task -Action $action -Principal $principal | Out-Null
                        try {
                            $oldRun = (Get-ScheduledTaskInfo -TaskName $task).LastRunTime
                            Start-ScheduledTask -TaskName $task
                            $limit = (Get-Date).AddSeconds(35)
                            do {
                                Start-Sleep -Milliseconds 300
                                $info = Get-ScheduledTaskInfo -TaskName $task
                                $state = (Get-ScheduledTask -TaskName $task).State
                            } while (($info.LastRunTime -eq $oldRun -or $state -ne 'Ready') -and (Get-Date) -lt $limit)
                            if ($info.LastRunTime -eq $oldRun -or $state -ne 'Ready') { throw "Interactive task $mode did not finish." }
                            $exitCode = $info.LastTaskResult
                        } finally {
                            Unregister-ScheduledTask -TaskName $task -Confirm:$false
                            if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { throw 'The status task remains.' }
                            "Temporary $mode scheduled task removal verified."
                        }
                    } else {
                    $launch = [Diagnostics.ProcessStartInfo]::new($fixture)
                    $launch.Arguments = $arguments
                    $launch.UserName = $name
                    $launch.Domain = $env:COMPUTERNAME
                    $launch.Password = $password
                    $launch.WorkingDirectory = $userOutput
                    $launch.UseShellExecute = $false
                    $launch.RedirectStandardOutput = $true
                    $launch.RedirectStandardError = $true
                    $child = [Diagnostics.Process]::Start($launch)
                    try {
                        $stderr = $child.StandardError.ReadToEndAsync()
                        $stdout = $child.StandardOutput.ReadToEndAsync()
                        if (!$child.WaitForExit(20000)) { throw 'The standard-user check did not exit.' }
                        if ($stderr.Wait(2000) -and $stderr.Result) { $stderr.Result.Trim() }
                        if ($stdout.Wait(2000) -and $stdout.Result) { $stdout.Result.Trim() }
                        $exitCode = $child.ExitCode
                    } finally { $child.Dispose() }
                    }
                    if (Test-Path -LiteralPath $result) {
                        Get-Content -LiteralPath $result
                        Get-Content -LiteralPath $result | Add-Content -LiteralPath (Join-Path $dir "standard-$mode.log")
                    }
                    if ($exitCode -or !(Test-Path -LiteralPath $result)) { throw "Standard-user $mode check failed (exit $exitCode)." }
                }
                Invoke-UserCheck
                Stop-Service -Name $service -ErrorAction Stop
                try {
                    if ((Get-Service -Name $service).Status -ne 'Stopped') { throw 'The owned preview service did not stop.' }
                    $acl = [IO.Pipes.PipeSecurity]::new()
                    $administrator = [Security.Principal.WindowsIdentity]::GetCurrent()
                    try {
                        $acl.AddAccessRule([IO.Pipes.PipeAccessRule]::new($administrator.User,[IO.Pipes.PipeAccessRights]::FullControl,
                            [Security.AccessControl.AccessControlType]::Allow))
                    } finally { $administrator.Dispose() }
                    $acl.AddAccessRule([IO.Pipes.PipeAccessRule]::new($guestUser.SID,[IO.Pipes.PipeAccessRights]::ReadWrite,
                        [Security.AccessControl.AccessControlType]::Allow))
                    $decoy = [IO.Pipes.NamedPipeServerStream]::new('AppGuard.Desktop.Lab.InstalledPreview',
                        [IO.Pipes.PipeDirection]::InOut,1,[IO.Pipes.PipeTransmissionMode]::Message,
                        [IO.Pipes.PipeOptions]::Asynchronous,2048,2048,$acl)
                    try {
                        $listening = $decoy.WaitForConnectionAsync()
                        Invoke-UserCheck -Decoy
                        if ($listening.IsCompleted) { throw 'The packaged desktop connected to the same-name decoy.' }
                        'Same-name local decoy was listening. The standard-user desktop opened no connection to it while SCM reported the preview service stopped.'
                    } finally { $decoy.Dispose() }
                } finally { Start-Service -Name $service -ErrorAction Stop }
                Invoke-UserCheck
                'STANDARD USER AUDIT PASS: packaged status recovered after SCM restart and the standard user could not write installed code or policy.'
            } finally {
                if ($interactivePassword) {
                    foreach ($desktopSession in @(Get-AuditDesktopSession)) {
                        & "$env:SystemRoot\System32\logoff.exe" $desktopSession
                        if ($LASTEXITCODE) { throw 'Could not sign out the temporary standard user.' }
                    }
                    $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
                    for ($attempt = 0; $profile.Loaded -and $attempt -lt 20; $attempt++) {
                        Start-Sleep -Seconds 1
                        $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$sid'"
                    }
                    if ($profile.Loaded) { throw 'The temporary standard-user profile is still loaded.' }
                    if ($profile) { Remove-CimInstance -InputObject $profile }
                    if (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'") { throw 'The temporary audit profile remains.' }
                    'Temporary standard-user profile removal verified.'
                }
                Remove-LocalUser -SID $guestUser.SID
                if (Get-LocalUser -SID $guestUser.SID -ErrorAction SilentlyContinue) { throw 'The audit account remains.' }
                'Temporary standard-user account removal verified.'
            }
        }

        if ($resume) {
            $policyHash = $resumePolicyHash
            $expectedAbsent = ($resumeKeys -replace ' present$',' absent') -join ','
            $keys = @(& $fixture keys $fixture)
            if ($LASTEXITCODE) { throw 'Suspended WFP filter identity verification failed.' }
            $foreign = (Read-ForeignFilters) -join ';'
            $rule = Get-NetFirewallRule -Name $run -ErrorAction SilentlyContinue
            $ownsNetwork = ($keys -join ',') -eq ($resumeKeys -join ',') -and $rule.DisplayName -eq $run -and $foreign -eq $resumeForeign
            if (!$ownsNetwork -and (($keys -join ',') -ne $expectedAbsent -or $rule -or $foreign)) {
                throw 'Suspended WFP state is neither the exact trial baseline nor fully cleaned.'
            }
            $keys
            $policyAcl = (Get-Acl -LiteralPath $state).Sddl
            $imageAccess = Read-ImageAccess
            $serviceAcl = Read-ServiceAcl
            $policy = Get-FileHash -LiteralPath $state
            if ($policy.Hash -ne $policyHash) { throw 'The original checkpoint has not been restored.' }
            $registration = @(Get-PackageRegistration)
            $active = Get-CimInstance Win32_Service -Filter "Name='$service'"
            if ($registration.Count -ne 1 -or $registration[0].DisplayVersion -ne $expected.Upgrade.Version -or
                $active.PathName -ne ('"{0}" --installed-preview-service' -f $image) -or
                (Get-FileHash -LiteralPath "$install\Service\AppGuard.Service.dll").Hash -ne $expected.Upgrade.Service -or
                (Get-FileHash -LiteralPath "$install\Desktop\AppGuard.Desktop.dll").Hash -ne $expected.Upgrade.Desktop) {
                throw 'The resumed service and package ownership could not be verified.'
            }
            'Verified the resumed package payloads and original checkpoint SHA-256.'
            try {
                Invoke-StandardUserAudit
                Assert-Package $expected.Upgrade 2
                Assert-PolicyAndAcl
            } finally {
                Invoke-Msi '/x' $expected.Upgrade 'audit-uninstall'
                Assert-Absent
                if ((Get-FileHash -LiteralPath $state).Hash -ne $policyHash -or (Get-Acl -LiteralPath $state).Sddl -ne $policyAcl) {
                    throw 'Uninstall did not preserve the verified checkpoint.'
                }
                Remove-Item -LiteralPath $state
                [IO.Directory]::Delete("$install\State")
                [IO.Directory]::Delete($install)
                if ($ownsNetwork) {
                    Assert-NetworkObjects
                    & $fixture remove $fixture
                    if ($LASTEXITCODE -or ((Read-ForeignFilters) -join ';') -ne $foreign) {
                        throw 'Scoped cleanup failed or affected the foreign filter snapshot.'
                    }
                }
                $keys = @(& $fixture keys $fixture)
                if ($LASTEXITCODE -or ($keys -join ',') -ne $expectedAbsent) { throw 'Per-key cleanup was not verified.' }
                $keys
                if ($ownsNetwork) { Remove-NetFirewallRule -Name $run }
                if ((Get-NetFirewallRule -Name $run -ErrorAction SilentlyContinue) -or (Read-ForeignFilters) -or
                    (Test-Path -LiteralPath $install)) { throw 'A resumed fixture remains.' }
                'RESUMED AUDIT CLEANUP PASS: exact preview package, checkpoint, owned filter keys and trial firewall rule are absent.'
            }
            return
        }

        try {
            & $fixture status $fixture | Out-Null
            if ($LASTEXITCODE -ne 3) { throw 'The independent AppGuard fixture restriction was already present.' }
            & $fixture apply $fixture
            if ($LASTEXITCODE) { throw 'Independent WFP fixture failed to apply.' }
            $owned = $true
            if ($auditChecks) {
                $filterKeys = @(& $fixture keys $fixture)
                if ($LASTEXITCODE -or $filterKeys.Count -ne 4 -or @($filterKeys -match '^[a-f0-9-]{36} present$').Count -ne 4) {
                    throw 'Four individually present AppGuard filter keys were not verified.'
                }
                $filterKeys
            }
            New-NetFirewallRule -Name $run -DisplayName $run -Direction Inbound -Action Block -Protocol TCP -LocalPort 52919 -RemoteAddress '192.0.2.0/24' | Out-Null
            $rule = $true
            $foreign = (Read-ForeignFilters) -join ';'
            if (!$foreign) { throw 'The unrelated Firewall rule has no confirmed native WFP filters.' }
            "Unrelated WFP filter baseline: $foreign"

            Invoke-Msi '/i' $expected.Rollback 'fresh-rollback' -fault
            Assert-Absent
            Assert-NetworkObjects
            Invoke-Msi '/i' $expected.Baseline 'fresh-install'
            Assert-Package $expected.Baseline 1
            & $image --provision-preview-policy
            if ($LASTEXITCODE) { throw 'Could not provision the persistent lab policy fixture.' }
            Assert-Package $expected.Baseline 2
            Assert-NetworkObjects
            $policyHash = (Get-FileHash -LiteralPath $state).Hash
            $policyAcl = (Get-Acl -LiteralPath $state).Sddl
            $imageAcl = (Get-Acl -LiteralPath $image).Sddl
            $imageAccess = Read-ImageAccess
            $serviceAcl = Read-ServiceAcl
            "Baseline checkpoint SHA256 $policyHash."
            "Baseline checkpoint ACL: $policyAcl"
            "Baseline installed executable ACL: $imageAcl"
            "Baseline SCM ACL: $serviceAcl"

            $missing = "$install\Desktop\AppGuard.Desktop.dll"
            Remove-Item -LiteralPath $missing
            if (Test-Path -LiteralPath $missing) { throw 'Repair fixture could not be staged.' }
            Invoke-Msi '/fa' $expected.Baseline 'repair'
            Assert-Package $expected.Baseline 2
            Assert-PolicyAndAcl
            Assert-NetworkObjects

            Invoke-Msi '/i' $expected.Upgrade 'upgrade'
            Assert-Package $expected.Upgrade 2
            Assert-PolicyAndAcl
            Assert-NetworkObjects
            if ($checkpointRecovery) {
                Assert-CheckpointRecovery
                Assert-NetworkObjects
            }
            if ($auditChecks) {
                Invoke-StandardUserAudit
                Assert-Package $expected.Upgrade 2
                Assert-PolicyAndAcl
                Assert-NetworkObjects
            }

            Invoke-Msi '/i' $expected.Rollback 'upgrade-rollback' -fault
            Assert-Package $expected.Upgrade 2
            Assert-PolicyAndAcl
            Assert-NetworkObjects

            $before = (Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId
            Restart-Service -Name $service -ErrorAction Stop
            Assert-Package $expected.Upgrade 2
            if ((Get-CimInstance Win32_Service -Filter "Name='$service'").ProcessId -eq $before) { throw 'A fresh installed service process was not verified.' }
            Assert-PolicyAndAcl
            Assert-NetworkObjects
            'Verified service restart and authenticated policy recovery.'

            Invoke-Msi '/x' $expected.Upgrade 'uninstall'
            Assert-Absent
            Assert-NetworkObjects
            if ((Get-FileHash -LiteralPath $state).Hash -ne $policyHash -or (Get-Acl -LiteralPath $state).Sddl -ne $policyAcl) {
                throw 'Uninstall did not preserve the policy fixture.'
            }
            'Uninstall removed MSI-owned assets and preserved the checkpoint and independent WFP objects.'
            Remove-Item -LiteralPath $state
            [IO.Directory]::Delete("$install\State")
            [IO.Directory]::Delete($install)
        } finally {
            if ($owned) {
                & $fixture remove $fixture
                if ($LASTEXITCODE) { throw 'Ownership-checked test filter cleanup failed.' }
                if ($auditChecks -and $filterKeys.Count -eq 4 -and $foreign) {
                    $after = @(& $fixture keys $fixture)
                    if ($LASTEXITCODE -or ($after -join ',') -ne (($filterKeys -replace ' present$',' absent') -join ',') -or
                        ((Read-ForeignFilters) -join ';') -ne $foreign) {
                        throw 'Per-key absence or foreign WFP preservation was not verified.'
                    }
                    $after
                    'PER-KEY CLEANUP PASS: all four owned keys were absent and the foreign filter snapshot still matched.'
                } else {
                    & $fixture status $fixture | Out-Null
                    if ($LASTEXITCODE -ne 3) { throw 'Test filter absence unverified.' }
                }
            }
            if ($rule) {
                $sentinel = Get-NetFirewallRule -Name $run
                if ($sentinel.DisplayName -ne $run) { throw 'Unrelated fixture rule ownership could not be verified.' }
                Remove-NetFirewallRule -Name $run
                if (Get-NetFirewallRule -Name $run -ErrorAction SilentlyContinue) { throw 'Unrelated test rule cleanup failed.' }
            }
        }
        'PHASE 13 INSTALLER TEST PASS: fresh install, repair, upgrade, rollback, recovery, and uninstall verified.'
    } | Tee-Object -FilePath $summary -Append | ForEach-Object { Write-Host $_ }
} catch {
    Record "Installer trial incomplete: $($_.Exception.Message)"
    throw
} finally {
    if ($session) {
        try {
            if ($staged) {
                $evidence = @(Invoke-Command -Session $session -ArgumentList $dir {
                    param($dir)
                    Get-ChildItem -LiteralPath $dir -Filter '*.log' -File | Select-Object -ExpandProperty FullName
                })
                foreach ($file in $evidence) { Copy-Item -LiteralPath $file -FromSession $session -Destination $output }
                Record 'Guest installer and desktop logs collected.'
                if (Select-String -LiteralPath $summary -Pattern '^PHASE 13 INSTALLER TEST PASS:|^RESUMED AUDIT CLEANUP PASS:' -Quiet) {
                    Invoke-Command -Session $session -ArgumentList $dir {
                        param($dir)
                        $entry = Get-Item -LiteralPath $dir -ErrorAction Stop
                        if ($entry.FullName -ne $dir -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                            (Get-ChildItem -LiteralPath $dir -Recurse -Force -Attributes ReparsePoint | Select-Object -First 1)) {
                            throw 'Installer fixture staging path was not verified for removal.'
                        }
                        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Stop
                        if (Test-Path -LiteralPath $dir) { throw 'Installer fixture stage remains.' }
                    }
                    Record 'Guest fixture stage removed.'
                }
            }
        } finally { Remove-PSSession $session }
    }
}
