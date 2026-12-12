#Requires -Version 7
#Requires -RunAsAdministrator
param([string] $InstallMedia = 'D:\Windows 11.iso')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$lab = Join-Path $root 'artifacts/phase10-bfe-vm'
$log = Join-Path $root 'artifacts/phase10-bfe-vm-setup.txt'
$name = 'AppGuard-BFE-Disposable'
$switch = 'AppGuard-BFE-Private'
function Record($message) { $message | Tee-Object -FilePath $log -Append }

try {
    $iso = Get-Item -LiteralPath $InstallMedia -ErrorAction Stop
    if ($iso.PSIsContainer -or $iso.Extension -ne '.iso' -or ($iso.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a local Windows installer ISO.'
    }
    if (([IO.DriveInfo]::new([IO.Path]::GetPathRoot($lab))).AvailableFreeSpace -lt 30GB) {
        throw 'Insufficient host disk space for the dynamically expanding Windows installation.'
    }
    if ((Test-Path -LiteralPath $lab) -or (Get-VM -Name $name -ErrorAction SilentlyContinue) -or
        (Get-VMSwitch -Name $switch -ErrorAction SilentlyContinue)) {
        throw 'The named disposable VM or private switch already exists.'
    }
    New-Item -Path $lab -ItemType Directory | Out-Null
    New-VMSwitch -Name $switch -SwitchType Private | Out-Null
    $disk = Join-Path $lab 'guest.vhdx'
    New-VM -Name $name -Generation 2 -MemoryStartupBytes 4GB -Path $lab -NewVHDPath $disk -NewVHDSizeBytes 64GB -SwitchName $switch | Out-Null
    Set-VMProcessor -VMName $name -Count 2
    Set-VMMemory -VMName $name -DynamicMemoryEnabled $false
    Set-VM -Name $name -AutomaticStartAction Nothing -AutomaticCheckpointsEnabled $false
    Set-VMKeyProtector -VMName $name -NewLocalKeyProtector
    Enable-VMTPM -VMName $name
    $dvd = Add-VMDvdDrive -VMName $name -Path $iso.FullName -Passthru
    Set-VMFirmware -VMName $name -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows -FirstBootDevice $dvd

    $vm = Get-VM -Name $name
    $firmware = Get-VMFirmware -VMName $name
    $nics = @(Get-VMNetworkAdapter -VMName $name)
    $attached = @(Get-VMNetworkAdapter -All | Where-Object SwitchName -EQ $switch)
    if ($vm.Generation -ne 2 -or $firmware.SecureBoot -ne 'On' -or !(Get-VMSecurity -VMName $name).TpmEnabled -or
        $nics.Count -ne 1 -or $nics[0].SwitchName -ne $switch -or (Get-VMSwitch -Name $switch).SwitchType -ne 'Private' -or
        $attached.Count -ne 1 -or $attached[0].VMName -ne $name) {
        throw 'Disposable VM isolation or firmware readback failed.'
    }
    Record "$name verified. Generation 2, Secure Boot on, vTPM enabled, 2 vCPUs, 4 GB startup RAM, 64 GB virtual disk."
    Record "Its sole adapter is the only attachment on private switch $switch. Windows installer media attached."
    Start-VM -Name $name -ErrorAction Stop | Out-Null
    Start-Process -FilePath "$env:SystemRootSystem32mconnect.exe" -ArgumentList "localhost $name" -WindowStyle Normal
    Record 'Installer console launched. Windows installation and administrator enrollment are pending.'
} catch {
    Record "Setup stopped: $($_.Exception.Message)"
    throw
}
