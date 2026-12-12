# Installation

## Host Blocker Preview installer

On Windows x64, install the Microsoft .NET 10 x64 Desktop Runtime and PowerShell 7 in Program Files. Install `AppGuard-Host-Blocker-Preview-x64.msi` and open **AppGuard Host Blocker Preview** from Start. With the target apps closed, choose **Add executables**, review their full paths, then choose **Block outbound** and approve the Windows prompt. The picker verifies that the rules are present in effective Windows Firewall policy.

The MSI installs the desktop and the firewall helper. Applied firewall rules persist through uninstall. To disable an applied rule, open `wf.msc` and confirm the exact executable path under **Outbound Rules** before disabling its **Host outbound block** entry. This unsigned preview has no production sign-off.

After restoring the SDK dependencies and the pinned WiX tool described below, build it with `./scripts/build-host-blocker-installer.ps1`. The output is under `artifacts/host-blocker`.

## Block executables on a Windows host before launch

### Select executables in the desktop picker

The source-build picker uses Windows Firewall on the running host. It requires the .NET 10 Desktop Runtime and PowerShell 7 installed in Program Files. From a normal PowerShell 7 window in the trusted repository checkout, run the following commands.

~~~powershell
.\scripts\build.ps1
& '.\src\AppGuard.Desktop\bin\Release\net10.0-windows\AppGuard.Desktop.exe' `
    --host-block-picker (Resolve-Path '.\scripts\block-host-apps.ps1').Path
~~~

With the target apps closed, select **Add executables**, review the full paths, then select **Block outbound**. Approve the Windows UAC prompt for the firewall command. The picker reports when the outbound blocks have been verified in the effective policy. If it reports an error, keep the apps closed and review the elevated PowerShell output. **Remove selected** only removes paths from the pending selection. Manage applied rules in Windows Firewall.

### Apply the same blocks from PowerShell

Use the standalone Windows Firewall script for ordinary `.exe` applications on a running Windows host. Have the target applications closed before applying the rules. Open PowerShell 7 as Administrator and run the following from the repository root with your actual executable paths.

~~~powershell
$programs = @(
    'C:\Program Files\Vendor A\AppA.exe'
    'C:\Program Files\Vendor B\AppB.exe'
)
$rules = .\scripts\block-host-apps.ps1 -Program $programs
$rules | Format-Table Name, Program
~~~

Wait for `Verified all requested outbound blocks in the effective Windows Firewall policy` before starting the applications. If the script reports an error, keep the applications closed. Any rules already created stay in place and their exact names appear in the console. Save those names if you need to undo the changes. Each successful run adds one persistent rule per distinct path, so run it again only for paths that still need a rule.

Rules apply to the executable that owns the network connection. Include dedicated helper executables that make their own connections. If an update moves an executable, apply the rule to its new path before relaunching. The readback checks Windows Firewall policy on a running host. Early boot, a firewall outage, and traffic attributed to a shared broker require separate coverage. [Windows Firewall rules](https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules)

To undo a block, open `wf.msc`, locate the matching **Host outbound block** entry under **Outbound Rules**, confirm its **Programs and Services** path, and disable that entry. This host procedure uses Windows Firewall directly and requires no AppGuard MSI.

### Verify the first request in the isolated lab

Use the staged `AppGuar-Target` and `AppGuard-Peer` Hyper-V guests as the only two attachments to their private switch. The runner uses the lab-only addresses `192.0.2.10` and `192.0.2.20`. It requires PowerShell 7 in Program Files inside the target VM, the existing lab fixture archive, and administrator credentials for both guests. Start from Administrator PowerShell 7 on the Hyper-V host.

~~~powershell
Set-Location -LiteralPath 'D:\AppGuard'
.\scripts\test-wfp-ipv4-tcp.ps1 -HostFirewallFirstRequest -TargetVm 'AppGuar-Target' -PeerVm 'AppGuard-Peer'
~~~

The runner verifies two passing baseline probes, then applies and reads back the Windows Firewall block before starting a fresh enrolled fixture. It requires explicit socket access denial on the first attempt, a passing final control, and exactly three total requests at the peer. It removes the verified test rule after the peer result passes. Live claims are limited to first-launch IPv4 TCP for the staged test fixture with Windows Firewall running.

Keep `target-trial.txt`, `peer-listener.txt`, `first-request-result.txt` and the `.pcapng` from the printed `artifacts\phase3-diagnostics\first-request-*` directory. On failure, keep all produced files and include `trial-error.txt` or `capture-error.txt` if present. A failed or interrupted trial can leave the new fixture rule in place in the target VM.

### Run the packaged Phase 14 audit

Run the following from Administrator PowerShell 7 on the Hyper-V host. `AppGuard-BFE-Disposable` must be running as the sole guest on `AppGuard-BFE-Private` with the .NET 10 Desktop Runtime installed. The runner uses the archived 0.13.1 and 0.13.2 MSIs and 0.13.3 rollback-test MSI.

~~~powershell
Set-Location -LiteralPath 'D:\AppGuard'
vmconnect.exe localhost AppGuard-BFE-Disposable
.\scripts\test-preview-installer.ps1 -InteractiveStatusAudit
~~~

Enter the guest administrator credentials and choose a disposable password when the runner prompts. Wait for `Interactive sign-in ready`, then sign in as `.\AGStatusAudit` in the VM console using that password. The runner removes the temporary account during cleanup. Keep `results.txt`, `standard-connected.log`, `standard-decoy.log` and `desktop-checkpoint-*.log` from the printed `artifacts\phase13\AppGuard-Lifecycle-*` directory. If an installer operation fails, also keep the corresponding `*.msi.log`. [Phase 14 reviewer procedure](docs/security/PHASE_14_AUDIT.md#independent-sign-off)

## Lab preview

Use an isolated Windows 11 x64 test VM with the Microsoft .NET 10 x64 Desktop Runtime installed. The [0.13.2 lab MSI](artifacts/phase13/0.13.2/AppGuard-Lab-Preview-0.13.2-x64.msi) is unsigned. Its per-machine installation contains the read-only status service and WPF desktop at the fixed Program Files path. The desktop reads status from the SCM-identified service and displays protection as unverified.

From elevated PowerShell 7, run:

~~~powershell
msiexec.exe /i ".\AppGuard-Lab-Preview-0.13.2-x64.msi" /qn /norestart LABPREVIEW=1
& 'C:\Program Files\AppGuard Lab Preview\Desktop\AppGuard.Desktop.exe'
~~~

Repair and uninstall the registered version with the same MSI.

~~~powershell
msiexec.exe /fa ".\AppGuard-Lab-Preview-0.13.2-x64.msi" /qn /norestart
msiexec.exe /x ".\AppGuard-Lab-Preview-0.13.2-x64.msi" /qn /norestart
~~~

The MSI owns the service registration and packaged binaries. The optional administrator-controlled lab checkpoint under the installation's State directory persists through repair, upgrade and uninstall. WFP fixtures are provisioned separately in the isolated lab and retain their restrictions throughout MSI maintenance. The test runner removes its own test data and filters after verifying uninstall.

## Build the lab preview

Use the [.NET 10 SDK](https://learn.microsoft.com/en-us/dotnet/core/install/windows) and PowerShell 7. From the repository root, build and test the solution, then restore WiX 6.0.2 into the workspace. The rollback package is for testing deferred MSI failure in the disposable VM.

~~~powershell
.\scripts\build.ps1
dotnet tool install wix --tool-path .\.tools\wix --version 6.0.2
$env:DOTNET_ROLL_FORWARD = 'Major'
.\.tools\wix\wix.exe extension add WixToolset.Util.wixext/6.0.2
.\scripts\build-preview-installer.ps1 -Version 0.13.2
.\scripts\build-preview-installer.ps1 -Version 0.13.3 -RollbackProbe
~~~

Packages are created under artifacts/phase13. The elevated disposable-VM suite with `-CheckpointRecovery` uses the archived 0.13.1 MSI as its upgrade baseline. The Windows Desktop Runtime can be staged offline with the runner's RuntimeInstaller option. Production distribution and signing remain gated.
