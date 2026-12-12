<p align="center">
  <img src="docs/media/appguard-launch.png" alt="AppGuard Windows preview. A shield interrupts a network connection beside a laptop at dusk." width="760">
</p>

# AppGuard

**Country and VPN rules for individual Windows apps.**

AppGuard helps you decide when a browser, desktop app, or command-line tool can connect. Pick its executable, choose a country rule, and select which VPN adapters can qualify. A Windows service applies the policy in the background, including after you close the window.

[**Download the Windows x64 MSI**](https://github.com/shamsullahfayzi/app-guard/releases/download/v0.16.1/AppGuard-0.16.1-x64.msi) · [Release notes and checksums](https://github.com/shamsullahfayzi/app-guard/releases/tag/v0.16.1)

## Where it helps

- **Shared or changing networks.** Block direct connections from a public exit country you’ve selected.
- **Known VPN routes.** Approve specific Windows VPN adapters for the apps you’ve enrolled.
- **A narrower country policy.** Allow verified egress from one country, including through an approved VPN. Choose **All countries** to accept any verified country.

| Rule | Direct connection | Approved VPN adapter |
| --- | --- | --- |
| **Block the selected country** | Allowed when the verified public exit country differs from your selection | Allowed on the approved route |
| **Allow only the selected country** | Allowed when the verified public exit country matches | Allowed when the verified VPN exit country matches |
| **Allow only → All countries** | Allowed when the country is verified | Allowed when the VPN exit country is verified |

When a rule requires country evidence, an unavailable lookup leaves that route blocked. AppGuard checks the public IP of the route reached by [Country.is](https://country.is/) for each address family.

## Install and apply a rule

1. On an x64 Windows PC, install the [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) if needed. This preview was tested on Windows 11 Pro.
2. Run the MSI, then open **AppGuard Host Blocker Preview** from Start.
3. With the apps you want to protect closed, select **Add executables**. Add each executable that makes network connections, including any helper you want covered.
4. Choose a **Country rule** and a **Country**. Check the adapters for the VPNs you trust, then select **Apply protection** and approve the Windows prompt.
5. Wait for the service to report verified blocks before launching the enrolled apps. Use the status line to see the current country result.

To remove rules, list the affected executables and choose **Clear AppGuard rules for listed apps** before uninstalling. Persistent outbound blocks stay in place when the service stops.

## Preview scope

- The installer is unsigned. The release includes SHA-256 checksums.
- Verification used new TCP connections and simulated country responses on an isolated Windows 11 lab with WireGuard. Check routing and blocking with your VPN client and selected apps before relying on it. For Surfshark, keep enrolled apps out of **Bypass VPN** and check any per-site exclusions. [Surfshark Bypasser guide](https://support.surfshark.com/hc/en-us/articles/360017349293-How-to-use-Surfshark-Bypasser-on-Windows)
- Rules follow executable paths. Add a new path if an update moves the executable. Country checks describe the observed public egress route. Split-tunnel routes can require separate verification. [Test results](TEST_RESULTS.md) · [Release readiness](RELEASE_READINESS.md)

Follow each service’s regional availability and account terms. Access and account decisions remain with the service provider.

## Build

Use the .NET 10 SDK and PowerShell 7.

```powershell
./scripts/build.ps1
```

[Architecture](ARCHITECTURE.md) · [Installer build instructions](INSTALLATION.md) · [Security reporting](SECURITY.md)
