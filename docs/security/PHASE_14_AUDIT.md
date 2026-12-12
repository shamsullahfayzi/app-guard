# Phase 14 lab-preview audit

**Phase 14 remains open as of December 11, 2026.** The recorded lab-preview claims below match the evidence within their stated scope. Version 0.13.2 resolves the installed checkpoint defect. The production gate still requires independent sign-off and resolution of the remaining P0 and P1 items.

## Preview scope

AppGuard tests per-executable Windows Filtering Platform (WFP) restrictions in an isolated Windows lab. The unsigned 0.13.2 MSI installs the read-only status service and WPF desktop. The installed service reads a protected policy checkpoint and reports enforcement as unverified. The traffic tests use separately staged fixtures. The reviewed load is one disposable target, one optional isolated peer, and the fixed-path preview workloads.

## Verified claims

| Claim | Audit result and boundary |
| --- | --- |
| Fixed-path traffic and provider coexistence | Replayed the recorded IPv4 and IPv6 captures offline. The enrolled connection's fourth payload was sent without an echo and the reused control echoed 1–3. Coverage is specific to the tested fixture, simplewall 3.8.7, WireGuard 1.1.1 and lab callout configuration. [Capture recheck](../../artifacts/phase14/coexistence-recheck.txt) · [Original evidence](../../TEST_RESULTS.md#2026-12-10--phase-3-enforcement-passed-for-the-isolated-fixture) |
| Fault tolerance and managed launch | Rechecked all three managed reboot and injected WFP failure pairs. Each reboot trace records startup launch refusal, eight explicit enrolled send denials, and three control receipts in the protected boot window. Each injected failure trial records refusal, fresh readback on recovery, and exactly nine control receipts. The injected cases ran with native BFE available. [Raw recheck](../../artifacts/phase14/evidence-recheck.txt) |
| CPU and memory | Recomputed results from the sampled process counters. Idle service CPU was 0.0820% against 0.5%. Peak working sets across all windows were 47.98 MB against 80 MB for the service and 127.29 MB against 150 MB for the desktop. The service ran on the disposable VM. The desktop ran on the host with its authenticated lab status server. All 360 peer receipts matched the active service control sequence. These numbers describe the profiled fixture entry points. [Performance report](../../PERFORMANCE_REPORT.md) · [Raw recheck](../../artifacts/phase14/evidence-recheck.txt) |
| Install, repair, upgrade, rollback, restart and uninstall | Matched the 0.13.1 package hash to the tested MSI. Rechecked the zero exit codes, both deferred rollback traces, restored 0.13.1 state, service restart and uninstall evidence. The tested MSI removes its registration and binary payloads. Operator-owned state and independent WFP policy were preserved. [Windows Installer evidence](../../artifacts/phase13/AppGuard-Lifecycle-49f15ff72f274d448400ef741f8a8876/results.txt) |
| Package identity and signing | Checked the actual MSI tables for the x64 Program Files package, lab opt-in, SCM service entry and exclusion of the rollback-test action. Authenticode reports `NotSigned`. The extracted binaries matched the Phase 13 payload hashes, and a rebuild from the audited source reproduced the packaged service assembly hash. WiX ICE validation completed with exit 0 after retrying outside the sandbox. [MSI manifest](../../artifacts/phase14/AppGuard-Lab-Preview-0.13.1.wxs) · [Service rebuild](../../artifacts/phase14/source-rebuild.txt) · [ICE result](../../artifacts/phase14/msi-validation-unsandboxed.txt) |
| Installed checkpoint recovery in 0.13.2 | Replayed the installer lifecycle from 0.13.1 through 0.13.2. The authenticated desktop showed unverified protection for an empty checkpoint and an invalid revision. The same service process remained Running and served revision 2 after the original checkpoint bytes were restored. Installer rollback, recovery and uninstall passed again. [Disposable VM replay](../../artifacts/phase13/AppGuard-Lifecycle-0d34b5e7d29c4aef810243c751f48dc9/results.txt) · [0.13.2 ICE result](../../artifacts/phase14/checkpoint-msi-validation.txt) |
| Exact cleanup of the independent AppGuard fixture | All four filter keys were present before the test and individually absent after ownership-checked cleanup. Both native Windows Firewall filters matched the original snapshot after AppGuard fixture removal. [Disposable VM cleanup](../../artifacts/phase13/AppGuard-Lifecycle-343f6c8d24d743a9b0aec58d0154dfde/results.txt) |

## Must fix

1. **Native BFE outage coverage remains open (AG-R03, P0).** The unguarded boot fixture reached the peer with BFE Stopped. The managed launch guard was verified for the staged executable. Windows returned Win32 error 5 when LocalSystem requested a native same-boot STOP, and five dependent services were running, including Windows Defender Firewall. The follow-up audit used AppGuard's own SCM service and archived peer evidence. Broader claims stay gated on supported native outage evidence or an independent enforcement design. [Boot and outage history](../../TEST_RESULTS.md#2026-12-11--live-pre-bfe-test-detected-enrolled-traffic)

## Resolved installed checkpoint finding

In 0.13.1, `PolicyCheckpoint.Load` could throw `InvalidDataException` outside the installed reader's error filter, causing the status service to stop. Version 0.13.2 handles it at the status boundary and returns authenticated unavailable status. The VM test checked the service PID and creation time across each invalid input and recovery. The original file bytes, access controls and separately staged WFP rules matched after restoration. [Installed reader](../../src/AppGuard.Service/InstalledPreview.cs) · [Recovery replay](../../artifacts/phase13/AppGuard-Lifecycle-0d34b5e7d29c4aef810243c751f48dc9/results.txt)

## Open P0 and P1 register

| ID | Evidence reviewed | Remaining gate |
| --- | --- | --- |
| AG-R01 P0 | Preview uses a deny-only lab fixture and exposes read-only status. | Lifecycle-safe production authorization exceptions remain disabled pending proof. |
| AG-R02 P0 | The signed lab stream callout passed gated established inbound and late-start tests on both families, with controls. Offline replay confirmed both enrolled flows remained restricted after the apply client exited. [Replay](../../artifacts/phase14/client-exit-recheck.txt) | Qualify the production receive path. The MSI contains the status preview payload. |
| AG-R03 P0 | Peer-backed managed reboot, guarded startup and injected verification failure passed. Unguarded pre-BFE traffic leaked. | Establish native outage and broader startup coverage. |
| AG-R04 P0 | Offline captures passed for the recorded firewall and VPN versions and configurations. | Qualify supported provider combinations and effective decision changes. |
| AG-R05 P0 | Pinned, service-launched children passed verified-deny shutdown and churn checks. | Verify production-target identity, replacement, and real enrolled PID reuse paths. |
| AG-R06 P0 | The lab IPC matrix rejected attempts to mutate policy from a restricted token, and the harness rejected a wrong pipe server. The MSI desktop read the installed service in the installer lab. The resumed packaged standard-user checker exited with `-1073741502` before producing a verdict. The runner verified removal of the temporary account and the trial installation and fixtures. [VM follow-up](../../artifacts/phase13/AppGuard-Lifecycle-dfdf114dd063478caad6acdfccad826c/results.txt) | Complete the standard-user and wrong-server matrix on the packaged SCM-based status path and qualify production administrative IPC. |
| AG-R07 P1 | The checkpoint survived simulated write failure and power loss. The MSI preserved it through upgrade, rollback, and restart. Version 0.13.2 recovered from invalid checkpoint data. | Verify policy, WFP and visible status together in the full production recovery matrix. |
| AG-R08 P1 | Fixed-path and declared shared-runtime identity checks behaved as recorded. | Qualify relocation, brokers, packaged apps, and shared network-owning processes or explicitly exclude them from production scope. |
| AG-R09 P1 | The disposable VM verified each of the four owned fixture keys was absent after removal. Both foreign firewall filters matched the prior snapshot. | Prove the same per-key ownership and cleanup through production installer and runtime recovery. |
| AG-R10 P1 | Generation invalidation rejected stale observations on the tested route, address and live power transitions. | Complete broader route, adapter, VPN and network evidence coverage on the production path. |
| AG-R11 P1 | Lab and installer checks verified protected assets and compared service and file ACLs. Version 0.13.2 recovered from the two tested invalid checkpoint cases. | Verify broader unprivileged behavior and qualify the signed production update chain. |

Supporting evidence for the earlier fixture paths is in [Phases 3–10](../../TEST_RESULTS.md) and the [technical risk register](RISK_REGISTER.md). The production sign-off and additional VM fault replays are pending. The audit ran the current unit suite, rechecked existing packet and lifecycle evidence, inspected the package and traced the installed status path.

## Independent sign-off

1. Assign a Windows security reviewer who did not implement the changes or produce the original verification. Give them an authorized disposable Windows VM and the isolated peer for traffic checks.
2. Give the reviewer an immutable source revision that includes all audited changes, the exact MSI and its SHA-256, the guest Windows build and runtime versions, this audit, the risk register, and the linked raw logs and captures. The installer lifecycle replay uses the archived baseline and rollback-test packages listed in the installation guide.
3. Have the reviewer independently run `./scripts/build.ps1 -NoRestore` after restore and run `./scripts/test-preview-installer.ps1 -InteractiveStatusAudit` from elevated PowerShell 7 on the Hyper-V host. This includes the audit checks and runs the packaged desktop checker in a temporary standard user's interactive VM session. Ask the reviewer to verify the corresponding peer-backed fault and performance evidence, replay critical cases where the source or artifact changed, and record a disposition for every P0 and P1. Each disposition should cite the supporting artifact and state the supported workload and Windows configuration.
4. Record the reviewer name, date, source revision, tested MSI hash, evidence links, open risk IDs, and an explicit approve or block decision in the release review. Production closure requires supported evidence for the remaining critical gates and a qualified signed production package. A reviewer can certify the lab-preview evidence while the production decision remains blocked.

## Installer

The verified file is [AppGuard Lab Preview 0.13.2 x64](../../artifacts/phase13/0.13.2/AppGuard-Lab-Preview-0.13.2-x64.msi). Its SHA-256 is `CBB9E91D8B982BA0F67B22363C97DDBD5AC1D58810D1E02DCEEE5211E6D7D7CC`. Use the [lab installation instructions](../../INSTALLATION.md) on an isolated Windows 11 x64 VM with the .NET 10 x64 Desktop Runtime.
