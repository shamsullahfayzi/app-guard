# Build plan

| Phase | Dependency | Exit evidence |
| --- | --- | --- |
| 0 Research | None | Architecture, requirements, ADR, STRIDE, risks and tests documented |
| 1 Foundation | 0, .NET 10 SDK, NuGet | Windows solution builds and foundational tests pass |
| 2 Policy | 1 | Deterministic tests cover state, timestamp, conflict and generation boundaries |
| 3 Enforcement | 2, isolated elevated Windows VM and peer | Transaction tests and packet evidence for denied traffic and existing IPv4/IPv6 flows |
| 4 Service | 3 | Denies survive client exit, worker crash, reboot, logoff and failed updates |
| 5 Network evidence | 4 | Route, address and power transitions invalidate prior evidence with bounded work |
| 6 Process identity | 5 | Fixtures distinguish verified binaries and reject mutable and ambiguous identities |
| 7 Watchdog | 6 | Verified deny precedes shutdown, PID churn harms no unrelated process |
| 8 IPC | 7 | Local security matrix validates limits, permissions and administrative actions |
| 9 Desktop | 8 | Visible status is backed by IPC and accessible under both Windows themes |
| 10 Hardening | 9 | Resolve critical identity, tampering, availability and boundary issues |
| 11 Fault testing | 10 | Publish three consecutive peer-backed managed reboot and injected verification-failure passes for the fixed-path IPv4 TCP lab preview. Apply the full lifecycle matrix to production qualification. |
| 12 Performance | 11 | Record idle CPU below 0.5% and compare memory to 80 MB service and 150 MB UI targets |
| 13 Distribution | 12, MSI toolchain, test VM | Verify lab-preview install, repair, upgrade, rollback, service recovery and ownership-scoped uninstall. Qualify signed production distribution separately. |
| 14 Audit | 13 | Independent review and evidence of P0 and P1 resolution |

Use the SDK and NuGet to build. Use Windows pktmon and an isolated peer to validate transport behavior. Use WiX for the MSI and Windows service registration once ownership-safe rollback and uninstall are available. Signing requires an authorized signing identity and timestamp service. Commit each completed phase where Git writes are available.
