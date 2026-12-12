# Test strategy

## Where to run tests

Run .NET restore, build, and xUnit tests in ordinary CI. Use an isolated Windows VM with a checkpoint, administrator access for installation and WFP setup, a standard test user, and paired dual-stack endpoints for enforcement tests. Use a synthetic executable for enrollment and a separate unenrolled executable as the traffic control. Give them the same base filename in different protected directories for identity checks. Exchange test-generated sequence numbers and timestamps with controlled peers. Keep third-party services, credentials, and private traffic out of the lab.

## Evidence and acceptance by phase

| Phase | Evidence required |
| --- | --- |
| 0 · Research | Review architecture and threat assumptions, document alternatives, and assign evidence criteria to open technical risks. |
| 1 · Foundation | Clean checkout restores, builds in Release, and passes foundation tests on supported Windows CI. |
| 2 · Policy | Cover each state and authorized transition. Assert restriction for invalid or expired evidence, conflicts, clock skew, VPN-only observations, or absent administrative authorization. Check the exact freshness boundary and deterministic decisions from equivalent inputs. |
| 3 · WFP | Verify committed app-ID filters at both ALE authorization directions for IPv4 and IPv6. Confirm new and established flows on the wire and preserve unenrolled traffic. Verify atomic updates, object ownership, and filter reconciliation. |
| 4 · Service | Exercise normal stop, process crash, initialization failure, logout, restart, and reboot. Record SCM behavior, effective WFP policy, and packets independently of desktop state. |
| 5 · Monitoring | Switch adapters and routes, disconnect and reconnect Wi-Fi, Ethernet, and VPN, simulate restricted DNS or a captive portal locally, and suspend/resume. Verify stale completions cannot authorize and measure notification delay and CPU. |
| 6 · Identity | Test enrolled and same-name unenrolled binaries, inaccessible processes, installer and package variants, executable relocation and update, shared hosts, and rapid PID turnover. Log coverage separately from discovery. |
| 7 · Shutdown | Verify the filter transaction before a shutdown request, honor configured grace, check exit on the same verified process, and reconcile subsequent launches. Assert unrelated processes remain alive after repeated relaunches. |
| 8 · IPC | Exercise permitted reads and denied changes with standard and elevated test accounts. Verify correct server identity, remote rejection, request size and framing, malformed and unknown versions, idle deadlines, and concurrency bounds. |
| 9 · Desktop | Check displayed coverage against live service states for healthy, unavailable, and unknown enforcement. Verify desktop exit leaves service protections intact. Test keyboard navigation, scaling, high contrast, screen reader labels, and tray controls. |
| 10 · Hardening | Validate ACLs and ownership, interrupted policy writes, unexpected configuration, process races, IPC resource limits, and effective filter conflicts. Resolve P0 and P1 findings before readiness. |
| 11 · Fault tests | Pass the fixed-path, service-managed outbound IPv4 TCP lab-preview gate below. Production qualification requires the full Windows, transport, IP family, policy, and lifecycle matrix. Any unresolved critical case blocks production release. |
| 12 · Performance | Capture idle and active CPU, memory, handles, threads, disk writes, network bytes, and policy and process latency. Use a fixed workload and report sample durations, percentiles, and OS and build provenance. |
| 13 · Installer | Exercise fresh install, upgrade, repair, rollback, service recovery, and uninstall in VM snapshots. Compare service configuration, policy files, ACLs, and owned and foreign WFP objects. Verify signature when a release certificate is used. |
| 14 · Production review | Independent audit links every release claim to evidence. All P0 and P1 findings are resolved and critical gates have recorded passes. |

## Phase 11 lab-preview gate

Run `./scripts/test-disposable-bfe-lab.ps1 -Phase11Preview` from elevated PowerShell 7 on the isolated disposable target and peer. Run three consecutive pairs with fresh stages and separate peer receipt logs for each trial. Record target Windows build and patch, service and fixture digests, the trial verdicts, and cleanup.

| Trial | Evidence required in each round |
| --- | --- |
| Running baseline | The four owned filters match the committed restriction. The enrolled send receives explicit socket denial. The control receives echoes 1 through 3 and the independent peer records exactly three payloads in that interval. |
| Normal guest reboot | The peer is listening before the restart. The fresh automatic service loads the committed checkpoint and attempts a managed launch while its first verification is held. The gate refuses it. After BFE reports Running and fresh readback permits each launch, all eight enrolled send attempts receive explicit denial. The post-boot control receives echoes 1 through 3 and the peer records exactly those three payloads across the measured reboot window. |
| Injected WFP verification failure | With BFE available, inject RPC failure at the launch gate. The new launch is refused. An already-running enrolled fixture receives explicit denial. Removing the injection allows a launch only after a fresh readback of the same four filters. The new child receives explicit denial. The peer records exactly nine payloads from the three known control checks across the trial. |
| Cleanup | Owned filter absence and temporary installed-service removal are verified. The wrapper verifies the peer's original switch attachment. |

The preview covers the tested Windows build and fixed-path IPv4 TCP fixture. Same-boot native BFE outage, already-running app egress through a native outage, and broader production coverage remain in the production risk register.

## Phase 13 lab-preview installer gate

The disposable-VM trial verifies MSI transactions for the unsigned x64 read-only service and desktop preview. Run the baseline, upgrade and rollback-test packages on a checkpointed guest with the official .NET 10 Desktop Runtime. Use a fresh stage and preserve Windows Installer and desktop logs.

The trial must verify fresh installation, repair of a missing payload file, an upgrade with one remaining product registration, deferred failure during fresh install and during upgrade, installed service restart, and uninstall. Compare installed file hashes, SCM registration and identity, checkpoint bytes and ACLs, and independent AppGuard and Windows Firewall WFP objects. Confirm the installed desktop reads the expected authenticated policy after each completed maintenance operation. The MSI removes its own binaries and registration during uninstall. The test separately verifies preservation and ownership-checked cleanup of the WFP and policy fixtures.

## Network capture protocol

1. Start the remote capture before the earliest transition under test. Where useful use Windows Packet Monitor on the guest to correlate stack traversal and rule drops. Record component choice, capture interval, capture drops, and clock offsets. [Packet Monitor reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon)
2. Confirm each test stream on the paired peer before changing policy. Include newly connected and established TCP, UDP, multiplexed HTTP/2 streams, WebSocket messages, and QUIC streams. Repeat in IPv4 and IPv6 and exercise flows initiated in both directions. Use peer captures in both directions to distinguish locally emitted packets from retransmissions generated remotely.
3. Record the policy trigger and service observation, the WFP transaction completion, and the first confirmed blocked attempt. Measure trigger-to-commit delay and count prohibited packets after the verified commit. Use sequence numbers and bounded synchronization uncertainty to identify packets already in flight. Treat traffic after commit, an incomplete capture, or an unresolved timing ambiguity as release-blocking for that test case.
4. Repeat with a rejected or interrupted transaction, service crash, shutdown, boot, sleep/resume, interface changes, and representative third-party security controls left active. Include positive control traffic and verify unrelated WFP state before and after each run.
5. Store captures and sanitized event artifacts by build commit, Windows build, test case, and policy revision. Record passed, failed, or unexecuted with the reason. WFP reauthorization can occur on the next packet after a policy change and its fields can differ from initial classification. Peer observation remains the acceptance criterion. [ALE reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)

Use a 10-minute idle run and a 10-minute event workload after warmup for initial performance comparison. Report mean service CPU against the host CPU capacity, memory metric and peak, and p50, p95, and maximum delays. Compare against initial targets of 0.5% average idle CPU, 80 MB service memory, and 150 MB desktop memory. Repeat on a documented machine profile and watch trends during a separate extended run.
