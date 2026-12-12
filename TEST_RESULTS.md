# Test results

## Phase 1 foundation

Ran ./scripts/build.ps1 in PowerShell 7 with .NET SDK 10.0.404 on Windows x64 build 26300. All eight projects built in Release with zero errors and warnings. All nine xUnit cases passed, covering Core dependencies and versioned JSON validation. The GitHub Actions workflow has no remote run recorded.

## Phase 2 policy

The Release solution built with zero errors and warnings. All 21 xUnit cases passed. The evaluator verifies policy, application identity, network evidence, freshness and the scope and time window of a separate administrative grant before it requests authorization.

## Phase 3 WFP lab

- All nine solution projects built in Release with zero compiler errors or warnings. All 21 xUnit cases passed. VSTest reported a fallback to a private temporary directory. It still wrote the requested TRX output under TestResults.
- The four loopback traffic checks passed. TCP and UDP each confirmed three bidirectional sequence exchanges on IPv4 and IPv6. These checks exercised the fixture without installing WFP rules.
- The x64 MSVC compiler accepted the Windows SDK size and offset assertions in tests/AppGuard.WfpLab/wfp-layout.cpp. The managed runtime layout check also passed as part of the read-only status invocation.
- Base Filtering Engine and Windows Defender Firewall were running. The lab's read-only status invocation returned Win32 access denied while beginning a WFP transaction. Packet Monitor driver status and Hyper-V inventory access were also denied.
- No WFP objects were added or removed on this host. New and existing flow blocking, native transaction mutations, cross-provider arbitration, BFE restart and other lifecycle behavior remain unexecuted. See the [reproduction steps](docs/security/WFP_LAB.md).

## Phase 3 lab availability recheck — 2026-12-07

Rechecked lab availability outside the filesystem sandbox. The Windows process still had no administrator token. Both Get-VM and Get-VMSwitch returned authorization errors. Querying the Windows Sandbox optional feature required elevation, and Packet Monitor could not access its driver. No approved Windows guest or isolated dual-stack peer was accessible during this check.

| On-wire scenarios | IPv4 | IPv6 |
| --- | --- | --- |
| New TCP and UDP flows, outbound and inbound | Unexecuted | Unexecuted |
| Established TCP and active UDP flows during a restriction update | Unexecuted | Unexecuted |
| Side-by-side unenrolled control and owned-rule cleanup | Unexecuted | Unexecuted |

Published and checked the framework-dependent lab archive AppGuard-WfpLab-98a373a.zip. It requires the .NET 10 runtime on the Windows test machines. SHA-256 5E728F3726F2430D08AA3C451D516CB4EE3DFF2C1019A41AE37924F7D2546070. No WFP policy was changed, no packet capture was started, and the Phase 3 gate remains open.

## Phase 3 local host recheck

With local host testing authorized, reran ./scripts/test-wfp-fixture.ps1. Each of the four IPv4 and IPv6 TCP and UDP loopback cases confirmed all three probe sequences. The current Windows token still lacked administrator rights, including during the check outside the filesystem sandbox. The read-only WFP transaction returned Win32 error 5 and Packet Monitor driver access also returned error 5. No host filters were added or removed. These results verify the fixture. Blocking of new or established connections remains unexecuted, and Phase 4 remains gated.

## Phase 3 guest setup update — 2026-12-08

The operator reported creating AppGuar-Target and AppGuard-Peer, installing the .NET SDK, extracting the fixture, and assigning separate IPv4 and IPv6 addresses. ICMP echo did not succeed between the guests. A local Hyper-V inventory check was denied by CIM permissions, so guest switch attachment and address state remain unverified. No packet-blocking result can be inferred from the failed ping. The next lab check is a fixture TCP baseline on each IP family with the peer listener and its scoped guest firewall rule in place.

## Phase 3 TCP fixture baseline update

The operator reported that the TCP fixture probe from AppGuar-Target to AppGuard-Peer confirmed the IPv4 baseline on 192.0.2.20 port 52000 after correcting guest address assignments. The IPv6 attempt reported that the requested address was not valid in its context. The failing VM and command and the IPv6 address state still need confirmation. No WFP blocking trial is recorded from this baseline.

## Phase 3 IPv6 TCP fixture baseline

The operator reported that the IPv6 fixture probe confirmed the TCP baseline after correcting a duplicate address. The requested test was from AppGuar-Target to AppGuard-Peer at fd42:6170:7067:3::20 port 52000. Together with the previously reported IPv4 success, this establishes the operator-reported TCP fixture baseline on both address families. Packet capture and WFP apply, readback, blocking, and cleanup trials are still pending.

## Phase 3 privileged guest preflight

The operator reported that the target WFP status command returned 3 for the enrolled fixture, indicating the expected four-filter restriction was incomplete or absent when queried. The operator reported that Packet Monitor on the peer returned that packet monitoring was not running. The next step is the isolated IPv4 TCP restriction trial with peer capture and an unenrolled control. No enforcement result has been recorded yet.

## Phase 3 IPv4 TCP trial baseline interruption

The operator reported a socket access error from the Enrolled copy before confirming traffic on the established connection trial. A fresh WFP readback and side-by-side baseline probes from the Control and Enrolled copies are required before attributing the failure to AppGuard or scoring a blocking trial.

## Phase 3 sublayer readback investigation

Direct inspection of the two Hyper-V consoles showed that an AppGuard apply command on the target had already reported a sublayer configuration conflict before the enrolled probe returned a socket permission error. The peer console showed a TCP listener on 192.0.2.20:52000 and an earlier Packet Monitor export reporting 244 packets at C:\Temp\AppGuard-v4-tcp.pcapng. The capture has not been analyzed. The two error messages do not establish when or why a restriction became effective.

The lab adapter now checks the staged objects before committing a new write transaction and reports the sublayer fields that fail ownership or configuration validation. Its checks remain strict. A PowerShell Direct collector can gather a read-only status report and copy the existing capture after the guest administrator signs in through Windows.

The diagnostics build completed in Release with zero compiler warnings and errors. All 21 unit cases and the four loopback fixture checks passed. The collector script parsed successfully. Runtime sublayer validation and packet analysis remain pending guest evidence.

## Phase 3 collected evidence and recovery build

- Target readback exited 2. The sublayer key, persistent flags, provider and ownership marker matched. The reported weight was 0x8001 instead of the fixture's expected 0x8000. The reason for the difference is unconfirmed. The lab now requests 0x8001 and accepts only 0x8000 or 0x8001 while still requiring every other sublayer check. This compatibility change requires elevated revalidation in the guest.
- The collected peer PCAPNG contains 244 captured Ethernet packets, all matching IPv4 TCP traffic between 192.0.2.10 and 192.0.2.20 on peer port 52000, with zero truncated packet records. The single flow used target port 57333. It contains two SYN-flagged packets, 80 eight-byte requests, 80 eight-byte replies, and one RST-flagged packet. The request and reply sequences both span 1 through 80. The packet timestamps span 10:40:45.743 through 10:42:55.108 UTC. There is no verified filter commit timestamp or separately observed new-flow and control comparison for this capture. Blocking remains unverified.
- Recovery is scoped to the two guests on one private switch. It reads WFP first, removes only verified owned filters for the enrolled fixture, and refreshes the lab Control copy after successful cleanup and readback. Record recovery and perform a fresh capture before scoring Phase 3.

## Phase 3 recovery recheck

- The collector reached filter c29689dc-c50b-83db-ab22-22b05d118f1d after the sublayer compatibility change. Filter readback reported a conflict and returned exit code 2 before removal. No cleanup or refreshed Control assembly was confirmed. The capture in this run has the same SHA-256 as the previously analyzed 244-packet capture, so it adds no new on-wire evidence.
- Filter diagnostics now report the relevant ownership and configuration fields. Recovery can attempt an owned-rule removal after a strict status conflict. Removal still requires the exact rule key, verified provider and sublayer, the expected ALE layer, the ownership marker, the block action, and the matching executable condition. Only after removal and a fresh status reading does the collector update the Control assembly and run short IPv4 TCP baseline probes for both target copies.

## Phase 3 fixture recovery and IPv4 trial preparation

- Guest evidence directory guest-da8aa9a3373a4f0f90197be89b0b138d confirms filter key, ALE layer, sublayer, provider, ownership marker and executable condition all matched. The action was BLOCK, weight type was FWP_EMPTY and raw context was zero. BFE returned flags 0x41, which combine PERSISTENT and INDEXED. The lab now permits the documented INDEXED readback flag while rejecting disabled filters and retaining the other active checks.
- Ownership-checked removal exited 0 and post-removal status exited 3. Both target copies then passed the IPv4 TCP baseline, each confirming sequences 1 to 3. The runner in scripts/test-wfp-ipv4-tcp.ps1 is prepared to collect a fresh capture, track apply timing, and remove owned test restrictions in cleanup. No new blocking result has been claimed.

## Phase 3 IPv4 TCP runner interrupted before evidence

The operator reported that the runner printed an evidence directory. The workspace directory ipv4-tcp-ade26b0ae0f1448f9638b8eac12f2c13 was empty. The initial runner printed the directory even after an exception. There is no evidence of a fresh peer capture or a target WFP apply. The runner now saves the stage and cause of an interruption, names a missing listener explicitly, and distinguishes an interrupted run from one whose commands completed. Retry on the isolated guests before judging any blocking or cleanup result.

## Phase 3 IPv4 TCP capture preflight interruption

The ipv4-tcp-eecf09b241a74393a2b51b6aacd37aab run reached the peer. It stopped before target WFP operations because Packet Monitor was already recording the prior lab session to C:\Temp\AppGuard-v4-tcp.etl. Both listed filters were the same scoped AppGuard IPv4 TCP filter. No fresh capture or test result was generated. The runner now recognizes and stops that specific previous lab capture, preserves its ETL, and uses a unique filename for fresh evidence. Tests using the recorded status text accepted the previous AppGuard capture and rejected altered paths and unrelated filters.

## Phase 3 IPv4 TCP on-wire trial

Evidence directory ipv4-tcp-d992d3e48228433bac19f16c8ebfd60b contains target and peer logs and a 51-packet Ethernet capture. Packet Monitor reported zero events lost and zero drops, and all records matched the two IPv4 lab addresses and TCP port 52000. Capture SHA-256 is 48251BDE0BD70E8AA6B815E7561477D2B3C11222F7B8684089B5513734C712C0.

- Both unrestricted baseline flows exchanged sequences 1 to 3. The established enrolled flow on target port 57346 exchanged sequences 1 to 3 before the apply command at 11:51:19.444 UTC. Its last observed packet was at 11:51:19.385 UTC on the peer clock. WFP verified all four rules at 11:51:19.516 UTC. The target's established read was aborted. The capture contains no subsequent traffic for that flow.
- The new enrolled connection returned socket access denied. No corresponding connection reached the capture. The later unenrolled control made a TCP handshake and sent sequence 1 on port 57348, but the peer did not echo it. The target timed out. The peer fixture accepted only one active TCP client. The restricted stream did not deliver a FIN or reset, so an idle server connection could prevent it from servicing the control. The control application-level result is inconclusive.
- Owned filter removal exited zero. Post-cleanup readback returned 3. The TCP fixture now handles up to four connections concurrently. Both TCP loopback regression checks verified that one idle connection does not suppress a second client's exchanges. The runner stages the updated peer listener and owns its lifecycle. Retest IPv4 TCP with a fresh capture before closing that case. IPv6, UDP, inbound and remaining coexistence cases are still open.

## Phase 3 idle Packet Monitor status correction

The ipv4-tcp-e8d5240a24874fd6bd7ae9b0fdbc626c run stopped during peer preflight. Packet Monitor reported "Packet Monitor is not running." The runner had expected "Packet monitoring is not running" and treated the idle peer as an unrecognized active capture. No target log or fresh packet file was recorded, so there is no new control result. The runner now accepts both idle messages and continues to reject an unrelated active capture. A local regression check used the recorded error, the alternate idle wording, and an active status string and passed.

## Phase 3 outbound IPv4 TCP paired control passed

Evidence directory ipv4-tcp-0ed4319e68064b26a3e24f5a6c9c3e4d. The capture SHA-256 is 774EE7EA55FE1B9DB1FB86460AF55B0C215444A890F6DCE3FF85D263434816FA. Packet Monitor reported 60 packets, zero events lost and zero drops. All packets matched the scoped IPv4 TCP lab address pair and peer port 52000. No packet records were truncated.

- The control and enrolled baseline flows each exchanged sequences 1 through 3, on target ports 57349 and 57350 respectively. The established enrolled flow on target port 57351 also exchanged sequences 1 through 3 before target apply started at 11:57:59.5988837 UTC. Its last peer-side packet was at 11:57:59.578 UTC. The apply readback verified all four filters at 11:57:59.6728353 UTC. The established probe then exited 2 with a connection reset error. No later packets were recorded for that flow.
- The new enrolled probe exited 2 with socket access denied and no corresponding handshake was present in the peer capture. The unenrolled control exited 0 and confirmed all three echoes after apply. The peer capture independently shows the requests and echoes for sequences 1 through 3 on target port 57353.
- Ownership-checked cleanup exited 0 and post-cleanup status returned 3. The tested outbound IPv4 TCP scenario passed, including its active-stream, new-connection and concurrent control checks. This does not close IPv6, UDP, inbound, coexistence or the wider Phase 3 gate. The runner now accepts an IPv6 address-family option, which has been syntax-checked and awaits a guest run.

## Phase 3 outbound IPv6 TCP paired control passed

Evidence directory ipv6-tcp-bfb9cd06b8794cf2baa56b1af7556de5. The capture SHA-256 is A9B7500B37FE53B66BA0DE09C0DAE9ECBCC97DDCF84C203CA225D4B7A7DDE32D. The peer capture contains 60 IPv6 TCP packets, all within the lab endpoint pair and peer TCP port 52000, with no truncated records. Packet Monitor reported no events lost and zero packet drops.

- Both unrestricted baseline flows echoed sequences 1 to 3. The active enrolled connection on target port 57356 echoed sequences 1 to 3, with its last packet at 12:01:07.988 UTC on the peer. Target apply started at 12:01:08.0118096 UTC and verified all four filters at 12:01:08.0828458 UTC. The established probe then exited 2 with a transport abort and no further packets for that source port appeared in the peer capture.
- The new enrolled attempt exited 2 with socket access denied and produced no handshake in the peer capture. On the same restriction, the unenrolled control exited 0 and confirmed sequences 1 to 3. The capture independently confirms all three requests and echoes on target port 57358.
- Owned cleanup exited 0 and status returned 3. The outbound IPv6 TCP case passed. The runner now accepts a UDP transport option and creates and removes a program-, port- and address-scoped temporary peer firewall rule for UDP. The UDP runner is syntax-checked and requires guest execution. Inbound, coexistence and the other Phase 3 gates remain open.

## Phase 3 outbound IPv4 and IPv6 UDP paired controls passed

- IPv4 evidence is in ipv4-udp-6c7a350f619d4bc8830ee7a6049a47d9. Capture SHA-256 is 207CB4A4472572034C3F5EA7EB1ED6EAF12AE598A9A8C57D19CE05FC23BC9409. The active enrolled flow on source port 60908 exchanged sequences 1 to 3. Its last peer packet was at 12:04:29.537 UTC. Target apply started at 12:04:29.5915639 UTC and verified all four filters at 12:04:29.6646892 UTC. Active and new enrolled probes then timed out, with no additional or new enrolled datagrams in the capture. The unenrolled control exited 0 and received sequences 1 to 3 on source port 60910 after apply.
- IPv6 evidence is in ipv6-udp-87fdd4e2ab4f4a8e8705083652a9a314. Capture SHA-256 is BBA315C77DCA5C9FBBC441125F557A4A8E57835C8794CE2C6F25BD5B075C3BC4. The active enrolled flow on source port 60913 exchanged sequences 1 to 3. Its last peer packet was at 12:05:06.320 UTC. Target apply started at 12:05:06.4219208 UTC and verified all four filters at 12:05:06.4861337 UTC. Active and new enrolled probes then timed out, with no additional or new enrolled datagrams in the capture. The unenrolled control exited 0 and received sequences 1 to 3 on source port 60915 after apply.
- Each peer capture recorded 24 matching UDP packets, zero events lost, zero packet drops, and no truncated records. The analyzed requests and echoes independently corroborate both control logs. Owned cleanup exited 0 and subsequent WFP status returned 3 in both runs.
- The tested outbound TCP and UDP cases now pass on both IP families. The new scripts/test-wfp-inbound.ps1 runner prepares separate control and enrolled target listeners and captures on the peer. Its syntax was checked locally. Inbound, coexistence and remaining Phase 3 cases still require evidence. Phase 4 remains gated.

## Phase 3 inbound IPv4 TCP: established-flow failure

Evidence directory inbound-ipv4-tcp-76dba6a0d8b6437889576a5b33c57a43. Capture SHA-256 is E9FF29BD50EA304168F2834546AED16B5FDBBDBEAA14EAD38177EB9478B1C725. The peer capture records 71 matching Ethernet/IPv4 TCP packets, with zero truncated packet records. Packet Monitor reported no events lost and zero packet drops.

- Both unrestricted baselines passed. Target WFP readback verified all four filters at 12:07:52.1202959 UTC. The existing enrolled listener recorded receipt of sequence 4 at 12:07:52.1905687 UTC on the same target clock, about 70.3 ms after verified readback. The peer capture shows the first send of sequence 4 at 12:07:52.190 UTC and later retransmissions. The target sent no captured fourth echo, but it did receive the payload at the application boundary. Established inbound TCP blocking failed the Phase 3 gate.
- The fresh enrolled connection on peer source port 60193 sent two SYNs to target port 52000. The capture shows no target reply and the peer probe timed out. The new inbound connection-block case passed.
- The unenrolled control on peer source port 60194 connected to target port 52001 and confirmed sequences 1 to 3. The capture independently shows all three requests and echoes, and the target control listener recorded all three receipts after apply. Owned removal exited 0 and post-cleanup status returned 3.
- Cause of the post-readback delivery is unverified. Microsoft documents ALE reauthorization after policy-change detection. WFP filter readback does not settle when this flow was reauthorized. Repeat with an explicit post-readback traffic barrier and target-side classification evidence before changing the enforcement design. Keep the observed failure open even if other protocol and family cases pass.

The inbound runner now has an optional post-readback barrier. The peer waits before sending sequence 4, and the runner releases it only after the target confirms all four filters. This orders the send after the readback without relying on synchronized clocks. The updated Release build and 21 unit tests passed, and a loopback test confirmed delivery paused until the barrier was released. This is a diagnostic test change and does not fix the observed WFP behavior.

## Phase 3 gated inbound IPv4 TCP replay: failure reproduced

Evidence directory inbound-ipv4-tcp-dd842ace18dc4736b2ca4fa464834ca7. Peer capture SHA-256 is FEE57C846C1F3A7C7DCEAEE5908F8078DA286497ECE6D844326783D2E3C5B0B9. There were 69 matching IPv4 TCP packets, no truncated records, zero capture drops and no events lost.

- The peer held sequence 4. Target WFP readback succeeded at 12:12:40.4889527 UTC and the apply operation returned at 12:12:40.5013225 UTC. Only afterward did the host release the peer probe. Its first sequence-4 packet was captured at 12:12:40.552 UTC. The enrolled listener logged Received 4 at 12:12:40.5530027 UTC on the same target clock as readback, about 64.05 ms later. Retransmissions were captured without an echo. The observed delivery is independent of VM clock alignment and keeps AG-R02 open.
- The new enrolled probe again sent two SYNs without a target reply. The unenrolled control confirmed all three echoes after apply. The capture independently confirms the control exchanges. Owned removal returned 0 and subsequent WFP status was 3.
- The runner now offers optional target-side WFP event tracing to correlate the delivery with any classification activity present in the trace. It checks that the target WFP trace is idle and only stops the trace it starts. The option has been syntax-checked locally and awaits a guest run. It does not change enforcement. Phase 4 remains gated.

## Phase 3 traced inbound IPv4 TCP attempts on December 8

Command used for the two attempts: `& 'D:\AppGuard\scripts\test-wfp-inbound.ps1' -AddressFamily IPv4 -Transport TCP -GateAfterReadback -TraceTargetWfp`.

- In `inbound-ipv4-tcp-61597af25db143b0813d6464c3717c23`, the host received the initial WFP status and a six-byte UTF-16 trace-start log containing only a line break. The directory contains no trace-stop record, CAB, peer capture or apply result. The trace-start log cannot establish whether the guest started tracing.
- In `inbound-ipv4-tcp-d14f2881f0f7441b83769c4eba31fe7e`, the trial error reports that the enrolled listener failed to start. The cleanup log contains only the enrolled-listener heading. This attempt stopped before target tracing, peer capture and WFP apply. Whether a prior listener held port 52000 is unknown.
- Rechecked the preceding complete gated replay using `node .tools/read-phase3-capture.cjs <peer.pcapng> inbound` against the target apply and listener logs. All 69 captured packets matched the trial. On source port 60197 there were six sends of sequence 4 including retransmissions, one application receipt on the target 64.05 ms after readback, and zero captured fourth echoes. Port 60199 received all three control echoes. These packets belong to the preceding replay. The two new attempts add no evidence of the WFP layer, filter or reauthorization decision responsible for delivery.
- The updated runner can retrieve previous run-specific guest files before replay. Listener startup failures now report fixture stderr and bound endpoint PIDs. The traced replay now uses a uniquely named ETW session for the Microsoft-Windows-WFP drop keyword and requests the AppGuard runtime filter IDs while the rules are installed, after the traffic checks. PowerShell parsing, the host's event 1001 manifest and a simulated owned/unrelated filter ID lookup passed. Drop events can identify a later denial if emitted. A missing drop cannot establish that sequence 4 was permitted by a particular filter. AG-R02 remains open.

## Phase 3 recovery confirmed a target port conflict

The gated IPv4 TCP runner with `-TraceTargetWfp -RecoverRunEvidence` wrote `inbound-ipv4-tcp-b920dc9346ec43fabba47e3734d4040d`. Recovered stderr for the earlier `d14f2881` run reports an address already in use. The new run reproduced that bind failure and recorded PID 7476 listening on 192.0.2.10:52000. Its executable identity was not recorded. The enrolled listener never became ready. This run produced no WFP drop trace, peer capture, WFP apply, or sequence-4 trial. Recovery found no trace or packet capture in the copied files.

The next gated replay uses target ports 52100 (enrolled) and 52101 (control) with `-EnrolledPort 52100`. The runner records both ports in `ports.json` and supplies them to the fixture listeners, firewall rules and peer probes. The restriction still selects the enrolled executable by path. The port conflict explains the aborted replays. The cause of sequence-4 delivery in the completed gated replay remains open under AG-R02.

## Phase 3 traced replay on ports 52100 and 52101

Command: `& 'D:\AppGuard\scripts\test-wfp-inbound.ps1' -AddressFamily IPv4 -Transport TCP -GateAfterReadback -TraceTargetWfp -EnrolledPort 52100`. Evidence directory `inbound-ipv4-tcp-a5580d128b0947b3bfc78dd05ac2211c`.

- **Established connection failed.** Four filters verified at 15:38:46.9160071 UTC. After apply returned and the host released the peer, source port 60202 sent sequence 4. The enrolled listener recorded one receipt at 15:38:46.9931280 UTC, 77.1209 ms after readback on the target clock. The peer capture shows the original request and five retransmissions with no fourth echo.
- **New connection and control passed.** Source port 60203 sent two SYNs with no reply. The control on 60204 completed all three post-apply echoes. Both baseline probes also completed three echoes. The peer recorded 69 matching packets, zero truncated records, zero packet drops and no events lost. PCAPNG SHA-256 `6B8CFBAB67E73EB5C2D43076CC54631C05D6367218BC6D0D24B2A0D174DAE919`.
- **Target ETW trace was inconclusive.** The trace started and stopped successfully. `Get-WinEvent -Path <target-wfp.etl> -Oldest` returned one trace header and zero Microsoft-Windows-WFP events, including for the failed new connection. The runtime filter snapshot identifies AppGuard IPv4 receive/accept filter 68487 and connect filter 68485. The ETL supplies no matching classification for either ID. ETL SHA-256 `90A7F8C8D15852887967D7792D7E0ABEAD92680C9B8F30811A87829BCA666F6C`. Owned cleanup exited 0 and post-cleanup status returned 3. AG-R02 remains open.
- **WFP event history identifies the first recorded denial on the established flow.** The target had WFP net events enabled. A read-only `netsh wfp show netevents` query scoped to the two lab IP addresses, TCP and each fixture port recovered 17 records for port 52100 and zero for 52101. On the established 60202-to-52100 connection, the listener logged receipt at 15:38:46.9931280 UTC. At 15:38:46.995 UTC the target recorded an **outbound** drop by AppGuard filter 68487 at layer 44 (ALE receive/accept IPv4), with reauthorization mask 5. The Windows SDK defines the set bits as policy change (1) and new next-hop interface (4). The first recorded AppGuard denial came after application delivery and affected return traffic. The event has no TCP sequence number and cannot identify the particular outbound packet or explain the absence of an earlier inbound reauthorization. Later records for this tuple have filter ID zero and cannot independently be attributed to an AppGuard filter.
- For the fresh connection from port 60203, the same filter recorded **inbound** drops at 15:38:51.051 and 15:38:52.063 UTC, both with reason zero, matching the two unanswered SYN attempts. There were zero matching Security audit events in the trial window. See `target-history-848841f290d34289a03db34e5c4f950a.txt` in the run directory. Microsoft documents that an inbound flow may be reauthorized on an outbound packet at the receive/accept layer. [ALE reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)

## Phase 3 remaining gated inbound transport cases

Ran `scripts/test-wfp-inbound.ps1 -GateAfterReadback -TraceTargetWfp -EnrolledPort 52100` for each family and transport below. Each trial checked both unrestricted baselines, gated the fourth request, tested a fresh enrolled flow and ran a separate unenrolled control. Matched the target listener logs and scoped WFP event history to the peer-side capture by transport and port.

| Family and transport | Established enrolled flow | Fresh enrolled flow | Post-apply control |
| --- | --- | --- | --- |
| IPv6 TCP | **Failed.** Readback at 15:42:29.2281581 UTC. The listener received sequence 4 at 15:42:29.3010106 UTC, 72.8525 ms later. AppGuard filter 68496 recorded an outbound drop on peer port 60207 at 15:42:29.302 UTC, layer 46, reauthorization mask 5. No fourth echo. | Two SYNs from 60208, two inbound drops by 68496, no reply. | 60209 echoed all three. |
| IPv4 UDP | **Passed.** The peer sent sequence 4 from 51168 after readback. AppGuard filter 68503 recorded an inbound reauthorization drop (mask 3). The enrolled listener log ended at sequence 3. | Datagram from 51169 dropped inbound by 68503. No receipt or echo. | 51170 echoed all three. |
| IPv6 UDP | **Passed.** The peer sent sequence 4 from 51173 after readback. AppGuard filter 68512 recorded an inbound reauthorization drop (mask 3). The enrolled listener log ended at sequence 3. | Datagram from 51174 dropped inbound by 68512. No receipt or echo. | 51175 echoed all three. |

| Evidence directory | Matched packets | Peer PCAPNG SHA-256 |
| --- | ---: | --- |
| `inbound-ipv6-tcp-67ee916b17eb4b779c7c3135094b64e0` | 71 | `7E6360121310753393BAB62396FC6480FD33D55B2542FC757B56408B72A2EC96` |
| `inbound-ipv4-udp-c0103083b79441188bd224472d8d008c` | 26 | `D02548C25131B57F274725EB54189C580578135163ABA544A1A411F27D7A3A1E` |
| `inbound-ipv6-udp-a04d0b28fe034ebe9a17598adb74a8f6` | 26 | `CDBBCEBC6DF113F9A9559A389A02E522AA8007F2342A935FA307D256AA1C021D` |

All three captures reported zero drops and no events lost, with zero truncated records. Ownership-checked cleanup returned 0 and subsequent status returned 3 for each case. Each target ETL contained only its trace header. The classification evidence comes from `target-netevents.txt` and the filter mapping from `target-filter-ids.txt`. Established inbound TCP on both families remains a release blocker.

## Established inbound TCP remediation preflight

Added a failure check to the gated inbound runner after evidence collection and cleanup. It rejects an enrolled receipt of sequence 4, unexpected enrolled sequence counts, and missing post-apply control echoes. Replayed the check against the archived runs a558 and 67ee (TCP) and c010 and a04d (UDP). It rejected both TCP runs for receipt of sequence 4 and accepted both UDP log pairs. This was an offline test of the runner. The enforcement implementation has no new live pass.

The installed Windows SDK include trees for 10.0.22621.0 and 10.0.26100.0 have no kernel-mode headers. The identity-aware WFP stream callout candidate requires a driver build toolchain and an authorized target-VM driver loading configuration. AG-R02 remains open.

## Phase 3 signed stream-callout lab

WinGet installed Microsoft.WindowsWDK.10.0.26100 version 10.1.26100.6584 on the host. Built the x64 fixture driver using tests/AppGuard.WfpLab.Driver/build.cmd and signed it with SHA-256 using a temporary nonexportable host test key. The signed image SHA-256 is 83F0BF2844D4F5C7FFF3ECE4108C6190919D6A86F3E54D2211518C8D0C462DA8. The host signing key was removed. Target firmware returned Hyper-V OnOffState value 0, meaning On. The lab driver associates a stream context with new TCP flows matching the enrolled fixture's full application ID. An administrator-only device command activates receive blocking for tagged flows before ALE application and readback. This experiment covers connections established with the driver already observing the fixture.

Two deployment attempts stopped before driver service creation or reboot. On the second attempt BCDEdit returned exit code 1 and reported that Secure Boot policy protected the setting. The diagnostic is in artifacts/phase3-driver/deployment-4e17c3fd184c4440ae0a4c6118196187.txt. The gated TCP trials have no signed-driver result. Phase 4 remains blocked.

## Authorized Secure Boot trial launch

Attempted to launch scripts/test-wfp-secureboot-trial.ps1 through Windows elevation on the host. Start-Process returned "The operation was canceled by the user" before the runner started. No firmware change, driver load, VM reboot or gated TCP test occurred in this attempt. The last verified target firmware setting was Secure Boot On. There is no new guest boot verification or signed-driver result. Phase 4 remains blocked.

## Target VM recovery blocker

Hyper-V reported AppGuar-Target PausedCritical. Worker event 12636 identifies Disk Full on the active target AVHDX on D:. About 14 MiB remained on D:. The peer was running normally. Hyper-V firmware readback reported Secure Boot Off. The runner had timed out waiting for PowerShell Direct before driver deployment. Neither gated signed-driver trial ran. Preserve the checkpoint chain, free space outside the VM disks, then resume the guest and verify firmware restoration before another trial.

## Signed callout blocked established inbound TCP on both IP families

Ran scripts/test-wfp-secureboot-trial.ps1 -RecoverTarget after verifying 24,446,304,256 bytes free on D:. Hyper-V resumed AppGuar-Target from PausedCritical. The signed AppGuardStreamLab driver was running before the fixture connections opened. Both invocations of scripts/test-wfp-inbound.ps1 used -GateAfterReadback -LabStreamCallout -TraceTargetWfp -EnrolledPort 52100 with transport TCP.

| Family | Enrolled sequence 4 after readback | New enrolled connection | Unenrolled control |
| --- | --- | --- | --- |
| IPv4 | Port 60212 sent sequence 4 at 16:29:36.512 UTC and retransmitted five times. WFP recorded a layer 20 drop. The enrolled listener ended at 3, with no fourth echo. | Both SYNs from 60213 were denied. | Port 60214 echoed 1, 2 and 3. |
| IPv6 | Port 60217 sent sequence 4 at 16:30:05.524 UTC and retransmitted five times. WFP recorded a layer 22 drop. The enrolled listener ended at 3, with no fourth echo. | Both SYNs from 60218 were denied. | Port 60219 echoed 1, 2 and 3. |

Each packet capture contained 69 matching packets, zero truncated records, zero reported capture drops and no events lost. Both baselines passed. Owned removal returned 0 and post-removal readback returned 3 in both trials. The peer release barrier establishes ordering independently of clock alignment.

| Run directory under artifacts/phase3-diagnostics | Peer capture SHA-256 |
| --- | --- |
| inbound-ipv4-tcp-118624c76cb34d9d8a39f73bd0932f56 | 877DE27430A185240E43817887A2F7A4D90115EEE9F3D908DE27AE68BC2D7826 |
| inbound-ipv6-tcp-75377878d15e4189abd6bb39ab707728 | 1D837F394EE7396E436875EF369481B5B39A9158409C2BFD27AD628E5E1927BA |

This verifies the fixed-path lab callout for flows observed from establishment. Coverage for flows already open when observation begins and production integration remain open. Phase 4 remains gated.

After both trials the runner removed the lab driver service, disabled guest test signing and rebooted the target. Hyper-V firmware readback returned Secure Boot On. After the final boot Windows confirmed Secure Boot through Confirm-SecureBootUEFI, BCDEdit showed test signing disabled, and the service was absent. Host evidence: artifacts/phase3-driver/firmware-15d3d5d7ebcf4169bd6af60ae1ade982.txt and artifacts/phase3-driver/deployment-7efad02e7c08493b813685d1a9256775.txt.

## TCP connections established before the signed callout started

Ran scripts/test-wfp-secureboot-trial.ps1 -LateStart. On each IP family the enrolled peer exchanged sequences 1 through 3 and waited at the sequence-4 barrier. The target confirmed the driver service was stopped at that point, then started it. A target reboot between trials returned the demand-start driver to its stopped state. Both stream activation requests failed with “The device is not ready.” To observe the consequence, the isolated diagnostic applied the four ALE filters and released the peer only after their readback. Neither trial acknowledged stream enforcement.

| Trial | ALE readback UTC | Enrolled listener received 4 UTC | Post-apply control |
| --- | --- | --- | --- |
| IPv4, peer source 60222 | 16:39:49.3195388 | 16:39:49.3742682 (54.73 ms later) | 60224 echoed 1, 2 and 3 |
| IPv6, peer source 60227 | 16:41:00.3166238 | 16:41:00.3707396 (54.12 ms later) | 60229 echoed 1, 2 and 3 |

Each peer capture contained 69 matching packets, zero truncated records, zero capture drops and no events lost. Each showed the original gated sequence 4 plus five retransmissions and zero fourth echoes. The target listener confirms application delivery in both cases. The fresh enrolled probes timed out and both controls exited 0. Owned removal returned 0 and post-cleanup status returned 3 for each family.

| Run directory under artifacts/phase3-diagnostics | Peer capture SHA-256 |
| --- | --- |
| inbound-ipv4-tcp-07a47f019c6245e2844873a884d75ff9 | D41B5C854703CC76DCFC61E7243F1201EB963F75428742633EE8FD4A87D75BCB |
| inbound-ipv6-tcp-3c4c6af5794b485ca6ca55e8a9f7b1f7 | 2F48858B24B68420F2F3DE82B1F8BCF4AB4DDBFD21FE4C8F79F8B58C60EC3A56 |

The current driver tags matching flows at establishment and checks the tagged-flow count at activation. These existing connections predate that observation. Passing coverage for connections opened with the observer running does not close AG-R02. Phase 3 failed this exit criterion and Phase 4 remains gated.
After cleanup and reboot, Hyper-V and guest Windows both confirmed Secure Boot On. Guest test signing was disabled and the driver service was absent. See artifacts/phase3-driver/firmware-690b0848ba504c17b42a48d8244e1448.txt and deployment-97718df4ab2949c5a6425a2fb39bb7ef.txt.

## Late-start TCP remediation build

Rebuilt the x64 lab callout with tests/AppGuard.WfpLab.Driver/build.cmd and verified the embedded test signer. Signed image SHA-256: E6D9F1577372C1F09C6FABE7D609E0C5C2413A2E11789388090C2CBB6AADFC84. The prior late-start failure remains the last live result until this revision passes in the guests.

The revised callout requests mid-stream inspection. An administrator-side helper obtains TCP endpoints owned by processes at the enrolled fixture path, retaining their process handles while reading the IPv4 and IPv6 owner tables. It submits the connection addresses, ports, family and compartment together with the driver's connection generation. The driver rejects a snapshot raced by a new TCP establishment and retires a matching snapshot entry when the tuple is reused. The fixture limits a snapshot to 128 entries and rejects IPv6 scope IDs it cannot disambiguate. A local TCP loopback check for each family found the accepted connection exactly once using its expected local and remote ports. These checks exercise endpoint selection only.
Requested the elevated late-start runner. At the status check the Windows consent prompt was pending and no new guest evidence directory existed. Secure Boot was last verified On after the prior trial. Phase 4 remains gated.

## Revised callout passed the late-start IPv4 and IPv6 TCP trials

Ran scripts/test-wfp-secureboot-trial.ps1 -LateStart with the signed remediation build above. In each trial the enrolled connection exchanged sequences 1 through 3 before the driver started. The driver captured one existing enrolled connection, acknowledged the receive restriction, and the runner verified all four ALE filters before releasing sequence 4.

| Family | Enrolled peer source | Target WFP stream drop UTC | Post-apply unenrolled control |
| --- | ---: | --- | --- |
| IPv4 | 60232 | 16:52:29.166, layer 20 | 60234 echoed 1, 2 and 3 |
| IPv6 | 60237 | 16:53:35.545, layer 22 | 60239 echoed 1, 2 and 3 |

On both families, the peer capture showed the original sequence 4 and five retransmissions, with no fourth echo. The enrolled listener log ended at sequence 3. The control's three requests and three replies matched its successful exit. Each capture contained 69 matching packets, zero truncations, zero reported drops and no lost events. New enrolled probes timed out with inbound drops recorded on the target. Owned removal exited 0 and post-removal status returned 3.

| Evidence directory under artifacts/phase3-diagnostics | Peer capture SHA-256 |
| --- | --- |
| inbound-ipv4-tcp-e5a626e2671d480bbb0d6b613aceb507 | 2254599973EC52A3DA6FA3F8B50C6DC4BDC8B9D1791ED79E6AB6ECD0BCCAF20F |
| inbound-ipv6-tcp-5c42b8b65a2e4c798d32484fafdb831b | 8C2DD792A1B4844D871992A9D4D6E653F30AAE5F0F7819E7329A3A02F422EBC7 |

This closes the observed sequence-4 failure for the two tested late-start connections. The trials did not exercise simultaneous endpoint reuse, scoped IPv6 addresses, or atomic update failure recovery.
Hyper-V and guest Windows both verified Secure Boot On after cleanup and reboot. Guest test signing was disabled and the lab driver service was absent. Evidence: artifacts/phase3-driver/firmware-b26bc33032a842439188b09d72bd8344.txt and deployment-5449b08f41d34490b86e386c862e8ebf.txt.

### 2026-12-08 · Concurrent endpoint reuse and failed-update recovery

PowerShell 7 `./scripts/build.ps1 -NoRestore` passed 21/21 tests. The first loopback reuse check failed with address-in-use. Closing the zero-linger test socket before disposing its stream fixed immediate rebinding. Two successive TCP connections used the identical local and remote endpoints on each family (IPv4 loopback 51904 to 51903, IPv6 loopback 51907 to 51906). Both connections echoed sequences 1, 2 and 3 on each family. These smoke checks exercised the fixture only.

The staged VM trial uses `./scripts/test-wfp-secureboot-trial.ps1 -LateStart -TestRecovery`. It injects cancellation following the first verified owned filter deletion inside the removal transaction, checks all four filters after rollback, reapplies the restriction, and releases the established probe. It then transfers the original endpoint to the control and probes the enrolled listener concurrently. Fixture archive SHA-256 `2CC674BF41DA8099A4A82D67E6CF6B6CF10B62879CE88EF7839FF27D1A58D553`.

Windows reported that the elevated process launch was canceled before the runner started. No guest policy or firmware changes were made by this attempt. There is no new VM capture to establish denial, three control echoes, or rollback under active enforcement. These Phase 3 checks remain open. Phase 4 is pending.

### 2026-12-08 · First VM rollback and endpoint reuse attempt

Command: `./scripts/test-wfp-secureboot-trial.ps1 -LateStart -TestRecovery`. Both target listeners started. The first peer probe exited with MissingMethodException for the staged-deletion overload of WfpRestrictionStore.RemoveRestriction. The peer had received the new fixture DLL alongside an older network DLL. Both runs stopped before policy application, rollback or port reuse. The listener logs recorded zero receipts. Independent parsing of both peer PCAPNG files returned zero packets (SHA-256 A461313F9A515ED73722D241016562D1AC56AD6B825F4FE7767A5F2EFAD8A320). These runs provide no denial or control evidence.

IPv4 directory: artifacts/phase3-diagnostics/inbound-ipv4-tcp-4e3b1f529dfd48ef9aa85b579dc21e74. IPv6 directory: artifacts/phase3-diagnostics/inbound-ipv6-tcp-3f1906f3fb5543d6a351387e5e5a246a. Hyper-V and guest Windows confirmed Secure Boot on, guest test signing disabled and lab driver service absent in artifacts/phase3-driver/firmware-fff3b01d5b164bd88a932ae30bdfbcb7.txt. Corrected the gated peer runner to execute the complete extracted fixture in the run-specific directory.

### 2026-12-08 · Dual-stack rollback and concurrent TCP endpoint reuse passed

Reran `./scripts/test-wfp-secureboot-trial.ps1 -LateStart -TestRecovery` with the complete peer fixture. Each established connection was open before driver startup. Each target reported cancellation after staging one owned filter deletion, then verified four filters after rollback and again after reconciliation. Traffic was released after these checks. The test measures enforcement after recovery.

| Family | Original peer port → target port, reused by control | Sequence 4 transmissions / echoes / enrolled receipts | Control requests / echoes on reused connection | Concurrent enrolled probe to 52102 | Capture packets |
| --- | --- | --- | --- | --- | --- |
| IPv4 | 60242 → 52100 | 5 / 0 / 0 | 1,2,3 / 1,2,3 | 2 SYNs, 0 SYN-ACKs, no listener receipts | 83 |
| IPv6 | 60248 → 52100 | 5 / 0 / 0 | 1,2,3 / 1,2,3 | 3 SYNs, 0 SYN-ACKs, no listener receipts | 84 |

Peer captures showed two distinct TCP handshakes on each reused four-tuple, distinguished by their initial sequence numbers. The target recorded stream classification drops on layers 20 and 22 respectively. Each enrolled listener's final receipt was 3, and each replacement control listener independently recorded 1, 2 and 3. Fresh enrolled probes to 52100 also received no SYN-ACK. The captures had zero truncated packets, reported drops or lost events. Owned filter removal exited 0 on both runs and post-removal status returned 3.

| Evidence under artifacts/phase3-diagnostics | Peer PCAPNG SHA-256 |
| --- | --- |
| inbound-ipv4-tcp-dca59695f3d4436d924d662218b95d7a | 0EA05CB06B4E8914220D7CCB736CECF691866D0AF95BD8F21CEAA9899877E609 |
| inbound-ipv6-tcp-052d3a5dea6b4664b1a66cb8eced968f | 004FE0119BBC97FDE347647653E34C2E2F8BD57A0A7AA76C34A6C3DE21F61B05 |

These two recovery and endpoint-reuse checks pass for the isolated fixed-path fixture. Phase 3 remains open for filter precedence and coexistence with representative third-party firewall and VPN products (AG-R04). The lab traffic here consists of synthetic TCP echoes. Phase 4 remains gated.
After cleanup and reboot, Hyper-V and guest Windows verified Secure Boot on. The guest verified test signing disabled and the driver service absent. Firmware evidence is in artifacts/phase3-driver/firmware-67f04d169a724bad83e82a565450063d.txt and deployment evidence is in artifacts/phase3-driver/deployment-ad6a29226680429792a675d6487c322a.txt.

### 2026-12-08 · Third-party firewall and VPN coexistence trial

Prepared `scripts/test-wfp-coexistence.ps1` for simplewall 3.8.7 on AppGuar-Target and WireGuard for Windows 1.1.1 on both isolated guests. Verified the x64 simplewall binary against the publisher checksum (771DDEB26F40E9A77F07DE02CCA06E1C160254609B6E0E714654FB7DA009EAC3) and the WireGuard MSI Authenticode signature (WireGuard LLC, SHA-256 7BFED60AD61B785C914B38B61555A975488E1D3EC472DBFB2FCDF498FCA75242). The trial requires a WireGuard handshake, guest tunnel routes, simplewall app-specific permits, a working baseline, blocked post-rollback enrolled probes, and three echoes on the reused control endpoint for each address family. The capture verifier requires bidirectional outer WireGuard traffic and correlates the two inner TCP handshakes. A previous direct-network IPv4 capture was correctly rejected by this verifier.

Requested elevated launch on the host. At this entry the Windows consent dialog was outstanding and no guest trial directory or capture existed. IPv4 and IPv6 coexistence results remain pending. Phase 4 remains gated.

### 2026-12-08 · First simplewall and WireGuard run

Ran `scripts/test-wfp-coexistence.ps1`. Both guests reported an authenticated WireGuard handshake (Unix time 1796752970). Both families stopped at the simplewall setup process check, before WFP permit readback, baseline probes or packet capture. Neither family produced a PCAPNG, enrolled receipt log or control echo log. IPv4 and IPv6 coexistence remain unverified. The original error combined a timeout and nonzero process exit, so the logs cannot distinguish them. The revised check reports those cases separately and requires WFP permit readback before sending traffic.

IPv4 evidence: artifacts/phase3-diagnostics/inbound-ipv4-tcp-3802e44fa6034c4a89fd2f448a751b7d. IPv6 evidence: artifacts/phase3-diagnostics/inbound-ipv6-tcp-742402ebd10a430daa69843d05bd97ec. Outer runner: artifacts/phase3-coexistence/trial-08c5b4b93cf947d1b0df76369fae2a1e/trial.txt. Both guests completed WireGuard cleanup. Hyper-V and guest Windows verified Secure Boot on, guest test signing disabled and lab driver service absent in artifacts/phase3-driver/firmware-3330f72f46444f4eb3310065b4d62b12.txt. Phase 4 remains gated.

### 2026-12-09 · Simplewall and WireGuard capture review

Reviewed the second `./scripts/test-wfp-coexistence.ps1` run in `artifacts/phase3-coexistence/trial-e150605be09342e39e7b3663f7439311/trial.txt`. Both guests authenticated the WireGuard handshake. Both address families verified the tunnel routes and read back simplewall app-ID permits on all four ALE layers for the enrolled and control executables. Simplewall setup exited 575 in each trial, then permit readback passed. AppGuard verified four filters after rollback and after reconciliation before releasing sequence 4. The target recorded stream classification drops at 18:11:04.610 UTC on IPv4 layer 20 and 18:12:19.306 UTC on IPv6 layer 22. Both enrolled listeners ended at sequence 3. The replacement control listeners received sequences 1, 2 and 3, and each peer confirmed all three echoes on the reused connection. Concurrent enrolled probes to port 52102 exited 2 and produced no listener receipts. Owned removal exited 0, and post-removal status returned 3 on both families.

| Family | Evidence directory under `artifacts/phase3-diagnostics` | Peer PCAPNG SHA-256 | Wire result |
| --- | --- | --- | --- |
| IPv4 | inbound-ipv4-tcp-38ea0dce69d748ea903886f0fda066c5 | 4690C1164D19852EC507AF6352F11578FB01021D7B87DC61DF8FE9DBBED64C8D | Passed. Outer WireGuard packets 57 sent and 26 received. Five sends of sequence 4, zero fourth echoes, and control echoes 1, 2 and 3 on reused peer port 52046. |
| IPv6 | inbound-ipv6-tcp-50e765fd3dac4880a628c10b020b71a2 | 27EE51DD7D68DF00787A919FB4C666D398C356460F72EE5E817C3EA535252F50 | Incomplete. Outer WireGuard packets 58 sent and 27 received. The capture contains zero inner TCP handshakes. Target and peer logs independently confirm zero sequence-4 receipts and three control echoes on reused peer port 52052. |

Ran `./scripts/verify-wfp-coexistence-capture.ps1 -Directory <evidence-directory> -Family <IPv4|IPv6>` on both saved captures. The original verifier misread raw IPv4 tunnel packets as Ethernet and raised `Incomplete IP record`. The corrected verifier accepts raw tunnel IP matching the fixture endpoints alongside Ethernet frames and passes the saved IPv4 capture. It still rejects the IPv6 capture for missing inner TCP evidence. It also rejected the prior direct-network IPv4 capture for missing WireGuard traffic. Both coexistence captures reported zero packet drops and no lost events.

The outer runner cleaned up WireGuard on both guests. Hyper-V and guest Windows confirmed Secure Boot on, guest test signing disabled and the lab driver service absent in `artifacts/phase3-driver/firmware-829aab3eb9f4c93b75081f11c507ef8.txt`. The IPv6-only replay uses a tunnel-address TCP filter without an EtherType constraint and monitors all Packet Monitor components. PowerShell syntax checks passed for all five changed scripts. Phase 4 remains gated pending complete IPv6 wire evidence.

The first launch of `./scripts/test-wfp-coexistence.ps1 -AddressFamily IPv6` failed before the runner started. The unelevated Hyper-V query reported CIM access unavailable, and the sandboxed Windows elevation attempt returned `0xc0000142`. The automatic permission review timed out on both requests to launch outside the sandbox. The IPv6 replay produced no new evidence.

Tried recovering the missing packets offline with `pktmon etl2pcap <saved IPv6 target WFP ETL> --out <temporary PCAPNG>`. Conversion exited 0 and formatted zero packets. The target ETL still supports the WFP drop evidence, and the peer PCAPNG remains the only saved IPv6 packet capture for that trial.

Retried the elevated IPv6-only launch after user authorization. Automatic permission review again timed out before the command ran. The replay and Phase 4 remain pending.

### 2026-12-09 · User-run IPv6-only coexistence replay

Verified completion of `./scripts/test-wfp-coexistence.ps1 -AddressFamily IPv6` in `artifacts/phase3-coexistence/trial-a6e49b12f5ab4651ac2c64b15907a731/trial.txt`. Both guests authenticated the WireGuard handshake. The run verified the tunnel routes and both simplewall app-ID permits. AppGuard acknowledged the stream restriction and verified all four filters after rollback and reconciliation. The peer released sequence 4 at 10:59:20.384 UTC. The target logged a layer 22 classification drop for that connection at 10:59:20.420 UTC, and the enrolled listener stopped at sequence 3. The replacement control reused peer port 62448 and target port 52100. Both fixture logs confirmed echoes 1, 2 and 3. The concurrent enrolled probe to port 52102 exited 2 and produced no listener receipts.

Packet Monitor monitored all components with the IPv6 address and TCP filter and reported zero drops and no lost events. The peer PCAPNG contained 340 packet records, all outer WireGuard UDP (232 outgoing and 108 incoming, including observations at multiple components). The capture contained neither tunnel address in packet bytes. Running `./scripts/verify-wfp-coexistence-capture.ps1 -Directory artifacts/phase3-diagnostics/inbound-ipv6-tcp-731928e5253d4e10a97b739110ddab68 -Family IPv6` rejected it for zero inner TCP handshakes. The IPv6 enforcement and control logs pass. The IPv6 packet capture remains incomplete.

Peer PCAPNG SHA-256 `A28DBD60DD9C54E160BF752EE949549615C20FF72276975EE73FCB904285DD7D`. Owned removal exited 0 and post-removal status returned 3. Both guests completed tunnel cleanup. Hyper-V and guest Windows confirmed Secure Boot on, guest test signing disabled and lab driver service absent in `artifacts/phase3-driver/firmware-27da2c85115747e4a87e6f6275930ade.txt`. Phase 4 remains gated pending an IPv6 capture that includes the inner TCP traffic.

### 2026-12-09 · Split IPv6 capture preparation

Changed the IPv6 coexistence runner to capture on the peer's dedicated WireGuard adapter by Packet Monitor component ID, without an IP packet filter. The target separately captures only the two lab IPs' WireGuard UDP traffic on port 51873. The verifier requires both captures for the same replay and rejects reported drops or lost events. The existing IPv4 verifier result still passes. An offline check split the saved IPv4 packets into peer and outer capture files and reproduced the expected five attempts and three control echoes. Changing the outer capture log to report one packet drop made the verification fail. This check exercises the split verifier. Live IPv6 coverage remains pending.

An additional offline check replaced the saved inner IPv4 headers with synthetic raw IPv6 headers and kept the outer capture separate. The verifier found the two IPv6 sessions, five sequence-4 sends without an echo, and all three control echoes. The synthetic input exercises parser coverage only.

Requested an elevated launch of `./scripts/test-wfp-coexistence.ps1 -AddressFamily IPv6` with the split-capture runner. Windows reported that the consent operation was canceled before the runner started. No new trial directory or live capture was produced. Phase 4 remains gated.

### 2026-12-10 · Split IPv6 capture replay stopped before probes

Reviewed the user-run `./scripts/test-wfp-coexistence.ps1 -AddressFamily IPv6` in `artifacts/phase3-coexistence/trial-0e63723bbe8d49d097c0ede9c3dcf1bd/trial.txt`. WireGuard authenticated on both guests, and the lab verified the tunnel routes and simplewall permits. Packet Monitor identified the peer WireGuard tunnel as component 95. Starting its ETW session failed with `There is not enough space on the disk.` The replay stopped before baseline or gated probes. It provides no new sequence-4 or control-echo result.

| Capture | Result |
| --- | --- |
| Peer inner IPv6 TCP | Missing. The ETW session did not start, and no peer PCAPNG was produced. |
| Target outer WireGuard UDP | Empty. Packet Monitor reported zero formatted packets, zero drops and no lost events. An independent PCAPNG block count confirmed zero packet records. SHA-256 `A461313F9A515ED73722D241016562D1AC56AD6B825F4FE7767A5F2EFAD8A320`. |

Ran `./scripts/verify-wfp-coexistence-capture.ps1 -Directory artifacts/phase3-diagnostics/inbound-ipv6-tcp-6b478db8117340049ca3f34fd4325033 -Family IPv6 -RequireSplitCapture`. It rejected the replay with `Expected one peer capture.` The saved IPv4 capture still passes the verifier with five sequence-4 sends, zero fourth echoes and control echoes 1, 2 and 3.

The target stopped its outer capture and removed the temporary capture filter. Both guests completed WireGuard cleanup. Hyper-V and guest Windows verified Secure Boot on, guest test signing disabled and lab driver service absent in `artifacts/phase3-driver/firmware-11b02304c0724d35a14ebaf5567b9ca2.txt`. An earlier firmware log from the same day, `firmware-40429dedc16a4c8da365bdfafe0418ec.txt`, records a separate Hyper-V start failure due to insufficient host memory and subsequent restoration of Secure Boot. Phase 4 remains gated pending a complete IPv6 replay.

### 2026-12-10 · Peer storage recovery and IPv6-only retry

Reduced the split peer capture limit from Packet Monitor's 512 MB default to 16 MB. Before guest package installation, the runner now measures peer C: free space. Below 384 MiB it archives prior AppGuard inbound packet ETLs in the host trial directory, largest first, and checks each SHA-256 before deleting that guest copy. The runner logs each archive and the resulting free space. Both changed scripts passed PowerShell syntax checks. Started `./scripts/test-wfp-coexistence.ps1 -AddressFamily IPv6` as trial `fbfb73a5a18c40acbd43714cc74b52c0`. The initial log verified the WireGuard package.

The peer had 1,038,503,936 bytes free before staging and 1,015,418,880 bytes free immediately before capture. No prior ETLs needed archiving. The 16 MB Packet Monitor session started on WireGuard component 105 with no packet filters. Both guests authenticated the WireGuard handshake. All four AppGuard filters verified after rollback and reconciliation.

The peer released sequence 4 at 04:06:53.177 UTC. At 04:06:53.228 UTC the target recorded a layer 22 WFP drop for the same connection (peer port 61453 to target port 52100). The enrolled listener stopped at 3. The replacement control reused the same endpoints and both logs recorded 1, 2 and 3. The concurrent enrolled probe exited 2 with no listener receipt.

Ran `./scripts/verify-wfp-coexistence-capture.ps1 -Directory artifacts/phase3-diagnostics/inbound-ipv6-tcp-3204ba92afa0428fa23433eb22659a7e -Family IPv6 -RequireSplitCapture`. The verifier rejected the capture for zero of two expected inner TCP handshakes. Both capture sessions reported zero drops and no lost events.

| PCAPNG | Packet records | SHA-256 |
| --- | ---: | --- |
| Peer inner IPv6 | 0 | A461313F9A515ED73722D241016562D1AC56AD6B825F4FE7767A5F2EFAD8A320 |
| Target outer WireGuard UDP | 88 | 38CCBF044D6688947B13B3F4DA136B937D8B36D4EC6E9DC8C26CB7A2A40FA7B2 |

Owned removal exited 0 and post-cleanup status returned 3. Both guests completed WireGuard cleanup. Firmware log `firmware-18b32c2d8f51458f91d0f3375182aa40.txt` confirms Secure Boot on, test signing disabled and the lab driver service absent. The disk-space failure is resolved for this run. The application and WFP evidence supports sequence-4 denial and all three control echoes. Phase 4 remains gated on inner IPv6 packet evidence.

### 2026-12-10 · NDIS inner IPv6 capture retry

Changed the inner capture to a named Windows NDIS trace bound to the peer AppGuardLab adapter GUID. The target retains the port-scoped outer WireGuard capture. The runner preserves the peer ETL, checks ETW event loss via tracerpt, and converts with Microsoft's signed etl2pcapng v1.11.0 (SHA-256 C2D03AAC43EA0F5626FC8D909E6688393FEAF71BD6FACD39AAF8A637382D9043). Both modified scripts passed syntax checks.

Started `./scripts/test-wfp-coexistence.ps1 -AddressFamily IPv6`. Trial `22090b7522fd4f8784193d2b13be378d` recorded 1,030,623,232 free peer bytes and authenticated handshakes on both guests. Both VMs reported Running. The live runner was waiting at the target guest credential step of the secure-boot trial (line 22). No capture or sequence result from this attempt was available at that check. Phase 4 remains gated.

#### Completed IPv6 replay after guest sign-in

Trial `22090b7522fd4f8784193d2b13be378d` finished. Evidence directory: `artifacts/phase3-diagnostics/inbound-ipv6-tcp-72985393093b441b9b529c4adfbde1f8`. Four filters verified after rollback and reconciliation. The peer released sequence 4 at 04:24:27.560 UTC. WFP recorded a layer 22 drop at 04:24:27.608 UTC on the same connection (peer port 54237 to target port 52100). The enrolled listener's final receipt was 3. On the reused endpoints the replacement control listener received 1, 2 and 3, and the peer confirmed all three echoes.

| Capture | Verification result | SHA-256 |
| --- | --- | --- |
| Target outer PCAPNG | 61 peer-to-target and 29 target-to-peer WireGuard UDP records on port 51873. Packet Monitor reported zero drops and no lost events. | A175C6DBE105827B0B152A99D98F22C3583E59071F5F78BBCEACDF40F47016F2 |
| Peer inner ETL | tracerpt reported 699 events and zero lost. The NDIS provider summary contained no packet-fragment events. etl2pcapng found no packet capture and produced no peer PCAPNG. | F399646D8E2E613586EF1300BFB2072DE994438D123217D2BCDA3E32248826FC |

Ran `./scripts/verify-wfp-coexistence-capture.ps1 -Directory artifacts/phase3-diagnostics/inbound-ipv6-tcp-72985393093b441b9b529c4adfbde1f8 -Family IPv6 -RequireSplitCapture`. Result: `Expected one peer capture.` Owned removal exited 0 and post-cleanup status returned 3. Both guests completed WireGuard cleanup. Firmware log `firmware-b75377719a3d4428844f8efc6c5f7157.txt` confirmed Secure Boot on, test signing disabled and lab driver service absent. The enforcement and control checks passed at the application boundary. The inner IPv6 packet evidence is missing, so Phase 3 remains open and Phase 4 has not started.

### 2026-12-10 · IPv6 TCP capture preflight failed

Checked the IPv6-only trial `ff5b672f4dea443d96e8db575600b1a9` after guest sign-in. Both guests authenticated the WireGuard handshake. The preflight completed its single synthetic TCP request and echo before invoking the capture verifier. Packet Monitor monitored all peer components for TCP port 52100 and reported zero packets, zero drops and no lost events. An independent count of packet blocks in the 172-byte preflight PCAPNG confirmed zero records. SHA-256 `A461313F9A515ED73722D241016562D1AC56AD6B825F4FE7767A5F2EFAD8A320`. Evidence is under `artifacts/phase3-coexistence/trial-ff5b672f4dea443d96e8db575600b1a9/preflight-ef268764cc0c475582189af9e3a625b4`.

The capture verifier failed before the enforcement replay. This attempt produced no outer capture, gated sequence-4 probe or three-echo control trial. Both guests completed WireGuard cleanup. Phase 3 remains open and Phase 4 remains gated.

### 2026-12-10 · Phase 3 enforcement passed for the isolated fixture

Ran only IPv6 live with simplewall 3.8.7 and WireGuard 1.1.1 using `./scripts/test-wfp-coexistence.ps1 -AddressFamily IPv6`. In trial `9aa13180d6744abeb569cfd9bb487051`, the peer's read-only WinDivert capture preflight passed before enforcement. Replayed `verify-wfp-coexistence-capture.ps1 -Family IPv6 -PreflightPort 59197` against its `preflight-d803bd8704724319a7666c9009be4a79` directory. The capture showed the SYN, request 1 and its echo. SHA-256 `64E9D3F7278EE94E024690328D9AF4FAF2E1D2699BB0F2B741BF906BEE9483C4`.

Reverified both families with `./scripts/verify-wfp-coexistence-capture.ps1 -Directory <directory> -Family <family>`, adding `-RequireSplitCapture` for IPv6. Directories below are under `artifacts/phase3-diagnostics`.

| Family and directory | Inner enrolled and control traffic | Outer peer-to-target / target-to-peer traffic |
| --- | --- | --- |
| IPv4 · `inbound-ipv4-tcp-38ea0dce69d748ea903886f0fda066c5` | Five sends of sequence 4, zero fourth echoes. Reused control echoed 1, 2 and 3 on peer port 52046. | 57 / 26. Combined capture SHA-256 `4690C1164D19852EC507AF6352F11578FB01021D7B87DC61DF8FE9DBBED64C8D`. |
| IPv6 · `inbound-ipv6-tcp-65e408e458b744dfbfeffa4cb26b4ae1` | Five sends of sequence 4, zero fourth echoes. Reused control echoed 1, 2 and 3 on peer port 59200. Peer capture SHA-256 `3D90C087058AC2CEA48E5CD51C49C47C247738BCC78BF7AE2D456597DD0E57FF`. | 58 / 27 WireGuard transport-data records. Target outer capture reported zero drops and no lost events. SHA-256 `F0F497A031ED19C9BF9D80E3F13F53F2F147697C6C640F9F0BE0BD9290BFF98D`. |

The live verifier rejected the IPv6 trial because the filtered peer capture held 57 / 26 packets and the whole tunnel counted 58 / 27. Offline verification reconciled each direction against the independent outer capture. One additional packet per direction had a padded plaintext length of 64 bytes. After minimum IPv6 and TCP headers, each could carry at most four bytes. The fixture records are eight bytes, and every observed nonempty segment on the reused endpoint contained a complete record. The extra packets' contents are unknown. The verifier still rejects the earlier IPv6 capture with zero inner handshakes.

The enrolled listener ended at 3. The target recorded a layer 22 WFP drop on ports 52100/59200 at 04:46:50.891 UTC, after the peer released sequence 4. The concurrent enrolled retry had no listener receipts. Four filters survived rollback and reconciliation. Owned removal exited 0 and post-removal status returned 3. Target Secure Boot restoration was verified. Peer teardown reported an error opening the WinDivert service. The cleanup script now handles an already-absent or deleting service after checking ownership. Removal of the peer staging directory and driver remains unverified.

### 2026-12-10 · Phase 4 service lifecycle started

Ran `./scripts/verify-service-client-exit.ps1 -Directory <directory> -Family <family>` for both trials above. On the target clock, the IPv4 apply client had returned by 18:11:04.4427537 UTC and the stream drop followed at 18:11:04.610 UTC on December 8. The IPv6 apply client had returned by 04:46:50.7325253 UTC and the drop followed at 04:46:50.891 UTC on December 10. Both packet/control checks passed again. This establishes a lab client-exit baseline. Worker crash, reboot, logoff and service-level failed updates remain open. Release remains blocked.

PowerShell 7 `./scripts/build.ps1 -NoRestore` completed with zero warnings and errors. All 21 unit tests passed.

### 2026-12-10 · Peer teardown verified and Phase 4 lifecycle trial opened

Ran `./scripts/complete-peer-capture-cleanup.ps1` through an elevated host after the ordinary Hyper-V query returned insufficient permissions. On AppGuard-Peer, verified the WinDivert driver service, service registration, staged WinDivert64.sys, and C:\Program Files\AppGuard-Coexistence directory were absent. Evidence: `artifacts/peer-cleanup-0bc901e486134b3d88c0b5ccf2f10066.txt`.

Rechecked both Phase 3 coexistence trials listed above with `verify-service-client-exit.ps1` and their target-update logs. Each recorded a canceled staged deletion and four filters after rollback and reconciliation. Both captures showed five sends of sequence 4 without echo and three successful control echoes. This is packet-backed transaction rollback evidence from the fixture.

Built the restricted service worker and ran PowerShell 7 `./scripts/build.ps1 -NoRestore`. Build succeeded with zero warnings and errors. All 21 unit tests passed. Started `./scripts/test-service-lifecycle.ps1` for the live target transitions.

The first lifecycle attempt stopped before policy application when the peer listener failed to bind (`artifacts/AppGuard-Lifecycle-fd5b5b5ab4334661bf56559e03a72f99.txt`). The second attempt used a freshly staged listener. Both enrolled and control executables completed three baseline echoes. The worker reached readiness, but the previously installed control executable rejected a filter during pre-crash readback. The runner stopped before terminating the worker. Its cleanup reported owned WFP removal and subsequent absence. Target staging cleanup failed on a locked AppGuard.Network.dll in C:\Program Files\AppGuard-Lifecycle-514203d46e2645298a03975c8857d8e1. Evidence: `artifacts/AppGuard-Lifecycle-514203d46e2645298a03975c8857d8e1.txt`.

Updated the runner to use the current diagnostics client for status and ownership-checked removal. The Windows elevation prompt for that replay was canceled before launch. Worker crash, reboot and interactive logoff remain untested. The staged-deletion transaction rollback is verified by the earlier IPv4 and IPv6 packet trials. A failed update in the new lifecycle run remains unverified. Phase 4 and release remain open.

### 2026-12-10 · Corrected Phase 4 lifecycle replay

Ran `./scripts/test-service-lifecycle.ps1 -PreviousTargetStage AppGuard-Lifecycle-514203d46e2645298a03975c8857d8e1` with target and peer on the isolated private switch. Trial `0aea0264ae3144c2ac2cb3cc1c268aef` passed the pre-crash traffic check, forced worker termination check and staged-update rollback check. It found no unique matching desktop session. The target's boot timestamp advanced, but the stale-directory cleanup rejected an entry before the post-reboot probe. The runner verified owned WFP cleanup. This first replay provides no post-reboot traffic verdict.

Trial `2d5dd2c1066749eab57c81ea43a22c71` repeated the healthy baseline. After the restricted worker was killed and its exit confirmed, all four persistent filters remained installed. The enrolled outbound IPv4 TCP probe returned explicit socket access denial with zero echoes, and the independent control echoed 1, 2 and 3. A separate diagnostics client then canceled the update after staging deletion of an owned filter. All four filters survived rollback and reconciliation, and the denied and control probes repeated their expected outcomes.

**Reboot passed.** The target boot timestamp advanced. Before any policy reapplication, all four filters were present, the enrolled IPv4 TCP probe was denied and the control echoed 1, 2 and 3. These probes cover the post-reboot state after guest reconnection. The trial did not measure traffic during early boot.

**Cleanup passed.** The runner verified absence of the previously locked target directory `C:\Program Files\AppGuard-Lifecycle-514203d46e2645298a03975c8857d8e1`. Owned WFP cleanup also passed.

**Interactive logoff remains open.** The five-minute wait expired without a unique desktop session for the authenticated target lab account. No interactive logoff occurred. After signing in to the target desktop, the outstanding check can be run with `./scripts/test-service-lifecycle.ps1 -LogoffOnly`. Raw evidence: `artifacts/AppGuard-Lifecycle-2d5dd2c1066749eab57c81ea43a22c71.txt`. Phase 4 and release remain gated.

### 2026-12-10 · Interactive logoff passed

Ran PowerShell `./scripts/test-service-lifecycle.ps1 -LogoffOnly` on the isolated AppGuar-Target and AppGuard-Peer guests. Both fixture paths completed three baseline IPv4 TCP echoes. After policy installation, the enrolled probe returned explicit socket access denial and the control echoed 1, 2 and 3. The runner signed out the matching desktop account using Windows Terminal Services and verified that the session no longer had a user. It then read back four persistent WFP filters, repeated the enrolled denial with zero echoes and received all three control echoes. Owned filter removal and post-removal readback passed.

Earlier logoff-only attempts stopped because the guest lacked logoff.exe, because processes were still exiting after sign-out, and because the guest PowerShell compiler rejected inline out declarations. Each attempt verified owned filter cleanup. The successful replay used the Windows session API for both sign-out and session readback. Evidence: `artifacts/AppGuard-Lifecycle-150ab6559c1b45a08e42ccdc22de3d47.txt`.

Together with the previous worker crash, reboot, failed-update and client-exit evidence, this completes the requested Phase 4 lifecycle checks for the isolated fixture. Release remains blocked by later gates.

### 2026-12-10 · Phase 5 network evidence started

The restricted service worker registers Windows route, unicast address, and suspend/resume notifications. Each transition advances the evidence generation and clears the cached observation. An older asynchronous completion cannot restore it. Pending notification types are coalesced and the worker checks the persistent WFP restriction at most once per 250 ms polling interval. The lab worker uses a synthetic observation and never enables an authorization exception.

PowerShell 7 `./scripts/build.ps1 -NoRestore` passed with zero warnings or errors and 25 passing tests. Coverage includes a stale completion racing each of the three transition types, rejection of the previous authorization after fresh observation, and a 10,000-notification burst coalesced in constant storage.

Ran `./scripts/test-service-lifecycle.ps1 -NetworkEvidenceOnly` on the isolated two-guest switch. In trial `7177309ba7ea46b2b18388a6298c491b`, a temporary route advanced the generation to 2. Adding the temporary address produced route and address notifications and advanced it to 4. In both cases the worker rejected stale evidence and verified four WFP filters. With the changed configuration active, the enrolled IPv4 TCP probe was explicitly denied with zero echoes and the control got echoes 1, 2 and 3. The first trial reported an error during address cleanup. Trial `5ff5f4dfb8b24f31ba2b072e99d21978` repeated the route result and reported a route-removal query error. Both trials verified ownership-scoped WFP cleanup.

The power invalidation test passed with an injected transition. The second guest trial confirmed power notification registration succeeded and recorded `powercfg /a`. The guest firmware provides no standby or hibernation state. Real suspend/resume notification delivery and post-resume traffic remain unverified. Phase 5 and release remain open.

Final cleanup and traffic replay used `./scripts/test-service-lifecycle.ps1 -NetworkEvidenceOnly -RecoverLabAddress`. Trial `5263ea61f5c048ef8f12a2c4b68763ca` verified removal of the prior temporary address, repeated the active-route and active-address denial and three-echo controls, and confirmed the temporary route, temporary address and owned WFP filters were removed. The raw log is `artifacts/AppGuard-Lifecycle-5263ea61f5c048ef8f12a2c4b68763ca.txt`.

### 2026-12-10 · Live power target search

Queried elevated Hyper-V VM, switch and adapter inventory. The only VMs were AppGuar-Target and AppGuard-Peer, both Generation 2 and attached to the AppGuard-Phase3 private switch. No alternate isolated target was available in the inventory. The prior guest `powercfg.exe /a` output showed no supported standby or hibernation state. Host `powercfg.exe /a` reported S0 Low Power Idle and hibernation on the interactive workstation, outside the private two-guest setup.

No live suspend or resume trial ran. There are no new stale-evidence, firewall denial or control-echo results for a real power transition. Phase 5 remains open. The Hyper-V inventory is recorded in `artifacts/phase5-power-inventory.txt`.

### 2026-12-10 · Workstation-to-peer power trial staged

Added the power-only runner `./scripts/test-live-power.ps1`. It uses a temporary Hyper-V internal switch, a dedicated host-to-peer subnet, a local listener scoped to the lab addresses, and independent Windows suspend and resume evidence flags. It verifies the control's actual source address and requires both native power notifications plus post-resume WFP readback, explicit enrolled denial and three control echoes. The build passed with zero warnings and errors and 26 passing tests.

The first setup attempts stopped at the on-link route check and restored the peer's original switch. After waiting for the new workstation address to become preferred, run `16da0a2ca35243d5a8acc453457fdd6e` reached the guest credential prompt with the temporary switch and workstation route in place. The peer is attached to the temporary switch while this runner waits. No live power or traffic verdict has been recorded yet. Evidence: `artifacts/AppGuard-Power-16da0a2ca35243d5a8acc453457fdd6e.txt`.

### 2026-12-10 · Workstation power replay blocked at WFP startup

Checked `artifacts/AppGuard-Power-26beaea091f8462596d98d4b0e529c88.txt` after the operator reported sleeping and waking the workstation. The runner restored the previous trial switch, isolated the workstation and peer, and verified all three IPv4 TCP echoes from both fixture paths before policy installation. The worker then aborted at WFP sublayer readback. Windows returned weight `0x8004`, while the worker expected `0x8001` or `0x8000`. The sublayer key, flags, provider and ownership marker matched. This run recorded no READY marker, no AppGuard suspend/resume invalidations and no post-resume traffic checks. Its control echoes were baseline only.

The runner reported owned filter cleanup, removal of the temporary switch and restoration of the peer to its original private switch. Phase 5 remains open for the live power check.

### 2026-12-10 · Live suspend and resume passed

Ran `./scripts/test-live-power.ps1` after limiting the workstation compatibility fix to the exact power-lab executable path. The verifier accepts the observed WFP sublayer weight `0x8004` for that fixture and still checks the sublayer key, persistent flags, AppGuard provider and ownership marker. The worker, status client and cleanup client used the rebuilt WFP implementation. PowerShell 7 `./scripts/build.ps1 -NoRestore` passed with zero warnings or errors and 26 passing tests.

Trial `e80db42fe21e4cc2b09c4742b6ddd6ed` isolated the workstation and AppGuard-Peer over the temporary internal switch. Both IPv4 TCP baselines received all three echoes. The runner verified the enrolled block and all three control echoes and logged READY before the workstation slept. The Windows Kernel-Power log recorded Modern Standby entry (506) at 15:07:27 and exit (507) at 15:07:50 local time. The worker observed both native power notifications. They were coalesced with route and address changes in the generation 14 report, which rejected a stale observation completion and verified all four filters.

After resume, the enrolled probe returned explicit socket access denial with zero echoes. The independent control received echoes 1, 2 and 3. Owned filter removal and absence readback passed, the workstation staging directory was absent, and the runner removed the temporary switch and restored the peer's original private switch. Raw evidence: `artifacts/AppGuard-Power-e80db42fe21e4cc2b09c4742b6ddd6ed.txt`.

The live power check completes the Phase 5 route, address and power checks for the isolated fixed-path fixture. Release remains blocked by later gates.

### 2026-12-10 · Phase 6 executable identity fixture passed

Ran PowerShell 7 `./scripts/build.ps1 -NoRestore`. The build completed with zero warnings or errors and all 26 unit tests passed. Ran `./scripts/test-service-lifecycle.ps1 -IdentityOnly` on the isolated two-guest switch. The host derived the expected SHA-256 from the staged diagnostics archive before guest validation. Both fixture paths received all three IPv4 TCP echoes at baseline.

| Image case | Identity result | Policy intent |
| --- | --- | --- |
| Dedicated binary, administrator-owned path, pinned hash | Verified | ConditionsSatisfied in the lab evaluation |
| Wrong expected hash | HashMismatch | UnknownIdentity |
| Enrollment declares a shared runtime or broker | Ambiguous | UnknownIdentity |
| Second filesystem hard link to the enrolled image | Ambiguous | UnknownIdentity |
| Standard Users granted Modify on the enrolled file | Mutable | UnknownIdentity |
| Original ACL restored | Verified | ConditionsSatisfied in the lab evaluation |

All six checks read back four WFP filters. The enrolled path returned explicit TCP access denial and zero echoes. The separate control received echoes 1, 2 and 3 in every case. The policy evaluation exercised a synthetic valid network observation and grant, with the live WFP block active throughout. The shared-runtime case verifies rejection of a declared unsupported enrollment. The traffic probes exercised the enrolled path, including during the hard-link case.

Owned WFP removal and absence readback passed. Evidence: `artifacts/AppGuard-Lifecycle-294697e2a1fa4868bf1e6b1f3ee25c99.txt`. This completes the Phase 6 executable-identity checks for the fixed-path fixture. The verifier produces an on-disk snapshot. Binding a running image to a retained process handle and creation identity remains part of the watchdog work.

### 2026-12-10 · Phase 7 watchdog started

Built and tested with PowerShell 7 `./scripts/build.ps1 -NoRestore`. The final build had zero warnings or errors and all 26 unit tests passed. Added a watchdog-only isolated lab command that keeps pinned executable files open and retains the handles of the child processes it launches. It compares the PID, creation timestamp and image path through the same process handle before the deny check and again before termination. It uses that handle for the stop and verifies the resulting exit.

First run: `./scripts/test-service-lifecycle.ps1 -WatchdogOnly`, evidence `artifacts/AppGuard-Lifecycle-8e987e7154314fc1bb63d3257ae29042.txt`. Both baseline paths received three echoes. The watchdog withheld termination while the network was reachable. It rejected a stale creation timestamp with the same numeric PID and path on the unrelated control. The control remained alive and echoed 1, 2 and 3. The enrolled child got an explicit socket access denial and all four owned WFP filters were verified at 10:49:33.1621273 UTC. Its watchdog exit was confirmed at 10:49:33.1668979 UTC. No enrolled PID reuse occurred within 128 child launches. The original control survived, all four filters remained after churn, and owned filter cleanup was verified.

Extended watchdog replay: `artifacts/AppGuard-Lifecycle-5e8010026e9941bc94ddeb30f60418c8.txt`. The enrolled process remained alive while the block was absent. At 10:51:00.2525304 UTC the same process got explicit access denial and the watchdog verified all four owned filters. At 10:51:00.2575506 UTC it confirmed exit with the watchdog exit code through the retained handle. The watchdog repeated the image path, PID and creation timestamp checks after deny verification and did not reopen the process by PID.

During 1,024 launches, Windows recycled a churn PID. The replacement's live handle had the same numeric PID and a different creation timestamp. The watchdog refused the stale timestamp before the deny callback. The replacement stayed alive and received all three echoes. Windows did not recycle the enrolled child's exact PID in this run. The deterministic case paired the control's live PID and image path with the old enrolled creation timestamp and exercised the same rejection branch. The original unrelated control received all three echoes after churn, and all four WFP filters remained installed. Ownership-checked removal and post-removal absence readback passed.

The Phase 7 watchdog checks passed for service-launched, pinned test children on the isolated switch. Evidence covers outbound IPv4 TCP and the lab stop path. Release remains blocked by later gates.

### 2026-12-10 · Phase 8 local IPC security checks

Implemented a versioned, message-mode named pipe with a 1,024-byte body limit and a two-second connection I/O deadline. The server requests first-instance creation, enables Windows remote-client rejection and grants authenticated local clients narrowly scoped data rights. For mutations, the server checks enabled administrator membership on the token presented by the pipe client. The lab client checks the server PID against its already-known server process. The lab policy handler updates a single in-memory evidence-lifetime value using optimistic revision checks.

Restored from the workspace package cache after an elevated SDK invocation was needed to read its user-level NuGet configuration. PowerShell 7 `./scripts/build.ps1 -NoRestore` completed with zero warnings or errors and 26 passing unit tests.

Ran `./scripts/test-service-lifecycle.ps1 -IpcOnly` on the isolated guests. The first two attempts stopped during client access and managed message-mode setup. Both verified ownership-scoped WFP cleanup. The corrected run `137be77542b644478d8965a915dfeef0` passed:

- A Windows restricted token with Administrators disabled could read status. Windows denied its attempt to acquire pipe ACL-write access, and the server rejected its well-formed policy update. Policy revision 1 and the restricted lifetime stayed unchanged.
- All 12 malformed, unsupported or out-of-range requests were rejected, including truncated and oversized frames and a forged administrator member. After every rejection, the harness compared the complete in-memory policy to the expected snapshot and read back the four owned WFP filters.
- The elevated caller updated the bounded setting exactly once. Replaying the old revision was rejected, and the restricted caller could read the committed value.
- After the request matrix, the enrolled IPv4 TCP probe received explicit socket access denial, the control received echoes 1, 2 and 3, and owned filter cleanup passed.

Raw evidence: `artifacts/AppGuard-Lifecycle-137be77542b644478d8965a915dfeef0.txt`. Phase 8 local caller and malformed-request checks passed in the fixture. The live matrix used a restricted token derived from an administrator token. A separate standard-user logon, remote transport testing, installed desktop-to-service authentication and durable policy storage remain unverified.

### 2026-12-10 · Phase 9 authenticated desktop status and accessibility

Built the WPF status view and ran PowerShell 7 `./scripts/build.ps1 -NoRestore` with zero warnings or errors and 26 passing unit tests. Ran `./scripts/test-desktop-status.ps1` in the Windows desktop session. The first run rejected the wrong pipe server but timed out waiting for the lab service while the host's console input wait was blocking startup. The corrected final run passed.

The launcher pinned the lab service executable and managed assembly and retained the original process handle. The desktop authenticated the named-pipe server against that process before sending a status request and again before accepting its reply. A real pipe owned by a different process was rejected before the request was sent. Both windows displayed the expected policy revision and evidence lifetime from the authenticated service. Automatic refresh removed the old policy details after service exit and displayed protection as unverified.

| WPF Fluent theme | Lowest measured body text contrast | Refresh text contrast | Other checks |
| --- | ---: | ---: | --- |
| Light | 16.67:1 | 17.08:1 | Keyboard focus and Tab, heading, accessible name, live-region metadata, UI Automation invocation and narrow layout passed |
| Dark | 16.29:1 | 13.77:1 | Keyboard focus and Tab, heading, accessible name, live-region metadata, UI Automation invocation and narrow layout passed |

The test used per-window Windows Fluent themes and left the system theme alone. It verified a basic accessibility checklist through WPF and UI Automation. Spoken output with a screen reader and high-contrast mode were not tested. The lab service reports unverified protection. The installed service identity bootstrap and live WFP health presentation remain pending. Evidence: `artifacts/phase9-desktop-edc4292205b24ca8a8fa2d1fdca17bf3.txt`. Release remains blocked.

### 2026-12-10 · Phase 10 hardening started

The hardening pass separated read-only status from the administrator policy pipe, moved checkpoint commit ahead of policy publication, and gave the watchdog an independently owned, reduced-rights process handle. A watchdog stop remains conditional on confirmed denial and a matching live identity. Policy replies read one immutable snapshot, and mutation publication is serialized.

PowerShell 7 `./scripts/build.ps1 -NoRestore` completed with zero warnings or errors and 26 passing tests. The desktop regression run `phase9-desktop-00bac031ca034529bc9abe76674134cc` authenticated the read-only endpoint, rejected the wrong server and cleared stale status on service exit in both Fluent themes.

The first `./scripts/test-service-lifecycle.ps1 -HardeningOnly` run passed. Evidence: `artifacts/AppGuard-Lifecycle-07cfd7d01d664237b3690522c88fde13.txt`. The restricted token could read status but could neither connect to the administrator pipe nor modify the checkpoint. Elevated requests also could not mutate through the status endpoint. A stalled restricted client left the administrator endpoint responsive, and the status endpoint recovered on deadline. A real sharing violation preserved the previous checkpoint and policy. The committed revision reopened correctly. Injected corrupt data was rejected and four owned filters remained. The watchdog retained the control identity after disposal of its source wrapper, refused an overlapping stop during deny verification, and stopped the enrolled process only after explicit socket denial. The control received all three echoes and owned WFP cleanup passed.

Final isolated replay `167a2cbdb2ad4221a8eb59908e686fc6` passed after the atomic status snapshot fix. The live trial verified that the pinned image refused a write open while retained and that the watchdog still checked denial before termination. It repeated the restricted-token, stalled-client, malformed-request, checkpoint rollback, reopen and corrupt-checkpoint tests. The unrelated control got 3 of 3 echoes after the stop. Owned filter removal and absence readback passed. Evidence: `artifacts/AppGuard-Lifecycle-167a2cbdb2ad4221a8eb59908e686fc6.txt`.

Phase 10 remains open for deployment-level identity and service ACL verification, startup and BFE recovery coverage, and full power-loss durability evidence. The tested checkpoint reopen is a storage recovery check within the lab process. No production authorization exception was enabled.

### 2026-12-10 · Phase 10 installed service and fault checks

Added an SCM-hosted, automatic-start service for the isolated fault fixture. PowerShell 7 `./scripts/build.ps1 -NoRestore` passed with zero warnings and errors and 26 passing unit tests. Ran `./scripts/test-service-lifecycle.ps1 -InstalledFaultsOnly`. The SCM image path, running executable, LocalSystem account, per-service SID, and both staged binary digests matched. The restricted Windows token could query status but could not change configuration, start, stop, delete or change the service DACL. It also could not open the installed binary, managed assembly, or checkpoint for writing. This covers the temporary installed LocalSystem fixture.

Trial `7fecf829ba5c479b8fd4511c6d7f10ed` committed revision 2 with a 45-second evidence lifetime, verified four WFP filters and explicit enrolled denial, and received three control echoes. The peer listener was armed before `Stop-VM -TurnOff`. Hyper-V confirmed the isolated target reached Off. The immediate restart failed because Hyper-V could not allocate 2,048 MB. Evidence is in the matching log under `artifacts`. The recovery run reused the original deployed service and checkpoint without provisioning either again.

Recovery trial `39ac1ce50a604f1d927c0ecf653407eb` booted the first powered-off target. The temporary SCM registration was absent, and the original runner stopped before it could read the checkpoint. The next trial flushed the registry hive. Its SCM registration survived, but newly staged runtime configuration files were empty after the power cut. The damaged helper also prevented that trial's WFP cleanup. Evidence: `artifacts/AppGuard-Lifecycle-aeb6085355384a8b8b4b01058556ee44.txt`.

A fresh reader then checked the unchanged 110-byte checkpoint from the second power cut. It recovered revision 2 and the 45-second lifetime without rewriting the checkpoint. This verifies the application checkpoint survived that abrupt virtual power loss. The same recovery removed only the previous trial's listener, firewall rule, owned WFP filters, and two staging trees. The new run also added a system-volume flush for the freshly staged service/runtime files before its own power cut. Evidence: `artifacts/AppGuard-Lifecycle-b890517552004571bc030c6eff6eec17.txt`.

The flushed abrupt-power run confirmed Hyper-V Off, a new guest boot, and recovery of revision 2 with lifetime 45 seconds. It also logged seven explicit socket denials during installed startup probes while BFE was already Running on both sides of each attempt. The run's log reader skipped the new service marker because it used a pre-cut line count, so that pass deliberately withheld a pre-BFE or BFE-recovery verdict. The verifier now keys boot evidence to the fresh service startup record. Temporary installed-service removal and owned WFP cleanup passed.

Final boot/BFE replay ran `./scripts/test-service-lifecycle.ps1 -InstalledFaultsOnly -VerifyBootAndBfe`. Evidence: `artifacts/AppGuard-Lifecycle-34c0ab15b8214c068534c2a9794f30c1.txt`. A fresh automatic SCM instance confirmed its LocalSystem identity and service SID and loaded the committed revision. The peer listener was armed before restart. All eight startup probes returned explicit access denial, the independent peer recorded zero enrolled payloads, and the subsequent control echoed 1, 2 and 3. All probes bracketed BFE in SCM state 4 (Running). This establishes denial during early user-mode startup after BFE initialization. It does not establish denial before BFE starts.

The BFE stop request returned SCM error 5 (Access denied), and BFE stayed Running. No BFE outage occurred, so recovery coverage remains unverified. The runner removed the temporary installed service and verified owned WFP cleanup. Phase 10 remains open for the pre-BFE and BFE-recovery checks. Phase 11 remains gated.

### 2026-12-10 · Safe boot-time and BFE recovery preflight

Ran `./scripts/test-service-lifecycle.ps1 -InstalledFaultsOnly -SafeBfePreflight` on the isolated target and peer. The build passed with zero warnings or errors and 26 passing unit tests. The run verified four owned persistent filters, explicit enrolled IPv4 TCP denial and three control echoes before and after the preflight.

- **Pre-BFE boot compatibility.** Windows accepted staging an app-specific boot-time ALE block at each IPv4/IPv6 connect and receive/accept layer (all four status codes `0x00000000`). Each transaction was discarded. The trial installed no boot-time rules and recorded no traffic attempt before BFE started. A successful configuration preflight is not a pre-BFE enforcement result.
- **BFE recovery.** The verified LocalSystem test service requested the minimum combined SCM rights to query, stop and restart BFE. SCM returned Win32 5 (Access denied) and BFE stayed Running (state 4). No stop was sent. The test left Windows BFE permissions, startup configuration and dependent services intact. The runner would probe at a verified Stopped state and after Running if SCM permitted the transition.
- **Cleanup.** The temporary service was removed, and ownership-scoped WFP cleanup passed.

The evidence is in `artifacts/AppGuard-Lifecycle-57a8b153145e4a58b42bbe45bb7454f0.txt`. Phase 10 remains open. To close the gates, the test needs an app-specific classified attempt and a peer control measured before BFE initialization, plus an actual BFE state transition in an authorized fault lab. Phase 11 remains gated.

### 2026-12-10 · Disposable BFE test VM provisioned

Ran `./scripts/new-bfe-test-vm.ps1` using the local Windows 11 installer ISO. Verified `AppGuard-BFE-Disposable` is a Generation 2 VM with Secure Boot, vTPM, two vCPUs, 4 GB startup RAM, and a 64 GB dynamically expanding virtual disk. Its only NIC is the sole attachment to the new `AppGuard-BFE-Private` switch. No host or external uplink and no peer attachment were configured during installation.

The first boot attempt hit insufficient host RAM (Hyper-V 0x800705AA). The earlier AppGuar-Target lab VM was shut down gracefully to release memory; AppGuard-Peer stayed running. The disposable VM then started. Verified that Virtual Machine Connection was open in the interactive Windows session for AppGuard-BFE-Disposable.

Windows Setup and a guest administrator sign-in are pending. The new guest has produced no BFE compatibility or per-application traffic evidence. Next checks use supported guest SCM controls and an isolated peer, with pre-BFE and recovery results evaluated separately. Phase 11 remains gated. Setup log: `artifacts/phase10-bfe-vm-setup.txt`.

### 2026-12-10 · Launch gate and simulated BFE outage on the existing guests

Ran `./scripts/start-existing-bfe-lab.ps1` to verify that AppGuar-Target and AppGuard-Peer were the only guests attached to their original private switch. The disposable installation VM was saved to free memory, and both existing guests were running.

Ran `./scripts/test-service-lifecycle.ps1 -LaunchRecoveryOnly`. A fresh fixed-path enrolled fixture had no committed AppGuard deny. The service-owned launch gate refused to start it, with the control confirming all three echoes. Once the four rules had been installed and freshly read back, the gate allowed the fixture to launch and its outbound IPv4 TCP probe returned explicit access denial.

Injected RPC server unavailable at the WFP verification boundary. The gate refused a new enrolled launch without treating its previous readback as current. The already-running enrolled fixture remained explicitly blocked by the actual persistent WFP rules and the control received all three echoes. After removing the injected error, the gate required a fresh readback, the new enrolled child was blocked, and the control again received all three echoes. Policy was applied only once, before the simulated outage. Owned filter removal and absence readback passed.

The build passed with zero warnings and errors and all 26 unit tests passed. Evidence: `artifacts/AppGuard-Lifecycle-8a63128114ac4cecba8dc0e9d1d4ca38.txt`. The result covers service-owned launches and an injected verification failure. There was no live pre-BFE interval or actual BFE restart. Phase 11 remains gated until both live checks pass.

### 2026-12-11 · Live pre-BFE test detected enrolled traffic

The previous capability trial `a9f8c4cdc2b74048a0c54ef0744d0765` verified BFE has no registered start or stop triggers, and SCM grants LocalSystem query, change-configuration and start rights but separately denies STOP (Win32 5). The live BFE stop/start gate remains unverified.

Ran `./scripts/test-service-lifecycle.ps1 -InstalledFaultsOnly -LivePreBfe` on the existing private target and peer. The first attempt stopped before arming because task-delay readback failed. The runner was updated to compare the duration exported by Task Scheduler. The replay independently verified the delayed SYSTEM restoration task, installed four owned app-specific boot-time rules alongside the four persistent rules, armed the one-boot SCM window, and started the independent peer listener before restarting the target.

**Pre-BFE failed.** At 05:43:05.8739336 UTC BFE was Stopped before and after the enrolled attempt. The enrolled and control processes each got three IPv4 TCP echoes, and the independent peer log counted six receipts. The run displayed INCOMPLETE, but receipt of the enrolled echoes is a definitive failure of the expected block in this boot window. The verifier now reports FAIL for that result. WFP accepting boot-time rule definitions did not prove enforcement.

The installed helper restored BFE Automatic startup and verified Running at 05:43:06.1772669 UTC. All eight subsequent enrolled attempts got explicit socket access denial. Four persistent filters were read back and the control received all three echoes after BFE started. Evidence: `artifacts/AppGuard-Lifecycle-7af503511e534eeb909d109a63920450.txt`. Phase 10 remains open and Phase 11 remains gated.

Recovery cleanup was verified independently with `./scripts/complete-pre-bfe-cleanup.ps1`. BFE was Running with Automatic startup and no remaining arm marker. The owned boot filters, persistent filters, temporary service, rollback task, and target stage were absent after cleanup. The peer listener, temporary firewall rule and peer stage were also removed. Evidence: `artifacts/AppGuard-Lifecycle-7af503511e534eeb909d109a63920450-cleanup.txt`.

### 2026-12-11 · Live pre-BFE managed launch mitigation

Ran `./scripts/test-service-lifecycle.ps1 -InstalledFaultsOnly -LivePreBfe -GuardPreBfe` on the existing AppGuar-Target and AppGuard-Peer. The installed service now requires BFE Running and a fresh readback of all four owned WFP filters before it launches the enrolled fixture in this mode.

At 05:51:30.3701589 UTC the guarded boot probe observed BFE Stopped both before and after the check. The service refused the enrolled launch and the independent control received all three echoes. After BFE was restored to Automatic and Running, the gate allowed the enrolled fixture to launch only after a fresh readback, and its IPv4 TCP probe got explicit denial. The second control received all three echoes. AppGuard-Peer recorded exactly six payloads across these two windows, matching the two controls. All eight additional enrolled probes after BFE start were explicitly denied.

Repeated the normal SCM capability check under the installed LocalSystem service token. SCM again returned Win32 5 for STOP, so a same-boot stop/start was not exercised. BFE Automatic and Running were verified, and cleanup removed the recovery task, temporary service and owned boot-time and persistent filters. PowerShell 7 `./scripts/build.ps1 -NoRestore` passed with zero warnings or errors and 26 passing unit tests.

Evidence: `artifacts/AppGuard-Lifecycle-c7d98892616c4d7ba5429daa0a41ad9d.txt`. The live managed launch mitigation passed. Direct execution before BFE remains outside that launch gate and the prior unguarded fixture delivered traffic in that window. The real BFE-restart gate remains open. Phase 11 remains gated.

### 2026-12-11 · Direct-launch protection passed for the staged fixture

Ran `./scripts/test-service-lifecycle.ps1 -InstalledFaultsOnly -LivePreBfe -GuardPreBfe -ProtectDirectPreBfe` with the existing isolated target and peer. The enrolled file's protected NTFS ACL granted execute access to the temporary lab service SID. SYSTEM and Administrators retained the maintenance rights required for the staged fixture, without an execute grant. The service retained the live BFE and fresh WFP readback requirement for its own launches.

During the live boot, a separate SYSTEM scheduled task without the service SID attempted to execute the enrolled image. Windows denied execution while BFE was confirmed Stopped on both sides of the attempt. The managed launch was also refused. The live control received all three echoes. After BFE returned to Running, the installed service launched its fixture after fresh verification of four WFP filters and the TCP probe received explicit access denial. The second control received all three echoes. AppGuard-Peer recorded exactly six payloads across the two measured windows, matching the two controls. Eight additional enrolled post-start probes were denied.

A same-boot restart remained blocked. SCM again denied the LocalSystem service's request for STOP access (Win32 5), so there was no live stop/start interval to measure. BFE was verified Automatic and Running, the two temporary test tasks and installed service were removed, and owned boot-time and persistent WFP cleanup passed. Build completed with zero warnings or errors and 26 passing unit tests.

Evidence: `artifacts/AppGuard-Lifecycle-1e02adfd894f44e6879113e45771ca5b.txt`. This fixes the tested pre-BFE execution path for administrator-controlled, service-managed binaries. Arbitrary third-party executables outside this enrollment model are outside the tested coverage. Phase 11 remains gated on the actual BFE restart.

### 2026-12-11 · Phase 10 live BFE restart safety preflight

- Ran `pwsh -File scripts/test-service-lifecycle.ps1 -InstalledFaultsOnly -BfeRestartPreflight` on `AppGuar-Target` and `AppGuard-Peer`. The runner verified that only those two VMs shared a private switch.
- **Running baseline passed.** All four owned WFP filters were present. The enrolled TCP fixture received explicit access denial and zero echoes. The control received echoes 1, 2 and 3. The peer independently counted exactly three payload receipts in the measured interval.
- **Live restart remains open.** SCM granted the installed LocalSystem service START, READ_CONTROL and WRITE_DAC and denied STOP with Win32 5. The target had five active direct BFE dependents: `webthreatdefsvc`, `wtd`, `WdNisSvc`, `WdNisDrv` and `mpssvc`. A temporary STOP grant would still leave the dependency constraint. BFE stayed Running, its permissions and startup configuration were left intact, and no dependent service was stopped.
- Removed the temporary service and verified that its four WFP filters were absent. `./scripts/build.ps1 -NoRestore` passed with zero build warnings or errors and 26 passing tests. Phase 11 remains gated because the traffic checks were measured with BFE Running.

Evidence: `artifacts/AppGuard-Lifecycle-e950212870e84d8ba4988503c8f03cb1.txt`.

## 2026-12-11 · Phase 11 fault replay verification

The installed replay now requires eight explicit startup denials from the fresh service instance. The live restart request uses the installed LocalSystem service and normal SCM rights. The verifier requires confirmed Stopped and Running states bracketing their respective probes, explicit enrolled IPv4 TCP denial in both windows, three control echoes in each window, exactly six independent peer receipts in total, and readback of the four owned filters after recovery. An unconfirmed recovery preserves the installed test service, owned filters and target stage. The boot compatibility preflight and managed pre-BFE replay evaluate their own gates without requesting a same-boot stop.

| Check | Result |
| --- | --- |
| `pwsh -NoProfile -File ./scripts/build.ps1 -NoRestore` | Passed with zero build warnings, zero errors and 26 passing unit tests. The test runner reported a fallback for its temporary artifact directory. |
| PowerShell parser and synthetic restart verdict | Both edited scripts parsed. The verdict accepted complete evidence and rejected a refused stop, enrolled traffic receipt, extra or missing peer receipts, changed SCM state, absent restoration, absent filter readback and failed control. |
| `pwsh -NoProfile -File ./scripts/test-service-lifecycle.ps1 -InstalledFaultsOnly -VerifyBootAndBfe` | Unexecuted. PowerShell denied entry because the session was not Administrator. A direct Hyper-V query with unsandboxed execution also returned insufficient permissions. No guest state changed in this attempt. |
| Managed pre-BFE execution | Prior isolated run verified the service launch refusal and the separate SYSTEM task's execute denial for the protected staged fixture. Earlier unrestricted execution delivered enrolled traffic with BFE Stopped. [Managed fixture evidence](artifacts/AppGuard-Lifecycle-1e02adfd894f44e6879113e45771ca5b.txt) |
| Same-boot BFE stop and recovery | Open. The prior isolated lab denied STOP with SCM Win32 5 and had five active dependents. Closure requires a live Stopped-to-Running replay on an authorized isolated lab that supports the transition. [SCM and peer baseline evidence](artifacts/AppGuard-Lifecycle-e950212870e84d8ba4988503c8f03cb1.txt) |

Phase 11 remains open and release remains blocked. The installed restart replay covers the fixed-path outbound IPv4 TCP fixture. Its result cannot establish the broader transport and lifecycle matrix in [TEST_STRATEGY.md](TEST_STRATEGY.md).

### Disposable BFE lab retry

- Ran the existing elevated `scripts/start-bfe-test-vm.ps1` for `AppGuard-BFE-Disposable`. Hyper-V could not restore its 4,096 MiB saved state (0x800705AA). The retry with `-ReleaseOldTargetMemory` gracefully shut down the previous test target and left the peer running. The disposable guest still failed to restore (0x8007000E). The host reported 2.70 GiB of free physical RAM out of 15.73 GiB. [VM setup log](artifacts/phase10-bfe-vm-setup.txt)
- PowerShell parsed the disposable-lab selector. Mocked topology checks accepted exactly the disposable target and lab peer on `AppGuard-BFE-Private`. They rejected the wrong switch, an external switch and a third attachment.
- Graceful shutdown of the workspace SDK's idle MSBuild and compiler servers brought free host memory to 4.34 GiB. The next `scripts/start-bfe-test-vm.ps1` invocation reported the disposable VM running and verified its VM Connection window. Guest setup and sign-in are still required before probing.
- The elevated PowerShell 7 `scripts/test-disposable-bfe-lab.ps1` wrapper prepares the target's `192.0.2.10/24` fixture address, attaches the existing lab peer to `AppGuard-BFE-Private` for the trial, and restores the peer's original private switch attachment. Its default mode is the BFE restart preflight. After guest setup and a lab checkpoint, `-VerifyBootAndBfe` is the live gate. The existing peer fixture uses `192.0.2.20/24`.
- PowerShell parsed both runner scripts. A synthetic trial verified restoration of the peer attachment on success and on lifecycle failure, and verified that a peer on an external switch was rejected before any adapter change.
- The user confirmed disposable Windows guest setup. The subsequent Windows elevation request to launch `scripts/test-disposable-bfe-lab.ps1` was canceled before the runner started. No peer attachment or service state changed in that attempt, and no live evidence was collected.

### 2026-12-11 · First disposable guest replay

With elevation and both guest sign-ins, `scripts/test-disposable-bfe-lab.ps1` verified the disposable target address, moved the peer to the two-guest private switch, and started the lifecycle runner. The staged target fixture failed its baseline with `0x80008083` (missing .NET host component). The runner restored the peer's original private switch. No BFE stop was attempted. [Lifecycle log](artifacts/AppGuard-Lifecycle-c0cb3573d3d049b9b5266162c0a2c238.txt) · [Disposable wrapper log](artifacts/AppGuard-Disposable-BFE-810f4a8c37b4468ea3c2979f6d9ec0d5.txt)

Downloaded the [Microsoft .NET 10.0.16 x64 runtime](https://dotnet.microsoft.com/en-us/download/dotnet/thank-you/runtime-10.0.16-windows-x64-installer) on the host, verified its Authenticode signature and matched its SHA-512 to Microsoft's release metadata. The wrapper checks the transferred installer's digest before running it in the isolated disposable guest and checks the required runtime before starting traffic. Synthetic wrapper checks confirmed that SCM denial blocks the live branch and that an eligible preflight creates a guest checkpoint before replay.

### 2026-12-11 · Disposable guest preflight completed with peer evidence

- Ran elevated PowerShell 7 `./scripts/test-disposable-bfe-lab.ps1 -RuntimeInstaller ./artifacts/dotnet-runtime-10.0.16-win-x64.exe -VerifyBootAndBfe`. The transferred runtime installed successfully, the guest verified .NET 10 and its fixture address, and the runner verified that only the disposable guest and AppGuard-Peer were attached to the private lab switch.
- **Running baseline passed.** The installed LocalSystem service identity and four owned WFP filters were verified. The enrolled outbound IPv4 TCP probe received explicit socket access denial, the control received all three echoes, and the independent peer log counted exactly three payload receipts.
- **Live restart blocked.** BFE was Running (SCM state 4) and reported that it accepts STOP, but the installed LocalSystem token was denied STOP access (Win32 5). SCM granted START and reported five active dependents: `webthreatdefsvc`, `wtd`, `WdNisSvc`, `WdNisDrv` and `mpssvc`. The preflight sent no STOP, so there was no outage or post-restart traffic sample. Phase 11 remains open.
- **Cleanup passed.** The temporary service and its owned WFP filters were removed, BFE and its prior dependents were Running, and the peer's original private attachment was verified.

Evidence: [lifecycle and peer baseline](artifacts/AppGuard-Lifecycle-59394db080c84868acda427ada8267bb.txt) · [runtime installation, trial and peer restoration](artifacts/AppGuard-Disposable-BFE-b9d06a2c402b451c86d0b85c190ccbba.txt).

### Supported same-boot restart review

Microsoft documents that SCM rejects a service stop while a dependent service is running and requires the caller to have the appropriate service access. Microsoft also states that stopping the Windows Firewall service (`mpssvc`) is unsupported. The disposable guest had an active `mpssvc` dependency and returned Win32 5 for BFE STOP. The review found no documented way to induce a same-boot BFE Stopped-to-Running transition on this configuration with the existing permissions and all security services kept running. [SCM service controls](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-controlservice) · [Windows Firewall support guidance](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-with-command-line#disable-windows-firewall)

The same-boot case remains blocked. A Microsoft-supported fault procedure or lab configuration meeting these constraints is needed to run the live gate. Existing peer observations cover normal Windows reboot and AppGuard's injected WFP verification failure. Native same-boot BFE outage behavior remains unverified. [Windows Filtering Platform boot operation](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation#wfp-operation)

## 2026-12-11 · Approved Phase 11 lab-preview scope

Phase 11 now measures the fixed-path, service-managed outbound IPv4 TCP fixture on the isolated disposable target and peer. The revised gate requires three consecutive pairs of normal managed reboot and injected WFP verification failure, with peer receipts and cleanup evidence for each pair. The native same-boot BFE outage stays open in the production risk register. [Revised test criteria](TEST_STRATEGY.md#phase-11-lab-preview-gate)

Ran PowerShell 7 `./scripts/build.ps1 -NoRestore`. The build completed with zero warnings and zero errors. All 26 unit tests passed. The test runner reported a temporary artifact directory fallback. PowerShell parsed the disposable wrapper, lifecycle runner and installed fault script.

Ran elevated PowerShell 7 `./scripts/test-disposable-bfe-lab.ps1 -Phase11Preview` on `AppGuard-BFE-Disposable` and `AppGuard-Peer`, the only guests attached to `AppGuard-BFE-Private` during the run. The target was Windows 11 Pro build 26200.6584. The [aggregate trial log](artifacts/AppGuard-Disposable-BFE-758f5b371708435c893d333f906afee4.txt) records the binary digests.

| Round | Managed reboot | Injected WFP verification failure |
| --- | --- | --- |
| 1 | [Passed](artifacts/AppGuard-Lifecycle-907b46b755a94823899c8ebcf86954e9.txt) | [Passed](artifacts/AppGuard-Lifecycle-9d9b805f91e84c67a2f89d92d84916bb.txt) |
| 2 | [Passed](artifacts/AppGuard-Lifecycle-bbe450d11a32442abb8a04abb78c324e.txt) | [Passed](artifacts/AppGuard-Lifecycle-4e5308c07d134abb8259e9e23820f247.txt) |
| 3 | [Passed](artifacts/AppGuard-Lifecycle-01c971c994e84b719fe1005f78027d76.txt) | [Passed](artifacts/AppGuard-Lifecycle-649ed2971b78405bbe2dda2aeb54d287.txt) |

- **Managed reboot.** Each new automatic service instance recovered the committed checkpoint and refused the managed startup launch while its first WFP verification was held. All 24 gated send attempts across the three reboots received explicit denial with BFE Running. Each run independently recorded peer sequences 1, 2 and 3 in the restricted baseline and again in the reboot window, accounting for the controls. Each guest restart was graceful. The older flush acknowledgment in the common fixture setup refers to abrupt power-off because that helper also serves the power-loss trial.
- **Injected failure and recovery.** In each trial the injected RPC failure refused a new launch and the already-running enrolled fixture still received explicit denial. The first launch after removing the injection required a fresh readback of the same four filters, and its send attempt was denied. The peer logged exactly nine control payloads in each trial, in three sequences of 1, 2 and 3.
- **Cleanup.** All six individual logs verified owned WFP cleanup. Each reboot log verified temporary service removal. The wrapper verified restoration of the peer's original private switch.

**Phase 11 is closed for the lab preview.** Native BFE outage and the full production lifecycle matrix remain open. Production release remains blocked.

### 2026-12-11 · Initial Phase 12 service performance attempt

Ran `./scripts/test-disposable-bfe-lab.ps1 -PreviewPerformance` with the disposable guest and isolated peer. PowerShell Direct broke both sessions after the 565-second idle sample. The wrapper verified restoration of the peer's original switch. The initial service run cannot satisfy the ten-minute idle gate. The retry uses short sampling calls and a peer listener check every 30 seconds. [Interrupted run](artifacts/AppGuard-Disposable-BFE-bc37f3f7de934f96b606b2ce09f20f60.txt)

## 2026-12-11 · Phase 12 lab-preview performance

Ran the PowerShell 7 release build without restoring. The build completed with zero warnings and errors, and all 26 unit tests passed.

Ran the disposable-lab wrapper in PreviewPerformance mode and the desktop performance script. The service was measured on Windows 11 Pro 26200.6584 with two logical CPUs. The desktop was measured on the interactive Windows host build 26300.10075 with eight logical CPUs.

**Phase 12 is closed for the lab preview.**

| Process | Window | Mean CPU | Peak working set | Memory target |
| --- | --- | ---: | ---: | ---: |
| Service | idle | 0.0820% | 32.78 MB | 80 MB |
| Service | active | 0.1784% | 47.98 MB | 80 MB |
| Service | extended-idle | 0.0668% | 41.75 MB | 80 MB |
| Desktop | idle | 0.0869% | 127.29 MB | 150 MB |
| Desktop | active | 0.0667% | 104.51 MB | 150 MB |
| Desktop | extended-idle | 0.0605% | 97.80 MB | 150 MB |

- Managed launch and denied send: samples=120 p50Ms=82.823 p95Ms=118.819 maxMs=195.431.
- Authenticated desktop refresh: samples=120 p50Ms=0.889 p95Ms=3.717 maxMs=5.989.
- The peer recorded exactly 360 control payloads for the 120 active service cases. Owned filters and the temporary service were removed, the peer switch was restored, and the desktop and status server exited.

[Service samples](artifacts/AppGuard-Disposable-BFE-7734d95b0b6843699714224a57ebb46f.txt) · [Desktop samples](artifacts/AppGuard-Desktop-Performance-9777b0cb1c604c1792bf004d250ed75a.txt)

[Performance method](PERFORMANCE_REPORT.md). Production release remains blocked.

## 2026-12-11 · Phase 13 lab-preview installer

PowerShell 7 `./scripts/build.ps1 -NoRestore` completed with zero build warnings and errors and 26 passing unit tests. Built the x64, per-machine MSIs with WiX 6.0.2 using `./scripts/build-preview-installer.ps1 -Version 0.13.0`, `-Version 0.13.1`, and `-Version 0.13.2 -RollbackProbe`. The three MSIs are unsigned lab packages. The rollback-test package is reserved for fault injection. The runner records all MSI SHA-256 digests.

The first disposable trial created its checkpoint but lost PowerShell Direct before staging an MSI. The runner now reconnects after checkpoint creation. The next trial reached repair. Windows Installer preserved the checkpoint, executable owner and access entries, and SCM ACL, but removed the auto-inherited descriptor flag from the executable. The verifier now compares inherited access entries, inheritance protection and trusted file ownership, and continues to compare the checkpoint and service ACLs exactly. The prior installation was removed after verifying its package and checkpoint digests. Its staging logs were preserved for diagnosis. [Checkpoint interruption](artifacts/phase13/AppGuard-Lifecycle-c5e2996ecc924cb4884965cf5016f186/results.txt) · [First repair evidence](artifacts/phase13/AppGuard-Lifecycle-e3b6029283754ef9bf0395686f1ca67d/results.txt)

Installed the official, Microsoft-signed .NET 10.0.16 x64 Desktop Runtime offline in the guest after checking its published SHA-512 and the staged copy. The final replay ran elevated PowerShell 7 `./scripts/test-preview-installer.ps1 -RecoverTrial AppGuard-Lifecycle-e3b6029283754ef9bf0395686f1ca67d` on a checkpointed Windows 11 Pro 26200.6584 VM with a single NIC on a private switch. The installer trial verified WFP object readback. Peer traffic was covered in the earlier preview phases.

| Check | Result |
| --- | --- |
| Fresh install | 0.13.0 installed and started the automatic LocalSystem service. MSI registration, both payload digests and authenticated desktop policy revisions 1 and 2 matched. |
| Repair | Deliberately removed the installed desktop assembly. Windows Installer restored the exact digest, and the desktop read revision 2. |
| Upgrade | 0.13.1 replaced 0.13.0. The sole product registration, service identity, both new payload digests and revision 2 were verified. |
| Rollback | The 0.13.2 test package returned the expected 1603 on a fresh install and on upgrade. Both MSI logs show a deferred failing action followed by rollback. Fresh rollback left the registration, service and payload absent. Upgrade rollback restored running 0.13.1, the expected digests and revision 2. |
| Service recovery | Restarted the installed service, verified a new process and authenticated readback of revision 2. |
| Uninstall | Removed the registered product, SCM service and both payload directories. The separate policy file and WFP objects were preserved, then the runner removed its fixtures and verified the final stage was gone. |

Four independent AppGuard filters and both native filters for the unrelated Windows Firewall rule matched their baseline through the transaction sequence. Checkpoint bytes and ACL, executable access rules and SCM ACL were verified through repair, upgrade, failed upgrade and restart. [Completed trial, MSI and desktop logs](artifacts/phase13/AppGuard-Lifecycle-49f15ff72f274d448400ef741f8a8876/results.txt)

**Phase 13 is closed for the unsigned lab preview.** Production installer qualification, signing, and release remain gated.

## 2026-12-11 · Phase 14 lab-preview audit

Ran PowerShell 7 `./scripts/build.ps1 -NoRestore`. The build passed with zero warnings and errors, and all 26 unit tests passed. Ran `./artifacts/phase14/recheck-preview-evidence.ps1` to rederive the three peer-backed Phase 11 pairs, all six Phase 12 sampling windows and the 120 latency samples per process, and the Phase 13 package hash and MSI lifecycle outcomes. Replayed both archived coexistence captures with `./scripts/verify-wfp-coexistence-capture.ps1`, using split capture for IPv6. Both capture checks passed. [Raw audit checks](artifacts/phase14/evidence-recheck.txt) · [Capture replay](artifacts/phase14/coexistence-recheck.txt)

Decompiled and extracted the tested 0.13.1 MSI with WiX. Both extracted managed entry assemblies matched the Phase 13 payload hashes. Rebuilt the service from the audited source with `-p:Version=0.13.1` and obtained the exact packaged assembly SHA-256. Authenticode reported `NotSigned`, as expected for the lab preview. `wix msi validate` first reported WIX0217 because the sandbox could not access the Windows Installer service. The unsandboxed read-only validation completed with exit 0. [Package manifest](artifacts/phase14/AppGuard-Lab-Preview-0.13.1.wxs) · [Matching source rebuild](artifacts/phase14/source-rebuild.txt) · [ICE validation](artifacts/phase14/msi-validation-unsandboxed.txt)

Reviewed all six P0 and five P1 register items. The installed status service can stop when a checkpoint with invalid metadata or length raises `InvalidDataException`. The code trace and runtime type check confirm the error escapes the installed status handler. No new corrupt-checkpoint VM run was performed. Native BFE outage coverage and other production risks remain open, and independent production sign-off is pending.

**Phase 14 remains open. Production release remains blocked.** The tested [unsigned x64 lab-preview MSI](artifacts/phase13/0.13.1/AppGuard-Lab-Preview-0.13.1-x64.msi) remains available for the documented isolated lab scope. [Audit findings and risk-by-risk dispositions](docs/security/PHASE_14_AUDIT.md)

### 2026-12-11 · Phase 14 installed checkpoint recovery

The installed status service now catches `InvalidDataException` at the policy boundary and returns unavailable with unverified protection. The desktop authenticates that reply and clears policy details.

Ran `./scripts/build.ps1 -NoRestore` in PowerShell 7. Zero build warnings or errors and all 26 tests passed. Built the unsigned x64 preview with `./scripts/build-preview-installer.ps1 -Version 0.13.2` and the fault package with `-Version 0.13.3 -RollbackProbe`. WiX ICE validation of 0.13.2 returned 0. The package SHA-256 is `CBB9E91D8B982BA0F67B22363C97DDBD5AC1D58810D1E02DCEEE5211E6D7D7CC`. [WiX validation](artifacts/phase14/checkpoint-msi-validation.txt)

Ran elevated `./scripts/test-preview-installer.ps1 -CheckpointRecovery` on checkpointed, isolated Windows 11 Pro build 26200.6584. After the upgrade from 0.13.1, the runner gave the service an empty checkpoint and then a valid JSON checkpoint with an invalid revision. The installed desktop authenticated unavailable status for both inputs. The service stayed Running with PID 5284 and the same creation time. Each invalid file hash remained unchanged across its status read. After restoring the original checkpoint bytes, the same service returned policy revision 2 and the 45-second evidence lifetime. The file digest, ACLs and the AppGuard and unrelated WFP objects matched their baseline.

Fresh-install rollback, install, repair, upgrade, failed upgrade rollback, service restart, uninstall and fixture cleanup passed in the same replay. The phase closes only after the broader P0 and P1 requirements and independent sign-off are complete. **Phase 14 remains open.** [VM recovery and lifecycle results](artifacts/phase13/AppGuard-Lifecycle-0d34b5e7d29c4aef810243c751f48dc9/results.txt) · [Audit disposition](docs/security/PHASE_14_AUDIT.md)

### 2026-12-11 · Phase 14 follow-up on P0 and P1 evidence

Ran PowerShell 7 `./scripts/build.ps1 -NoRestore`. The build produced zero warnings or errors and passed all 26 unit tests. Replayed the archived captures with these PowerShell commands.

```powershell
./scripts/verify-service-client-exit.ps1 -Directory ./artifacts/phase3-diagnostics/inbound-ipv4-tcp-38ea0dce69d748ea903886f0fda066c5 -Family IPv4
./scripts/verify-service-client-exit.ps1 -Directory ./artifacts/phase3-diagnostics/inbound-ipv6-tcp-65e408e458b744dfbfeffa4cb26b4ae1 -Family IPv6
```

Both offline replays verified that the enrolled flow's fourth payload received no echo after the apply client exited, while each unenrolled control echoed sequences 1–3. The IPv6 target-side outer capture also matched its recorded SHA-256. Coverage remains specific to the recorded lab client, callout, and traffic paths. [Capture replay](artifacts/phase14/client-exit-recheck.txt)

Ran elevated `./scripts/test-preview-installer.ps1 -AuditChecks` on the isolated disposable Windows 11 Pro VM, build 26200.6584. The suite used the unchanged 0.13.2 MSI with SHA-256 `CBB9E91D8B982BA0F67B22363C97DDBD5AC1D58810D1E02DCEEE5211E6D7D7CC`. It verified checkpoint recovery after an empty file and an invalid revision in the same service process, PID 8020. It independently confirmed absence of each of the four previously verified AppGuard fixture filter keys after ownership-checked removal. Both native Windows Firewall filters still matched the original identities, provider, layer and action immediately after that removal. The separate test account was removed. The initial standard-user checker exited before producing a log, so the first trial left the standard-user gate unverified and stopped before the failed-upgrade and uninstall cases. [First follow-up VM trial](artifacts/phase13/AppGuard-Lifecycle-343f6c8d24d743a9b0aec58d0154dfde/results.txt)

Recompiled the standard-user checker as part of the fixture and reran elevated `./scripts/test-preview-installer.ps1 -AuditChecks -RecoverTrial AppGuard-Lifecycle-343f6c8d24d743a9b0aec58d0154dfde`. The retry verified the previous package, checkpoint digest, and absence of its filter keys before uninstalling the interrupted installation. The replay passed fresh-install rollback, fresh install, repair, upgrade, and the empty-checkpoint case. The host transcript stopped at that case. A separate read-only inspection confirmed the VM was running normally, AppGuard was still Running with PID 9556, and both checkpoint diagnostic log files existed. Standard-user readback, same-name pipe rejection, and final retry cleanup remain unverified. The earlier completed 0.13.2 lifecycle replay remains the evidence for its rollback, restart and uninstall. [Retry transcript](artifacts/phase13/AppGuard-Lifecycle-73df4ac7b04645df8e35664bb009f117/results.txt) · [Read-only VM inspection](artifacts/phase14/stalled-audit-diagnostics.txt)

Rechecked the existing Phase 11 lab-preview closure with PowerShell 7 `./artifacts/phase14/recheck-preview-evidence.ps1`. All three archived pairs passed the evidence recheck, including guarded launch refusal, eight startup denials per reboot, and the expected peer receipts in both the reboot and injected failure trials. Phase 11 remains closed for the approved preview scope. Native same-boot BFE outage coverage remains the separate AG-R03 production gate. [Phase 11 criteria](TEST_STRATEGY.md#phase-11-lab-preview-gate) · [Peer-backed evidence](artifacts/AppGuard-Disposable-BFE-758f5b371708435c893d333f906afee4.txt)

Resumed the interrupted status audit with elevated `./scripts/test-preview-installer.ps1 -ResumeStatusAudit AppGuard-Lifecycle-73df4ac7b04645df8e35664bb009f117 -StalledAuditProcessId 90036`. Before closing the old host runner, the recovery confirmed the original checkpoint digest and the absence of active guest diagnostic processes. The staged MSI and installed payloads matched the audit, and all four owned WFP keys were already absent. The standard-user check hit the previous attempt's evidence directory. The resumed runner verified temporary account removal, uninstalled 0.13.2 with exit 0, verified the absence of the service and package registration, rechecked all four key absences, and verified the trial firewall rule, checkpoint, and staging directory were gone. Both checkpoint diagnostic logs were collected. The runner now creates a unique evidence directory for each temporary account. [Recovery and cleanup log](artifacts/phase13/AppGuard-Lifecycle-033e4f2dd9eb48f99ee8f41a850fff90/results.txt)

## 2026-12-12 · Phase 14 recheck

| Command or check | Result |
| --- | --- |
| `pwsh -NoProfile -File ./scripts/build.ps1 -NoRestore` | Passed with zero warnings and errors and all 26 tests passing. The test runner used its fallback temporary artifact directory. |
| `pwsh -NoProfile -File ./artifacts/phase14/recheck-preview-evidence.ps1` | Passed the archived Phase 11 peer replays, Phase 12 sample checks, and Phase 13 package and lifecycle checks. Its checkpoint exception check describes the original 0.13.1 defect. |
| `Get-FileHash artifacts/phase13/0.13.2/AppGuard-Lab-Preview-0.13.2-x64.msi -Algorithm SHA256` | Matched the audited package digest `CBB9E91D8B982BA0F67B22363C97DDBD5AC1D58810D1E02DCEEE5211E6D7D7CC`. |
| `pwsh -NoProfile -File ./scripts/test-preview-installer.ps1 -AuditChecks` | The elevation guard refused to run. A read-only Hyper-V query also returned insufficient access. This attempt made no guest changes. |

The latest archived resumed audit verified package and checkpoint identity before the standard-user checker exited with `-1073741502`. It verified removal of the account, the package, service, checkpoint, four fixture filter keys, the trial firewall rule and the staging directory. The standard-user and same-name pipe cases remain unverified. The existing `-InteractiveStatusAudit` mode is the documented next lab replay. Phase 14 and production release remain open. [Archived resumed audit](artifacts/phase13/AppGuard-Lifecycle-dfdf114dd063478caad6acdfccad826c/results.txt)

## 2026-12-12 · Windows host outbound blocking script

| Command or check | Result |
| --- | --- |
| PowerShell `Parser.ParseFile` and mocked NetSecurity calls against `scripts/block-host-apps.ps1` with the two built lab executables | Parsed successfully. Verified one rule per distinct path, validation before any writes, refusal with a disabled profile, detection of a mismatched program during effective-policy readback, and preservation of already written blocks when a second write failed. |
| `pwsh -NoProfile -File ./scripts/block-host-apps.ps1 -Program 'D:\AppGuard\tests\AppGuard.WfpLab\bin\Release\net10.0-windows\AppGuard.WfpLab.exe'` | The elevation guard refused to run. Host `BFE` and `mpssvc` were Running and the NetSecurity cmdlets were present. The effective policy query required additional access. No host rule was created and live packet denial remains unverified. |

### Desktop picker and elevated verification follow-up

| Command or check | Result |
| --- | --- |
| `pwsh -NoProfile -File ./scripts/build.ps1 -NoRestore` | Passed with zero warnings and errors and 26 passing unit tests after adding the picker. |
| WPF smoke check using the workspace SDK and a non-privileged PowerShell stub | Rendered the picker with Add enabled and Apply disabled on an empty selection. Verified the generated process requests UAC and that PowerShell received both full executable paths literally, including apostrophes, spaces, `&`, parentheses, `$`, and Unicode. The harness used the SDK compiler and local framework reference assemblies after NuGet restore was denied access to the user configuration. No UAC prompt or firewall change occurred during the smoke check. |
| Administrator token and `Get-VM -ErrorAction Stop` checked outside the workspace sandbox | The process still had a non-Administrator token and Hyper-V denied the read-only inventory. |
| `pwsh -NoProfile -File ./scripts/test-preview-installer.ps1 -InteractiveStatusAudit` | Refused by the Administrator guard before staging anything in Hyper-V. The packaged standard-user audit and the independent first-request test with Windows Firewall remain unexecuted in this session. Phase 14 stays open. |

### Elevated lab commands and evidence collection

| Command or check | Result |
| --- | --- |
| `pwsh -NoProfile -File ./scripts/build.ps1 -NoRestore` | Passed with zero warnings and errors and all 26 tests passing. |
| `pwsh -NoProfile -File ./artifacts/phase14/recheck-preview-evidence.ps1` | The archived peer replay, performance counters, MSI identity and installer lifecycle checks passed again. |
| PowerShell parser and isolated verdict checks for `test-wfp-ipv4-tcp.ps1` and `test-preview-installer.ps1` | Both scripts parsed. The first-request verdict accepted a confirmed control echo and explicit socket denial and rejected timeout, wrong exit code and received echo. The peer verdict rejected missing, extra and wrong-sequence receipts. |
| `pwsh -NoProfile -File ./scripts/test-wfp-ipv4-tcp.ps1 -HostFirewallFirstRequest` and `pwsh -NoProfile -File ./scripts/test-preview-installer.ps1 -InteractiveStatusAudit` | Both Administrator guards refused execution before the lab was touched. The first-request runner records target output, peer receipts and a peer capture. The audit now shows its output directory and temporary-account sign-in prompt in the host console while preserving `results.txt`. No fresh privileged result is available. |

### Host Blocker Preview package

| Command or check | Result |
| --- | --- |
| `pwsh -NoProfile -File ./scripts/build.ps1 -NoRestore` | Passed with zero warnings and errors and 26 passing tests. |
| `pwsh -NoProfile -File ./scripts/build-host-blocker-installer.ps1` | Built the standalone x64 Host Blocker Preview MSI. The initial ICE validation identified a non-advertised shortcut key-path defect. The corrected MSI uses an advertised Start menu shortcut and passed `wix msi validate` with exit 0. |
| ZIP manifest and MSI SHA-256 comparison | Verified the ZIP includes the MSI, portable executable and dependencies, firewall helper and quick-start instructions. The MSI bytes in the ZIP matched the validated file. |

The package is unsigned. The archive and MSI checks did not exercise installation, removal, or live packet denial. Phase 14 verification is deferred at the owner's request and production release remains blocked.

### Host Blocker Preview 0.14.1 icon refresh

The Release build passed all 26 tests with zero warnings and errors. Read back the Windows executable icon at 32×32 and constructed both WPF windows in a smoke test to verify that they load their embedded icon. WiX ICE validation exited 0, and the MSI tables associate the icon with the Start menu shortcut. The ZIP manifest and embedded MSI digest matched the refreshed package. Installation and live packet denial remain unverified.

### 2026-12-12 · Country and VPN policy evaluation

PowerShell 7 `./scripts/build.ps1 -NoRestore` passed with zero warnings and errors and 36 passing tests. The new unit cases exercise direct egress from the blocked country, direct egress from a different verified country, missing and unknown country evidence, and two separately approved VPN adapter IDs. Missing, unapproved, stale, and conflicting VPN evidence cannot qualify. A route outside an approved tunnel is evaluated as direct, even when an approved adapter is present. Existing network denies and administrative authorization still apply.

The Windows egress verifier and enforcement are pending. This was a policy evaluation test. No local firewall rule or installer was changed, and no live Windows traffic was sent. The previous isolated VMs were removed. The next gate needs an authorized isolated target and peer for pre-launch, split-tunnel, route-change, and VPN-disconnect trials.

### 2026-12-12 · Isolated Windows VPN route proof

Applied Windows 11 Pro from the supplied ISO to two disposable Hyper-V guests. DiskPart readback initially delayed deployment. A 4 GiB startup configuration exceeded available host memory. Both guests ultimately booted with 2 GiB startup RAM for the disposable trial. PowerShell Direct verified Windows 11 Pro build 26200.6584 on each guest. The private switch held only the two lab guests.

PowerShell 7 `./scripts/build.ps1 -NoRestore` passed with zero warnings and errors and all 36 tests after adding the isolated WFP tunnel-permit prototype. The first live trial authenticated two local WireGuard tunnels. Direct IPv4 and IPv6 probes were denied and approved tunnel probes succeeded. After disconnect, the protected probes received explicit denial, but the unblocked fallback control timed out. That trial could not establish direct reachability after disconnect.

Ran `./artifacts/Test-AppGuard-RouteLab.ps1 -Reuse` on the same private switch after moving the disconnected tunnel's peer test addresses onto the peer's direct adapter. The unblocked control reached the same test destinations over direct IPv4 and IPv6. The protected fixture received explicit denial on both direct fallback routes, while the other approved tunnel continued to work. Initial direct routes and an unapproved active tunnel were also denied. Closing the dynamic permit session restored denial on the remaining tunnel. The retry reported a listener-cleanup exception after the network probes, and the runner's disposed-process bookkeeping was corrected.

Ran `./artifacts/Confirm-AppGuard-RouteLabEvidence.ps1` to recover independent peer evidence from the completed retry without sending any further test traffic. All eight listener logs matched their expected counts, totaling 12 permitted requests. Target logs contained 10 explicit denied probes. The peer packet capture independently showed eight permitted connections with requests and replies, including both direct fallback controls. The four IPv6 tunnel connections were corroborated through the peer listener logs. [Verified TCP route verdict](artifacts/route-policy-lab/route-proof-verdict.txt) · [Target transcript](artifacts/route-policy-lab/route-proof.log)

Coverage is limited to new TCP connections from the fixed fixture, two local WireGuard adapters, and the tested IPv4 and IPv6 route transitions with Windows Firewall running. Country lookup, the user-facing selectors, established flows, and production qualification remain pending. The installer is unchanged.

### 2026-12-12 · Country and VPN installer candidate

| Check | Result |
| --- | --- |
| `pwsh -NoProfile -File ./scripts/build.ps1 -NoRestore` | Release build passed with 36 tests and no warnings or errors. |
| Country picker smoke test | Constructed the WPF window and verified the embedded icon, 244 country entries, India selection, VPN checkbox template and initial Apply state. |
| `pwsh -NoProfile -File ./scripts/build-host-blocker-installer.ps1 -CountryVpnCandidate` | Built an internal 0.15.0 x64 MSI with the desktop and elevated policy worker. The 0.14.1 host preview ZIP was left unchanged. |
| WiX ICE validation | The first sandboxed run could not access Windows Installer. Validation outside the sandbox passed for both the first and rebuilt candidate MSI. |
| `./artifacts/Test-AppGuard-CountryCandidate.ps1` | The first candidate installed on the designated Windows 11 Pro guest. All six IPv4/IPv6 control paths reached the peer. The installed worker returned a startup failure before verifying the new protection. The rebuilt candidate reports the failed stage and a safe error code. The Windows elevation prompt for the rerun was canceled, and the current session lacks Hyper-V permissions. |

The installed candidate's qualification requires a first denial, enforcement of matching and different country responses, and both selected VPN paths against peer evidence. The lab runner uses an isolated TLS country fixture and restores its temporary trust, hosts entries and firewall rule during cleanup. Country verification uses the public IP observed for the checked route. The preview keeps route exceptions only while the active policy window is open.

The owner reran `./artifacts/Test-AppGuard-CountryCandidate.ps1` as administrator. The six IPv4/IPv6 controls succeeded. The worker returned `InvalidOperationException` while installing its persistent rules, before reporting verified blocks. [Archived failure](artifacts/country-vpn-candidate/persistent-block-failure.log)

The follow-up candidate uses a dedicated sublayer weight for new country/VPN policy objects and reports which WFP readback check failed. It retains the ownership checks and accepts the earlier supported weights for already installed objects. The Release build passed all 36 tests, and the rebuilt MSI passed WiX ICE checks. The live rerun verifies that the guest receives the exact candidate MSI by SHA-256.

The rebuilt MSI verified the persistent rules. The first rerun stopped because the script treated the expected socket denial on native stderr as a terminating test error. After fixing stderr capture, all six protected IPv4/IPv6 probes received explicit denial with unavailable country evidence. The runner then sent brace-delimited adapter IDs from Windows CIM, which the worker rejected as invalid JSON. The runner now uses the same canonical GUID representation as the desktop application. [Verified denials and runner failure](artifacts/country-vpn-candidate/verified-denials-vpn-fixture-json.log)

The final `./artifacts/Test-AppGuard-CountryCandidate.ps1` run passed with MSI SHA-256 `F35443E05B6767824BD758E8955516BAF67463DD7CD28DFBD9D062509B8A21B8`. The target recorded 20 explicit first-connection denials. The independent peer counted exactly the 14 expected TCP requests. Both IPv4 and IPv6 stayed blocked with missing or matching direct country evidence. A different country permitted the verified direct routes only. The two approved WireGuard adapters carried traffic while direct routes remained blocked with unavailable country evidence. Stopping the worker revoked both tunnel permissions. Ownership-checked rule removal restored the direct control path. [Installed candidate transcript](artifacts/country-vpn-candidate/isolated-verification.log)

Published the unsigned x64 country/VPN preview ZIP locally and verified its three-entry manifest and the embedded MSI digest against the tested MSI. Coverage is limited to new TCP connections on the isolated lab routes and a simulated country service response. Production qualification remains blocked on the existing Phase 14 gates. [Preview ZIP](artifacts/host-blocker/AppGuard-Country-VPN-Preview-0.15.0-x64.zip)

### 2026-12-12 · Automatic background service candidate

`pwsh -NoProfile -File ./scripts/build.ps1 -NoRestore` passed with 36 tests and no warnings or errors. The WPF window smoke test loaded 244 country choices, the VPN checkboxes and the icon. `pwsh -NoProfile -File ./scripts/build-host-blocker-installer.ps1 -CountryVpnCandidate` built the 0.16.0 MSI with an automatic service that depends on BFE and persists machine policy in HKLM. The candidate MSI passed WiX ICE validation. Its SHA-256 is `076419002B49C96113CB50A92EE3A2AA576F741F729B9CB68A6FB021877F53B7`.

The host inspection identified the installed Claude Desktop package, the native Claude Code executable invoked by its npm launcher, supported native PowerShell and Git Bash paths, and the active Surfshark WireGuard adapter. Windows canceled the elevation request for `./artifacts/Test-AppGuard-CountryCandidate.ps1 -Background`. No isolated reboot or host upgrade ran. The host activation script requires a successful installed-worker and reboot transcript for the exact MSI before configuring Afghanistan and the identified executable paths.

The owner subsequently ran the isolated 0.16.0 test. The service restarted automatically after a verified guest reboot, with direct traffic blocked and both approved VPN paths working without a desktop or configuration process. The simulated-country and ownership-checked removal tests also passed. [Background service transcript](artifacts/background-candidate/isolated-verification.log)

### 2026-12-12 · Country allowlist candidate

`pwsh -NoProfile -File ./scripts/build.ps1 -NoRestore` passed with 48 tests and zero warnings or errors. New tests cover legacy policy loading, a matching and mismatching country, all verified countries, unavailable/unknown evidence, and invalid policy modes. Built the 0.16.1 installer with `pwsh -NoProfile -File ./scripts/build-host-blocker-installer.ps1 -CountryVpnCandidate`. Candidate MSI SHA-256 `35FF75C9B8DA963A828EE6290402EEBE897435E4142BC3ADBB19650BC8871818`.

WiX ICE validation passed. The desktop smoke test verified both country modes, the All countries choice, preserved single-country selection, checkbox template, and initial Apply state. The installed MSI passed `./artifacts/Test-AppGuard-CountryCandidate.ps1 -AllowOnly`. The service resumed after a guest reboot. The target recorded 48 TCP denials and the peer recorded exactly the 24 expected successful requests. The one-country and all-countries policies permitted verified direct IPv4/IPv6 paths. An approved VPN path was allowed on both families when the simulated egress country matched, and denied when it differed. The second approved adapter remained blocked in strict mode because its country was unverified. Unknown evidence remained blocked. The ZIP manifest and embedded MSI digest matched the tested installer. [Lab transcript](artifacts/country-allow-candidate/isolated-verification.log) · [Preview ZIP](artifacts/host-blocker/AppGuard-Country-VPN-Preview-0.16.1-x64.zip)

`./artifacts/Install-AppGuard-ClaudeHostPolicy.ps1 -AllowOnlyFeature` upgraded the host after the Windows administrator prompt was approved. The host reported `HOST POLICY VERIFIED`. Readback confirmed the automatic service was running, the saved mode was Block Country with Afghanistan selected, and all seven Claude and shell executable paths were enrolled. The service reported both direct families restricted due to unavailable country evidence and one approved Surfshark WireGuard adapter available. Host verification checked service state, saved policy, and WFP readback. TCP traffic and reboot verification used the isolated VMs. [Host configuration log](artifacts/country-allow-candidate/host-configuration.log)

### 2026-12-12 · Firefox and Surfshark enforcement discrepancy

The host reported an active allow-only US policy covering the exact Firefox executable and a blocked CA lookup for Surfshark WireGuard. Read-only process and socket inspection found established Firefox TCP/443 connections created after the policy service started. The sampled sockets were bound to the Wi-Fi interface address. The successful socket creation was therefore neither a stale Firefox process started before the policy nor an incorrect executable enrollment.

Elevated `./artifacts/Inspect-AppGuard-Firefox.ps1` enumerated matching Windows Filtering Platform filters for one observed connection. The inventory included the AppGuard outbound block, a separate Windows Firewall outbound block for Firefox, and a matching Surfshark permit carrying `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT` alongside its split-tunnel filters. This indicates a coexistence issue. The Windows net-event query returned exit 1, so the winning filter and per-app Bypasser settings were not independently confirmed. The Surfshark window could not be inspected through the available UI capture. No host policy or Surfshark setting was changed, and no test packets were generated on the host. [Filter inspection](artifacts/firefox-policy-diagnostics.log)
