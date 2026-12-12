# ADR 0001 — Begin with an enrolled application deny baseline

**Status** Accepted for implementation. Release requires live verification.

Direct WFP management exposes provider ownership, transactions, and explicit ALE layers. Windows Defender Firewall rules offer simpler administrative tooling but less direct control of the requested provider and layer lifecycle. Windows Firewall remains enabled. AppLocker is an adjacent execution-control tool and cannot implement AppGuard's route-dependent communication policy. Process polling and termination alone leave an interval when the application can send traffic.

Use WFP in user mode for the first restricted-only enforcement slice. No local proxy or custom driver is justified until tests establish an unmet requirement. Dynamic, unconditional allow filters and removing persistent denies cannot establish component-failure safety. Release of authorization modes depends on a verified policy that constrains permitted traffic in the data plane.

[Windows Defender Firewall rules](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/rules), [AppLocker overview](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-overview), [WFP operation](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation)

### Established inbound TCP

The Phase 3 gated trials on IPv4 and IPv6 demonstrate an unmet requirement. The enrolled listener received data sent after the four filters were verified. In both cases WFP subsequently recorded an outbound reauthorization drop on the established connection at the AppGuard receive/accept filter. An enforced status for established inbound TCP therefore requires additional evidence at the receive boundary. [Phase 3 results](../../TEST_RESULTS.md)

Evaluate a mechanism that retains the enrolled application's identity for each established flow and can deny further receive delivery before acknowledging the policy transition. The documented TCP stream-layer conditions include addresses, ports and direction. They omit the ALE application ID used by the current rules. A WFP callout with a flow context is a candidate that would require a separate kernel-component design decision. Its proof must cover flows already open at enrollment, concurrent connections during the transition, flow teardown and identity reuse, with a working unenrolled control on both IP families. [WFP layer conditions](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer) and [per-flow contexts](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/associating-context-with-a-data-flow)
