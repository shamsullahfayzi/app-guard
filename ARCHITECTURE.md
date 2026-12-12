# AppGuard architecture

Target Windows 11 x64 and .NET 10 LTS. A .NET Worker Service owns policy and enforcement. A WPF MVVM client reads service state and submits typed requests. Core is platform-independent. Contracts contain bounded, versioned IPC messages. Network handles WFP and network evidence, Processes handles executable identity and shutdown, and Infrastructure owns local persistence, IPC and logging.

## Enforcement

Start with a persistent deny baseline for explicitly enrolled executable paths. Resolve the path through FwpmGetAppIdFromFileName0. Install equivalent rules at ALE AUTH_CONNECT and AUTH_RECV_ACCEPT for both address families. Reconcile a dedicated provider and sublayer transactionally. Retain the last committed policy on error, report unknown coverage, and withhold termination whenever deny state is unconfirmed. Compare actual filters to desired descriptors and verify ownership before removal. Treat successful filter creation and observed packet blocking as separate evidence.

The production authorization design needs a data-plane restriction that remains safe when a network changes or the service stops. Simply deleting a persistent deny or attaching an unconditional dynamic permit leaves a transition window. Until a supported mechanism passes route-change, BFE restart and boot testing, keep the persistent deny baseline and do not publish allow-mode protection. Use an administrator-provisioned attestation as one policy input. Route evidence must apply to the protected path and current generation. A VPN signal is advisory. AppGuard never establishes regional service eligibility.

The country policy checks the observed public egress country for direct connections. A selected country denies direct egress from that country. A fresh observation that binds the selected application's traffic to one of the administrator-selected VPN adapter IDs qualifies for the VPN exception. A running VPN process, a DNS-only connection, or traffic routed outside the chosen adapters supplies no VPN exception. Existing executable, network, and administrative authorization checks still apply. Policy evaluation is separate from enforcement. The Windows data path must keep the persistent restriction until interface-scoped enforcement passes first-request, split-tunnel, route-change, and disconnect tests for IPv4 and IPv6. The current installer has no country selector or trusted VPN configuration.

ALE can reauthorize existing flows after policy changes. Test whether the next packet reaches the peer for both flow directions. Document the boot-time to persistent-policy handoff and characterize other providers' hard actions. User-mode control of BFE does not establish coverage while the engine is unavailable.

## Process identity

Enrollment requires an administrator-controlled exact path and independent image trust evidence. WFP application identity is path-scoped. Termination requires verifying the live image through a retained process handle and matching its creation identity and enrollment. A mutable path, unsupported shared runtime or brokered traffic can defeat the mapping. A browser profile using the same executable is not independently enforceable by path. Support dedicated binaries first.

## Administrative boundary

Installation, WFP enrollment and removal, ACL provisioning and packet capture require elevation or explicit delegated rights. The UI runs unelevated. Prefer a dedicated service SID with narrowly provisioned access after verifying WFP and process rights. Versioned configuration lives under a protected machine directory. A local structured event store holds security metadata and enforces retention. Pipe clients receive minimum necessary fields. Administrative mutations require authorization on the server for each request.

## References

- [WFP operation](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation)
- [WFP filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)
- [ALE reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)
- [WFP object access control](https://learn.microsoft.com/en-us/windows/win32/fwp/access-control)
- [Windows Worker Services](https://learn.microsoft.com/en-us/dotnet/core/extensions/windows-service)
- [Route change notifications](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-notifyroutechange2)
- [Named pipe access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)
- [Windows process image queries](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew)
- [.NET releases and support](https://learn.microsoft.com/en-us/dotnet/core/releases-and-support)
