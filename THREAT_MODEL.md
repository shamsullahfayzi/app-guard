# Threat model

## Scope and assets

This design covers local Windows enforcement for explicitly enrolled application identities, policy administration, process shutdown, and the health status presented to the user. Assets include the effective WFP filters, approved application identities, policy revisions, administrative authorization, process handles, and the accuracy and privacy of local event records.

Windows, BFE, the installer, and elevated policy administrators are trusted. Ordinary local users and enrolled application processes can be untrusted. Interface data, network reachability, VPN presence, DNS results, process events, and settings supplied by a desktop client are evidence to verify. The model excludes hostile administrators, kernel compromise, and network traffic attributed to an unenrolled broker. A user who can replace or relocate an enrolled executable can change what runs at its enrolled path or launch a distinct executable identity.

## Trust boundaries

1. A local desktop client crosses into the privileged service through the named pipe. The service makes authorization decisions from the Windows caller token. The client derives security status from an authenticated service endpoint.
2. An administrator provisions service binaries, policy files, and WFP ownership. Ordinary users need no write access to these resources. Verify effective ACLs and handle paths under trusted directories.
3. Network and process observers report changes to the service. Neither observation grants authority to remove a block or terminate a process.
4. The service crosses into WFP management and Windows process APIs with a constrained set of privileged operations. The resulting filters and process handles form the enforcement boundary.

## STRIDE analysis

| Threat | Exposure | Required mitigation and proof |
| --- | --- | --- |
| Spoofing | Impersonated pipe server or caller, forged network identity, same executable basename | Bind IPC authority to Windows tokens and verify the server identity before displaying health. Test local caller roles and remote rejection. Use administrator-enrolled identities and authoritative observations with bounded validity. |
| Tampering | Writable policy, reparse-point substitution, executable update, changed filters | ACL-protect configuration and binaries, validate resolved paths, reconcile owned native objects, and keep the last verified block on failed updates. Verify revision consistency across partial failure and restart. |
| Repudiation | Missing change records or misleading shutdown claims | Record caller SID for administrative changes, policy revision, UTC time, reason, native result, and separately distinguish shutdown requested from exit observed. Bound event retention. |
| Information disclosure | Profiles, paths, command lines, or credentials in logs or IPC | Restrict diagnostic access and collect only operational metadata. Omit command lines unless a supported discovery method requires them, and keep them out of logs. Test log and export redaction. |
| Denial of service | Pipe client saturation, notification bursts, log exhaustion, wrong-target shutdown | Bound messages, concurrency, time, and storage. Source ordering from policy revisions and observation generations. Use the same verified process handle for shutdown checks and termination. Keep unrelated applications running in regression tests. |
| Elevation of privilege | Unchecked mutation, unsafe files opened by the service, or command execution through IPC | Use explicit operation schemas and authorize each mutation against the current caller token. Revert impersonation before privileged work. Keep executable policy and installer operations narrowly scoped. |

The pipe DACL must grant only the individual client rights it needs. Windows aliases the append-data access bit with permission to create a pipe instance, so a generic write grant can accidentally authorize additional servers. Require local-only transport and test both client and server access checks. [Named pipe security and access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights) · [CreateNamedPipeW](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew)

## Security invariants

- Start from restricted. Missing, stale, conflicting, or unverifiable evidence keeps an enrolled application restricted. VPN connectivity cannot establish organizational authorization or service eligibility.
- Report enforcement health separately from policy intent. Authorization requires explicit policy and fresh evidence, and the UI may report confirmed protection only when the service can verify effective enforcement within its supported scope.
- Install or verify network restrictions before attempting shutdown. Require verified process identity on a live handle at the point of termination. Parentage, path names, and signer evidence support identification with different guarantees. [Windows process and thread functions](https://learn.microsoft.com/en-us/windows/win32/procthread/process-and-thread-functions) · [WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust)
- Preserve owned restrictions on update failure. Change only WFP objects whose matching provider, sublayer, and identity establish ownership. Unknown ownership is a reconciliation failure.
- Treat WFP application IDs as executable paths. Shared hosts such as Node.js, IDE extension hosts, and browser processes require independent network attribution or a separately enrolled dedicated executable. [WFP application ID API](https://learn.microsoft.com/en-us/windows/desktop/api/Fwpmu/nf-fwpmu-fwpmgetappidfromfilename0) · [WFP filtering condition identifiers](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers-)
- A persistent restriction can cover service process failure after BFE loads the filters. An authorized interval outliving the service, boot-time coverage, and foreign filter arbitration require separate engineering and verification. [WFP basic operation](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation) · [WFP filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)

Release approval requires evidence for the supported configurations and explicit disposition of each open item in the [technical risk register](docs/security/RISK_REGISTER.md).
