# Windows Filtering Platform lab

Run on a disposable Windows 11 x64 VM with a checkpoint and an isolated dual-stack peer. Use elevated PowerShell for the explicit WFP operations and Packet Monitor. Preserve existing host firewall rules. Record the Windows build, SDK, AppGuard revision and BFE state.

## Prepare the fixture

Publish the same version of the lab tool on each test machine with the .NET 10 SDK. On the guest, create two copies under administrator-controlled directories with ordinary users granted read and execute only. Set the variables below to the **absolute** executable path in each copy.

```powershell
dotnet publish tests/AppGuard.WfpLab/AppGuard.WfpLab.csproj -c Release -o artifacts/wfp-lab
$control = 'C:\AppGuardLab\Control\AppGuard.WfpLab.exe'
$enrolled = 'C:\AppGuardLab\Enrolled\AppGuard.WfpLab.exe'
```

The peer also needs the publish directory. Start a listener on the peer's isolated IPv4 or IPv6 address and run a probe from the guest. Use literal addresses assigned to your network.

```powershell
# On the peer
.\AppGuard.WfpLab.exe listen tcp $peerAddress 52000

# On the guest
& $control probe tcp $peerAddress 52000 10 200
& $enrolled probe tcp $peerAddress 52000 10 200
```

Repeat with UDP and with the other address family. For inbound authorization, reverse the listener and probe roles. First confirm both guest paths work without the AppGuard filters.

## Apply and verify

Begin a packet capture at the peer before starting an established-flow trial. The probes and listeners log sequence numbers and UTC timestamps. Use the listener's recorded sequences and the capture to distinguish outbound loss from a blocked reply. During a long-running probe, apply the restriction in an elevated guest shell.

```powershell
& $control apply $enrolled
& $control status $enrolled
```

Compare peer packets before and after the confirmed readback timestamp. While restricted, check new connections and run the unenrolled control from its separate path. For an inbound trial, initiate a new flow or maintain an established flow from the peer to the guest listener. Record the state of unrelated firewall policy and the outcomes for all four ALE layers.

Use `pktmon start --capture --file-name wfp-lab.etl` and `pktmon stop` on a Windows peer when appropriate to the lab topology. Verify capture completeness and isolate test traffic before preserving artifacts. TCP and UDP fixtures cover transport trajectories. Use controlled HTTP/2, WebSocket and QUIC fixtures for the corresponding release tests in [Test strategy](../../TEST_STRATEGY.md).

## Remove the test restriction

```powershell
& $control remove $enrolled
& $control status $enrolled  # Expected exit code 3 after removal
```

Keep the enrolled file at the original path until cleanup completes. Verify the peer receives traffic again and the control is unaffected. Revert the VM checkpoint to discard lab-owned metadata and fixtures. The readback verifies WFP configuration. It cannot establish the outcome of a packet on the wire.

[Packet Monitor commands](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon)
## Validate fixture and interop

Run ./scripts/test-wfp-fixture.ps1 after a Release build for the local loopback smoke tests. From an x64 Visual Studio developer shell with the Windows SDK installed, run cl.exe /nologo /Zs /std:c++17 tests/AppGuard.WfpLab/wfp-layout.cpp to check the SDK ABI. Neither command installs filters.
