using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using AppGuard.Core;
using AppGuard.Network;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace AppGuard.Service;

internal static partial class InstalledFaultLab
{
    private static readonly ProtectionPolicy Baseline = new(
        new Guid("ad0b7a1b-5ca0-4898-acac-a9d5a213146b"), "installed-fault-fixture", 1,
        [], [], TimeSpan.FromSeconds(30), ShutdownMode.Disabled);

    internal static void Provision(string stage)
    {
        Validate(stage);
        var checkpoint = Checkpoint(stage);
        checkpoint.Provision();
        checkpoint.Commit(Baseline, Baseline with { Revision = 2, EvidenceLifetime = TimeSpan.FromSeconds(45) });
        ReadPolicy(stage);
    }

    internal static void ReadPolicy(string stage)
    {
        Validate(stage);
        var policy = Checkpoint(stage).Load();
        if (policy.Revision != 2 || policy.EvidenceLifetime != TimeSpan.FromSeconds(45))
            throw new InvalidOperationException("The durable fault checkpoint does not contain the committed revision.");
        Console.WriteLine("Protected checkpoint readback: revision 2, lifetime 45 seconds.");
    }

    internal static void VerifyAcl(string stage)
    {
        Validate(stage);
        using var identity = WindowsIdentity.GetCurrent();
        using var restricted = IpcLab.CreateNonAdministrator(identity.AccessToken);
        WindowsIdentity.RunImpersonated(restricted, () =>
        {
            nint scm = OpenSCManager(null, null, 1);
            if (scm == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
            try
            {
                // Query status works. Configuration, start, stop, delete and DACL edits are tested separately.
                nint query = OpenService(scm, ServiceName(stage), 4);
                if (query == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
                _ = CloseServiceHandle(query);
                foreach (uint access in new uint[] { 2, 16, 32, 0x10000, 0x40000 })
                {
                    nint denied = OpenService(scm, ServiceName(stage), access);
                    int result = Marshal.GetLastPInvokeError();
                    if (denied != 0) _ = CloseServiceHandle(denied);
                    if (denied != 0 || result != 5) throw new InvalidOperationException("The restricted token received a service mutation right.");
                }
            }
            finally { _ = CloseServiceHandle(scm); }

            foreach (string file in new[] { Path.Combine(stage, "AppGuard.Service.exe"), Path.Combine(stage, "AppGuard.Service.dll"),
                Path.Combine(stage, "State", "policy-checkpoint.json") })
            {
                bool denied = false;
                try { using var _ = File.Open(file, FileMode.Open, FileAccess.Write, FileShare.ReadWrite); }
                catch (UnauthorizedAccessException) { denied = true; }
                if (!denied) throw new InvalidOperationException("The restricted token could open installed code or policy for writing.");
            }
        });
        Console.WriteLine("Restricted SCM token could query status and was denied every service mutation and installed code/policy write.");
    }

    internal static void CheckBootCompatibility(string stage)
    {
        Validate(stage);
        string enrolled = Path.Combine(stage, "Enrolled", "AppGuard.WfpLab.exe");
        var store = new WfpRestrictionStore();
        foreach (var result in store.CheckBootFilterCompatibility(enrolled))
            Console.WriteLine(FormattableString.Invariant($"Boot-time ALE preflight {result.Layer}: WFP status 0x{result.Status:X8}. Transaction discarded."));
        if (!store.IsRestrictionInstalled(enrolled))
            throw new InvalidOperationException("The original WFP restriction was not present after the preflight.");
    }

    internal static void RestoreBootLab(string stage)
    {
        Validate(stage);
        string marker = Path.Combine(stage, "State", "boot-test-armed");
        if (!File.Exists(marker))
        {
            Record(stage, "Boot recovery task verified its launch; no armed trial needed restoration.");
            return;
        }
        RestoreBootLabAsync(stage).GetAwaiter().GetResult();
    }

    internal static void RemoveBootLabFilters(string stage)
    {
        Validate(stage);
        new WfpRestrictionStore().SetBootLabRestriction(Path.Combine(stage, "Enrolled", "AppGuard.WfpLab.exe"), false);
        Console.WriteLine("Owned boot-time fixture filters verified absent.");
    }

    internal static void RestrictFixtureExecution(string stage)
    {
        Validate(stage);
        var serviceSid = (SecurityIdentifier)new NTAccount("NT SERVICE", ServiceName(stage)).Translate(typeof(SecurityIdentifier));
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        string image = Path.Combine(stage, "Enrolled", "AppGuard.WfpLab.exe");
        var file = new FileInfo(image);
        if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("The enrolled file is a reparse point.");
        var security = new FileSecurity();
        security.SetOwner(administrators);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const FileSystemRights maintenance = FileSystemRights.FullControl & ~FileSystemRights.ExecuteFile;
        security.AddAccessRule(new FileSystemAccessRule(administrators, maintenance, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(system, maintenance, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(serviceSid, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
        file.SetAccessControl(security);
        var readback = file.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var rules = readback.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
        if (!readback.AreAccessRulesProtected || !administrators.Equals(readback.GetOwner(typeof(SecurityIdentifier))) ||
            rules.Count != 3 || rules.Cast<FileSystemAccessRule>().Any(rule => rule.IsInherited || rule.AccessControlType != AccessControlType.Allow) ||
            rules.Cast<FileSystemAccessRule>().Where(rule => (rule.FileSystemRights & FileSystemRights.ExecuteFile) != 0)
                .Select(rule => rule.IdentityReference).SingleOrDefault()?.Equals(serviceSid) != true)
            throw new InvalidOperationException("The service-only executable ACL could not be verified.");
        Console.WriteLine("Enrolled executable ACL verified: execute access is scoped to the lab service SID.");
    }

    internal static async Task AttemptDirectBootLaunchAsync(string stage)
    {
        Validate(stage);
        using var identity = WindowsIdentity.GetCurrent();
        var serviceSid = (SecurityIdentifier)new NTAccount("NT SERVICE", ServiceName(stage)).Translate(typeof(SecurityIdentifier));
        if (!identity.IsSystem || identity.Groups?.Contains(serviceSid) != false)
            throw new InvalidOperationException("The direct-launch attempt requires the separate SYSTEM task token.");

        string before = BfeState();
        string result = "unverified";
        if (before == "1")
        {
            try
            {
                result = await ProbeFixtureAsync(Path.Combine(stage, "Enrolled", "AppGuard.WfpLab.exe"), CancellationToken.None)
                    .ConfigureAwait(false);
            }
            catch (Win32Exception error) when (error.NativeErrorCode == 5) { result = "execute-denied"; }
        }
        string evidence = $"Direct pre-BFE launch: BFE before={before} after={BfeState()}; separate System task; result={result}.";
        string file = Path.Combine(stage, "State", "direct-boot-result.txt");
        File.WriteAllText(file + ".tmp", evidence);
        File.Move(file + ".tmp", file);
    }

    internal static void FlushRegistration(string stage)
    {
        Validate(stage);
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + ServiceName(stage), writable: true)
            ?? throw new InvalidOperationException("The SCM registry key is missing.");
        int result = RegFlushKey(key.Handle);
        if (result != 0) throw new Win32Exception(result);
        Console.WriteLine("SCM registration hive flush acknowledged before abrupt power-off.");
        // This is an explicit fault-lab setup barrier after staging binaries, policy, and WFP objects.
        using var volume = OpenVolume(@"\\.\C:", 0x40000000, 3, 0, 3, 0, 0);
        if (volume.IsInvalid || !FlushFileBuffers(volume)) throw new Win32Exception(Marshal.GetLastPInvokeError());
        Console.WriteLine("Guest system volume flush acknowledged before abrupt power-off.");
    }

    internal static void RunService(string stage)
    {
        Validate(stage);
        string serviceName = ServiceName(stage);
        RunServiceHost(serviceName, token => ObserveAsync(stage, serviceName, token),
            error => Record(stage, $"Service failure ({error.GetType().Name})."));
    }

    internal static unsafe void RunServiceHost(string serviceName, Func<CancellationToken, Task> run, Action<Exception>? log = null)
    {
        ServiceMain main = (_, _) => Serve(serviceName, run, log);
        fixed (char* name = serviceName)
        {
            ServiceEntry* entries = stackalloc ServiceEntry[2];
            entries[0] = new() { Name = (nint)name, Main = Marshal.GetFunctionPointerForDelegate(main) };
            entries[1] = default;
            if (!StartServiceCtrlDispatcher(entries)) throw new Win32Exception(Marshal.GetLastPInvokeError());
        }
        GC.KeepAlive(main);
    }

    internal static async Task SetHostPolicyServiceStateAsync(bool running)
    {
        nint manager = OpenSCManager(null, null, 1);
        if (manager == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
        try
        {
            nint service = OpenService(manager, AppGuard.Contracts.HostCountryPolicy.ServiceName, 0x0034);
            if (service == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
            try
            {
                if (!QueryServiceStatus(service, out var status)) throw new InvalidOperationException("AppGuard service state is unavailable.");
                uint expected = running ? 4u : 1u;
                if (status.State == expected) return;
                if (running)
                {
                    if (status.State != 2 && !StartService(service, 0, 0))
                        throw new Win32Exception(Marshal.GetLastPInvokeError());
                }
                else if (status.State != 3 && !ControlService(service, 1, out _))
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
                }
                await WaitForServiceAsync(service, expected, CancellationToken.None).ConfigureAwait(false);
            }
            finally { _ = CloseServiceHandle(service); }
        }
        finally { _ = CloseServiceHandle(manager); }
    }

    private static void Serve(string name, Func<CancellationToken, Task> run, Action<Exception>? log)
    {
        using var stop = new CancellationTokenSource();
        Handler handler = (control, _, _, _) =>
        {
            if (control is 1 or 5) stop.Cancel();
            return 0;
        };
        nint handle = RegisterServiceCtrlHandlerEx(name, Marshal.GetFunctionPointerForDelegate(handler), 0);
        if (handle == 0) return;
        var status = new ServiceStatus { Type = 16, State = 4, Accepted = 5 }; // Own process, running, stop/shutdown.
        if (!SetServiceStatus(handle, in status)) return;
        try { run(stop.Token).GetAwaiter().GetResult(); }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception error)
        {
            status.ExitCode = 1064;
            try { log?.Invoke(error); }
            catch (IOException) { }
        }
        finally
        {
            status.State = 1;
            status.Accepted = 0;
            _ = SetServiceStatus(handle, in status);
            GC.KeepAlive(handler);
        }
    }

    private static async Task ObserveAsync(string stage, string serviceName, CancellationToken token)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var serviceSid = (SecurityIdentifier)new NTAccount("NT SERVICE", serviceName).Translate(typeof(SecurityIdentifier));
        if (!identity.IsSystem || identity.Groups?.Contains(serviceSid) != true)
            throw new InvalidOperationException("The service token lacks its expected SCM identity.");
        var snapshot = Checkpoint(stage).Load();
        Record(stage, FormattableString.Invariant($"SCM token verified: LocalSystem, expected service SID present, process {Environment.ProcessId}. Checkpoint revision={snapshot.Revision} lifetime={(int)snapshot.EvidenceLifetime.TotalSeconds}."));
        string enrolled = Path.Combine(stage, "Enrolled", "AppGuard.WfpLab.exe");
        bool managedReboot = File.Exists(Path.Combine(stage, "State", "managed-reboot-test"));
        bool guardLaunch = managedReboot || File.Exists(Path.Combine(stage, "State", "guard-installed-launch"));
        bool canVerify = !managedReboot;
        var gate = new RestrictionLaunchGate(() => canVerify && BfeState() == "4" &&
            new WfpRestrictionStore().IsRestrictionInstalled(enrolled));
        if (managedReboot)
        {
            string result = await ProbeThroughGateAsync(gate, enrolled, token).ConfigureAwait(false);
            Record(stage, $"Managed startup request before first readback: result={result}.");
            if (result != "launch-refused") throw new InvalidOperationException("A managed launch escaped the startup gate.");
            canVerify = true;
            for (int attempt = 0; attempt < 100 && BfeState() != "4"; attempt++)
                await Task.Delay(250, token).ConfigureAwait(false);
        }
        if (File.Exists(Path.Combine(stage, "State", "boot-test-armed")))
            await ProbeBeforeBfeAsync(stage, enrolled, guardLaunch ? gate : null, token).ConfigureAwait(false);
        if (guardLaunch && !managedReboot)
        {
            string denied = await ProbeThroughGateAsync(gate, enrolled, token).ConfigureAwait(false);
            string control = await ProbeFixtureAsync(Path.Combine(stage, "Control", "AppGuard.WfpLab.exe"), token).ConfigureAwait(false);
            Record(stage, $"Managed post-start probe: BFE={BfeState()}; enrolled={denied}; control={control}.");
        }
        for (int attempt = 1; attempt <= 8; attempt++)
        {
            string before = BfeState();
            string result = guardLaunch
                ? await ProbeThroughGateAsync(gate, enrolled, token).ConfigureAwait(false)
                : await ProbeFixtureAsync(enrolled, token).ConfigureAwait(false);
            string after = BfeState();
            Record(stage, FormattableString.Invariant($"Boot or recovery probe {attempt}: BFE before={before} after={after}; result={result}."));
            if (result == "three-echoes") throw new InvalidOperationException("The enrolled fixture reached the peer.");
            await Task.Delay(350, token).ConfigureAwait(false);
        }
        if (managedReboot)
        {
            string control = await ProbeFixtureAsync(Path.Combine(stage, "Control", "AppGuard.WfpLab.exe"), token).ConfigureAwait(false);
            Record(stage, $"Managed reboot control: BFE={BfeState()}; result={control}.");
        }
        string request = Path.Combine(stage, "State", "bfe-recovery-request");
        string accessCheck = Path.Combine(stage, "State", "bfe-access-check");
        string arm = Path.Combine(stage, "State", "boot-arm-request");
        string? performanceRequest = File.Exists(Path.Combine(stage, "State", "performance-fixture"))
            ? Path.Combine(stage, "State", "performance-request")
            : null;
        while (!token.IsCancellationRequested)
        {
            if (performanceRequest is not null && File.Exists(performanceRequest))
            {
                File.Delete(performanceRequest);
                var elapsed = Stopwatch.StartNew();
                string result = await ProbeThroughGateAsync(gate, enrolled, token).ConfigureAwait(false);
                double milliseconds = elapsed.Elapsed.TotalMilliseconds;
                string control = await ProbeFixtureAsync(Path.Combine(stage, "Control", "AppGuard.WfpLab.exe"), token).ConfigureAwait(false);
                Record(stage, FormattableString.Invariant($"PERF event result={result}/{control} ms={milliseconds:F3}"));
            }
            if (File.Exists(arm))
            {
                File.Delete(arm);
                ArmBootWindow(stage, enrolled);
            }
            if (File.Exists(request))
            {
                File.Delete(request);
                await TryBfeRecoveryAsync(stage, enrolled, token).ConfigureAwait(false);
            }
            if (File.Exists(accessCheck))
            {
                File.Delete(accessCheck);
                nint manager = OpenSCManager(null, null, 1);
                if (manager == 0)
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
                try { RecordBfeCapabilities(stage, manager); }
                finally { _ = CloseServiceHandle(manager); }
                Record(stage, "Read-only BFE access check finished.");
            }
            await Task.Delay(300, token).ConfigureAwait(false);
        }
    }

    private static void ArmBootWindow(string stage, string enrolled)
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\BFE", writable: true);
        if (key?.GetValue("Start") is not 2 || BfeState() != "4")
            throw new InvalidOperationException("The boot experiment requires BFE Running and its original automatic startup.");
        var store = new WfpRestrictionStore();
        store.SetBootLabRestriction(enrolled, true);
        string marker = Path.Combine(stage, "State", "boot-test-armed");
        using (var guard = new FileStream(marker, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
        {
            guard.WriteByte(1);
            guard.Flush(flushToDisk: true);
        }
        try
        {
            SetBfeStartAndFlush(key, 4);
            Record(stage, "One-boot BFE window armed through SCM; current BFE remains Running.");
        }
        catch
        {
            RestoreBootLab(stage);
            throw;
        }
    }

    private static async Task ProbeBeforeBfeAsync(string stage, string enrolled, RestrictionLaunchGate? gate, CancellationToken token)
    {
        string control = Path.Combine(stage, "Control", "AppGuard.WfpLab.exe");
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(25));
            string controlResult = "unverified";
            while (BfeState() == "1" && !deadline.IsCancellationRequested)
            {
                controlResult = await ProbeFixtureAsync(control, deadline.Token).ConfigureAwait(false);
                if (controlResult == "three-echoes") break;
                await Task.Delay(300, deadline.Token).ConfigureAwait(false);
            }
            string before = BfeState();
            string enrolledResult = before == "1" && controlResult == "three-echoes"
                ? gate is null ? await ProbeFixtureAsync(enrolled, deadline.Token).ConfigureAwait(false)
                    : await ProbeThroughGateAsync(gate, enrolled, deadline.Token).ConfigureAwait(false)
                : "unverified";
            Record(stage, $"Pre-BFE traffic: BFE before={before} after={BfeState()}; enrolled={enrolledResult}; control={controlResult}.");
            if (File.Exists(Path.Combine(stage, "State", "test-direct-boot-launch")))
                await RunDirectTaskAsync(stage, deadline.Token).ConfigureAwait(false);
        }
        catch (Exception error) when (error is OperationCanceledException or TimeoutException or InvalidOperationException)
        {
            Record(stage, $"Pre-BFE traffic was inconclusive ({error.GetType().Name}).");
        }
        finally { await RestoreBootLabAsync(stage).ConfigureAwait(false); }
    }

    private static async Task RunDirectTaskAsync(string stage, CancellationToken token)
    {
        string name = "AppGuardBootDirect" + stage[^32..];
        using var task = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"),
            $"/Run /TN {name}") { UseShellExecute = false, CreateNoWindow = true })
            ?? throw new InvalidOperationException("Could not trigger the independent launch attempt.");
        await task.WaitForExitAsync(token).ConfigureAwait(false);
        if (task.ExitCode != 0) throw new InvalidOperationException("Task Scheduler did not start the direct probe.");
        string result = Path.Combine(stage, "State", "direct-boot-result.txt");
        while (!File.Exists(result)) await Task.Delay(100, token).ConfigureAwait(false);
        Record(stage, File.ReadAllText(result));
    }

    private static async Task RestoreBootLabAsync(string stage)
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\BFE", writable: true)
            ?? throw new InvalidOperationException("The BFE configuration key is missing.");
        if (key.GetValue("Start") is 4) SetBfeStartAndFlush(key, 2);
        if (key.GetValue("Start") is not 2) throw new InvalidOperationException("The original automatic BFE configuration could not be verified.");
        nint manager = OpenSCManager(null, null, 1);
        if (manager == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
        try
        {
            nint bfe = OpenService(manager, "BFE", 0x14);
            if (bfe == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
            try
            {
                if (!QueryServiceStatus(bfe, out var status)) throw new InvalidOperationException("Cannot read BFE state for restoration.");
                if (status.State == 1 && !StartService(bfe, 0, 0))
                {
                    int error = Marshal.GetLastPInvokeError();
                    if (error != 1056) throw new Win32Exception(error);
                }
                await WaitForServiceAsync(bfe, 4, CancellationToken.None).ConfigureAwait(false);
            }
            finally { _ = CloseServiceHandle(bfe); }
        }
        finally { _ = CloseServiceHandle(manager); }
        File.Delete(Path.Combine(stage, "State", "boot-test-armed"));
        Record(stage, "BFE Automatic startup and Running state restored through SCM.");
    }

    private static void SetBfeStartAndFlush(RegistryKey key, uint start)
    {
        nint manager = OpenSCManager(null, null, 1);
        if (manager == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
        try
        {
            nint bfe = OpenService(manager, "BFE", 2);
            if (bfe == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
            try
            {
                const uint noChange = uint.MaxValue;
                if (!ChangeServiceConfig(bfe, noChange, start, noChange, 0, 0, 0, 0, 0, 0, 0))
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
                int result = RegFlushKey(key.Handle);
                if (result != 0) throw new Win32Exception(result);
            }
            finally { _ = CloseServiceHandle(bfe); }
        }
        finally { _ = CloseServiceHandle(manager); }
    }

    private static async Task TryBfeRecoveryAsync(string stage, string enrolled, CancellationToken token)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\BFE");
            if (key?.GetValue("Start") is not (2 or 3))
                throw new InvalidOperationException("BFE is not configured for SCM restart.");
            nint manager = OpenSCManager(null, null, 1);
            if (manager == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
            try
            {
                RecordBfeCapabilities(stage, manager);
                // Acquire the documented query, start and stop rights together before attempting an outage.
                nint bfe = OpenService(manager, "BFE", 0x34);
                if (bfe == 0)
                {
                    int error = Marshal.GetLastPInvokeError();
                    Record(stage, FormattableString.Invariant($"System SCM declined BFE query/start/stop access (Win32 {error}); state={BfeState()}."));
                    return;
                }
                try { await ExerciseBfeAsync(stage, enrolled, bfe, token).ConfigureAwait(false); }
                finally { _ = CloseServiceHandle(bfe); }
            }
            finally { _ = CloseServiceHandle(manager); }
        }
        catch (Exception error) when (error is IOException or Win32Exception or InvalidOperationException or TimeoutException)
        {
            Record(stage, $"BFE recovery fixture incomplete ({error.GetType().Name}).");
        }
        finally { Record(stage, "System BFE recovery attempt finished."); }
    }

    private static void RecordBfeCapabilities(string stage, nint manager)
    {
        (string Name, uint Access)[] rights =
        [
            ("query configuration", 1), ("change configuration", 2),
            ("query status", 4), ("start", 16), ("stop", 32),
            ("read service DACL", 0x00020000), ("change service DACL", 0x00040000)
        ];
        foreach (var right in rights)
        {
            nint service = OpenService(manager, "BFE", right.Access);
            if (service == 0)
            {
                int error = Marshal.GetLastPInvokeError();
                Record(stage, FormattableString.Invariant($"LocalSystem BFE capability {right.Name}: SCM Win32 {error}."));
                continue;
            }
            try
            {
                Record(stage, $"LocalSystem BFE capability {right.Name}: granted.");
                if (right.Access == 1 && QueryServiceConfig2(service, 12, out uint protection, sizeof(uint), out _))
                    Record(stage, FormattableString.Invariant($"BFE SCM launch protection value: {protection}."));
                if (right.Access == 4 && QueryServiceStatus(service, out var status))
                    Record(stage, FormattableString.Invariant($"BFE SCM state={status.State}; accepts STOP={(status.Accepted & 1) != 0}."));
            }
            finally { _ = CloseServiceHandle(service); }
        }
    }

    private static async Task ExerciseBfeAsync(string stage, string enrolled, nint bfe, CancellationToken token)
    {
        var restrictions = new WfpRestrictionStore();
        if (!restrictions.IsRestrictionInstalled(enrolled) || !QueryServiceStatus(bfe, out var initial) || initial.State != 4)
            throw new InvalidOperationException("The expected enrolled block and BFE Running state are required.");
        if (!ControlService(bfe, 1, out _))
        {
            int error = Marshal.GetLastPInvokeError();
            Record(stage, FormattableString.Invariant($"System SCM rejected BFE stop (Win32 {error}); state={BfeState()}."));
            return;
        }

        string control = Path.Combine(stage, "Control", "AppGuard.WfpLab.exe");
        bool restored = false;
        try
        {
            await WaitForServiceAsync(bfe, 1, token).ConfigureAwait(false);
            Record(stage, "System SCM verified BFE Stopped.");
            string before = BfeState();
            string enrolledResult = await ProbeFixtureAsync(enrolled, token).ConfigureAwait(false);
            string controlResult = await ProbeFixtureAsync(control, token).ConfigureAwait(false);
            Record(stage, $"Stopped-BFE traffic: BFE before={before} after={BfeState()}; enrolled={enrolledResult}; control={controlResult}.");
        }
        finally
        {
            // Restore the engine even when an operation or the service shutdown token interrupts a probe.
            restored = await RestoreBfeAsync(stage, bfe).ConfigureAwait(false);
        }
        if (!restored) throw new InvalidOperationException("BFE restoration was not verified.");
        string recoveredBefore = BfeState();
        string recovered = await ProbeFixtureAsync(enrolled, token).ConfigureAwait(false);
        string recoveredControl = await ProbeFixtureAsync(control, token).ConfigureAwait(false);
        bool restrictionInstalled = restrictions.IsRestrictionInstalled(enrolled);
        Record(stage, $"Recovered-BFE traffic: BFE before={recoveredBefore} after={BfeState()}; enrolled={recovered}; control={recoveredControl}; owned filter readback={restrictionInstalled}.");
    }

    private static async Task<bool> RestoreBfeAsync(string stage, nint bfe)
    {
        try
        {
            if (QueryServiceStatus(bfe, out var status) && status.State is not 4 and not 2)
            {
                await WaitForServiceAsync(bfe, 1, CancellationToken.None).ConfigureAwait(false);
                if (!StartService(bfe, 0, 0) && Marshal.GetLastPInvokeError() != 1056)
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
            }
            await WaitForServiceAsync(bfe, 4, CancellationToken.None).ConfigureAwait(false);
            Record(stage, "System SCM verified BFE Running after the stop.");
            return true;
        }
        catch (Exception error) when (error is Win32Exception or TimeoutException or InvalidOperationException)
        {
            Record(stage, $"System SCM could not verify BFE restoration ({error.GetType().Name}).");
            return false;
        }
    }

    private static async Task WaitForServiceAsync(nint handle, uint expected, CancellationToken token)
    {
        for (int i = 0; i < 100; i++)
        {
            if (!QueryServiceStatus(handle, out var status)) throw new InvalidOperationException("Windows service state is unknown.");
            if (status.State == expected) return;
            await Task.Delay(250, token).ConfigureAwait(false);
        }
        throw new TimeoutException("The Windows service did not reach the requested state.");
    }

    private static async Task<string> ProbeFixtureAsync(string image, CancellationToken token)
    {
        using var child = StartFixture(image);
        return await ReadFixtureResultAsync(child, token).ConfigureAwait(false);
    }

    private static async Task<string> ProbeThroughGateAsync(RestrictionLaunchGate gate, string image, CancellationToken token)
    {
        using var child = await gate.TryLaunchAsync(() => Task.FromResult(StartFixture(image))).ConfigureAwait(false);
        return child is null ? "launch-refused" : await ReadFixtureResultAsync(child, token).ConfigureAwait(false);
    }

    private static Process StartFixture(string image)
    {
        var info = new ProcessStartInfo(image, "probe tcp 192.0.2.20 52000 3 100")
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        return Process.Start(info) ?? throw new InvalidOperationException("Could not start the recovery probe.");
    }

    private static async Task<string> ReadFixtureResultAsync(Process child, CancellationToken token)
    {
        await child.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(8), token).ConfigureAwait(false);
        string stdout = await child.StandardOutput.ReadToEndAsync(token).ConfigureAwait(false);
        string stderr = await child.StandardError.ReadToEndAsync(token).ConfigureAwait(false);
        if (child.ExitCode == 2 && stdout.Length == 0 &&
            stderr.Contains("access permissions", StringComparison.OrdinalIgnoreCase)) return "explicit-denial";
        if (child.ExitCode == 0 && Enumerable.Range(1, 3).All(value => stdout.Contains($" Confirmed {value}", StringComparison.Ordinal)))
            return "three-echoes";
        return "unverified";
    }

    private static string BfeState()
    {
        nint manager = OpenSCManager(null, null, 1);
        if (manager == 0) return "unknown";
        try
        {
            nint bfe = OpenService(manager, "BFE", 4);
            if (bfe == 0) return "unknown";
            try { return QueryServiceStatus(bfe, out var status) ? status.State.ToString(CultureInfo.InvariantCulture) : "unknown"; }
            finally { _ = CloseServiceHandle(bfe); }
        }
        finally { _ = CloseServiceHandle(manager); }
    }

    private static void Validate(string stage)
    {
        if (!WatchdogLab.IsLabStage(stage)) throw new ArgumentException("Invalid installed service fixture stage.", nameof(stage));
    }

    private static string ServiceName(string stage) => "AppGuardFault" + stage[^32..];
    private static PolicyCheckpoint Checkpoint(string stage) => new(Path.Combine(stage, "State"), Baseline);
    private static void Record(string stage, string message) =>
        File.AppendAllText(Path.Combine(stage, "State", "installed-service.txt"), $"{DateTimeOffset.UtcNow:O} {message}{Environment.NewLine}");

    private delegate void ServiceMain(uint argc, nint argv);
    private delegate uint Handler(uint control, uint eventType, nint eventData, nint context);
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceEntry { public nint Name; public nint Main; }
    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus { public uint Type, State, Accepted, ExitCode, SpecificCode, CheckPoint, WaitHint; }

    [LibraryImport("advapi32.dll", EntryPoint = "StartServiceCtrlDispatcherW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool StartServiceCtrlDispatcher(ServiceEntry* table);
    [LibraryImport("advapi32.dll", EntryPoint = "RegisterServiceCtrlHandlerExW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint RegisterServiceCtrlHandlerEx(string name, nint handler, nint context);
    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetServiceStatus(nint handle, in ServiceStatus status);
    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial nint OpenSCManager(string? server, string? database, uint access);
    [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial nint OpenService(nint manager, string name, uint access);
    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(nint handle);
    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryServiceStatus(nint handle, out ServiceStatus status);
    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ControlService(nint service, uint control, out ServiceStatus status);
    [LibraryImport("advapi32.dll", EntryPoint = "StartServiceW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool StartService(nint service, uint argc, nint argv);
    [LibraryImport("advapi32.dll", EntryPoint = "ChangeServiceConfigW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ChangeServiceConfig(nint service, uint type, uint start, uint error,
        nint binary, nint group, nint tag, nint dependencies, nint user, nint password, nint displayName);
    [LibraryImport("advapi32.dll", EntryPoint = "QueryServiceConfig2W", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryServiceConfig2(nint service, uint level, out uint value, uint size, out uint bytesNeeded);
    [LibraryImport("advapi32.dll")]
    private static partial int RegFlushKey(SafeRegistryHandle key);
    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial SafeFileHandle OpenVolume(string path, uint access, uint share, nint security, uint disposition, uint flags, nint template);
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool FlushFileBuffers(SafeFileHandle file);
}
