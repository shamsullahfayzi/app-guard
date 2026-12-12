using System.Buffers.Binary;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using AppGuard.Contracts;
using AppGuard.Core;
using AppGuard.Infrastructure;
using AppGuard.Network;
using Microsoft.Win32.SafeHandles;

namespace AppGuard.Service;

internal static partial class IpcLab
{
    internal static async Task RunAsync(string enrolled, string? hardeningDirectory = null)
    {
        var restrictions = new WfpRestrictionStore();
        CheckDenies();
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException("The lab requires an elevated administrator token.");
        using var restricted = CreateNonAdministrator(identity.AccessToken);
        string name = "AppGuard.Policy.Lab." + Guid.NewGuid().ToString("N");
        bool hardened = hardeningDirectory is not null;
        using var server = new LocalPolicyPipe(name, hardened ? PolicyPipeAccess.AdministratorsOnly : PolicyPipeAccess.SharedLab);
        string statusName = name + ".Status";
        using var statusServer = hardened ? new LocalPolicyPipe(statusName, PolicyPipeAccess.ReadOnly) : null;
        var initial = new ProtectionPolicy(Guid.NewGuid(), "ipc-lab-fixture", 1, [], [], TimeSpan.FromSeconds(30), ShutdownMode.Disabled);
        var checkpoint = hardeningDirectory is null ? null : new PolicyCheckpoint(hardeningDirectory, initial);
        checkpoint?.Provision();
        var state = new IpcPolicyState(checkpoint?.Load() ?? initial, checkpoint);

        // Try opening the pipe with WRITE_DAC under a real Windows token with Administrators disabled.
        int aclError = WindowsIdentity.RunImpersonated(restricted, () =>
        {
            using var handle = OpenPipe(name, 0x00040000);
            return handle.IsInvalid ? Marshal.GetLastPInvokeError() : 0;
        });
        if (aclError != 5) throw new InvalidOperationException("The pipe did not reject unauthorized WRITE_DAC.");
        Console.WriteLine("Restricted Windows token denied pipe ACL modification.");

        var query = PolicyPipeProtocol.Encode(new PolicyRequest(1, "status", null, null));
        var update = PolicyPipeProtocol.Encode(new PolicyRequest(1, "setEvidenceLifetime", 1, 45));
        await ExpectAsync(query, "ok", initial, null).ConfigureAwait(false);
        await ExpectAsync(query, "ok", initial, restricted, hardened).ConfigureAwait(false);
        Console.WriteLine("Restricted caller could read the bounded status.");
        if (hardened)
        {
            int connectError = WindowsIdentity.RunImpersonated(restricted, () =>
            {
                using var handle = OpenPipe(name, 0x0012008B);
                return handle.IsInvalid ? Marshal.GetLastPInvokeError() : 0;
            });
            if (connectError != 5) throw new InvalidOperationException("Restricted caller reached the administrator pipe.");
            await ExpectAsync(update, "denied", initial, null, true).ConfigureAwait(false);
            await ExpectAsync(update, "denied", initial, restricted, true).ConfigureAwait(false);
            Console.WriteLine("Kernel rejected restricted access to the administrator pipe. The status pipe rejected mutations from both tokens.");

            using var stallDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            var stalled = statusServer!.ServeOnceAsync(state.Dispatch, stallDeadline.Token);
            using (var idle = WindowsIdentity.RunImpersonated(restricted, () => Connect(statusName)))
            {
                await ExpectAsync(query, "ok", initial, null).ConfigureAwait(false);
                if (stalled.IsCompleted) throw new InvalidOperationException("The status client did not remain connected during the administrator request.");
                await stalled.ConfigureAwait(false);
            }
            await ExpectAsync(query, "ok", initial, restricted, true).ConfigureAwait(false);
            Console.WriteLine("A stalled restricted status client could not delay the administrator pipe. The status pipe accepted a new caller after its deadline.");
        }
        else
        {
            await ExpectAsync(update, "denied", initial, restricted).ConfigureAwait(false);
            Console.WriteLine("Restricted caller could not change policy. Revision 1 and all four WFP filters stayed in place.");
        }

        (string Label, byte[] Frame)[] malformed =
        [
            ("invalid JSON", PolicyPipeProtocol.Frame("{"u8)),
            ("duplicate member", PolicyPipeProtocol.Frame("""{"version":1,"version":1,"operation":"status"}"""u8)),
            ("unknown member", PolicyPipeProtocol.Frame("""{"version":1,"operation":"status","isAdministrator":true}"""u8)),
            ("missing revision", PolicyPipeProtocol.Frame("""{"version":1,"operation":"setEvidenceLifetime","evidenceLifetimeSeconds":45}"""u8)),
            ("unsupported version", PolicyPipeProtocol.Encode(new PolicyRequest(2, "setEvidenceLifetime", 1, 45))),
            ("unknown operation", PolicyPipeProtocol.Encode(new PolicyRequest(1, "replacePolicy", 1, 45))),
            ("out-of-range lifetime", PolicyPipeProtocol.Encode(new PolicyRequest(1, "setEvidenceLifetime", 1, 301))),
            ("wrong member type", PolicyPipeProtocol.Frame("""{"version":1,"operation":"setEvidenceLifetime","expectedRevision":1,"evidenceLifetimeSeconds":"45"}"""u8)),
            ("trailing JSON", PolicyPipeProtocol.Frame("""{"version":1,"operation":"status"} {}"""u8)),
            ("trailing frame bytes", [.. update, 0]),
            ("truncated frame", update[..^1]),
            ("oversized frame", OversizedFrame())
        ];
        foreach (var item in malformed)
        {
            await ExpectAsync(item.Frame, "invalid", initial, null).ConfigureAwait(false);
            Console.WriteLine($"Rejected {item.Label}. Policy and WFP readback verified.");
        }

        if (checkpoint is not null)
        {
            string checkpointPath = Path.Combine(hardeningDirectory!, "policy-checkpoint.json");
            bool writeDenied = WindowsIdentity.RunImpersonated(restricted, () =>
            {
                try { using var _ = File.Open(checkpointPath, FileMode.Open, FileAccess.Write, FileShare.Read); return false; }
                catch (UnauthorizedAccessException) { return true; }
            });
            if (!writeDenied) throw new InvalidOperationException("The restricted token could write the checkpoint.");
            using (File.Open(checkpointPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                await ExpectAsync(update, "storageUnavailable", initial, null).ConfigureAwait(false);
                if (checkpoint.Load() != initial) throw new InvalidOperationException("The failed disk commit altered the checkpoint.");
            }
            if (Directory.EnumerateFiles(hardeningDirectory!, "policy-*.tmp").Any())
                throw new InvalidOperationException("Staged checkpoint was left behind after the failed update.");
            Console.WriteLine("Restricted checkpoint write was denied. A real sharing violation preserved both the old disk checkpoint and current policy.");
        }
        await ExpectAsync(update, "updated", initial with { Revision = 2, EvidenceLifetime = TimeSpan.FromSeconds(45) }, null).ConfigureAwait(false);
        await ExpectAsync(update, "conflict", state.Current, null).ConfigureAwait(false);
        await ExpectAsync(query, "ok", state.Current, restricted, hardened).ConfigureAwait(false);
        if (checkpoint is not null)
        {
            string checkpointPath = Path.Combine(hardeningDirectory!, "policy-checkpoint.json");
            if (new PolicyCheckpoint(hardeningDirectory!, initial).Load() != state.Current)
                throw new InvalidOperationException("Checkpoint reopen did not recover the committed policy.");
            byte[] committed = File.ReadAllBytes(checkpointPath);
            try
            {
                File.WriteAllBytes(checkpointPath, "invalid synthetic checkpoint"u8.ToArray());
                bool refused = false;
                try { _ = new PolicyCheckpoint(hardeningDirectory!, initial).Load(); }
                catch (System.Text.Json.JsonException) { refused = true; }
                if (!refused) throw new InvalidOperationException("A corrupt checkpoint became active.");
                CheckDenies();
            }
            finally { File.WriteAllBytes(checkpointPath, committed); }
            if (checkpoint.Load() != state.Current) throw new InvalidOperationException("The restored fixture checkpoint did not match.");
            Console.WriteLine("Reopen recovered revision 2. A corrupted checkpoint was rejected while all four WFP filters remained.");
        }
        Console.WriteLine("Elevated caller committed revision 2 exactly once. Replayed revision 1 was rejected. All four WFP filters remained.");

        void CheckDenies()
        {
            if (!restrictions.IsRestrictionInstalled(enrolled)) throw new InvalidOperationException("The four owned lab filters were not verified.");
        }

        async Task ExpectAsync(byte[] frame, string expected, ProtectionPolicy policy, SafeAccessTokenHandle? token, bool status = false)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var serving = (status ? statusServer! : server).ServeOnceAsync(state.Dispatch, timeout.Token);
            string endpoint = status ? statusName : name;
            try
            {
                using var handle = token is null ? Connect(endpoint) : WindowsIdentity.RunImpersonated(token, () => Connect(endpoint));
                if (!GetNamedPipeServerProcessId(handle, out uint serverId) || serverId != Environment.ProcessId)
                    throw new InvalidOperationException("The lab client could not verify its already-known server process.");
                using var client = new NamedPipeClientStream(PipeDirection.InOut, true, true, handle);
                await client.WriteAsync(frame, timeout.Token).ConfigureAwait(false);
                byte[] header = new byte[PolicyPipeProtocol.HeaderBytes];
                await client.ReadExactlyAsync(header, timeout.Token).ConfigureAwait(false);
                int length = BinaryPrimitives.ReadInt32LittleEndian(header);
                if (length is < 1 or > PolicyPipeProtocol.MaxBodyBytes) throw new InvalidDataException("Invalid response length.");
                byte[] body = new byte[length];
                await client.ReadExactlyAsync(body, timeout.Token).ConfigureAwait(false);
                await client.WriteAsync(new byte[] { 0 }, timeout.Token).ConfigureAwait(false);
                var reply = PolicyPipeProtocol.DecodeReply(body);
                if (reply.Version != 1 || reply.Result != expected || reply.Revision != policy.Revision ||
                    reply.EvidenceLifetimeSeconds != (int)policy.EvidenceLifetime.TotalSeconds || state.Current != policy)
                    throw new InvalidOperationException($"Expected IPC result {expected}; received {reply.Result} or a different policy snapshot.");
                CheckDenies();
            }
            finally
            {
                await timeout.CancelAsync().ConfigureAwait(false);
                try { await serving.ConfigureAwait(false); }
                catch (OperationCanceledException) when (timeout.IsCancellationRequested) { }
            }
        }

        static SafePipeHandle Connect(string endpoint)
        {
            var handle = OpenPipe(endpoint, 0x0012008B);
            if (!handle.IsInvalid) return handle;
            int error = Marshal.GetLastPInvokeError();
            handle.Dispose();
            throw new InvalidOperationException($"Could not open the pipe (Win32 {error}).");
        }
    }

    private static byte[] OversizedFrame()
    {
        var frame = new byte[PolicyPipeProtocol.HeaderBytes + PolicyPipeProtocol.MaxBodyBytes + 1];
        BinaryPrimitives.WriteInt32LittleEndian(frame, PolicyPipeProtocol.MaxBodyBytes + 1);
        return frame;
    }

    private static SafePipeHandle OpenPipe(string name, uint access) =>
        CreateFile(@"\\.\pipe\" + name, access, 0, 0, 3, 0x40000000 | 0x00100000 | 0x00010000, 0);
        // Overlapped I/O, security QoS present, identification-only token.

    internal static unsafe SafeAccessTokenHandle CreateNonAdministrator(SafeAccessTokenHandle source)
    {
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var bytes = new byte[administrators.BinaryLength];
        administrators.GetBinaryForm(bytes, 0);
        fixed (byte* sid = bytes)
        {
            var disable = new SidAndAttributes { Sid = (nint)sid };
            if (!CreateRestrictedToken(source, 1, 1, in disable, 0, 0, 0, 0, out var restricted))
                throw new Win32Exception(Marshal.GetLastPInvokeError());
            return restricted;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes { public nint Sid; public uint Attributes; }

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateRestrictedToken(SafeAccessTokenHandle source, uint flags, uint disableCount,
        in SidAndAttributes disabled, uint deletedCount, nint deleted, uint restrictCount, nint restrictions,
        out SafeAccessTokenHandle token);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial SafePipeHandle CreateFile(string path, uint access, uint share, nint security, uint creation, uint flags, nint template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
}
