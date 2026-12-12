using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using AppGuard.Contracts;
using Microsoft.Win32.SafeHandles;

namespace AppGuard.Desktop;

/// <summary>Accepts replies only from the process retained by the trusted launcher.</summary>
internal sealed partial class AuthenticatedStatusClient(Process expectedServer, string pipeName)
{
    internal const string UnavailablePolicyMessage = "The authenticated service cannot read the policy checkpoint.";

    internal async Task<PolicyReply> ReadAsync(CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(3));
        using var handle = await ConnectAsync(timeout.Token).ConfigureAwait(false);
        VerifyServer(handle);
        using var client = new NamedPipeClientStream(PipeDirection.InOut, true, true, handle);
        await client.WriteAsync(PolicyPipeProtocol.Encode(new PolicyRequest(1, "status", null, null)), timeout.Token).ConfigureAwait(false);
        byte[] header = new byte[PolicyPipeProtocol.HeaderBytes];
        await client.ReadExactlyAsync(header, timeout.Token).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is < 1 or > PolicyPipeProtocol.MaxBodyBytes) throw new InvalidDataException("Invalid service response length.");
        byte[] body = new byte[length];
        await client.ReadExactlyAsync(body, timeout.Token).ConfigureAwait(false);
        var reply = PolicyPipeProtocol.DecodeReply(body);
        bool unavailable = reply is { Version: 1, Result: "unavailable", Revision: 0, EvidenceLifetimeSeconds: 0, Protection: "unverified" };
        if (!unavailable &&
            reply is not { Version: 1, Result: "ok", Revision: > 0, EvidenceLifetimeSeconds: >= 1 and <= 300, Protection: "unverified" })
            throw new InvalidDataException("Unsupported service status.");
        VerifyServer(handle);
        await client.WriteAsync(new byte[] { 0 }, timeout.Token).ConfigureAwait(false);
        if (unavailable) throw new InvalidDataException(UnavailablePolicyMessage);
        return reply;
    }

    private async Task<SafePipeHandle> ConnectAsync(CancellationToken token)
    {
        do
        {
            if (expectedServer.HasExited) throw new IOException("The trusted service process exited.");
            const uint clientAccess = 0x0012008B;
            const uint overlappedIdentification = 0x40000000 | 0x00100000 | 0x00010000;
            var handle = CreateFile(@"\\.\pipe\" + pipeName, clientAccess, 0, 0, 3, overlappedIdentification, 0);
            if (!handle.IsInvalid) return handle;
            int error = Marshal.GetLastPInvokeError();
            handle.Dispose();
            if (error is not 2 and not 231) throw new Win32Exception(error);
            await Task.Delay(30, token).ConfigureAwait(false);
        } while (true);
    }

    private void VerifyServer(SafePipeHandle pipe)
    {
        // Compare while the original process is still alive and while the connected pipe handle is retained.
        if (!GetNamedPipeServerProcessId(pipe, out uint pid) || pid != expectedServer.Id || expectedServer.HasExited)
            throw new UnauthorizedAccessException("The pipe belongs to an unexpected process.");
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial SafePipeHandle CreateFile(string path, uint access, uint share, nint security, uint creation, uint flags, nint template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
}
