using System.Buffers.Binary;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using AppGuard.Contracts;
using Microsoft.Win32.SafeHandles;

namespace AppGuard.Infrastructure;

public enum PolicyPipeAccess { ReadOnly, AdministratorsOnly, SharedLab }

/// <summary>Hosts one bounded request per local Windows pipe connection.</summary>
[SupportedOSPlatform("windows")]
public sealed partial class LocalPolicyPipe : IDisposable
{
    private const uint ServerFlags = 3 | 0x00080000 | 0x40000000; // Duplex, first instance, overlapped.
    private const uint PipeMode = 4 | 2 | 8; // Message type, message read mode, reject remote clients.
    // Authenticated clients can exchange data and read attributes, with no instance creation or ACL mutation.
    private const string AdminAcl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    private const string AuthenticatedDataRights = "(A;;0x0012008B;;;AU)";
    private readonly NamedPipeServerStream _server;
    private readonly PolicyPipeAccess _access;

    public LocalPolicyPipe(string name, PolicyPipeAccess access)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        if (name.Length > 96 || !name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-'))
            throw new ArgumentException("Invalid local pipe name.", nameof(name));

        _access = access;
        string acl = access switch
        {
            PolicyPipeAccess.AdministratorsOnly => AdminAcl,
            PolicyPipeAccess.ReadOnly or PolicyPipeAccess.SharedLab => AdminAcl + AuthenticatedDataRights,
            _ => throw new ArgumentOutOfRangeException(nameof(access))
        };
        if (!ConvertSecurityDescriptor(acl, 1, out nint descriptor, 0))
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        try
        {
            var security = new SecurityAttributes { Size = Marshal.SizeOf<SecurityAttributes>(), Descriptor = descriptor };
            var handle = CreateNamedPipe(@"\\.\pipe\" + name, ServerFlags, PipeMode, 1, 2048, 2048, 0, in security);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                handle.Dispose();
                throw new Win32Exception(error);
            }
            try { _server = new NamedPipeServerStream(PipeDirection.InOut, true, false, handle); }
            catch { handle.Dispose(); throw; }
        }
        finally { _ = LocalFree(descriptor); }
    }

    public async Task ServeOnceAsync(Func<PolicyRequest?, bool, PolicyReply> respond, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(respond);
        await _server.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(2));
        try
        {
            _server.ReadMode = PipeTransmissionMode.Message;
            // One extra byte distinguishes an over-limit message from the largest valid frame.
            byte[] frame = new byte[PolicyPipeProtocol.HeaderBytes + PolicyPipeProtocol.MaxBodyBytes + 1];
            int count = await _server.ReadAsync(frame, deadline.Token).ConfigureAwait(false);
            if (count == 0 || !_server.IsMessageComplete) return;
            var request = ParseFrame(frame, count);
            bool administrator = _access != PolicyPipeAccess.ReadOnly &&
                request?.Operation == "setEvidenceLifetime" && IsAdministrator();
            await _server.WriteAsync(PolicyPipeProtocol.Encode(respond(request, administrator)), deadline.Token).ConfigureAwait(false);
            // The acknowledgement gives the client time to read before disconnecting. Discard extra messages.
            _ = await _server.ReadAsync(frame.AsMemory(0, 1), deadline.Token).ConfigureAwait(false);
        }
        catch (IOException) { }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
        finally { _server.Disconnect(); }
    }

    private bool IsAdministrator()
    {
        bool elevated = false;
        try
        {
            _server.RunAsClient(() =>
            {
                using var caller = WindowsIdentity.GetCurrent(true);
                elevated = caller is { IsAuthenticated: true } &&
                    new WindowsPrincipal(caller).IsInRole(WindowsBuiltInRole.Administrator);
            });
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        return elevated;
    }

    private static PolicyRequest? ParseFrame(byte[] frame, int count) =>
        count > PolicyPipeProtocol.HeaderBytes &&
        BinaryPrimitives.ReadInt32LittleEndian(frame) == count - PolicyPipeProtocol.HeaderBytes
            ? PolicyPipeProtocol.Parse(frame.AsSpan(PolicyPipeProtocol.HeaderBytes, count - PolicyPipeProtocol.HeaderBytes))
            : null;

    public void Dispose() => _server.Dispose();

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Size;
        public nint Descriptor;
        public int InheritHandle;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ConvertSecurityDescriptor(string sddl, uint revision, out nint descriptor, nint size);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateNamedPipeW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial SafePipeHandle CreateNamedPipe(string name, uint mode, uint pipeMode, uint instances,
        uint outBuffer, uint inBuffer, uint timeout, in SecurityAttributes security);

    [LibraryImport("kernel32.dll")]
    private static partial nint LocalFree(nint memory);
}
