using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace AppGuard.Processes;

public readonly record struct ProcessIdentity(uint ProcessId, long CreationFileTime, string ImagePath);

public enum StopResult { IdentityUnconfirmed, DenyUnconfirmed, StopInProgress, StopFailed, Terminated }

/// <summary>Checks and stops a process using the handle supplied at acquisition.</summary>
public sealed partial class RetainedProcess : IDisposable
{
    public const uint WatchdogExitCode = 0xA6;
    private readonly SafeProcessHandle _handle;
    private int _stopping;

    public RetainedProcess(Process process)
    {
        ArgumentNullException.ThrowIfNull(process);
        var current = GetCurrentProcess();
        const uint requiredRights = 0x00101001; // Synchronize, query limited information, terminate.
        if (!DuplicateHandle(current, process.SafeHandle, current, out _handle, requiredRights, false, 0))
            throw new Win32Exception(Marshal.GetLastPInvokeError());
    }

    public unsafe ProcessIdentity? ReadIdentity()
    {
        if (_handle.IsClosed || _handle.IsInvalid || WaitForSingleObject(_handle, 0) != 258) // WAIT_TIMEOUT
            return null;
        var id = GetProcessId(_handle);
        if (id == 0 || !GetProcessTimes(_handle, out long created, out _, out _, out _) || created <= 0)
            return null;
        uint length = 260; // Same bound as the enrolled image verifier.
        Span<char> path = stackalloc char[(int)length];
        fixed (char* buffer = path)
        {
            if (!QueryFullProcessImageName(_handle, 0, buffer, ref length)) return null;
        }
        return length > 0 && length < path.Length ? new(id, created, new string(path[..(int)length])) : null;
    }

    public async Task<StopResult> StopIfDeniedAsync(ProcessIdentity expected, Func<Task<bool>> confirmDeny)
    {
        ArgumentNullException.ThrowIfNull(confirmDeny);
        if (Interlocked.CompareExchange(ref _stopping, 1, 0) != 0) return StopResult.StopInProgress;
        try
        {
            if (!Matches(expected)) return StopResult.IdentityUnconfirmed;
            if (!await confirmDeny().ConfigureAwait(false)) return StopResult.DenyUnconfirmed;
            if (!Matches(expected)) return StopResult.IdentityUnconfirmed;
            return TerminateProcess(_handle, WatchdogExitCode) ? StopResult.Terminated : StopResult.StopFailed;
        }
        catch (ObjectDisposedException) { return StopResult.IdentityUnconfirmed; }
        finally { Volatile.Write(ref _stopping, 0); }
    }

    public void Dispose() => _handle.Dispose();

    private bool Matches(ProcessIdentity expected) =>
        ReadIdentity() is { } actual && actual.ProcessId == expected.ProcessId &&
        actual.CreationFileTime == expected.CreationFileTime &&
        string.Equals(actual.ImagePath, expected.ImagePath, StringComparison.OrdinalIgnoreCase);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetProcessId(SafeProcessHandle process);

    [LibraryImport("kernel32.dll")]
    private static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DuplicateHandle(nint sourceProcess, SafeProcessHandle source, nint targetProcess,
        out SafeProcessHandle target, uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint options);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessTimes(SafeProcessHandle process, out long creation, out long exit, out long kernel, out long user);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, char* name, ref uint size);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TerminateProcess(SafeProcessHandle process, uint exitCode);

    [LibraryImport("kernel32.dll")]
    private static partial uint WaitForSingleObject(SafeProcessHandle handle, uint milliseconds);
}
