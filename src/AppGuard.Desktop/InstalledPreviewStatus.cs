using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using AppGuard.Contracts;

namespace AppGuard.Desktop;

internal static partial class InstalledPreviewStatus
{
    internal static async Task<PolicyReply> ReadAsync(CancellationToken token)
    {
        int processId = ReadServiceProcessId(LabPreviewInstallation.ServiceName);
        using var process = OpenProcess(processId);
        var reply = await new AuthenticatedStatusClient(process, LabPreviewInstallation.StatusPipe).ReadAsync(token);
        if (ReadServiceProcessId(LabPreviewInstallation.ServiceName) != processId) throw new IOException("The preview service restarted during the status request.");
        return reply;
    }

    private static Process OpenProcess(int processId)
    {
        try { return Process.GetProcessById(processId); }
        catch (ArgumentException error) { throw new IOException("The installed preview service exited.", error); }
    }

    internal static unsafe int ReadServiceProcessId(string name)
    {
        nint manager = OpenSCManager(null, null, 1);
        if (manager == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
        try
        {
            nint service = OpenService(manager, name, 4);
            if (service == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
            try
            {
                const int serviceStatusProcessSize = 9;
                const int currentState = 1;
                const int processId = 7;
                uint* status = stackalloc uint[serviceStatusProcessSize];
                if (!QueryServiceStatusEx(service, 0, status, serviceStatusProcessSize * sizeof(uint), out _))
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
                if (status[currentState] != 4 || status[processId] == 0) throw new IOException("The installed preview service is unavailable.");
                return checked((int)status[processId]);
            }
            finally { _ = CloseServiceHandle(service); }
        }
        finally { _ = CloseServiceHandle(manager); }
    }

    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial nint OpenSCManager(string? machine, string? database, uint access);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial nint OpenService(nint manager, string name, uint access);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryServiceStatusEx(nint service, int level, uint* buffer, int size, out uint needed);

    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(nint service);
}
