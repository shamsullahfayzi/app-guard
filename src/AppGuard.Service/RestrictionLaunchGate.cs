using System.ComponentModel;
using System.Diagnostics;
using AppGuard.Network;

namespace AppGuard.Service;

/// <summary>Requires a fresh denial readback before a service-owned launch.</summary>
internal sealed class RestrictionLaunchGate(Func<bool> verifyRestriction)
{
    public async Task<Process?> TryLaunchAsync(Func<Task<Process>> launch)
    {
        ArgumentNullException.ThrowIfNull(launch);
        try
        {
            if (!verifyRestriction()) return null;
        }
        catch (Exception error) when (error is WfpException or Win32Exception or InvalidOperationException)
        {
            return null;
        }
        return await launch().ConfigureAwait(false);
    }
}
