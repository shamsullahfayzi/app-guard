using AppGuard.Network;

namespace AppGuard.Service;

internal static class HardeningLab
{
    internal static async Task RunAsync(string stage, byte[] pin)
    {
        if (!WatchdogLab.IsLabStage(stage)) throw new ArgumentException("Invalid hardening fixture stage.", nameof(stage));
        string path = Path.Combine(stage, "Enrolled", "AppGuard.WfpLab.exe");
        var store = new WfpRestrictionStore();
        if (store.IsRestrictionInstalled(path)) throw new InvalidOperationException("Expected clean hardening fixture policy.");
        try
        {
            store.ApplyRestriction(path);
            await IpcLab.RunAsync(path, Path.Combine(stage, "State")).ConfigureAwait(false);
        }
        finally { store.RemoveRestriction(path); }
        if (store.IsRestrictionInstalled(path)) throw new InvalidOperationException("IPC fixture cleanup could not be verified.");
        await WatchdogLab.RunAsync(stage, pin, hardening: true).ConfigureAwait(false);
    }
}
