using System.ComponentModel;
using System.Diagnostics;
using AppGuard.Network;

namespace AppGuard.Service;

internal static class LaunchRecoveryLab
{
    internal static async Task RunAsync(string stage, byte[] pin)
    {
        if (!WatchdogLab.IsLabStage(stage)) throw new ArgumentException("Invalid launch recovery fixture stage.", nameof(stage));
        string enrolled = Path.Combine(stage, "Enrolled", "AppGuard.WfpLab.exe");
        string control = Path.Combine(stage, "Control", "AppGuard.WfpLab.exe");
        using var enrolledImage = WatchdogLab.OpenVerifiedImage(enrolled, pin);
        using var controlImage = WatchdogLab.OpenVerifiedImage(control, pin);
        var store = new WfpRestrictionStore();
        if (store.IsRestrictionInstalled(enrolled)) throw new InvalidOperationException("Expected a fresh fixture path without an installed restriction.");
        bool unavailable = false;
        int starts = 0;
        int successfulReadbacks = 0;
        var gate = new RestrictionLaunchGate(() =>
        {
            if (unavailable) throw new Win32Exception(1722); // Synthetic RPC_S_SERVER_UNAVAILABLE.
            bool installed = store.IsRestrictionInstalled(enrolled);
            if (installed) successfulReadbacks++;
            return installed;
        });
        Task<Process> StartEnrolled()
        {
            starts++;
            return WatchdogLab.StartAsync(enrolled);
        }

        using var peerControl = await WatchdogLab.StartAsync(control).ConfigureAwait(false);
        bool applied = false;
        Process? watched = null;
        try
        {
            WatchdogLab.RequireEchoes(await WatchdogLab.ProbeAsync(peerControl).ConfigureAwait(false));
            await VerifyLaunchRefusedAsync(gate, StartEnrolled).ConfigureAwait(false);
            if (starts != 0 || successfulReadbacks != 0)
                throw new InvalidOperationException("The enrolled fixture launched or reported readiness before install.");
            Console.WriteLine("With no committed WFP denial, the gate refused the enrolled launch. The control echoed 1,2,3.");

            applied = true;
            store.ApplyRestriction(enrolled);
            watched = await gate.TryLaunchAsync(StartEnrolled).ConfigureAwait(false)
                ?? throw new InvalidOperationException("The enrolled launch refused a verified restriction.");
            if (starts != 1 || successfulReadbacks != 1 || !await WatchdogLab.ProbeAsync(watched).ConfigureAwait(false))
                throw new InvalidOperationException("First launch did not follow a fresh readback and explicit denial.");
            Console.WriteLine("The first enrolled launch followed fresh readback of all four WFP filters. Its TCP access was explicitly denied.");

            unavailable = true;
            await VerifyLaunchRefusedAsync(gate, StartEnrolled).ConfigureAwait(false);
            if (starts != 1 || successfulReadbacks != 1 || !await WatchdogLab.ProbeAsync(watched).ConfigureAwait(false))
                throw new InvalidOperationException("The simulated outage did not preserve the enrolled restriction.");
            WatchdogLab.RequireEchoes(await WatchdogLab.ProbeAsync(peerControl).ConfigureAwait(false));
            Console.WriteLine("Injected BFE RPC failure: a new launch was refused, the enrolled child stayed blocked, and the control echoed 1,2,3.");

            unavailable = false;
            using var recovered = await gate.TryLaunchAsync(StartEnrolled).ConfigureAwait(false)
                ?? throw new InvalidOperationException("Launch did not recover after WFP verification returned.");
            try
            {
                if (starts != 2 || successfulReadbacks != 2 || !await WatchdogLab.ProbeAsync(recovered).ConfigureAwait(false))
                    throw new InvalidOperationException("Recovery failed to verify the existing deny before launch.");
                WatchdogLab.RequireEchoes(await WatchdogLab.ProbeAsync(peerControl).ConfigureAwait(false));
                Console.WriteLine("Recovery required a fresh readback of the existing four filters. The new enrolled child was blocked and the control echoed 1,2,3. No reapply occurred.");
            }
            finally { await WatchdogLab.CloseAsync(recovered).ConfigureAwait(false); }
        }
        finally
        {
            try
            {
                if (watched is not null)
                {
                    using (watched) await WatchdogLab.CloseAsync(watched).ConfigureAwait(false);
                }
                await WatchdogLab.CloseAsync(peerControl).ConfigureAwait(false);
            }
            finally
            {
                if (applied) store.RemoveRestriction(enrolled);
            }
        }
        if (store.IsRestrictionInstalled(enrolled)) throw new InvalidOperationException("Owned WFP cleanup failed verification.");
        Console.WriteLine("Owned WFP cleanup verified.");
    }

    private static async Task VerifyLaunchRefusedAsync(RestrictionLaunchGate gate, Func<Task<Process>> launch)
    {
        using var unexpected = await gate.TryLaunchAsync(launch).ConfigureAwait(false);
        if (unexpected is null) return;
        await WatchdogLab.CloseAsync(unexpected).ConfigureAwait(false);
        throw new InvalidOperationException("The gate launched a fixture without verified network denial.");
    }
}
