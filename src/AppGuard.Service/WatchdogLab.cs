using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;
using AppGuard.Network;
using AppGuard.Processes;

namespace AppGuard.Service;

internal static partial class WatchdogLab
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    [GeneratedRegex(@"^C:\\Program Files\\AppGuard-Lifecycle-[0-9a-f]{32}$", RegexOptions.CultureInvariant)]
    private static partial Regex LabStage();

    internal static bool IsLabStage(string stage) => LabStage().IsMatch(stage);

    internal static async Task RunAsync(string stage, byte[] pin, bool hardening = false)
    {
        if (!IsLabStage(stage)) throw new ArgumentException("Invalid watchdog fixture stage.", nameof(stage));
        string enrolled = Path.Combine(stage, "Enrolled", "AppGuard.WfpLab.exe");
        string control = Path.Combine(stage, "Control", "AppGuard.WfpLab.exe");
        // Keep the exact validated files open without write/delete sharing throughout the trial.
        using var enrolledImage = OpenVerifiedImage(enrolled, pin);
        using var controlImage = OpenVerifiedImage(control, pin);
        var restrictions = new WfpRestrictionStore();
        if (restrictions.IsRestrictionInstalled(enrolled)) throw new InvalidOperationException("Expected clean watchdog fixture policy.");

        using var enrolledChild = await StartAsync(enrolled).ConfigureAwait(false);
        using var controlChild = await StartAsync(control).ConfigureAwait(false);
        using var watched = new RetainedProcess(enrolledChild);
        using var unrelated = new RetainedProcess(controlChild);
        var expected = RequireIdentity(watched, enrolled);
        var controlIdentity = RequireIdentity(unrelated, control);
        bool attempted = false;
        bool released = false;
        bool cleanupVerified = false;
        try
        {
            RequireEchoes(await ProbeAsync(enrolledChild).ConfigureAwait(false));
            RequireEchoes(await ProbeAsync(controlChild).ConfigureAwait(false));
            Record("Both retained child handles verified. Both baseline paths echoed 1,2,3.");
            if (hardening)
            {
                bool writeExcluded = false;
                try { using var _ = File.Open(enrolled, FileMode.Open, FileAccess.Write, FileShare.Read); }
                catch (IOException) { writeExcluded = true; }
                if (!writeExcluded) throw new InvalidOperationException("A write handle was granted for the retained enrolled image.");
                using var wrapper = Process.GetProcessById(controlChild.Id);
                using var independent = new RetainedProcess(wrapper);
                wrapper.Dispose();
                if (independent.ReadIdentity() != controlIdentity)
                    throw new InvalidOperationException("The retained duplicate lost its identity when its source wrapper closed.");
                var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                var pending = watched.StopIfDeniedAsync(expected, () => gate.Task);
                var overlapping = await watched.StopIfDeniedAsync(expected,
                    static () => throw new InvalidOperationException("Concurrent stop reached deny verification.")).ConfigureAwait(false);
                gate.SetResult(false);
                if (overlapping != StopResult.StopInProgress ||
                    await pending.ConfigureAwait(false) != StopResult.DenyUnconfirmed || watched.ReadIdentity() != expected)
                    throw new InvalidOperationException("Concurrent stops did not preserve the enrolled process.");
                Record("The retained image excluded a write open. The process handle survived source-wrapper disposal. An overlapping stop could not bypass the deny check.");
            }

            var beforeDeny = await watched.StopIfDeniedAsync(expected, async () =>
                await ProbeAsync(enrolledChild).ConfigureAwait(false) && restrictions.IsRestrictionInstalled(enrolled)).ConfigureAwait(false);
            if (beforeDeny != StopResult.DenyUnconfirmed || watched.ReadIdentity() != expected)
                throw new InvalidOperationException("The missing-deny check did not preserve the enrolled process.");
            Record("Missing deny withheld termination. Enrolled process remained alive.");

            attempted = true;
            restrictions.ApplyRestriction(enrolled);
            // Same numeric PID and matching image, but a stale creation timestamp on a real unrelated child handle.
            var reused = controlIdentity with { CreationFileTime = expected.CreationFileTime };
            if (reused.CreationFileTime == controlIdentity.CreationFileTime)
                throw new InvalidOperationException("The lab children have indistinguishable creation timestamps.");
            var stale = await unrelated.StopIfDeniedAsync(reused,
                static () => throw new InvalidOperationException("A stale identity reached deny verification.")).ConfigureAwait(false);
            if (stale != StopResult.IdentityUnconfirmed || unrelated.ReadIdentity() != controlIdentity)
                throw new InvalidOperationException("The stale creation identity did not preserve the unrelated process.");
            RequireEchoes(await ProbeAsync(controlChild).ConfigureAwait(false));
            Record("Simulated PID reuse on the live control handle rejected the stale creation time. Control stayed alive and echoed 1,2,3.");

            var stopped = await watched.StopIfDeniedAsync(expected, async () =>
            {
                if (!restrictions.IsRestrictionInstalled(enrolled) || !await ProbeAsync(enrolledChild).ConfigureAwait(false))
                    return false;
                if (!restrictions.IsRestrictionInstalled(enrolled)) return false;
                Record("Before termination: retained enrolled process got explicit socket access denial. Four owned WFP filters verified.");
                return true;
            }).ConfigureAwait(false);
            if (stopped != StopResult.Terminated) throw new InvalidOperationException($"Stop result: {stopped}.");
            await enrolledChild.WaitForExitAsync().WaitAsync(Timeout).ConfigureAwait(false);
            if (enrolledChild.ExitCode != RetainedProcess.WatchdogExitCode || watched.ReadIdentity() is not null)
                throw new InvalidOperationException("The retained process did not exit with the watchdog exit code.");
            Record("Enrolled process exit confirmed through its retained handle.");
            watched.Dispose();
            enrolledChild.Dispose(); // Release the old kernel object before attempting real PID churn.
            released = true;

            int churnCount = 0;
            bool enrolledPidReused = false;
            bool otherPidReused = false;
            var exited = new Dictionary<uint, long> { [expected.ProcessId] = expected.CreationFileTime };
            int churnLimit = hardening ? 0 : 1024;
            for (; churnCount < churnLimit && !enrolledPidReused; churnCount++)
            {
                using var candidate = await StartAsync(control).ConfigureAwait(false);
                using var retained = new RetainedProcess(candidate);
                var candidateIdentity = RequireIdentity(retained, control);
                bool enrolledPid = candidateIdentity.ProcessId == expected.ProcessId;
                if ((enrolledPid || !otherPidReused) && exited.TryGetValue(candidateIdentity.ProcessId, out long oldTime))
                {
                    if (oldTime == candidateIdentity.CreationFileTime)
                        throw new InvalidOperationException("Reused PID has an indistinguishable creation timestamp.");
                    var oldCreation = candidateIdentity with { CreationFileTime = oldTime };
                    var result = await retained.StopIfDeniedAsync(oldCreation,
                        static () => throw new InvalidOperationException("A recycled PID reached deny verification.")).ConfigureAwait(false);
                    if (result != StopResult.IdentityUnconfirmed || retained.ReadIdentity() != candidateIdentity)
                        throw new InvalidOperationException("An unrelated process with a recycled PID was affected.");
                    RequireEchoes(await ProbeAsync(candidate).ConfigureAwait(false));
                    if (enrolledPid)
                    {
                        enrolledPidReused = true;
                        Record("Windows reassigned the enrolled PID. The unrelated replacement survived and echoed 1,2,3.");
                    }
                    else
                    {
                        otherPidReused = true;
                        Record("Windows recycled a churn PID. The unrelated replacement survived and echoed 1,2,3.");
                    }
                }
                await CloseAsync(candidate).ConfigureAwait(false);
                exited[candidateIdentity.ProcessId] = candidateIdentity.CreationFileTime;
            }
            string launches = churnCount.ToString(CultureInfo.InvariantCulture);
            if (!hardening) Record($"Churn completed {launches} launches. Enrolled PID reuse observed: {enrolledPidReused}. Other PID reuse observed: {otherPidReused}.");
            if (unrelated.ReadIdentity() != controlIdentity || !restrictions.IsRestrictionInstalled(enrolled))
                throw new InvalidOperationException("The unrelated process or the persistent restriction changed during churn.");
            RequireEchoes(await ProbeAsync(controlChild).ConfigureAwait(false));
            Record("After watchdog termination: all four filters remained and the original unrelated control echoed 1,2,3.");
        }
        finally
        {
            try
            {
                if (attempted)
                {
                    restrictions.RemoveRestriction(enrolled);
                    cleanupVerified = !restrictions.IsRestrictionInstalled(enrolled);
                    if (cleanupVerified) Record("Owned WFP cleanup verified.");
                }
            }
            finally
            {
                if (!released) await CloseAsync(enrolledChild).ConfigureAwait(false);
                await CloseAsync(controlChild).ConfigureAwait(false);
            }
        }
        if (!cleanupVerified) throw new InvalidOperationException("Owned cleanup could not be verified.");
    }

    internal static FileStream OpenVerifiedImage(string path, byte[] pin)
    {
        var image = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (ExecutableIdentityVerifier.Verify(path, pin, ExecutableKind.Dedicated) == ImageIdentityStatus.Verified) return image;
        image.Dispose();
        throw new InvalidOperationException("The pinned watchdog fixture image could not be verified.");
    }

    private static ProcessIdentity RequireIdentity(RetainedProcess process, string path) =>
        process.ReadIdentity() is { } identity && string.Equals(identity.ImagePath, path, StringComparison.OrdinalIgnoreCase)
            ? identity : throw new InvalidOperationException("The retained process image does not match its pinned fixture.");

    internal static async Task<Process> StartAsync(string path)
    {
        var info = new ProcessStartInfo(path, "watchdog-child")
        {
            UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, CreateNoWindow = true
        };
        var process = Process.Start(info) ?? throw new InvalidOperationException("Could not start the watchdog fixture.");
        try
        {
            if (await process.StandardOutput.ReadLineAsync().WaitAsync(Timeout).ConfigureAwait(false) != "Watchdog child ready.")
                throw new InvalidOperationException("Watchdog fixture did not identify itself.");
            return process;
        }
        catch
        {
            process.StandardInput.Close();
            process.Dispose();
            throw;
        }
    }

    // True means explicit access denial. Any other failed probe aborts the trial.
    internal static async Task<bool> ProbeAsync(Process process)
    {
        await process.StandardInput.WriteLineAsync("probe").WaitAsync(Timeout).ConfigureAwait(false);
        int next = 1;
        for (int i = 0; i < 5; i++)
        {
            string? line = await process.StandardOutput.ReadLineAsync().WaitAsync(Timeout).ConfigureAwait(false);
            if (line == "Watchdog probe denied." && next == 1) return true;
            if (line == "Watchdog probe complete." && next == 4) return false;
            if (line?.EndsWith(" Confirmed " + next.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal) == true) next++;
        }
        throw new InvalidOperationException("Incomplete or inconsistent watchdog fixture traffic response.");
    }

    internal static void RequireEchoes(bool denied)
    {
        if (denied) throw new InvalidOperationException("The expected three echoes were blocked.");
    }

    internal static async Task CloseAsync(Process process)
    {
        process.StandardInput.Close();
        await process.WaitForExitAsync().WaitAsync(Timeout).ConfigureAwait(false);
    }

    private static void Record(string message) => Console.WriteLine($"{DateTimeOffset.UtcNow:O} {message}");
}
