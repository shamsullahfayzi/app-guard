using System.Security.Principal;
using AppGuard.Contracts;
using AppGuard.Core;
using AppGuard.Infrastructure;

namespace AppGuard.Service;

internal static class InstalledPreview
{
    private static readonly ProtectionPolicy Baseline = new(
        new Guid("36347ec6-f17d-43b2-a785-f80930b059ac"), "lab-preview", 1,
        [], [], TimeSpan.FromSeconds(30), ShutdownMode.Disabled);

    private static string StateDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        LabPreviewInstallation.DirectoryName, "State");

    internal static void Run() => InstalledFaultLab.RunServiceHost(LabPreviewInstallation.ServiceName, ServeAsync);

    internal static void ProvisionPolicy()
    {
        Directory.CreateDirectory(StateDirectory);
        var checkpoint = new PolicyCheckpoint(StateDirectory, Baseline);
        checkpoint.Provision();
        checkpoint.Commit(Baseline, Baseline with { Revision = 2, EvidenceLifetime = TimeSpan.FromSeconds(45) });
    }

    private static async Task ServeAsync(CancellationToken token)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem) throw new InvalidOperationException("The preview service must run as LocalSystem.");
        using var pipe = new LocalPolicyPipe(LabPreviewInstallation.StatusPipe, PolicyPipeAccess.ReadOnly);
        while (!token.IsCancellationRequested)
            await pipe.ServeOnceAsync((request, _) => ReadPolicy(request), token).ConfigureAwait(false);
    }

    private static PolicyReply ReadPolicy(PolicyRequest? request)
    {
        if (request?.Operation != "status") return new PolicyReply(1, "denied", 0, 0, "unverified");
        try
        {
            var policy = Directory.Exists(StateDirectory) ? new PolicyCheckpoint(StateDirectory, Baseline).Load() : Baseline;
            return new PolicyReply(1, "ok", policy.Revision, (int)policy.EvidenceLifetime.TotalSeconds, "unverified");
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            return new PolicyReply(1, "unavailable", 0, 0, "unverified");
        }
    }
}
