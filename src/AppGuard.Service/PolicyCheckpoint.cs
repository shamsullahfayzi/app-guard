using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppGuard.Core;
using AppGuard.Processes;

namespace AppGuard.Service;

/// <summary>Persists the bounded policy setting before exposing a new revision.</summary>
internal sealed class PolicyCheckpoint(string directory, ProtectionPolicy baseline)
{
    private const int MaxBytes = 1024;
    private readonly string _path = Path.Combine(directory, "policy-checkpoint.json");
    private static readonly JsonSerializerOptions Options = new()
    {
        AllowDuplicateProperties = false, MaxDepth = 4,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    public void Provision()
    {
        VerifyDirectory();
        Write(baseline, replace: false);
    }

    public ProtectionPolicy Load()
    {
        VerifyDirectory();
        using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!ExecutableIdentityVerifier.IsProtectedFile(stream, _path) || stream.Length is <= 0 or > MaxBytes)
            throw new InvalidDataException("Invalid checkpoint file.");
        var snapshot = JsonSerializer.Deserialize<Snapshot>(stream, Options);
        if (snapshot is not { Version: 1, EvidenceLifetimeSeconds: >= 1 and <= 300 } ||
            snapshot.ApplicationId != baseline.ApplicationId || snapshot.Revision < baseline.Revision)
            throw new InvalidDataException("Invalid checkpoint snapshot.");
        var recovered = baseline with
        {
            Revision = snapshot.Revision,
            EvidenceLifetime = TimeSpan.FromSeconds(snapshot.EvidenceLifetimeSeconds)
        };
        if (!PolicyEvaluator.IsValid(recovered)) throw new InvalidDataException("Invalid checkpoint policy.");
        return recovered;
    }

    public void Commit(ProtectionPolicy current, ProtectionPolicy next)
    {
        if (Load() != current || next.Revision != current.Revision + 1 || next.ApplicationId != baseline.ApplicationId)
            throw new InvalidDataException("The checkpoint revision or application changed.");
        if (next.BlockedDirectCountryCode != baseline.BlockedDirectCountryCode ||
            next.TrustedVpnAdapterIds.IsDefault ||
            !next.TrustedVpnAdapterIds.AsSpan().SequenceEqual(baseline.TrustedVpnAdapterIds.AsSpan()))
            throw new InvalidDataException("The lab checkpoint cannot commit country policy changes.");
        Write(next, replace: true);
    }

    private void Write(ProtectionPolicy policy, bool replace)
    {
        string staging = Path.Combine(directory, $"policy-{Guid.NewGuid():N}.tmp");
        bool created = false;
        try
        {
            using (var stream = new FileStream(staging, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                created = true;
                if (!ExecutableIdentityVerifier.IsProtectedFile(stream, staging))
                    throw new InvalidDataException("Unsafe checkpoint staging file.");
                JsonSerializer.Serialize(stream, new Snapshot(1, policy.ApplicationId, policy.Revision,
                    (int)policy.EvidenceLifetime.TotalSeconds), Options);
                stream.Flush(flushToDisk: true);
            }
            if (replace) File.Replace(staging, _path, null);
            else File.Move(staging, _path);
            created = false;
        }
        finally
        {
            if (created) File.Delete(staging);
        }
    }

    private void VerifyDirectory()
    {
        if (!ExecutableIdentityVerifier.IsProtectedDirectory(directory))
            throw new UnauthorizedAccessException("The checkpoint directory is not administrator-controlled.");
    }

    private sealed record Snapshot(int Version, Guid ApplicationId, long Revision, int EvidenceLifetimeSeconds);
}
