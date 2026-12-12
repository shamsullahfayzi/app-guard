using AppGuard.Contracts;
using AppGuard.Core;

namespace AppGuard.Service;

/// <summary>Owns the restricted service policy snapshot exposed through IPC.</summary>
internal sealed class IpcPolicyState(ProtectionPolicy initial, PolicyCheckpoint? checkpoint = null)
{
    private readonly Lock _updates = new();
    private ProtectionPolicy _current = initial;
    public ProtectionPolicy Current => Volatile.Read(ref _current);

    public PolicyReply Dispatch(PolicyRequest? request, bool administrator)
    {
        if (request is null) return Reply("invalid");
        if (request.Operation == "status") return Reply("ok");
        if (request.Operation != "setEvidenceLifetime" || request.Version != PolicyPipeProtocol.Version) return Reply("invalid");
        if (!administrator) return Reply("denied");
        lock (_updates)
        {
            var current = Current;
            if (request.ExpectedRevision != current.Revision) return Reply("conflict");
            if (request.EvidenceLifetimeSeconds is not (>= 1 and <= 300) || current.Revision == long.MaxValue)
                return Reply("invalid");
            var candidate = current with
            {
                Revision = current.Revision + 1,
                EvidenceLifetime = TimeSpan.FromSeconds(request.EvidenceLifetimeSeconds.Value)
            };
            if (!PolicyEvaluator.IsValid(candidate)) return Reply("invalid");
            if (checkpoint is not null)
            {
                try { checkpoint.Commit(current, candidate); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or
                    System.Text.Json.JsonException or InvalidDataException or System.Security.SecurityException)
                {
                    return Reply("storageUnavailable");
                }
            }
            Volatile.Write(ref _current, candidate);
            return Reply("updated");
        }
    }

    private PolicyReply Reply(string result)
    {
        var snapshot = Current;
        return new(PolicyPipeProtocol.Version, result, snapshot.Revision, (int)snapshot.EvidenceLifetime.TotalSeconds);
    }
}
