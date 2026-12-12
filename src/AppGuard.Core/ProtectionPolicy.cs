using System.Collections.Immutable;

namespace AppGuard.Core;

public enum ProtectionState
{
    Restricted,
    Initializing,
    Verifying,
    Authorized,
    Degraded,
    ServiceError,
    Maintenance
}

public enum ServicePhase
{
    Initializing,
    Ready,
    Verifying,
    Degraded,
    Error,
    Maintenance
}

public enum ShutdownMode
{
    Disabled,
    GracefulOnly,
    GracefulThenTerminate
}

public enum EvidenceStatus
{
    Unknown,
    Verified,
    Conflicting
}

public sealed record ProtectionPolicy(
    Guid ApplicationId,
    string ExecutableIdentity,
    long Revision,
    ImmutableArray<string> AllowedNetworks,
    ImmutableArray<string> DeniedNetworks,
    TimeSpan EvidenceLifetime,
    ShutdownMode Shutdown);

public sealed record NetworkObservation(
    long Generation,
    DateTimeOffset ObservedAt,
    string? NetworkId,
    EvidenceStatus Status);

public sealed record AdministrativeAuthorization(
    Guid ApplicationId,
    long PolicyRevision,
    long NetworkGeneration,
    string NetworkId,
    DateTimeOffset IssuedAt,
    DateTimeOffset ExpiresAt);

public sealed record EvaluationContext(
    ServicePhase Phase,
    DateTimeOffset Now,
    long NetworkGeneration,
    string? VerifiedExecutableIdentity,
    NetworkObservation? Network,
    AdministrativeAuthorization? Authorization);

public enum DecisionReason
{
    MissingOrInvalidPolicy,
    ServiceNotReady,
    UnknownIdentity,
    UnverifiedNetwork,
    StaleNetwork,
    DeniedNetwork,
    NetworkNotAllowed,
    MissingOrInvalidAuthorization,
    ConditionsSatisfied
}

public readonly record struct PolicyDecision(ProtectionState State, DecisionReason Reason)
{
    public bool RequestsNetworkAuthorization => State == ProtectionState.Authorized;
}
