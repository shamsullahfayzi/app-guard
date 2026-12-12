namespace AppGuard.Core;

public static class PolicyEvaluator
{
    private static readonly TimeSpan MaxEvidenceLifetime = TimeSpan.FromMinutes(5);

    public static bool IsValid(ProtectionPolicy? policy) =>
        policy is not null &&
        policy.ApplicationId != Guid.Empty &&
        !string.IsNullOrWhiteSpace(policy.ExecutableIdentity) &&
        policy.Revision > 0 &&
        !policy.AllowedNetworks.IsDefault &&
        !policy.DeniedNetworks.IsDefault &&
        !policy.AllowedNetworks.Any(string.IsNullOrWhiteSpace) &&
        !policy.DeniedNetworks.Any(string.IsNullOrWhiteSpace) &&
        (policy.BlockedDirectCountryCode is null || IsCountryCode(policy.BlockedDirectCountryCode)) &&
        !policy.TrustedVpnAdapterIds.IsDefault &&
        !policy.TrustedVpnAdapterIds.Contains(Guid.Empty) &&
        policy.EvidenceLifetime > TimeSpan.Zero &&
        policy.EvidenceLifetime <= MaxEvidenceLifetime &&
        Enum.IsDefined(policy.Shutdown);

    public static PolicyDecision Evaluate(ProtectionPolicy? policy, EvaluationContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.Phase != ServicePhase.Ready)
        {
            return new(MapUnavailableState(context.Phase), DecisionReason.ServiceNotReady);
        }

        if (policy is null || !IsValid(policy))
        {
            return Restrict(DecisionReason.MissingOrInvalidPolicy);
        }

        if (!string.Equals(policy.ExecutableIdentity, context.VerifiedExecutableIdentity, StringComparison.Ordinal))
        {
            return Restrict(DecisionReason.UnknownIdentity);
        }

        var network = context.Network;
        if (network is not { Status: EvidenceStatus.Verified } || string.IsNullOrWhiteSpace(network.NetworkId))
        {
            return Restrict(DecisionReason.UnverifiedNetwork);
        }

        if (context.NetworkGeneration <= 0 ||
            network.Generation != context.NetworkGeneration ||
            network.ObservedAt > context.Now ||
            context.Now - network.ObservedAt >= policy.EvidenceLifetime)
        {
            return Restrict(DecisionReason.StaleNetwork);
        }

        if (policy.DeniedNetworks.Contains(network.NetworkId, StringComparer.Ordinal))
        {
            return Restrict(DecisionReason.DeniedNetwork);
        }

        if (policy.BlockedDirectCountryCode is { } blockedCountry &&
            EvaluateEgress(policy, network, blockedCountry) is { } egressDenial)
        {
            return Restrict(egressDenial);
        }

        if (!policy.AllowedNetworks.Contains(network.NetworkId, StringComparer.Ordinal))
        {
            return Restrict(DecisionReason.NetworkNotAllowed);
        }

        var authorization = context.Authorization;
        if (authorization is null ||
            authorization.ApplicationId != policy.ApplicationId ||
            authorization.PolicyRevision != policy.Revision ||
            authorization.NetworkGeneration != network.Generation ||
            !string.Equals(authorization.NetworkId, network.NetworkId, StringComparison.Ordinal) ||
            authorization.IssuedAt > context.Now ||
            authorization.ExpiresAt <= context.Now)
        {
            return Restrict(DecisionReason.MissingOrInvalidAuthorization);
        }

        return new(ProtectionState.Authorized, DecisionReason.ConditionsSatisfied);
    }

    private static PolicyDecision Restrict(DecisionReason reason) => new(ProtectionState.Restricted, reason);

    private static DecisionReason? EvaluateEgress(ProtectionPolicy policy, NetworkObservation network, string blockedCountry) =>
        network.Route switch
        {
            OutboundRoute.Direct when string.Equals(network.EgressCountryCode, blockedCountry, StringComparison.Ordinal) =>
                DecisionReason.DeniedCountry,
            OutboundRoute.Direct when IsCountryCode(network.EgressCountryCode) => null,
            OutboundRoute.VpnTunnel when network.VpnAdapterId is { } adapterId =>
                policy.TrustedVpnAdapterIds.Contains(adapterId) ? null : DecisionReason.VpnAdapterNotApproved,
            _ => DecisionReason.UnverifiedEgress
        };

    private static bool IsCountryCode(string? code) =>
        code is { Length: 2 } && char.IsAsciiLetterUpper(code[0]) && char.IsAsciiLetterUpper(code[1]) &&
        code is not ("XX" or "ZZ");

    private static ProtectionState MapUnavailableState(ServicePhase phase) => phase switch
    {
        ServicePhase.Initializing => ProtectionState.Initializing,
        ServicePhase.Verifying => ProtectionState.Verifying,
        ServicePhase.Degraded => ProtectionState.Degraded,
        ServicePhase.Maintenance => ProtectionState.Maintenance,
        _ => ProtectionState.ServiceError
    };
}
