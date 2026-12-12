using AppGuard.Core;
using Xunit;

namespace AppGuard.UnitTests;

public sealed class PolicyEvaluatorTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 7, 0, 0, 0, TimeSpan.Zero);
    private static readonly ProtectionPolicy Policy = new(
        new Guid("4237a450-0c81-4e13-8821-5e288c4309a5"), "verified-executable", 2,
        ["office"], [], TimeSpan.FromSeconds(30), ShutdownMode.Disabled);

    private static readonly NetworkObservation Observation = new(3, Now.AddSeconds(-1), "office", EvidenceStatus.Verified);
    private static readonly Guid FirstVpnAdapter = new("5c380e03-6670-42ec-95a7-296a78939e05");
    private static readonly Guid SecondVpnAdapter = new("3edf40fe-11d7-4a25-ad6d-f970ea445a6b");
    private static readonly ProtectionPolicy CountryPolicy = Policy with
    {
        BlockedDirectCountryCode = "IN",
        TrustedVpnAdapterIds = [FirstVpnAdapter, SecondVpnAdapter]
    };

    private static readonly AdministrativeAuthorization Authorization = new(
        Policy.ApplicationId, Policy.Revision, Observation.Generation, "office", Now.AddMinutes(-1), Now.AddMinutes(1));

    private static readonly EvaluationContext Context =
        new(ServicePhase.Ready, Now, Observation.Generation, Policy.ExecutableIdentity, Observation, Authorization);

    [Fact]
    public void ValidEvidenceAndGrantProduceRepeatableAuthorizationIntent()
    {
        var decision = PolicyEvaluator.Evaluate(Policy, Context);
        Assert.True(decision.RequestsNetworkAuthorization);
        Assert.Equal(DecisionReason.ConditionsSatisfied, decision.Reason);
        Assert.Equal(decision, PolicyEvaluator.Evaluate(Policy with { }, Context with { }));
    }

    [Theory]
    [InlineData(ServicePhase.Initializing, ProtectionState.Initializing)]
    [InlineData(ServicePhase.Verifying, ProtectionState.Verifying)]
    [InlineData(ServicePhase.Degraded, ProtectionState.Degraded)]
    [InlineData(ServicePhase.Error, ProtectionState.ServiceError)]
    [InlineData(ServicePhase.Maintenance, ProtectionState.Maintenance)]
    [InlineData((ServicePhase)99, ProtectionState.ServiceError)]
    public void NonReadyServiceNeverRequestsAuthorization(ServicePhase phase, ProtectionState expected)
    {
        var decision = PolicyEvaluator.Evaluate(Policy, Context with { Phase = phase });

        Assert.Equal(expected, decision.State);
        Assert.False(decision.RequestsNetworkAuthorization);
    }

    [Fact]
    public void DefaultsToRestricted()
    {
        Assert.False(default(PolicyDecision).RequestsNetworkAuthorization);
        Assert.Equal(ProtectionState.Restricted, default(PolicyDecision).State);
        AssertRestricted(null, Context, DecisionReason.MissingOrInvalidPolicy);
        AssertRestricted(Policy with { Revision = 0 }, Context, DecisionReason.MissingOrInvalidPolicy);
        AssertRestricted(Policy with { AllowedNetworks = default }, Context, DecisionReason.MissingOrInvalidPolicy);
    }

    [Fact]
    public void DenyOverridesAllowAndOtherNetworksRequireAnExplicitMatch()
    {
        AssertRestricted(Policy with { DeniedNetworks = ["office"] }, Context, DecisionReason.DeniedNetwork);
        AssertRestricted(Policy with { AllowedNetworks = ["other"] }, Context, DecisionReason.NetworkNotAllowed);
    }

    [Theory]
    [InlineData(OutboundRoute.Direct, "IN", DecisionReason.DeniedCountry)]
    [InlineData(OutboundRoute.Direct, "AF", DecisionReason.ConditionsSatisfied)]
    [InlineData(OutboundRoute.Direct, null, DecisionReason.UnverifiedEgress)]
    [InlineData(OutboundRoute.Direct, "XX", DecisionReason.UnverifiedEgress)]
    [InlineData(OutboundRoute.Direct, "ZZ", DecisionReason.UnverifiedEgress)]
    [InlineData(OutboundRoute.Unknown, "AF", DecisionReason.UnverifiedEgress)]
    [InlineData(OutboundRoute.VpnTunnel, "IN", DecisionReason.ConditionsSatisfied)]
    [InlineData(OutboundRoute.VpnTunnel, null, DecisionReason.ConditionsSatisfied)]
    public void CountryGateRestrictsDirectEgressAndAcceptsAVerifiedTunnel(
        OutboundRoute route, string? countryCode, DecisionReason expected)
    {
        var observation = Observation with
        {
            Route = route,
            EgressCountryCode = countryCode,
            VpnAdapterId = route == OutboundRoute.VpnTunnel ? FirstVpnAdapter : null
        };
        var decision = PolicyEvaluator.Evaluate(CountryPolicy, Context with { Network = observation });

        Assert.Equal(expected, decision.Reason);
        Assert.Equal(expected == DecisionReason.ConditionsSatisfied, decision.RequestsNetworkAuthorization);
    }

    [Fact]
    public void MultipleManuallySelectedAdaptersCanQualifyButUnknownAdaptersCannot()
    {
        var tunnel = Observation with { Route = OutboundRoute.VpnTunnel };
        var context = Context with { Network = tunnel };

        foreach (var adapter in CountryPolicy.TrustedVpnAdapterIds)
        {
            var observed = context with { Network = tunnel with { VpnAdapterId = adapter } };
            Assert.True(PolicyEvaluator.Evaluate(CountryPolicy, observed).RequestsNetworkAuthorization);
            AssertRestricted(CountryPolicy with { TrustedVpnAdapterIds = [] }, observed, DecisionReason.VpnAdapterNotApproved);
        }

        AssertRestricted(CountryPolicy, context, DecisionReason.UnverifiedEgress);
        AssertRestricted(CountryPolicy, context with { Network = tunnel with { VpnAdapterId = Guid.Empty } },
            DecisionReason.VpnAdapterNotApproved);
        var unapprovedAdapter = new Guid("03c40301-750a-4c11-b4cb-e123d3f93ddd");
        AssertRestricted(CountryPolicy, context with { Network = tunnel with { VpnAdapterId = unapprovedAdapter } },
            DecisionReason.VpnAdapterNotApproved);
        AssertRestricted(CountryPolicy, context with
        {
            Network = tunnel with { Route = OutboundRoute.Direct, EgressCountryCode = "IN", VpnAdapterId = SecondVpnAdapter }
        }, DecisionReason.DeniedCountry);
    }

    [Fact]
    public void VpnEvidenceMustBeCurrentAndStillRequiresAnAuthorizedNetwork()
    {
        var policy = CountryPolicy;
        var tunnel = Observation with { Route = OutboundRoute.VpnTunnel, VpnAdapterId = FirstVpnAdapter };
        var context = Context with { Network = tunnel };

        AssertRestricted(policy, context with { Network = tunnel with { Status = EvidenceStatus.Unknown } },
            DecisionReason.UnverifiedNetwork);
        AssertRestricted(policy, context with { NetworkGeneration = tunnel.Generation + 1 }, DecisionReason.StaleNetwork);
        AssertRestricted(policy, context with { Authorization = null }, DecisionReason.MissingOrInvalidAuthorization);
        AssertRestricted(policy with { DeniedNetworks = ["office"] }, context, DecisionReason.DeniedNetwork);
        AssertRestricted(policy with { BlockedDirectCountryCode = "India" }, context, DecisionReason.MissingOrInvalidPolicy);
    }

    [Fact]
    public void UnknownIdentityAndConflictingNetworkAreRestricted()
    {
        AssertRestricted(Policy, Context with { VerifiedExecutableIdentity = null }, DecisionReason.UnknownIdentity);
        AssertRestricted(Policy, Context with { Network = null }, DecisionReason.UnverifiedNetwork);
        AssertRestricted(Policy, Context with { Network = Observation with { Status = EvidenceStatus.Conflicting } },
            DecisionReason.UnverifiedNetwork);
        AssertRestricted(Policy, Context with { Network = Observation with { Status = EvidenceStatus.Unknown, NetworkId = "vpn" } },
            DecisionReason.UnverifiedNetwork);
    }

    [Fact]
    public void NetworkEvidenceExpiresExactlyAtTheFreshnessBoundary()
    {
        var boundary = Now - Policy.EvidenceLifetime;
        Assert.True(PolicyEvaluator.Evaluate(Policy,
            Context with { Network = Observation with { ObservedAt = boundary.AddTicks(1) } }).RequestsNetworkAuthorization);
        AssertRestricted(Policy, Context with { Network = Observation with { ObservedAt = boundary } }, DecisionReason.StaleNetwork);
        AssertRestricted(Policy, Context with { Network = Observation with { ObservedAt = Now.AddTicks(1) } }, DecisionReason.StaleNetwork);
        AssertRestricted(Policy, Context with { NetworkGeneration = 4 }, DecisionReason.StaleNetwork);
    }

    [Theory]
    [InlineData(NetworkChange.Route)]
    [InlineData(NetworkChange.Address)]
    [InlineData(NetworkChange.PowerSuspend)]
    [InlineData(NetworkChange.PowerResume)]
    public async Task TransitionForbidsLateEvidenceAndPreviousAuthorization(NetworkChange change)
    {
        var evidence = new NetworkEvidence();
        var old = Observation with { Generation = evidence.Read().Generation };
        Assert.True(evidence.TryPublish(old));
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var late = Task.Run(async () =>
        {
            await release.Task;
            return evidence.TryPublish(old with { ObservedAt = Now });
        });
        evidence.Invalidate(change);
        release.SetResult();
        Assert.False(await late);
        var current = evidence.Read();
        var context = Context with
        {
            NetworkGeneration = current.Generation,
            Network = current.Observation,
            Authorization = Authorization with { NetworkGeneration = old.Generation }
        };
        AssertRestricted(Policy, context, DecisionReason.UnverifiedNetwork);
        var fresh = old with { Generation = current.Generation };
        Assert.True(evidence.TryPublish(fresh));
        AssertRestricted(Policy, context with { Network = fresh }, DecisionReason.MissingOrInvalidAuthorization);
        Assert.Equal((current.Generation, change), evidence.TakeChanges());
    }

    [Fact]
    public void ChangeStormCoalescesAndClearsOneObservation()
    {
        var evidence = new NetworkEvidence();
        var old = Observation with { Generation = evidence.Read().Generation };
        Assert.True(evidence.TryPublish(old));
        Parallel.For(0, 10000, i => evidence.Invalidate(i % 2 == 0 ? NetworkChange.Route : NetworkChange.Address));
        Assert.Equal((10001L, NetworkChange.Route | NetworkChange.Address), evidence.TakeChanges());
        Assert.Equal((10001L, NetworkChange.None), evidence.TakeChanges());
        Assert.Null(evidence.Read().Observation);
        Assert.False(evidence.TryPublish(old));
    }

    [Fact]
    public void AdministrativeGrantMustMatchTheCurrentApplicationPolicyAndNetwork()
    {
        AdministrativeAuthorization?[] invalidGrants =
        [
            null,
            Authorization with { ApplicationId = Guid.Empty },
            Authorization with { PolicyRevision = 1 },
            Authorization with { NetworkGeneration = 2 },
            Authorization with { NetworkId = "other" },
            Authorization with { IssuedAt = Now.AddTicks(1) },
            Authorization with { ExpiresAt = Now }
        ];

        foreach (var grant in invalidGrants)
        {
            AssertRestricted(Policy, Context with { Authorization = grant }, DecisionReason.MissingOrInvalidAuthorization);
        }
    }

    private static void AssertRestricted(ProtectionPolicy? policy, EvaluationContext context, DecisionReason reason)
    {
        var decision = PolicyEvaluator.Evaluate(policy, context);
        Assert.Equal(ProtectionState.Restricted, decision.State);
        Assert.Equal(reason, decision.Reason);
    }
}
