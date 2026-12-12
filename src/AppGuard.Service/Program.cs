using AppGuard.Contracts;
using AppGuard.Core;
using AppGuard.Infrastructure;
using AppGuard.Network;
using AppGuard.Processes;
using AppGuard.Service;

if (args is ["--host-country-service"])
{
    HostCountryInstallation.Run();
    return 0;
}

if (args is ["--configure-host-country", var configuration])
{
    return await HostCountryInstallation.ConfigureAsync(configuration);
}

if (args is ["--host-country-policy", var payload, var statusPipe, var desktopId] &&
    int.TryParse(desktopId, out int parentId))
{
    return await HostCountryWorker.RunAsync(payload, statusPipe, parentId);
}

if (args is ["--installed-preview-service"])
{
    InstalledPreview.Run();
    return 0;
}

if (args is ["--provision-preview-policy"])
{
    InstalledPreview.ProvisionPolicy();
    return 0;
}

if (args is ["--launch-recovery-lab", var recoveryStage, var recoveryPin] &&
    recoveryPin.Length == 64 && recoveryPin.All(Uri.IsHexDigit))
{
    await LaunchRecoveryLab.RunAsync(recoveryStage, Convert.FromHexString(recoveryPin)).ConfigureAwait(false);
    return 0;
}

if (args is [var faultAction, var faultStage] && faultAction is
    "--provision-fault-checkpoint" or "--read-fault-checkpoint" or "--verify-fault-acl" or "--flush-fault-registration" or "--installed-fault-service" or "--check-boot-compatibility" or "--restore-boot-lab" or "--remove-boot-lab-filters" or "--restrict-boot-fixture-execution" or "--attempt-direct-boot-launch")
{
    switch (faultAction)
    {
        case "--provision-fault-checkpoint": InstalledFaultLab.Provision(faultStage); break;
        case "--read-fault-checkpoint": InstalledFaultLab.ReadPolicy(faultStage); break;
        case "--verify-fault-acl": InstalledFaultLab.VerifyAcl(faultStage); break;
        case "--flush-fault-registration": InstalledFaultLab.FlushRegistration(faultStage); break;
        case "--installed-fault-service": InstalledFaultLab.RunService(faultStage); break;
        case "--check-boot-compatibility": InstalledFaultLab.CheckBootCompatibility(faultStage); break;
        case "--restore-boot-lab": InstalledFaultLab.RestoreBootLab(faultStage); break;
        case "--remove-boot-lab-filters": InstalledFaultLab.RemoveBootLabFilters(faultStage); break;
        case "--restrict-boot-fixture-execution": InstalledFaultLab.RestrictFixtureExecution(faultStage); break;
        case "--attempt-direct-boot-launch": await InstalledFaultLab.AttemptDirectBootLaunchAsync(faultStage).ConfigureAwait(false); break;
    }
    return 0;
}

if (args is ["--hardening-lab", var hardeningStage, var hardeningPin] &&
    hardeningPin.Length == 64 && hardeningPin.All(Uri.IsHexDigit))
{
    await HardeningLab.RunAsync(hardeningStage, Convert.FromHexString(hardeningPin)).ConfigureAwait(false);
    return 0;
}

if (args is ["--desktop-status-lab", var pipe] && pipe.StartsWith("AppGuard.Desktop.Lab.", StringComparison.Ordinal))
{
    using var server = new LocalPolicyPipe(pipe, PolicyPipeAccess.ReadOnly);
    using var stop = new CancellationTokenSource();
    Task untilParentCloses = Task.Run(Console.ReadLine);
    _ = untilParentCloses.ContinueWith(_ => stop.Cancel(), CancellationToken.None,
        TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    try
    {
        while (!stop.IsCancellationRequested)
        {
            await server.ServeOnceAsync((request, _) => new PolicyReply(1,
                request?.Operation == "status" ? "ok" : "denied", 1, 30, "unverified"), stop.Token).ConfigureAwait(false);
        }
    }
    catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    return 0;
}

if (args is ["--ipc-lab"])
{
    await IpcLab.RunAsync(@"C:\Program Files\AppGuard-Phase3\Enrolled\AppGuard.WfpLab.exe").ConfigureAwait(false);
    return 0;
}

if (args is ["--watchdog-lab", var watchdogStage, var watchdogPin] &&
    watchdogPin.Length == 64 && watchdogPin.All(Uri.IsHexDigit))
{
    await WatchdogLab.RunAsync(watchdogStage, Convert.FromHexString(watchdogPin)).ConfigureAwait(false);
    return 0;
}

if (args is ["--check-identity-lab", var image, var hash, var kind] &&
    hash.Length == 64 && hash.All(Uri.IsHexDigit) &&
    Enum.TryParse<ExecutableKind>(kind, out var executableKind))
{
    var status = ExecutableIdentityVerifier.Verify(image, Convert.FromHexString(hash), executableKind);
    var now = DateTimeOffset.UtcNow;
    var policy = new ProtectionPolicy(Guid.NewGuid(), hash, 1, ["lab"], [], TimeSpan.FromSeconds(30), ShutdownMode.Disabled);
    var context = new EvaluationContext(ServicePhase.Ready, now, 1,
        status == ImageIdentityStatus.Verified ? hash : null,
        new NetworkObservation(1, now, "lab", EvidenceStatus.Verified),
        new AdministrativeAuthorization(policy.ApplicationId, 1, 1, "lab", now, now.AddSeconds(30)));
    var intent = PolicyEvaluator.Evaluate(policy, context);
    Console.WriteLine($"Lab image identity: {status}. Policy intent: {intent.Reason}.");
    return 0;
}

// This restricted worker entry point is for the isolated lifecycle fixture.
// The committed filters belong to WFP and must survive termination of the worker.
if (args is not ["--restricted-lab-worker"] and not ["--network-evidence-lab-worker"] and not ["--power-evidence-lab-worker"]) return 1;
var powerLab = args is ["--power-evidence-lab-worker"];
var fixture = powerLab
    ? WfpRestrictionStore.WorkstationPowerFixture
    : @"C:\Program Files\AppGuard-Phase3\Enrolled\AppGuard.WfpLab.exe";
if (!File.Exists(fixture)) return 2;
var store = powerLab ? WfpRestrictionStore.ForWorkstationPowerLab() : new WfpRestrictionStore();
store.ApplyRestriction(fixture);
if (args is not ["--restricted-lab-worker"])
{
    var evidence = new NetworkEvidence();
    var sample = new NetworkObservation(evidence.Read().Generation, DateTimeOffset.UtcNow, "lab", EvidenceStatus.Verified);
    _ = evidence.TryPublish(sample);
    using var changes = new WindowsNetworkChanges(evidence);
    Console.WriteLine("Restricted worker ready.");
    using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(250));
    while (await timer.WaitForNextTickAsync().ConfigureAwait(false))
    {
        var update = evidence.TakeChanges();
        if (update.Changes == NetworkChange.None) continue;
        var rejected = !evidence.TryPublish(sample);
        var current = evidence.Read();
        if (!rejected || current.Observation is not null || !store.IsRestrictionInstalled(fixture))
        {
            throw new InvalidOperationException("Stale evidence or incomplete WFP restriction after transition.");
        }
        Console.WriteLine(FormattableString.Invariant($"Generation {update.Generation}: {update.Changes}; stale completion rejected; four filters verified."));
    }
    return 0;
}
Console.WriteLine("Restricted worker ready.");
await Task.Delay(Timeout.InfiniteTimeSpan).ConfigureAwait(false);
return 0;
