using System.Diagnostics.CodeAnalysis;
using System.Security.Principal;
using System.Text.Json;
using AppGuard.Contracts;
using AppGuard.Network;
using Microsoft.Win32;

namespace AppGuard.Service;

internal static class HostCountryInstallation
{
    internal static void Run() => InstalledFaultLab.RunServiceHost(HostCountryPolicy.ServiceName, ServeAsync);

    private static async Task ServeAsync(CancellationToken stop)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem) throw new UnauthorizedAccessException();
        using var registry = OpenRegistry();
        try
        {
            registry.SetValue(HostCountryPolicy.StatusValue, "Starting background protection…");
            HostCountryPolicy? policy = Read(registry);
            if (policy is { Programs.Length: > 0 })
            {
                while (!stop.IsCancellationRequested)
                {
                    int result = await HostCountryWorker.RunPolicyAsync(policy, message =>
                    {
                        registry.SetValue(HostCountryPolicy.StatusValue, message);
                        if (message.StartsWith("Blocks verified", StringComparison.Ordinal))
                            registry.SetValue("Verified", 1);
                        return Task.CompletedTask;
                    }, stop);
                    if (result == 0) break;
                    registry.SetValue("Verified", 0);
                    await Task.Delay(TimeSpan.FromSeconds(5), stop);
                }
            }
            else
            {
                registry.SetValue(HostCountryPolicy.StatusValue, "Background service running. No executables selected.");
                registry.SetValue("Verified", 1);
                await Task.Delay(Timeout.InfiniteTimeSpan, stop);
            }
        }
        finally
        {
            registry.SetValue("Verified", 0);
            if (stop.IsCancellationRequested)
                registry.SetValue(HostCountryPolicy.StatusValue, "Background service stopped. Persistent blocks stay in place.");
        }
    }

    internal static async Task<int> ConfigureAsync(string payload)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) || payload.Length > 25_000)
            return 1;
        using var exclusive = new Mutex(false, @"Global\AppGuard.HostCountryPolicy.Configure", out bool first);
        if (!first) return 1;
        try
        {
            var change = JsonSerializer.Deserialize<HostCountryPolicy>(Convert.FromBase64String(payload));
            Validate(change);
            using var registry = OpenRegistry();
            HostCountryPolicy? previous = Read(registry);
            var before = previous?.Programs ?? [];
            var paths = change.Programs.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            HostCountryPolicy next = change.Remove
                ? (previous ?? new("AF", [], [], false)) with
                {
                    Programs = before.Except(paths, StringComparer.OrdinalIgnoreCase).ToArray()
                }
                : change with { Programs = before.Union(paths, StringComparer.OrdinalIgnoreCase).ToArray() };
            if (next.Programs.Length > 32) return 1;
            if (!change.Remove && paths.Any(program => !File.Exists(program) ||
                string.Equals(program, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)))
                return 1;

            await InstalledFaultLab.SetHostPolicyServiceStateAsync(running: false);
            try
            {
                var store = WfpRestrictionStore.ForHostCountryPolicy();
                foreach (string path in paths)
                {
                    if (change.Remove) store.RemoveRestriction(path);
                    else store.ApplyRestriction(path);
                }
                registry.SetValue("Verified", 0);
                registry.SetValue(HostCountryPolicy.PolicyValue, JsonSerializer.Serialize(next));
                await InstalledFaultLab.SetHostPolicyServiceStateAsync(running: true);
                for (int attempt = 0; attempt < 48; attempt++)
                {
                    if (registry.GetValue("Verified") is 1) return 0;
                    await Task.Delay(250);
                }
                throw new TimeoutException("The background service did not verify the policy.");
            }
            catch
            {
                await InstalledFaultLab.SetHostPolicyServiceStateAsync(running: false);
                if (previous is null) registry.DeleteValue(HostCountryPolicy.PolicyValue, throwOnMissingValue: false);
                else registry.SetValue(HostCountryPolicy.PolicyValue, JsonSerializer.Serialize(previous));
                await InstalledFaultLab.SetHostPolicyServiceStateAsync(running: true);
                throw;
            }
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error is WfpException or WfpReadbackException ? error.Message : error.GetType().Name);
            return 1;
        }
    }

    internal static void Validate([NotNull] HostCountryPolicy? policy)
    {
        if (policy is null || policy.Programs is not { Length: >= 1 and <= 32 } ||
            policy.VpnAdapters is not { Length: <= 16 } || policy.VpnAdapters.Contains(Guid.Empty) ||
            (!policy.Remove && !policy.HasValidCountrySelection))
            throw new InvalidDataException("Invalid country and VPN policy.");
    }

    private static RegistryKey OpenRegistry() => Registry.LocalMachine.OpenSubKey(HostCountryPolicy.RegistryPath, writable: true)
        ?? throw new InvalidOperationException("Install the AppGuard background service first.");

    private static HostCountryPolicy? Read(RegistryKey registry) =>
        registry.GetValue(HostCountryPolicy.PolicyValue) is string { Length: <= 20_000 } json
            ? JsonSerializer.Deserialize<HostCountryPolicy>(json) : null;
}
