using System.Diagnostics;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using AppGuard.Contracts;
using AppGuard.Core;
using AppGuard.Network;
using Microsoft.Win32.SafeHandles;

namespace AppGuard.Service;

internal static partial class HostCountryWorker
{
    internal const string WorkerMutex = @"Global\AppGuard.HostCountryPolicy.Worker";

    public static async Task<int> RunAsync(string payload, string pipeName, int parentId)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
            !Guid.TryParseExact(pipeName, "N", out _) || parentId <= 0 || payload.Length > 25_000)
            return 1;

        using var parent = Process.GetProcessById(parentId);
        using var pipe = new NamedPipeClientStream(".", "AppGuard.Host." + pipeName, PipeDirection.InOut,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(10_000);
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint server) || server != parent.Id || parent.HasExited)
            return 1;
        using var report = new StreamWriter(pipe) { AutoFlush = true };
        using var stop = new CancellationTokenSource();
        _ = WatchPipeAsync(pipe, stop);
        parent.EnableRaisingEvents = true;
        parent.Exited += (_, _) => stop.Cancel();
        if (parent.HasExited) return 1;
        using var exclusive = new Mutex(false, WorkerMutex, out bool first);
        if (!first)
        {
            await report.WriteLineAsync("AppGuard already has an active policy window or worker.");
            return 1;
        }

        HostCountryPolicy? policy;
        try { policy = JsonSerializer.Deserialize<HostCountryPolicy>(Convert.FromBase64String(payload)); }
        catch (Exception error) when (error is JsonException or FormatException) { return 1; }
        return await RunPolicyAsync(policy, report.WriteLineAsync, stop.Token);
    }

    internal static async Task<int> RunPolicyAsync(HostCountryPolicy? policy, Func<string, Task> report, CancellationToken stop)
    {
        string stage = "read policy";
        try
        {
            HostCountryInstallation.Validate(policy);
            string[] programs = policy.Programs.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            stage = "open the Windows policy store";
            var store = WfpRestrictionStore.ForHostCountryPolicy();
            if (policy.Remove)
            {
                foreach (string program in programs)
                    store.RemoveRestriction(program);
                await report("Selected AppGuard country and VPN rules were removed.");
                return 0;
            }

            stage = "verify executable paths";
            if (programs.Any(program => !File.Exists(program) ||
                string.Equals(program, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException();
            stage = "install persistent blocks";
            foreach (string program in programs)
                store.ApplyRestriction(program);

            stage = "install approved VPN exceptions";
            var evidence = new NetworkEvidence();
            var gate = new Lock();
            IDisposable? direct = null;
            IDisposable? tunnel = null;
            Guid[] vpnAdapters = [];
            (Guid Adapter, System.Net.IPAddress Address)[] currentRoutes = [];
            void InvalidateDirect()
            {
                lock (gate)
                {
                    direct?.Dispose();
                    direct = null;
                    currentRoutes = [];
                }
            }
            using var changes = new WindowsNetworkChanges(evidence, InvalidateDirect);
            try
            {
                bool announced = false;
                while (!stop.IsCancellationRequested)
                {
                    long generation = evidence.Read().Generation;
                    Guid[] eligible = WindowsEgressAdapters.FindVpnAdapters();
                    Guid[] nextAdapters = policy.VpnAdapters.Distinct().Where(eligible.Contains).ToArray();
                    if (!announced || !vpnAdapters.SequenceEqual(nextAdapters) || evidence.TakeChanges().Changes != NetworkChange.None)
                    {
                        stage = "install approved VPN exceptions";
                        tunnel?.Dispose();
                        tunnel = policy.UsesCountryForVpn || nextAdapters.Length == 0
                            ? null : store.OpenHostRoutePermits(programs, nextAdapters, []);
                        vpnAdapters = nextAdapters;
                    }
                    if (!announced)
                    {
                        await report($"Blocks verified for {programs.Length} executable(s). Approved VPN adapters available: {vpnAdapters.Length}. Checking direct egress…");
                        announced = true;
                    }
                    stage = "verify direct egress";
                    Guid[] lookupAdapters = policy.UsesCountryForVpn ? vpnAdapters : [];
                    var observed = await Task.WhenAll(
                        PublicEgressCountry.CheckAsync(AddressFamily.InterNetwork, lookupAdapters, stop),
                        PublicEgressCountry.CheckAsync(AddressFamily.InterNetworkV6, lookupAdapters, stop));
                    lock (gate)
                    {
                        stop.ThrowIfCancellationRequested();
                        if (evidence.Read().Generation != generation) continue;
                        var routes = observed.OfType<PublicEgressCountry.Observation>()
                            .Where(item => policy.AllowsVerifiedCountry(item.Country))
                            .Select(item => (item.Adapter, item.Source)).ToArray();
                        if (!currentRoutes.SequenceEqual(routes))
                        {
                            InvalidateDirect();
                            if (routes.Length > 0) direct = store.OpenHostRoutePermits(programs, [], routes);
                            currentRoutes = routes;
                        }
                    }
                    string ipv4 = Describe(observed[0], policy, "IPv4");
                    string ipv6 = Describe(observed[1], policy, "IPv6");
                    await report($"{ipv4}. {ipv6}. Approved VPN adapters available: {vpnAdapters.Length}.");

                    long until = Environment.TickCount64 + 15_000;
                    while (Environment.TickCount64 < until && evidence.Read().Generation == generation)
                        await Task.Delay(250, stop);
                }
            }
            finally
            {
                InvalidateDirect();
                tunnel?.Dispose();
            }
            return 0;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { return 0; }
        catch (IOException) when (stop.IsCancellationRequested) { return 1; }
        catch (Exception error)
        {
            string detail = error switch
            {
                WfpException wfp => wfp.Message,
                WfpReadbackException readback => readback.Message,
                _ => error.GetType().Name + "."
            };
            await report($"AppGuard could not {stage}. {detail} Keep the selected apps closed and retry.");
            return 1;
        }
    }

    private static async Task WatchPipeAsync(Stream pipe, CancellationTokenSource stop)
    {
        try { _ = await pipe.ReadAsync(new byte[1], stop.Token); }
        catch (Exception error) when (error is IOException or OperationCanceledException or ObjectDisposedException) { }
        try { await stop.CancelAsync(); }
        catch (ObjectDisposedException) { }
    }

    private static string Describe(PublicEgressCountry.Observation? observation, HostCountryPolicy policy, string family)
    {
        string route = observation?.IsVpn == true ? "VPN " : !policy.UsesCountryForVpn || observation is not null ? "Direct " : "";
        if (observation is null) return $"{route}{family} blocked (country unavailable)";
        string decision = policy.AllowsVerifiedCountry(observation.Country) ? "allowed" : "blocked";
        return $"{route}{family} {decision} ({observation.Country})";
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
}
