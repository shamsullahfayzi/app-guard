using System.Globalization;
using System.Net;
using AppGuard.Network;
using AppGuard.WfpLab;

try
{
    if (args is ["installed-preview-user-check", var sid, var outputDirectory, "connected" or "decoy"])
        return InstalledPreviewUserCheck.Run(sid, outputDirectory, args[3] == "decoy");

    if (args is ["tunnel-route-lab", var routeFixture, .. var adapterIds] && Console.IsInputRedirected)
    {
        using var permits = new WfpRestrictionStore().OpenTunnelPermitLab(routeFixture, Array.ConvertAll(adapterIds, Guid.Parse));
        Console.WriteLine("Verified current-session tunnel permits. Direct egress remains restricted.");
        await Task.WhenAny(Task.Run(Console.ReadLine), Task.Delay(TimeSpan.FromMinutes(5)));
        return 0;
    }

    if (args is ["watchdog-child"] && Console.IsInputRedirected && Console.IsOutputRedirected)
    {
        var peer = new IPEndPoint(IPAddress.Parse("192.0.2.20"), 52000);
        Console.WriteLine("Watchdog child ready.");
        while (await Console.In.ReadLineAsync() is "probe")
        {
            try
            {
                await TrafficFixture.ProbeAsync(peer, "tcp", 3, TimeSpan.FromMilliseconds(100), null);
                Console.WriteLine("Watchdog probe complete.");
            }
            catch (System.Net.Sockets.SocketException error) when (error.SocketErrorCode == System.Net.Sockets.SocketError.AccessDenied)
            {
                Console.WriteLine("Watchdog probe denied.");
            }
        }
        return 0;
    }

    if (args is ["reject-update", var enrolledPath] &&
        string.Equals(enrolledPath, @"C:\Program Files\AppGuard-Phase3\Enrolled\AppGuard.WfpLab.exe", StringComparison.OrdinalIgnoreCase))
    {
        var store = new WfpRestrictionStore();
        if (!store.IsRestrictionInstalled(enrolledPath)) return 3;
        using var fault = new CancellationTokenSource();
        fault.Cancel();
        try
        {
            store.RemoveRestriction(enrolledPath, fault.Token.ThrowIfCancellationRequested);
        }
        catch (OperationCanceledException ex) when (ex.CancellationToken == fault.Token)
        {
            Console.WriteLine("Cancelled after an owned filter deletion was staged.");
            if (!store.IsRestrictionInstalled(enrolledPath)) return 3;
            store.ApplyRestriction(enrolledPath);
            Console.WriteLine("Four filters verified after rollback and after reconciliation.");
            return 0;
        }
        return 2;
    }

    if (args is ["reuse", var destination, var portText, var source, var sourcePortText])
    {
        var remote = IPEndPoint.Parse(destination.Contains(':') ? $"[{destination}]:{portText}" : $"{destination}:{portText}");
        var local = new IPEndPoint(IPAddress.Parse(source), int.Parse(sourcePortText, CultureInfo.InvariantCulture));
        await TrafficFixture.ProbeAsync(remote, "tcp", 3, TimeSpan.FromMilliseconds(200), null, local);
        return 0;
    }
    if (args is ["apply" or "status" or "remove" or "keys", var path])
    {
        var restrictions = string.Equals(path, WfpRestrictionStore.WorkstationPowerFixture, StringComparison.OrdinalIgnoreCase)
            ? WfpRestrictionStore.ForWorkstationPowerLab()
            : new WfpRestrictionStore();
        switch (args[0])
        {
            case "keys":
                foreach (var (key, present) in restrictions.ReadPersistentFilterKeys(path))
                    Console.WriteLine($"{key:D} {(present ? "present" : "absent")}");
                return 0;
            case "apply":
                restrictions.ApplyRestriction(path);
                break;
            case "remove":
                restrictions.RemoveRestriction(path);
                Console.WriteLine("Restriction removal completed.");
                return 0;
        }

        if (restrictions.IsRestrictionInstalled(path))
        {
            Console.WriteLine(FormattableString.Invariant($"{DateTimeOffset.UtcNow:O} Four expected WFP filters verified by readback."));
            return 0;
        }

        Console.WriteLine("The expected WFP restriction is incomplete or absent.");
        return 3;
    }

    if (args.Length is 4 or 6 or 7 &&
        args[1] is "tcp" or "udp" &&
        IPAddress.TryParse(args[2], out var address) &&
        int.TryParse(args[3], NumberStyles.None, CultureInfo.InvariantCulture, out var port) &&
        port is > 0 and <= 65535)
    {
        var endpoint = new IPEndPoint(address, port);
        if (args is ["listen", ..] && args.Length == 4)
        {
            await TrafficFixture.ListenAsync(endpoint, args[1]);
            return 0;
        }

        if (args[0] == "probe" && args.Length is 6 or 7 &&
            int.TryParse(args[4], NumberStyles.None, CultureInfo.InvariantCulture, out var count) &&
            int.TryParse(args[5], NumberStyles.None, CultureInfo.InvariantCulture, out var interval) &&
            count is > 0 and <= 10000 && interval is >= 10 and <= 10000 &&
            (args.Length == 6 || count > 3))
        {
            var releaseFile = args.Length == 7 ? args[6] : null;
            await TrafficFixture.ProbeAsync(endpoint, args[1], count, TimeSpan.FromMilliseconds(interval), releaseFile);
            return 0;
        }
    }

    Console.Error.WriteLine("Usage: apply|status|remove|keys <absolute-fixture-exe-path>");
    Console.Error.WriteLine("       listen <tcp|udp> <ip> <port>");
    Console.Error.WriteLine("       probe <tcp|udp> <ip> <port> <count> <interval-ms> [release-file-after-sequence-3]");
    return 1;
}
catch (Exception error) when (error is IOException or OperationCanceledException or
    System.Net.Sockets.SocketException or ArgumentException or WfpException or NotSupportedException or InvalidOperationException)
{
    Console.Error.WriteLine(error.Message);
    return 2;
}
