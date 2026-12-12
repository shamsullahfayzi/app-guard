using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using static AppGuard.Network.WfpNative;

namespace AppGuard.Network;

public sealed unsafe partial class WfpRestrictionStore
{
    private const string RouteTarget = "AG-Route-Target";
    private const string RouteFixture = @"C:\Program Files\AppGuard-RouteLab\Enrolled\AppGuard.WfpLab.exe";
    private const string TunnelPermitName = "AppGuard tunnel permit lab";
    private static readonly Guid NextHopInterfaceKey = new("93ae8f5b-7f6f-4719-98c8-14e97429ef04");
    private static readonly Guid LocalAddressKey = new("d9ee00de-c1ef-4617-bfe3-ffd8f5a08957");

    /// <summary>Tests route-bound exceptions for the fixed fixture in the isolated target guest.</summary>
    public IDisposable OpenTunnelPermitLab(string executablePath, IReadOnlyCollection<Guid> approvedAdapters)
    {
        if (!string.Equals(Environment.MachineName, RouteTarget, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(executablePath, RouteFixture, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Tunnel permits are limited to the isolated route fixture.");
        ArgumentNullException.ThrowIfNull(approvedAdapters);
        if (approvedAdapters.Count is < 1 or > 8 || approvedAdapters.Contains(Guid.Empty))
            throw new ArgumentException("Select one to eight lab adapter IDs.", nameof(approvedAdapters));

        return OpenRoutePermits([executablePath], approvedAdapters, []);
    }

    public IDisposable OpenHostRoutePermits(IReadOnlyCollection<string> executablePaths,
        IReadOnlyCollection<Guid> approvedAdapters, IReadOnlyCollection<(Guid Adapter, IPAddress Address)> directRoutes)
    {
        if (!_hostPolicy) throw new InvalidOperationException("Use the host policy store.");
        return OpenRoutePermits(executablePaths, approvedAdapters, directRoutes);
    }

    private TunnelPermitSession OpenRoutePermits(IReadOnlyCollection<string> executablePaths,
        IReadOnlyCollection<Guid> approvedAdapters, IReadOnlyCollection<(Guid Adapter, IPAddress Address)> directRoutes)
    {
        byte[][] appIds = executablePaths.Select(GetApplicationId).ToArray();
        var session = new TunnelPermitSession(OpenDynamicEngine());
        try
        {
            nint engine = session.Engine;
            Check(FwpmTransactionBegin0(engine, 0), nameof(FwpmTransactionBegin0));
            foreach (byte[] appId in appIds)
            {
                if (!HasCompleteRestriction(engine, appId))
                    throw new InvalidOperationException("Verify the permanent restrictions before permitting a route.");
            }

            foreach (Guid adapter in approvedAdapters.Distinct())
            {
                ulong route = GetRoute(adapter);
                foreach (byte[] appId in appIds)
                foreach (Guid layer in _layers.AsSpan(0, 2))
                    AddRoutePermit(engine, layer, appId, route, null);
            }
            foreach (var (adapter, address) in directRoutes)
            {
                int layer = address.AddressFamily == AddressFamily.InterNetwork ? 0 : 1;
                ulong route = GetRoute(adapter);
                foreach (byte[] appId in appIds)
                    AddRoutePermit(engine, _layers[layer], appId, route, address);
            }

            Check(FwpmTransactionCommit0(engine), nameof(FwpmTransactionCommit0));
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    private static ulong GetRoute(Guid adapter)
    {
        Check(ConvertInterfaceGuidToLuid(adapter, out ulong route), nameof(ConvertInterfaceGuidToLuid));
        return route != 0 ? route : throw new InvalidOperationException("Windows returned an empty interface identity.");
    }

    private void AddRoutePermit(nint engine, Guid layer, byte[] appId, ulong route, IPAddress? localAddress)
    {
        Guid provider = ProviderKey;
        ulong weight = ulong.MaxValue;
        string display = _hostPolicy ? DisplayName : TunnelPermitName;
        byte[] address = localAddress?.GetAddressBytes() ?? [];
        uint count = localAddress is null ? 2u : 3u;
        fixed (char* name = display)
        fixed (byte* data = appId)
        fixed (byte* addressData = address)
        {
            var app = new Blob { Size = (uint)appId.Length, Data = data };
            Condition* conditions = stackalloc Condition[3];
            conditions[0] = new Condition
            {
                FieldKey = AppIdConditionKey, Match = MatchEqual,
                Value = new Value { Type = ByteBlobType, Pointer = (nint)(&app) }
            };
            conditions[1] = new Condition
            {
                FieldKey = NextHopInterfaceKey, Match = MatchEqual,
                Value = new Value { Type = UInt64Type, Pointer = (nint)(&route) }
            };
            if (localAddress is not null)
            {
                conditions[2] = new Condition
                {
                    FieldKey = LocalAddressKey, Match = MatchEqual,
                    Value = address.Length == 4
                        ? new Value { Type = 3, Pointer = (nint)BinaryPrimitives.ReadUInt32BigEndian(address) }
                        : new Value { Type = 11, Pointer = (nint)addressData }
                };
            }
            var permit = new Filter
            {
                Key = Guid.NewGuid(), Display = new DisplayData { Name = name }, ProviderKey = &provider,
                LayerKey = layer, SublayerKey = SublayerKey,
                Weight = new Value { Type = UInt64Type, Pointer = (nint)(&weight) },
                ConditionCount = count, Condition = conditions,
                Action = new FilterAction { Type = Permit }
            };
            Check(FwpmFilterAdd0(engine, permit, 0, 0), nameof(FwpmFilterAdd0));
            Check(FwpmFilterGetByKey0(engine, permit.Key, out Filter* stored), nameof(FwpmFilterGetByKey0));
            try
            {
                if (stored is null || stored->Key != permit.Key || stored->LayerKey != layer || stored->SublayerKey != SublayerKey ||
                    !MatchesProvider(stored->ProviderKey) || stored->Action.Type != Permit ||
                    (stored->Flags & ~FilterIndexed) != 0 || stored->ConditionCount != count || stored->Condition is null ||
                    stored->Weight.Type != UInt64Type || stored->Weight.Pointer == 0 || *(ulong*)stored->Weight.Pointer != weight ||
                    !MatchesTunnelConditions(stored->Condition, appId, route) ||
                    (localAddress is not null && !MatchesLocalAddress(stored->Condition[2], conditions[2].Value, address)))
                    throw new InvalidOperationException("The staged WFP permit did not match the requested route.");
            }
            finally { Free(stored); }
        }
    }

    private static bool MatchesLocalAddress(Condition stored, Value value, ReadOnlySpan<byte> address) =>
        stored.FieldKey == LocalAddressKey && stored.Match == MatchEqual && stored.Value.Type == value.Type &&
        (address.Length == 4 ? (uint)stored.Value.Pointer == (uint)value.Pointer
            : stored.Value.Pointer != 0 && new ReadOnlySpan<byte>((void*)stored.Value.Pointer, 16).SequenceEqual(address));

    private static bool MatchesTunnelConditions(Condition* conditions, ReadOnlySpan<byte> appId, ulong route)
    {
        ref Condition app = ref conditions[0];
        ref Condition tunnel = ref conditions[1];
        return app.FieldKey == AppIdConditionKey && app.Match == MatchEqual && app.Value.Type == ByteBlobType &&
            app.Value.Pointer != 0 && MatchesBlob(*(Blob*)app.Value.Pointer, appId) &&
            tunnel.FieldKey == NextHopInterfaceKey && tunnel.Match == MatchEqual && tunnel.Value.Type == UInt64Type &&
            tunnel.Value.Pointer != 0 && *(ulong*)tunnel.Value.Pointer == route;
    }

    private sealed class TunnelPermitSession(nint engine) : IDisposable
    {
        private nint _engine = engine;
        internal nint Engine => _engine;

        public void Dispose()
        {
            nint current = Interlocked.Exchange(ref _engine, 0);
            if (current != 0) _ = FwpmEngineClose0(current);
        }
    }
}
