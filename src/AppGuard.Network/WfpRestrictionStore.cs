using System.Security.Cryptography;
using static AppGuard.Network.WfpNative;

namespace AppGuard.Network;

/// <summary>Manages persistent, path-specific WFP blocks for AppGuard policies.</summary>
public sealed unsafe partial class WfpRestrictionStore
{
    private const uint BootTime = 2;
    private string DisplayName => _hostPolicy ? "AppGuard country and VPN policy" : "AppGuard restricted application lab";
    private const ushort SublayerWeight = 0x8001;
    private const ushort LegacySublayerWeight = 0x8000;
    private const ushort WorkstationPowerLabWeight = 0x8004;
    private const ushort HostPolicySublayerWeight = 0x8100;
    public const string WorkstationPowerFixture = @"C:\Program Files\AppGuard-PowerLab\Enrolled\AppGuard.WfpLab.exe";
    private readonly bool _workstationPowerLab;
    private readonly bool _hostPolicy;
    private Guid ProviderKey => _hostPolicy ? new("1dc962b5-82bc-48ec-921e-74324bcd891f") : new("784a521e-306f-446a-a47f-7bd1e1bf43a9");
    private Guid SublayerKey => _hostPolicy ? new("ba944946-f380-4b9a-a8dd-400af26c8e3b") : new("9edaf298-382f-47c9-a6ad-e870489f8d8c");
    private static readonly Guid AppIdConditionKey = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private readonly Guid[] _layers =
    [
        new("c38d57d1-05a7-4c33-904f-7fbceee60e82"), // ALE connect, IPv4
        new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"), // ALE connect, IPv6
        new("e1cd9fe7-f4b5-4273-96c0-592e487b8650"), // ALE receive/accept, IPv4
        new("a3b42c97-9f04-4672-b87e-cee9c483257f"), // ALE receive/accept, IPv6
    ];

    private ReadOnlySpan<byte> OwnershipMarker => _hostPolicy ? "AppGuard.HostCountry.v1"u8 : "AppGuard.RestrictedLab.v1"u8;
    private ReadOnlySpan<Guid> RestrictionLayers => _hostPolicy ? _layers.AsSpan(0, 2) : _layers;

    public WfpRestrictionStore() : this(false) { }

    private WfpRestrictionStore(bool workstationPowerLab, bool hostPolicy = false)
    {
        _workstationPowerLab = workstationPowerLab;
        _hostPolicy = hostPolicy;
        VerifyLayout();
    }

    public static WfpRestrictionStore ForWorkstationPowerLab() => new(true);

    public static WfpRestrictionStore ForHostCountryPolicy() => new(false, hostPolicy: true);

    public void ApplyRestriction(string executablePath)
    {
        byte[] appId = GetApplicationId(executablePath);
        using (var transaction = new Transaction(readOnly: false))
        {
            nint engine = transaction.Engine;
            if (!HasProvider(engine))
            {
                AddProvider(engine);
            }

            if (!HasSublayer(engine))
            {
                AddSublayer(engine);
            }

            foreach (Guid layer in RestrictionLayers)
            {
                Guid key = GetFilterKey(layer, appId);
                if (!HasFilter(engine, key, layer, appId))
                {
                    AddFilter(engine, key, layer, appId);
                }
            }

            if (!HasCompleteRestriction(engine, appId))
            {
                throw new WfpReadbackException("The staged AppGuard restriction is incomplete. The transaction was not committed.");
            }

            transaction.Commit();
        }

        if (!VerifyInstalled(appId))
        {
            throw new WfpReadbackException("WFP did not return the complete committed AppGuard restriction.");
        }
    }

    /// <summary>Checks the installed policy objects. Effective traffic decisions also depend on WFP arbitration.</summary>
    public bool IsRestrictionInstalled(string executablePath) => VerifyInstalled(GetApplicationId(executablePath));

    /// <summary>Reads each persistent fixture key independently, including disabled owned filters.</summary>
    public IReadOnlyList<(Guid Key, bool Present)> ReadPersistentFilterKeys(string executablePath)
    {
        byte[] appId = GetApplicationId(executablePath);
        using var transaction = new Transaction(readOnly: true);
        var keys = new List<(Guid, bool)>(_layers.Length);
        foreach (Guid layer in RestrictionLayers)
        {
            Guid key = GetFilterKey(layer, appId);
            keys.Add((key, HasFilter(transaction.Engine, key, layer, appId, forRemoval: true)));
        }
        transaction.Commit();
        return keys;
    }

    /// <summary>Checks compatibility without committing any boot-time filters.</summary>
    public IReadOnlyList<(Guid Layer, uint Status)> CheckBootFilterCompatibility(string executablePath)
    {
        byte[] appId = GetApplicationId(executablePath);
        var results = new List<(Guid, uint)>(_layers.Length);
        foreach (Guid layer in RestrictionLayers)
        {
            using var transaction = new Transaction(readOnly: false);
            if (!HasCompleteRestriction(transaction.Engine, appId))
                throw new InvalidOperationException("Verify the existing lab restriction before the boot-time preflight.");
            try
            {
                AddFilter(transaction.Engine, Guid.NewGuid(), layer, appId, BootTime);
                results.Add((layer, 0));
            }
            catch (WfpException error)
            {
                results.Add((layer, error.NativeCode));
            }
        }
        return results;
    }

    // Used only by the isolated pre-BFE trial. The persistent fixture remains committed.
    public void SetBootLabRestriction(string executablePath, bool installed)
    {
        byte[] appId = GetApplicationId(executablePath);
        using var transaction = new Transaction(readOnly: false);
        if (!HasProvider(transaction.Engine) || !HasSublayer(transaction.Engine) ||
            (installed && !HasCompleteRestriction(transaction.Engine, appId)))
            throw new InvalidOperationException("The owned fixture containers must be verified.");
        foreach (Guid layer in RestrictionLayers)
        {
            Guid key = GetFilterKey(layer, appId, boot: true);
            bool exists = HasFilter(transaction.Engine, key, layer, appId, boot: true);
            if (installed && !exists) AddFilter(transaction.Engine, key, layer, appId, BootTime);
            if (!installed && exists) Check(FwpmFilterDeleteByKey0(transaction.Engine, key), nameof(FwpmFilterDeleteByKey0));
            if (HasFilter(transaction.Engine, key, layer, appId, boot: true) != installed)
                throw new InvalidOperationException("Boot fixture filter readback did not match the requested state.");
        }
        transaction.Commit();
    }

    /// <summary>Removes the verified AppGuard rules for this path and retains the shared provider and sublayer.</summary>
    public void RemoveRestriction(string executablePath) => RemoveRestriction(executablePath, null);

    internal void RemoveRestriction(string executablePath, Action? afterStagedDeletion)
    {
        byte[] appId = GetApplicationId(executablePath);
        using var transaction = new Transaction(readOnly: false);
        nint engine = transaction.Engine;
        bool containersExist = HasProvider(engine, allowDisabled: true) & HasSublayer(engine);
        foreach (Guid layer in RestrictionLayers)
        {
            Guid key = GetFilterKey(layer, appId);
            if (HasFilter(engine, key, layer, appId, forRemoval: true))
            {
                if (!containersExist)
                {
                    throw new InvalidOperationException("Cannot establish ownership of the AppGuard restriction.");
                }

                Check(FwpmFilterDeleteByKey0(engine, key), nameof(FwpmFilterDeleteByKey0));
                afterStagedDeletion?.Invoke();
            }
        }

        transaction.Commit();
    }

    private bool VerifyInstalled(byte[] appId)
    {
        using var transaction = new Transaction(readOnly: true);
        bool installed = HasCompleteRestriction(transaction.Engine, appId);
        transaction.Commit();
        return installed;
    }

    private bool HasCompleteRestriction(nint engine, byte[] appId)
    {
        bool installed = HasProvider(engine) & HasSublayer(engine);
        foreach (Guid layer in RestrictionLayers)
        {
            installed &= HasFilter(engine, GetFilterKey(layer, appId), layer, appId);
        }

        return installed;
    }

    private byte[] GetApplicationId(string executablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        if (executablePath.Length < 4 || !char.IsAsciiLetter(executablePath[0]) || executablePath[1] != ':' ||
            !Path.IsPathFullyQualified(executablePath) || executablePath.AsSpan(2).Contains(':'))
        {
            throw new ArgumentException("Use an absolute drive-letter executable path.", nameof(executablePath));
        }

        string fullPath = Path.GetFullPath(executablePath);
        if (_workstationPowerLab && !string.Equals(fullPath, WorkstationPowerFixture, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Use the staged workstation power fixture.", nameof(executablePath));
        }
        if (!string.Equals(Path.GetExtension(fullPath), ".exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("AppGuard restrictions require an executable path.", nameof(executablePath));
        }

        Check(FwpmGetAppIdFromFileName0(fullPath, out Blob* blob), nameof(FwpmGetAppIdFromFileName0));
        try
        {
            if (blob is null || blob->Data is null || blob->Size is 0 or > 131_072)
            {
                throw new WfpReadbackException("WFP returned an invalid application identifier.");
            }

            return new ReadOnlySpan<byte>(blob->Data, (int)blob->Size).ToArray();
        }
        finally
        {
            Free(blob);
        }
    }

    private Guid GetFilterKey(Guid layer, ReadOnlySpan<byte> appId, bool boot = false)
    {
        ReadOnlySpan<byte> marker = boot ? "AppGuard.RestrictedLab.Boot.v1"u8 : OwnershipMarker;
        byte[] input = new byte[marker.Length + 16 + appId.Length];
        marker.CopyTo(input);
        layer.TryWriteBytes(input.AsSpan(marker.Length, 16));
        appId.CopyTo(input.AsSpan(marker.Length + 16));
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(input, hash);
        // Assign the RFC 9562 variant and version 8 for the application-defined key.
        hash[6] = (byte)((hash[6] & 0x0f) | 0x80);
        hash[8] = (byte)((hash[8] & 0x3f) | 0x80);
        return new Guid(hash[..16], bigEndian: true);
    }

    private bool HasProvider(nint engine, bool allowDisabled = false)
    {
        uint result = FwpmProviderGetByKey0(engine, ProviderKey, out Provider* provider);
        if (result == ProviderNotFound)
        {
            return false;
        }

        Check(result, nameof(FwpmProviderGetByKey0));
        try
        {
            if (provider is null || provider->Key != ProviderKey ||
                !MatchesFlags(provider->Flags, allowDisabled ? ProviderDisabled : 0) ||
                provider->ServiceName is not null || !MatchesBlob(provider->Data, OwnershipMarker))
            {
                throw new WfpReadbackException("The WFP provider failed its key, flags, service name, or ownership check.");
            }

            return true;
        }
        finally
        {
            Free(provider);
        }
    }

    private bool HasSublayer(nint engine)
    {
        uint result = FwpmSubLayerGetByKey0(engine, SublayerKey, out Sublayer* sublayer);
        if (result == SublayerNotFound)
        {
            return false;
        }

        Check(result, nameof(FwpmSubLayerGetByKey0));
        try
        {
            if (sublayer is null)
            {
                throw new WfpReadbackException("WFP returned a null AppGuard sublayer.");
            }

            bool keyMatches = sublayer->Key == SublayerKey;
            bool providerMatches = MatchesProvider(sublayer->ProviderKey);
            bool markerMatches = MatchesBlob(sublayer->Data, OwnershipMarker);
            // The isolated Windows lab returned 0x8001 for an owned sublayer requested at 0x8000.
            bool weightMatches = sublayer->Weight is SublayerWeight or LegacySublayerWeight ||
                (_hostPolicy && sublayer->Weight == HostPolicySublayerWeight) ||
                (_workstationPowerLab && sublayer->Weight == WorkstationPowerLabWeight);
            if (!keyMatches || sublayer->Flags != Persistent || !providerMatches ||
                !weightMatches || !markerMatches)
            {
                throw new WfpReadbackException(FormattableString.Invariant(
                    $"WFP sublayer check failed. Key match: {keyMatches}. Flags: 0x{sublayer->Flags:X8}. Provider match: {providerMatches}. Weight: 0x{sublayer->Weight:X4}, accepted: {weightMatches}. Ownership marker match: {markerMatches}."));
            }

            return true;
        }
        finally
        {
            Free(sublayer);
        }
    }

    private bool HasFilter(nint engine, Guid key, Guid layer, byte[] appId, bool forRemoval = false, bool boot = false)
    {
        uint result = FwpmFilterGetByKey0(engine, key, out Filter* filter);
        if (result == FilterNotFound)
        {
            return false;
        }

        Check(result, nameof(FwpmFilterGetByKey0));
        try
        {
            if (filter is null)
            {
                throw new WfpReadbackException("WFP returned a null AppGuard filter.");
            }

            bool keyMatches = filter->Key == key;
            bool layerMatches = filter->LayerKey == layer;
            bool sublayerMatches = filter->SublayerKey == SublayerKey;
            bool providerMatches = MatchesProvider(filter->ProviderKey);
            bool markerMatches = MatchesBlob(filter->ProviderData, OwnershipMarker);
            bool conditionMatches = MatchesCondition(filter, appId);
            bool ownedBlock = keyMatches && layerMatches && sublayerMatches && providerMatches &&
                markerMatches && conditionMatches && filter->Action.Type == Block;

            // BFE can report an indexed filter and an explicit hard-block action right.
            const uint disabled = 0x20;
            bool flagsMatch = boot
                ? (filter->Flags & ~(ClearActionRight | FilterIndexed | disabled)) == BootTime
                : MatchesFlags(filter->Flags, ClearActionRight | FilterIndexed);
            bool expectedConfiguration = flagsMatch &&
                filter->Weight.Type == 0 && filter->Context.Raw == 0;

            // Cleanup still requires the exact owned block and executable condition. WFP's
            // runtime metadata can prevent reporting protection without changing ownership.
            if (!ownedBlock || (!forRemoval && !expectedConfiguration))
            {
                throw new WfpReadbackException(FormattableString.Invariant(
                    $"WFP filter check failed. Key match: {keyMatches}. Layer match: {layerMatches}. Sublayer match: {sublayerMatches}. Provider match: {providerMatches}. Ownership marker match: {markerMatches}. Application condition match: {conditionMatches}. Flags: 0x{filter->Flags:X8}. Action: 0x{filter->Action.Type:X8}. Weight type: {filter->Weight.Type}. Empty context: {filter->Context.Raw == 0}."));
            }

            return true;
        }
        finally
        {
            Free(filter);
        }
    }

    private static bool MatchesCondition(Filter* filter, ReadOnlySpan<byte> appId)
    {
        Condition* condition = filter->Condition;
        return filter->ConditionCount == 1 && condition is not null && condition->FieldKey == AppIdConditionKey &&
            condition->Match == MatchEqual && condition->Value.Type == ByteBlobType &&
            condition->Value.Pointer != 0 && MatchesBlob(*(Blob*)condition->Value.Pointer, appId);
    }

    private bool MatchesProvider(Guid* key) => key is not null && *key == ProviderKey;

    private static bool MatchesFlags(uint flags, uint allowedRuntimeFlags) =>
        (flags & ~allowedRuntimeFlags) == Persistent;

    private static bool MatchesBlob(Blob blob, ReadOnlySpan<byte> expected) =>
        blob.Data is not null && blob.Size == expected.Length &&
        new ReadOnlySpan<byte>(blob.Data, expected.Length).SequenceEqual(expected);

    private void AddProvider(nint engine)
    {
        fixed (char* name = DisplayName)
        fixed (byte* marker = OwnershipMarker)
        {
            var provider = new Provider
            {
                Key = ProviderKey,
                Display = new DisplayData { Name = name },
                Flags = Persistent,
                Data = new Blob { Size = (uint)OwnershipMarker.Length, Data = marker },
            };
            Check(FwpmProviderAdd0(engine, provider, 0), nameof(FwpmProviderAdd0));
        }
    }

    private void AddSublayer(nint engine)
    {
        Guid providerKey = ProviderKey;
        fixed (char* name = DisplayName)
        fixed (byte* marker = OwnershipMarker)
        {
            var sublayer = new Sublayer
            {
                Key = SublayerKey,
                Display = new DisplayData { Name = name },
                Flags = Persistent,
                ProviderKey = &providerKey,
                Data = new Blob { Size = (uint)OwnershipMarker.Length, Data = marker },
                Weight = _hostPolicy ? HostPolicySublayerWeight : SublayerWeight,
            };
            Check(FwpmSubLayerAdd0(engine, sublayer, 0), nameof(FwpmSubLayerAdd0));
        }
    }

    private void AddFilter(nint engine, Guid key, Guid layer, byte[] appId, uint flags = Persistent)
    {
        Guid providerKey = ProviderKey;
        fixed (char* name = DisplayName)
        fixed (byte* marker = OwnershipMarker)
        fixed (byte* bytes = appId)
        {
            var blob = new Blob { Size = (uint)appId.Length, Data = bytes };
            var condition = new Condition
            {
                FieldKey = AppIdConditionKey,
                Match = MatchEqual,
                Value = new Value { Type = ByteBlobType, Pointer = (nint)(&blob) },
            };
            var filter = new Filter
            {
                Key = key,
                Display = new DisplayData { Name = name },
                Flags = flags,
                ProviderKey = &providerKey,
                ProviderData = new Blob { Size = (uint)OwnershipMarker.Length, Data = marker },
                LayerKey = layer,
                SublayerKey = SublayerKey,
                ConditionCount = 1,
                Condition = &condition,
                Action = new FilterAction { Type = Block },
            };
            Check(FwpmFilterAdd0(engine, filter, 0, 0), nameof(FwpmFilterAdd0));
        }
    }

    private sealed class Transaction : IDisposable
    {
        private bool _committed;

        internal Transaction(bool readOnly)
        {
            Engine = OpenEngine();
            uint result = FwpmTransactionBegin0(Engine, readOnly ? ReadOnlyTransaction : 0);
            if (result != 0)
            {
                _ = FwpmEngineClose0(Engine);
                Check(result, nameof(FwpmTransactionBegin0));
            }
        }

        internal nint Engine { get; }

        internal void Commit()
        {
            Check(FwpmTransactionCommit0(Engine), nameof(FwpmTransactionCommit0));
            _committed = true;
        }

        public void Dispose()
        {
            if (!_committed)
            {
                _ = FwpmTransactionAbort0(Engine);
            }

            _ = FwpmEngineClose0(Engine);
        }
    }
}
