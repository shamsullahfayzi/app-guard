using System.Runtime.InteropServices;

namespace AppGuard.Network;

internal static unsafe partial class WfpNative
{
    private const string Library = "fwpuclnt.dll";

    internal const uint ProviderNotFound = 0x80320005;
    internal const uint SublayerNotFound = 0x80320007;
    internal const uint FilterNotFound = 0x80320003;
    internal const uint Persistent = 1;
    internal const uint ProviderDisabled = 0x10;
    internal const uint ClearActionRight = 0x08;
    internal const uint FilterIndexed = 0x40;
    internal const uint ReadOnlyTransaction = 1;
    internal const uint MatchEqual = 0;
    internal const uint ByteBlobType = 12;
    internal const uint Block = 0x1001;
    internal const uint Permit = 0x1002;
    internal const uint UInt64Type = 4;
    private const uint RpcAuthnWinnt = 10;
    private const uint DynamicSession = 1;

    internal static nint OpenEngine()
    {
        Check(FwpmEngineOpen0(0, RpcAuthnWinnt, 0, 0, out nint engine), nameof(FwpmEngineOpen0));
        return engine;
    }

    internal static nint OpenDynamicEngine()
    {
        var session = new Session { Key = Guid.NewGuid(), Flags = DynamicSession };
        Check(FwpmEngineOpen0(0, RpcAuthnWinnt, 0, (nint)(&session), out nint engine), nameof(FwpmEngineOpen0));
        return engine;
    }

    internal static void Check(uint result, string operation)
    {
        if (result != 0)
        {
            throw new WfpException(operation, result);
        }
    }

    internal static void VerifyLayout()
    {
        if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
        {
            throw new PlatformNotSupportedException("The AppGuard WFP adapter requires Windows x64.");
        }

        VerifyOffset<Blob>(16, nameof(Blob.Data), 8);
        VerifyOffset<Session>(72, nameof(Session.UserName), 56);
        VerifyOffset<Value>(16, nameof(Value.Pointer), 8);
        VerifyOffset<Provider>(64, nameof(Provider.ServiceName), 56);
        VerifyOffset<Sublayer>(72, nameof(Sublayer.Weight), 64);
        VerifyOffset<Condition>(40, nameof(Condition.Value), 24);
        VerifyOffset<FilterAction>(20, nameof(FilterAction.TypeOrCalloutKey), 4);
        VerifyOffset<Filter>(200, nameof(Filter.Condition), 120);
        VerifyOffset<Filter>(200, nameof(Filter.Context), 152);
        VerifyOffset<Filter>(200, nameof(Filter.EffectiveWeight), 184);
    }

    private static void VerifyOffset<T>(int size, string field, int offset) where T : unmanaged
    {
        if (sizeof(T) != size || Marshal.OffsetOf<T>(field) != offset)
        {
            throw new PlatformNotSupportedException($"Unexpected native layout for {typeof(T).Name}.{field}.");
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct DisplayData
    {
        internal char* Name;
        internal char* Description;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Session
    {
        internal Guid Key;
        internal DisplayData Display;
        internal uint Flags;
        internal uint TransactionTimeoutMilliseconds;
        internal uint ProcessId;
        internal nint Sid;
        internal nint UserName;
        internal int KernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Blob
    {
        internal uint Size;
        internal byte* Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Value
    {
        internal uint Type;
        internal nint Pointer;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Provider
    {
        internal Guid Key;
        internal DisplayData Display;
        internal uint Flags;
        internal Blob Data;
        internal char* ServiceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Sublayer
    {
        internal Guid Key;
        internal DisplayData Display;
        internal uint Flags;
        internal Guid* ProviderKey;
        internal Blob Data;
        internal ushort Weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Condition
    {
        internal Guid FieldKey;
        internal uint Match;
        internal Value Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FilterAction
    {
        internal uint Type;
        internal Guid TypeOrCalloutKey;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct FilterContext
    {
        [FieldOffset(0)] internal ulong Raw;
        [FieldOffset(0)] internal Guid ProviderContextKey;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Filter
    {
        internal Guid Key;
        internal DisplayData Display;
        internal uint Flags;
        internal Guid* ProviderKey;
        internal Blob ProviderData;
        internal Guid LayerKey;
        internal Guid SublayerKey;
        internal Value Weight;
        internal uint ConditionCount;
        internal Condition* Condition;
        internal FilterAction Action;
        internal FilterContext Context;
        internal Guid* Reserved;
        internal ulong Id;
        internal Value EffectiveWeight;
    }

    [LibraryImport(Library)]
    private static partial uint FwpmEngineOpen0(nint serverName, uint authnService, nint authIdentity, nint session, out nint engine);

    [LibraryImport(Library)]
    internal static partial uint FwpmEngineClose0(nint engine);

    [LibraryImport(Library)]
    internal static partial uint FwpmTransactionBegin0(nint engine, uint flags);

    [LibraryImport(Library)]
    internal static partial uint FwpmTransactionCommit0(nint engine);

    [LibraryImport(Library)]
    internal static partial uint FwpmTransactionAbort0(nint engine);

    [LibraryImport(Library, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint FwpmGetAppIdFromFileName0(string executablePath, out Blob* blob);

    [LibraryImport(Library)]
    internal static partial void FwpmFreeMemory0(ref nint memory);

    [LibraryImport(Library)]
    internal static partial uint FwpmProviderGetByKey0(nint engine, in Guid key, out Provider* provider);

    [LibraryImport(Library)]
    internal static partial uint FwpmProviderAdd0(nint engine, in Provider provider, nint securityDescriptor);

    [LibraryImport(Library)]
    internal static partial uint FwpmSubLayerGetByKey0(nint engine, in Guid key, out Sublayer* sublayer);

    [LibraryImport(Library)]
    internal static partial uint FwpmSubLayerAdd0(nint engine, in Sublayer sublayer, nint securityDescriptor);

    [LibraryImport(Library)]
    internal static partial uint FwpmFilterGetByKey0(nint engine, in Guid key, out Filter* filter);

    [LibraryImport(Library)]
    internal static partial uint FwpmFilterAdd0(nint engine, in Filter filter, nint securityDescriptor, nint id);

    [LibraryImport(Library)]
    internal static partial uint FwpmFilterDeleteByKey0(nint engine, in Guid key);

    [LibraryImport("iphlpapi.dll")]
    internal static partial uint ConvertInterfaceGuidToLuid(in Guid interfaceGuid, out ulong interfaceLuid);

    internal static void Free(void* buffer)
    {
        nint pointer = (nint)buffer;
        FwpmFreeMemory0(ref pointer);
    }
}
