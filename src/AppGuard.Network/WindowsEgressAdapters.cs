using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace AppGuard.Network;

public static unsafe partial class WindowsEgressAdapters
{
    public static Guid[] FindVpnAdapters() => NetworkInterface.GetAllNetworkInterfaces()
        .Where(adapter => adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback)
        .Select(adapter => Guid.TryParse(adapter.Id, out Guid id) ? id : Guid.Empty)
        .Where(id => id != Guid.Empty && TryRead(id, out var row) && (row.StatusFlags & 3) == 0)
        .ToArray();

    public static (Guid Adapter, bool IsVpn) FindObservedAdapter(IPEndPoint remote, IPAddress local,
        IReadOnlyCollection<Guid> approvedVpns)
    {
        var address = remote.Serialize();
        fixed (byte* bytes = address.Buffer.Span)
        {
            var row = new InterfaceRow();
            if (GetBestInterfaceEx(bytes, out row.Index) != 0 || GetIfEntry2(ref row) != 0)
                return default;

            bool isVpn = (row.StatusFlags & 3) == 0 && approvedVpns.Contains(row.Id);
            bool isDirect = (row.StatusFlags & 3) == 1 && row.Type is 6 or 71 or 243 or 244;
            if (!isVpn && !isDirect) return default;

            var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(item =>
                Guid.TryParse(item.Id, out Guid id) && id == row.Id);
            return adapter?.GetIPProperties().UnicastAddresses.Any(item => item.Address.Equals(local)) == true
                ? (row.Id, isVpn) : default;
        }
    }

    private static bool TryRead(Guid id, out InterfaceRow row)
    {
        row = default;
        return ConvertInterfaceGuidToLuid(id, out row.Luid) == 0 &&
            GetIfEntry2(ref row) == 0 && row.Id == id;
    }

    // MIB_IF_ROW2 fixed-width Windows x64 layout. The unused tail is reserved for native counters.
    [StructLayout(LayoutKind.Explicit, Size = 2048)]
    private struct InterfaceRow
    {
        [FieldOffset(0)] public ulong Luid;
        [FieldOffset(8)] public uint Index;
        [FieldOffset(12)] public Guid Id;
        [FieldOffset(1128)] public uint Type;
        [FieldOffset(1152)] public byte StatusFlags;
    }

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetIfEntry2(ref InterfaceRow row);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetBestInterfaceEx(byte* address, out uint index);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint ConvertInterfaceGuidToLuid(in Guid guid, out ulong luid);
}
