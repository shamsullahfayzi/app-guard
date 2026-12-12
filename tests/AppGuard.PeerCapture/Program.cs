using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]

internal static partial class Program
{
    // Count the dedicated tunnel's unicast traffic. Persist only the fixture TCP segments.
    private const string Filter = "(ipv6 and ((ipv6.SrcAddr == fd42:6170:7067:73::20 and ipv6.DstAddr == fd42:6170:7067:73::10) or (ipv6.SrcAddr == fd42:6170:7067:73::10 and ipv6.DstAddr == fd42:6170:7067:73::20))) or (ip and ((ip.SrcAddr == 198.18.73.20 and ip.DstAddr == 198.18.73.10) or (ip.SrcAddr == 198.18.73.10 and ip.DstAddr == 198.18.73.20)))";
    [LibraryImport("WinDivert.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint WinDivertOpen(string filter, int layer, short priority, ulong flags);
    [LibraryImport("WinDivert.dll", SetLastError = true)]
    private static unsafe partial int WinDivertRecv(nint handle, byte* buffer, uint capacity, out uint length, byte* address);
    [LibraryImport("WinDivert.dll", SetLastError = true)]
    private static partial int WinDivertShutdown(nint handle, int how);
    [LibraryImport("WinDivert.dll")]
    private static partial int WinDivertClose(nint handle);

    private static int Main(string[] args)
    {
        if (args.Length != 1 || !Console.IsInputRedirected) return 2;
        try
        {
            using var file = new FileStream(args[0], FileMode.CreateNew, FileAccess.Write, FileShare.Read);
            using var writer = new BinaryWriter(file, Encoding.UTF8, leaveOpen: true);
            // Section and interface descriptions, little endian, LINKTYPE_RAW.
            writer.Write(0x0A0D0D0A); writer.Write(28); writer.Write(0x1A2B3C4D);
            writer.Write((ushort)1); writer.Write((ushort)0); writer.Write(-1L); writer.Write(28);
            writer.Write(1); writer.Write(20); writer.Write((ushort)101);
            writer.Write((ushort)0); writer.Write(65575); writer.Write(20);
            var handle = WinDivertOpen(Filter, 0, 0, 1 | 4); // SNIFF | RECV_ONLY
            if (handle == -1) throw new Win32Exception(Marshal.GetLastPInvokeError());
            try
            {
                var capture = Task.Run(() => ReadPackets(handle, writer));
                Console.WriteLine("READY");
                Console.Out.Flush();
                var stop = Task.Run(Console.ReadLine);
                if (Task.WaitAny(capture, stop) == 0) capture.GetAwaiter().GetResult();
                if (WinDivertShutdown(handle, 1) == 0) throw new Win32Exception(Marshal.GetLastPInvokeError());
                var counts = capture.GetAwaiter().GetResult();
                file.Flush(true);
                Console.WriteLine(FormattableString.Invariant($"Outside IPv6 fixture TCP sent={counts.OtherSent} received={counts.OtherReceived}"));
                Console.WriteLine(FormattableString.Invariant($"Drained sent={counts.Sent} received={counts.Received}"));
            }
            finally { _ = WinDivertClose(handle); }
            return 0;
        }
        catch (Exception e) { Console.Error.WriteLine(e.Message); return 1; }
    }

    private static unsafe (int Sent, int Received, int OtherSent, int OtherReceived) ReadPackets(nint handle, BinaryWriter writer)
    {
        var buffer = new byte[65575];
        var address = new byte[80];
        int sent = 0, received = 0, otherSent = 0, otherReceived = 0;
        long frequency = Stopwatch.Frequency;
        long origin = Stopwatch.GetTimestamp();
        long epochUs = (DateTime.UtcNow.Ticks - DateTime.UnixEpoch.Ticks) / 10;
        fixed (byte* packet = buffer, metadata = address)
        {
            while (WinDivertRecv(handle, packet, (uint)buffer.Length, out uint length, metadata) != 0)
            {
                if (length < 20 || length > buffer.Length || writer.BaseStream.Position > 16 * 1024 * 1024)
                    throw new InvalidDataException("Unexpected fixture capture size.");
                bool ipv6 = buffer[0] >> 4 == 6;
                bool outbound = ipv6 ? buffer[23] == 0x20 : buffer[15] == 20;
                if (outbound) sent++; else received++;
                int portOffset = outbound ? 42 : 40;
                if (!ipv6 || length < 60 || buffer[6] != 6 ||
                    System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(portOffset, 2)) is < 52100 or > 52102)
                {
                    if (outbound) otherSent++; else otherReceived++;
                    continue;
                }
                long ticks = BitConverter.ToInt64(address) - origin;
                long timestamp = epochUs + (long)(ticks * (1_000_000.0 / frequency));
                int padding = (int)((4 - length % 4) % 4);
                uint block = 32 + length + (uint)padding;
                writer.Write(6); writer.Write(block); writer.Write(0);
                writer.Write((uint)(timestamp >> 32)); writer.Write((uint)timestamp);
                writer.Write(length); writer.Write(length); writer.Write(buffer, 0, (int)length);
                for (int i = 0; i < padding; i++) writer.Write((byte)0);
                writer.Write(block);
            }
            int error = Marshal.GetLastPInvokeError();
            if (error != 232) throw new Win32Exception(error);
        }
        return (sent, received, otherSent, otherReceived);
    }
}
