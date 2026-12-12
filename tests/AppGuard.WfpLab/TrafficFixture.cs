using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace AppGuard.WfpLab;

internal static class TrafficFixture
{
    private const int MessageBytes = sizeof(long);
    private const int TcpListenerWorkers = 4;
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(3);

    public static async Task ListenAsync(IPEndPoint endpoint, string transport)
    {
        if (transport == "udp")
        {
            using var peer = new UdpClient(endpoint);
            Console.WriteLine($"Listening on {endpoint} using UDP.");
            while (true)
            {
                var packet = await peer.ReceiveAsync();
                if (packet.Buffer.Length == MessageBytes)
                {
                    Record("Received", BinaryPrimitives.ReadInt64BigEndian(packet.Buffer));
                    await peer.SendAsync(packet.Buffer, packet.RemoteEndPoint, CancellationToken.None);
                }
            }
        }

        using var listener = new TcpListener(endpoint);
        listener.Start();
        Console.WriteLine($"Listening on {endpoint} using TCP.");
        await Task.WhenAll(Enumerable.Range(0, TcpListenerWorkers).Select(_ => EchoTcpAsync(listener)));
    }

    private static async Task EchoTcpAsync(TcpListener listener)
    {
        var buffer = new byte[MessageBytes];
        while (true)
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            try
            {
                while (true)
                {
                    await stream.ReadExactlyAsync(buffer);
                    Record("Received", BinaryPrimitives.ReadInt64BigEndian(buffer));
                    await stream.WriteAsync(buffer);
                }
            }
            catch (IOException error)
            {
                Console.WriteLine($"TCP client disconnected ({error.GetType().Name}).");
            }
        }
    }

    public static async Task ProbeAsync(IPEndPoint endpoint, string transport, int count, TimeSpan interval, string? releaseFile, IPEndPoint? source = null)
    {
        using var tcp = transport == "tcp" ? new TcpClient(endpoint.AddressFamily) : null;
        using var udp = transport == "udp" ? new UdpClient(endpoint.AddressFamily) : null;

        if (tcp is not null)
        {
            if (source is not null) tcp.Client.Bind(source);
            if (releaseFile is not null || source is not null) tcp.LingerState = new LingerOption(true, 0);
            using var connectTimeout = new CancellationTokenSource(ProbeTimeout);
            await tcp.ConnectAsync(endpoint, connectTimeout.Token);
            Console.WriteLine($"TCP connected from {tcp.Client.LocalEndPoint} to {endpoint}.");
        }

        udp?.Connect(endpoint);
        using var stream = tcp?.GetStream();
        // Close the zero-linger socket before NetworkStream or TcpClient can
        // issue a graceful shutdown. The next owner needs the exact same tuple.
        using var reuseSocket = releaseFile is not null || source is not null ? tcp?.Client : null;
        var request = new byte[MessageBytes];
        var reply = new byte[MessageBytes];
        for (var sequence = 1; sequence <= count; sequence++)
        {
            if (sequence == 4 && releaseFile is not null)
            {
                Record("Waiting before sending", sequence);
                using var releaseTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                while (!File.Exists(releaseFile))
                {
                    await Task.Delay(25, releaseTimeout.Token);
                }

                Record("Released to send", sequence);
            }

            using var timeout = new CancellationTokenSource(ProbeTimeout);
            BinaryPrimitives.WriteInt64BigEndian(request, sequence);
            if (stream is not null)
            {
                await stream.WriteAsync(request, timeout.Token);
                await stream.ReadExactlyAsync(reply, timeout.Token);
                VerifyReply(reply, sequence);
            }
            else if (udp is not null)
            {
                await udp.SendAsync(request.AsMemory(), timeout.Token);
                var received = await udp.ReceiveAsync(timeout.Token);
                VerifyReply(received.Buffer, sequence);
            }

            Record("Confirmed", sequence);
            await Task.Delay(interval);
        }
    }

    private static void VerifyReply(byte[] reply, long sequence)
    {
        if (reply.Length != MessageBytes || BinaryPrimitives.ReadInt64BigEndian(reply) != sequence)
        {
            throw new IOException("The peer returned an unexpected sequence number.");
        }
    }

    private static void Record(string action, long sequence) =>
        Console.WriteLine(FormattableString.Invariant($"{DateTimeOffset.UtcNow:O} {action} {sequence}"));
}
