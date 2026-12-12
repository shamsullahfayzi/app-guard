using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using AppGuard.Contracts;
using AppGuard.Network;

namespace AppGuard.Service;

internal static class PublicEgressCountry
{
    internal sealed record Observation(Guid Adapter, IPAddress Source, string Country, bool IsVpn);

    public static async Task<Observation?> CheckAsync(AddressFamily family, IReadOnlyCollection<Guid> approvedVpns,
        CancellationToken token)
    {
        IPEndPoint? source = null;
        IPEndPoint? destination = null;
        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            UseCookies = false,
            AllowAutoRedirect = false,
            ConnectCallback = async (context, cancellation) =>
            {
                var socket = new Socket(family, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    IPAddress[] addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, family, cancellation);
                    await socket.ConnectAsync(addresses, context.DnsEndPoint.Port, cancellation);
                    source = (IPEndPoint?)socket.LocalEndPoint;
                    destination = (IPEndPoint?)socket.RemoteEndPoint;
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };
        using var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(5),
            MaxResponseContentBufferSize = 1024
        };
        try
        {
            using var response = await client.GetAsync(new Uri("https://api.country.is/"), token);
            if (!response.IsSuccessStatusCode || source is null || destination is null) return null;
            var observation = Parse(await response.Content.ReadAsStringAsync(token), family);
            var (adapter, isVpn) = WindowsEgressAdapters.FindObservedAdapter(destination, source.Address, approvedVpns);
            return observation is not null && adapter != Guid.Empty ? new(adapter, source.Address, observation, isVpn) : null;
        }
        catch (Exception error) when (error is HttpRequestException or SocketException or NetworkInformationException or JsonException ||
            error is OperationCanceledException && !token.IsCancellationRequested)
        {
            return null;
        }
    }

    internal static string? Parse(string body, AddressFamily family)
    {
        using var document = JsonDocument.Parse(body);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("ip", out var ip) ||
            !root.TryGetProperty("country", out var country) || ip.ValueKind != JsonValueKind.String ||
            country.ValueKind != JsonValueKind.String || !IPAddress.TryParse(ip.GetString(), out var reported) ||
            reported.AddressFamily != family || country.GetString() is not { } code ||
            !HostCountryPolicy.Countries.ContainsKey(code))
            return null;
        return code;
    }
}
