using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AppGuard.Contracts;

public sealed record PolicyRequest(int Version, string? Operation, long? ExpectedRevision, int? EvidenceLifetimeSeconds);
public sealed record PolicyReply(int Version, string Result, long Revision, int EvidenceLifetimeSeconds, string? Protection = null);

public static class PolicyPipeProtocol
{
    public const int Version = 1;
    public const int MaxBodyBytes = 1024;
    public const int HeaderBytes = sizeof(int);

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 4
    };

    public static PolicyRequest? Parse(ReadOnlySpan<byte> json)
    {
        if (json.IsEmpty || json.Length > MaxBodyBytes) return null;
        try
        {
            var request = JsonSerializer.Deserialize<PolicyRequest>(json, Options);
            return request is { Version: Version } && request switch
            {
                { Operation: "status", ExpectedRevision: null, EvidenceLifetimeSeconds: null } => true,
                { Operation: "setEvidenceLifetime", ExpectedRevision: > 0, EvidenceLifetimeSeconds: >= 1 and <= 300 } => true,
                _ => false
            } ? request : null;
        }
        catch (JsonException) { return null; }
    }

    public static byte[] Encode(PolicyRequest request) => Frame(JsonSerializer.SerializeToUtf8Bytes(request, Options));
    public static byte[] Encode(PolicyReply reply) => Frame(JsonSerializer.SerializeToUtf8Bytes(reply, Options));
    public static PolicyReply DecodeReply(ReadOnlySpan<byte> body) =>
        JsonSerializer.Deserialize<PolicyReply>(body, Options) ?? throw new InvalidDataException("Missing pipe response.");

    public static byte[] Frame(ReadOnlySpan<byte> body)
    {
        if (body.IsEmpty || body.Length > MaxBodyBytes) throw new ArgumentOutOfRangeException(nameof(body));
        byte[] frame = new byte[HeaderBytes + body.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, body.Length);
        body.CopyTo(frame.AsSpan(HeaderBytes));
        return frame;
    }
}
