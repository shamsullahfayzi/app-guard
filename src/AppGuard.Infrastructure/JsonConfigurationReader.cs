using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AppGuard.Infrastructure;

public sealed partial class JsonConfigurationReader(ILogger<JsonConfigurationReader> logger)
{
    public const int MaxDocumentBytes = 256 * 1024;

    private static readonly JsonSerializerOptions Options = new()
    {
        AllowDuplicateProperties = false,
        MaxDepth = 16,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    // A privileged caller is responsible for opening an ACL-protected file safely.
    public T Read<T>(ReadOnlySpan<byte> document, Func<T, bool> validate) where T : class
    {
        ArgumentNullException.ThrowIfNull(validate);

        if (document.IsEmpty || document.Length > MaxDocumentBytes)
        {
            LogRejected(logger, "InvalidLength");
            throw new InvalidDataException("Invalid configuration document length.");
        }

        ConfigurationEnvelope<T>? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<ConfigurationEnvelope<T>>(document, Options);
        }
        catch (JsonException)
        {
            LogRejected(logger, "InvalidJson");
            throw new InvalidDataException("Invalid configuration JSON.");
        }

        if (envelope is not { SchemaVersion: 1, Settings: { } settings } || !validate(settings))
        {
            LogRejected(logger, "InvalidSettings");
            throw new InvalidDataException("Unsupported schema version or invalid settings.");
        }

        return settings;
    }

    [LoggerMessage(EventId = 1001, Level = LogLevel.Warning, Message = "Configuration rejected ({Reason})")]
    private static partial void LogRejected(ILogger logger, string reason);

    private sealed record ConfigurationEnvelope<T>(int SchemaVersion, T? Settings) where T : class;
}

public static class ConfigurationRegistration
{
    public static IServiceCollection AddAppGuardConfiguration(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        return services.AddSingleton<JsonConfigurationReader>();
    }
}
