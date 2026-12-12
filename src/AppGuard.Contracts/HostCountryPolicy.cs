using System.Globalization;
using System.Text.Json.Serialization;

namespace AppGuard.Contracts;

public enum HostCountryMode
{
    BlockCountry,
    AllowOnlyCountry
}

public sealed record HostCountryPolicy(string Country, string[] Programs, Guid[] VpnAdapters, bool Remove)
{
    public const string ServiceName = "AppGuardHostPolicy";
    public const string RegistryPath = @"SOFTWARE\AppGuard\HostPolicy";
    public const string PolicyValue = "Policy";
    public const string StatusValue = "Status";
    public const string AllCountries = "*";

    public HostCountryMode CountryMode { get; init; }

    [JsonIgnore]
    public bool UsesCountryForVpn => CountryMode == HostCountryMode.AllowOnlyCountry;

    [JsonIgnore]
    public bool HasValidCountrySelection => CountryMode switch
    {
        HostCountryMode.BlockCountry => Country is not null && Countries.ContainsKey(Country),
        HostCountryMode.AllowOnlyCountry => Country == AllCountries || (Country is not null && Countries.ContainsKey(Country)),
        _ => false
    };

    public bool AllowsVerifiedCountry(string? observed) =>
        observed is not null && Countries.ContainsKey(observed) && HasValidCountrySelection &&
        (UsesCountryForVpn ? Country == AllCountries || Country == observed : Country != observed);

    public static IReadOnlyDictionary<string, string> Countries { get; } = CultureInfo
        .GetCultures(CultureTypes.SpecificCultures)
        .Select(culture => new RegionInfo(culture.Name))
        .Where(region => region.TwoLetterISORegionName is { Length: 2 } code &&
            code is not ("XX" or "ZZ") && code.All(char.IsAsciiLetterUpper))
        .DistinctBy(region => region.TwoLetterISORegionName)
        .ToDictionary(region => region.TwoLetterISORegionName, region => region.EnglishName, StringComparer.Ordinal);
}
