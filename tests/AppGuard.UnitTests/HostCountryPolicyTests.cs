using System.Text.Json;
using AppGuard.Contracts;
using Xunit;

namespace AppGuard.UnitTests;

public sealed class HostCountryPolicyTests
{
    [Theory]
    [InlineData(HostCountryMode.BlockCountry, "AF", "US", true)]
    [InlineData(HostCountryMode.BlockCountry, "AF", "AF", false)]
    [InlineData(HostCountryMode.BlockCountry, "*", "US", false)]
    [InlineData(HostCountryMode.AllowOnlyCountry, "AF", "AF", true)]
    [InlineData(HostCountryMode.AllowOnlyCountry, "AF", "US", false)]
    [InlineData(HostCountryMode.AllowOnlyCountry, "*", "US", true)]
    [InlineData(HostCountryMode.AllowOnlyCountry, "*", "AF", true)]
    [InlineData(HostCountryMode.AllowOnlyCountry, "*", "ZZ", false)]
    [InlineData(HostCountryMode.AllowOnlyCountry, "*", null, false)]
    [InlineData(HostCountryMode.AllowOnlyCountry, "AF", null, false)]
    [InlineData((HostCountryMode)99, "AF", "US", false)]
    public void EvaluatesOnlyVerifiedCountryCodes(HostCountryMode mode, string selected, string? observed, bool allowed)
    {
        var policy = new HostCountryPolicy(selected, [], [], false) { CountryMode = mode };
        Assert.Equal(allowed, policy.AllowsVerifiedCountry(observed));
    }

    [Fact]
    public void OldPolicyKeepsItsBlockModeAndVpnException()
    {
        var policy = JsonSerializer.Deserialize<HostCountryPolicy>(
            """{"Country":"AF","Programs":[],"VpnAdapters":[],"Remove":false}""");
        Assert.NotNull(policy);
        Assert.Equal(HostCountryMode.BlockCountry, policy.CountryMode);
        Assert.False(policy.UsesCountryForVpn);
        Assert.True(policy.AllowsVerifiedCountry("US"));
    }
}
