using System.Text;
using AppGuard.Infrastructure;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace AppGuard.UnitTests;

public sealed class ConfigurationTests
{
    private readonly JsonConfigurationReader reader = new(NullLogger<JsonConfigurationReader>.Instance);

    [Fact]
    public void ReadsValidVersionOneDocument()
    {
        var settings = reader.Read<Settings>("""{"schemaVersion":1,"settings":{"revision":3}}"""u8,
            static settings => settings.Revision > 0);

        Assert.Equal(3, settings.Revision);
    }

    [Theory]
    [InlineData("""{"schemaVersion":2,"settings":{"revision":3}}""")]
    [InlineData("""{"schemaVersion":1,"settings":{"revision":0}}""")]
    [InlineData("""{"schemaVersion":1,"schemaVersion":1,"settings":{"revision":3}}""")]
    [InlineData("""{"schemaVersion":1,"settings":{"revision":3,"unknown":true}}""")]
    [InlineData("""{"schemaVersion":1,"settings":null}""")]
    [InlineData("""{"schemaVersion":1,"settings":{"revision":3}""")]
    public void RejectsInvalidConfiguration(string json)
    {
        Assert.Throws<InvalidDataException>(() =>
            reader.Read<Settings>(Encoding.UTF8.GetBytes(json), static settings => settings.Revision > 0));
    }

    [Fact]
    public void RejectsOversizedConfiguration()
    {
        Assert.Throws<InvalidDataException>(() =>
            reader.Read<Settings>(new byte[JsonConfigurationReader.MaxDocumentBytes + 1], static _ => true));
    }

    public sealed record Settings(int Revision);
}
