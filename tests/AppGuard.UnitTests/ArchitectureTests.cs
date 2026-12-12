using System.Reflection;
using Xunit;

namespace AppGuard.UnitTests;

public sealed class ArchitectureTests
{
    [Fact]
    public void CoreHasNoWindowsOrOtherAppGuardDependencies()
    {
        var core = Assembly.Load("AppGuard.Core");
        Assert.DoesNotContain(core.GetReferencedAssemblies(), reference =>
            reference.Name is { } name &&
            (name.StartsWith("AppGuard.", StringComparison.Ordinal) ||
             name.StartsWith("Microsoft.Win32.", StringComparison.Ordinal) ||
             name.StartsWith("System.Windows.", StringComparison.Ordinal) ||
             name is "WindowsBase" or "PresentationFramework" or "PresentationCore"));
    }
}
