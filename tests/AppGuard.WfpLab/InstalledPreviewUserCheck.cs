using System.Diagnostics;
using System.Security.Principal;

namespace AppGuard.WfpLab;

internal static class InstalledPreviewUserCheck
{
    internal static int Run(string expectedSid, string outputDirectory, bool expectUnavailable)
    {
        string mode = expectUnavailable ? "decoy" : "connected";
        string log = Path.Combine(outputDirectory, $"standard-{mode}.log");
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            if (identity.User?.Value != expectedSid || principal.IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidOperationException("Expected the separate standard-user logon.");

            string install = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "AppGuard Lab Preview");
            if (!expectUnavailable)
            {
                foreach (string relative in new[] { @"Service\AppGuard.Service.exe", @"Desktop\AppGuard.Desktop.dll", @"State\policy-checkpoint.json" })
                {
                    try
                    {
                        using var file = File.Open(Path.Combine(install, relative), FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
                        throw new InvalidOperationException($"The standard user could open {Path.GetFileName(relative)} for writing.");
                    }
                    catch (UnauthorizedAccessException) { }
                }
                Append(log, "Standard-user token verified. Access denied for write-open of both installed assets and the checkpoint.");
            }

            string desktopLog = Path.Combine(outputDirectory, $"desktop-standard-{mode}-{Guid.NewGuid():N}.log");
            var launch = new ProcessStartInfo(Path.Combine(install, "Desktop", "AppGuard.Desktop.exe"));
            launch.ArgumentList.Add("--check-installed-preview");
            launch.ArgumentList.Add(desktopLog);
            using var child = Process.Start(launch) ?? throw new InvalidOperationException("The desktop could not start.");
            if (!child.WaitForExit(12000))
                throw new InvalidOperationException("The desktop diagnostic did not exit.");
            string status = File.ReadAllText(desktopLog).Trim();
            Append(log, $"Desktop diagnostic exit {child.ExitCode}. Result {status}");
            if (expectUnavailable)
            {
                if (child.ExitCode != 1 || status != "FAIL: TaskCanceledException")
                    throw new InvalidOperationException("The desktop did not return the expected timeout while the service was stopped.");
                Append(log, "Standard-user token verified. Installed desktop withheld authenticated policy while the SCM service was stopped.");
            }
            else
            {
                if (child.ExitCode != 0 || !status.StartsWith("Policy revision 2", StringComparison.Ordinal) ||
                    !status.EndsWith("Evidence lifetime 45 seconds", StringComparison.Ordinal))
                    throw new InvalidOperationException("Standard-user authenticated desktop read failed.");
                Append(log, "Installed desktop displayed authenticated policy revision 2 under the separate standard-user account.");
            }
            return 0;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            Append(log, $"FAIL: {error.Message}");
            return 1;
        }
    }

    private static void Append(string path, string message) => File.AppendAllText(path, message + Environment.NewLine);
}
