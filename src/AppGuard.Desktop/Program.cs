using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using AppGuard.Contracts;

namespace AppGuard.Desktop;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        var app = new Application();
        if (args is ["--host-block-picker", var firewallScript])
        {
            return app.Run(new HostBlockWindow(Path.GetFullPath(firewallScript)));
        }
        string hostBlocker = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "AppGuard Host Blocker");
        if (args.Length == 0 && Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory).Equals(hostBlocker, StringComparison.OrdinalIgnoreCase))
        {
            string countryWorker = Path.Combine(hostBlocker, "Worker", "AppGuard.Service.exe");
            if (File.Exists(countryWorker)) return app.Run(new HostCountryWindow(countryWorker));
            return app.Run(new HostBlockWindow(Path.Combine(hostBlocker, "block-host-apps.ps1")));
        }
        if (args is [var check, var previewLog] && check is "--check-installed-preview" or "--check-installed-preview-unavailable")
        {
            app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            app.Startup += async (_, _) =>
            {
                try
                {
                    bool expectUnavailable = check == "--check-installed-preview-unavailable";
                    var failedRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    async Task<PolicyReply> Read(CancellationToken token)
                    {
                        try { return await InstalledPreviewStatus.ReadAsync(token); }
                        catch (InvalidDataException error) when (error.Message == AuthenticatedStatusClient.UnavailablePolicyMessage)
                        {
                            failedRead.TrySetResult();
                            throw;
                        }
                    }
                    var window = new StatusWindow(Read);
                    window.Show();
                    if (expectUnavailable)
                    {
                        await failedRead.Task.WaitAsync(TimeSpan.FromSeconds(8));
                        Require(window.StatusText.Text == StatusWindow.UnavailableStatus && window.PolicyText.Text.Length == 0,
                            "The desktop displayed policy data after the service rejected the checkpoint.");
                        Record(previewLog, window.StatusText.Text);
                    }
                    else
                    {
                        await WaitForAsync(() => window.StatusText.Text == StatusWindow.ConnectedStatus);
                        Record(previewLog, window.PolicyText.Text);
                    }
                    window.Close();
                    app.Shutdown(0);
                }
                catch (Exception error)
                {
                    Record(previewLog, $"FAIL: {error.GetType().Name}");
                    app.Shutdown(1);
                }
            };
            return app.Run();
        }
        if (args is not [var mode, var executable, var hash, var assemblyHash, var log] ||
            mode is not ("--verify-desktop" or "--profile-desktop"))
        {
            string preview = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                LabPreviewInstallation.DirectoryName, "Desktop");
            bool installed = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory).Equals(preview, StringComparison.OrdinalIgnoreCase);
            return app.Run(new StatusWindow(installed ? InstalledPreviewStatus.ReadAsync : null));
        }

        app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        app.Startup += async (_, _) =>
        {
            try
            {
                await VerifyAsync(executable, hash, assemblyHash, log, mode == "--profile-desktop");
                app.Shutdown(0);
            }
            catch (Exception error)
            {
                File.AppendAllText(log, $"FAIL: {error.GetType().Name}: {error.Message}{Environment.NewLine}");
                app.Shutdown(1);
            }
        };
        return app.Run();
    }

    private static async Task VerifyAsync(string executable, string hash, string assemblyHash, string log, bool profile)
    {
        string path = Path.GetFullPath(executable);
        using var image = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var assembly = new FileStream(Path.ChangeExtension(path, ".dll"), FileMode.Open, FileAccess.Read, FileShare.Read);
        Require(CryptographicOperations.FixedTimeEquals(SHA256.HashData(image), Convert.FromHexString(hash)),
            "The service executable did not match the trusted lab build.");
        Require(CryptographicOperations.FixedTimeEquals(SHA256.HashData(assembly), Convert.FromHexString(assemblyHash)),
            "The service assembly did not match the trusted lab build.");
        string name = "AppGuard.Desktop.Lab." + Guid.NewGuid().ToString("N");
        ProcessStartInfo start = new(path)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, WorkingDirectory = Path.GetDirectoryName(path)!
        };
        start.ArgumentList.Add("--desktop-status-lab");
        start.ArgumentList.Add(name);
        using var service = Process.Start(start) ?? throw new InvalidOperationException("The lab service did not start.");
        _ = service.SafeHandle; // Retain the original process identity while authenticating the pipe.
        var client = new AuthenticatedStatusClient(service, name);
        try
        {
            if (!profile) await VerifyWrongServerAsync(service, log);
            var reply = await client.ReadAsync(CancellationToken.None);
            Require(reply is { Revision: 1, EvidenceLifetimeSeconds: 30 }, "Unexpected authenticated service snapshot.");
            Record(log, "The retained AppGuard service returned the expected read-only policy snapshot.");
            if (profile) await ProfileAsync(client, log);
            else await VerifyThemesAsync(client, service, log);
        }
        finally
        {
            service.StandardInput.Close();
            await service.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        }
    }

    private static async Task ProfileAsync(AuthenticatedStatusClient client, string log)
    {
        int replies = 0;
        var window = new StatusWindow(async token =>
        {
            var reply = await client.ReadAsync(token);
            replies++;
            return reply;
        });
        using var closed = new CancellationTokenSource();
        window.Closed += (_, _) => closed.Cancel();
        window.Show();
        await WaitForAsync(() => window.StatusText.Text == StatusWindow.ConnectedStatus);
        Record(log, "PERF desktop ready");
        try
        {
            while (true)
            {
                await Task.Delay(100, closed.Token);
                if (!File.Exists(log + ".request")) continue;
                File.Delete(log + ".request");
                int before = replies;
                var elapsed = Stopwatch.StartNew();
                await window.RefreshAsync();
                await WaitForAsync(() => replies > before, 3);
                Require(window.StatusText.Text == StatusWindow.ConnectedStatus, "Authenticated refresh failed.");
                Record(log, FormattableString.Invariant($"PERF event result=authenticated-refresh ms={elapsed.Elapsed.TotalMilliseconds:F3}"));
            }
        }
        catch (OperationCanceledException) when (closed.IsCancellationRequested) { }
    }

    private static async Task VerifyWrongServerAsync(Process service, string log)
    {
        string name = "AppGuard.Desktop.Lab." + Guid.NewGuid().ToString("N");
        using var other = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Message, PipeOptions.Asynchronous);
        var client = new AuthenticatedStatusClient(service, name);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var connected = other.WaitForConnectionAsync(deadline.Token);
        bool rejected = false;
        try { _ = await client.ReadAsync(deadline.Token); }
        catch (UnauthorizedAccessException) { rejected = true; }
        await connected;
        byte[] message = new byte[1];
        int bytes = await other.ReadAsync(message, deadline.Token);
        Require(rejected && bytes == 0, "The desktop exchanged data with a different pipe server.");
        Record(log, "A listening pipe owned by a different process was rejected before the desktop sent a request.");
    }

    private static async Task VerifyThemesAsync(AuthenticatedStatusClient client, Process service, string log)
    {
        int replies = 0;
        async Task<PolicyReply> Read(CancellationToken token)
        {
            var reply = await client.ReadAsync(token);
            replies++;
            return reply;
        }
        var light = new StatusWindow(Read);
        var dark = new StatusWindow(Read);
#pragma warning disable WPF0001 // Restrict forced Fluent themes to this verification run.
        light.ThemeMode = ThemeMode.Light;
        dark.ThemeMode = ThemeMode.Dark;
#pragma warning restore WPF0001
        foreach (var (name, window) in new[] { ("Light", light), ("Dark", dark) })
        {
            window.Show();
            window.Activate();
            await WaitForAsync(() => window.StatusText.Text == StatusWindow.ConnectedStatus);
            Require(window.PolicyText.Text == "Policy revision 1 · Evidence lifetime 30 seconds", "The service policy snapshot did not reach the UI.");
            var rootColor = Brush(window.LayoutRoot.Background);
            Require(name == "Light" ? Luminance(rootColor) >= 0.5 : Luminance(rootColor) < 0.25, "The requested Fluent theme did not load.");
            double text = new[] { window.TitleText.Foreground, window.StatusText.Foreground, window.PolicyText.Foreground }
                .Select(foreground => Contrast(Blend(Brush(foreground), rootColor), rootColor)).Min();
            var buttonBackground = Blend(Brush(window.RefreshButton.Background), rootColor);
            double button = Contrast(Blend(Brush(window.RefreshButton.Foreground), buttonBackground), buttonBackground);
            Require(text >= 4.5 && button >= 4.5, "Text contrast is below 4.5:1.");
            var focusBorder = (Border)((ControlTemplate)window.RefreshButton.FocusVisualStyle.Setters.OfType<Setter>().Single().Value).LoadContent();
            Require(window.RefreshButton.FocusVisualStyle is not null && focusBorder.BorderThickness.Left >= 2,
                "Keyboard focus indicator missing.");
            var refresh = UIElementAutomationPeer.CreatePeerForElement(window.RefreshButton)!;
            var status = UIElementAutomationPeer.CreatePeerForElement(window.StatusText)!;
            var title = UIElementAutomationPeer.CreatePeerForElement(window.TitleText)!;
            var invoke = refresh.GetPattern(PatternInterface.Invoke) as IInvokeProvider;
            Require(refresh.GetName() == "Refresh status" && invoke is not null &&
                status.GetLiveSetting() == AutomationLiveSetting.Polite && status.GetName() == StatusWindow.ConnectedStatus &&
                title.GetHeadingLevel() == AutomationHeadingLevel.Level1, "Missing accessible names, heading, live region or action.");
            window.LayoutRoot.MoveFocus(new TraversalRequest(FocusNavigationDirection.First));
            Require(window.RefreshButton.IsKeyboardFocused, "Keyboard navigation did not reach Refresh status.");
            window.RefreshButton.MoveFocus(new TraversalRequest(FocusNavigationDirection.Next));
            Require(window.RefreshButton.IsKeyboardFocused, "Tab did not stay on the only interactive control.");
            int beforeRefresh = replies;
            invoke!.Invoke();
            await WaitForAsync(() => replies > beforeRefresh, 2);
            window.Width = window.MinWidth;
            window.UpdateLayout();
            Require(!status.IsOffscreen() && !refresh.IsOffscreen(), "The status or action was clipped in the narrow layout.");
            Record(log, FormattableString.Invariant($"{name}: authenticated service revision visible. Text contrast {text:F2}:1, Refresh contrast {button:F2}:1. Keyboard focus, UI Automation refresh, heading, accessible name, live region and narrow layout passed."));
            if (name == "Light") window.Hide();
        }

        service.StandardInput.WriteLine("exit");
        service.StandardInput.Flush();
        await service.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await WaitForAsync(() => dark.StatusText.Text == StatusWindow.UnavailableStatus);
        Require(dark.StatusText.Text == StatusWindow.UnavailableStatus && dark.PolicyText.Text.Length == 0,
            "The desktop showed stale status after service exit.");
        light.Close();
        dark.Close();
        Record(log, "Automatic refresh cleared previous policy details and restored the unverified status after service exit.");
    }

    private static async Task WaitForAsync(Func<bool> condition, int seconds = 8)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        while (!condition()) await Task.Delay(30, timeout.Token);
    }

    private static Color Brush(Brush? brush) =>
        brush is SolidColorBrush solid ? solid.Color : throw new InvalidOperationException("Expected a solid theme brush.");

    private static Color Blend(Color foreground, Color background)
    {
        double alpha = foreground.A / 255.0;
        static byte Mix(byte front, byte back, double ratio) => (byte)Math.Round(front * ratio + back * (1 - ratio));
        return Color.FromRgb(Mix(foreground.R, background.R, alpha), Mix(foreground.G, background.G, alpha), Mix(foreground.B, background.B, alpha));
    }

    private static double Contrast(Color first, Color second)
    {
        double a = Luminance(first), b = Luminance(second);
        return (Math.Max(a, b) + 0.05) / (Math.Min(a, b) + 0.05);
    }

    private static double Luminance(Color color)
    {
        static double Linear(byte component)
        {
            double s = component / 255.0;
            return s <= 0.04045 ? s / 12.92 : Math.Pow((s + 0.055) / 1.055, 2.4);
        }
        return 0.2126 * Linear(color.R) + 0.7152 * Linear(color.G) + 0.0722 * Linear(color.B);
    }

    private static void Record(string log, string message) => File.AppendAllText(log, message + Environment.NewLine);
    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
