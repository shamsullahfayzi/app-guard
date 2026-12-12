using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Threading;
using AppGuard.Contracts;

namespace AppGuard.Desktop;

public sealed partial class StatusWindow : Window
{
    internal const string UnavailableStatus = "Service unavailable. Protection unverified.";
    internal const string ConnectedStatus = "Service connected. Protection unverified.";
    private readonly Func<CancellationToken, Task<PolicyReply>>? _readStatus;
    private bool _checking;
    private bool _closed;

    internal StatusWindow(Func<CancellationToken, Task<PolicyReply>>? readStatus)
    {
        InitializeComponent();
        _readStatus = readStatus;
        Loaded += OnLoaded;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        timer.Tick += async (_, _) => { if (IsVisible) await RefreshAsync(); };
        if (_readStatus is not null) timer.Start();
        Closed += (_, _) =>
        {
            _closed = true;
            timer.Stop();
        };
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        RefreshButton.Focus();
        await RefreshAsync();
    }

    private async void OnRefresh(object sender, RoutedEventArgs e) => await RefreshAsync();

    internal async Task RefreshAsync()
    {
        if (_checking || _closed || _readStatus is null) return;
        _checking = true;
        try
        {
            var status = await _readStatus(CancellationToken.None);
            if (_closed) return;
            PolicyText.Text = $"Policy revision {status.Revision} · Evidence lifetime {status.EvidenceLifetimeSeconds} seconds";
            SetStatus(ConnectedStatus);
        }
        catch (Exception error) when (error is IOException or Win32Exception or UnauthorizedAccessException or
            InvalidDataException or System.Text.Json.JsonException or OperationCanceledException)
        {
            if (!_closed)
            {
                PolicyText.Text = string.Empty;
                SetStatus(UnavailableStatus);
            }
        }
        finally { _checking = false; }
    }

    private void SetStatus(string status)
    {
        if (StatusText.Text == status) return;
        StatusText.Text = status;
        UIElementAutomationPeer.CreatePeerForElement(StatusText)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }
}
