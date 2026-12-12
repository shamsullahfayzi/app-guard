using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Text.Json;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Threading;
using AppGuard.Contracts;
using AppGuard.Network;
using Microsoft.Win32;

namespace AppGuard.Desktop;

public sealed partial class HostCountryWindow : Window
{
    private static readonly KeyValuePair<string, string>[] Countries =
        HostCountryPolicy.Countries.OrderBy(item => item.Value).ToArray();
    private readonly string _worker;
    private readonly ObservableCollection<string> _programs = [];
    private readonly DispatcherTimer _statusTimer = new() { Interval = TimeSpan.FromSeconds(2) };
    private bool _busy;
    private bool _closing;
    private bool _statusError;

    internal HostCountryWindow(string worker)
    {
        _worker = worker;
        InitializeComponent();
        Programs.ItemsSource = _programs;
        UpdateCountryOptions();
        RefreshAdapters();
        LoadPolicy();
        UpdateButtons();
        _statusTimer.Tick += (_, _) => ReadStatus();
        _statusTimer.Start();
        ReadStatus();
    }

    private sealed record AdapterChoice(Guid Id, string Name)
    {
        public bool Approved { get; set; }
    }

    private void OnRefresh(object sender, RoutedEventArgs args) => RefreshAdapters();

    private void RefreshAdapters()
    {
        var previous = VpnAdapters.Items.OfType<AdapterChoice>().Where(item => item.Approved).ToDictionary(item => item.Id);
        try
        {
            var eligible = WindowsEgressAdapters.FindVpnAdapters().ToHashSet();
            foreach (var item in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (Guid.TryParse(item.Id, out Guid id) && eligible.Contains(id))
                    previous[id] = new(id, $"{item.Name} ({item.Description})") { Approved = previous.ContainsKey(id) };
            }
            VpnAdapters.ItemsSource = previous.Values.OrderBy(item => item.Name).ToArray();
        }
        catch (NetworkInformationException)
        {
            SetStatus("Windows could not list network adapters.");
        }
    }

    private void OnBrowse(object sender, RoutedEventArgs args)
    {
        var dialog = new OpenFileDialog { Filter = "Windows executables (*.exe)|*.exe", Multiselect = true };
        if (dialog.ShowDialog(this) != true) return;
        foreach (string path in dialog.FileNames)
            if (!_programs.Contains(path, StringComparer.OrdinalIgnoreCase))
                _programs.Add(path);
        UpdateButtons();
    }

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs args)
    {
        if (Apply is not null) UpdateButtons();
    }

    private HostCountryMode SelectedMode => Mode.SelectedIndex == 1
        ? HostCountryMode.AllowOnlyCountry : HostCountryMode.BlockCountry;

    private void OnModeChanged(object sender, SelectionChangedEventArgs args)
    {
        if (Country is not null && VpnHelp is not null) UpdateCountryOptions();
    }

    private void UpdateCountryOptions()
    {
        string? selected = Country.SelectedValue as string;
        bool allowOnly = SelectedMode == HostCountryMode.AllowOnlyCountry;
        Country.ItemsSource = allowOnly
            ? Countries.Prepend(KeyValuePair.Create(HostCountryPolicy.AllCountries, "All countries"))
            : Countries;
        Country.SelectedValue = selected;
        VpnHelp.Text = allowOnly
            ? "Only checked adapters can qualify. AppGuard must verify the VPN exit country before allowing traffic."
            : "Traffic routed through a checked adapter can connect while direct traffic follows the country rule.";
    }

    private void OnRemove(object sender, RoutedEventArgs args)
    {
        foreach (string path in Programs.SelectedItems.Cast<string>().ToArray()) _programs.Remove(path);
        UpdateButtons();
    }

    private void OnApply(object sender, RoutedEventArgs args) => StartPolicy(remove: false);
    private void OnClear(object sender, RoutedEventArgs args)
    {
        if (MessageBox.Show(this, "Remove AppGuard country and VPN blocks for every executable in the list?",
                "Clear AppGuard rules", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
            StartPolicy(remove: true);
    }

    private async void StartPolicy(bool remove)
    {
        Guid[] adapters = VpnAdapters.Items.OfType<AdapterChoice>().Where(item => item.Approved).Select(item => item.Id).ToArray();
        if (_programs.Count > 32 || adapters.Length > 16)
        {
            SetStatus("Choose up to 32 executables and 16 VPN adapters.");
            return;
        }
        var policy = new HostCountryPolicy(Country.SelectedValue as string ?? "", _programs.ToArray(), adapters, remove)
        {
            CountryMode = SelectedMode
        };
        string payload = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(policy));
        if (payload.Length > 25_000)
        {
            SetStatus("The selected paths exceed Windows' command length. Apply fewer paths.");
            return;
        }

        _busy = true;
        UpdateButtons();
        SetStatus("Waiting for administrator approval and Windows Firewall verification…");
        try
        {
            var start = new ProcessStartInfo(_worker)
            {
                UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden
            };
            start.ArgumentList.Add("--configure-host-country");
            start.ArgumentList.Add(payload);
            using var process = Process.Start(start) ?? throw new InvalidOperationException();
            await process.WaitForExitAsync();
            _statusError = process.ExitCode != 0;
            if (_statusError) SetStatus("Could not verify the policy update. Keep the selected apps closed and retry.");
            else if (!_closing) LoadPolicy();
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 1223)
        {
            _statusError = true;
            SetStatus("Administrator approval was canceled.");
        }
        catch (Exception error) when (error is Win32Exception or IOException or InvalidOperationException)
        {
            _statusError = true;
            SetStatus("Could not verify the policy update. Keep the selected apps closed and retry.");
        }
        finally
        {
            _busy = false;
            if (!_closing)
            {
                UpdateButtons();
                ReadStatus();
            }
        }
    }

    private void LoadPolicy()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(HostCountryPolicy.RegistryPath);
            if (key?.GetValue(HostCountryPolicy.PolicyValue) is not string json ||
                JsonSerializer.Deserialize<HostCountryPolicy>(json) is not { } policy) return;
            Mode.SelectedIndex = policy.CountryMode == HostCountryMode.AllowOnlyCountry ? 1 : 0;
            Country.SelectedValue = policy.Country;
            _programs.Clear();
            foreach (string path in policy.Programs) _programs.Add(path);
            var adapterChoices = VpnAdapters.Items.OfType<AdapterChoice>().ToDictionary(item => item.Id);
            foreach (Guid id in policy.VpnAdapters.Distinct())
                adapterChoices.TryAdd(id, new(id, $"Unavailable adapter ({id})"));
            foreach (var adapter in adapterChoices.Values)
                adapter.Approved = policy.VpnAdapters.Contains(adapter.Id);
            VpnAdapters.ItemsSource = adapterChoices.Values.OrderBy(item => item.Name).ToArray();
        }
        catch (Exception error) when (error is IOException or JsonException or UnauthorizedAccessException)
        {
            _statusError = true;
            SetStatus("Could not read the saved AppGuard policy.");
        }
    }

    private void ReadStatus()
    {
        if (_busy || _closing || _statusError) return;
        try
        {
            _ = InstalledPreviewStatus.ReadServiceProcessId(HostCountryPolicy.ServiceName);
            using var key = Registry.LocalMachine.OpenSubKey(HostCountryPolicy.RegistryPath);
            SetStatus(key?.GetValue(HostCountryPolicy.StatusValue) as string ?? "Starting background protection…");
        }
        catch (Exception error) when (error is Win32Exception or IOException or UnauthorizedAccessException)
        {
            SetStatus("Background protection is unavailable. Keep newly selected apps closed until blocks are verified.");
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _closing = true;
        _statusTimer.Stop();
        base.OnClosed(e);
    }

    private void UpdateButtons()
    {
        Browse.IsEnabled = Programs.IsEnabled = Mode.IsEnabled = Country.IsEnabled = VpnAdapters.IsEnabled = Refresh.IsEnabled = !_busy;
        Remove.IsEnabled = !_busy && Programs.SelectedItems.Count > 0;
        Apply.IsEnabled = !_busy && _programs.Count > 0 && Country.SelectedValue is string;
        Clear.IsEnabled = !_busy && _programs.Count > 0;
    }

    private void SetStatus(string status)
    {
        if (_closing || Status.Text == status) return;
        Status.Text = status;
        UIElementAutomationPeer.CreatePeerForElement(Status)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }
}
