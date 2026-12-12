using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using Microsoft.Win32;

namespace AppGuard.Desktop;

public sealed partial class HostBlockWindow : Window
{
    private readonly string _firewallScript;
    private readonly ObservableCollection<string> _programs = [];

    internal HostBlockWindow(string firewallScript)
    {
        _firewallScript = firewallScript;
        InitializeComponent();
        Programs.ItemsSource = _programs;
    }

    private void OnBrowse(object sender, RoutedEventArgs args)
    {
        var dialog = new OpenFileDialog
        {
            Filter = "Windows executables (*.exe)|*.exe",
            Multiselect = true,
            CheckFileExists = true
        };
        if (dialog.ShowDialog(this) != true) return;

        foreach (string path in dialog.FileNames)
        {
            if (!_programs.Contains(path, StringComparer.OrdinalIgnoreCase)) _programs.Add(path);
        }
        Apply.IsEnabled = _programs.Count > 0;
        SetStatus("Review the paths, then select Block outbound.");
    }

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs args) =>
        Remove.IsEnabled = Programs.SelectedItems.Count > 0;

    private void OnRemove(object sender, RoutedEventArgs args)
    {
        foreach (string path in Programs.SelectedItems.Cast<string>().ToArray()) _programs.Remove(path);
        Apply.IsEnabled = _programs.Count > 0;
    }

    private async void OnApply(object sender, RoutedEventArgs args)
    {
        string powerShell = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "PowerShell", "7", "pwsh.exe");
        if (!File.Exists(powerShell) || !File.Exists(_firewallScript))
        {
            SetStatus("Install PowerShell 7 in Program Files and launch the picker from the AppGuard repository.");
            return;
        }

        Browse.IsEnabled = Programs.IsEnabled = Remove.IsEnabled = Apply.IsEnabled = false;
        SetStatus("Waiting for Windows Firewall to apply and verify the selected blocks…");
        try
        {
            using var process = Process.Start(CreateFirewallCommand(powerShell, _firewallScript, _programs))
                ?? throw new InvalidOperationException("PowerShell did not start.");
            await process.WaitForExitAsync();
            if (process.ExitCode == 0)
            {
                _programs.Clear();
                SetStatus("All requested blocks were verified in Windows Firewall policy.");
            }
            else SetStatus("Some blocks could not be verified. Keep the apps closed and review the firewall command output.");
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 1223)
        {
            SetStatus("Administrator approval was canceled.");
        }
        catch (Exception error) when (error is Win32Exception or InvalidOperationException)
        {
            SetStatus("Could not run the firewall command. Keep the apps closed.");
        }
        finally
        {
            Browse.IsEnabled = Programs.IsEnabled = true;
            Remove.IsEnabled = Programs.SelectedItems.Count > 0;
            Apply.IsEnabled = _programs.Count > 0;
        }
    }

    internal static ProcessStartInfo CreateFirewallCommand(string powerShell, string script, IEnumerable<string> programs)
    {
        // Pass filenames as data so quotes and PowerShell metacharacters cannot become commands.
        string arguments = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(new { Script = script, Programs = programs }));
        string command = $$"""
            try {
                $ErrorActionPreference = 'Stop'
                $data = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{{arguments}}')) | ConvertFrom-Json
                & $data.Script -Program $data.Programs
                exit 0
            } catch {
                Write-Host $_.Exception.Message
                Read-Host 'Press Enter to close this window' | Out-Null
                exit 1
            }
            """;
        var start = new ProcessStartInfo(powerShell) { UseShellExecute = true, Verb = "runas" };
        start.ArgumentList.Add("-NoProfile");
        start.ArgumentList.Add("-EncodedCommand");
        start.ArgumentList.Add(Convert.ToBase64String(Encoding.Unicode.GetBytes(command)));
        return start;
    }

    private void SetStatus(string status)
    {
        Status.Text = status;
        UIElementAutomationPeer.CreatePeerForElement(Status)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }
}
