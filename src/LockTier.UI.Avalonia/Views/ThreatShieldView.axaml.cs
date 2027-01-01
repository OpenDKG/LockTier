// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace LockTier.UI.Avalonia.Views;

public partial class ThreatShieldView : UserControl
{
    public ThreatShieldView()
    {
        InitializeComponent();
    }

    private void OnKpiFilterClicked(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string filter } && DataContext is ThreatShieldPageViewModel vm)
        {
            vm.ActiveSubTabIndex = 0;
            vm.SelectedActionFilter = filter;
        }
    }

    private async void OnBrowseDlpFolderClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            if (DataContext is not ThreatShieldPageViewModel vm)
            {
                return;
            }

            var top = TopLevel.GetTopLevel(this);
            if (top?.StorageProvider is not { CanPickFolder: true } storage)
            {
                return;
            }

            var folders = await storage.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                Title = "Select folder to scan for exposed secrets",
                AllowMultiple = false,
            }).ConfigureAwait(true);

            var picked = folders.Count > 0 ? folders[0].TryGetLocalPath() : null;
            if (!string.IsNullOrWhiteSpace(picked))
            {
                vm.DlpFolderInput = picked;
            }
        }
#pragma warning disable CA1031 // Never let an async void UI click handler crash the host process.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            System.Diagnostics.Trace.TraceWarning($"Threat Shield file/folder picker failed: {ex.Message}");
        }
    }

    private async void OnBrowseQuarantineFileClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            if (DataContext is not ThreatShieldPageViewModel vm)
            {
                return;
            }

            var top = TopLevel.GetTopLevel(this);
            if (top?.StorageProvider is not { CanOpen: true } storage)
            {
                return;
            }

            var files = await storage.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Select file to isolate in Safe Quarantine",
                AllowMultiple = false,
            }).ConfigureAwait(true);

            var picked = files.Count > 0 ? files[0].TryGetLocalPath() : null;
            if (!string.IsNullOrWhiteSpace(picked))
            {
                vm.QuarantinePathInput = picked;
            }
        }
#pragma warning disable CA1031 // Never let an async void UI click handler crash the host process.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            System.Diagnostics.Trace.TraceWarning($"Threat Shield file/folder picker failed: {ex.Message}");
        }
    }
}
