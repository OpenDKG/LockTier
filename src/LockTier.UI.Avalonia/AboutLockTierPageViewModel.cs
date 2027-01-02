// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using LockTier.Contracts;
using LockTier.Presentation;
using CommunityToolkit.Mvvm.Input;

namespace LockTier.UI.Avalonia;

/// <summary>
/// About LockTier page: explains what LockTier is, its 13 core protection layers,
/// and how it defends your PC across Windows, macOS, and Linux.
/// </summary>
public sealed partial class AboutLockTierPageViewModel : PageViewModel
{
    public AboutLockTierPageViewModel(string versionText)
        : base("About LockTier", "Core protection architecture & how LockTier defends your PC", "S")
    {
        var fallback = typeof(AboutLockTierPageViewModel).Assembly.GetName().Version?.ToString(3) ?? "1.5.0";
        VersionText = string.IsNullOrWhiteSpace(versionText) ? $"v{fallback}" : versionText;
    }

    public string VersionText { get; }

    public string ObservatoryUrl => $"{LockTierGuardModeStore.DefaultRelayBaseUrl}/graph";

    [RelayCommand]
    private void OpenWebsite() => OpenUrl(ProjectLinks.Website);

    [RelayCommand]
    private void OpenRepository() => OpenUrl(ProjectLinks.Repository);

    [RelayCommand]
    private void OpenIssues() => OpenUrl(ProjectLinks.NewIssue);

    [RelayCommand]
    private void OpenObservatory() => OpenUrl(ObservatoryUrl);

    [RelayCommand]
    private void OpenSupport() => OpenUrl(ProjectLinks.Support);

    private static void OpenUrl(string url)
    {
        if (!Uri.TryCreate(url?.Trim(), UriKind.Absolute, out var uri) ||
            !(string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
              (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && uri.IsLoopback)))
        {
            return;
        }

        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var _ = Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
            }
            else if (OperatingSystem.IsMacOS())
            {
                var psi = new ProcessStartInfo("/usr/bin/open") { UseShellExecute = false };
                psi.ArgumentList.Add(uri.AbsoluteUri);
                using var _ = Process.Start(psi);
            }
            else
            {
                var psi = new ProcessStartInfo("xdg-open") { UseShellExecute = false };
                psi.ArgumentList.Add(uri.AbsoluteUri);
                using var _ = Process.Start(psi);
            }
        }
        catch
        {
            // Ignore browser launch failures on headless environments.
        }
    }
}
