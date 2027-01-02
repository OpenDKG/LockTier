// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Avalonia host services: native modal confirmations, the platform save dialog, clipboard and
/// external links. A missing owner or clipboard is reported as a failure instead of pretending.
/// </summary>
public sealed class AvaloniaUserInteraction(Func<Window?> ownerProvider) : IUserInteraction
{
    private static IBrush Background => LockTierDialogTheme.WindowBackground;
    private static IBrush Border => LockTierDialogTheme.Border;
    private static IBrush PrimaryText => LockTierDialogTheme.TextPrimary;

    public async Task<bool> ConfirmAsync(
        string title,
        string message,
        string confirmLabel,
        bool destructive,
        CancellationToken cancellationToken)
    {
        var owner = ownerProvider();
        if (owner is null)
        {
            return false;
        }

        var result = false;
        var dialog = CreateConfirmDialog(title, message, confirmLabel, destructive, () => result = true);
        EnsureOwnerVisibleForDialog(owner);
        await dialog.ShowDialog(owner).ConfigureAwait(true);
        return result && !cancellationToken.IsCancellationRequested;
    }

    /// <summary>The confirmation window, built complete before it is shown.</summary>
    internal static Window CreateConfirmDialog(
        string title,
        string message,
        string confirmLabel,
        bool destructive,
        Action onConfirm)
    {
        var dialog = CreateDialog(title);
        var cancel = CreateButton("Cancel", destructive: false);
        var confirm = CreateButton(confirmLabel, destructive);

        cancel.Click += (_, _) => dialog.Close();
        confirm.Click += (_, _) =>
        {
            onConfirm();
            dialog.Close();
        };

        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 10,
            Children = { cancel, confirm },
        };

        dialog.Content = BuildContent(message, buttons);
        return dialog;
    }

    public async Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken)
    {
        var owner = ownerProvider();
        if (owner is null)
        {
            return;
        }

        var dialog = CreateDialog(title);
        var close = CreateButton("Close", destructive: false);
        close.Click += (_, _) => dialog.Close();
        close.HorizontalAlignment = HorizontalAlignment.Right;

        dialog.Content = BuildContent(message, close);
        EnsureOwnerVisibleForDialog(owner);
        await dialog.ShowDialog(owner).ConfigureAwait(true);
    }

    public async Task ShowDocumentAsync(
        string title,
        string document,
        CancellationToken cancellationToken)
    {
        var owner = ownerProvider();
        if (owner is null)
        {
            return;
        }

        cancellationToken.ThrowIfCancellationRequested();

        var dialog = new Window
        {
            Title = title,
            Width = 760,
            Height = 620,
            MinWidth = 460,
            MinHeight = 320,
            CanResize = true,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = Background,
            Foreground = PrimaryText,
        };

        var text = new SelectableTextBlock
        {
            Text = document,
            TextWrapping = TextWrapping.Wrap,
            FontSize = 12,
            Foreground = PrimaryText,
        };

        var scroll = new ScrollViewer
        {
            Content = text,
            Padding = new Thickness(0, 0, 12, 0),
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        };

        var copy = CreateButton("Copy", destructive: false);
        var close = CreateButton("Close", destructive: false);
        copy.Click += async (_, _) =>
        {
            try
            {
                var clipboard = dialog.Clipboard;
                if (clipboard is not null)
                {
                    await clipboard.SetValueAsync(DataFormat.Text, document).ConfigureAwait(true);
                }
            }
            catch
            {
            }
        };
        close.Click += (_, _) => dialog.Close();

        var buttons = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 10,
            Margin = new Thickness(0, 14, 0, 0),
            Children = { copy, close },
        };

        var root = new Grid
        {
            RowDefinitions = new RowDefinitions("*,Auto"),
            Margin = new Thickness(20),
        };
        Grid.SetRow(scroll, 0);
        Grid.SetRow(buttons, 1);
        root.Children.Add(scroll);
        root.Children.Add(buttons);

        dialog.Content = root;
        EnsureOwnerVisibleForDialog(owner);
        await dialog.ShowDialog(owner).ConfigureAwait(true);
    }

    private static void EnsureOwnerVisibleForDialog(Window owner)
    {
        if (!owner.IsVisible)
        {
            owner.Show();
        }
        if (owner.WindowState == WindowState.Minimized)
        {
            owner.WindowState = WindowState.Normal;
        }
        owner.Activate();
    }

    public async Task<string?> PickSaveFileAsync(
        string suggestedFileName,
        string extension,
        string typeName,
        CancellationToken cancellationToken)
    {
        var owner = ownerProvider();
        if (owner is null)
        {
            return null;
        }

        var file = await owner.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Save LockTier export",
            SuggestedFileName = suggestedFileName,
            DefaultExtension = extension.TrimStart('.'),
            ShowOverwritePrompt = true,
            FileTypeChoices =
            [
                new FilePickerFileType(typeName)
                {
                    Patterns = [$"*.{extension.TrimStart('.')}"],
                },
            ],
        }).ConfigureAwait(true);

        cancellationToken.ThrowIfCancellationRequested();
        return file?.TryGetLocalPath();
    }

    public async Task<string?> PickOpenFileAsync(
        string title,
        string extension,
        string typeName,
        CancellationToken cancellationToken)
    {
        var owner = ownerProvider();
        if (owner is null)
        {
            return null;
        }

        // macOS and Linux executables have no extension (and .app bundles are packages), so an
        // ".exe" filter would hide every valid choice there. "*" or empty shows all file types.
        var normalizedExt = extension?.Trim().TrimStart('.') ?? string.Empty;
        var unfiltered = normalizedExt.Length == 0 ||
                         normalizedExt == "*" ||
                         (!OperatingSystem.IsWindows() &&
                          string.Equals(normalizedExt, "exe", StringComparison.OrdinalIgnoreCase));
        var files = await owner.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
            FileTypeFilter = unfiltered
                ? null
                :
                [
                    new FilePickerFileType(typeName)
                    {
                        Patterns = [$"*.{normalizedExt}"],
                    },
                ],
        }).ConfigureAwait(true);

        cancellationToken.ThrowIfCancellationRequested();
        return files.Count == 0 ? null : files[0].TryGetLocalPath();
    }

    public async Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken)
    {
        var owner = ownerProvider();
        if (owner is null)
        {
            return null;
        }

        var folders = await owner.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
        }).ConfigureAwait(true);

        cancellationToken.ThrowIfCancellationRequested();
        return folders.Count == 0 ? null : folders[0].TryGetLocalPath();
    }

    public async Task CopyTextAsync(string text, CancellationToken cancellationToken)
    {
        var owner = ownerProvider()
            ?? throw new InvalidOperationException("No window is available for the clipboard.");
        var clipboard = owner.Clipboard
            ?? throw new InvalidOperationException("The clipboard is not available on this platform.");

        await clipboard.SetValueAsync(DataFormat.Text, text).ConfigureAwait(true);
        cancellationToken.ThrowIfCancellationRequested();
    }

    public Task OpenExternalAsync(string url, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(url))
        {
            throw new ArgumentException("External target cannot be empty.", nameof(url));
        }

        var trimmed = url.Trim();
        if (trimmed.StartsWith('-') || trimmed.Any(char.IsControl))
        {
            throw new ArgumentException("External target contains disallowed leading '-' or control characters.", nameof(url));
        }

        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            if (string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
                (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && uri.IsLoopback) ||
                string.Equals(uri.Scheme, Uri.UriSchemeMailto, StringComparison.OrdinalIgnoreCase))
            {
                LaunchSafeTarget(uri.AbsoluteUri);
                return Task.CompletedTask;
            }

            if (OperatingSystem.IsWindows() &&
                string.Equals(trimmed, "windowsdefender://ransomwareprotection", StringComparison.OrdinalIgnoreCase))
            {
                LaunchSafeTarget(trimmed);
                return Task.CompletedTask;
            }
        }

        // Allow existing local non-UNC, non-reparse directories or verified LockTier update installers
        // inside the dedicated temp update directory.
        if (Path.IsPathFullyQualified(trimmed) &&
            !trimmed.StartsWith(@"\\", StringComparison.Ordinal) &&
            !trimmed.StartsWith("//", StringComparison.Ordinal) &&
            !LockTier.Contracts.PathSafety.IsReparsePointInPath(trimmed))
        {
            if (Directory.Exists(trimmed))
            {
                LaunchSafeTarget(trimmed);
                return Task.CompletedTask;
            }

            if (File.Exists(trimmed) && IsVerifiedUpdateInstallerPath(trimmed))
            {
                LaunchSafeTarget(trimmed);
                return Task.CompletedTask;
            }
        }

        throw new ArgumentException("Refusing to launch untrusted URI scheme or local path.", nameof(url));
    }

    private static bool IsVerifiedUpdateInstallerPath(string fullPath)
    {
        try
        {
            var normalized = Path.GetFullPath(fullPath);
            var settingsDir = Path.GetDirectoryName(Path.GetFullPath(new UpdateSettingsStore().SettingsPath));
            if (string.IsNullOrWhiteSpace(settingsDir))
            {
                return false;
            }

            var updatesDir = Path.GetFullPath(Path.Combine(settingsDir, "updates"));
            if (LockTier.Contracts.PathSafety.IsReparsePointInPath(settingsDir) ||
                LockTier.Contracts.PathSafety.IsReparsePointInPath(updatesDir) ||
                LockTier.Contracts.PathSafety.IsReparsePointInPath(normalized))
            {
                return false;
            }

            var updateRoot = updatesDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var comparison = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;
            if (!normalized.StartsWith(updateRoot, comparison))
            {
                return false;
            }

            var ext = Path.GetExtension(normalized);
            return ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                   ext.Equals(".deb", StringComparison.OrdinalIgnoreCase) ||
                   ext.Equals(".rpm", StringComparison.OrdinalIgnoreCase) ||
                   ext.Equals(".zip", StringComparison.OrdinalIgnoreCase) ||
                   ext.Equals(".dmg", StringComparison.OrdinalIgnoreCase) ||
                   ext.Equals(".gz", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static void LaunchSafeTarget(string target)
    {
        if (OperatingSystem.IsWindows())
        {
            using var _ = Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
        }
        else if (OperatingSystem.IsMacOS())
        {
            var psi = new ProcessStartInfo("/usr/bin/open") { UseShellExecute = false };
            psi.ArgumentList.Add(target);
            using var _ = Process.Start(psi);
        }
        else
        {
            var psi = new ProcessStartInfo("xdg-open") { UseShellExecute = false };
            psi.ArgumentList.Add(target);
            using var _ = Process.Start(psi);
        }
    }

    private static Window CreateDialog(string title) => new()
    {
        Title = title,
        Width = 520,
        SizeToContent = SizeToContent.Height,
        MinHeight = 170,
        CanResize = false,
        WindowStartupLocation = WindowStartupLocation.CenterOwner,
        Background = Background,
        Foreground = PrimaryText,
    };

    private static StackPanel BuildContent(string message, Control action)
    {
        var panel = new StackPanel { Spacing = 16, Margin = new Thickness(22) };
        panel.Children.Add(new SelectableTextBlock
        {
            Text = message,
            TextWrapping = TextWrapping.Wrap,
            Foreground = PrimaryText,
            FontSize = 13,
        });
        panel.Children.Add(action);
        return panel;
    }

    private static Button CreateButton(string label, bool destructive)
    {
        var button = new Button
        {
            Content = label,
            MinWidth = 96,
            Padding = new Thickness(14, 7),
            HorizontalContentAlignment = HorizontalAlignment.Center,
            CornerRadius = new CornerRadius(6),
        };
        if (destructive)
        {
            button.Classes.Add("danger");
        }
        else if (!string.Equals(label, "Cancel", StringComparison.OrdinalIgnoreCase))
        {
            button.Classes.Add("primary");
        }

        return button;
    }
}
