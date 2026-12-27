// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.UI.Avalonia;

namespace LockTier.Desktop.Avalonia.Linux;

/// <summary>
/// Appends host diagnostics to <c>$XDG_STATE_HOME/locktier/desktop.log</c> (default
/// <c>~/.local/state/locktier/desktop.log</c>). Never logs secrets: only exception text and fixed host
/// messages are written. Also echoed to stderr so a terminal launch with output redirection
/// captures the same lines.
/// </summary>
internal static class StartupLog
{
    public static string LogPath => Path.Combine(LinuxPaths.StateDirectory, "desktop.log");

    public static void Write(string category, string message) =>
        DesktopStartupLog.Write(LogPath, category, message);

    public static void Write(string category, Exception exception) =>
        DesktopStartupLog.Write(LogPath, category, exception);
}
