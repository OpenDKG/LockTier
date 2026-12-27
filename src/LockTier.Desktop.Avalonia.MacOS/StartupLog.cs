// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts;
using LockTier.UI.Avalonia;

namespace LockTier.Desktop.Avalonia.MacOS;

/// <summary>
/// Appends host diagnostics to <c>~/Library/Application Support/LockTier/desktop.log</c>. Never logs
/// secrets: only exception text and fixed host messages are written. Also echoed to stderr so a
/// Terminal launch with output redirection captures the same lines.
/// </summary>
internal static class StartupLog
{
    public static string LogPath => Path.Combine(LockTierPaths.UserDataDirectory, "desktop.log");

    public static void Write(string category, string message) =>
        DesktopStartupLog.Write(LogPath, category, message);

    public static void Write(string category, Exception exception) =>
        DesktopStartupLog.Write(LogPath, category, exception);
}
