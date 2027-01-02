// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.IO;

namespace LockTier.Setup;

/// <summary>
/// Closes running LockTier desktop instances before an update or uninstall. When Setup is launched
/// from the running desktop app's in-app updater, Setup is a child process of <c>LockTier.Desktop</c>,
/// so terminating only the target desktop process (<c>entireProcessTree: false</c>) avoids killing
/// Setup itself or failing with <see cref="AggregateException"/> / <see cref="Win32Exception"/> on
/// child processes. Candidate processes are filtered by current session ID and canonical executable
/// path, and termination is performed strictly via verified <see cref="Process"/> handles (never
/// via raw-PID <c>taskkill</c>).
/// </summary>
internal static class SetupProcessCloser
{
    internal static readonly string[] DesktopProcessNames =
    [
        "LockTier.Desktop",
        "LockTier.Desktop.Avalonia.Windows",
        "Ironshroud.Desktop",
        "Axiom.Desktop",
        "Netpetra.Desktop",
    ];

    internal static void TerminateProcess(Process process)
    {
        ArgumentNullException.ThrowIfNull(process);
        if (HasExitedSafe(process))
        {
            return;
        }

        try
        {
            if (process.Id == Environment.ProcessId)
            {
                return;
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            return;
        }

        // Verify the process handle is still readable and bound to a live image before killing.
        // Never fall back to raw-PID taskkill, which is vulnerable to PID reuse races and could
        // terminate an unrelated process when HasExited/OpenProcess fails with AccessDenied.
        if (!TryReadProcessIdentity(process, out _, out _))
        {
            return;
        }

        try
        {
            process.Kill(entireProcessTree: false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException or AggregateException)
        {
            return;
        }

        _ = WaitForExitSafe(process, 3000);
    }

    internal static bool HasRunningDesktopProcesses(string? installDir = null)
    {
        var running = GetRunningDesktopProcesses(installDir);
        var hasRunning = running.Length > 0;
        DisposeAll(running);
        return hasRunning;
    }

    internal static bool CloseDesktopProcesses(Action<string>? report, int gracefulWaitMs = 400, string? installDir = null)
    {
        var running = GetRunningDesktopProcesses(installDir);
        if (running.Length == 0)
        {
            return true;
        }

        report?.Invoke($"Closing {running.Length} running LockTier desktop process(es)...");
        TerminateAll(running, gracefulWaitMs);

        for (var attempt = 0; attempt < 20; attempt++)
        {
            var remaining = GetRunningDesktopProcesses(installDir);
            if (remaining.Length == 0)
            {
                return true;
            }

            // Retry force-termination if a stubborn or newly-started instance is still alive.
            if (attempt is 3 or 9)
            {
                TerminateAll(remaining, gracefulWaitMs: 0);
            }
            else
            {
                DisposeAll(remaining);
            }

            Thread.Sleep(250);
        }

        report?.Invoke("LockTier could not be closed automatically. Exit LockTier from its tray icon and run Setup again.");
        return false;
    }

    private static Process[] GetRunningDesktopProcesses(string? installDir)
    {
        var currentSessionId = GetCurrentSessionId();
        var allowedRoots = GetAllowedInstallRoots(installDir);
        var list = new List<Process>();
        foreach (var name in DesktopProcessNames)
        {
            foreach (var proc in Process.GetProcessesByName(name))
            {
                if (!IsTargetDesktopProcess(proc, currentSessionId, allowedRoots))
                {
                    proc.Dispose();
                    continue;
                }

                list.Add(proc);
            }
        }

        return [.. list];
    }

    private static bool IsTargetDesktopProcess(Process process, int currentSessionId, List<string> allowedRoots)
    {
        if (allowedRoots.Count == 0)
        {
            return false;
        }

        try
        {
            if (process.Id == Environment.ProcessId || HasExitedSafe(process))
            {
                return false;
            }

            if (process.SessionId != currentSessionId)
            {
                return false;
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return false;
        }

        if (!TryReadProcessIdentity(process, out _, out var imagePath))
        {
            return false;
        }

        var comparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;
        foreach (var root in allowedRoots)
        {
            if (imagePath.StartsWith(root, comparison))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryReadProcessIdentity(Process process, out DateTime startTime, out string canonicalImagePath)
    {
        startTime = default;
        canonicalImagePath = string.Empty;
        try
        {
            if (process.HasExited)
            {
                return false;
            }

            var rawPath = process.MainModule?.FileName;
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                return false;
            }

            startTime = process.StartTime;
            canonicalImagePath = Path.GetFullPath(rawPath);
            return true;
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException or IOException or ArgumentException)
        {
            return false;
        }
    }

    private static int GetCurrentSessionId()
    {
        using var current = Process.GetCurrentProcess();
        return current.SessionId;
    }

    private static List<string> GetAllowedInstallRoots(string? installDir)
    {
        var roots = new List<string>();
        if (!string.IsNullOrWhiteSpace(installDir))
        {
            AddNormalizedRoot(roots, installDir);
            return roots;
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            AddNormalizedRoot(roots, Path.Combine(localAppData, "Programs", "LockTier"));
            AddNormalizedRoot(roots, Path.Combine(localAppData, "LockTier"));
            AddNormalizedRoot(roots, Path.Combine(localAppData, "Programs", "Ironshroud"));
            AddNormalizedRoot(roots, Path.Combine(localAppData, "Programs", "Axiom"));
            AddNormalizedRoot(roots, Path.Combine(localAppData, "Programs", "Netpetra"));
        }

        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            AddNormalizedRoot(roots, Path.Combine(programFiles, "LockTier"));
            AddNormalizedRoot(roots, Path.Combine(programFiles, "Ironshroud"));
            AddNormalizedRoot(roots, Path.Combine(programFiles, "Axiom"));
            AddNormalizedRoot(roots, Path.Combine(programFiles, "Netpetra"));
        }

        if (!string.IsNullOrWhiteSpace(programFilesX86))
        {
            AddNormalizedRoot(roots, Path.Combine(programFilesX86, "LockTier"));
        }

        return roots;
    }

    private static void AddNormalizedRoot(List<string> roots, string path)
    {
        try
        {
            var normalized = Path.GetFullPath(path)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            var comparison = OperatingSystem.IsWindows()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;
            if (!roots.Exists(existing => string.Equals(existing, normalized, comparison)))
            {
                roots.Add(normalized);
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
        }
    }

    private static void TerminateAll(Process[] processes, int gracefulWaitMs)
    {
        try
        {
            foreach (var proc in processes)
            {
                try
                {
                    if (proc.Id == Environment.ProcessId || HasExitedSafe(proc))
                    {
                        continue;
                    }

                    // CloseMainWindow typically minimizes/hides to the tray when tray notifications
                    // are enabled; wait briefly, then terminate the desktop process explicitly.
                    if (gracefulWaitMs > 0)
                    {
                        _ = proc.CloseMainWindow();
                        if (WaitForExitSafe(proc, gracefulWaitMs))
                        {
                            continue;
                        }
                    }

                    TerminateProcess(proc);
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException or AggregateException)
                {
                }
            }
        }
        finally
        {
            DisposeAll(processes);
        }
    }

    private static bool HasExitedSafe(Process process)
    {
        try
        {
            return process.HasExited;
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return false;
        }
    }

    private static bool WaitForExitSafe(Process process, int timeoutMs)
    {
        try
        {
            return process.WaitForExit(timeoutMs);
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return false;
        }
    }

    private static void DisposeAll(Process[] processes)
    {
        foreach (var proc in processes)
        {
            proc.Dispose();
        }
    }
}
