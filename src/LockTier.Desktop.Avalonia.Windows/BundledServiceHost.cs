// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace LockTier.Desktop.Avalonia.Windows;

/// <summary>
/// Starts the bundled service next to the desktop executable so a release extraction works without
/// a separate terminal. It reuses an already running service and stops only a process it started.
/// This mirrors the WPF host behaviour until the installer cutover.
/// </summary>
internal sealed class BundledServiceHost : IDisposable
{
    private const string ServiceRegistryKeyPath = @"SYSTEM\CurrentControlSet\Services\LockTier";

    private Process? _owned;

    /// <summary>
    /// Non-null when the desktop fell back to read-only in-process monitoring because the installed
    /// Windows service is stopped or starting the bundled service was not permitted for this user.
    /// </summary>
    public string? FallbackNotice { get; private set; }

    public bool TryStart()
    {
        FallbackNotice = null;
        var servicePath = Path.Combine(AppContext.BaseDirectory, "LockTier.Service.exe");
        if (!File.Exists(servicePath))
        {
            return false;
        }

        HideExistingServiceWindows();

        // An installed Windows service owns the pipe. Starting a second, interactive copy next to
        // it would create two pipe servers and two history writers, so never spawn in that case.
        // Check via fast Registry lookup (~0.1 ms) instead of spawning sc.exe on the UI thread.
        if (IsServiceRegistered())
        {
            if (HasRunningServiceProcess())
            {
                return true;
            }

            // Installed service is currently stopped; a non-admin standard user cannot start it
            // without UAC, so fall back gracefully to read-only IpHelperConnectionSource.
            FallbackNotice =
                "LockTier Windows service is installed but stopped — running in read-only monitor mode. " +
                "Start the LockTier service as administrator for full firewall enforcement.";
            return false;
        }

        if (HasRunningServiceProcess())
        {
            return true;
        }

        try
        {
            _owned = Process.Start(new ProcessStartInfo(servicePath)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
                WorkingDirectory = AppContext.BaseDirectory,
            });

            return _owned is not null;
        }
#pragma warning disable CA1031 // A missing or unauthorized service must fall back to in-process monitoring.
        catch (Exception)
#pragma warning restore CA1031
        {
            FallbackNotice =
                "LockTier background service could not be started under this account — running in read-only monitor mode.";
            return false;
        }
    }

    private static bool HasRunningServiceProcess()
    {
        var processes = Process.GetProcessesByName("LockTier.Service");
        var any = processes.Length > 0;
        foreach (var process in processes)
        {
            process.Dispose();
        }

        return any;
    }

    private static bool IsServiceRegistered()
    {
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                return false;
            }

            using var key = Registry.LocalMachine.OpenSubKey(ServiceRegistryKeyPath, writable: false);
            return key is not null;
        }
#pragma warning disable CA1031 // Detection is best-effort; a failure means "not installed".
        catch (Exception)
#pragma warning restore CA1031
        {
            return false;
        }
    }

    private static void HideExistingServiceWindows()
    {
        foreach (var process in Process.GetProcessesByName("LockTier.Service"))
        {
            try
            {
                var handle = process.MainWindowHandle;
                if (handle != IntPtr.Zero)
                {
                    _ = NativeWindowMethods.ShowWindow(handle, 0);
                }
            }
            catch (Exception exception) when (exception is
                         InvalidOperationException or System.ComponentModel.Win32Exception)
            {
            }
            finally
            {
                process.Dispose();
            }
        }
    }

    public void Dispose()
    {
        if (_owned is not { HasExited: false })
        {
            _owned?.Dispose();
            return;
        }

        try
        {
            _owned.Kill(entireProcessTree: true);
            _owned.WaitForExit(2000);
        }
#pragma warning disable CA1031 // Best-effort shutdown; the OS reclaims the process.
        catch (Exception)
#pragma warning restore CA1031
        {
        }
        finally
        {
            _owned.Dispose();
        }
    }
}

internal static class NativeWindowMethods
{
    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool ShowWindow(IntPtr window, int command);
}
