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
    private const string ServiceName = "LockTier";
    private const string ServiceRegistryKeyPath = @"SYSTEM\CurrentControlSet\Services\LockTier";
    private const int ServiceStateStartPending = 2;
    private const int ServiceStateRunning = 4;
    private const int ServiceStartAutomatic = 2;
    private const int ServiceStartDisabled = 4;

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

            // At Windows logon boot, the user Run-key desktop app can launch while SCM is still
            // starting the Automatic LockTier service (StartPending or queued for auto-start).
            // Keep the service-pipe client (which retries connection) instead of permanently
            // downgrading the session to read-only IpHelperConnectionSource.
            if (ShouldUseServicePipeWhenNotYetRunning(
                    QueryServiceCurrentState(),
                    GetRegisteredServiceStartType()))
            {
                return true;
            }

            // Installed service is disabled or manually stopped; a non-admin standard user cannot
            // start it without UAC, so fall back gracefully to read-only IpHelperConnectionSource.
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

    internal static bool ShouldUseServicePipeWhenNotYetRunning(int? serviceCurrentState, int? serviceStartType)
    {
        if (serviceCurrentState is ServiceStateRunning or ServiceStateStartPending)
        {
            return true;
        }

        if (serviceStartType == ServiceStartDisabled)
        {
            return false;
        }

        // If SCM/registry query transiently returned null during early Windows boot while the
        // service is registered, stay on the retrying ServicePipeClient instead of permanently
        // downgrading the entire session to read-only mode.
        if (serviceCurrentState is null && serviceStartType is null)
        {
            return true;
        }

        return serviceStartType == ServiceStartAutomatic;
    }

    private static int? GetRegisteredServiceStartType()
    {
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                return null;
            }

            using var key = Registry.LocalMachine.OpenSubKey(ServiceRegistryKeyPath, writable: false);
            return key?.GetValue("Start") is int startType ? startType : null;
        }
#pragma warning disable CA1031
        catch (Exception)
#pragma warning restore CA1031
        {
            return null;
        }
    }

    private static int? QueryServiceCurrentState()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        const uint scManagerConnect = 0x0001;
        const uint serviceQueryStatus = 0x0004;

        var scm = IntPtr.Zero;
        var service = IntPtr.Zero;
        try
        {
            scm = NativeWindowMethods.OpenSCManager(null, null, scManagerConnect);
            if (scm == IntPtr.Zero)
            {
                return null;
            }

            service = NativeWindowMethods.OpenService(scm, ServiceName, serviceQueryStatus);
            if (service == IntPtr.Zero)
            {
                return null;
            }

            return NativeWindowMethods.QueryServiceStatus(service, out var status)
                ? (int)status.CurrentState
                : null;
        }
#pragma warning disable CA1031
        catch (Exception)
#pragma warning restore CA1031
        {
            return null;
        }
        finally
        {
            if (service != IntPtr.Zero)
            {
                _ = NativeWindowMethods.CloseServiceHandle(service);
            }

            if (scm != IntPtr.Zero)
            {
                _ = NativeWindowMethods.CloseServiceHandle(scm);
            }
        }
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
    [StructLayout(LayoutKind.Sequential)]
    internal struct ServiceStatus
    {
        internal uint ServiceType;
        internal uint CurrentState;
        internal uint ControlsAccepted;
        internal uint Win32ExitCode;
        internal uint ServiceSpecificExitCode;
        internal uint CheckPoint;
        internal uint WaitHint;
    }

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool ShowWindow(IntPtr window, int command);

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", EntryPoint = "OpenServiceW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static extern IntPtr OpenService(IntPtr scManager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool QueryServiceStatus(IntPtr service, out ServiceStatus serviceStatus);

    [DllImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CloseServiceHandle(IntPtr scObject);
}
