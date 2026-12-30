// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Contracts;

namespace LockTier.Presentation;

public sealed record ProtectionInstallResult(bool Success, string Message);

/// <summary>
/// One-time elevation: installs and starts the LockTier Windows service through a UAC prompt. The
/// desktop app never runs elevated itself, and the service cannot be removed by this call.
/// </summary>
public static class ProtectionServiceInstall
{
    /// <summary>
    /// Arguments for the elevated <c>LockTier.Service.exe</c> install. The caller's own SID is passed
    /// with <c>--allowed-sid</c> because, with over-the-shoulder UAC, the elevated process runs as
    /// the approving administrator and would otherwise bind the service pipe to that account.
    /// </summary>
    public static string WindowsInstallArguments(string? callerSid)
    {
        var sid = callerSid?.Trim();
        return !string.IsNullOrEmpty(sid) &&
               Regex.IsMatch(sid, "^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1))
            ? $"--install-service --allowed-sid {sid}"
            : "--install-service";
    }

    /// <summary>SID of the current (non-elevated) Windows user, or null on other platforms.</summary>
    public static string? CurrentUserSid()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value;
    }

    public static ProtectionInstallResult InstallAndStart()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new ProtectionInstallResult(
                false,
                OperatingSystem.IsMacOS()
                    ? "Use InstallAndStartMacAsync to install the macOS daemon."
                    : OperatingSystem.IsLinux()
                        ? "Use InstallAndStartLinuxAsync to install the Linux daemon."
                        : "LockTier Shield is not available on this platform.");
        }

        var executable = Path.Combine(AppContext.BaseDirectory, "LockTier.Service.exe");
        var verificationFailure = VerifyWindowsServiceExecutableForElevation(executable);
        if (verificationFailure is not null)
        {
            return verificationFailure;
        }

        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = executable,
                Arguments = WindowsInstallArguments(CurrentUserSid()),
                UseShellExecute = true,
                Verb = "runas",
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
            });

            if (process is null)
            {
                return new ProtectionInstallResult(false, "The elevated installer did not start.");
            }

            process.WaitForExit(180_000);

            return process.ExitCode == 0
                ? new ProtectionInstallResult(true, "The LockTier service is installed and starting.")
                : new ProtectionInstallResult(
                    false,
                    $"The elevated installer exited with code {process.ExitCode}.");
        }
        catch (Win32Exception exception) when (exception.NativeErrorCode == 1223)
        {
            return new ProtectionInstallResult(false, "Administrator approval was cancelled.");
        }
        catch (Exception exception) when (exception is Win32Exception or InvalidOperationException)
        {
            return new ProtectionInstallResult(false, $"The service could not be installed: {exception.Message}");
        }
    }

    /// <summary>
    /// macOS: registers the bundled <c>locktierd</c> as the <c>com.locktier.service</c> launchd daemon
    /// (<c>locktierd --install-service</c>) after the standard administrator password dialog. The
    /// desktop app stays unprivileged; only that one command runs as root.
    /// </summary>
    public static Task<ProtectionInstallResult> InstallAndStartMacAsync(CancellationToken cancellationToken) =>
        InstallAndStartMacAsync(MacBundleLayout.Current, MacElevation.RunAsync, cancellationToken);

    public static async Task<ProtectionInstallResult> InstallAndStartMacAsync(
        MacBundleLayout layout,
        Func<string, string?, CancellationToken, Task<MacElevationResult>> runElevated,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ArgumentNullException.ThrowIfNull(runElevated);

        if (!File.Exists(layout.DaemonPath))
        {
            return new ProtectionInstallResult(
                false,
                $"The LockTier daemon was not found at {layout.DaemonPath}. Reinstall LockTier.app.");
        }

        var command = MacElevation.BuildShellCommand(layout.DaemonPath, "--install-service");
        var result = await runElevated(
            command,
            "LockTier wants to install its background service (locktierd).",
            cancellationToken).ConfigureAwait(false);

        if (result.Succeeded)
        {
            return new ProtectionInstallResult(true, "The LockTier daemon is installed and starting.");
        }

        if (result.Cancelled)
        {
            return new ProtectionInstallResult(false, "Administrator approval was cancelled.");
        }

        var detail = result.StandardError.Trim();
        return new ProtectionInstallResult(
            false,
            detail.Length == 0
                ? $"The daemon installer exited with code {result.ExitCode}."
                : $"The daemon installer exited with code {result.ExitCode}: {detail}");
    }

    /// <summary>
    /// Linux: installs the bundled <c>locktierd</c> as the <c>locktierd.service</c> systemd unit
    /// (<c>locktierd --install-service</c>) through <c>pkexec</c>. Re-running against a newer bundle
    /// upgrades the image in <c>/usr/libexec/locktier</c>. Only that one command runs as root.
    /// </summary>
    public static Task<ProtectionInstallResult> InstallAndStartLinuxAsync(CancellationToken cancellationToken) =>
        InstallAndStartLinuxAsync(LinuxDaemonLayout.Current, LinuxElevation.RunAsync, cancellationToken);

    public static async Task<ProtectionInstallResult> InstallAndStartLinuxAsync(
        LinuxDaemonLayout layout,
        Func<IReadOnlyList<string>, CancellationToken, Task<LinuxElevationResult>> runElevated,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(layout);
        ArgumentNullException.ThrowIfNull(runElevated);
        var daemon = layout.DaemonPath;
        if (!File.Exists(daemon))
        {
            return new ProtectionInstallResult(
                false,
                $"The LockTier daemon was not found at {layout.BundledDaemonPath}. Reinstall LockTier.");
        }

        if (!File.Exists(LinuxElevation.PkexecPath))
        {
            return new ProtectionInstallResult(
                false,
                $"{LinuxElevation.PkexecPath} is missing (polkit). Install it, or run 'sudo {daemon} --install-service' once.");
        }

        LinuxElevationResult result;
        try
        {
            result = await runElevated(LinuxElevation.BuildArguments(daemon, "--install-service"), cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is Win32Exception or InvalidOperationException or IOException)
        {
            return new ProtectionInstallResult(false, $"pkexec could not start: {exception.Message}");
        }

        if (result.Succeeded)
        {
            return new ProtectionInstallResult(true, "The LockTier daemon is installed and starting.");
        }

        if (result.Cancelled)
        {
            return new ProtectionInstallResult(false, "Administrator approval was cancelled.");
        }

        var detail = result.StandardError.Trim();
        return new ProtectionInstallResult(
            false,
            detail.Length == 0
                ? $"The daemon installer exited with code {result.ExitCode}."
                : $"The daemon installer exited with code {result.ExitCode}: {detail}");
    }

    /// <summary>
    /// Verifies <c>LockTier.Service.exe</c> before requesting UAC elevation: rejects any symlink or
    /// junction in the executable or manifest path, and when <c>install.json</c> is present (such as
    /// in per-user <c>%LOCALAPPDATA%\Programs\LockTier</c> installs), verifies the binary's SHA-256
    /// against <c>serviceSha256</c>, failing closed on mismatch or tampering.
    /// </summary>
    internal static ProtectionInstallResult? VerifyWindowsServiceExecutableForElevation(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return new ProtectionInstallResult(
                false,
                "LockTier.Service.exe was not found next to the application.");
        }

        if (PathSafety.IsReparsePointInPath(executablePath))
        {
            return new ProtectionInstallResult(
                false,
                "Refusing to elevate LockTier.Service.exe through a symbolic link or junction.");
        }

        var fullExecutablePath = Path.GetFullPath(executablePath);
        var baseDir = Path.GetDirectoryName(fullExecutablePath);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            return new ProtectionInstallResult(
                false,
                "Could not determine the LockTier.Service.exe directory.");
        }

        // P0-1: NEVER launch a non-single-file thin apphost elevated from a user-writable directory
        // (such as %LOCALAPPDATA%\Programs\LockTier\). Even if LockTier.Service.exe itself matches
        // its SHA-256 hash, a same-user process can hijack sibling hostfxr.dll / LockTier.Service.dll
        // before UAC elevation and gain Administrator/SYSTEM code execution.
        if (!IsProtectedProgramFilesLockTierPath(fullExecutablePath) && IsNonSingleFileAppHost(fullExecutablePath))
        {
            return new ProtectionInstallResult(
                false,
                "Refusing to elevate a non-single-file LockTier.Service.exe from a user-writable directory. " +
                "Run LockTier-Setup.exe to stage and register the Windows service securely in Program Files.");
        }

        var manifestPath = Path.Combine(baseDir, "install.json");
        if (PathSafety.IsReparsePointInPath(manifestPath))
        {
            return new ProtectionInstallResult(
                false,
                "Refusing to read install.json through a symbolic link or junction.");
        }

        if (!File.Exists(manifestPath))
        {
            return IsUnderProgramFiles(fullExecutablePath)
                ? null
                : new ProtectionInstallResult(
                    false,
                    "install.json is missing for a non-Program-Files installation; refusing to elevate LockTier.Service.exe.");
        }

        try
        {
            const long maxManifestBytes = 1024 * 1024;
            var manifestInfo = new FileInfo(manifestPath);
            if (manifestInfo.Length <= 0 || manifestInfo.Length > maxManifestBytes)
            {
                return new ProtectionInstallResult(
                    false,
                    "install.json size is out of bounds; refusing to elevate LockTier.Service.exe.");
            }

            var rawBytes = File.ReadAllBytes(manifestPath);
            ReadOnlyMemory<byte> jsonBytes = rawBytes.Length >= 3 &&
                                             rawBytes[0] == 0xEF &&
                                             rawBytes[1] == 0xBB &&
                                             rawBytes[2] == 0xBF
                ? rawBytes.AsMemory(3)
                : rawBytes.AsMemory();
            using var doc = JsonDocument.Parse(jsonBytes);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return new ProtectionInstallResult(
                    false,
                    "install.json is malformed; refusing to elevate LockTier.Service.exe.");
            }

            if (!doc.RootElement.TryGetProperty("serviceSha256", out var shaProp))
            {
                return IsUnderProgramFiles(fullExecutablePath)
                    ? null
                    : new ProtectionInstallResult(
                        false,
                        "install.json is missing serviceSha256 for a non-Program-Files installation; refusing to elevate LockTier.Service.exe.");
            }

            if (shaProp.ValueKind != JsonValueKind.String)
            {
                return new ProtectionInstallResult(
                    false,
                    "install.json contains an invalid serviceSha256 entry; refusing to elevate LockTier.Service.exe.");
            }

            var expectedHex = shaProp.GetString()?.Trim();
            if (string.IsNullOrWhiteSpace(expectedHex) || expectedHex.Length != 64)
            {
                return new ProtectionInstallResult(
                    false,
                    "install.json contains a malformed serviceSha256 hash; refusing to elevate LockTier.Service.exe.");
            }

            var expectedBytes = Convert.FromHexString(expectedHex);
            byte[] actualBytes;
            using (var stream = new FileStream(fullExecutablePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                actualBytes = SHA256.HashData(stream);
            }

            if (actualBytes.Length != expectedBytes.Length ||
                !CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes))
            {
                return new ProtectionInstallResult(
                    false,
                    "LockTier.Service.exe failed SHA-256 verification against install.json before elevation.");
            }

            return null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException or FormatException)
        {
            return new ProtectionInstallResult(
                false,
                $"Could not verify LockTier.Service.exe against install.json before elevation: {exception.Message}");
        }
    }

    internal static bool IsNonSingleFileAppHost(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        var fullPath = Path.GetFullPath(executablePath);
        var dir = Path.GetDirectoryName(fullPath);
        if (string.IsNullOrWhiteSpace(dir))
        {
            return false;
        }

        var baseName = Path.GetFileNameWithoutExtension(fullPath);
        return File.Exists(Path.Combine(dir, baseName + ".dll")) ||
               File.Exists(Path.Combine(dir, baseName + ".runtimeconfig.json")) ||
               File.Exists(Path.Combine(dir, baseName + ".deps.json")) ||
               File.Exists(Path.Combine(dir, "hostfxr.dll"));
    }

    internal static bool IsProtectedProgramFilesLockTierPath(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
        {
            return false;
        }

        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        return (!string.IsNullOrWhiteSpace(pf) && IsSubPathOf(fullPath, Path.Combine(pf, "LockTier"))) ||
               (!string.IsNullOrWhiteSpace(pf86) && IsSubPathOf(fullPath, Path.Combine(pf86, "LockTier")));
    }

    private static bool IsUnderProgramFiles(string fullPath)
    {
        return IsSubPathOf(fullPath, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)) ||
               IsSubPathOf(fullPath, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
    }

    private static bool IsSubPathOf(string fullPath, string? rootDir)
    {
        if (string.IsNullOrWhiteSpace(rootDir))
        {
            return false;
        }

        var normalizedRoot = Path.GetFullPath(rootDir)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return fullPath.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Stops the interactive service copy the desktop started before the Windows service existed.
    /// The installed service runs in session 0 and is never touched.
    /// </summary>
    public static void StopInteractiveServiceProcesses()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        using var currentProcess = Process.GetCurrentProcess();
        var sessionId = currentProcess.SessionId;

        foreach (var process in Process.GetProcessesByName("LockTier.Service"))
        {
            try
            {
                if (process.SessionId == sessionId)
                {
                    process.Kill(entireProcessTree: true);
                    process.WaitForExit(3000);
                }
            }
#pragma warning disable CA1031 // Best effort; the pipe reconnect handles the rest.
            catch (Exception)
#pragma warning restore CA1031
            {
            }
            finally
            {
                process.Dispose();
            }
        }
    }
}
