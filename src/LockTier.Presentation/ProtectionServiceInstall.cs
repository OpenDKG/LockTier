// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Contracts;
using LockTier.Core.RuntimeGuards;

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

        var appBaseDir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var executable = ResolveWindowsServiceExecutableForElevation(appBaseDir);
        var verificationFailure = VerifyWindowsServiceExecutableForElevation(executable);
        if (verificationFailure is not null)
        {
            return verificationFailure;
        }

        var args = WindowsInstallArguments(CurrentUserSid());
        if (!IsProtectedProgramFilesLockTierPath(appBaseDir) &&
            Directory.Exists(appBaseDir) &&
            !PathSafety.IsReparsePointInPath(appBaseDir) &&
            !appBaseDir.Contains('"'))
        {
            args += $" --client-dir \"{appBaseDir}\"";
        }

        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = executable,
                Arguments = args,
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

    internal static string ResolveWindowsServiceExecutableForElevation(
        string appBaseDirectory,
        string? programFilesOverride = null)
    {
        var localCandidate = Path.Combine(appBaseDirectory, "LockTier.Service.exe");
        if (IsProtectedProgramFilesLockTierPath(localCandidate))
        {
            return localCandidate;
        }

        var programFiles = programFilesOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            var stagedService = Path.Combine(programFiles, "LockTier", "Service", "LockTier.Service.exe");
            if (File.Exists(stagedService))
            {
                return stagedService;
            }

            var machineService = Path.Combine(programFiles, "LockTier", "LockTier.Service.exe");
            if (File.Exists(machineService))
            {
                return machineService;
            }
        }

        return localCandidate;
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

        // P0-1 / Wave 2: NEVER launch LockTier.Service.exe elevated from outside Admin-protected
        // %ProgramFiles%\LockTier\. Relying on mutable sibling File.Exists checks in a
        // user-writable directory (%LOCALAPPDATA%\Programs\LockTier\) is TOCTOU-vulnerable: a
        // same-user process can drop or swap sibling hostfxr.dll / LockTier.Service.dll between
        // verification and CreateProcess to gain Administrator/SYSTEM code execution.
        if (!IsProtectedProgramFilesLockTierPath(fullExecutablePath))
        {
            return new ProtectionInstallResult(
                false,
                "Refusing to elevate LockTier.Service.exe outside protected Program Files\\LockTier. " +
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

    // Standard 32-byte .NET single-file bundle signature (dotnet/runtime corehost/bundle/header.cpp).
    // Immediately preceded by an 8-byte little-endian Int64 bundle header offset (> 0 when bundled).
    private static ReadOnlySpan<byte> DotNetSingleFileBundleSignature =>
    [
        0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38,
        0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
        0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18,
        0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
    ];

    /// <summary>
    /// Inspects the PE file itself for the .NET single-file bundle marker and a valid in-bounds
    /// bundle header (never relies on mutable sibling <c>File.Exists</c> checks on disk).
    /// </summary>
    internal static bool IsSingleFileDotNetBundle(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return false;
        }

        try
        {
            using var stream = new FileStream(
                executablePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            var fileLength = stream.Length;
            if (fileLength < 64)
            {
                return false;
            }

            Span<byte> mz = stackalloc byte[2];
            if (stream.Read(mz) < 2 || mz[0] != (byte)'M' || mz[1] != (byte)'Z')
            {
                return false;
            }

            stream.Position = 0;
            var signature = DotNetSingleFileBundleSignature;
            const int chunkSize = 64 * 1024;
            const int overlap = 40; // 8-byte Int64 offset + 32-byte signature
            var buffer = new byte[chunkSize + overlap];
            Span<byte> offBuf = stackalloc byte[8];
            Span<byte> header = stackalloc byte[12];
            var carry = 0;
            long bufferStartOffset = 0;

            while (true)
            {
                var bytesRead = stream.Read(buffer, carry, chunkSize);
                if (bytesRead == 0)
                {
                    break;
                }

                var total = carry + bytesRead;
                var searchSpan = buffer.AsSpan(0, total);
                var searchFrom = 0;

                while (searchFrom <= total - signature.Length)
                {
                    var rel = searchSpan[searchFrom..].IndexOf(signature);
                    if (rel < 0)
                    {
                        break;
                    }

                    var matchIndex = searchFrom + rel;
                    var sigFileOffset = bufferStartOffset + matchIndex;
                    if (sigFileOffset >= 8)
                    {
                        long bundleHeaderOffset;
                        if (matchIndex >= 8)
                        {
                            bundleHeaderOffset = BinaryPrimitives.ReadInt64LittleEndian(searchSpan.Slice(matchIndex - 8, 8));
                        }
                        else
                        {
                            var savedPos = stream.Position;
                            stream.Position = sigFileOffset - 8;
                            bundleHeaderOffset = stream.Read(offBuf) == 8
                                ? BinaryPrimitives.ReadInt64LittleEndian(offBuf)
                                : 0;
                            stream.Position = savedPos;
                        }

                        if (bundleHeaderOffset > 0 && bundleHeaderOffset <= fileLength - 12)
                        {
                            var savedPos = stream.Position;
                            stream.Position = bundleHeaderOffset;
                            var readHeader = stream.Read(header);
                            stream.Position = savedPos;

                            if (readHeader == 12)
                            {
                                var majorVersion = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(0, 4));
                                var minorVersion = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(4, 4));
                                var fileCount = BinaryPrimitives.ReadInt32LittleEndian(header.Slice(8, 4));
                                if (majorVersion >= 1 && majorVersion <= 10 && minorVersion == 0 && fileCount > 0)
                                {
                                    return true;
                                }
                            }
                        }
                    }

                    searchFrom = matchIndex + 1;
                }

                if (total >= overlap)
                {
                    Buffer.BlockCopy(buffer, total - overlap, buffer, 0, overlap);
                    bufferStartOffset += total - overlap;
                    carry = overlap;
                }
                else
                {
                    carry = total;
                }
            }

            return false;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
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
        if (string.IsNullOrWhiteSpace(fullPath) ||
            string.IsNullOrWhiteSpace(rootDir) ||
            RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(fullPath) ||
            RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(rootDir))
        {
            return false;
        }

        try
        {
            var normalizedPath = Path.GetFullPath(fullPath);
            var normalizedRoot = Path.GetFullPath(rootDir)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            return normalizedPath.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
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
