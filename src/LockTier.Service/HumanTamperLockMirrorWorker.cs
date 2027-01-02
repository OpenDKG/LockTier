// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Contracts;
using LockTier.Core;
using LockTier.Core.Protection;
using LockTier.Persistence;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LockTier.Service;

/// <summary>
/// Mirrors the interactive owner's Human Tamper Lock state into the machine-wide
/// Admin/SYSTEM-owned <c>agent-guard-mode.txt</c> (<c>%ProgramData%\LockTier\agent-guard-mode.txt</c>
/// on Windows, <c>/etc/locktier/agent-guard-mode.txt</c> on Linux/macOS) and anchors the
/// cryptographic unlock commitment in SYSTEM/root-only <c>tamper-lock-anchor.json</c>.
/// Overwriting or deleting the user-writable <c>human-tamper-lock.json</c> with
/// <c>{"enabled":false}</c> cannot clear the machine-wide lock without a valid PIN unlock proof.
/// </summary>
internal sealed class HumanTamperLockMirrorWorker : BackgroundService
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(3);
    private static readonly Action<ILogger, Exception?> LogSyncSkipped =
        LoggerMessage.Define(LogLevel.Debug, new EventId(1, nameof(LogSyncSkipped)), "HumanTamperLockMirrorWorker sync skipped.");
    private readonly ProtectionSettingsStore _protectionSettings;
    private readonly ILogger<HumanTamperLockMirrorWorker> _logger;

    public HumanTamperLockMirrorWorker(
        ProtectionSettingsStore protectionSettings,
        ILogger<HumanTamperLockMirrorWorker> logger)
    {
        _protectionSettings = protectionSettings;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var userLockTierDir = ResolveOwnerLockTierDirectory(_protectionSettings);
                SyncOnce(userLockTierDir, LockTierPaths.MachineDataDirectory);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                LogSyncSkipped(_logger, ex);
            }

            try
            {
                await Task.Delay(PollInterval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    /// <summary>
    /// Synchronizes <paramref name="userLockTierDir"/>/human-tamper-lock.json into
    /// <paramref name="machineDir"/>/agent-guard-mode.txt using a SYSTEM/root-only
    /// cryptographic anchor (<c>tamper-lock-anchor.json</c>).
    /// Deleting OR overwriting human-tamper-lock.json with <c>{"enabled":false}</c>
    /// never unlocks an already-active machine-wide lock unless a valid <c>UnlockProofBase64</c>
    /// matching the anchored <c>UnlockCommitmentBase64</c> is present.
    /// </summary>
    internal static void SyncOnce(string? userLockTierDir, string machineDir)
    {
        if (string.IsNullOrWhiteSpace(userLockTierDir) || string.IsNullOrWhiteSpace(machineDir))
        {
            return;
        }

        if (HasReparsePointInPath(userLockTierDir) || HasReparsePointInPath(machineDir))
        {
            return;
        }

        var lockFilePath = Path.Combine(userLockTierDir, "human-tamper-lock.json");
        if (HasReparsePointInPath(lockFilePath) || !File.Exists(lockFilePath))
        {
            return;
        }

        var machineModePath = Path.Combine(machineDir, "agent-guard-mode.txt");
        var anchorPath = Path.Combine(machineDir, "tamper-lock-anchor.json");
        if (HasReparsePointInPath(machineModePath) || HasReparsePointInPath(anchorPath))
        {
            return;
        }

        var store = new HumanTamperLockStore(userLockTierDir);
        var state = store.Load();

        if (state.Enabled && !string.IsNullOrWhiteSpace(state.PinHashBase64))
        {
            Directory.CreateDirectory(machineDir);

            // Anchor the cryptographic unlock commitment once in SYSTEM/root-only storage
            // so a rogue overwrite of human-tamper-lock.json cannot replace the commitment.
            if (!File.Exists(anchorPath) && !string.IsNullOrWhiteSpace(state.UnlockCommitmentBase64))
            {
                var anchorJson = JsonSerializer.Serialize(new { unlockCommitmentBase64 = state.UnlockCommitmentBase64 });
                var anchorTmp = anchorPath + $".{Guid.NewGuid():N}.tmp";
                File.WriteAllText(anchorTmp, anchorJson, new UTF8Encoding(false));
                if (!OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(anchorTmp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }

                File.Move(anchorTmp, anchorPath, overwrite: true);
            }

            if (File.Exists(machineModePath))
            {
                try
                {
                    var existing = File.ReadAllText(machineModePath, Encoding.UTF8).Trim();
                    if (string.Equals(existing, "block", StringComparison.OrdinalIgnoreCase))
                    {
                        return;
                    }
                }
                catch
                {
                }
            }

            var tmp = machineModePath + $".{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmp, "block\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    tmp,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            }

            File.Move(tmp, machineModePath, overwrite: true);
#if WINDOWS
            if (string.Equals(
                Path.GetFullPath(machineDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                Path.GetFullPath(LockTierPaths.MachineDataDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                StringComparison.OrdinalIgnoreCase))
            {
                MachineStateSecurity.HardenProgramData(deepAudit: false);
            }
#endif
        }
        else
        {
            if (!File.Exists(machineModePath))
            {
                return;
            }

            // Require cryptographic unlock proof matching the SYSTEM/root-only anchor before
            // clearing the machine-wide lock file. Fail-closed if anchor is missing while block is active.
            var anchoredCommitment = ReadAnchoredCommitment(anchorPath);
            if (string.IsNullOrWhiteSpace(anchoredCommitment) ||
                !HumanTamperLockStore.VerifyUnlockProof(state.UnlockProofBase64, anchoredCommitment))
            {
                return;
            }

            File.Delete(machineModePath);
            if (File.Exists(anchorPath))
            {
                File.Delete(anchorPath);
            }
        }
    }

    private static bool HasReparsePointInPath(string path)
    {
        try
        {
            var current = Path.GetFullPath(path);
            while (!string.IsNullOrEmpty(current))
            {
                if (File.Exists(current) || Directory.Exists(current))
                {
                    var attrs = File.GetAttributes(current);
                    if ((attrs & FileAttributes.ReparsePoint) != 0)
                    {
                        return true;
                    }
                }

                var parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.Ordinal))
                {
                    break;
                }

                current = parent;
            }

            return false;
        }
        catch
        {
            return true;
        }
    }

    private static string? ReadAnchoredCommitment(string anchorPath)
    {
        try
        {
            if (!File.Exists(anchorPath))
            {
                return null;
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(anchorPath, Encoding.UTF8));
            return doc.RootElement.TryGetProperty("unlockCommitmentBase64", out var prop)
                ? prop.GetString()
                : null;
        }
        catch
        {
            // Fail-closed: if anchor exists but is unreadable, return sentinel so unlock is denied.
            return "CORRUPT_ANCHOR_FAIL_CLOSED";
        }
    }

    private static string? ResolveOwnerLockTierDirectory(ProtectionSettingsStore protectionSettings)
    {
        try
        {
#if WINDOWS
            var sid = protectionSettings.Load().AllowedSid;
            if (string.IsNullOrWhiteSpace(sid))
            {
                return null;
            }

            using var profileKey = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}", writable: false);
            var profileDir = profileKey?.GetValue("ProfileImagePath") as string;
            if (string.IsNullOrWhiteSpace(profileDir) || !Directory.Exists(profileDir))
            {
                return null;
            }

            return Path.Combine(profileDir, "AppData", "Local", "LockTier");
#else
            var allowedUid = protectionSettings.Load().AllowedUid;
            if (allowedUid is not { } ownerUid || ownerUid == 0)
            {
                return null;
            }

            var homeDir = ResolveUnixHomeDirectory(ownerUid);
            if (string.IsNullOrWhiteSpace(homeDir))
            {
                return null;
            }

            return OperatingSystem.IsMacOS()
                ? Path.Combine(homeDir, "Library", "Application Support", "LockTier")
                : Path.Combine(homeDir, ".local", "share", "LockTier");
#endif
        }
        catch
        {
            return null;
        }
    }

#if !WINDOWS
    private static string? ResolveUnixHomeDirectory(uint ownerUid)
    {
        // 1. Fast path: /etc/passwd (standard Linux local accounts)
        if (File.Exists("/etc/passwd"))
        {
            foreach (var line in File.ReadLines("/etc/passwd"))
            {
                var parts = line.Split(':');
                if (parts.Length >= 6 &&
                    uint.TryParse(parts[2], out var uid) &&
                    uid == ownerUid &&
                    Directory.Exists(parts[5]))
                {
                    return parts[5];
                }
            }
        }

        // 2. macOS Open Directory (dscl) for UID 501+ accounts not listed in /etc/passwd
        if (OperatingSystem.IsMacOS())
        {
            var userName = RunQuickLookup("/usr/bin/id", ["-un", ownerUid.ToString(CultureInfo.InvariantCulture)]);
            if (!string.IsNullOrWhiteSpace(userName))
            {
                var dsclOut = RunQuickLookup("/usr/bin/dscl", [".", "-read", $"/Users/{userName}", "NFSHomeDirectory"]);
                if (!string.IsNullOrWhiteSpace(dsclOut))
                {
                    var idx = dsclOut.IndexOf(':');
                    var candidate = (idx >= 0 ? dsclOut[(idx + 1)..] : dsclOut).Trim();
                    if (!string.IsNullOrWhiteSpace(candidate) && Directory.Exists(candidate))
                    {
                        return candidate;
                    }
                }
            }
        }
        else
        {
            // 3. Linux NSS/LDAP/SSSD/systemd-homed fallback via getent passwd <uid>
            var getentOut = RunQuickLookup("/usr/bin/getent", ["passwd", ownerUid.ToString(CultureInfo.InvariantCulture)]);
            if (!string.IsNullOrWhiteSpace(getentOut))
            {
                var parts = getentOut.Split(':');
                if (parts.Length >= 6 && Directory.Exists(parts[5]))
                {
                    return parts[5];
                }
            }
        }

        return null;
    }

    private static string? RunQuickLookup(string exe, string[] args)
    {
        try
        {
            if (!File.Exists(exe))
            {
                return null;
            }

            var psi = new ProcessStartInfo(exe)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            foreach (var a in args)
            {
                psi.ArgumentList.Add(a);
            }

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return null;
            }

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            var stdoutTask = ReadBoundedStreamAsync(proc.StandardOutput, 8192, cts.Token);
            var stderrTask = ReadBoundedStreamAsync(proc.StandardError, 8192, cts.Token);
            var timedOut = false;
            try
            {
                proc.WaitForExitAsync(cts.Token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
                timedOut = true;
                try { proc.Kill(entireProcessTree: true); } catch { }
            }

            try
            {
                Task.WhenAll(stdoutTask, stderrTask).Wait(TimeSpan.FromMilliseconds(250));
            }
            catch
            {
                // Best-effort drain before disposing proc/cts.
            }

            if (timedOut || proc.ExitCode != 0 || !stdoutTask.IsCompletedSuccessfully)
            {
                return null;
            }

            return stdoutTask.Result.Trim();
        }
        catch
        {
            return null;
        }
    }

    private static async Task<string> ReadBoundedStreamAsync(StreamReader reader, int maxChars, CancellationToken ct)
    {
        var sb = new StringBuilder();
        var buf = new char[1024];
        while (!ct.IsCancellationRequested)
        {
            var read = await reader.ReadAsync(buf.AsMemory(0, buf.Length), ct).ConfigureAwait(false);
            if (read <= 0)
            {
                break;
            }

            var remaining = maxChars - sb.Length;
            if (remaining > 0)
            {
                sb.Append(buf, 0, Math.Min(read, remaining));
            }
        }

        return sb.ToString();
    }
#endif
}
