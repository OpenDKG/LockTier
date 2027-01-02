// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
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
/// on Windows, <c>/etc/locktier/agent-guard-mode.txt</c> on Linux/macOS) so unprivileged
/// agents cannot downgrade guard mode by modifying user-writable <c>%LocalAppData%</c> files.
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
    /// <paramref name="machineDir"/>/agent-guard-mode.txt.
    /// Anti-delete fail-closed: deleting human-tamper-lock.json never unlocks an already-active
    /// machine-wide lock; only an explicit <c>"enabled": false</c> written by <c>DisableWithPin</c>
    /// clears the machine-wide lock file.
    /// </summary>
    internal static void SyncOnce(string? userLockTierDir, string machineDir)
    {
        if (string.IsNullOrWhiteSpace(userLockTierDir) || string.IsNullOrWhiteSpace(machineDir))
        {
            return;
        }

        var lockFilePath = Path.Combine(userLockTierDir, "human-tamper-lock.json");
        if (!File.Exists(lockFilePath))
        {
            // Anti-delete fail-closed: if an unhooked process deletes human-tamper-lock.json,
            // never remove an already-established machine-wide block lock.
            return;
        }

        var machineModePath = Path.Combine(machineDir, "agent-guard-mode.txt");
        var store = new HumanTamperLockStore(userLockTierDir);
        if (store.IsEnabled())
        {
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

            Directory.CreateDirectory(machineDir);
            var tmp = machineModePath + $".{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmp, "block\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            if (!OperatingSystem.IsWindows())
            {
                // World-readable (0644) so non-root agent hooks can read it; root-only writable.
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
                // Grant standard Users read-only access (no write) to agent-guard-mode.txt so
                // non-elevated agent hooks can read the SYSTEM-owned mirror instead of hitting EACCES.
                MachineStateSecurity.HardenProgramData(deepAudit: false);
            }
#endif
        }
        else
        {
            // Explicit "enabled": false (verified via DisableWithPin) clears the machine-wide mirror.
            if (File.Exists(machineModePath))
            {
                File.Delete(machineModePath);
            }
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

            string? homeDir = null;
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
                        homeDir = parts[5];
                        break;
                    }
                }
            }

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
}
