// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Contracts;
using LockTier.Core.Protection;
using LockTier.Infrastructure.Unix.Interop;
using LockTier.Service.Hosting.Ipc;
using Microsoft.Win32.SafeHandles;

namespace LockTier.Infrastructure.Unix.Ipc;

/// <summary>
/// Outcome of the caller check on the daemon socket, one flag per layer: <see cref="Allowed"/>
/// gates the connection (public health commands), <see cref="CanReadPrivate"/> gates commands that
/// disclose machine-wide activity, <see cref="CanWrite"/> gates commands that change machine state.
/// Per-command capability is decided by <see cref="IpcCommandAccess"/> on top of these flags.
/// </summary>
public sealed record PeerDecision(
    bool Allowed,
    string Actor,
    string Reason,
    bool CanWrite = true,
    string? WriteDenialReason = null,
    bool CanReadPrivate = true,
    string? ReadDenialReason = null)
{
    /// <summary>The dispatcher-side identity for this peer.</summary>
    public IpcCaller ToCaller() => new(Actor, CanWrite, WriteDenialReason, CanReadPrivate, ReadDenialReason);
}

/// <summary>
/// The local account conventions of one Unix flavour: where regular (console) users start, which
/// uid is <c>nobody</c>, which groups count as administrators for IPC writes and how the peer
/// credentials are read. macOS: 501, -2, <c>admin</c>, <c>getpeereid</c>. Linux: 1000, 65534,
/// <c>locktier</c>/<c>sudo</c>/<c>wheel</c>, <c>SO_PEERCRED</c>.
/// </summary>
public sealed record UnixAccountRange(uint FirstUserUid, uint NobodyUid, IReadOnlyList<string> AdminGroups, string CredentialSource)
{
    public static UnixAccountRange MacOS { get; } = new(501, 4294967294, ["admin"], "getpeereid");

    public static UnixAccountRange Linux { get; } = new(1000, 65534, ["locktier", "sudo", "wheel"], "SO_PEERCRED");

    /// <summary>The range of the running OS (Linux everywhere but macOS hosts).</summary>
    public static UnixAccountRange Current => OperatingSystem.IsMacOS() ? MacOS : Linux;

    /// <summary>"the admin group" / "the locktier, sudo or wheel groups" for messages.</summary>
    public string AdminGroupsText => AdminGroups.Count == 1
        ? $"the {AdminGroups[0]} group"
        : "the " + string.Join(", ", AdminGroups.Take(AdminGroups.Count - 1)) + " or " + AdminGroups[^1] + " groups";

    /// <summary>True when <paramref name="uid"/> is a regular local user (not root, system or nobody).</summary>
    public bool IsRegularUser(uint uid) => uid >= FirstUserUid && uid != NobodyUid && uid != PeerAuthorization.UnknownUid;

    public string Describe() =>
        $"connect: root and console users (uid 0 or uid >= {FirstUserUid.ToString(CultureInfo.InvariantCulture)}, checked with {CredentialSource}); " +
        $"private reads and writes: root, the installing user and (policy) {AdminGroupsText}; other users: public health only";
}

/// <summary>
/// Who may read private data and change machine-wide state over the socket: the uid recorded at
/// install time (<see cref="ProtectionSettings.AllowedUid"/>) and, when the explicit
/// <see cref="ProtectionSettings.AllowAdminGroupWrites"/> policy is on, members of the admin
/// group(s). <paramref name="IsAdminMember"/> answers group membership for a uid (getgrouplist).
/// </summary>
public sealed record PeerPolicy(uint? OwnerUid, bool AdminGroupMayWrite, Func<uint, bool> IsAdminMember)
{
    /// <summary>The macOS administrator group.</summary>
    public const string AdminGroup = "admin";

    /// <summary>No owner, no admin group: only root reads private data or writes.</summary>
    public static PeerPolicy RootOnlyWrites { get; } = new(null, false, _ => false);

    public static PeerPolicy FromSettings(ProtectionSettings settings, Func<uint, bool> isAdminMember)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(isAdminMember);
        return new PeerPolicy(settings.AllowedUid, settings.AllowAdminGroupWrites, isAdminMember);
    }

    /// <summary>
    /// Production policy for <paramref name="range"/>: membership in any of its admin groups
    /// (<see cref="Interop.UnixGroups"/>) grants private reads and writes when the setting allows it.
    /// </summary>
    public static PeerPolicy FromSettings(ProtectionSettings settings, UnixAccountRange range)
    {
        ArgumentNullException.ThrowIfNull(range);
        return FromSettings(settings, member => range.AdminGroups.Any(group => Interop.UnixGroups.IsMember(member, group)));
    }
}

/// <summary>
/// Who may talk to the daemon over the Unix socket (<c>/var/run/locktier/locktier.sock</c> on macOS,
/// <c>/run/locktier/locktier.sock</c> on Linux), and what they may ask. The socket is world connectable
/// (0666): neither platform has a group that contains "the user who installed LockTier" and the
/// installing user is not necessarily an administrator, so a 0660 socket with a root-owned group
/// would lock the desktop app out; instead every accepted connection is identified by its peer uid
/// (<c>getpeereid</c> / <c>SO_PEERCRED</c>, kernel-set) before a byte is read and the decision
/// below is enforced per command by the shared dispatcher. Layers (docs/MACOS_ARCHITECTURE.md §5.4,
/// docs/LINUX_ARCHITECTURE.md authorization table):
/// <list type="bullet">
/// <item>Connection: root and regular console users (uid at or above the platform's first user
/// uid) may connect; system/daemon accounts, <c>nobody</c> and a peer whose credentials cannot be
/// read are closed without a reply.</item>
/// <item>Private read (snapshot, live events, history, DNS status, diagnostics, settings) and write
/// (rules, LockTier Shield, Privacy Shield, threat sharing, recovery): root (documented privileged
/// policy: root owns the daemon, its data directory and the rules), the installing user, and
/// members of the platform's admin group(s) only under the explicit <c>AllowAdminGroupWrites</c>
/// policy (default on; the same switch covers private reads on both platforms).</item>
/// <item>Any other local account gets the public health commands (<c>serviceHealth</c> redacted,
/// <c>capabilities</c>) and <c>unauthorized</c> for everything else, so a second standard user
/// cannot read the first user's traffic history or change the machine.</item>
/// </list>
/// The policy is pure (<see cref="Decide(uint?, PeerPolicy?, UnixAccountRange)"/>, <see cref="Permits(uint?, PeerPolicy?, IpcCommandClass, UnixAccountRange)"/>)
/// so it is shared between macOS and Linux and unit-testable without a socket. The actor recorded
/// in the audit trail is <c>uid:N</c>.
/// </summary>
public static class PeerAuthorization
{
    public const uint RootUid = 0;

    /// <summary>First regular user uid on macOS (<see cref="UnixAccountRange.MacOS"/>).</summary>
    public const uint FirstConsoleUid = 501;

    /// <summary>macOS <c>nobody</c> (-2).</summary>
    public const uint NobodyUid = 4294967294;

    public const uint UnknownUid = uint.MaxValue;

    private const string UnverifiedBinaryWriteReason =
        "Write commands on the LockTier daemon socket require a hash-verified installed LockTier client executable; same-user processes have public health access only.";

    private const string UnverifiedBinaryPrivateReadReason =
        "Private telemetry and history queries on the LockTier daemon socket require a hash-verified installed LockTier client executable or root.";

    private const int MaxCachedPeerBinaryHashes = 64;

    private readonly record struct FileIdentityKey(
        string Path,
        string UnixStatIdentity,
        long Length,
        long LastWriteUtcTicks,
        long CreationUtcTicks);

    private static readonly ConcurrentDictionary<FileIdentityKey, byte[]> PeerBinaryHashCache = new();

    /// <summary>
    /// Enforces H1 parity on macOS and Linux: non-root peers must match a pinned SHA-256 hash in the
    /// root-owned <c>trusted-clients.json</c> manifest to retain write or private-read access; when
    /// the manifest is missing/empty or the peer binary does not match, both <see cref="PeerDecision.CanWrite"/>
    /// and <see cref="PeerDecision.CanReadPrivate"/> fail closed (root uid 0 is preserved).
    /// </summary>
    public static PeerDecision ApplyPinnedClientHashPolicy(
        PeerDecision decision,
        uint? uid,
        string? peerExecutablePath,
        string? trustedClientsManifestPath)
    {
        ArgumentNullException.ThrowIfNull(decision);
        if (!decision.Allowed || (!decision.CanWrite && !decision.CanReadPrivate) || uid == RootUid)
        {
            return decision;
        }

        if (string.IsNullOrWhiteSpace(trustedClientsManifestPath) || !File.Exists(trustedClientsManifestPath))
        {
            return decision with
            {
                CanWrite = false,
                WriteDenialReason = UnverifiedBinaryWriteReason,
                CanReadPrivate = false,
                ReadDenialReason = UnverifiedBinaryPrivateReadReason,
            };
        }

        if (VerifyPinnedClientHash(peerExecutablePath, trustedClientsManifestPath))
        {
            return decision;
        }

        return decision with
        {
            CanWrite = false,
            WriteDenialReason = UnverifiedBinaryWriteReason,
            CanReadPrivate = false,
            ReadDenialReason = UnverifiedBinaryPrivateReadReason,
        };
    }

    private static readonly ConcurrentDictionary<FileIdentityKey, byte[][]> ManifestHashCache = new();

    private static FileIdentityKey BuildFileIdentityKey(FileInfo info)
    {
        var unixIdentity = string.Empty;
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            var args = OperatingSystem.IsMacOS()
                ? new[] { "-f", "%d:%i:%z:%m:%c", info.FullName }
                : new[] { "-c", "%d:%i:%s:%Y:%Z", info.FullName };
            var res = ProcessRunner.Instance.Run(UnixFileStat.StatTool, args, TimeSpan.FromSeconds(5));
            if (res.Succeeded)
            {
                unixIdentity = res.StandardOutput.Trim();
            }
        }

        return new FileIdentityKey(
            info.FullName,
            unixIdentity,
            info.Length,
            info.LastWriteTimeUtc.Ticks,
            info.CreationTimeUtc.Ticks);
    }

    private static FileStream? TryOpenReadNoFollow(string path)
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            const int O_RDONLY = 0;
            int flags;
            if (OperatingSystem.IsMacOS())
            {
                const int O_NOFOLLOW_MAC = 0x0100;
                const int O_CLOEXEC_MAC = 0x0100_0000;
                flags = O_RDONLY | O_NOFOLLOW_MAC | O_CLOEXEC_MAC;
            }
            else
            {
                const int O_CLOEXEC_LINUX = 0x80000;
                var oNoFollow = RuntimeInformation.ProcessArchitecture is Architecture.Arm64 or Architecture.Arm
                    ? 0x8000
                    : 0x20000;
                flags = O_RDONLY | oNoFollow | O_CLOEXEC_LINUX;
            }

            var pathBytes = Encoding.UTF8.GetBytes(path + '\0');
            var fd = PosixOpenReadOnly(pathBytes, flags);
            if (fd < 0)
            {
                return null;
            }

            var handle = new SafeFileHandle((nint)fd, ownsHandle: true);
            try
            {
                return new FileStream(handle, FileAccess.Read);
            }
            catch
            {
                handle.Dispose();
                return null;
            }
        }

        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    [DllImport("libc", EntryPoint = "open", SetLastError = true, ExactSpelling = true)]
    private static extern int PosixOpenReadOnly(byte[] pathname, int flags);

    internal static bool VerifyPinnedClientHash(string? peerExecutablePath, string manifestPath)
    {
        if (string.IsNullOrWhiteSpace(peerExecutablePath) || !File.Exists(peerExecutablePath))
        {
            return false;
        }

        try
        {
            if (PathSafety.IsReparsePointInPath(manifestPath) || PathSafety.IsReparsePointInPath(peerExecutablePath))
            {
                return false;
            }

            if (Environment.IsPrivilegedProcess &&
                (!IsRootOwnedAndNonWritable(manifestPath) || !IsRootOwnedAndNonWritable(peerExecutablePath)))
            {
                return false;
            }

            var manifestInfo = new FileInfo(manifestPath);
            if (!manifestInfo.Exists || manifestInfo.Length <= 0 || manifestInfo.Length > 256 * 1024 ||
                (manifestInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            var manifestKey = BuildFileIdentityKey(manifestInfo);
            if (!ManifestHashCache.TryGetValue(manifestKey, out var expectedHashes))
            {
                using var manifestStream = TryOpenReadNoFollow(manifestPath);
                if (manifestStream is null)
                {
                    return false;
                }

                var hashes = JsonSerializer.Deserialize<Dictionary<string, string>>(manifestStream);
                if (hashes is null || hashes.Count == 0)
                {
                    return false;
                }

                var decoded = new List<byte[]>(hashes.Count);
                foreach (var expectedHex in hashes.Values)
                {
                    if (!string.IsNullOrWhiteSpace(expectedHex))
                    {
                        decoded.Add(Convert.FromHexString(expectedHex.Trim()));
                    }
                }

                if (decoded.Count == 0)
                {
                    return false;
                }

                expectedHashes = decoded.ToArray();
                if (ManifestHashCache.Count >= 16)
                {
                    ManifestHashCache.Clear();
                }

                ManifestHashCache[manifestKey] = expectedHashes;
            }

            var fileInfo = new FileInfo(peerExecutablePath);
            if (!fileInfo.Exists || (fileInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            var cacheKey = BuildFileIdentityKey(fileInfo);
            if (!PeerBinaryHashCache.TryGetValue(cacheKey, out var actualBytes))
            {
                using var stream = TryOpenReadNoFollow(peerExecutablePath);
                if (stream is null)
                {
                    return false;
                }

                actualBytes = SHA256.HashData(stream);

                if (PeerBinaryHashCache.Count >= MaxCachedPeerBinaryHashes)
                {
                    PeerBinaryHashCache.Clear();
                }

                PeerBinaryHashCache[cacheKey] = actualBytes;
            }

            foreach (var expectedBytes in expectedHashes)
            {
                if (actualBytes.Length == expectedBytes.Length &&
                    CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes))
                {
                    return true;
                }
            }

            return false;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException or FormatException)
        {
            return false;
        }
    }

    /// <summary>
    /// Verifies that a Unix directory or executable is root-owned (on Linux/macOS) and not group-
    /// or world-writable, and has no symlink/reparse component in its path.
    /// </summary>
    internal static bool IsRootOwnedAndNonWritable(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || PathSafety.IsReparsePointInPath(path))
        {
            return false;
        }

        if (OperatingSystem.IsWindows())
        {
            return true;
        }

        try
        {
            var mode = File.GetUnixFileMode(path);
            if ((mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            {
                return false;
            }

            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            {
                var flavor = OperatingSystem.IsMacOS() ? StatFlavor.Bsd : StatFlavor.Gnu;
                var stat = UnixFileStat.Stat(ProcessRunner.Instance, path, flavor);
                if (stat is null || !stat.IsRootOwned || stat.IsGroupOrWorldWritable)
                {
                    return false;
                }
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>Writes the root-owned <c>trusted-clients.json</c> SHA-256 manifest for installed Unix clients.</summary>
    public static int WriteTrustedClientsManifest(string machineDataDirectory, params string?[] candidateDirectories)
    {
        try
        {
            var hashes = new Dictionary<string, string>(StringComparer.Ordinal);
            var clientNames = new[]
            {
                "LockTier",
                "locktier-firewall",
                "locktier",
                "LockTier.Desktop",
                "LockTier.Desktop.Avalonia.MacOS",
                "LockTier.Desktop.Avalonia.Linux",
                "locktier-desktop",
                "locktierd",
                "LockTier.McpGuard",
            };

            foreach (var dir in candidateDirectories)
            {
                if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
                {
                    continue;
                }

                // Never pin binaries from user-writable /usr/local/bin (e.g. Homebrew on macOS)
                // or any directory that is not root-owned and non-group/world-writable.
                var normalizedDir = dir.TrimEnd('/', '\\');
                if (string.Equals(normalizedDir, "/usr/local/bin", StringComparison.Ordinal) ||
                    !IsRootOwnedAndNonWritable(normalizedDir))
                {
                    continue;
                }

                foreach (var name in clientNames)
                {
                    var fullPath = Path.Combine(dir, name);
                    if (!File.Exists(fullPath))
                    {
                        continue;
                    }

                    // Resolve symlinks (e.g. /usr/bin/locktier-firewall -> /usr/lib/locktier-firewall/LockTier)
                    // so we hash the actual installed executable binary.
                    var targetPath = fullPath;
                    try
                    {
                        if (File.ResolveLinkTarget(fullPath, returnFinalTarget: true) is FileInfo resolved &&
                            resolved.Exists)
                        {
                            targetPath = resolved.FullName;
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        continue;
                    }

                    var targetDir = Path.GetDirectoryName(targetPath);
                    if (string.IsNullOrWhiteSpace(targetDir) ||
                        !IsRootOwnedAndNonWritable(targetDir) ||
                        !IsRootOwnedAndNonWritable(targetPath))
                    {
                        continue;
                    }

                    using var stream = new FileStream(targetPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                    var hash = Convert.ToHexString(SHA256.HashData(stream));
                    hashes[name] = hash;
                    var resolvedName = Path.GetFileName(targetPath);
                    if (!string.IsNullOrWhiteSpace(resolvedName))
                    {
                        hashes.TryAdd(resolvedName, hash);
                    }
                }
            }

            if (hashes.Count == 0)
            {
                return 0;
            }

            Directory.CreateDirectory(machineDataDirectory);
            var manifestPath = Path.Combine(machineDataDirectory, "trusted-clients.json");
            var tempPath = manifestPath + ".tmp-" + Guid.NewGuid().ToString("N");
            try
            {
                var jsonBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(hashes));
                var options = new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                };
                if (!OperatingSystem.IsWindows())
                {
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }

                using (var stream = new FileStream(tempPath, options))
                {
                    stream.Write(jsonBytes, 0, jsonBytes.Length);
                    stream.Flush(flushToDisk: true);
                }

                File.Move(tempPath, manifestPath, overwrite: true);
            }
            catch
            {
                try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
                throw;
            }

            return hashes.Count;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return 0;
        }
    }

    public static string ActorFor(uint uid) => "uid:" + uid.ToString(CultureInfo.InvariantCulture);

    /// <summary>Decision without an install record: only root is privileged (safe default for tools and tests), macOS conventions.</summary>
    public static PeerDecision Decide(uint? uid) => Decide(uid, null, UnixAccountRange.MacOS);

    /// <summary>
    /// Connection-level decision plus the private-read and write permissions under
    /// <paramref name="policy"/> (null = <see cref="PeerPolicy.RootOnlyWrites"/>), macOS account conventions.
    /// </summary>
    public static PeerDecision Decide(uint? uid, PeerPolicy? policy) => Decide(uid, policy, UnixAccountRange.MacOS);

    /// <summary>
    /// Connection-level decision plus the private-read and write permissions under
    /// <paramref name="policy"/> (null = <see cref="PeerPolicy.RootOnlyWrites"/>) for one account range.
    /// </summary>
    public static PeerDecision Decide(uint? uid, PeerPolicy? policy, UnixAccountRange range)
    {
        ArgumentNullException.ThrowIfNull(range);
        policy ??= PeerPolicy.RootOnlyWrites;

        if (uid is not { } value || value == UnknownUid)
        {
            return new PeerDecision(false, "uid:unknown", "The peer credentials could not be read.", false, "unknown peer", false, "unknown peer");
        }

        if (value == RootUid)
        {
            return new PeerDecision(true, ActorFor(value), "root");
        }

        if (value == range.NobodyUid)
        {
            return new PeerDecision(false, ActorFor(value), "The nobody account may not use the daemon.", false, "nobody", false, "nobody");
        }

        if (value < range.FirstUserUid)
        {
            var reason = $"System accounts below uid {range.FirstUserUid.ToString(CultureInfo.InvariantCulture)} may not use the daemon.";
            return new PeerDecision(false, ActorFor(value), reason, false, "system account", false, "system account");
        }

        if (policy.OwnerUid == value)
        {
            return new PeerDecision(true, ActorFor(value), "installing user");
        }

        if (policy.AdminGroupMayWrite && policy.IsAdminMember(value))
        {
            return new PeerDecision(true, ActorFor(value), "admin group member (AllowAdminGroupWrites)");
        }

        return new PeerDecision(
            true,
            ActorFor(value),
            "console user (public health only)",
            false,
            WriteDenialMessage(value, policy, range),
            false,
            ReadDenialMessage(value, policy, range));
    }

    /// <summary>Pure per-command answer for a (uid, policy, command class) triple, macOS conventions.</summary>
    public static bool Permits(uint? uid, PeerPolicy? policy, IpcCommandClass commandClass) =>
        Permits(uid, policy, commandClass, UnixAccountRange.MacOS);

    /// <summary>Pure per-command answer for a (uid, policy, command class) triple.</summary>
    public static bool Permits(uint? uid, PeerPolicy? policy, IpcCommandClass commandClass, UnixAccountRange range)
    {
        var decision = Decide(uid, policy, range);
        return decision.Allowed && decision.ToCaller().Permits(commandClass);
    }

    public static string WriteDenialMessage(uint uid, PeerPolicy policy) => WriteDenialMessage(uid, policy, UnixAccountRange.MacOS);

    public static string WriteDenialMessage(uint uid, PeerPolicy policy, UnixAccountRange range)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(range);
        return $"This command changes machine-wide settings and is only allowed for {AllowedCallers(policy, range)}; " +
               $"uid {uid.ToString(CultureInfo.InvariantCulture)} may only read public service health.";
    }

    public static string ReadDenialMessage(uint uid, PeerPolicy policy) => ReadDenialMessage(uid, policy, UnixAccountRange.MacOS);

    public static string ReadDenialMessage(uint uid, PeerPolicy policy, UnixAccountRange range)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(range);
        return $"This command discloses machine-wide activity and is only allowed for {AllowedCallers(policy, range)}; " +
               $"uid {uid.ToString(CultureInfo.InvariantCulture)} may only read public service health.";
    }

    private static string AllowedCallers(PeerPolicy policy, UnixAccountRange range)
    {
        var allowed = policy.OwnerUid is { } owner
            ? $"root, the user who installed LockTier (uid {owner.ToString(CultureInfo.InvariantCulture)})"
            : "root";
        if (policy.AdminGroupMayWrite)
        {
            allowed += " and members of " + range.AdminGroupsText;
        }

        return allowed;
    }

    /// <summary>The macOS description (kept for the launchd daemon's startup log).</summary>
    public const string Description =
        "connect: root and console users (uid 0 or uid >= 501, checked with getpeereid); " +
        "private reads and writes: root, the installing user and (policy) the admin group; other users: public health only";
}
