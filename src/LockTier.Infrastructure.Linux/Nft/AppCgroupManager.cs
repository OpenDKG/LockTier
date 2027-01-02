// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace LockTier.Infrastructure.Linux.Nft;

/// <summary>What kind of cgroup a process was found in before LockTier moved it.</summary>
public enum SourceCgroupKind
{
    /// <summary>Already in the LockTier cgroup for its app.</summary>
    LockTierOwned = 0,

    /// <summary>A per-app systemd scope under a user session (<c>app-….scope</c>, <c>vte-spawn-….scope</c>, transient <c>run-….scope</c>).</summary>
    AppScope = 1,

    /// <summary>A user session leaf (<c>session-N.scope</c>, a user service): shared with the shell that launched the app.</summary>
    UserSessionLeaf = 2,

    /// <summary>A system service or the init scope: moving breaks the unit's accounting; done but reported.</summary>
    SystemService = 3,

    /// <summary>Anything else (containers, unknown hierarchies).</summary>
    Other = 4,
}

/// <summary>One attribution decision: a pid matched an app and was (or was not) placed in its cgroup.</summary>
public sealed record CgroupPlacement(
    int Pid,
    string ExePath,
    string AppPath,
    string SourceCgroup,
    SourceCgroupKind SourceKind,
    string TargetCgroup,
    bool Moved,
    string? Error)
{
    /// <summary>True when the move deserves a user-visible note (system service pids are moved but reported).</summary>
    public bool Reportable => Error is not null || SourceKind == SourceCgroupKind.SystemService;
}

/// <summary>Result of one attribution pass.</summary>
public sealed record AttributionReport(IReadOnlyList<CgroupPlacement> Placements, IReadOnlyList<string> RemovedCgroups);

/// <summary>
/// Owns <c>/sys/fs/cgroup/locktier.slice</c>: one cgroup per application path
/// (<c>locktier.slice/a-&lt;16 hex of sha256(path)&gt;</c>) that every rule for that app is keyed on.
/// A process can only be in one cgroup, so the cgroup is per app, not per rule; rules for the same
/// app share it. Processes whose <c>/proc/pid/exe</c> equals the app path (or lies inside it when the
/// app path is a directory) are moved into it by writing <c>cgroup.procs</c>.
/// <para>
/// Herding policy (plan section 9): a pid is moved regardless of where it lives, because the spike
/// proved an already-running process is only matched once it is inside the keyed cgroup; the kind
/// of source cgroup is classified and system-service moves are reported so the daemon can surface
/// them. Pids that cannot be moved (EACCES, ESRCH, a kernel thread) are reported as errors, and a
/// rule whose app has at least one unmovable live process is rejected by the adapter.
/// </para>
/// </summary>
public sealed class AppCgroupManager : IAppCgroupResolver
{
    public const string DefaultSlice = "locktier.slice";

    private readonly ICgroupFs _fs;
    private readonly string _slice;
    private readonly Func<int, string?>? _readMountNamespace;
    private readonly Func<string?>? _readSelfMountNamespace;
    private readonly Func<int, string?>? _readNetNamespace;
    private readonly Func<string?>? _readSelfNetNamespace;
    private readonly object _gate = new();
    private readonly Dictionary<string, string> _apps = new(StringComparer.Ordinal);
    private readonly Dictionary<int, string> _origins = [];

    public AppCgroupManager(
        ICgroupFs fs,
        string? slice = null,
        Func<int, string?>? readMountNamespace = null,
        Func<string?>? readSelfMountNamespace = null,
        Func<int, string?>? readNetNamespace = null,
        Func<string?>? readSelfNetNamespace = null)
    {
        _fs = fs ?? throw new ArgumentNullException(nameof(fs));
        _slice = string.IsNullOrWhiteSpace(slice) ? DefaultSlice : slice.Trim('/');
        _readMountNamespace = readMountNamespace;
        _readSelfMountNamespace = readSelfMountNamespace;
        _readNetNamespace = readNetNamespace;
        _readSelfNetNamespace = readSelfNetNamespace;
    }

    public string Slice => _slice;

    public IReadOnlyList<int> ReadProcs(string cgroupPath) => _fs.ReadProcs(cgroupPath);

    /// <summary>Whether the cgroup directory exists right now (the enforcement check behind "Applied").</summary>
    public bool Exists(string cgroupPath) => !string.IsNullOrEmpty(cgroupPath) && _fs.CgroupExists(cgroupPath);

    /// <summary>Apps currently keyed (canonical app path → cgroup path).</summary>
    public IReadOnlyDictionary<string, string> Apps
    {
        get
        {
            lock (_gate)
            {
                return new Dictionary<string, string>(_apps, StringComparer.Ordinal);
            }
        }
    }

    public static string CgroupNameFor(string canonicalAppPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(canonicalAppPath);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonicalAppPath));
        return "a-" + Convert.ToHexStringLower(hash.AsSpan(0, 8));
    }

    /// <summary>Resolves (and creates when needed) the cgroup for a rule's app; see <see cref="IAppCgroupResolver"/>.</summary>
    public bool TryResolve(string appPath, out string cgroupPath, out string reason)
    {
        cgroupPath = string.Empty;
        reason = string.Empty;
        var canonical = ResolveEffectiveAppPath(appPath);
        if (canonical is null)
        {
            reason = $"appPath is not reachable on this system: {appPath}";
            return false;
        }

        var path = _slice + "/" + CgroupNameFor(canonical);
        try
        {
            if (!_fs.CgroupExists(path))
            {
                _fs.CreateCgroup(path);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            reason = $"cannot create cgroup {path}: {exception.Message}";
            return false;
        }

        lock (_gate)
        {
            _apps[canonical] = path;
        }

        cgroupPath = path;
        return true;
    }

    /// <summary>Forgets apps that no longer have rules, so their cgroups are pruned on the next pass.</summary>
    public void Retain(IEnumerable<string> appPaths)
    {
        ArgumentNullException.ThrowIfNull(appPaths);
        var keep = new HashSet<string>(StringComparer.Ordinal);
        foreach (var app in appPaths)
        {
            if (ResolveEffectiveAppPath(app) is { } canonical)
            {
                keep.Add(canonical);
            }
        }

        lock (_gate)
        {
            foreach (var app in _apps.Keys.Where(app => !keep.Contains(app)).ToList())
            {
                _apps.Remove(app);
            }
        }
    }

    /// <summary>
    /// Resolves <paramref name="appPath"/> to its canonical path, handling <c>/snap/bin/&lt;name&gt;</c>
    /// symlinks that point to the shared <c>/usr/bin/snap</c> launcher by keying on the snap's
    /// dedicated <c>/snap/&lt;package&gt;</c> directory prefix instead of colliding all snaps on
    /// <c>/usr/bin/snap</c>.
    /// </summary>
    private string? ResolveEffectiveAppPath(string appPath)
    {
        var trimmed = appPath?.Trim() ?? string.Empty;
        var canonical = _fs.ResolveAppPath(trimmed);
        if (canonical is null)
        {
            return null;
        }

        string? snapBinPrefix = null;
        string? snapBaseDir = null;
        if (trimmed.StartsWith("/snap/bin/", StringComparison.Ordinal))
        {
            snapBinPrefix = "/snap/bin/";
            snapBaseDir = "/snap/";
        }
        else if (trimmed.StartsWith("/var/lib/snapd/snap/bin/", StringComparison.Ordinal))
        {
            snapBinPrefix = "/var/lib/snapd/snap/bin/";
            snapBaseDir = "/var/lib/snapd/snap/";
        }

        if (snapBinPrefix is not null && snapBaseDir is not null && IsSnapLauncherPath(canonical))
        {
            var binaryName = trimmed[snapBinPrefix.Length..].Trim('/');
            if (binaryName.Length > 0 && !binaryName.Contains('/'))
            {
                var dot = binaryName.IndexOf('.');
                var snapName = dot > 0 ? binaryName[..dot] : binaryName;
                var snapRoot = snapBaseDir + snapName;
                return _fs.ResolveAppPath(snapRoot) ?? snapRoot;
            }
        }

        return canonical;
    }

    private static bool IsSnapLauncherPath(string resolvedPath) =>
        string.Equals(resolvedPath, "/usr/bin/snap", StringComparison.Ordinal) ||
        string.Equals(resolvedPath, "/bin/snap", StringComparison.Ordinal) ||
        resolvedPath.EndsWith("/usr/bin/snap", StringComparison.Ordinal);

    /// <summary>
    /// One pass: scans every pid, moves matching processes into their app cgroup and removes empty
    /// LockTier cgroups that belong to no keyed app. Safe to run every second (one readlink per pid).
    /// </summary>
    public AttributionReport Attribute()
    {
        Dictionary<string, string> apps;
        lock (_gate)
        {
            apps = new Dictionary<string, string>(_apps, StringComparer.Ordinal);
        }

        var placements = new List<CgroupPlacement>();
        HashSet<int>? livePids = null;
        if (apps.Count > 0)
        {
            var selfMountNs = ReadSelfMountNamespace();
            var selfNetNs = ReadSelfNetNamespace();
            var pids = _fs.ListPids();
            livePids = new HashSet<int>(pids);
            foreach (var pid in pids)
            {
                var exe = _fs.ReadProcessExe(pid);
                if (exe is null)
                {
                    continue;
                }

                var app = MatchApp(exe, apps.Keys);
                if (app is null)
                {
                    continue;
                }

                var target = apps[app];
                var source = _fs.ReadProcessCgroup(pid) ?? string.Empty;
                if (string.Equals(source, target, StringComparison.Ordinal))
                {
                    continue;
                }

                var kind = Classify(source);
                var isExplicitSnapRule = IsSnapAppPath(app);
                var inDifferentNetNs = IsInDifferentNetNamespace(pid, selfNetNs);
                var isGenuineSandboxSkip =
                    IsContainerCgroup(source) ||
                    (IsInDifferentMountNamespace(pid, selfMountNs) &&
                     (inDifferentNetNs ||
                      (!isExplicitSnapRule && IsGenuineSandboxCgroupForExe(source, exe))));
                if (isGenuineSandboxSkip)
                {
                    // Never pull genuine containerized/sandboxed processes (Docker/containerd/Podman/
                    // Flatpak/Snap/Distrobox/Kubernetes/LXC) out of their container hierarchy into host
                    // locktier.slice, while:
                    // 1. Closing `unshare -U -m -r` bypasses (including fake `snap.*` user scopes
                    //    wrapping host binaries like `/usr/bin/curl`).
                    // 2. Allowing explicit Snap app rules (`/snap/<pkg>`) to herd Snap processes that
                    //    share the host network namespace.
                    continue;
                }

                try
                {
                    _fs.MoveProcess(pid, target);
                    lock (_gate)
                    {
                        // Remember where it came from so the pid can be returned when its rules go away.
                        if (kind != SourceCgroupKind.LockTierOwned)
                        {
                            _origins[pid] = source;
                        }
                    }

                    placements.Add(new CgroupPlacement(pid, exe, app, source, kind, target, true, null));
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                    placements.Add(new CgroupPlacement(pid, exe, app, source, kind, target, false, exception.Message));
                }
            }
        }

        // Bound _origins memory over multi-day soaks by pruning PIDs that have exited.
        PruneExitedOrigins(livePids);

        var removed = new List<string>();
        // Re-read current _apps under _gate so cgroups created concurrently by TryResolve/Retain
        // during process attribution are never pruned against a stale snapshot.
        HashSet<string> live;
        lock (_gate)
        {
            live = new HashSet<string>(_apps.Values, StringComparer.Ordinal);
        }

        foreach (var child in _fs.ListChildCgroups(_slice))
        {
            if (!live.Contains(child))
            {
                // The app has no rules any more: give its processes back, then drop the cgroup.
                ReleaseProcesses(child);
                if (_fs.ReadProcs(child).Count == 0 && _fs.TryRemoveCgroup(child))
                {
                    removed.Add(child);
                }
            }
        }

        return new AttributionReport(placements, removed);
    }

    /// <summary>
    /// Moves every process of an LockTier cgroup back to where it came from: the recorded origin when
    /// the daemon moved it (and the cgroup still exists), else its parent's cgroup (children were
    /// forked inside the LockTier cgroup, or the daemon restarted), else the cgroup root.
    /// </summary>
    public IReadOnlyList<CgroupPlacement> ReleaseProcesses(string cgroupPath)
    {
        ArgumentNullException.ThrowIfNull(cgroupPath);
        var released = new List<CgroupPlacement>();
        foreach (var pid in _fs.ReadProcs(cgroupPath))
        {
            string? origin;
            lock (_gate)
            {
                _origins.Remove(pid, out origin);
            }

            if (origin is null || !_fs.CgroupExists(origin))
            {
                origin = null;
                var parent = _fs.ReadParentPid(pid);
                if (parent is { } ppid && _fs.ReadProcessCgroup(ppid) is { } parentCgroup &&
                    !parentCgroup.StartsWith(_slice + "/", StringComparison.Ordinal) && parentCgroup != _slice)
                {
                    origin = parentCgroup;
                }
            }

            origin ??= string.Empty;
            var exe = _fs.ReadProcessExe(pid) ?? string.Empty;
            try
            {
                _fs.MoveProcess(pid, origin);
                released.Add(new CgroupPlacement(pid, exe, string.Empty, cgroupPath, SourceCgroupKind.LockTierOwned, origin, true, null));
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                released.Add(new CgroupPlacement(pid, exe, string.Empty, cgroupPath, SourceCgroupKind.LockTierOwned, origin, false, exception.Message));
            }
        }

        return released;
    }

    /// <summary>Existing app cgroups under <c>locktier.slice</c> (only that slice is ever listed).</summary>
    public IReadOnlyList<string> ListSliceCgroups() =>
        _fs.CgroupExists(_slice) ? _fs.ListChildCgroups(_slice) : [];

    /// <summary>Returns every herded process and removes every LockTier cgroup (daemon shutdown / uninstall).</summary>
    public IReadOnlyList<string> RemoveAll()
    {
        lock (_gate)
        {
            _apps.Clear();
        }

        var removed = new List<string>();
        foreach (var child in _fs.ListChildCgroups(_slice))
        {
            ReleaseProcesses(child);
            if (_fs.ReadProcs(child).Count == 0 && _fs.TryRemoveCgroup(child))
            {
                removed.Add(child);
            }
        }

        lock (_gate)
        {
            _origins.Clear();
        }

        if (_fs.CgroupExists(_slice) && _fs.ListChildCgroups(_slice).Count == 0 && _fs.TryRemoveCgroup(_slice))
        {
            removed.Add(_slice);
        }

        return removed;
    }

    private void PruneExitedOrigins(HashSet<int>? livePids)
    {
        lock (_gate)
        {
            if (_origins.Count == 0)
            {
                return;
            }
        }

        livePids ??= new HashSet<int>(_fs.ListPids());
        lock (_gate)
        {
            if (_origins.Count == 0)
            {
                return;
            }

            List<int>? exited = null;
            foreach (var pid in _origins.Keys)
            {
                if (!livePids.Contains(pid))
                {
                    exited ??= [];
                    exited.Add(pid);
                }
            }

            if (exited is not null)
            {
                foreach (var pid in exited)
                {
                    _origins.Remove(pid);
                }
            }
        }
    }

    /// <summary>Case-sensitive match: exact path, or inside the app path when it is a directory prefix.</summary>
    public static string? MatchApp(string exePath, IEnumerable<string> canonicalAppPaths)
    {
        ArgumentNullException.ThrowIfNull(exePath);
        ArgumentNullException.ThrowIfNull(canonicalAppPaths);
        string? best = null;
        foreach (var app in canonicalAppPaths)
        {
            if (string.Equals(exePath, app, StringComparison.Ordinal))
            {
                return app;
            }

            if (exePath.StartsWith(app.TrimEnd('/') + "/", StringComparison.Ordinal) && (best is null || app.Length > best.Length))
            {
                best = app;
            }
        }

        return best;
    }

    private string? ReadSelfMountNamespace()
    {
        if (_readSelfMountNamespace is not null)
        {
            return _readSelfMountNamespace();
        }

        if (!OperatingSystem.IsLinux() || _fs is not ProcCgroupFs)
        {
            return null;
        }

        return TryReadLinkTarget("/proc/self/ns/mnt");
    }

    private bool IsInDifferentMountNamespace(int pid, string? selfMountNs)
    {
        if (string.IsNullOrEmpty(selfMountNs))
        {
            return false;
        }

        var pidMountNs = _readMountNamespace is not null
            ? _readMountNamespace(pid)
            : (OperatingSystem.IsLinux() && _fs is ProcCgroupFs
                ? TryReadLinkTarget(string.Create(CultureInfo.InvariantCulture, $"/proc/{pid}/ns/mnt"))
                : null);

        return !string.IsNullOrEmpty(pidMountNs) &&
               !string.Equals(pidMountNs, selfMountNs, StringComparison.Ordinal);
    }

    private string? ReadSelfNetNamespace()
    {
        if (_readSelfNetNamespace is not null)
        {
            return _readSelfNetNamespace();
        }

        if (!OperatingSystem.IsLinux() || _fs is not ProcCgroupFs)
        {
            return null;
        }

        return TryReadLinkTarget("/proc/self/ns/net");
    }

    private bool IsInDifferentNetNamespace(int pid, string? selfNetNs)
    {
        if (string.IsNullOrEmpty(selfNetNs))
        {
            return false;
        }

        var pidNetNs = _readNetNamespace is not null
            ? _readNetNamespace(pid)
            : (OperatingSystem.IsLinux() && _fs is ProcCgroupFs
                ? TryReadLinkTarget(string.Create(CultureInfo.InvariantCulture, $"/proc/{pid}/ns/net"))
                : null);

        return !string.IsNullOrEmpty(pidNetNs) &&
               !string.Equals(pidNetNs, selfNetNs, StringComparison.Ordinal);
    }

    /// <summary>
    /// True when <paramref name="cgroupPath"/> contains a container or sandbox cgroup segment
    /// (<c>app-flatpak-*</c>, <c>snap.*</c>, <c>libpod-*</c>, <c>docker-*</c>, <c>lxc.*</c>),
    /// including under <c>user.slice/</c> for rootless sandboxes. Only honored alongside a
    /// different mount namespace so host processes cannot spoof it without isolation.
    /// </summary>
    private static bool IsSnapAppPath(string path) =>
        path.StartsWith("/snap/", StringComparison.Ordinal) ||
        path.StartsWith("/var/lib/snapd/snap/", StringComparison.Ordinal);

    private static bool IsFlatpakAppPath(string path) =>
        path.StartsWith("/app/", StringComparison.Ordinal) ||
        path.StartsWith("/var/lib/flatpak/", StringComparison.Ordinal) ||
        path.StartsWith("/usr/lib/flatpak/", StringComparison.Ordinal);

    private static bool IsUserSliceCgroup(string normalizedCgroupPath) =>
        normalizedCgroupPath.StartsWith("user.slice/", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(normalizedCgroupPath, "user.slice", StringComparison.OrdinalIgnoreCase);

    private static bool IsGenuineSandboxCgroupForExe(string? cgroupPath, string exePath)
    {
        if (string.IsNullOrWhiteSpace(cgroupPath))
        {
            return false;
        }

        var normalized = cgroupPath.Trim().TrimStart('/');
        if (normalized.Length == 0)
        {
            return false;
        }

        var inUserSlice = IsUserSliceCgroup(normalized);
        var hasSnap = false;
        var hasFlatpak = false;
        var hasContainerRuntime = false;
        foreach (var segment in normalized.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment.StartsWith("snap.", StringComparison.OrdinalIgnoreCase))
            {
                hasSnap = true;
            }
            else if (segment.StartsWith("app-flatpak-", StringComparison.OrdinalIgnoreCase))
            {
                hasFlatpak = true;
            }
            else if (segment.StartsWith("libpod-", StringComparison.OrdinalIgnoreCase) ||
                     segment.StartsWith("docker-", StringComparison.OrdinalIgnoreCase) ||
                     segment.StartsWith("lxc.", StringComparison.OrdinalIgnoreCase) ||
                     segment.StartsWith("cri-containerd-", StringComparison.OrdinalIgnoreCase) ||
                     segment.StartsWith("crio-", StringComparison.OrdinalIgnoreCase))
            {
                hasContainerRuntime = true;
            }
        }

        // Container runtime prefixes (docker-*, libpod-*, lxc.*, cri-containerd-*, crio-*)
        // sharing the host network namespace are only trusted in root-managed hierarchies,
        // never in unprivileged user.slice/ transient scopes that any user can spoof via
        // `systemd-run --user --scope --unit=libpod-bypass unshare -U -m -r /usr/bin/curl`.
        // Rootless containers with their own network namespace are already exempted via
        // `inDifferentNetNs` in Attribute().
        if (hasContainerRuntime && !inUserSlice)
        {
            return true;
        }

        // An `app-flatpak-*` scope sharing the host network namespace is only a genuine Flatpak
        // sandbox when the executable itself resides under a Flatpak path (`/app/`,
        // `/var/lib/flatpak/`, or `/usr/lib/flatpak/`).
        if (hasFlatpak && IsFlatpakAppPath(exePath))
        {
            return true;
        }

        // A `snap.*` user-slice scope with a private mount namespace is only a genuine Snap
        // sandbox when the executable itself resides under `/snap/` or `/var/lib/snapd/snap/`.
        // Otherwise an unprivileged user could run `systemd-run --user --scope --unit=snap.bypass unshare -U -m -r /usr/bin/curl`.
        return hasSnap && IsSnapAppPath(exePath);
    }

    public static bool HasContainerOrSandboxCgroupMarker(string? cgroupPath)
    {
        if (string.IsNullOrWhiteSpace(cgroupPath))
        {
            return false;
        }

        foreach (var segment in cgroupPath.Trim().TrimStart('/').Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment.StartsWith("app-flatpak-", StringComparison.OrdinalIgnoreCase) ||
                segment.StartsWith("snap.", StringComparison.OrdinalIgnoreCase) ||
                segment.StartsWith("libpod-", StringComparison.OrdinalIgnoreCase) ||
                segment.StartsWith("docker-", StringComparison.OrdinalIgnoreCase) ||
                segment.StartsWith("lxc.", StringComparison.OrdinalIgnoreCase) ||
                segment.StartsWith("cri-containerd-", StringComparison.OrdinalIgnoreCase) ||
                segment.StartsWith("crio-", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string? TryReadLinkTarget(string path)
    {
        try
        {
            return new FileInfo(path).LinkTarget;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public static bool IsContainerCgroup(string? cgroupPath)
    {
        if (string.IsNullOrWhiteSpace(cgroupPath))
        {
            return false;
        }

        var normalized = cgroupPath.Trim().TrimStart('/');
        if (normalized.Length == 0)
        {
            return false;
        }

        // Unprivileged processes under user.slice/ must never bypass cgroup herding simply by naming
        // a transient scope or sub-cgroup "*docker*", "*podman*", "libpod-*", "app-flatpak-*", or
        // "snap.*". Genuine rootless containers/sandboxes under user.slice/ run in a different mount
        // namespace and are handled separately by IsInDifferentMountNamespace().
        if (normalized.StartsWith("user.slice/", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(normalized, "user.slice", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (var segment in normalized.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment.StartsWith("libpod-", StringComparison.OrdinalIgnoreCase) ||
                segment.StartsWith("app-flatpak-", StringComparison.OrdinalIgnoreCase) ||
                segment.StartsWith("snap.", StringComparison.OrdinalIgnoreCase) ||
                segment.StartsWith("cri-containerd-", StringComparison.OrdinalIgnoreCase) ||
                segment.StartsWith("crio-", StringComparison.OrdinalIgnoreCase) ||
                segment.StartsWith("lxc.payload.", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return normalized.StartsWith("system.slice/docker-", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("system.slice/libpod-", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("machine.slice/", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("libpod-", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(normalized, "kubepods", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("kubepods/", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("kubepods.", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("/kubepods/", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("/kubepods.", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(normalized, "system.slice/docker.service", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("system.slice/docker.service/", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(normalized, "docker.service", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("docker.service/", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(normalized, "system.slice/containerd.service", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("system.slice/containerd.service/", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(normalized, "containerd.service", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("containerd.service/", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("docker/", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("/docker/", StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith("lxc/", StringComparison.OrdinalIgnoreCase) ||
               normalized.Contains("/lxc/", StringComparison.OrdinalIgnoreCase);
    }

    public SourceCgroupKind Classify(string cgroupPath)
    {
        ArgumentNullException.ThrowIfNull(cgroupPath);
        if (cgroupPath.StartsWith(_slice + "/", StringComparison.Ordinal))
        {
            return SourceCgroupKind.LockTierOwned;
        }

        var leaf = cgroupPath[(cgroupPath.LastIndexOf('/') + 1)..];
        var inUser = cgroupPath.StartsWith("user.slice/", StringComparison.Ordinal);
        if (inUser &&
            ((leaf.EndsWith(".scope", StringComparison.Ordinal) &&
              (leaf.StartsWith("app-", StringComparison.Ordinal) ||
               leaf.StartsWith("vte-spawn-", StringComparison.Ordinal) ||
               leaf.StartsWith("run-", StringComparison.Ordinal) ||
               leaf.StartsWith("snap.", StringComparison.Ordinal))) ||
             cgroupPath.Contains("/app.slice/", StringComparison.Ordinal)))
        {
            return SourceCgroupKind.AppScope;
        }

        if (inUser)
        {
            return SourceCgroupKind.UserSessionLeaf;
        }

        if (cgroupPath.Length == 0 || cgroupPath == "init.scope" || cgroupPath.StartsWith("system.slice", StringComparison.Ordinal))
        {
            return SourceCgroupKind.SystemService;
        }

        return SourceCgroupKind.Other;
    }

    /// <summary>Human-readable summary line for logs/notes.</summary>
    public static string Describe(CgroupPlacement placement)
    {
        ArgumentNullException.ThrowIfNull(placement);
        return placement.Moved
            ? string.Create(CultureInfo.InvariantCulture, $"pid {placement.Pid} ({placement.ExePath}) moved from {placement.SourceKind} cgroup {placement.SourceCgroup} into {placement.TargetCgroup}")
            : string.Create(CultureInfo.InvariantCulture, $"pid {placement.Pid} ({placement.ExePath}) could not be moved from {placement.SourceCgroup} into {placement.TargetCgroup}: {placement.Error}");
    }
}
