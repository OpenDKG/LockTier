// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Contracts;

namespace LockTier.Presentation;

public sealed record AllowedCommandPattern(
    string Id,
    string RuleId,
    string Pattern,
    string Agent,
    DateTimeOffset CreatedUtc,
    string Note = "");

public sealed record AllowedPathEntry(
    string Id,
    string RuleId,
    string Path,
    string Agent,
    DateTimeOffset CreatedUtc);

public sealed record AgentGuardAllowlistSnapshot(
    string Schema,
    IReadOnlyList<AllowedCommandPattern> AllowedCommandPatterns,
    IReadOnlyList<AllowedPathEntry> AllowedPaths,
    IReadOnlyList<string> ResolvedEventKeys);

/// <summary>
/// Local tamper-protected allowlist store for user-approved Agent Guard false positives
/// (scoped command patterns, workspace paths, and resolved event keys).
/// Hard self-defense, vault-exfiltration, and destructive OS/backup wipe invariants are
/// NEVER allowlistable here.
/// </summary>
public sealed class AgentGuardAllowlistStore
{
    public const string FileName = "agent-guard-allowlist.json";
    public const string SchemaVersion = "locktier.agent-guard-allowlist.v1";
    public const int MaxResolvedEventKeys = 500;
    public const int MaxPatterns = 200;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };

    private static readonly Regex WhitespaceRx = new(@"\s+", RegexOptions.Compiled);

    private static readonly string[] HardInvariantRuleTokens =
    [
        "tamper",
        "disableallhooks",
        "self_defense",
        "self-defense",
        "guard_tamper",
        "lt_vault_",
        "vault_exfil",
        "vault-proxy-bypass",
        "shadow_copy_delete",
        "destructive_wipe",
    ];

    private static readonly string[] HardInvariantCommandTokens =
    [
        "agent-guard-allowlist.json",
        "neural-guard-settings.json",
        "approved-mcp.json",
        "managed-policy.json",
        "tamper-sentinel.json",
        "guard-failure-policy.txt",
        "disableallhooks",
        "vssadmin delete shadows",
        "wbadmin delete",
        "rm -rf /",
        "rm -fr /",
        "locktier remove-hooks",
        "locktier neural disable",
        "lt_vault_",
    ];

    private static readonly string[] SensitiveCredentialPathMarkers =
    [
        ".ssh/id_",
        @".ssh\id_",
        ".aws/credentials",
        @".aws\credentials",
        "/etc/kubernetes/admin.conf",
        ".kube/config",
        @".kube\config",
        ".gnupg/",
        @".gnupg\",
    ];

    private readonly string _filePath;
    private readonly string? _legacyUnixPath;

    public AgentGuardAllowlistStore(string? explicitFilePath = null)
        : this(explicitFilePath, explicitLegacyPath: null)
    {
    }

    internal AgentGuardAllowlistStore(string? explicitFilePath, string? explicitLegacyPath)
    {
        var isDefault = string.IsNullOrWhiteSpace(explicitFilePath);
        _filePath = isDefault ? DefaultPath() : explicitFilePath!.Trim();
        _legacyUnixPath = !string.IsNullOrWhiteSpace(explicitLegacyPath)
            ? explicitLegacyPath.Trim()
            : (isDefault && !OperatingSystem.IsWindows() ? LegacyUnixConfigPath() : null);
    }

    public string FilePath => _filePath;

    public string? LastWarning { get; private set; }

    public static string DefaultPath() =>
        DefaultPathFor(
            LockTierPaths.CurrentPlatform,
            LockTierPaths.UserBaseDirectory,
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Environment.GetEnvironmentVariable("HOME"));

    internal static string DefaultPathFor(
        LockTierPlatform platform,
        string? localAppData,
        string? userProfile,
        string? homeEnv = null)
    {
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            return Path.Combine(localAppData, LockTierPaths.DirectoryName, FileName);
        }

        var home = !string.IsNullOrWhiteSpace(userProfile)
            ? userProfile
            : (!string.IsNullOrWhiteSpace(homeEnv) ? homeEnv : ".");

        return platform switch
        {
            LockTierPlatform.MacOS => Path.Combine(home, "Library", "Application Support", LockTierPaths.DirectoryName, FileName),
            LockTierPlatform.Linux => Path.Combine(home, ".local", "share", LockTierPaths.DirectoryName, FileName),
            _ => Path.Combine(home, LockTierPaths.DirectoryName, FileName),
        };
    }

    internal static string LegacyUnixConfigPath(string? userProfile = null, string? homeEnv = null)
    {
        var home = !string.IsNullOrWhiteSpace(userProfile)
            ? userProfile
            : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(home))
        {
            home = !string.IsNullOrWhiteSpace(homeEnv)
                ? homeEnv
                : (Environment.GetEnvironmentVariable("HOME") ?? ".");
        }

        return Path.Combine(home, ".config", "locktier", FileName);
    }

    public static string NormalizeCommandPattern(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return string.Empty;
        }

        var collapsed = WhitespaceRx.Replace(command.Trim(), " ");
        return collapsed.Length <= 512 ? collapsed : collapsed[..512];
    }

    public static bool IsHardInvariantRule(string? ruleId, string? commandOrDetail)
    {
        var r = (ruleId ?? string.Empty).Trim().ToLowerInvariant();
        if (r.Length > 0 && HardInvariantRuleTokens.Any(tok => r.Contains(tok, StringComparison.Ordinal)))
        {
            return true;
        }

        var c = NormalizeCommandPattern(commandOrDetail).ToLowerInvariant();
        if (c.Length > 0 && HardInvariantCommandTokens.Any(tok => c.Contains(tok, StringComparison.Ordinal)))
        {
            return true;
        }

        return false;
    }

    public static bool RequiresSensitiveCredentialConfirmation(string? pathOrCommand)
    {
        if (string.IsNullOrWhiteSpace(pathOrCommand))
        {
            return false;
        }

        var lower = pathOrCommand.Trim().ToLowerInvariant();
        return SensitiveCredentialPathMarkers.Any(m => lower.Contains(m, StringComparison.Ordinal));
    }

    public static string BuildEventKey(string? agent, string? ruleOrIdentifier, string? tool, string? commandOrDetail)
    {
        var a = (agent ?? string.Empty).Trim().ToLowerInvariant();
        var r = (ruleOrIdentifier ?? string.Empty).Trim().ToLowerInvariant();
        var t = (tool ?? string.Empty).Trim().ToLowerInvariant();
        var c = NormalizeCommandPattern(commandOrDetail).ToLowerInvariant();
        if (c.Length > 120)
        {
            c = c[..120];
        }

        return $"{a}|{r}|{t}|{c}";
    }

    public AgentGuardAllowlistSnapshot Load()
    {
        try
        {
            if (StorageSafety.IsReparsePointInPath(_filePath))
            {
                return Empty();
            }

            if (!File.Exists(_filePath))
            {
                return TryLoadAndMigrateLegacy();
            }

            return ReadSnapshotFromPath(_filePath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Empty();
        }
    }

    private AgentGuardAllowlistSnapshot TryLoadAndMigrateLegacy()
    {
        if (string.IsNullOrWhiteSpace(_legacyUnixPath) ||
            string.Equals(_legacyUnixPath, _filePath, StringComparison.OrdinalIgnoreCase))
        {
            return Empty();
        }

        if (StorageSafety.IsReparsePointInPath(_legacyUnixPath) || !File.Exists(_legacyUnixPath))
        {
            return Empty();
        }

        var snap = ReadSnapshotFromPath(_legacyUnixPath);
        if (snap.AllowedCommandPatterns.Count > 0 ||
            snap.AllowedPaths.Count > 0 ||
            snap.ResolvedEventKeys.Count > 0)
        {
            _ = Save(snap);
        }

        return snap;
    }

    private readonly object _mutationLock = new();

    private bool TryReadSnapshotFromPath(string path, out AgentGuardAllowlistSnapshot snapshot)
    {
        snapshot = Empty();
        try
        {
            if (!File.Exists(path))
            {
                return true;
            }

            if (StorageSafety.IsReparsePointInPath(path))
            {
                return false;
            }

            var raw = File.ReadAllText(path, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(raw))
            {
                return true;
            }

            if (raw.Length > 512 * 1024)
            {
                PreserveCorruptFile(path, "file exceeded 512 KB limit");
                return true;
            }

            var snap = JsonSerializer.Deserialize<AgentGuardAllowlistSnapshot>(raw, JsonOptions);
            if (snap is null)
            {
                PreserveCorruptFile(path, "deserialized to null");
                return true;
            }

            snapshot = new AgentGuardAllowlistSnapshot(
                Schema: string.IsNullOrWhiteSpace(snap.Schema) ? SchemaVersion : snap.Schema,
                AllowedCommandPatterns: snap.AllowedCommandPatterns ?? Array.Empty<AllowedCommandPattern>(),
                AllowedPaths: snap.AllowedPaths ?? Array.Empty<AllowedPathEntry>(),
                ResolvedEventKeys: snap.ResolvedEventKeys ?? Array.Empty<string>());
            return true;
        }
        catch (JsonException ex)
        {
            PreserveCorruptFile(path, ex.Message);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private AgentGuardAllowlistSnapshot ReadSnapshotFromPath(string path) =>
        TryReadSnapshotFromPath(path, out var snap) ? snap : Empty();

    private void PreserveCorruptFile(string path, string reason)
    {
        try
        {
            if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
            {
                return;
            }

            var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddTHHmmssZ", System.Globalization.CultureInfo.InvariantCulture);
            var backupPath = $"{path}.corrupt-{stamp}";
            if (!StorageSafety.IsReparsePointInPath(backupPath))
            {
                File.Move(path, backupPath, overwrite: true);
                LastWarning = $"Preserved corrupt allowlist '{Path.GetFileName(path)}' as '{Path.GetFileName(backupPath)}' ({reason}).";
                Trace.TraceWarning("[LockTier] " + LastWarning);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LastWarning = $"Could not preserve corrupt allowlist '{Path.GetFileName(path)}': {ex.Message}";
            Trace.TraceWarning("[LockTier] " + LastWarning);
        }
    }

    public bool Save(AgentGuardAllowlistSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        string? tmpPath = null;
        try
        {
            var dir = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return false;
                }

                Directory.CreateDirectory(dir);
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return false;
                }
            }

            if (StorageSafety.IsReparsePointInPath(_filePath))
            {
                return false;
            }

            var boundedKeys = snapshot.ResolvedEventKeys
                .Where(k => !string.IsNullOrWhiteSpace(k))
                .Select(k => k.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .TakeLast(MaxResolvedEventKeys)
                .ToList();

            var boundedCmds = snapshot.AllowedCommandPatterns
                .Where(p => !string.IsNullOrWhiteSpace(p.Pattern) && !IsHardInvariantRule(p.RuleId, p.Pattern))
                .TakeLast(MaxPatterns)
                .ToList();

            var boundedPaths = snapshot.AllowedPaths
                .Where(p => !string.IsNullOrWhiteSpace(p.Path) && !IsHardInvariantRule(p.RuleId, p.Path))
                .TakeLast(MaxPatterns)
                .ToList();

            var clean = new AgentGuardAllowlistSnapshot(
                SchemaVersion,
                boundedCmds,
                boundedPaths,
                boundedKeys);

            tmpPath = _filePath + ".tmp." + Guid.NewGuid().ToString("N");
            var bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)
                .GetBytes(JsonSerializer.Serialize(clean, JsonOptions));
            using (var stream = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(flushToDisk: true);
            }

            File.Move(tmpPath, _filePath, overwrite: true);
            tmpPath = null;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
        finally
        {
            if (tmpPath is not null)
            {
                try
                {
                    if (File.Exists(tmpPath))
                    {
                        File.Delete(tmpPath);
                    }
                }
                catch
                {
                }
            }
        }
    }

    public bool TryAddCommandPattern(string ruleId, string command, string agent, string note, out AllowedCommandPattern? added)
    {
        added = null;
        var norm = NormalizeCommandPattern(command);
        if (string.IsNullOrWhiteSpace(norm) || IsHardInvariantRule(ruleId, norm))
        {
            return false;
        }

        lock (_mutationLock)
        {
            if (!TryReadSnapshotFromPath(_filePath, out var snap))
            {
                return false;
            }

            var list = snap.AllowedCommandPatterns.ToList();
            var existing = list.FirstOrDefault(p =>
                string.Equals(p.Pattern, norm, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(p.RuleId, ruleId ?? string.Empty, StringComparison.OrdinalIgnoreCase));
            if (existing is not null)
            {
                added = existing;
                return true;
            }

            var entry = new AllowedCommandPattern(
                Id: "cmd_" + Guid.NewGuid().ToString("N")[..12],
                RuleId: (ruleId ?? string.Empty).Trim(),
                Pattern: norm,
                Agent: (agent ?? string.Empty).Trim(),
                CreatedUtc: DateTimeOffset.UtcNow,
                Note: (note ?? string.Empty).Trim());
            list.Add(entry);
            if (!Save(snap with { AllowedCommandPatterns = list }))
            {
                return false;
            }

            added = entry;
            return true;
        }
    }

    public bool TryAddAllowedPath(string ruleId, string path, string agent)
    {
        var trimmed = (path ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(trimmed) || IsHardInvariantRule(ruleId, trimmed))
        {
            return false;
        }

        lock (_mutationLock)
        {
            if (!TryReadSnapshotFromPath(_filePath, out var snap))
            {
                return false;
            }

            var list = snap.AllowedPaths.ToList();
            if (list.Any(p => string.Equals(p.Path, trimmed, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }

            list.Add(new AllowedPathEntry(
                Id: "path_" + Guid.NewGuid().ToString("N")[..12],
                RuleId: (ruleId ?? string.Empty).Trim(),
                Path: trimmed,
                Agent: (agent ?? string.Empty).Trim(),
                CreatedUtc: DateTimeOffset.UtcNow));
            return Save(snap with { AllowedPaths = list });
        }
    }

    public bool RemoveCommandPattern(string id)
    {
        lock (_mutationLock)
        {
            if (!TryReadSnapshotFromPath(_filePath, out var snap))
            {
                return false;
            }

            var next = snap.AllowedCommandPatterns
                .Where(p => !string.Equals(p.Id, id, StringComparison.OrdinalIgnoreCase))
                .ToList();
            return Save(snap with { AllowedCommandPatterns = next });
        }
    }

    public bool RemoveAllowedPath(string id)
    {
        lock (_mutationLock)
        {
            if (!TryReadSnapshotFromPath(_filePath, out var snap))
            {
                return false;
            }

            var next = snap.AllowedPaths
                .Where(p => !string.Equals(p.Id, id, StringComparison.OrdinalIgnoreCase))
                .ToList();
            return Save(snap with { AllowedPaths = next });
        }
    }

    public bool MarkEventResolved(string eventKey)
    {
        if (string.IsNullOrWhiteSpace(eventKey))
        {
            return false;
        }

        lock (_mutationLock)
        {
            if (!TryReadSnapshotFromPath(_filePath, out var snap))
            {
                return false;
            }

            var keys = snap.ResolvedEventKeys.ToList();
            if (!keys.Contains(eventKey.Trim(), StringComparer.OrdinalIgnoreCase))
            {
                keys.Add(eventKey.Trim());
            }

            return Save(snap with { ResolvedEventKeys = keys });
        }
    }

    public bool IsCommandAllowed(string? command, string? ruleId, string? agent = null)
    {
        if (NeuralGuardSettingsStore.IsMdmForceOnActive() || LiteModuleRuntime.IsProtectionLockedByManagedPolicy())
        {
            return false;
        }

        var norm = NormalizeCommandPattern(command);
        if (string.IsNullOrWhiteSpace(norm) || IsHardInvariantRule(ruleId, norm))
        {
            return false;
        }

        var snap = Load();
        foreach (var entry in snap.AllowedCommandPatterns)
        {
            if (!string.IsNullOrWhiteSpace(entry.Agent) &&
                !string.IsNullOrWhiteSpace(agent) &&
                !string.Equals(entry.Agent, agent.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (string.Equals(entry.Pattern, norm, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static AgentGuardAllowlistSnapshot Empty() =>
        new(SchemaVersion, Array.Empty<AllowedCommandPattern>(), Array.Empty<AllowedPathEntry>(), Array.Empty<string>());
}
