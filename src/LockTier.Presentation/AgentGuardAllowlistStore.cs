// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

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

    public AgentGuardAllowlistStore(string? explicitFilePath = null)
    {
        _filePath = string.IsNullOrWhiteSpace(explicitFilePath)
            ? DefaultPath()
            : explicitFilePath.Trim();
    }

    public string FilePath => _filePath;

    public static string DefaultPath()
    {
        if (OperatingSystem.IsWindows())
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                return Path.Combine(localAppData, "LockTier", FileName);
            }
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(home))
        {
            home = Environment.GetEnvironmentVariable("HOME") ?? ".";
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
            if (StorageSafety.IsReparsePointInPath(_filePath) || !File.Exists(_filePath))
            {
                return Empty();
            }

            var raw = File.ReadAllText(_filePath, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(raw) || raw.Length > 512 * 1024)
            {
                return Empty();
            }

            var snap = JsonSerializer.Deserialize<AgentGuardAllowlistSnapshot>(raw, JsonOptions);
            if (snap is null)
            {
                return Empty();
            }

            return new AgentGuardAllowlistSnapshot(
                Schema: string.IsNullOrWhiteSpace(snap.Schema) ? SchemaVersion : snap.Schema,
                AllowedCommandPatterns: snap.AllowedCommandPatterns ?? Array.Empty<AllowedCommandPattern>(),
                AllowedPaths: snap.AllowedPaths ?? Array.Empty<AllowedPathEntry>(),
                ResolvedEventKeys: snap.ResolvedEventKeys ?? Array.Empty<string>());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return Empty();
        }
    }

    public bool Save(AgentGuardAllowlistSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        try
        {
            var dir = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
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

            var tmpPath = _filePath + ".tmp." + Guid.NewGuid().ToString("N");
            File.WriteAllText(tmpPath, JsonSerializer.Serialize(clean, JsonOptions), Encoding.UTF8);
            File.Move(tmpPath, _filePath, overwrite: true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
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

        var snap = Load();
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

    public bool TryAddAllowedPath(string ruleId, string path, string agent)
    {
        var trimmed = (path ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(trimmed) || IsHardInvariantRule(ruleId, trimmed))
        {
            return false;
        }

        var snap = Load();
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

    public bool RemoveCommandPattern(string id)
    {
        var snap = Load();
        var next = snap.AllowedCommandPatterns
            .Where(p => !string.Equals(p.Id, id, StringComparison.OrdinalIgnoreCase))
            .ToList();
        return Save(snap with { AllowedCommandPatterns = next });
    }

    public bool RemoveAllowedPath(string id)
    {
        var snap = Load();
        var next = snap.AllowedPaths
            .Where(p => !string.Equals(p.Id, id, StringComparison.OrdinalIgnoreCase))
            .ToList();
        return Save(snap with { AllowedPaths = next });
    }

    public bool MarkEventResolved(string eventKey)
    {
        if (string.IsNullOrWhiteSpace(eventKey))
        {
            return false;
        }

        var snap = Load();
        var keys = snap.ResolvedEventKeys.ToList();
        if (!keys.Contains(eventKey.Trim(), StringComparer.OrdinalIgnoreCase))
        {
            keys.Add(eventKey.Trim());
        }

        return Save(snap with { ResolvedEventKeys = keys });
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
