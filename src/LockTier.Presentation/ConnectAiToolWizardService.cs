// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using LockTier.Contracts;

namespace LockTier.Presentation;

public sealed record DetectedAiTool(
    string Id,
    string DisplayName,
    string ConfigPath,
    bool Detected,
    bool IsRunning = false);

public sealed record EnvSecretMigrationItem(
    string KeyName,
    string VaultAlias,
    string Placeholder,
    string MaskedCurrentValue,
    string? InferredAllowedHost);

public sealed record ConnectAiToolPlan(
    string EnvFilePath,
    IReadOnlyList<DetectedAiTool> DetectedTools,
    IReadOnlyList<EnvSecretMigrationItem> SecretsToMigrate,
    string DiffPreview);

public sealed record ConnectAiToolApplyResult(
    bool Success,
    int MigratedCount,
    string? BackupFilePath,
    string Message);

/// <summary>
/// 1-Click "Connect AI Tool" Wizard backend: auto-detects installed AI coding tools, scans
/// workspace <c>.env</c> files for raw API keys, previews exact diffs, migrates secrets into
/// <see cref="AgentSecretVault"/> (<c>lt_vault_*</c>, with optional TTL), and writes a verified
/// rollback backup so the operator can revert in one click.
/// </summary>
public sealed class ConnectAiToolWizardService
{
    private const long MaxEnvFileBytes = 512 * 1024;
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);
    private static readonly Regex EnvLineRegex = new(
        @"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{2,63})\s*=\s*(.+?)\s*$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly (string KeySuffixOrExact, string? DefaultHost)[] KnownSecretKeyRules =
    [
        ("OPENAI_API_KEY", "api.openai.com"),
        ("ANTHROPIC_API_KEY", "api.anthropic.com"),
        ("GEMINI_API_KEY", "generativelanguage.googleapis.com"),
        ("GOOGLE_API_KEY", "generativelanguage.googleapis.com"),
        ("OPENROUTER_API_KEY", "openrouter.ai"),
        ("DEEPSEEK_API_KEY", "api.deepseek.com"),
        ("XAI_API_KEY", "api.x.ai"),
        ("GROQ_API_KEY", "api.groq.com"),
        ("MISTRAL_API_KEY", "api.mistral.ai"),
        ("GITHUB_TOKEN", "api.github.com"),
        ("GH_TOKEN", "api.github.com"),
        ("STRIPE_SECRET_KEY", "api.stripe.com"),
        ("STRIPE_API_KEY", "api.stripe.com"),
    ];

    private readonly AgentSecretVault _vault;
    private readonly string _userProfile;
    private readonly bool _isDefaultProfile;

    public ConnectAiToolWizardService(AgentSecretVault? vault = null, string? userProfile = null)
    {
        _vault = vault ?? new AgentSecretVault();
        _isDefaultProfile = string.IsNullOrWhiteSpace(userProfile);
        _userProfile = _isDefaultProfile
            ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
            : userProfile!;
    }

    public IReadOnlyList<DetectedAiTool> DetectInstalledTools()
    {
        var localAppData = _isDefaultProfile
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : Path.Combine(_userProfile, "AppData", "Local");
        var roamingAppData = _isDefaultProfile
            ? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
            : Path.Combine(_userProfile, "AppData", "Roaming");

        var candidates = new (string Id, string Name, string[] Paths, string? ProcessKey)[]
        {
            ("antigravity", "Antigravity", [
                Path.Combine(_userProfile, ".gemini", "antigravity"),
                Path.Combine(localAppData, "Programs", "antigravity"),
                Path.Combine(roamingAppData, "Antigravity"),
            ], "antigravity"),
            ("opencode", "OpenCode", [
                Path.Combine(_userProfile, ".config", "opencode"),
                Path.Combine(localAppData, "opencode"),
                Path.Combine(roamingAppData, "opencode"),
            ], "opencode"),
            ("openchamber", "OpenChamber", [
                Path.Combine(_userProfile, ".config", "openchamber"),
                Path.Combine(localAppData, "Programs", "@openchamberelectron"),
                Path.Combine(roamingAppData, "openchamber"),
            ], "openchamber"),
            ("claude-code", "Claude Code", [
                Path.Combine(_userProfile, ".claude"),
                Path.Combine(roamingAppData, "Claude"),
            ], "claude"),
            ("cursor", "Cursor", [
                Path.Combine(_userProfile, ".cursor"),
                Path.Combine(roamingAppData, "Cursor"),
            ], "cursor"),
            ("codex", "OpenAI Codex", [
                Path.Combine(_userProfile, ".codex"),
                Path.Combine(localAppData, "Programs", "Codex"),
            ], "codex"),
            ("vscode", "VS Code / Copilot", [
                Path.Combine(_userProfile, ".vscode"),
                Path.Combine(roamingAppData, "Code"),
            ], "code"),
            ("windsurf", "Windsurf", [
                Path.Combine(_userProfile, ".codeium", "windsurf"),
                Path.Combine(roamingAppData, "Windsurf"),
            ], "windsurf"),
            ("gemini-cli", "Gemini CLI / App", [
                Path.Combine(_userProfile, ".gemini", "settings.json"),
                Path.Combine(localAppData, "Google", "Gemini"),
            ], "gemini"),
            ("openclaw", "OpenClaw", [
                Path.Combine(_userProfile, ".openclaw"),
            ], "openclaw"),
            ("hermes", "Hermes", [
                Path.Combine(_userProfile, ".hermes"),
                Path.Combine(localAppData, "hermes"),
            ], "hermes"),
            ("cline", "Cline / Roo Code", [
                Path.Combine(_userProfile, ".cline"),
                Path.Combine(roamingAppData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev"),
            ], null),
            ("kiro", "Kiro", [
                Path.Combine(_userProfile, ".kiro"),
                Path.Combine(roamingAppData, "Kiro"),
            ], "kiro"),
            ("t3code", "T3 Code", [
                Path.Combine(_userProfile, ".t3"),
                Path.Combine(roamingAppData, "t3code"),
            ], "t3code"),
            ("deepseek", "DeepSeek", [
                Path.Combine(_userProfile, ".deepseek"),
            ], "deepseek"),
        };

        var results = new List<DetectedAiTool>(candidates.Length);
        foreach (var (id, name, paths, processKey) in candidates)
        {
            var foundPath = paths.FirstOrDefault(p => Directory.Exists(p) || File.Exists(p));
            var isRunning = _isDefaultProfile &&
                            !string.IsNullOrEmpty(processKey) &&
                            AgentProcessProbe.IsRunning(processKey);
            results.Add(new DetectedAiTool(id, name, foundPath ?? paths[0], foundPath is not null || isRunning, isRunning));
        }

        return results;
    }

    public ConnectAiToolPlan BuildPlan(string envFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(envFilePath);
        var fullEnv = Path.GetFullPath(envFilePath);
        var tools = DetectInstalledTools();
        var items = new List<EnvSecretMigrationItem>();
        var diff = new StringBuilder();

        if (!File.Exists(fullEnv) || PathSafety.IsReparsePointInPath(fullEnv))
        {
            return new ConnectAiToolPlan(fullEnv, tools, items, "# .env file not found or rejected (symlink/reparse point).");
        }

        var info = new FileInfo(fullEnv);
        if (info.Length <= 0 || info.Length > MaxEnvFileBytes)
        {
            return new ConnectAiToolPlan(fullEnv, tools, items, "# .env file is empty or exceeds 512 KiB safety limit.");
        }

        var lines = File.ReadAllLines(fullEnv, Encoding.UTF8);
        foreach (var rawLine in lines)
        {
            if (TryParseMigratableSecret(rawLine, out var key, out var rawValue, out var host))
            {
                var alias = key.ToLowerInvariant();
                var placeholder = AgentSecretVault.PlaceholderPrefix + alias;
                var masked = MaskValue(rawValue);
                items.Add(new EnvSecretMigrationItem(key, alias, placeholder, masked, host));
                diff.AppendLine(CultureInfo.InvariantCulture, $"- {key}={masked}");
                diff.AppendLine(CultureInfo.InvariantCulture, $"+ {key}={placeholder}  # Vault host={host ?? "any"}");
            }
        }

        var preview = items.Count == 0
            ? "# No raw API keys needing migration were found in this .env file."
            : diff.ToString().TrimEnd();

        return new ConnectAiToolPlan(fullEnv, tools, items, preview);
    }

    public ConnectAiToolApplyResult ApplyMigration(string envFilePath, TimeSpan? secretTtl = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(envFilePath);
        var fullEnv = Path.GetFullPath(envFilePath);
        if (!File.Exists(fullEnv) || PathSafety.IsReparsePointInPath(fullEnv))
        {
            return new ConnectAiToolApplyResult(false, 0, null, "Refused: .env file is missing or traverses a symlink/reparse point.");
        }

        var info = new FileInfo(fullEnv);
        if (info.Length <= 0 || info.Length > MaxEnvFileBytes)
        {
            return new ConnectAiToolApplyResult(false, 0, null, "Refused: .env file is empty or exceeds 512 KiB safety limit.");
        }

        var originalContent = File.ReadAllText(fullEnv, Encoding.UTF8);
        var originalLines = originalContent.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var updatedLines = new List<string>(originalLines.Length);
        var migrated = 0;

        foreach (var rawLine in originalLines)
        {
            if (TryParseMigratableSecret(rawLine, out var key, out var rawValue, out var host))
            {
                var alias = key.ToLowerInvariant();
                _vault.SetSecret(alias, rawValue, allowedHost: host, allowBodyRehydration: false, ttl: secretTtl);
                var placeholder = AgentSecretVault.PlaceholderPrefix + alias;
                var prefix = rawLine.TrimStart().StartsWith("export ", StringComparison.Ordinal) ? "export " : string.Empty;
                updatedLines.Add($"{prefix}{key}={placeholder}");
                migrated++;
            }
            else
            {
                updatedLines.Add(rawLine);
            }
        }

        if (migrated == 0)
        {
            return new ConnectAiToolApplyResult(true, 0, null, "No raw API keys needed migration.");
        }

        var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddTHHmmssfffZ", CultureInfo.InvariantCulture);
        var backupPath = $"{fullEnv}.locktier-backup-{stamp}";
        WriteOwnerOnlyAtomic(backupPath, originalContent);
        WriteOwnerOnlyAtomic(fullEnv, string.Join(Environment.NewLine, updatedLines));

        var ttlText = secretTtl is { TotalMinutes: > 0 }
            ? $" (TTL: {secretTtl.Value.TotalHours:0.#}h)"
            : string.Empty;
        return new ConnectAiToolApplyResult(
            true,
            migrated,
            backupPath,
            $"Migrated {migrated} secret(s) into LockTier Vault{ttlText}. Rollback backup saved to {Path.GetFileName(backupPath)}.");
    }

    public ConnectAiToolApplyResult Rollback(string envFilePath, string backupFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(envFilePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(backupFilePath);
        var fullEnv = Path.GetFullPath(envFilePath);
        var fullBackup = Path.GetFullPath(backupFilePath);
        if (!File.Exists(fullBackup) || PathSafety.IsReparsePointInPath(fullBackup) || PathSafety.IsReparsePointInPath(fullEnv))
        {
            return new ConnectAiToolApplyResult(false, 0, null, "Rollback refused: backup file is missing or traverses a symlink/reparse point.");
        }

        var info = new FileInfo(fullBackup);
        if (info.Length <= 0 || info.Length > MaxEnvFileBytes)
        {
            return new ConnectAiToolApplyResult(false, 0, null, "Rollback refused: backup file exceeds 512 KiB safety limit.");
        }

        var restoredContent = File.ReadAllText(fullBackup, Encoding.UTF8);
        WriteOwnerOnlyAtomic(fullEnv, restoredContent);
        return new ConnectAiToolApplyResult(true, 0, fullBackup, $"Restored {Path.GetFileName(fullEnv)} from {Path.GetFileName(fullBackup)}.");
    }

    private static bool TryParseMigratableSecret(
        string rawLine,
        out string key,
        out string value,
        out string? allowedHost)
    {
        key = string.Empty;
        value = string.Empty;
        allowedHost = null;

        var trimmed = rawLine.Trim();
        if (trimmed.Length == 0 || trimmed.StartsWith('#'))
        {
            return false;
        }

        Match match;
        try
        {
            match = EnvLineRegex.Match(rawLine);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }

        if (!match.Success)
        {
            return false;
        }

        var k = match.Groups[1].Value;
        var v = match.Groups[2].Value.Trim().Trim('"', '\'');
        if (v.Length < 12 ||
            v.StartsWith(AgentSecretVault.PlaceholderPrefix, StringComparison.OrdinalIgnoreCase) ||
            v.StartsWith("${", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (var (ruleKey, host) in KnownSecretKeyRules)
        {
            if (string.Equals(k, ruleKey, StringComparison.OrdinalIgnoreCase))
            {
                key = k;
                value = v;
                allowedHost = host;
                return true;
            }
        }

        if ((k.EndsWith("_API_KEY", StringComparison.OrdinalIgnoreCase) ||
             k.EndsWith("_SECRET_KEY", StringComparison.OrdinalIgnoreCase) ||
             k.EndsWith("_ACCESS_TOKEN", StringComparison.OrdinalIgnoreCase)) &&
            v.Length >= 16)
        {
            key = k;
            value = v;
            allowedHost = null;
            return true;
        }

        return false;
    }

    private static string MaskValue(string value) =>
        value.Length <= 8 ? "****" : $"{value[..4]}…{value[^4..]}";

    private static void WriteOwnerOnlyAtomic(string path, string content)
    {
        if (LockTier.Contracts.PathSafety.IsReparsePointInPath(path))
        {
            throw new IOException($"Refusing to write through symlink or reparse point: {path}");
        }

        string? tmp = $"{path}.tmp-{Guid.NewGuid():N}";
        try
        {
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

            using (var stream = new FileStream(tmp, options))
            using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
            {
                writer.Write(content);
            }

            if (LockTier.Contracts.PathSafety.IsReparsePointInPath(path))
            {
                throw new IOException($"Refusing to replace symlink or reparse point: {path}");
            }

            File.Move(tmp, path, overwrite: true);
            tmp = null;
        }
        finally
        {
            if (tmp is not null)
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }
    }
}
