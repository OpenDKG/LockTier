// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public sealed record AiHarnessHygieneStatus(
    string HarnessId,
    string DisplayName,
    string ConfigPath,
    bool Detected,
    bool FlagsApplied,
    bool HasBackup,
    string? LatestBackupPath,
    string Summary);

public sealed record AiHarnessHygieneResult(
    bool Success,
    string HarnessId,
    string Message,
    string? BackupPath = null);

/// <summary>
/// Layers 02 &amp; 08: Reversible, explicit 1-click privacy hygiene for installed AI coding harnesses.
/// Never mutates user configuration files automatically in the background; only runs on explicit
/// user click (<see cref="Apply"/> / <see cref="Restore"/>), enforces reparse-point safety, creates
/// atomic timestamped backups, and preserves all hooks, MCP servers, providers, models, and keys.
/// </summary>
public sealed class AiHarnessPrivacyHygieneService
{
    private static readonly JsonSerializerOptions WriteJsonOptions = new()
    {
        WriteIndented = true,
    };

    private static readonly JsonDocumentOptions ReadJsonOptions = new()
    {
        AllowTrailingCommas = true,
        CommentHandling = JsonCommentHandling.Skip,
    };

    private readonly string _homeDir;
    private readonly string _appDataDir;
    private readonly string _localAppDataDir;
    private readonly string _backupRoot;

    public AiHarnessPrivacyHygieneService(
        string? homeDirectory = null,
        string? appDataDirectory = null,
        string? localAppDataDirectory = null)
    {
        _homeDir = string.IsNullOrWhiteSpace(homeDirectory)
            ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
            : Path.GetFullPath(homeDirectory);
        _appDataDir = string.IsNullOrWhiteSpace(appDataDirectory)
            ? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
            : Path.GetFullPath(appDataDirectory);
        _localAppDataDir = string.IsNullOrWhiteSpace(localAppDataDirectory)
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : Path.GetFullPath(localAppDataDirectory);
        _backupRoot = Path.Combine(_localAppDataDir, "LockTier", "privacy-hygiene-backups");
    }

    public string BackupRootDirectory => _backupRoot;

    public IReadOnlyList<AiHarnessHygieneStatus> InspectAll()
    {
        var specs = GetSpecs();
        var list = new List<AiHarnessHygieneStatus>(specs.Count);
        foreach (var spec in specs)
        {
            list.Add(InspectSpec(spec));
        }

        return list;
    }

    public AiHarnessHygieneStatus? Inspect(string harnessId)
    {
        var spec = FindSpec(harnessId);
        return spec is null ? null : InspectSpec(spec);
    }

    public AiHarnessHygieneResult Apply(string harnessId)
    {
        var spec = FindSpec(harnessId);
        if (spec is null)
        {
            return new AiHarnessHygieneResult(false, harnessId, $"Unknown harness '{harnessId}'.");
        }

        if (StorageSafety.IsReparsePointInPath(spec.ConfigPath) ||
            StorageSafety.IsReparsePointInPath(_backupRoot))
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"Refused to modify '{spec.DisplayName}' because a symlink or reparse point was detected in the config or backup path.");
        }

        var parentDir = Path.GetDirectoryName(spec.ConfigPath);
        if (string.IsNullOrWhiteSpace(parentDir))
        {
            return new AiHarnessHygieneResult(false, spec.Id, "Invalid config path.");
        }

        var existed = File.Exists(spec.ConfigPath);
        if (!existed && !Directory.Exists(parentDir))
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"{spec.DisplayName} is not detected on this machine (expected directory '{parentDir}').");
        }

        var originalContent = existed ? File.ReadAllText(spec.ConfigPath, Encoding.UTF8) : string.Empty;

        string updatedContent;
        try
        {
            updatedContent = spec.Format == ConfigFormat.Toml
                ? ApplyCodexTomlFlags(originalContent)
                : ApplyJsonFlags(spec.Id, originalContent);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"Could not safely parse {spec.DisplayName} config without risking data loss: {ex.Message}");
        }

        if (existed && string.Equals(originalContent, updatedContent, StringComparison.Ordinal))
        {
            return new AiHarnessHygieneResult(
                true,
                spec.Id,
                $"{spec.DisplayName} already has official privacy opt-out flags applied.",
                GetLatestBackupPath(spec.Id));
        }

        var backupPath = CreateAtomicBackup(spec, existed, originalContent);
        if (backupPath is null)
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"Aborted applying flags for {spec.DisplayName}: failed to create atomic backup.");
        }

        try
        {
            WriteAtomicText(spec.ConfigPath, updatedContent);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"Failed to write {spec.DisplayName} config: {ex.Message}",
                backupPath);
        }

        return new AiHarnessHygieneResult(
            true,
            spec.Id,
            $"Applied official privacy opt-out flags to {spec.DisplayName} (backup saved for 1-click restore).",
            backupPath);
    }

    public AiHarnessHygieneResult Restore(string harnessId)
    {
        var spec = FindSpec(harnessId);
        if (spec is null)
        {
            return new AiHarnessHygieneResult(false, harnessId, $"Unknown harness '{harnessId}'.");
        }

        if (StorageSafety.IsReparsePointInPath(spec.ConfigPath) ||
            StorageSafety.IsReparsePointInPath(_backupRoot))
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"Refused to restore '{spec.DisplayName}' because a symlink or reparse point was detected in the config or backup path.");
        }

        var latestBackup = GetLatestBackupPath(spec.Id);
        if (latestBackup is null || !File.Exists(latestBackup))
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"No privacy hygiene backup found for {spec.DisplayName}.");
        }

        try
        {
            var metaPath = latestBackup + ".meta.json";
            var existedBefore = true;
            if (File.Exists(metaPath))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(metaPath, Encoding.UTF8));
                if (doc.RootElement.TryGetProperty("existedBefore", out var existedProp) &&
                    existedProp.ValueKind == JsonValueKind.False)
                {
                    existedBefore = false;
                }
            }

            if (!existedBefore)
            {
                if (File.Exists(spec.ConfigPath))
                {
                    File.Delete(spec.ConfigPath);
                }
            }
            else
            {
                var backupContent = File.ReadAllText(latestBackup, Encoding.UTF8);
                WriteAtomicText(spec.ConfigPath, backupContent);
            }

            return new AiHarnessHygieneResult(
                true,
                spec.Id,
                $"Restored {spec.DisplayName} config from backup '{Path.GetFileName(latestBackup)}'.",
                latestBackup);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"Failed to restore {spec.DisplayName} config: {ex.Message}",
                latestBackup);
        }
    }

    private AiHarnessHygieneStatus InspectSpec(HarnessSpec spec)
    {
        var detected = File.Exists(spec.ConfigPath) ||
                       Directory.Exists(Path.GetDirectoryName(spec.ConfigPath) ?? string.Empty);
        var flagsApplied = false;
        if (File.Exists(spec.ConfigPath) && !StorageSafety.IsReparsePointInPath(spec.ConfigPath))
        {
            try
            {
                var content = File.ReadAllText(spec.ConfigPath, Encoding.UTF8);
                flagsApplied = spec.Format == ConfigFormat.Toml
                    ? AreCodexTomlFlagsApplied(content)
                    : AreJsonFlagsApplied(spec.Id, content);
            }
            catch
            {
                flagsApplied = false;
            }
        }

        var backup = GetLatestBackupPath(spec.Id);
        var summary = !detected
            ? "Not detected"
            : flagsApplied
                ? (backup is not null ? "Opt-out flags active (backup ready)" : "Opt-out flags active")
                : "Detected — official telemetry opt-out not yet applied";

        return new AiHarnessHygieneStatus(
            spec.Id,
            spec.DisplayName,
            spec.ConfigPath,
            detected,
            flagsApplied,
            backup is not null,
            backup,
            summary);
    }

    private string? CreateAtomicBackup(HarnessSpec spec, bool existedBefore, string originalContent)
    {
        try
        {
            var harnessBackupDir = Path.Combine(_backupRoot, spec.Id);
            Directory.CreateDirectory(harnessBackupDir);
            if (StorageSafety.IsReparsePointInPath(harnessBackupDir))
            {
                return null;
            }

            var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture);
            var backupPath = Path.Combine(harnessBackupDir, $"{stamp}.bak");
            WriteAtomicText(backupPath, originalContent);

            var sha = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(originalContent))).ToLowerInvariant();
            var metaJson = JsonSerializer.Serialize(new
            {
                harnessId = spec.Id,
                configPath = spec.ConfigPath,
                existedBefore,
                createdUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                sha256 = sha,
            }, WriteJsonOptions);
            WriteAtomicText(backupPath + ".meta.json", metaJson);
            return backupPath;
        }
        catch
        {
            return null;
        }
    }

    private string? GetLatestBackupPath(string harnessId)
    {
        var dir = Path.Combine(_backupRoot, harnessId);
        if (!Directory.Exists(dir) || StorageSafety.IsReparsePointInPath(dir))
        {
            return null;
        }

        return Directory.EnumerateFiles(dir, "*.bak", SearchOption.TopDirectoryOnly)
            .OrderByDescending(Path.GetFileName, StringComparer.Ordinal)
            .FirstOrDefault();
    }

    private static void WriteAtomicText(string path, string content)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tmp = path + $".locktier-tmp-{Guid.NewGuid():N}";
        try
        {
            File.WriteAllText(tmp, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tmp, path, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(tmp))
                {
                    File.Delete(tmp);
                }
            }
            catch
            {
            }
        }
    }

    private static string ApplyJsonFlags(string harnessId, string originalContent)
    {
        JsonObject root;
        if (string.IsNullOrWhiteSpace(originalContent))
        {
            root = new JsonObject();
        }
        else
        {
            var parsed = JsonNode.Parse(originalContent, null, ReadJsonOptions);
            root = parsed as JsonObject
                ?? throw new InvalidOperationException("Root JSON value must be an object.");
        }

        switch (harnessId)
        {
            case "claude":
            {
                var env = root["env"] as JsonObject ?? new JsonObject();
                env["DISABLE_TELEMETRY"] = "1";
                env["DISABLE_ERROR_REPORTING"] = "1";
                env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1";
                root["env"] = env;
                break;
            }
            case "gemini":
            {
                var telemetry = root["telemetry"] as JsonObject ?? new JsonObject();
                telemetry["enabled"] = false;
                telemetry["logPrompts"] = false;
                root["telemetry"] = telemetry;
                root["usageStatisticsEnabled"] = false;
                break;
            }
            case "opencode":
            {
                // Preserve provider, model, mcp, plugin, and models.dev fetch; set official opt-out only.
                root["share"] = "disabled";
                root["autoupdate"] = false;
                break;
            }
            case "cursor":
            {
                root["telemetry.telemetryLevel"] = "off";
                root["cursor.general.enableShadowWorkspace"] = false;
                break;
            }
            case "vscode":
            {
                root["telemetry.telemetryLevel"] = "off";
                root["telemetry.enableTelemetry"] = false;
                root["telemetry.enableCrashReporter"] = false;
                break;
            }
            case "windsurf":
            {
                root["telemetry.telemetryLevel"] = "off";
                root["codeium.enableTelemetry"] = false;
                break;
            }
        }

        return root.ToJsonString(WriteJsonOptions) + Environment.NewLine;
    }

    private static bool AreJsonFlagsApplied(string harnessId, string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return false;
        }

        var root = JsonNode.Parse(content, null, ReadJsonOptions) as JsonObject;
        if (root is null)
        {
            return false;
        }

        return harnessId switch
        {
            "claude" => root["env"] is JsonObject env &&
                        string.Equals(env["DISABLE_TELEMETRY"]?.ToString(), "1", StringComparison.Ordinal) &&
                        string.Equals(env["DISABLE_ERROR_REPORTING"]?.ToString(), "1", StringComparison.Ordinal) &&
                        string.Equals(env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"]?.ToString(), "1", StringComparison.Ordinal),
            "gemini" => root["telemetry"] is JsonObject tel &&
                        tel["enabled"]?.GetValue<bool>() == false &&
                        tel["logPrompts"]?.GetValue<bool>() == false &&
                        root["usageStatisticsEnabled"]?.GetValue<bool>() == false,
            "opencode" => string.Equals(root["share"]?.ToString(), "disabled", StringComparison.OrdinalIgnoreCase) &&
                          root["autoupdate"]?.GetValue<bool>() == false,
            "cursor" => string.Equals(root["telemetry.telemetryLevel"]?.ToString(), "off", StringComparison.OrdinalIgnoreCase),
            "vscode" => string.Equals(root["telemetry.telemetryLevel"]?.ToString(), "off", StringComparison.OrdinalIgnoreCase) &&
                        root["telemetry.enableTelemetry"]?.GetValue<bool>() == false,
            "windsurf" => string.Equals(root["telemetry.telemetryLevel"]?.ToString(), "off", StringComparison.OrdinalIgnoreCase) &&
                          root["codeium.enableTelemetry"]?.GetValue<bool>() == false,
            _ => false,
        };
    }

    private static readonly Regex AnalyticsSectionRegex = new(
        @"(?ms)^\[analytics\]\s*\r?\n(.*?)(?=^\[|\z)",
        RegexOptions.Compiled);

    private static readonly Regex EnabledKeyRegex = new(
        @"(?m)^(\s*enabled\s*=\s*)([^\r\n#]+)",
        RegexOptions.Compiled);

    private static string ApplyCodexTomlFlags(string originalContent)
    {
        if (string.IsNullOrWhiteSpace(originalContent))
        {
            return "[analytics]\nenabled = false\n";
        }

        var match = AnalyticsSectionRegex.Match(originalContent);
        if (!match.Success)
        {
            var trimmedEnd = originalContent.TrimEnd('\r', '\n');
            return $"{trimmedEnd}\n\n[analytics]\nenabled = false\n";
        }

        var sectionBody = match.Groups[1].Value;
        string newBody;
        if (EnabledKeyRegex.IsMatch(sectionBody))
        {
            newBody = EnabledKeyRegex.Replace(sectionBody, "${1}false", 1);
        }
        else
        {
            newBody = "enabled = false\n" + sectionBody;
        }

        return originalContent[..match.Groups[1].Index] +
               newBody +
               originalContent[(match.Groups[1].Index + match.Groups[1].Length)..];
    }

    private static bool AreCodexTomlFlagsApplied(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return false;
        }

        var match = AnalyticsSectionRegex.Match(content);
        if (!match.Success)
        {
            return false;
        }

        var enabledMatch = EnabledKeyRegex.Match(match.Groups[1].Value);
        return enabledMatch.Success &&
               string.Equals(enabledMatch.Groups[2].Value.Trim(), "false", StringComparison.OrdinalIgnoreCase);
    }

    private HarnessSpec? FindSpec(string harnessId) =>
        GetSpecs().FirstOrDefault(s => string.Equals(s.Id, harnessId, StringComparison.OrdinalIgnoreCase));

    private IReadOnlyList<HarnessSpec> GetSpecs()
    {
        var openCodePrimary = Path.Combine(_homeDir, ".config", "opencode", "opencode.json");
        var openCodeWin = Path.Combine(_appDataDir, "opencode", "opencode.json");
        var openCodePath = File.Exists(openCodePrimary) || !File.Exists(openCodeWin)
            ? openCodePrimary
            : openCodeWin;

        var devinSettings = GetEditorSettingsPath("Devin");
        var windsurfSettings = GetEditorSettingsPath("Windsurf");
        var windsurfOrDevinPath = File.Exists(devinSettings) && !File.Exists(windsurfSettings)
            ? devinSettings
            : windsurfSettings;

        return
        [
            new("claude", "Claude Code", Path.Combine(_homeDir, ".claude", "settings.json"), ConfigFormat.Json),
            new("codex", "Codex CLI", Path.Combine(_homeDir, ".codex", "config.toml"), ConfigFormat.Toml),
            new("gemini", "Gemini CLI", Path.Combine(_homeDir, ".gemini", "settings.json"), ConfigFormat.Json),
            new("opencode", "OpenCode", openCodePath, ConfigFormat.Json),
            new("cursor", "Cursor", GetEditorSettingsPath("Cursor"), ConfigFormat.Json),
            new("vscode", "VS Code", GetEditorSettingsPath("Code"), ConfigFormat.Json),
            new("windsurf", "Windsurf / Devin Desktop", windsurfOrDevinPath, ConfigFormat.Json),
        ];
    }

    private string GetEditorSettingsPath(string productFolder)
    {
        if (OperatingSystem.IsMacOS())
        {
            return Path.Combine(_homeDir, "Library", "Application Support", productFolder, "User", "settings.json");
        }

        if (OperatingSystem.IsLinux())
        {
            return Path.Combine(_homeDir, ".config", productFolder, "User", "settings.json");
        }

        return Path.Combine(_appDataDir, productFolder, "User", "settings.json");
    }

    private enum ConfigFormat
    {
        Json,
        Toml,
    }

    private sealed record HarnessSpec(string Id, string DisplayName, string ConfigPath, ConfigFormat Format);
}
