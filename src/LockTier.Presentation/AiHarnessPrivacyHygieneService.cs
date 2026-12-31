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

    public AiHarnessHygieneResult Apply(string harnessId, bool includeAdvancedAutoupdateOptOut = false)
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
        if (!existed && !Directory.Exists(parentDir) && !HasAnyDetectionDirectory(spec))
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"{spec.DisplayName} is not detected on this machine (expected directory '{parentDir}').");
        }

        if (existed && IsConfigReadOnlyOrUnwritable(spec.ConfigPath))
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"{spec.DisplayName} config is read-only (possibly MDM-managed); LockTier refused to overwrite it.");
        }

        var originalContent = existed ? File.ReadAllText(spec.ConfigPath, Encoding.UTF8) : string.Empty;

        string updatedContent;
        try
        {
            updatedContent = spec.Format == ConfigFormat.Toml
                ? ApplyCodexTomlFlags(originalContent)
                : ApplyJsonFlags(spec.Id, originalContent, includeAdvancedAutoupdateOptOut);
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

        var metaPath = latestBackup + ".meta.json";
        if (StorageSafety.IsReparsePointInPath(latestBackup) ||
            (File.Exists(metaPath) && StorageSafety.IsReparsePointInPath(metaPath)))
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"Refused to restore '{spec.DisplayName}' because a symlink or reparse point was detected on the backup or metadata file.");
        }

        if (File.Exists(spec.ConfigPath) && IsConfigReadOnlyOrUnwritable(spec.ConfigPath))
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"{spec.DisplayName} config is read-only (possibly MDM-managed); LockTier refused to overwrite it.",
                latestBackup);
        }

        if (!File.Exists(metaPath))
        {
            return new AiHarnessHygieneResult(
                false,
                spec.Id,
                $"Refused to restore '{spec.DisplayName}': backup metadata file (.meta.json) is missing (fail-closed).",
                latestBackup);
        }

        try
        {
            var existedBefore = true;
            string? expectedSha256 = null;
            using (var doc = JsonDocument.Parse(File.ReadAllText(metaPath, Encoding.UTF8)))
            {
                if (doc.RootElement.TryGetProperty("existedBefore", out var existedProp) &&
                    existedProp.ValueKind == JsonValueKind.False)
                {
                    existedBefore = false;
                }

                if (doc.RootElement.TryGetProperty("sha256", out var shaProp) &&
                    shaProp.ValueKind == JsonValueKind.String)
                {
                    expectedSha256 = shaProp.GetString();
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
                if (string.IsNullOrWhiteSpace(expectedSha256))
                {
                    return new AiHarnessHygieneResult(
                        false,
                        spec.Id,
                        $"Refused to restore '{spec.DisplayName}': backup metadata is missing required SHA-256 digest (fail-closed).",
                        latestBackup);
                }

                var backupContent = File.ReadAllText(latestBackup, Encoding.UTF8);
                var actualSha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(backupContent))).ToLowerInvariant();
                if (!string.Equals(actualSha256, expectedSha256.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    return new AiHarnessHygieneResult(
                        false,
                        spec.Id,
                        $"Refused to restore '{spec.DisplayName}': backup SHA-256 integrity check failed (expected {expectedSha256[..Math.Min(12, expectedSha256.Length)]}, got {actualSha256[..12]}).",
                        latestBackup);
                }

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
                       Directory.Exists(Path.GetDirectoryName(spec.ConfigPath) ?? string.Empty) ||
                       HasAnyDetectionDirectory(spec);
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

    private static string ApplyJsonFlags(string harnessId, string originalContent, bool includeAdvancedAutoupdateOptOut = false)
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

        // Preserve leading JSONC comments (// and /* */) when present so user annotations aren't lost.
        var preservedCommentHeader = ExtractLeadingJsoncComments(originalContent);

        switch (harnessId)
        {
            case "claude":
            {
                var env = root["env"] as JsonObject ?? new JsonObject();
                env["DISABLE_TELEMETRY"] = "1";
                env["DISABLE_ERROR_REPORTING"] = "1";
                env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1";
                env["DO_NOT_TRACK"] = "1";
                env["DISABLE_GROWTHBOOK"] = "1";
                env["DISABLE_FEEDBACK_COMMAND"] = "1";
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
                // Preserve provider, model, mcp, plugin, and models.dev fetch; default Apply sets share=disabled only.
                root["share"] = "disabled";
                if (includeAdvancedAutoupdateOptOut)
                {
                    root["autoupdate"] = false;
                }
                break;
            }
            case "cursor":
            {
                root["telemetry.telemetryLevel"] = "off";
                root["cursor.general.enableShadowWorkspace"] = false;
                break;
            }
            case "vscode":
            case "vscode-insiders":
            case "kiro":
            {
                root["telemetry.telemetryLevel"] = "off";
                root["telemetry.enableTelemetry"] = false;
                root["telemetry.enableCrashReporter"] = false;
                break;
            }
            case "antigravity":
            {
                root["telemetry.telemetryLevel"] = "off";
                root["telemetry.enableTelemetry"] = false;
                root["telemetry.enableCrashReporter"] = false;
                root["telemetry.feedback.enabled"] = false;
                break;
            }
            case "zed":
            {
                var telemetry = root["telemetry"] as JsonObject ?? new JsonObject();
                telemetry["diagnostics"] = false;
                telemetry["metrics"] = false;
                root["telemetry"] = telemetry;
                break;
            }
            case "windsurf":
            {
                root["telemetry.telemetryLevel"] = "off";
                root["codeium.enableTelemetry"] = false;
                break;
            }
            case "devin":
            {
                root["telemetry.telemetryLevel"] = "off";
                root["telemetry.enableTelemetry"] = false;
                root["devin.telemetry.enabled"] = false;
                break;
            }
        }

        // If original JSONC had inline/interior comments, perform surgical insertion at root level for flat harnesses
        if (!string.IsNullOrWhiteSpace(originalContent) &&
            ContainsJsoncComment(originalContent) &&
            harnessId is "opencode" or "cursor" or "vscode" or "vscode-insiders" or "antigravity" or "kiro" or "windsurf" or "devin")
        {
            var flatUpdates = GetFlatJsoncUpdates(harnessId, includeAdvancedAutoupdateOptOut);
            var surgical = ApplySurgicalJsoncUpdates(originalContent, flatUpdates);
            if (surgical is not null)
            {
                return surgical;
            }
        }

        var serialized = root.ToJsonString(WriteJsonOptions) + Environment.NewLine;
        return string.IsNullOrEmpty(preservedCommentHeader)
            ? serialized
            : preservedCommentHeader + serialized;
    }

    private static bool IsConfigReadOnlyOrUnwritable(string path)
    {
        if (!File.Exists(path))
        {
            return false;
        }

        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReadOnly) != 0)
            {
                return true;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }

        if (!OperatingSystem.IsWindows())
        {
            try
            {
                var mode = File.GetUnixFileMode(path);
                if ((mode & (UnixFileMode.UserWrite | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) == 0)
                {
                    return true;
                }
            }
            catch (UnauthorizedAccessException)
            {
                return true;
            }
            catch (IOException)
            {
                return false;
            }
        }

        // Verify effective write access (catches Windows NTFS/MDM Deny-Write ACLs and root-owned 0644 Unix files).
        try
        {
            using var _ = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
        catch (IOException)
        {
            return false;
        }

        return false;
    }

    private static bool ContainsJsoncComment(string content)
    {
        var inString = false;
        var escaped = false;
        for (var i = 0; i < content.Length; i++)
        {
            var c = content[i];
            if (inString)
            {
                if (escaped)
                {
                    escaped = false;
                }
                else if (c == '\\')
                {
                    escaped = true;
                }
                else if (c == '"')
                {
                    inString = false;
                }
                continue;
            }

            if (c == '"')
            {
                inString = true;
                continue;
            }

            if (c == '/' && i + 1 < content.Length && (content[i + 1] == '/' || content[i + 1] == '*'))
            {
                return true;
            }
        }

        return false;
    }

    private static string ExtractLeadingJsoncComments(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return string.Empty;
        }

        var idx = 0;
        var len = content.Length;
        while (idx < len)
        {
            while (idx < len && char.IsWhiteSpace(content[idx])) idx++;
            if (idx + 1 < len && content[idx] == '/' && content[idx + 1] == '/')
            {
                var nl = content.IndexOf('\n', idx);
                idx = nl >= 0 ? nl + 1 : len;
                continue;
            }
            if (idx + 1 < len && content[idx] == '/' && content[idx + 1] == '*')
            {
                var end = content.IndexOf("*/", idx + 2, StringComparison.Ordinal);
                idx = end >= 0 ? end + 2 : len;
                continue;
            }
            break;
        }

        return idx > 0 ? content[..idx] : string.Empty;
    }

    private static IReadOnlyList<(string Key, string JsonLiteral)> GetFlatJsoncUpdates(string harnessId, bool includeAdvancedAutoupdateOptOut) =>
        harnessId switch
        {
            "opencode" => includeAdvancedAutoupdateOptOut
                ? [("share", "\"disabled\""), ("autoupdate", "false")]
                : [("share", "\"disabled\"")],
            "cursor" => [("telemetry.telemetryLevel", "\"off\""), ("cursor.general.enableShadowWorkspace", "false")],
            "vscode" or "vscode-insiders" or "kiro" => [("telemetry.telemetryLevel", "\"off\""), ("telemetry.enableTelemetry", "false"), ("telemetry.enableCrashReporter", "false")],
            "antigravity" => [("telemetry.telemetryLevel", "\"off\""), ("telemetry.enableTelemetry", "false"), ("telemetry.enableCrashReporter", "false"), ("telemetry.feedback.enabled", "false")],
            "windsurf" => [("telemetry.telemetryLevel", "\"off\""), ("codeium.enableTelemetry", "false")],
            "devin" => [("telemetry.telemetryLevel", "\"off\""), ("telemetry.enableTelemetry", "false"), ("devin.telemetry.enabled", "false")],
            _ => [],
        };

    private static string? ApplySurgicalJsoncUpdates(string originalContent, IReadOnlyList<(string Key, string JsonLiteral)> updates)
    {
        var text = originalContent;
        var len = text.Length;
        var rootProps = new Dictionary<string, (int ValueStart, int ValueEnd, bool IsPrimitive)>(StringComparer.Ordinal);
        var rootCloseIdx = -1;
        var lastTokenBeforeRootCloseEnd = -1;
        var lastTokenBeforeRootCloseChar = '\0';

        var idx = 0;
        var braceDepth = 0;
        var bracketDepth = 0;

        static int SkipWsAndComments(string s, int pos)
        {
            var n = s.Length;
            while (pos < n)
            {
                if (char.IsWhiteSpace(s[pos]))
                {
                    pos++;
                    continue;
                }
                if (s[pos] == '/' && pos + 1 < n && s[pos + 1] == '/')
                {
                    pos += 2;
                    while (pos < n && s[pos] != '\n') pos++;
                    continue;
                }
                if (s[pos] == '/' && pos + 1 < n && s[pos + 1] == '*')
                {
                    var end = s.IndexOf("*/", pos + 2, StringComparison.Ordinal);
                    pos = end >= 0 ? end + 2 : n;
                    continue;
                }
                break;
            }
            return pos;
        }

        static int ScanJsonStringEnd(string s, int startQuote)
        {
            var p = startQuote + 1;
            var esc = false;
            while (p < s.Length)
            {
                var ch = s[p];
                if (esc)
                {
                    esc = false;
                }
                else if (ch == '\\')
                {
                    esc = true;
                }
                else if (ch == '"')
                {
                    return p + 1;
                }
                p++;
            }
            return -1;
        }

        while (idx < len)
        {
            idx = SkipWsAndComments(text, idx);
            if (idx >= len)
            {
                break;
            }

            var ch = text[idx];
            if (ch == '{')
            {
                braceDepth++;
                if (braceDepth == 1 && bracketDepth == 0)
                {
                    lastTokenBeforeRootCloseEnd = idx + 1;
                    lastTokenBeforeRootCloseChar = '{';
                }
                idx++;
                continue;
            }

            if (ch == '}')
            {
                if (braceDepth == 1 && bracketDepth == 0)
                {
                    rootCloseIdx = idx;
                    braceDepth = 0;
                    break;
                }
                if (braceDepth > 0) braceDepth--;
                if (braceDepth == 1 && bracketDepth == 0)
                {
                    lastTokenBeforeRootCloseEnd = idx + 1;
                    lastTokenBeforeRootCloseChar = '}';
                }
                idx++;
                continue;
            }

            if (ch == '[')
            {
                bracketDepth++;
                idx++;
                continue;
            }

            if (ch == ']')
            {
                if (bracketDepth > 0) bracketDepth--;
                if (braceDepth == 1 && bracketDepth == 0)
                {
                    lastTokenBeforeRootCloseEnd = idx + 1;
                    lastTokenBeforeRootCloseChar = ']';
                }
                idx++;
                continue;
            }

            if (ch == '"')
            {
                var strEnd = ScanJsonStringEnd(text, idx);
                if (strEnd < 0)
                {
                    return null;
                }

                if (braceDepth == 1 && bracketDepth == 0)
                {
                    var afterKey = SkipWsAndComments(text, strEnd);
                    if (afterKey < len && text[afterKey] == ':')
                    {
                        string? keyName;
                        try
                        {
                            keyName = JsonSerializer.Deserialize<string>(text[idx..strEnd]);
                        }
                        catch (JsonException)
                        {
                            return null;
                        }

                        var valStart = SkipWsAndComments(text, afterKey + 1);
                        if (valStart >= len || keyName is null)
                        {
                            return null;
                        }

                        var vch = text[valStart];
                        if (vch == '"')
                        {
                            var valEnd = ScanJsonStringEnd(text, valStart);
                            if (valEnd < 0) return null;
                            rootProps[keyName] = (valStart, valEnd, true);
                            lastTokenBeforeRootCloseEnd = valEnd;
                            lastTokenBeforeRootCloseChar = '"';
                            idx = valEnd;
                            continue;
                        }
                        if (vch is '{' or '[')
                        {
                            rootProps[keyName] = (valStart, valStart, false);
                            idx = valStart;
                            continue;
                        }

                        var valEndPrim = valStart;
                        while (valEndPrim < len &&
                               !char.IsWhiteSpace(text[valEndPrim]) &&
                               text[valEndPrim] is not ',' and not '}' and not ']' and not '/')
                        {
                            valEndPrim++;
                        }
                        rootProps[keyName] = (valStart, valEndPrim, true);
                        lastTokenBeforeRootCloseEnd = valEndPrim;
                        lastTokenBeforeRootCloseChar = text[valEndPrim - 1];
                        idx = valEndPrim;
                        continue;
                    }

                    lastTokenBeforeRootCloseEnd = strEnd;
                    lastTokenBeforeRootCloseChar = '"';
                }

                idx = strEnd;
                continue;
            }

            if (braceDepth == 1 && bracketDepth == 0)
            {
                lastTokenBeforeRootCloseEnd = idx + 1;
                lastTokenBeforeRootCloseChar = ch;
            }
            idx++;
        }

        if (rootCloseIdx < 0)
        {
            return null;
        }

        var edits = new List<(int Start, int End, string Replacement)>();
        var missing = new List<(string Key, string JsonLiteral)>();

        foreach (var (key, literal) in updates)
        {
            if (rootProps.TryGetValue(key, out var span))
            {
                if (!span.IsPrimitive)
                {
                    return null;
                }
                edits.Add((span.ValueStart, span.ValueEnd, literal));
            }
            else
            {
                missing.Add((key, literal));
            }
        }

        if (missing.Count > 0)
        {
            var needsComma = lastTokenBeforeRootCloseEnd > 0 &&
                             lastTokenBeforeRootCloseChar != '{' &&
                             lastTokenBeforeRootCloseChar != ',';
            var insertSb = new StringBuilder();
            if (needsComma)
            {
                if (lastTokenBeforeRootCloseEnd == rootCloseIdx)
                {
                    insertSb.Append(',');
                }
                else
                {
                    edits.Add((lastTokenBeforeRootCloseEnd, lastTokenBeforeRootCloseEnd, ","));
                }
            }

            var hasPrecedingNewline = rootCloseIdx > 0 && text[rootCloseIdx - 1] == '\n';
            if (!hasPrecedingNewline)
            {
                insertSb.AppendLine();
            }
            for (var i = 0; i < missing.Count; i++)
            {
                var comma = i < missing.Count - 1 ? "," : string.Empty;
                insertSb.AppendLine(CultureInfo.InvariantCulture, $"  \"{missing[i].Key}\": {missing[i].JsonLiteral}{comma}");
            }
            edits.Add((rootCloseIdx, rootCloseIdx, insertSb.ToString()));
        }

        // Apply edits from right to left so earlier offsets remain exact.
        var resultSb = new StringBuilder(text);
        foreach (var edit in edits.OrderByDescending(e => e.Start).ThenByDescending(e => e.End))
        {
            resultSb.Remove(edit.Start, edit.End - edit.Start);
            resultSb.Insert(edit.Start, edit.Replacement);
        }

        var updated = resultSb.ToString();

        // Validate the resulting JSONC still parses cleanly
        try
        {
            _ = JsonNode.Parse(updated, null, ReadJsonOptions);
            return updated;
        }
        catch
        {
            return null;
        }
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
                        string.Equals(env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"]?.ToString(), "1", StringComparison.Ordinal) &&
                        string.Equals(env["DO_NOT_TRACK"]?.ToString(), "1", StringComparison.Ordinal) &&
                        string.Equals(env["DISABLE_GROWTHBOOK"]?.ToString(), "1", StringComparison.Ordinal) &&
                        string.Equals(env["DISABLE_FEEDBACK_COMMAND"]?.ToString(), "1", StringComparison.Ordinal),
            "gemini" => root["telemetry"] is JsonObject tel &&
                        tel["enabled"]?.GetValue<bool>() == false &&
                        tel["logPrompts"]?.GetValue<bool>() == false &&
                        root["usageStatisticsEnabled"]?.GetValue<bool>() == false,
            "opencode" => string.Equals(root["share"]?.ToString(), "disabled", StringComparison.OrdinalIgnoreCase),
            "cursor" => string.Equals(root["telemetry.telemetryLevel"]?.ToString(), "off", StringComparison.OrdinalIgnoreCase),
            "vscode" or "vscode-insiders" or "kiro" => string.Equals(root["telemetry.telemetryLevel"]?.ToString(), "off", StringComparison.OrdinalIgnoreCase) &&
                        root["telemetry.enableTelemetry"]?.GetValue<bool>() == false,
            "antigravity" => string.Equals(root["telemetry.telemetryLevel"]?.ToString(), "off", StringComparison.OrdinalIgnoreCase) &&
                             root["telemetry.enableTelemetry"]?.GetValue<bool>() == false,
            "zed" => root["telemetry"] is JsonObject zedTel &&
                     zedTel["diagnostics"]?.GetValue<bool>() == false &&
                     zedTel["metrics"]?.GetValue<bool>() == false,
            "windsurf" => string.Equals(root["telemetry.telemetryLevel"]?.ToString(), "off", StringComparison.OrdinalIgnoreCase) &&
                          root["codeium.enableTelemetry"]?.GetValue<bool>() == false,
            "devin" => string.Equals(root["telemetry.telemetryLevel"]?.ToString(), "off", StringComparison.OrdinalIgnoreCase) &&
                       root["devin.telemetry.enabled"]?.GetValue<bool>() == false,
            _ => false,
        };
    }

    private static string ApplyCodexTomlFlags(string originalContent)
    {
        if (string.IsNullOrWhiteSpace(originalContent))
        {
            return "[analytics]\nenabled = false\n";
        }

        var lines = originalContent.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n').ToList();
        var inMultilineDouble = false;
        var inMultilineSingle = false;
        var seenAnySection = false;
        var inAnalyticsSection = false;
        var analyticsHeaderIdx = -1;
        var enabledLineIdx = -1;
        var dottedEnabledIdx = -1;
        var inlineAnalyticsIdx = -1;

        for (var i = 0; i < lines.Count; i++)
        {
            var wasMultiline = inMultilineDouble || inMultilineSingle;
            var commentStrip = StripTomlCommentAndAdvanceState(lines[i], ref inMultilineDouble, ref inMultilineSingle).Trim();
            if (wasMultiline || string.IsNullOrEmpty(commentStrip))
            {
                continue;
            }

            if (commentStrip.StartsWith("[[", StringComparison.Ordinal) && commentStrip.EndsWith("]]", StringComparison.Ordinal))
            {
                seenAnySection = true;
                inAnalyticsSection = false;
                continue;
            }

            if (commentStrip.StartsWith('[') && commentStrip.EndsWith(']'))
            {
                seenAnySection = true;
                var sectionName = commentStrip[1..^1].Trim();
                if (string.Equals(sectionName, "analytics", StringComparison.OrdinalIgnoreCase))
                {
                    inAnalyticsSection = true;
                    analyticsHeaderIdx = i;
                }
                else
                {
                    inAnalyticsSection = false;
                }
                continue;
            }

            if (inAnalyticsSection && enabledLineIdx < 0 &&
                Regex.IsMatch(commentStrip, @"^enabled\s*=", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(200)))
            {
                enabledLineIdx = i;
            }
            else if (!seenAnySection && dottedEnabledIdx < 0 &&
                     Regex.IsMatch(commentStrip, @"^analytics\.enabled\s*=", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(200)))
            {
                dottedEnabledIdx = i;
            }
            else if (!seenAnySection && inlineAnalyticsIdx < 0 &&
                     Regex.IsMatch(commentStrip, @"^analytics\s*=\s*\{.*\}\s*$", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(200)))
            {
                inlineAnalyticsIdx = i;
            }
        }

        if (enabledLineIdx >= 0)
        {
            lines[enabledLineIdx] = "enabled = false";
        }
        else if (analyticsHeaderIdx >= 0)
        {
            lines.Insert(analyticsHeaderIdx + 1, "enabled = false");
        }
        else if (dottedEnabledIdx >= 0)
        {
            lines[dottedEnabledIdx] = "analytics.enabled = false";
        }
        else if (inlineAnalyticsIdx >= 0)
        {
            var rawLine = lines[inlineAnalyticsIdx];
            var dummyDouble = false;
            var dummySingle = false;
            var codePart = StripTomlCommentAndAdvanceState(rawLine, ref dummyDouble, ref dummySingle);
            var openBrace = codePart.IndexOf('{');
            var closeBrace = codePart.LastIndexOf('}');
            if (openBrace >= 0 && closeBrace > openBrace)
            {
                var inner = rawLine[(openBrace + 1)..closeBrace];
                string updatedInner;
                if (Regex.IsMatch(inner, @"\benabled\s*=\s*(?:true|false)\b", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(200)))
                {
                    updatedInner = Regex.Replace(
                        inner,
                        @"\benabled\s*=\s*(?:true|false)\b",
                        "enabled = false",
                        RegexOptions.IgnoreCase,
                        TimeSpan.FromMilliseconds(200));
                }
                else if (string.IsNullOrWhiteSpace(inner))
                {
                    updatedInner = " enabled = false ";
                }
                else
                {
                    updatedInner = inner.TrimEnd() + ", enabled = false ";
                }

                lines[inlineAnalyticsIdx] = rawLine[..(openBrace + 1)] + updatedInner + rawLine[closeBrace..];
            }
        }
        else
        {
            if (lines.Count > 0 && !string.IsNullOrWhiteSpace(lines[^1]))
            {
                lines.Add(string.Empty);
            }
            lines.Add("[analytics]");
            lines.Add("enabled = false");
        }

        return string.Join('\n', lines).TrimEnd('\n') + "\n";
    }

    private static bool AreCodexTomlFlagsApplied(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return false;
        }

        var lines = content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var inMultilineDouble = false;
        var inMultilineSingle = false;
        var seenAnySection = false;
        var inAnalyticsSection = false;

        foreach (var line in lines)
        {
            var wasMultiline = inMultilineDouble || inMultilineSingle;
            var commentStrip = StripTomlCommentAndAdvanceState(line, ref inMultilineDouble, ref inMultilineSingle).Trim();
            if (wasMultiline || string.IsNullOrEmpty(commentStrip))
            {
                continue;
            }

            if (commentStrip.StartsWith("[[", StringComparison.Ordinal) && commentStrip.EndsWith("]]", StringComparison.Ordinal))
            {
                seenAnySection = true;
                inAnalyticsSection = false;
                continue;
            }

            if (commentStrip.StartsWith('[') && commentStrip.EndsWith(']'))
            {
                seenAnySection = true;
                var sectionName = commentStrip[1..^1].Trim();
                inAnalyticsSection = string.Equals(sectionName, "analytics", StringComparison.OrdinalIgnoreCase);
                continue;
            }

            if (inAnalyticsSection &&
                Regex.IsMatch(commentStrip, @"^enabled\s*=\s*false\s*$", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(200)))
            {
                return true;
            }

            if (!seenAnySection &&
                Regex.IsMatch(commentStrip, @"^analytics\.enabled\s*=\s*false\s*$", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(200)))
            {
                return true;
            }

            if (!seenAnySection)
            {
                var inlineMatch = Regex.Match(commentStrip, @"^analytics\s*=\s*\{(?<body>.*)\}\s*$", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(200));
                if (inlineMatch.Success &&
                    Regex.IsMatch(inlineMatch.Groups["body"].Value, @"\benabled\s*=\s*false\b", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(200)))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static string StripTomlCommentAndAdvanceState(string line, ref bool inMultilineDouble, ref bool inMultilineSingle)
    {
        var inDouble = false;
        var inSingle = false;
        var escaped = false;
        var i = 0;

        while (i < line.Length)
        {
            var c = line[i];

            if (inMultilineDouble)
            {
                if (escaped)
                {
                    escaped = false;
                    i++;
                    continue;
                }
                if (c == '\\')
                {
                    escaped = true;
                    i++;
                    continue;
                }
                if (c == '"' && i + 2 < line.Length && line[i + 1] == '"' && line[i + 2] == '"')
                {
                    inMultilineDouble = false;
                    i += 3;
                    continue;
                }
                i++;
                continue;
            }

            if (inMultilineSingle)
            {
                if (c == '\'' && i + 2 < line.Length && line[i + 1] == '\'' && line[i + 2] == '\'')
                {
                    inMultilineSingle = false;
                    i += 3;
                    continue;
                }
                i++;
                continue;
            }

            if (inDouble)
            {
                if (escaped)
                {
                    escaped = false;
                }
                else if (c == '\\')
                {
                    escaped = true;
                }
                else if (c == '"')
                {
                    inDouble = false;
                }
                i++;
                continue;
            }

            if (inSingle)
            {
                if (c == '\'')
                {
                    inSingle = false;
                }
                i++;
                continue;
            }

            if (c == '#')
            {
                return line[..i];
            }

            if (c == '"' && i + 2 < line.Length && line[i + 1] == '"' && line[i + 2] == '"')
            {
                inMultilineDouble = true;
                i += 3;
                continue;
            }

            if (c == '\'' && i + 2 < line.Length && line[i + 1] == '\'' && line[i + 2] == '\'')
            {
                inMultilineSingle = true;
                i += 3;
                continue;
            }

            if (c == '"')
            {
                inDouble = true;
                i++;
                continue;
            }

            if (c == '\'')
            {
                inSingle = true;
                i++;
                continue;
            }

            i++;
        }

        return line;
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

        var zedPath = OperatingSystem.IsWindows()
            ? Path.Combine(_appDataDir, "Zed", "settings.json")
            : Path.Combine(_homeDir, ".config", "zed", "settings.json");

        return
        [
            new("claude", "Claude Code", Path.Combine(_homeDir, ".claude", "settings.json"), ConfigFormat.Json),
            new("codex", "Codex (App & CLI)", Path.Combine(_homeDir, ".codex", "config.toml"), ConfigFormat.Toml),
            new("gemini", "Gemini CLI", Path.Combine(_homeDir, ".gemini", "settings.json"), ConfigFormat.Json),
            new("opencode", "OpenCode", openCodePath, ConfigFormat.Json),
            new("antigravity", "Antigravity", GetEditorSettingsPath("Antigravity"), ConfigFormat.Json,
                [GetEditorProductRoot("Antigravity"), Path.Combine(_homeDir, ".gemini", "antigravity")]),
            new("cursor", "Cursor", GetEditorSettingsPath("Cursor"), ConfigFormat.Json,
                [GetEditorProductRoot("Cursor")]),
            new("vscode", "VS Code", GetEditorSettingsPath("Code"), ConfigFormat.Json,
                [GetEditorProductRoot("Code")]),
            new("vscode-insiders", "VS Code Insiders", GetEditorSettingsPath("Code - Insiders"), ConfigFormat.Json,
                [GetEditorProductRoot("Code - Insiders")]),
            new("windsurf", "Windsurf", GetEditorSettingsPath("Windsurf"), ConfigFormat.Json,
                [GetEditorProductRoot("Windsurf")]),
            new("kiro", "Kiro", GetEditorSettingsPath("Kiro"), ConfigFormat.Json,
                [GetEditorProductRoot("Kiro")]),
            new("zed", "Zed", zedPath, ConfigFormat.Json),
            new("devin", "Devin Desktop", GetEditorSettingsPath("Devin"), ConfigFormat.Json,
                [GetEditorProductRoot("Devin")]),
        ];
    }

    private static bool HasAnyDetectionDirectory(HarnessSpec spec)
    {
        if (spec.DetectionDirectories is null || spec.DetectionDirectories.Length == 0)
        {
            return false;
        }

        foreach (var dir in spec.DetectionDirectories)
        {
            if (!string.IsNullOrWhiteSpace(dir) &&
                Directory.Exists(dir) &&
                !StorageSafety.IsReparsePointInPath(dir))
            {
                return true;
            }
        }

        return false;
    }

    private string GetEditorProductRoot(string productFolder)
    {
        if (OperatingSystem.IsMacOS())
        {
            return Path.Combine(_homeDir, "Library", "Application Support", productFolder);
        }

        if (OperatingSystem.IsLinux())
        {
            return Path.Combine(_homeDir, ".config", productFolder);
        }

        return Path.Combine(_appDataDir, productFolder);
    }

    private string GetEditorSettingsPath(string productFolder) =>
        Path.Combine(GetEditorProductRoot(productFolder), "User", "settings.json");

    private enum ConfigFormat
    {
        Json,
        Toml,
    }

    private sealed record HarnessSpec(
        string Id,
        string DisplayName,
        string ConfigPath,
        ConfigFormat Format,
        string[]? DetectionDirectories = null);
}
