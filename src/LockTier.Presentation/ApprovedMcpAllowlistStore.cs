// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace LockTier.Presentation;

public sealed record DiscoveredMcpAsset(
    string ServerName,
    string SourceApp,
    string ConfigPath,
    string ConfigSha256,
    bool IsApproved);

public sealed record ApprovedMcpAllowlistState(
    bool EnforceApprovedOnly,
    IReadOnlyList<string> ApprovedServers);

/// <summary>
/// Local-only Shadow AI &amp; MCP Asset Discovery + Approved MCP Server Allowlist store.
/// Scans known AI coding-agent config files offline (zero network) and persists org-approved
/// MCP server names to <c>approved-mcp.json</c>.
/// </summary>
public static class ApprovedMcpAllowlistStore
{
    private const long MaxAllowlistBytes = 1024 * 1024;
    private const long MaxMcpConfigBytes = 16 * 1024 * 1024;
    private const int MaxApprovedServerNameLength = 128;
    private const int MaxDiscoveredServerNameLength = 256;
    private const int MaxDiscoveredAssets = 4096;

    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };
    private static readonly JsonDocumentOptions ParseOptions = new() { MaxDepth = 64 };
    // Third-party IDE configs (VS Code, Cursor, Claude) commonly contain JSONC comments and trailing commas.
    private static readonly JsonDocumentOptions ThirdPartyConfigParseOptions = new()
    {
        MaxDepth = 64,
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    public static string DefaultAllowlistPath()
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "approved-mcp.json");
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, ".config", "locktier", "approved-mcp.json");
    }

    public static ApprovedMcpAllowlistState Load(string? path = null)
    {
        var target = string.IsNullOrWhiteSpace(path) ? DefaultAllowlistPath() : path;
        try
        {
            if (!File.Exists(target))
            {
                return new ApprovedMcpAllowlistState(false, Array.Empty<string>());
            }

            // An existing allowlist file that cannot be trusted or parsed must not silently
            // downgrade enforcement to advisory: fail closed with no servers approved.
            if (StorageSafety.IsReparsePointInPath(target))
            {
                return FailClosedState();
            }

            if (new FileInfo(target).Length > MaxAllowlistBytes)
            {
                return FailClosedState();
            }

            string rawJson = string.Empty;
            for (var attempt = 0; attempt < 3; attempt++)
            {
                try
                {
                    rawJson = File.ReadAllText(target);
                    break;
                }
                catch (IOException) when (attempt < 2)
                {
                    Thread.Sleep(25 * (attempt + 1));
                }
            }

            using var doc = JsonDocument.Parse(rawJson, ParseOptions);
            if (doc.RootElement.ValueKind != JsonValueKind.Object || HasDuplicateProperties(doc.RootElement))
            {
                return FailClosedState();
            }

            var enforce = false;
            if (doc.RootElement.TryGetProperty("enforceApprovedOnly", out var e))
            {
                if (e.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                {
                    return FailClosedState();
                }

                enforce = e.GetBoolean();
            }

            var servers = new List<string>();
            if (doc.RootElement.TryGetProperty("approvedServers", out var arr))
            {
                if (arr.ValueKind != JsonValueKind.Array)
                {
                    return FailClosedState();
                }

                foreach (var item in arr.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String)
                    {
                        return FailClosedState();
                    }

                    var val = item.GetString()?.Trim();
                    if (string.IsNullOrWhiteSpace(val) || !IsSafeServerName(val, MaxApprovedServerNameLength))
                    {
                        return FailClosedState();
                    }

                    servers.Add(val);
                }
            }

            return new ApprovedMcpAllowlistState(
                enforce,
                servers.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToArray());
        }
        catch
        {
            return FailClosedState();
        }
    }

    public static (bool Saved, string Message) Save(ApprovedMcpAllowlistState state, string? path = null)
    {
        ArgumentNullException.ThrowIfNull(state);
        var target = string.IsNullOrWhiteSpace(path) ? DefaultAllowlistPath() : Path.GetFullPath(path);
        string? tmp = null;
        try
        {
            var dir = Path.GetDirectoryName(target);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return (false, "Refused to write approved-mcp.json into a symlinked directory.");
                }

                Directory.CreateDirectory(dir);
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return (false, "Refused to write approved-mcp.json into a symlinked directory.");
                }
            }

            if (StorageSafety.IsReparsePointInPath(target))
            {
                return (false, "Refused to overwrite symlinked approved-mcp.json path.");
            }

            var normalized = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rawName in state.ApprovedServers)
            {
                if (string.IsNullOrWhiteSpace(rawName))
                {
                    continue;
                }

                var trimmed = rawName.Trim();
                if (!IsSafeServerName(trimmed, MaxApprovedServerNameLength))
                {
                    return (false, "Refused to save an invalid approved server name (control/format characters or length limit).");
                }

                if (seen.Add(trimmed))
                {
                    normalized.Add(trimmed);
                }
            }

            var ordered = normalized.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToArray();
            var payload = new
            {
                schema = "locktier.approved-mcp.v1",
                enforceApprovedOnly = state.EnforceApprovedOnly,
                approvedServers = ordered,
                updatedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            };

            tmp = $"{target}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(payload, IndentedJson), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            if (StorageSafety.IsReparsePointInPath(target))
            {
                return (false, "Refused to overwrite symlinked approved-mcp.json path.");
            }

            File.Move(tmp, target, overwrite: true);
            tmp = null;
            return (true, target);
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
        finally
        {
            if (tmp is not null)
            {
                try
                {
                    if (File.Exists(tmp))
                    {
                        File.Delete(tmp);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
    }

    public static IReadOnlyList<DiscoveredMcpAsset> DiscoverLocalMcpAssets(
        ApprovedMcpAllowlistState allowlist,
        string? userProfile = null)
    {
        var profile = string.IsNullOrWhiteSpace(userProfile)
            ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
            : userProfile;
        var desktopAppData = OperatingSystem.IsWindows()
            ? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
            : OperatingSystem.IsMacOS()
                ? Path.Combine(profile, "Library", "Application Support")
                : Path.Combine(profile, ".config");
        var approvedSet = new HashSet<string>(allowlist.ApprovedServers, StringComparer.OrdinalIgnoreCase);

        var jsonCandidates = new (string App, string Path)[]
        {
            ("Claude Desktop", Path.Combine(desktopAppData, "Claude", "claude_desktop_config.json")),
            ("Claude Code", Path.Combine(profile, ".claude.json")),
            ("Claude Code", Path.Combine(profile, ".claude", "settings.json")),
            ("Cursor", Path.Combine(profile, ".cursor", "mcp.json")),
            ("Windsurf", Path.Combine(profile, ".codeium", "windsurf", "mcp_config.json")),
            ("Antigravity", Path.Combine(profile, ".gemini", "antigravity", "mcp_config.json")),
            ("Gemini CLI", Path.Combine(profile, ".gemini", "settings.json")),
            ("OpenCode", Path.Combine(profile, ".config", "opencode", "opencode.json")),
            ("GitHub Copilot CLI", Path.Combine(profile, ".copilot", "mcp-config.json")),
            ("VS Code", Path.Combine(desktopAppData, "Code", "User", "mcp.json")),
            ("Cline (VS Code)", Path.Combine(desktopAppData, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json")),
        };

        var results = new List<DiscoveredMcpAsset>();
        foreach (var (app, cfgPath) in jsonCandidates)
        {
            if (results.Count >= MaxDiscoveredAssets)
            {
                break;
            }

            if (string.IsNullOrWhiteSpace(cfgPath) || !File.Exists(cfgPath) || StorageSafety.IsReparsePointInPath(cfgPath))
            {
                continue;
            }

            try
            {
                if (new FileInfo(cfgPath).Length > MaxMcpConfigBytes)
                {
                    continue;
                }

                var raw = File.ReadAllText(cfgPath);
                var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant()[..16];
                using var doc = JsonDocument.Parse(raw, ThirdPartyConfigParseOptions);
                if (doc.RootElement.ValueKind != JsonValueKind.Object || HasDuplicateProperties(doc.RootElement))
                {
                    continue;
                }

                var serverMaps = new List<JsonElement>();
                if (doc.RootElement.TryGetProperty("mcpServers", out var mcpServersNode) &&
                    mcpServersNode.ValueKind == JsonValueKind.Object)
                {
                    serverMaps.Add(mcpServersNode);
                }
                else if (doc.RootElement.TryGetProperty("servers", out var directServersNode) &&
                         directServersNode.ValueKind == JsonValueKind.Object)
                {
                    serverMaps.Add(directServersNode);
                }
                else if (doc.RootElement.TryGetProperty("mcp", out var mcpNode) &&
                         mcpNode.ValueKind == JsonValueKind.Object)
                {
                    // VS Code settings.json uses `"mcp": { "servers": { ... }, "inputs": [...] }`.
                    // Never treat "servers" or "inputs" container keys as MCP server names.
                    if (mcpNode.TryGetProperty("servers", out var nestedServersNode) &&
                        nestedServersNode.ValueKind == JsonValueKind.Object)
                    {
                        serverMaps.Add(nestedServersNode);
                    }
                    else if (!mcpNode.TryGetProperty("servers", out _) &&
                             !mcpNode.TryGetProperty("inputs", out _))
                    {
                        serverMaps.Add(mcpNode);
                    }
                }

                // Claude Code (~/.claude.json) also stores per-project MCP servers under projects.<path>.mcpServers.
                if (doc.RootElement.TryGetProperty("projects", out var projectsNode) &&
                    projectsNode.ValueKind == JsonValueKind.Object)
                {
                    foreach (var projProp in projectsNode.EnumerateObject())
                    {
                        if (projProp.Value.ValueKind == JsonValueKind.Object &&
                            projProp.Value.TryGetProperty("mcpServers", out var projMcpNode) &&
                            projMcpNode.ValueKind == JsonValueKind.Object)
                        {
                            serverMaps.Add(projMcpNode);
                        }
                    }
                }

                if (serverMaps.Count == 0)
                {
                    continue;
                }

                var seenInFile = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var serversNode in serverMaps)
                {
                    foreach (var prop in serversNode.EnumerateObject())
                    {
                        if (results.Count >= MaxDiscoveredAssets)
                        {
                            break;
                        }

                        if (!seenInFile.Add(prop.Name))
                        {
                            continue;
                        }

                        var name = prop.Name.Length > MaxDiscoveredServerNameLength
                            ? prop.Name[..MaxDiscoveredServerNameLength]
                            : prop.Name;
                        results.Add(new DiscoveredMcpAsset(
                            ServerName: name,
                            SourceApp: app,
                            ConfigPath: cfgPath,
                            ConfigSha256: hash,
                            IsApproved: IsSafeServerName(prop.Name, MaxApprovedServerNameLength) && approvedSet.Contains(prop.Name)));
                    }
                }
            }
            catch
            {
                // Ignore malformed or oversized third-party JSON configs during passive inventory.
            }
        }

        // OpenAI Codex CLI uses TOML ([mcp_servers.<name>]) in ~/.codex/config.toml
        var codexToml = Path.Combine(profile, ".codex", "config.toml");
        if (results.Count < MaxDiscoveredAssets &&
            File.Exists(codexToml) &&
            !StorageSafety.IsReparsePointInPath(codexToml))
        {
            try
            {
                if (new FileInfo(codexToml).Length <= MaxMcpConfigBytes)
                {
                    var raw = File.ReadAllText(codexToml);
                    var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant()[..16];
                    var seenCodex = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var inMcpServersSection = false;
                    foreach (var rawLine in raw.Split('\n'))
                    {
                        if (results.Count >= MaxDiscoveredAssets)
                        {
                            break;
                        }

                        var trimmed = StripTomlComment(rawLine).Trim();
                        if (trimmed.Length == 0)
                        {
                            continue;
                        }

                        void TryAddCodexServer(string rawKey)
                        {
                            var key = rawKey.Trim('"', '\'', ' ');
                            if (string.IsNullOrWhiteSpace(key) || !seenCodex.Add(key) || results.Count >= MaxDiscoveredAssets)
                            {
                                return;
                            }

                            var name = key.Length > MaxDiscoveredServerNameLength
                                ? key[..MaxDiscoveredServerNameLength]
                                : key;
                            results.Add(new DiscoveredMcpAsset(
                                ServerName: name,
                                SourceApp: "Codex CLI",
                                ConfigPath: codexToml,
                                ConfigSha256: hash,
                                IsApproved: IsSafeServerName(key, MaxApprovedServerNameLength) && approvedSet.Contains(key)));
                        }

                        if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
                        {
                            if (string.Equals(trimmed, "[mcp_servers]", StringComparison.Ordinal))
                            {
                                inMcpServersSection = true;
                                continue;
                            }

                            inMcpServersSection = false;
                            if (!trimmed.StartsWith("[mcp_servers.", StringComparison.Ordinal))
                            {
                                continue;
                            }

                            var inner = trimmed["[mcp_servers.".Length..^1].Trim();
                            string serverKey;
                            if (inner.Length >= 2 && (inner[0] == '"' || inner[0] == '\''))
                            {
                                var quote = inner[0];
                                var closeIdx = inner.IndexOf(quote, 1);
                                serverKey = closeIdx > 1
                                    ? inner[1..closeIdx].Trim()
                                    : inner.Trim('"', '\'', ' ');
                            }
                            else
                            {
                                var dotIdx = inner.IndexOf('.');
                                serverKey = (dotIdx > 0 ? inner[..dotIdx] : inner).Trim('"', '\'', ' ');
                            }

                            TryAddCodexServer(serverKey);
                            continue;
                        }

                        // Support inline table assignments under [mcp_servers]:
                        //   my_server = { command = "npx", args = ["-y", "pkg"] }
                        // and top-level inline table:
                        //   mcp_servers = { srv1 = { command = "npx" }, srv2 = { command = "uvx" } }
                        var eqIdx = FindUnquotedChar(trimmed, '=');
                        if (eqIdx <= 0)
                        {
                            continue;
                        }

                        var lhs = trimmed[..eqIdx].Trim();
                        var rhs = trimmed[(eqIdx + 1)..].Trim();
                        if (inMcpServersSection)
                        {
                            var key = lhs.StartsWith('"') || lhs.StartsWith('\'')
                                ? lhs.Trim('"', '\'', ' ')
                                : (lhs.IndexOf('.') is var dot && dot > 0 ? lhs[..dot] : lhs).Trim();
                            TryAddCodexServer(key);
                        }
                        else if (string.Equals(lhs, "mcp_servers", StringComparison.Ordinal) &&
                                 rhs.StartsWith('{') && rhs.EndsWith('}'))
                        {
                            foreach (var inlineKey in ExtractTomlInlineTableKeys(rhs[1..^1]))
                            {
                                TryAddCodexServer(inlineKey);
                            }
                        }
                    }
                }
            }
            catch
            {
            }
        }

        return results;
    }

    private static string StripTomlComment(string line)
    {
        var inDouble = false;
        var inSingle = false;
        var escaped = false;
        for (var i = 0; i < line.Length; i++)
        {
            var ch = line[i];
            if (inDouble)
            {
                if (escaped)
                {
                    escaped = false;
                }
                else if (ch == '\\')
                {
                    escaped = true;
                }
                else if (ch == '"')
                {
                    inDouble = false;
                }

                continue;
            }

            if (inSingle)
            {
                if (ch == '\'')
                {
                    inSingle = false;
                }

                continue;
            }

            if (ch == '"')
            {
                inDouble = true;
            }
            else if (ch == '\'')
            {
                inSingle = true;
            }
            else if (ch == '#')
            {
                return line[..i];
            }
        }

        return line;
    }

    private static int FindUnquotedChar(string text, char target)
    {
        var inDouble = false;
        var inSingle = false;
        var escaped = false;
        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];
            if (inDouble)
            {
                if (escaped) escaped = false;
                else if (ch == '\\') escaped = true;
                else if (ch == '"') inDouble = false;
                continue;
            }

            if (inSingle)
            {
                if (ch == '\'') inSingle = false;
                continue;
            }

            if (ch == '"') inDouble = true;
            else if (ch == '\'') inSingle = true;
            else if (ch == target) return i;
        }

        return -1;
    }

    private static List<string> ExtractTomlInlineTableKeys(string body)
    {
        var keys = new List<string>();
        var depthBrace = 0;
        var depthBracket = 0;
        var inDouble = false;
        var inSingle = false;
        var escaped = false;
        var entryStart = 0;

        void ProcessEntry(int start, int end)
        {
            if (end <= start) return;
            var segment = body[start..end].Trim();
            var eq = FindUnquotedChar(segment, '=');
            if (eq <= 0) return;
            var key = segment[..eq].Trim().Trim('"', '\'', ' ');
            if (!string.IsNullOrWhiteSpace(key))
            {
                keys.Add(key);
            }
        }

        for (var i = 0; i < body.Length; i++)
        {
            var ch = body[i];
            if (inDouble)
            {
                if (escaped) escaped = false;
                else if (ch == '\\') escaped = true;
                else if (ch == '"') inDouble = false;
                continue;
            }

            if (inSingle)
            {
                if (ch == '\'') inSingle = false;
                continue;
            }

            switch (ch)
            {
                case '"': inDouble = true; break;
                case '\'': inSingle = true; break;
                case '{': depthBrace++; break;
                case '}': if (depthBrace > 0) depthBrace--; break;
                case '[': depthBracket++; break;
                case ']': if (depthBracket > 0) depthBracket--; break;
                case ',' when depthBrace == 0 && depthBracket == 0:
                    ProcessEntry(entryStart, i);
                    entryStart = i + 1;
                    break;
            }
        }

        ProcessEntry(entryStart, body.Length);
        return keys;
    }

    private static ApprovedMcpAllowlistState FailClosedState() =>
        new(EnforceApprovedOnly: true, ApprovedServers: Array.Empty<string>());

    private static bool IsSafeServerName(string value, int maxLength)
    {
        if (value.Length == 0 || value.Length > maxLength)
        {
            return false;
        }

        foreach (var ch in value)
        {
            if (char.IsControl(ch) || char.GetUnicodeCategory(ch) == UnicodeCategory.Format)
            {
                return false;
            }
        }

        return true;
    }

    private static bool HasDuplicateProperties(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var prop in element.EnumerateObject())
            {
                if (!names.Add(prop.Name) || HasDuplicateProperties(prop.Value))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasDuplicateProperties(item))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
