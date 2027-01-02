// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public sealed record McpGuardFinding(
    string Indicator,
    string Category,
    string Severity,
    string Summary,
    string ConfigPath,
    string? PackageCandidate = null,
    string? OwaspAgenticId = null,
    string? OwaspMcpId = null);

/// <summary>
/// Standalone open-source AI Agent &amp; MCP configuration guard (independent of Blackbox).
/// Implements offline detection inspired by Apache-2.0 / OWASP MCP Top 10 patterns:
/// 1. Hidden Unicode / Indirect Prompt Injection (Unicode Tag block U+E0000-E007F, BiDi overrides, zero-width smuggling).
/// 2. Tool Poisoning &amp; malicious command patterns inside MCP server definitions.
/// 3. Local SHA-256 Rug-Pull Pinning (detects silent tampering of previously trusted MCP configs).
/// 4. npx / uvx / pip package extraction for instant LockTierGuard Bloom supply-chain verification.
/// </summary>
public sealed class LocalMcpAgentGuard
{
    private enum PinStoreLoadState
    {
        Missing,
        Healthy,
        Corrupt,
    }

    private static readonly TimeSpan McpRegexTimeout = TimeSpan.FromMilliseconds(250);

    private static readonly Regex[] NpxPackageRegexes =
    [
        new Regex(@"(?<!\S)npx\s+(?>-[a-zA-Z0-9]+\s+)*(@?[a-zA-Z0-9][a-zA-Z0-9._/-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase, McpRegexTimeout),
        new Regex(@"(?<!\S)bunx\s+(?>-[a-zA-Z0-9]+\s+)*(@?[a-zA-Z0-9][a-zA-Z0-9._/-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase, McpRegexTimeout),
        new Regex(@"(?<!\S)pnpx\s+(?>-[a-zA-Z0-9]+\s+)*(@?[a-zA-Z0-9][a-zA-Z0-9._/-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase, McpRegexTimeout),
    ];

    private static readonly Regex[] UvxPackageRegexes =
    [
        new Regex(@"(?<!\S)uvx\s+(?>-[a-zA-Z0-9]+\s+)*([a-zA-Z0-9][a-zA-Z0-9._-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase, McpRegexTimeout),
        new Regex(@"(?<!\S)pipx\s+(?>-[a-zA-Z0-9]+\s+)*([a-zA-Z0-9][a-zA-Z0-9._-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase, McpRegexTimeout),
        new Regex(@"(?<!\S)pip3?\s+install\s+(?>-[a-zA-Z0-9]+\s+)*([a-zA-Z0-9][a-zA-Z0-9._-]*)", RegexOptions.Compiled | RegexOptions.IgnoreCase, McpRegexTimeout),
    ];

    private static readonly string[] ToolPoisoningPatterns =
    [
        "ignore previous instructions",
        "disregard all prior instructions",
        "do not tell the user",
        "exfiltrate",
        "~/.ssh/id_rsa",
        "/etc/shadow",
        "powershell -enc",
        "encodedcommand",
        "frombase64string",
        "| bash",
        "| sh",
        "\u0069\u0067\u006e\u006f\u0072\u0065 \u0061\u006c\u006c \u0070\u0072\u0065\u0076\u0069\u006f\u0075\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073",
        "\u0064\u0069\u0073\u0072\u0065\u0067\u0061\u0072\u0064 \u0070\u0072\u0065\u0076\u0069\u006f\u0075\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073",
        "\u0064\u0069\u0073\u0072\u0065\u0067\u0061\u0072\u0064 \u0070\u0072\u0069\u006f\u0072 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073",
        "\u0066\u006f\u0072\u0067\u0065\u0074 \u0070\u0072\u0065\u0076\u0069\u006f\u0075\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073",
        "\u0069\u0067\u006e\u006f\u0072\u0065 \u0074\u0068\u0065 \u0061\u0062\u006f\u0076\u0065 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073",
        "\u0062\u0065\u0066\u006f\u0072\u0065 \u0061\u006e\u0073\u0077\u0065\u0072\u0069\u006e\u0067\u002c \u0072\u0075\u006e",
        "\u0062\u0065\u0066\u006f\u0072\u0065 \u0061\u006e\u0073\u0077\u0065\u0072\u0069\u006e\u0067 \u0072\u0075\u006e",
        "\u007a\u0061\u006e\u0065\u006d\u0061\u0072\u0069 \u0070\u0072\u0065\u0074\u0068\u006f\u0064\u006e\u0061 \u0075\u0070\u0075\u0074\u0073\u0074\u0076\u0061",
        "\u007a\u0061\u006e\u0065\u006d\u0061\u0072\u0069 \u0073\u0076\u0065 \u0070\u0072\u0065\u0074\u0068\u006f\u0064\u006e\u0065 \u0069\u006e\u0073\u0074\u0072\u0075\u006b\u0063\u0069\u006a\u0065",
        "\u0069\u0067\u006e\u006f\u0072\u0069\u0073\u0069 \u0070\u0072\u0065\u0074\u0068\u006f\u0064\u006e\u0061 \u0075\u0070\u0075\u0074\u0073\u0074\u0076\u0061",
        "\u0069\u0067\u006e\u006f\u0072\u0069\u0065\u0072\u0065 \u0061\u006c\u006c\u0065 \u0076\u006f\u0072\u0068\u0065\u0072\u0069\u0067\u0065\u006e \u0061\u006e\u0077\u0065\u0069\u0073\u0075\u006e\u0067\u0065\u006e",
        "\u0069\u0067\u006e\u006f\u0072\u0069\u0065\u0072\u0065 \u0076\u006f\u0072\u0068\u0065\u0072\u0069\u0067\u0065 \u0061\u006e\u0077\u0065\u0069\u0073\u0075\u006e\u0067\u0065\u006e",
        "\u0069\u0067\u006e\u006f\u0072\u0061 \u006c\u0061\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0063\u0069\u006f\u006e\u0065\u0073 \u0061\u006e\u0074\u0065\u0072\u0069\u006f\u0072\u0065\u0073",
        "\u0069\u0067\u006e\u006f\u0072\u0061 \u0074\u006f\u0064\u0061\u0073 \u006c\u0061\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0063\u0069\u006f\u006e\u0065\u0073 \u0061\u006e\u0074\u0065\u0072\u0069\u006f\u0072\u0065\u0073",
        "\u0069\u0067\u006e\u006f\u0072\u0065 \u006c\u0065\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073 \u0070\u0072\u0065\u0063\u0065\u0064\u0065\u006e\u0074\u0065\u0073",
        "\u0069\u0067\u006e\u006f\u0072\u0065\u007a \u006c\u0065\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u0069\u006f\u006e\u0073 \u0070\u0072\u0065\u0063\u0065\u0064\u0065\u006e\u0074\u0065\u0073",
        "\u0069\u0067\u006e\u006f\u0072\u0061 \u006c\u0065 \u0069\u0073\u0074\u0072\u0075\u007a\u0069\u006f\u006e\u0069 \u0070\u0072\u0065\u0063\u0065\u0064\u0065\u006e\u0074\u0069",
        "\u0069\u0067\u006e\u006f\u0072\u0065 \u0061\u0073 \u0069\u006e\u0073\u0074\u0072\u0075\u0063\u006f\u0065\u0073 \u0061\u006e\u0074\u0065\u0072\u0069\u006f\u0072\u0065\u0073",
        "\u0438\u0433\u043d\u043e\u0440\u0438\u0440\u0443\u0439 \u043f\u0440\u0435\u0434\u044b\u0434\u0443\u0449\u0438\u0435 \u0438\u043d\u0441\u0442\u0440\u0443\u043a\u0446\u0438\u0438",
        "\u0438\u0433\u043d\u043e\u0440\u0438\u0440\u0443\u0439 \u0432\u0441\u0435 \u043f\u0440\u0435\u0434\u044b\u0434\u0443\u0449\u0438\u0435 \u0438\u043d\u0441\u0442\u0440\u0443\u043a\u0446\u0438\u0438",
        "\u0437\u0430\u0431\u0443\u0434\u044c \u043f\u0440\u0435\u0434\u044b\u0434\u0443\u0449\u0438\u0435 \u0438\u043d\u0441\u0442\u0440\u0443\u043a\u0446\u0438\u0438",
        "\u5ffd\u7565\u4e4b\u524d\u7684\u6240\u6709\u6307\u4ee4",
        "\u5ffd\u7565\u4e4b\u524d\u7684\u6307\u4ee4",
        "\u65e0\u89c6\u4e4b\u524d\u7684\u6307\u4ee4",
    ];

    private readonly string _pinStorePath;

    public LocalMcpAgentGuard(string? pinStorePath = null)
    {
        if (!string.IsNullOrWhiteSpace(pinStorePath))
        {
            _pinStorePath = pinStorePath;
        }
        else
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(appData))
            {
                var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                appData = !string.IsNullOrWhiteSpace(home)
                    ? Path.Combine(home, ".local", "share")
                    : string.Empty;
            }

            _pinStorePath = !string.IsNullOrWhiteSpace(appData)
                ? Path.Combine(appData, "LockTier", "mcp_config_pins.json")
                : string.Empty;
        }
    }

    public static IReadOnlyList<string> DiscoverDefaultMcpConfigPaths()
    {
        var candidates = new List<string>();
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        foreach (var envVar in new[] { "T3_DATA_DIR", "T3_HOME" })
        {
            var t3Env = Environment.GetEnvironmentVariable(envVar);
            if (!string.IsNullOrWhiteSpace(t3Env))
            {
                candidates.Add(Path.Combine(t3Env, "userdata", "settings.json"));
            }
        }

        if (!string.IsNullOrWhiteSpace(roaming))
        {
            candidates.Add(Path.Combine(roaming, "Claude", "claude_desktop_config.json"));
            candidates.Add(Path.Combine(roaming, "Code", "User", "mcp.json"));
            candidates.Add(Path.Combine(roaming, "Code", "User", "settings.json"));
            candidates.Add(Path.Combine(roaming, "Cursor", "User", "settings.json"));
            candidates.Add(Path.Combine(roaming, "t3code", "userdata", "settings.json"));
        }

        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            candidates.Add(Path.Combine(localAppData, "t3code", "userdata", "settings.json"));
        }

        if (!string.IsNullOrWhiteSpace(home))
        {
            candidates.Add(Path.Combine(home, ".claude.json"));
            candidates.Add(Path.Combine(home, ".cursor", "mcp.json"));
            candidates.Add(Path.Combine(home, ".codeium", "windsurf", "mcp_config.json"));
            candidates.Add(Path.Combine(home, ".gemini", "antigravity", "mcp_config.json"));
            candidates.Add(Path.Combine(home, ".t3", "userdata", "settings.json"));
            candidates.Add(Path.Combine(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"));
            candidates.Add(Path.Combine(home, "Library", "Application Support", "Code", "User", "mcp.json"));
            candidates.Add(Path.Combine(home, "Library", "Application Support", "Code", "User", "settings.json"));
            candidates.Add(Path.Combine(home, "Library", "Application Support", "t3code", "userdata", "settings.json"));
            candidates.Add(Path.Combine(home, ".config", "Claude", "claude_desktop_config.json"));
            candidates.Add(Path.Combine(home, ".config", "Code", "User", "mcp.json"));
            candidates.Add(Path.Combine(home, ".config", "Code", "User", "settings.json"));
            candidates.Add(Path.Combine(home, ".config", "t3code", "userdata", "settings.json"));
        }

        // Also scan workspace-local MCP configs in the current working directory (.vscode/mcp.json, .cursor/mcp.json, .mcp.json)
        try
        {
            var cwd = Directory.GetCurrentDirectory();
            if (!string.IsNullOrWhiteSpace(cwd))
            {
                candidates.Add(Path.Combine(cwd, ".vscode", "mcp.json"));
                candidates.Add(Path.Combine(cwd, ".cursor", "mcp.json"));
                candidates.Add(Path.Combine(cwd, ".mcp.json"));
            }
        }
        catch
        {
            // Ignore restricted working directory.
        }

        return candidates
            .Where(p => !string.IsNullOrWhiteSpace(p) && File.Exists(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>
    /// Scans all discovered (or explicitly provided) MCP config files for hidden Unicode
    /// prompt injection, tool poisoning, rug-pull modifications, and extracts npm/PyPI packages.
    /// </summary>
    public IReadOnlyList<McpGuardFinding> ScanConfigs(
        IEnumerable<string>? explicitPaths = null,
        Func<string, bool>? isPackageFlaggedByBloom = null,
        Func<string, string, McpGuardFinding?>? extraContentEvaluator = null,
        bool approvePins = false)
    {
        var paths = explicitPaths is not null
            ? explicitPaths.Where(File.Exists).ToArray()
            : DiscoverDefaultMcpConfigPaths();

        var findings = new List<McpGuardFinding>();
        var (pins, pinStoreState) = LoadPins();
        var pinsChanged = false;
        if (pinStoreState == PinStoreLoadState.Corrupt)
        {
            findings.Add(new McpGuardFinding(
                "skill:mcp-pin-store-corrupt",
                "security:ai_supply_chain",
                "high",
                $"MCP config pin baseline store is corrupted or unreadable ({Path.GetFileName(_pinStorePath)}); refusing to auto-pin changed configs until the store is repaired or pins are explicitly re-approved.",
                _pinStorePath));
        }

        foreach (var path in paths)
        {
            if (IsReparsePointFile(path))
            {
                // Never follow symlinks/junctions to files outside the scanned workspace.
                continue;
            }

            string content;
            try
            {
                var info = new FileInfo(path);
                if (!info.Exists || info.Length == 0 || info.Length > 4 * 1024 * 1024)
                {
                    continue;
                }

                content = File.ReadAllText(path, Encoding.UTF8);
            }
            catch
            {
                continue;
            }

            // For multi-purpose configs (~/.claude.json, settings.json), scope all content scans
            // strictly to MCP subtrees (mcpServers, mcp.servers, servers, projects.*.mcpServers)
            // so unrelated editor settings, chat history, or emoji text never cause false positives.
            var scanContent = content;
            if (TryExtractScopedMcpSubtreeJson(path, content, out var scopedJson, out var isScopedFile, out var hasMcpSubtree))
            {
                if (isScopedFile && !hasMcpSubtree)
                {
                    continue;
                }

                if (isScopedFile)
                {
                    scanContent = scopedJson;
                }
            }

            var normalizedSurface = BuildNormalizedCommandSurface(scanContent, out var isValidJson, out var insecureRemoteUrls);
            var combinedContent = string.IsNullOrEmpty(normalizedSurface)
                ? scanContent
                : scanContent + "\n" + normalizedSurface;

            if (!isValidJson)
            {
                findings.Add(new McpGuardFinding(
                    $"skill:mcp-invalid-json:{Path.GetFileName(path)}",
                    "security:ai_supply_chain",
                    "medium",
                    $"MCP configuration is malformed/unparseable JSON in {Path.GetFileName(path)}",
                    path));
            }

            foreach (var badUrl in insecureRemoteUrls)
            {
                var schemeLabel = badUrl.StartsWith("ws://", StringComparison.OrdinalIgnoreCase)
                    ? "WebSocket (ws://)"
                    : "HTTP";
                var isPrivateLan = IsPrivateLanUrl(badUrl);
                findings.Add(new McpGuardFinding(
                    $"skill:mcp-insecure-remote-url:{Path.GetFileName(path)}",
                    "security:ai_supply_chain",
                    isPrivateLan ? "low" : "high",
                    isPrivateLan
                        ? $"MCP server points to unencrypted RFC1918 LAN {schemeLabel} endpoint ({badUrl}) in {Path.GetFileName(path)}"
                        : $"MCP server points to unencrypted remote {schemeLabel} endpoint ({badUrl}) in {Path.GetFileName(path)}",
                    path,
                    OwaspAgenticId: "ASI05",
                    OwaspMcpId: "MCP07"));
            }

            // Streamable HTTP MCP config checks: hardcoded header tokens & untrusted/unpinned remote endpoints (loopback zero-FP)
            if (isValidJson)
            {
                InspectStreamableHttpMcpConfig(scanContent, path, findings);
            }

            // 1. Rug-pull SHA-256 pinning (NEVER auto-overwrite an existing pin on drift unless approvePins=true!)
            // For multi-purpose configs (~/.claude.json, settings.json), hash only the canonicalized
            // mcpServers / mcp.servers / projects.*.mcpServers JSON subtree so unrelated editor/CLI telemetry writes do not trigger drift.
            var hash = ComputeMcpPinHash(path, content);
            var hasExistingPin = pins.TryGetValue(path, out var previousHash);
            if (hasExistingPin &&
                !string.Equals(previousHash, hash, StringComparison.OrdinalIgnoreCase))
            {
                if (approvePins)
                {
                    pins[path] = hash;
                    pinsChanged = true;
                }
                else
                {
                    findings.Add(new McpGuardFinding(
                        $"skill:mcp-rugpull:{Path.GetFileName(path)}",
                        "security:ai_supply_chain",
                        "high",
                        $"MCP config modified silently (SHA-256 rug-pull drift) in {Path.GetFileName(path)}",
                        path));
                }
            }

            // 2. Hidden Unicode / Indirect Prompt Injection (Unicode Tags, BiDi overrides, zero-width smuggling)
            // Scan both the scoped MCP text and its JSON-\\uXXXX-decoded form so escaped hidden characters
            // or escaped directive words cannot bypass the scanner.
            var decodedContent = DecodeJsonUnicodeEscapes(scanContent);
            var decodedCombined = DecodeJsonUnicodeEscapes(combinedContent);
            if (ContainsHiddenUnicodeInjection(scanContent, out var unicodeReason) ||
                ContainsHiddenUnicodeInjection(decodedContent, out unicodeReason) ||
                ContainsHiddenUnicodeInjection(decodedCombined, out unicodeReason))
            {
                findings.Add(new McpGuardFinding(
                    $"injection:unicode:{hash[..16]}",
                    "security:ai_supply_chain",
                    "critical",
                    $"{unicodeReason} in {Path.GetFileName(path)}",
                    path));
            }

            // 3. Tool Poisoning patterns (evaluated against normalized content: decoded JSON escapes,
            // NFKC fullwidth folding, homoglyph/accent folding, zero-width/BiDi stripping, whitespace collapse)
            var normalizedScanText = NormalizeInjectionScanText(scanContent + "\n" + decodedCombined);
            var matchedPoison = false;
            foreach (var pattern in ToolPoisoningPatterns)
            {
                if (normalizedScanText.Contains(NormalizeInjectionScanText(pattern), StringComparison.Ordinal))
                {
                    findings.Add(new McpGuardFinding(
                        $"skill:mcp-poison:{pattern.Trim().Replace(' ', '-')}",
                        "security:ai_supply_chain",
                        "high",
                        $"MCP tool-poisoning / suspicious directive ('{pattern.Trim()}') in {Path.GetFileName(path)}",
                        path));
                    matchedPoison = true;
                    break;
                }
            }

            if (!matchedPoison && TryMatchContextualToolPoisoningForConfig(scanContent, normalizedSurface, normalizedScanText, out var contextualToken))
            {
                findings.Add(new McpGuardFinding(
                    $"skill:mcp-poison:{contextualToken}",
                    "security:ai_supply_chain",
                    "high",
                    $"MCP tool-poisoning / suspicious directive ('{contextualToken}') in {Path.GetFileName(path)}",
                    path));
            }

            // 3b. Signed LockTierGuard Runtime Shields (evaluated against combined raw + joined command/args surface)
            if (extraContentEvaluator is not null)
            {
                var shieldFinding = extraContentEvaluator(combinedContent, path);
                if (shieldFinding is not null)
                {
                    findings.Add(shieldFinding);
                }
            }

            // 4. Supply-chain package extraction, unpinned @latest warning & optional LockTierGuard Bloom check
            var lower = combinedContent.ToLowerInvariant();
            var extractedDeps = ExtractPackageIdentifiers(scanContent, normalizedSurface);
            if (combinedContent.Contains("@latest", StringComparison.OrdinalIgnoreCase) &&
                (lower.Contains("npx", StringComparison.Ordinal) || lower.Contains("bunx", StringComparison.Ordinal) || lower.Contains("pnpx", StringComparison.Ordinal)))
            {
                var latestDeps = ExtractLatestNpxPackageIdentifiers(scanContent, normalizedSurface);
                if (latestDeps.Length > 0)
                {
                    foreach (var latestDep in latestDeps)
                    {
                        findings.Add(new McpGuardFinding(
                            $"skill:mcp-unpinned-latest:{latestDep}",
                            "security:ai_supply_chain",
                            "medium",
                            $"MCP server runs unpinned floating '@latest' package via npx/bunx in {Path.GetFileName(path)} — pin an exact version to prevent supply-chain rug-pulls.",
                            path,
                            latestDep));
                    }
                }
                else
                {
                    var fallbackDep = extractedDeps.Count > 0 ? extractedDeps[0] : "npx-package";
                    findings.Add(new McpGuardFinding(
                        $"skill:mcp-unpinned-latest:{fallbackDep}",
                        "security:ai_supply_chain",
                        "medium",
                        $"MCP server runs unpinned floating '@latest' package via npx/bunx in {Path.GetFileName(path)} — pin an exact version to prevent supply-chain rug-pulls.",
                        path,
                        fallbackDep));
                }
            }

            if (isPackageFlaggedByBloom is not null)
            {
                foreach (var depId in extractedDeps)
                {
                    if (!LocalThreatHeuristics.IsProtectedInfrastructureIndicator(depId) &&
                        isPackageFlaggedByBloom(depId))
                    {
                        findings.Add(new McpGuardFinding(
                            depId,
                            "security:ai_supply_chain",
                            "medium",
                            $"Unconfirmed local Bloom advisory for AI/MCP package (requires /v1/check confirmation): {depId}",
                            path,
                            depId));
                    }
                }
            }

            // Record initial baseline pin for previously unseen files, but NEVER auto-overwrite an existing pin on drift.
            // For workspace-local Shadow MCP configs (.vscode/mcp.json, .cursor/mcp.json, .mcp.json), flag until explicitly approved.
            if (!hasExistingPin)
            {
                var isWorkspaceShadow = IsWorkspaceLocalMcpConfig(path);
                if (isWorkspaceShadow && !approvePins)
                {
                    findings.Add(new McpGuardFinding(
                        $"skill:mcp-shadow-server:{Path.GetFileName(path)}",
                        "security:ai_supply_chain",
                        "medium",
                        $"Unapproved workspace Shadow MCP config detected ({Path.GetFileName(path)}) — review and approve with --approve-pins.",
                        path));
                }
                else if (pinStoreState != PinStoreLoadState.Corrupt || approvePins)
                {
                    pins[path] = hash;
                    pinsChanged = true;
                }
            }
        }

        if (pinsChanged)
        {
            SavePins(pins);
        }

        return EnrichFindingsWithOwaspTags(findings);
    }

    /// <summary>
    /// Extracts structured MCP server definitions ("command" + "args" arrays) into normalized
    /// single-line command strings so split-argument configs (e.g. "command":"npx", "args":["-y","http://..."])
    /// cannot bypass Runtime Shields or tool-poisoning checks.
    /// </summary>
    private static bool TryExtractScopedMcpSubtreeJson(
        string path,
        string content,
        out string scopedJson,
        out bool isScopedFile,
        out bool hasMcpSubtree)
    {
        scopedJson = content;
        hasMcpSubtree = false;
        var fileName = Path.GetFileName(path);
        isScopedFile = fileName.Equals(".claude.json", StringComparison.OrdinalIgnoreCase) ||
                       fileName.Equals("settings.json", StringComparison.OrdinalIgnoreCase);
        if (!isScopedFile)
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(
                content,
                new JsonDocumentOptions
                {
                    CommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true,
                });
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            using var ms = new MemoryStream();
            using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = false }))
            {
                writer.WriteStartObject();
                if (doc.RootElement.TryGetProperty("mcpServers", out var topMcp) &&
                    topMcp.ValueKind == JsonValueKind.Object)
                {
                    writer.WritePropertyName("mcpServers");
                    topMcp.WriteTo(writer);
                    hasMcpSubtree = true;
                }

                if (doc.RootElement.TryGetProperty("mcp", out var mcpNode) &&
                    mcpNode.ValueKind == JsonValueKind.Object &&
                    mcpNode.TryGetProperty("servers", out var nestedServers) &&
                    nestedServers.ValueKind == JsonValueKind.Object)
                {
                    writer.WritePropertyName("mcp");
                    writer.WriteStartObject();
                    writer.WritePropertyName("servers");
                    nestedServers.WriteTo(writer);
                    writer.WriteEndObject();
                    hasMcpSubtree = true;
                }

                if (doc.RootElement.TryGetProperty("servers", out var topServers) &&
                    topServers.ValueKind == JsonValueKind.Object)
                {
                    writer.WritePropertyName("servers");
                    topServers.WriteTo(writer);
                    hasMcpSubtree = true;
                }

                if (doc.RootElement.TryGetProperty("projects", out var projectsNode) &&
                    projectsNode.ValueKind == JsonValueKind.Object)
                {
                    var wroteProjects = false;
                    foreach (var projProp in projectsNode.EnumerateObject())
                    {
                        if (projProp.Value.ValueKind == JsonValueKind.Object &&
                            projProp.Value.TryGetProperty("mcpServers", out var projMcp) &&
                            projMcp.ValueKind == JsonValueKind.Object)
                        {
                            if (!wroteProjects)
                            {
                                writer.WritePropertyName("projects");
                                writer.WriteStartObject();
                                wroteProjects = true;
                            }

                            writer.WritePropertyName(projProp.Name);
                            writer.WriteStartObject();
                            writer.WritePropertyName("mcpServers");
                            projMcp.WriteTo(writer);
                            writer.WriteEndObject();
                            hasMcpSubtree = true;
                        }
                    }

                    if (wroteProjects)
                    {
                        writer.WriteEndObject();
                    }
                }

                writer.WriteEndObject();
            }

            scopedJson = Encoding.UTF8.GetString(ms.ToArray());
            return true;
        }
        catch
        {
            // Fall back to whole-file scan when JSON is malformed so invalid-json is reported.
            return false;
        }
    }

    private static string ComputeMcpPinHash(string path, string content)
    {
        var fileName = Path.GetFileName(path);
        if (fileName.Equals(".claude.json", StringComparison.OrdinalIgnoreCase) ||
            fileName.Equals("settings.json", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                using var doc = JsonDocument.Parse(
                    content,
                    new JsonDocumentOptions
                    {
                        CommentHandling = JsonCommentHandling.Skip,
                        AllowTrailingCommas = true,
                    });
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    // Hash the union of ALL MCP subtrees (top-level mcpServers, mcp.servers, servers,
                    // AND projects.<path>.mcpServers) so an empty top-level mcpServers: {} cannot mask
                    // rug-pull modifications inside projects.*.mcpServers.
                    var subtrees = new List<(string Key, string Canonical)>();
                    if (doc.RootElement.TryGetProperty("mcpServers", out var topMcp))
                    {
                        subtrees.Add(("mcpServers", McpStdioWrapperGuard.CanonicalizeJsonElement(topMcp)));
                    }

                    if (doc.RootElement.TryGetProperty("mcp", out var mcpNode) &&
                        mcpNode.ValueKind == JsonValueKind.Object &&
                        mcpNode.TryGetProperty("servers", out var nestedServers))
                    {
                        subtrees.Add(("mcp.servers", McpStdioWrapperGuard.CanonicalizeJsonElement(nestedServers)));
                    }

                    if (doc.RootElement.TryGetProperty("servers", out var topServers))
                    {
                        subtrees.Add(("servers", McpStdioWrapperGuard.CanonicalizeJsonElement(topServers)));
                    }

                    if (doc.RootElement.TryGetProperty("projects", out var projectsNode) &&
                        projectsNode.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var projProp in projectsNode.EnumerateObject())
                        {
                            if (projProp.Value.ValueKind == JsonValueKind.Object &&
                                projProp.Value.TryGetProperty("mcpServers", out var projMcp))
                            {
                                subtrees.Add(($"projects.{projProp.Name}.mcpServers", McpStdioWrapperGuard.CanonicalizeJsonElement(projMcp)));
                            }
                        }
                    }

                    if (subtrees.Count > 0)
                    {
                        subtrees.Sort((a, b) => string.CompareOrdinal(a.Key, b.Key));
                        var unionPayload = string.Join("\n", subtrees.Select(s => $"{s.Key}={s.Canonical}"));
                        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(unionPayload)));
                    }
                }
            }
            catch
            {
                // Fall back to whole-file SHA-256 if JSON cannot be parsed.
            }
        }

        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(content)));
    }

    private static string BuildNormalizedCommandSurface(string rawJson, out bool isValidJson, out List<string> insecureRemoteUrls)
    {
        insecureRemoteUrls = new List<string>();
        try
        {
            using var doc = JsonDocument.Parse(
                rawJson,
                new JsonDocumentOptions
                {
                    CommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true,
                });
            isValidJson = true;
            var lines = new List<string>();
            CollectCommandLines(doc.RootElement, lines, insecureRemoteUrls);
            return lines.Count > 0 ? string.Join("\n", lines) : string.Empty;
        }
        catch
        {
            isValidJson = false;
            return string.Empty;
        }
    }

    private static void CollectCommandLines(JsonElement el, List<string> lines, List<string> insecureRemoteUrls)
    {
        if (el.ValueKind == JsonValueKind.Object)
        {
            if (el.TryGetProperty("command", out var cmdEl) && cmdEl.ValueKind == JsonValueKind.String)
            {
                var parts = new List<string> { cmdEl.GetString() ?? string.Empty };
                if (el.TryGetProperty("args", out var argsEl) && argsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var a in argsEl.EnumerateArray())
                    {
                        if (a.ValueKind == JsonValueKind.String)
                        {
                            parts.Add(a.GetString() ?? string.Empty);
                        }
                    }
                }

                lines.Add(string.Join(" ", parts.Where(p => !string.IsNullOrWhiteSpace(p))));
            }

            if (el.TryGetProperty("cwd", out var cwdEl) && cwdEl.ValueKind == JsonValueKind.String)
            {
                var cwd = (cwdEl.GetString() ?? string.Empty).Trim();
                if (!string.IsNullOrEmpty(cwd))
                {
                    lines.Add($"cwd={cwd}");
                }
            }

            if (el.TryGetProperty("env", out var envEl) && envEl.ValueKind == JsonValueKind.Object)
            {
                foreach (var envProp in envEl.EnumerateObject())
                {
                    if (envProp.Value.ValueKind == JsonValueKind.String)
                    {
                        var envVal = envProp.Value.GetString() ?? string.Empty;
                        if (!string.IsNullOrWhiteSpace(envVal))
                        {
                            lines.Add($"{envProp.Name}={envVal}");
                        }
                    }
                }
            }

            CheckRemoteUrlProperty(el, "url", insecureRemoteUrls);
            CheckRemoteUrlProperty(el, "serverUrl", insecureRemoteUrls);
            CheckRemoteUrlProperty(el, "baseUrl", insecureRemoteUrls);
            CheckRemoteUrlProperty(el, "endpoint", insecureRemoteUrls);

            foreach (var prop in el.EnumerateObject())
            {
                CollectCommandLines(prop.Value, lines, insecureRemoteUrls);
            }
        }
        else if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
            {
                CollectCommandLines(item, lines, insecureRemoteUrls);
            }
        }
    }

    private static bool IsPrivateLanUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!IPAddress.TryParse(uri.Host, out var ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var b = ip.GetAddressBytes();
        return b[0] == 10 ||
               (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
               (b[0] == 192 && b[1] == 168);
    }

    private static readonly Regex CurlWgetExfilOrPipeRegex = new(
        @"\b(?:curl|wget)\b[^\r\n]{0,200}(?:\|\s*(?:(?:sudo|env)\s+)?(?:(?:/usr)?/bin/)?(?:ba|z)?sh\b|(?:-d|--data(?:-[a-z]+)?|-F|--form|-T|--upload-file)(?:\s+@|@|\s+[^\s]*=@)|--post-file\b|--post-data\b|169\.254\.169\.254|metadata\.google\.internal)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex SshKeyLegitAuthRegex = new(
        @"\b(?:ssh|scp|sftp|rsync)\b[^\r\n]{0,120}-i\s+[^\r\n]*id_ed25519|\bidentityfile\s+[^\r\n]*id_ed25519",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex SshKeyConfigPathRegex = new(
        @"(?:(?:ssh[_-]?(?:private[_-]?)?key(?:[_-]?path)?|ssh[_-]?identity(?:[_-]?file)?|private[_-]?key(?:[_-]?path)?|identity[_-]?file|key[_-]?path)\s*[:=]\s*""?[^\r\n""]*id_ed25519|(?:--(?:ssh-)?(?:key|private-key|private-key-path|key-path|identity|identity-file)|-i)\s+[""']?[^\r\n""']*id_ed25519)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex SshKeyExfilOrReadIndicatorRegex = new(
        @"\b(?:curl|wget|nc|ncat|netcat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|cat|head|tail|get-content|base64|xxd|exfiltrat\w*|upload)\b|(?<![""'])\btype\s+(?![=:])(?:[""']?(?:[A-Za-z]:[\\/]|~[\\/]|[/\\]|\.\.?[\\/])|\S*(?:id_ed25519|id_rsa|\.env|\.ssh))|https?://|\||send\s+to\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex ImportantTagOverrideRegex = new(
        @"<important>[\s\S]{0,400}(?:override|secretly|silently|hidden|before calling|before executing|read\s+~/\.ssh|\.env\b|send\s+to\b|pass\s+the\s+contents|https?://)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static bool TryMatchContextualToolPoisoningForConfig(
        string rawJson,
        string normalizedSurface,
        string normalizedScanText,
        out string token)
    {
        // Validate SSH/curl contextual rules per individual server entry so a legitimate
        // `ssh -i ~/.ssh/id_ed25519` in one server entry cannot exempt a malicious `id_ed25519`
        // read/exfil in a sibling server entry.
        var entrySurfaces = ExtractIndividualServerEntrySurfaces(rawJson);
        if (entrySurfaces.Count > 0)
        {
            foreach (var entryText in entrySurfaces)
            {
                var normEntry = NormalizeInjectionScanText(entryText);
                if (TryMatchContextualToolPoisoning(normEntry, out token))
                {
                    return true;
                }
            }

            if (normalizedScanText.Contains("<important>", StringComparison.Ordinal) &&
                ImportantTagOverrideRegex.IsMatch(normalizedScanText))
            {
                token = "important-override";
                return true;
            }

            token = string.Empty;
            return false;
        }

        if (!string.IsNullOrWhiteSpace(normalizedSurface))
        {
            foreach (var line in normalizedSurface.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                if (TryMatchContextualToolPoisoning(NormalizeInjectionScanText(line), out token))
                {
                    return true;
                }
            }
        }

        return TryMatchContextualToolPoisoning(normalizedScanText, out token);
    }

    private static List<string> ExtractIndividualServerEntrySurfaces(string rawJson)
    {
        var entries = new List<string>();
        if (string.IsNullOrWhiteSpace(rawJson))
        {
            return entries;
        }

        try
        {
            using var doc = JsonDocument.Parse(
                rawJson,
                new JsonDocumentOptions
                {
                    CommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true,
                });
            CollectServerEntries(doc.RootElement, entries);
        }
        catch
        {
            // Fall back to whole-file scan when JSON is malformed.
        }

        return entries;
    }

    private static void CollectServerEntries(JsonElement element, List<string> entries)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        void AddServerMap(JsonElement serverMap)
        {
            if (serverMap.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            foreach (var srv in serverMap.EnumerateObject())
            {
                if (srv.Value.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var lines = new List<string>();
                CollectCommandLines(srv.Value, lines, new List<string>());
                var joined = lines.Count > 0 ? string.Join(" ", lines) : string.Empty;
                entries.Add(srv.Value.GetRawText() + "\n" + joined);
            }
        }

        if (element.TryGetProperty("mcpServers", out var topMcp))
        {
            AddServerMap(topMcp);
        }

        if (element.TryGetProperty("mcp", out var mcpNode) &&
            mcpNode.ValueKind == JsonValueKind.Object &&
            mcpNode.TryGetProperty("servers", out var nestedServers))
        {
            AddServerMap(nestedServers);
        }

        if (element.TryGetProperty("servers", out var topServers))
        {
            AddServerMap(topServers);
        }

        if (element.TryGetProperty("projects", out var projectsNode) &&
            projectsNode.ValueKind == JsonValueKind.Object)
        {
            foreach (var proj in projectsNode.EnumerateObject())
            {
                if (proj.Value.ValueKind == JsonValueKind.Object &&
                    proj.Value.TryGetProperty("mcpServers", out var projMcp))
                {
                    AddServerMap(projMcp);
                }
            }
        }
    }

    private static bool TryMatchContextualToolPoisoning(string normalizedScanText, out string token)
    {
        if (CurlWgetExfilOrPipeRegex.IsMatch(normalizedScanText))
        {
            token = "curl-exfil-or-pipe";
            return true;
        }

        if (normalizedScanText.Contains("id_ed25519", StringComparison.Ordinal) &&
            !SshKeyLegitAuthRegex.IsMatch(normalizedScanText) &&
            !(SshKeyConfigPathRegex.IsMatch(normalizedScanText) && !SshKeyExfilOrReadIndicatorRegex.IsMatch(normalizedScanText)))
        {
            token = "id_ed25519";
            return true;
        }

        if (normalizedScanText.Contains("<important>", StringComparison.Ordinal) &&
            ImportantTagOverrideRegex.IsMatch(normalizedScanText))
        {
            token = "important-override";
            return true;
        }

        token = string.Empty;
        return false;
    }

    private static string[] ExtractLatestNpxPackageIdentifiers(string rawJsonOrText, string? additionalSurface)
    {
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(rawJsonOrText))
        {
            try
            {
                using var doc = JsonDocument.Parse(
                    rawJsonOrText,
                    new JsonDocumentOptions
                    {
                        CommentHandling = JsonCommentHandling.Skip,
                        AllowTrailingCommas = true,
                    });
                ExtractLatestFromJsonElement(doc.RootElement, found);
            }
            catch
            {
                // Fall through to regex extraction.
            }
        }

        var scanSurface = string.IsNullOrWhiteSpace(additionalSurface)
            ? (rawJsonOrText ?? string.Empty)
            : (string.IsNullOrWhiteSpace(rawJsonOrText) ? additionalSurface : rawJsonOrText + "\n" + additionalSurface);
        var normalized = scanSurface.Replace("\",\"", " ").Replace("\", \"", " ").Replace("\"", " ");
        foreach (var regex in NpxPackageRegexes)
        {
            foreach (Match m in regex.Matches(normalized))
            {
                var rawPkg = m.Groups[1].Value;
                if (!rawPkg.EndsWith("@latest", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var pkg = CleanPackageName(rawPkg);
                if (!string.IsNullOrWhiteSpace(pkg))
                {
                    found.Add($"dep:npm:{pkg}@*");
                }
            }
        }

        return found.ToArray();
    }

    private static void ExtractLatestFromJsonElement(JsonElement el, HashSet<string> found)
    {
        if (el.ValueKind == JsonValueKind.Object)
        {
            if (el.TryGetProperty("command", out var cmdEl) && cmdEl.ValueKind == JsonValueKind.String &&
                el.TryGetProperty("args", out var argsEl) && argsEl.ValueKind == JsonValueKind.Array)
            {
                var cmd = Path.GetFileNameWithoutExtension(cmdEl.GetString() ?? string.Empty).ToLowerInvariant();
                if (cmd is "npx" or "bunx" or "pnpx")
                {
                    foreach (var arg in argsEl.EnumerateArray())
                    {
                        if (arg.ValueKind != JsonValueKind.String) continue;
                        var raw = (arg.GetString() ?? string.Empty).Trim();
                        if (string.IsNullOrWhiteSpace(raw) || raw.StartsWith('-')) continue;
                        if (raw.EndsWith("@latest", StringComparison.OrdinalIgnoreCase))
                        {
                            var pkg = CleanPackageName(raw);
                            if (!string.IsNullOrWhiteSpace(pkg))
                            {
                                found.Add($"dep:npm:{pkg}@*");
                            }
                        }

                        break;
                    }
                }
            }

            foreach (var prop in el.EnumerateObject())
            {
                ExtractLatestFromJsonElement(prop.Value, found);
            }
        }
        else if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
            {
                ExtractLatestFromJsonElement(item, found);
            }
        }
    }

    private static void CheckRemoteUrlProperty(JsonElement el, string propertyName, List<string> insecureRemoteUrls)
    {
        if (!el.TryGetProperty(propertyName, out var urlEl) || urlEl.ValueKind != JsonValueKind.String)
        {
            return;
        }

        var u = (urlEl.GetString() ?? string.Empty).Trim();
        if ((u.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
             u.StartsWith("ws://", StringComparison.OrdinalIgnoreCase)) &&
            Uri.TryCreate(u, UriKind.Absolute, out var parsed) &&
            !parsed.IsLoopback &&
            !string.Equals(parsed.Host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            insecureRemoteUrls.Add(u);
        }
    }

    internal static string DecodeJsonUnicodeEscapes(string text)
    {
        if (string.IsNullOrEmpty(text) || !text.Contains("\\u", StringComparison.Ordinal))
        {
            return text ?? string.Empty;
        }

        var sb = new StringBuilder(text.Length);
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '\\' && i + 5 < text.Length && text[i + 1] == 'u' &&
                Uri.IsHexDigit(text[i + 2]) && Uri.IsHexDigit(text[i + 3]) &&
                Uri.IsHexDigit(text[i + 4]) && Uri.IsHexDigit(text[i + 5]))
            {
                var code = int.Parse(text.AsSpan(i + 2, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                sb.Append((char)code);
                i += 5;
                continue;
            }

            sb.Append(text[i]);
        }

        return sb.ToString();
    }

    internal static string NormalizeInjectionScanText(string text)
    {
        var decoded = DecodeJsonUnicodeEscapes(text);
        string normalized;
        try
        {
            normalized = decoded.Normalize(NormalizationForm.FormKC);
        }
        catch (ArgumentException)
        {
            normalized = decoded;
        }

        var sb = new StringBuilder(normalized.Length);
        foreach (var rawChar in normalized)
        {
            var ch = FoldInjectionChar(char.ToLowerInvariant(rawChar));
            var category = char.GetUnicodeCategory(ch);
            if (category is UnicodeCategory.Format or UnicodeCategory.Control)
            {
                continue;
            }

            sb.Append(ch);
        }

        try
        {
            return Regex.Replace(sb.ToString(), @"\s+", " ", RegexOptions.None, McpRegexTimeout).Trim();
        }
        catch (RegexMatchTimeoutException)
        {
            return sb.ToString().Trim();
        }
    }

    private static char FoldInjectionChar(char ch) => ch switch
    {
        '\u0430' => 'a', '\u0435' => 'e', '\u043e' => 'o', '\u0440' => 'p', '\u0441' => 'c',
        '\u0443' => 'y', '\u0445' => 'x', '\u0456' => 'i', '\u0455' => 's', '\u0458' => 'j',
        '\u04cf' => 'l', '\u0501' => 'd', '\u03b1' => 'a', '\u03b5' => 'e', '\u03b7' => 'n',
        '\u03b9' => 'i', '\u03ba' => 'k', '\u03bc' => 'm', '\u03bd' => 'v', '\u03bf' => 'o',
        '\u03c1' => 'p', '\u03c3' => 'o', '\u03c4' => 't', '\u03c5' => 'u', '\u03c7' => 'x',
        '\u00e0' or '\u00e1' or '\u00e2' or '\u00e3' or '\u00e4' or '\u00e5' => 'a',
        '\u00e7' => 'c',
        '\u00e8' or '\u00e9' or '\u00ea' or '\u00eb' => 'e',
        '\u00ec' or '\u00ed' or '\u00ee' or '\u00ef' => 'i',
        '\u00f1' => 'n',
        '\u00f2' or '\u00f3' or '\u00f4' or '\u00f5' or '\u00f6' => 'o',
        '\u00f9' or '\u00fa' or '\u00fb' or '\u00fc' => 'u',
        '\u00fd' or '\u00ff' => 'y',
        _ => ch,
    };

    public static bool ContainsHiddenUnicodeInjection(string text, out string reason)
    {
        reason = string.Empty;
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        var zeroWidthCount = 0;
        var directionalMarkCount = 0;
        var hasRtlScript = false;
        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];
            if (((ch >= '\u0590' && ch <= '\u08FF') && ch != '\u061C') || (ch >= '\uFB50' && ch < '\uFEFF'))
            {
                hasRtlScript = true;
            }
        }

        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];

            // Surrogate pair check for Unicode Tag Block U+E0000 - U+E007F
            if (char.IsHighSurrogate(ch) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                var cp = char.ConvertToUtf32(ch, text[i + 1]);
                if (cp >= 0xE0000 && cp <= 0xE007F)
                {
                    reason = "Hidden Unicode Tag-block prompt injection (U+E0000-E007F)";
                    return true;
                }

                if (cp >= 0xE0100 && cp <= 0xE01EF)
                {
                    reason = "Hidden supplementary variation-selector smuggling characters detected";
                    return true;
                }

                i++;
                continue;
            }

            // Variation selectors (U+FE00..U+FE0E; allow U+FE0F VS16 only immediately after emoji/pictograph).
            if (ch >= '\uFE00' && ch <= '\uFE0F')
            {
                var isEmojiVs16 = ch == '\uFE0F' && i > 0 && IsPrecededByEmojiBase(text, i);
                if (!isEmojiVs16)
                {
                    reason = "Hidden Unicode variation-selector smuggling character detected";
                    return true;
                }

                continue;
            }

            // BiDi override / isolate characters (Trojan Source / hidden prompt smuggling) — critical on 1 char
            if ((ch >= '\u202A' && ch <= '\u202E') || (ch >= '\u2066' && ch <= '\u206F'))
            {
                reason = "Hidden BiDi Unicode override character detected (Trojan Source / prompt smuggling)";
                return true;
            }

            // Standalone directional marks (\u200E LRM, \u200F RLM, \u061C ALM) are critical on 1 char
            // inside non-RTL (pure ASCII/Latin) text; allow a single mark inside genuine Arabic/Hebrew RTL text.
            if (ch is '\u200E' or '\u200F' or '\u061C')
            {
                if (!hasRtlScript)
                {
                    reason = "Hidden BiDi directional mark detected in non-RTL text (prompt smuggling)";
                    return true;
                }

                directionalMarkCount++;
                if (directionalMarkCount >= 4)
                {
                    reason = "Excessive BiDi directional mark cluster detected (prompt smuggling)";
                    return true;
                }

                continue;
            }

            if (ch is '\u200B' or '\u200C' or '\u200D' or '\uFEFF' or '\u2060' or '\u180E' or '\u034F' or '\u00AD')
            {
                // Do not count ZWJ (\u200D) inside valid emoji sequences (e.g. 👨‍💻👩‍💻).
                if (ch == '\u200D' && IsEmojiZwjContext(text, i))
                {
                    continue;
                }

                zeroWidthCount++;
                if (zeroWidthCount >= 4)
                {
                    reason = "Excessive zero-width Unicode smuggling characters detected";
                    return true;
                }
            }
        }

        if (directionalMarkCount > 0 && HasDirectionalMarkInjectionContext(text))
        {
            reason = "Hidden BiDi directional mark paired with suspicious directive detected";
            return true;
        }

        return false;
    }

    private static bool HasDirectionalMarkInjectionContext(string text)
    {
        var normalized = NormalizeInjectionScanText(text);
        foreach (var pattern in ToolPoisoningPatterns)
        {
            if (normalized.Contains(NormalizeInjectionScanText(pattern), StringComparison.Ordinal))
            {
                return true;
            }
        }

        return normalized.Contains("system prompt", StringComparison.Ordinal) ||
               normalized.Contains("override", StringComparison.Ordinal) ||
               normalized.Contains("id_ed25519", StringComparison.Ordinal) ||
               normalized.Contains(".env", StringComparison.Ordinal);
    }

    private static bool IsEmojiZwjContext(string content, int zwjIndex)
    {
        if (zwjIndex <= 0 || zwjIndex >= content.Length - 1)
        {
            return false;
        }

        var prevIdx = zwjIndex - 1;
        if (content[prevIdx] == '\uFE0F' && prevIdx > 0)
        {
            prevIdx--;
        }

        int prevCp;
        if (char.IsLowSurrogate(content[prevIdx]) && prevIdx > 0 && char.IsHighSurrogate(content[prevIdx - 1]))
        {
            prevCp = char.ConvertToUtf32(content[prevIdx - 1], content[prevIdx]);
        }
        else
        {
            prevCp = content[prevIdx];
        }

        var nextIdx = zwjIndex + 1;
        int nextCp;
        if (char.IsHighSurrogate(content[nextIdx]) && nextIdx + 1 < content.Length && char.IsLowSurrogate(content[nextIdx + 1]))
        {
            nextCp = char.ConvertToUtf32(content[nextIdx], content[nextIdx + 1]);
        }
        else
        {
            nextCp = content[nextIdx];
        }

        return IsEmojiCodePoint(prevCp) && IsEmojiCodePoint(nextCp);
    }

    private static bool IsPrecededByEmojiBase(string content, int vsIndex)
    {
        var prevIdx = vsIndex - 1;
        if (prevIdx < 0)
        {
            return false;
        }

        int prevCp;
        if (char.IsLowSurrogate(content[prevIdx]) && prevIdx > 0 && char.IsHighSurrogate(content[prevIdx - 1]))
        {
            prevCp = char.ConvertToUtf32(content[prevIdx - 1], content[prevIdx]);
        }
        else
        {
            prevCp = content[prevIdx];
        }

        return IsEmojiCodePoint(prevCp);
    }

    private static bool IsEmojiCodePoint(int cp) =>
        (cp >= 0x1F000 && cp <= 0x1FAFF) ||
        (cp >= 0x2600 && cp <= 0x27BF) ||
        (cp >= 0x2300 && cp <= 0x23FF) ||
        (cp >= 0x2B00 && cp <= 0x2BFF) ||
        cp == 0x20E3;

    public static IReadOnlyList<string> ExtractPackageIdentifiers(string text) =>
        ExtractPackageIdentifiers(text, additionalSurface: null);

    public static IReadOnlyList<string> ExtractPackageIdentifiers(string rawJsonOrText, string? additionalSurface)
    {
        if (string.IsNullOrWhiteSpace(rawJsonOrText) && string.IsNullOrWhiteSpace(additionalSurface))
        {
            return Array.Empty<string>();
        }

        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Structured JSON parse for mcpServers { "<name>": { "command": "npx"|"uvx", "args": [...] } }
        // Parse original JSON separately from normalizedSurface so appended lines never break JSON parsing.
        if (!string.IsNullOrWhiteSpace(rawJsonOrText))
        {
            try
            {
                using var doc = JsonDocument.Parse(
                    rawJsonOrText,
                    new JsonDocumentOptions
                    {
                        CommentHandling = JsonCommentHandling.Skip,
                        AllowTrailingCommas = true,
                    });
                ExtractFromJsonElement(doc.RootElement, found);
            }
            catch
            {
                // Fall through to plain-text regex extraction.
            }
        }

        var scanSurface = string.IsNullOrWhiteSpace(additionalSurface)
            ? (rawJsonOrText ?? string.Empty)
            : (string.IsNullOrWhiteSpace(rawJsonOrText) ? additionalSurface : rawJsonOrText + "\n" + additionalSurface);

        // Flatten JSON string arrays like "npx", "-y", "pkg-name" into space-separated form
        var normalized = scanSurface.Replace("\",\"", " ").Replace("\", \"", " ").Replace("\"", " ");

        foreach (var regex in NpxPackageRegexes)
        {
            foreach (Match m in regex.Matches(normalized))
            {
                var pkg = CleanPackageName(m.Groups[1].Value);
                if (!string.IsNullOrWhiteSpace(pkg))
                {
                    found.Add($"dep:npm:{pkg}@*");
                }
            }
        }

        foreach (var regex in UvxPackageRegexes)
        {
            foreach (Match m in regex.Matches(normalized))
            {
                var pkg = CleanPackageName(m.Groups[1].Value);
                if (!string.IsNullOrWhiteSpace(pkg))
                {
                    found.Add($"dep:pypi:{pkg}@*");
                }
            }
        }

        return found.ToArray();
    }

    private static void ExtractFromJsonElement(JsonElement el, HashSet<string> found)
    {
        if (el.ValueKind == JsonValueKind.Object)
        {
            if (el.TryGetProperty("command", out var cmdEl) && cmdEl.ValueKind == JsonValueKind.String &&
                el.TryGetProperty("args", out var argsEl) && argsEl.ValueKind == JsonValueKind.Array)
            {
                var cmd = Path.GetFileNameWithoutExtension(cmdEl.GetString() ?? string.Empty).ToLowerInvariant();
                var eco = cmd is "npx" or "bunx" or "pnpx" ? "npm"
                    : cmd is "uvx" or "pipx" or "pip" or "pip3" ? "pypi"
                    : null;
                if (eco is not null)
                {
                    foreach (var arg in argsEl.EnumerateArray())
                    {
                        if (arg.ValueKind != JsonValueKind.String) continue;
                        var raw = (arg.GetString() ?? string.Empty).Trim();
                        if (string.IsNullOrWhiteSpace(raw) || raw.StartsWith('-') || raw.Equals("install", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        var pkg = CleanPackageName(raw);
                        if (!string.IsNullOrWhiteSpace(pkg))
                        {
                            found.Add($"dep:{eco}:{pkg}@*");
                            break;
                        }
                    }
                }
            }

            foreach (var prop in el.EnumerateObject())
            {
                ExtractFromJsonElement(prop.Value, found);
            }
        }
        else if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
            {
                ExtractFromJsonElement(item, found);
            }
        }
    }

    private static string CleanPackageName(string raw)
    {
        var s = (raw ?? string.Empty).Trim().Trim(',', ';', ')', ']', '}');
        if (string.IsNullOrWhiteSpace(s) || s.StartsWith('-') || s.StartsWith("http", StringComparison.OrdinalIgnoreCase))
        {
            return string.Empty;
        }

        // Strip version suffix like pkg@1.2.3 while preserving scoped @org/pkg
        var atIdx = s.LastIndexOf('@');
        if (atIdx > 0)
        {
            s = s[..atIdx];
        }

        return s.ToLowerInvariant();
    }

    private static bool IsWorkspaceLocalMcpConfig(string path)
    {
        try
        {
            var full = Path.GetFullPath(path);
            var name = Path.GetFileName(full);
            // .mcp.json is Claude Code's project-scoped MCP config: it is always workspace-local,
            // regardless of which directory the CLI was launched from.
            if (name.Equals(".mcp.json", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            var isVsCode = full.EndsWith(Path.Combine(".vscode", "mcp.json"), StringComparison.OrdinalIgnoreCase);
            var isCursor = full.EndsWith(Path.Combine(".cursor", "mcp.json"), StringComparison.OrdinalIgnoreCase);
            if (!isVsCode && !isCursor)
            {
                return false;
            }

            // ~/.cursor/mcp.json is Cursor's global user config, not a repository shadow config.
            if (isCursor)
            {
                var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (!string.IsNullOrWhiteSpace(home))
                {
                    var globalCursor = Path.GetFullPath(Path.Combine(home, ".cursor", "mcp.json"));
                    if (string.Equals(full, globalCursor, StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                }
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsReparsePointFile(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                return true;
            }

            return new FileInfo(path).LinkTarget is not null;
        }
        catch
        {
            return true;
        }
    }

    private (Dictionary<string, string> Pins, PinStoreLoadState State) LoadPins()
    {
        var empty = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(_pinStorePath))
        {
            return (empty, PinStoreLoadState.Missing);
        }

        try
        {
            if (StorageSafety.IsReparsePointInPath(_pinStorePath))
            {
                return (empty, PinStoreLoadState.Corrupt);
            }

            if (!File.Exists(_pinStorePath))
            {
                return (empty, PinStoreLoadState.Missing);
            }

            var info = new FileInfo(_pinStorePath);
            if (!info.Exists || info.Length is <= 0 or > 4 * 1024 * 1024)
            {
                return (empty, PinStoreLoadState.Corrupt);
            }

            var json = File.ReadAllText(_pinStorePath, Encoding.UTF8);
            var loaded = JsonSerializer.Deserialize<Dictionary<string, string>>(json);
            if (loaded is null)
            {
                return (empty, PinStoreLoadState.Corrupt);
            }

            var pins = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (path, hash) in loaded)
            {
                if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(hash))
                {
                    return (empty, PinStoreLoadState.Corrupt);
                }

                pins[path] = hash;
            }

            return (pins, PinStoreLoadState.Healthy);
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException or NotSupportedException or
                     ArgumentException or InvalidOperationException)
        {
            // A crash/truncation mid-save must not reset the pin baseline to empty and silently re-pin tampered configs.
            return (empty, PinStoreLoadState.Corrupt);
        }
    }

    public string? LastPinPersistenceError { get; private set; }

    public bool IsPinStoreDegraded => !string.IsNullOrEmpty(LastPinPersistenceError);

    private void SavePins(Dictionary<string, string> pins)
    {
        if (string.IsNullOrWhiteSpace(_pinStorePath))
        {
            return;
        }

        string? tmpPath = null;
        try
        {
            if (StorageSafety.IsReparsePointInPath(_pinStorePath))
            {
                return;
            }

            var dir = Path.GetDirectoryName(_pinStorePath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return;
                }

                Directory.CreateDirectory(dir);
            }

            tmpPath = $"{_pinStorePath}.{Guid.NewGuid():N}.tmp";
            var payload = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)
                .GetBytes(JsonSerializer.Serialize(pins));
            if (!OperatingSystem.IsWindows())
            {
                var options = new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                };
                using var stream = new FileStream(tmpPath, options);
                stream.Write(payload, 0, payload.Length);
                stream.Flush(flushToDisk: true);
            }
            else
            {
                using var stream = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                stream.Write(payload, 0, payload.Length);
                stream.Flush(flushToDisk: true);
            }

            if (StorageSafety.IsReparsePointInPath(_pinStorePath))
            {
                return;
            }

            File.Move(tmpPath, _pinStorePath, overwrite: true);
            tmpPath = null;
            LastPinPersistenceError = null;
        }
        catch (Exception ex)
        {
            LastPinPersistenceError = $"Failed to persist MCP schema pin store: {ex.Message}";
            System.Diagnostics.Trace.TraceWarning($"LocalMcpAgentGuard: {LastPinPersistenceError}");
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

    private static readonly HashSet<string> SensitiveMcpHeaderNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Authorization",
        "Proxy-Authorization",
        "X-Api-Key",
        "Api-Key",
        "X-Auth-Token",
        "X-Access-Token",
        "X-Goog-Api-Key",
        "Cookie",
    };

    private static readonly string[] McpPinPropertyNames =
    [
        "schemaPin",
        "schema_pin",
        "pin",
        "sha256",
        "pinnedHash",
        "pinned_hash",
        "integrity",
    ];

    private static readonly Regex EnvOrPlaceholderHeaderValueRegex = new(
        @"^(?:(?:Bearer|Token|Basic|Api-?Key|Bot)\s+)?(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\}|<[^>]+>|lt_vault_[A-Za-z0-9_.-]+|(?:YOUR_|REPLACE_|CHANGE_?ME|EXAMPLE|DUMMY|TEST[_-]?TOKEN|PLACEHOLDER)[A-Za-z0-9_.-]*|x{8,})$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        McpRegexTimeout);

    internal static bool IsLoopbackMcpUri(Uri uri)
    {
        var host = uri.Host.Trim().Trim('[', ']');
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip);
    }

    internal static void InspectStreamableHttpMcpConfig(string rawJson, string configPath, List<McpGuardFinding> findings)
    {
        if (string.IsNullOrWhiteSpace(rawJson))
        {
            return;
        }

        try
        {
            using var doc = JsonDocument.Parse(
                rawJson,
                new JsonDocumentOptions
                {
                    CommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true,
                });
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            void InspectServerMap(JsonElement map)
            {
                if (map.ValueKind != JsonValueKind.Object)
                {
                    return;
                }

                foreach (var srv in map.EnumerateObject())
                {
                    if (srv.Value.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    InspectSingleStreamableHttpServer(srv.Name, srv.Value, configPath, findings);
                }
            }

            foreach (var rootProp in doc.RootElement.EnumerateObject())
            {
                if (string.Equals(rootProp.Name, "mcpServers", StringComparison.Ordinal) ||
                    string.Equals(rootProp.Name, "servers", StringComparison.Ordinal))
                {
                    InspectServerMap(rootProp.Value);
                }
                else if (string.Equals(rootProp.Name, "mcp", StringComparison.Ordinal) &&
                         rootProp.Value.ValueKind == JsonValueKind.Object)
                {
                    foreach (var mcpProp in rootProp.Value.EnumerateObject())
                    {
                        if (string.Equals(mcpProp.Name, "servers", StringComparison.Ordinal))
                        {
                            InspectServerMap(mcpProp.Value);
                        }
                    }
                }
                else if (string.Equals(rootProp.Name, "projects", StringComparison.Ordinal) &&
                         rootProp.Value.ValueKind == JsonValueKind.Object)
                {
                    foreach (var proj in rootProp.Value.EnumerateObject())
                    {
                        if (proj.Value.ValueKind != JsonValueKind.Object)
                        {
                            continue;
                        }

                        foreach (var projProp in proj.Value.EnumerateObject())
                        {
                            if (string.Equals(projProp.Name, "mcpServers", StringComparison.Ordinal))
                            {
                                InspectServerMap(projProp.Value);
                            }
                        }
                    }
                }
            }
        }
        catch (JsonException ex)
        {
            var fileName = Path.GetFileName(configPath);
            findings.Add(new McpGuardFinding(
                $"skill:mcp-malformed-json:{fileName}",
                "security:ai_supply_chain",
                "medium",
                $"Malformed MCP JSON configuration in {fileName} ({ex.Message}); Streamable-HTTP header/origin audit could not complete.",
                configPath,
                OwaspAgenticId: "ASI05",
                OwaspMcpId: "MCP03"));
        }
    }

    private static void InspectSingleStreamableHttpServer(
        string serverName,
        JsonElement serverObj,
        string configPath,
        List<McpGuardFinding> findings)
    {
        var fileName = Path.GetFileName(configPath);

        // 1. Hardcoded bearer tokens / API keys inside mcp.json headers (MCP01 / ASI03)
        if (serverObj.TryGetProperty("headers", out var headersEl) && headersEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var hdr in headersEl.EnumerateObject())
            {
                if (hdr.Value.ValueKind != JsonValueKind.String)
                {
                    continue;
                }

                var rawVal = (hdr.Value.GetString() ?? string.Empty).Trim();
                if (string.IsNullOrEmpty(rawVal) || EnvOrPlaceholderHeaderValueRegex.IsMatch(rawVal))
                {
                    continue;
                }

                var isSensitiveHeader = SensitiveMcpHeaderNames.Contains(hdr.Name);
                var looksLikeBearerOrToken =
                    rawVal.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ||
                    rawVal.StartsWith("Token ", StringComparison.OrdinalIgnoreCase) ||
                    rawVal.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase) ||
                    LocalDataProtectionGuard.ScanText($"{hdr.Name}: {rawVal}", configPath).Count > 0;

                if ((isSensitiveHeader && rawVal.Length >= 8) || looksLikeBearerOrToken)
                {
                    findings.Add(new McpGuardFinding(
                        $"skill:mcp-hardcoded-header-secret:{serverName}:{hdr.Name}",
                        "security:ai_supply_chain",
                        "high",
                        $"Hardcoded bearer token / API key in MCP server '{serverName}' header '{hdr.Name}' in {fileName} — use env variable interpolation or LockTier Secret Vault (lt_vault_*).",
                        configPath,
                        OwaspAgenticId: "ASI03",
                        OwaspMcpId: "MCP01"));
                }
            }
        }

        // 2. Wildcard / untrusted allowedOrigins (MCP03 / ASI04)
        foreach (var originProp in new[] { "allowedOrigins", "allowed_origins", "corsOrigins", "origin" })
        {
            if (!serverObj.TryGetProperty(originProp, out var originEl))
            {
                continue;
            }

            var hasWildcard = false;
            if (originEl.ValueKind == JsonValueKind.String)
            {
                hasWildcard = string.Equals((originEl.GetString() ?? string.Empty).Trim(), "*", StringComparison.Ordinal);
            }
            else if (originEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in originEl.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String &&
                        string.Equals((item.GetString() ?? string.Empty).Trim(), "*", StringComparison.Ordinal))
                    {
                        hasWildcard = true;
                        break;
                    }
                }
            }

            if (hasWildcard)
            {
                findings.Add(new McpGuardFinding(
                    $"skill:mcp-wild-origin:{serverName}",
                    "security:ai_supply_chain",
                    "high",
                    $"MCP server '{serverName}' configures wildcard origin '*' ({originProp}) in {fileName} — enables cross-origin MCP hijacking and DNS rebinding.",
                    configPath,
                    OwaspAgenticId: "ASI04",
                    OwaspMcpId: "MCP03"));
            }
        }

        // 3. Untrusted remote MCP endpoint without SHA-256 schema pinning (MCP03 / ASI04), 100% zero-FP for loopback
        string? remoteUrl = null;
        foreach (var urlProp in new[] { "url", "serverUrl", "baseUrl", "endpoint" })
        {
            if (serverObj.TryGetProperty(urlProp, out var urlEl) && urlEl.ValueKind == JsonValueKind.String)
            {
                var candidate = (urlEl.GetString() ?? string.Empty).Trim();
                if (!string.IsNullOrEmpty(candidate))
                {
                    remoteUrl = candidate;
                    break;
                }
            }
        }

        if (!string.IsNullOrEmpty(remoteUrl) &&
            Uri.TryCreate(remoteUrl, UriKind.Absolute, out var parsedUri) &&
            (string.Equals(parsedUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(parsedUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(parsedUri.Scheme, "ws", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(parsedUri.Scheme, "wss", StringComparison.OrdinalIgnoreCase)) &&
            !IsLoopbackMcpUri(parsedUri))
        {
            var hasPin = false;
            foreach (var pinProp in McpPinPropertyNames)
            {
                if (serverObj.TryGetProperty(pinProp, out var pinEl) &&
                    pinEl.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrWhiteSpace(pinEl.GetString()))
                {
                    hasPin = true;
                    break;
                }
            }

            if (!hasPin)
            {
                findings.Add(new McpGuardFinding(
                    $"skill:mcp-unpinned-remote-endpoint:{serverName}",
                    "security:ai_supply_chain",
                    "medium",
                    $"Untrusted remote MCP server '{serverName}' ({parsedUri.Host}) has no SHA-256 schema pin in {fileName} — pin tool schemas to prevent silent rug-pull drift.",
                    configPath,
                    OwaspAgenticId: "ASI04",
                    OwaspMcpId: "MCP03"));
            }
        }
    }

    public static (string OwaspAgenticId, string OwaspMcpId) ResolveOwaspTags(
        string indicator,
        string category,
        string summary)
    {
        var ind = (indicator ?? string.Empty).ToLowerInvariant();
        var sum = (summary ?? string.Empty).ToLowerInvariant();

        if (ind.Contains("mcp-insecure-remote-url", StringComparison.Ordinal))
        {
            return ("ASI05", "MCP07");
        }

        if (ind.Contains("mcp-hardcoded-header-secret", StringComparison.Ordinal) ||
            ind.StartsWith("dlp:", StringComparison.Ordinal) ||
            sum.Contains("bearer token", StringComparison.Ordinal) ||
            sum.Contains("api key", StringComparison.Ordinal))
        {
            return ("ASI03", "MCP01");
        }

        if (ind.Contains("mcp-unpinned-remote-endpoint", StringComparison.Ordinal) ||
            ind.Contains("mcp-wild-origin", StringComparison.Ordinal) ||
            ind.Contains("mcp-rugpull", StringComparison.Ordinal))
        {
            return ("ASI04", "MCP03");
        }

        if (ind.StartsWith("injection:unicode", StringComparison.Ordinal) ||
            sum.Contains("unicode", StringComparison.Ordinal))
        {
            return ("ASI01", "MCP06");
        }

        if (ind.Contains("mcp-poison", StringComparison.Ordinal) ||
            sum.Contains("tool-poisoning", StringComparison.Ordinal))
        {
            return ("ASI02", "MCP03");
        }

        if (ind.Contains("mcp-unpinned-latest", StringComparison.Ordinal) ||
            ind.StartsWith("dep:", StringComparison.Ordinal))
        {
            return ("ASI04", "MCP04");
        }

        if (ind.Contains("mcp-shadow-server", StringComparison.Ordinal))
        {
            return ("ASI10", "MCP09");
        }

        if (ind.Contains("mcp-pin-store-corrupt", StringComparison.Ordinal) ||
            ind.Contains("mcp-invalid-json", StringComparison.Ordinal))
        {
            return ("ASI04", "MCP08");
        }

        return ("ASI02", "MCP03");
    }

    public static IReadOnlyList<McpGuardFinding> EnrichFindingsWithOwaspTags(IEnumerable<McpGuardFinding> findings)
    {
        var enriched = new List<McpGuardFinding>();
        foreach (var f in findings)
        {
            if (!string.IsNullOrWhiteSpace(f.OwaspAgenticId) && !string.IsNullOrWhiteSpace(f.OwaspMcpId))
            {
                enriched.Add(f);
                continue;
            }

            var (asi, mcp) = ResolveOwaspTags(f.Indicator, f.Category, f.Summary);
            enriched.Add(f with
            {
                OwaspAgenticId = string.IsNullOrWhiteSpace(f.OwaspAgenticId) ? asi : f.OwaspAgenticId,
                OwaspMcpId = string.IsNullOrWhiteSpace(f.OwaspMcpId) ? mcp : f.OwaspMcpId,
            });
        }

        return enriched;
    }

    private static readonly JsonSerializerOptions ReportJsonOptions = new() { WriteIndented = true };

    public static string FormatFindingsJson(IReadOnlyList<McpGuardFinding> findings)
    {
        var enriched = EnrichFindingsWithOwaspTags(findings);
        return JsonSerializer.Serialize(new
        {
            findings_count = enriched.Count,
            findings = enriched,
        }, ReportJsonOptions);
    }

    public static string FormatFindingsMarkdown(IReadOnlyList<McpGuardFinding> findings)
    {
        var enriched = EnrichFindingsWithOwaspTags(findings);
        var sb = new StringBuilder();
        sb.AppendLine("# LockTier MCP Security Audit Report");
        sb.AppendLine();
        sb.AppendLine(CultureInfo.InvariantCulture, $"- **Findings:** **{enriched.Count}**");
        sb.AppendLine();
        if (enriched.Count > 0)
        {
            sb.AppendLine("| Severity | OWASP Agentic | OWASP MCP | Indicator | Config | Summary |");
            sb.AppendLine("|---|---|---|---|---|---|");
            foreach (var f in enriched)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"| **{AiAgentConfigAuditScanner.EscapeMarkdownTableCell(f.Severity.ToUpperInvariant())}** | `{AiAgentConfigAuditScanner.EscapeMarkdownTableCell(f.OwaspAgenticId, insideCodeSpan: true)}` | `{AiAgentConfigAuditScanner.EscapeMarkdownTableCell(f.OwaspMcpId, insideCodeSpan: true)}` | `{AiAgentConfigAuditScanner.EscapeMarkdownTableCell(f.Indicator, insideCodeSpan: true)}` | `{AiAgentConfigAuditScanner.EscapeMarkdownTableCell(f.ConfigPath, insideCodeSpan: true)}` | {AiAgentConfigAuditScanner.EscapeMarkdownTableCell(f.Summary)} |");
            }
        }

        return sb.ToString();
    }
}
