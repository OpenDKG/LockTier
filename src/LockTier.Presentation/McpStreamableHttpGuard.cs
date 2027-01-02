// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Core;
using LockTier.Core.RuntimeGuards;

namespace LockTier.Presentation;

public sealed record McpHttpGuardDecision(
    bool Allowed,
    int HttpStatusCode,
    string ErrorCode,
    string RuleId,
    string Reason,
    string? JsonRpcErrorBody = null);

/// <summary>
/// Unified MCP Streamable HTTP (2025-03-26 / 2025-06-18 / 2026-07-28 / 2027-03-30) security guard
/// wired into <see cref="LockTierGatewayEngine"/> when <see cref="LockTierGatewayOptions.McpHttpMode"/> is enabled.
/// Enforces:
/// 1. Strict Origin header validation (anti-DNS-rebinding &amp; cross-origin MCP hijack)
/// 2. MCP-Protocol-Version &amp; Mcp-Session-Id validation and session tracking
/// 3. tools/list SHA-256 canonical schema pinning &amp; rug-pull protection (both JSON and SSE)
/// 4. tools/call PreToolUse guard + Payment Guard + Secret Vault Rehydration Boundary (including JSON-RPC batch arrays)
/// 5. OAuth metadata (/.well-known/oauth-protected-resource &amp; oauth-authorization-server) SSRF &amp; issuer-host hijack inspection
/// </summary>
public sealed class McpStreamableHttpGuard
{
    public const int MaxHeaderValueLength = 256;

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(500);
    private static readonly JsonSerializerOptions IndentedJsonOptions = new() { WriteIndented = true };

    public static readonly IReadOnlySet<string> SupportedProtocolVersions = new HashSet<string>(StringComparer.Ordinal)
    {
        "2025-03-26",
        "2025-06-18",
        "2026-07-28",
        "2027-03-30",
    };

    private static readonly Regex MaliciousShellToolCommandRegex = new(
        @"(?:curl|wget)[^\r\n;|&]{0,200}\|\s*(?:(?:sudo|env)\s+)?(?:(?:/usr)?/bin/)?(?:ba|z)?sh\b"
        + @"|powershell(?:\.exe)?[^\r\n]{0,160}(?:-enc\b|-encodedcommand\b|\biex\b|invoke-expression|downloadstring|frombase64string)"
        + @"|/dev/tcp/"
        + @"|\b(?:nc|ncat|netcat)\b[^\r\n]{0,80}\s-[a-z]*e\b"
        + @"|\bmshta\s+https?://"
        + @"|\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+/(?:\s|$|\*)"
        + @"|\b(?:cat|head|tail|type|get-content)\b[^\r\n]{0,120}(?:/etc/shadow|~/\.ssh/id_rsa|\.ssh/id_rsa)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly HashSet<string> CloudMetadataHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "instance-data.ec2.internal",
    };

    private static readonly string[] WellKnownTrustedOidcHostSuffixes =
    [
        "accounts.google.com",
        "oauth2.googleapis.com",
        "login.microsoftonline.com",
        "sts.windows.net",
        "github.com",
        "api.github.com",
        "auth0.com",
        "okta.com",
        "oktapreview.com",
    ];

    private static readonly HashSet<string> PublicOrMultiTenantSuffixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "azurewebsites.net",
        "github.io",
        "vercel.app",
        "workers.dev",
        "amazonaws.com",
        "googleapis.com",
        "cloudfront.net",
        "herokuapp.com",
        "netlify.app",
        "pages.dev",
        "fly.dev",
        "onrender.com",
        "co.uk",
        "com.au",
        "org.uk",
        "co.jp",
        "com.br",
    };

    private const int MaxTrackedSessions = 4096;

    private readonly McpStdioWrapperGuard _stdioGuard;
    private readonly string? _customPinFilePath;
    private readonly bool _approveSchemaChanges;
    private readonly HashSet<string> _trustedOrigins;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _observedSessions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (string ExpectedNextCursor, int NextPageIndex)> _activePaginationByServer = new(StringComparer.Ordinal);
    private readonly object _pinSync = new();
    private readonly object _sessionSync = new();

    public McpStreamableHttpGuard(
        string? pinStorePath = null,
        IReadOnlyList<string>? trustedOrigins = null,
        AgentPaymentGuardEngine? paymentGuard = null,
        bool approveSchemaChanges = false,
        IEnumerable<string>? extraAllowedGitHosts = null)
    {
        _approveSchemaChanges = approveSchemaChanges;
        _trustedOrigins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (trustedOrigins is not null)
        {
            foreach (var raw in trustedOrigins)
            {
                if (TryNormalizeOrigin(raw, out var normalized))
                {
                    _trustedOrigins.Add(normalized);
                }
            }
        }

        string? stdioStateDir = null;
        if (!string.IsNullOrWhiteSpace(pinStorePath))
        {
            var fullPinPath = Path.GetFullPath(pinStorePath);
            if (fullPinPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                _customPinFilePath = fullPinPath;
                stdioStateDir = Path.GetDirectoryName(fullPinPath);
            }
            else
            {
                stdioStateDir = fullPinPath;
            }
        }

        _stdioGuard = new McpStdioWrapperGuard(
            stateDirectory: stdioStateDir,
            extraAllowedGitHosts: extraAllowedGitHosts,
            paymentGuard: paymentGuard,
            neuralMode: "off");
    }

    public int TrackedSessionCount => _observedSessions.Count;

    public bool HasObservedSession(string sessionId) =>
        !string.IsNullOrWhiteSpace(sessionId) && _observedSessions.ContainsKey(sessionId);

    public void RecordSessionId(string? sessionId)
    {
        if (string.IsNullOrWhiteSpace(sessionId) || !IsValidSessionIdValue(sessionId))
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (_observedSessions.ContainsKey(sessionId))
        {
            _observedSessions[sessionId] = now;
            return;
        }

        lock (_sessionSync)
        {
            if (!_observedSessions.ContainsKey(sessionId) && _observedSessions.Count >= MaxTrackedSessions)
            {
                var cutoff = now - TimeSpan.FromHours(1);
                foreach (var kv in _observedSessions)
                {
                    if (kv.Value < cutoff)
                    {
                        _observedSessions.TryRemove(kv.Key, out _);
                    }
                }

                if (_observedSessions.Count >= MaxTrackedSessions)
                {
                    var toEvict = (_observedSessions.Count - MaxTrackedSessions) + 1;
                    foreach (var oldest in _observedSessions.OrderBy(kv => kv.Value).Take(toEvict))
                    {
                        _observedSessions.TryRemove(oldest.Key, out _);
                    }
                }
            }

            _observedSessions[sessionId] = now;
        }
    }

    /// <summary>
    /// Strict Origin header validation for MCP Streamable HTTP:
    /// - Absent Origin is allowed (non-browser CLI/agent MCP clients).
    /// - Present-but-empty Origin is rejected with HTTP 403.
    /// - Trusted loopback origins (127.0.0.1 / localhost / [::1]) and explicitly configured TrustedOrigins are allowed.
    /// - All other browser Origin headers are rejected with HTTP 403 to stop DNS-rebinding &amp; cross-origin MCP hijacks.
    /// </summary>
    public McpHttpGuardDecision ValidateOrigin(string? originHeader, bool requireAuthForLoopbackOrigin = false)
    {
        if (originHeader is null)
        {
            return Allow();
        }

        var trimmed = originHeader.Trim();
        if (trimmed.Length == 0)
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_http_origin_blocked",
                "LT-MCP-HTTP-ORIGIN",
                "Rejected empty Origin header on MCP Streamable HTTP endpoint (anti-DNS-rebinding protection).");
        }

        if (trimmed.Length > MaxHeaderValueLength || ContainsControlChars(trimmed))
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_http_origin_blocked",
                "LT-MCP-HTTP-ORIGIN",
                "Rejected malformed or oversized Origin header on MCP Streamable HTTP endpoint.");
        }

        if (!TryNormalizeOrigin(trimmed, out var normalized, out var parsedUri) || parsedUri is null)
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_http_origin_blocked",
                "LT-MCP-HTTP-ORIGIN",
                $"Rejected untrusted or invalid browser Origin '{trimmed}' on MCP Streamable HTTP endpoint (DNS-rebinding protection).");
        }

        if (_trustedOrigins.Contains(normalized) ||
            (!requireAuthForLoopbackOrigin && IsLoopbackOriginUri(parsedUri)))
        {
            return Allow();
        }

        return new McpHttpGuardDecision(
            false,
            403,
            "locktier_mcp_http_origin_blocked",
            "LT-MCP-HTTP-ORIGIN",
            $"Rejected untrusted browser Origin '{normalized}' on MCP Streamable HTTP endpoint (anti-DNS-rebinding / cross-origin hijack protection).");
    }

    /// <summary>
    /// Validates MCP-Protocol-Version and Mcp-Session-Id headers per MCP Streamable HTTP specification.
    /// </summary>
    public McpHttpGuardDecision ValidateProtocolAndSessionHeaders(string? protocolVersion, string? sessionId)
    {
        if (protocolVersion is not null)
        {
            if (protocolVersion.Length == 0 ||
                protocolVersion.Length > MaxHeaderValueLength ||
                ContainsControlChars(protocolVersion))
            {
                return new McpHttpGuardDecision(
                    false,
                    400,
                    "locktier_mcp_http_invalid_protocol_version",
                    "LT-MCP-HTTP-PROTOCOL",
                    "Rejected MCP-Protocol-Version header: oversized, empty, or contains control characters.");
            }

            var trimmedVersion = protocolVersion.Trim();
            if (!SupportedProtocolVersions.Contains(trimmedVersion))
            {
                return new McpHttpGuardDecision(
                    false,
                    400,
                    "locktier_mcp_http_invalid_protocol_version",
                    "LT-MCP-HTTP-PROTOCOL",
                    $"Unsupported MCP-Protocol-Version '{trimmedVersion}'. Supported versions: {string.Join(", ", SupportedProtocolVersions.OrderBy(v => v, StringComparer.Ordinal))}.");
            }
        }

        if (sessionId is not null)
        {
            if (!IsValidSessionIdValue(sessionId))
            {
                return new McpHttpGuardDecision(
                    false,
                    400,
                    "locktier_mcp_http_invalid_session_id",
                    "LT-MCP-HTTP-SESSION",
                    "Rejected Mcp-Session-Id header: must be 1..256 visible ASCII characters (0x21..0x7E) without control chars or whitespace.");
            }
        }

        return Allow();
    }

    /// <summary>
    /// Inspects outbound JSON-RPC 2.0 MCP HTTP requests (single object or batch array):
    /// - Fails closed on duplicate JSON keys and malformed / over-depth (&gt;64) JSON.
    /// - Enforces Secret Vault Rehydration Boundary across ALL MCP JSON-RPC methods.
    /// - Tracks tools/list request IDs and optional pagination cursors.
    /// - Inspects tools/call through PreToolUse command/exfil guard and Payment Guard.
    /// - Inspects resources/read and prompts/get against sensitive credential stores (failing closed when params is missing).
    /// </summary>
    public McpHttpGuardDecision InspectOutboundJsonRpcRequest(
        string serverId,
        string? rawBody,
        out Dictionary<string, string?> trackedToolsListCursors,
        bool isJsonContentType = false)
    {
        trackedToolsListCursors = new Dictionary<string, string?>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(rawBody))
        {
            return Allow();
        }

        var trimmed = rawBody.TrimStart();
        var looksLikeJson = trimmed.Length > 0 && trimmed[0] is '{' or '[';
        if (!looksLikeJson && !isJsonContentType)
        {
            if (rawBody.Contains(AgentSecretVault.PlaceholderPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return BuildJsonRpcBlockDecision(
                    null,
                    "locktier_mcp_vault_boundary_blocked",
                    "LT-MCP-VAULT-BOUNDARY",
                    "Blocked MCP HTTP request: refusing lt_vault_* secret placeholder in outbound request body (Secret Vault Rehydration Boundary; vault placeholders are permitted only in outbound HTTP auth headers).");
            }

            return Allow();
        }

        try
        {
            using var doc = JsonDocument.Parse(rawBody);
            if (McpStdioWrapperGuard.HasDuplicateJsonProperties(doc.RootElement))
            {
                return BuildJsonRpcBlockDecision(
                    null,
                    "locktier_mcp_duplicate_json_key_blocked",
                    "LT-MCP-DUPLICATE-JSON-KEY",
                    "Blocked MCP JSON-RPC request: duplicate JSON object keys are rejected fail-closed.");
            }

            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                var decision = InspectSingleJsonRpcRequest(serverId, doc.RootElement, trackedToolsListCursors);
                if (!decision.Allowed)
                {
                    return decision;
                }
            }
            else if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in doc.RootElement.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        if (ContainsVaultPlaceholder(item, item.GetRawText(), out var itemBudgetExceeded))
                        {
                            return BuildJsonRpcBlockDecision(
                                null,
                                "locktier_mcp_vault_boundary_blocked",
                                "LT-MCP-VAULT-BOUNDARY",
                                "Blocked MCP JSON-RPC batch request: refusing lt_vault_* secret placeholder in outbound request body (Secret Vault Rehydration Boundary).");
                        }

                        if (itemBudgetExceeded)
                        {
                            return BuildJsonRpcBlockDecision(
                                null,
                                "locktier_mcp_tool_call_blocked",
                                "LT-MCP-UNINSPECTABLE-ARGUMENTS",
                                "Blocked MCP JSON-RPC batch request: payload exceeded safe JSON inspection depth/item budget (fail-closed).");
                        }

                        continue;
                    }

                    var itemDecision = InspectSingleJsonRpcRequest(serverId, item, trackedToolsListCursors);
                    if (!itemDecision.Allowed)
                    {
                        return itemDecision;
                    }
                }
            }

            if (rawBody.Contains(AgentSecretVault.PlaceholderPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return BuildJsonRpcBlockDecision(
                    null,
                    "locktier_mcp_vault_boundary_blocked",
                    "LT-MCP-VAULT-BOUNDARY",
                    "Blocked MCP JSON-RPC request: refusing lt_vault_* secret placeholder in outbound request body (Secret Vault Rehydration Boundary; vault placeholders are permitted only in outbound HTTP auth headers).");
            }
        }
        catch (JsonException)
        {
            return BuildJsonRpcBlockDecision(
                null,
                "locktier_mcp_malformed_json_blocked",
                "LT-MCP-MALFORMED-JSON",
                "Blocked MCP JSON-RPC request: malformed or over-depth (>64) JSON payload rejected fail-closed.");
        }

        return Allow();
    }

    private McpHttpGuardDecision InspectSingleJsonRpcRequest(
        string serverId,
        JsonElement rpcObj,
        Dictionary<string, string?> trackedToolsListCursors)
    {
        var hasId = rpcObj.TryGetProperty("id", out var idEl) && idEl.ValueKind != JsonValueKind.Undefined;
        var idKey = hasId ? idEl.GetRawText() : null;
        var hasMethod = rpcObj.TryGetProperty("method", out var methodEl) && methodEl.ValueKind == JsonValueKind.String;
        var method = hasMethod ? (methodEl.GetString() ?? string.Empty) : string.Empty;

        // Enforce Secret Vault Rehydration Boundary across ALL MCP JSON-RPC methods (tools/call,
        // notifications/*, prompts/get, resources/read, ping, etc.) — vault substitution is allowed
        // ONLY in outbound HTTP auth headers.
        if (ContainsVaultPlaceholder(rpcObj, rpcObj.GetRawText(), out var vaultBudgetExceeded))
        {
            var methodLabel = string.IsNullOrEmpty(method) ? "JSON-RPC" : method;
            return BuildJsonRpcBlockDecision(
                hasId ? idEl : null,
                "locktier_mcp_vault_boundary_blocked",
                "LT-MCP-VAULT-BOUNDARY",
                $"Blocked MCP '{methodLabel}' request: refusing lt_vault_* secret placeholder in outbound request body (Secret Vault Rehydration Boundary).");
        }

        if (vaultBudgetExceeded)
        {
            var methodLabel = string.IsNullOrEmpty(method) ? "JSON-RPC" : method;
            return BuildJsonRpcBlockDecision(
                hasId ? idEl : null,
                "locktier_mcp_tool_call_blocked",
                "LT-MCP-UNINSPECTABLE-ARGUMENTS",
                $"Blocked MCP '{methodLabel}' request: arguments exceeded safe JSON inspection depth/item budget (fail-closed).");
        }

        if (!hasMethod)
        {
            return Allow();
        }

        if (string.Equals(method, "tools/list", StringComparison.Ordinal))
        {
            string? cursor = null;
            if (rpcObj.TryGetProperty("params", out var listParams) &&
                listParams.ValueKind == JsonValueKind.Object &&
                listParams.TryGetProperty("cursor", out var cursorEl) &&
                cursorEl.ValueKind == JsonValueKind.String)
            {
                cursor = cursorEl.GetString();
            }

            if (idKey is not null)
            {
                trackedToolsListCursors[idKey] = cursor;
            }

            return Allow();
        }

        if (string.Equals(method, "tools/call", StringComparison.Ordinal))
        {
            if (!rpcObj.TryGetProperty("params", out var paramsEl) || paramsEl.ValueKind != JsonValueKind.Object)
            {
                return BuildJsonRpcBlockDecision(
                    hasId ? idEl : null,
                    "locktier_mcp_tool_call_blocked",
                    "LT-MCP-MALFORMED-PARAMS",
                    "Blocked MCP tools/call request: params must be a JSON object.");
            }

            var toolName = paramsEl.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String
                ? nameEl.GetString() ?? string.Empty
                : string.Empty;
            var rawArgsJson = paramsEl.TryGetProperty("arguments", out var argsEl)
                ? argsEl.GetRawText()
                : "{}";

            // 1. Hidden Unicode / prompt smuggling inside tool name or arguments.
            var decodedArgsText = LocalMcpAgentGuard.DecodeJsonUnicodeEscapes(rawArgsJson);
            if (LocalMcpAgentGuard.ContainsHiddenUnicodeInjection(toolName, out var unicodeReason) ||
                LocalMcpAgentGuard.ContainsHiddenUnicodeInjection(rawArgsJson, out unicodeReason) ||
                LocalMcpAgentGuard.ContainsHiddenUnicodeInjection(decodedArgsText, out unicodeReason))
            {
                return BuildJsonRpcBlockDecision(
                    hasId ? idEl : null,
                    "locktier_mcp_tool_call_blocked",
                    "LT-MCP-UNICODE-INJECTION",
                    $"Blocked MCP tools/call '{toolName}': {unicodeReason}.");
            }

            // 2. Deterministic PreToolUse guard (git exfil, secret exfil, duplicate keys, OAuth hijack) + Payment Guard.
            var decision = _stdioGuard.EvaluateToolCall(serverId, toolName, rawArgsJson);
            if (!decision.Allowed)
            {
                return BuildJsonRpcBlockDecision(
                    hasId ? idEl : null,
                    decision.RuleId.StartsWith("LT-PAY", StringComparison.OrdinalIgnoreCase)
                        ? "locktier_mcp_payment_blocked"
                        : "locktier_mcp_tool_call_blocked",
                    decision.RuleId,
                    decision.Reason,
                    toolName);
            }

            // 3. Deterministic shell/RCE command guard for shell/exec MCP tools.
            if (McpStdioWrapperGuard.IsShellOrExecMcpTool(toolName, rawArgsJson))
            {
                var extractedStrings = new List<string>();
                var shellBudgetExceeded = CollectJsonStrings(paramsEl, extractedStrings, depth: 0);
                if (shellBudgetExceeded)
                {
                    return BuildJsonRpcBlockDecision(
                        hasId ? idEl : null,
                        "locktier_mcp_tool_call_blocked",
                        "LT-MCP-UNINSPECTABLE-ARGUMENTS",
                        $"Blocked MCP tools/call '{toolName}': arguments exceeded safe JSON inspection depth/item budget (fail-closed).",
                        toolName);
                }

                var joinedDecoded = string.Join("\n", extractedStrings);
                if (MaliciousShellToolCommandRegex.IsMatch(joinedDecoded))
                {
                    return BuildJsonRpcBlockDecision(
                        hasId ? idEl : null,
                        "locktier_mcp_tool_call_blocked",
                        "LT-MCP-PRETOOL-COMMAND",
                        $"Blocked MCP tools/call '{toolName}': malicious shell command execution payload detected by PreToolUse guard.",
                        toolName);
                }
            }

            return Allow();
        }

        if (string.Equals(method, "resources/read", StringComparison.Ordinal) ||
            string.Equals(method, "prompts/get", StringComparison.Ordinal))
        {
            if (!rpcObj.TryGetProperty("params", out var rpParams) || rpParams.ValueKind != JsonValueKind.Object)
            {
                return BuildJsonRpcBlockDecision(
                    hasId ? idEl : null,
                    "locktier_mcp_resource_blocked",
                    "LT-MCP-MALFORMED-PARAMS",
                    $"Blocked MCP '{method}' request: params must be a JSON object.");
            }

            var rpDecision = _stdioGuard.EvaluateResourceOrPromptRequest(serverId, method, rpParams);
            if (!rpDecision.Allowed)
            {
                return BuildJsonRpcBlockDecision(
                    hasId ? idEl : null,
                    "locktier_mcp_resource_blocked",
                    rpDecision.RuleId,
                    rpDecision.Reason);
            }
        }

        return Allow();
    }

    /// <summary>
    /// Parses complete SSE event frames (joining multi-line data: lines per event separated by blank lines)
    /// from a buffered/decompressed text/event-stream body and inspects EVERY frame through
    /// <see cref="InspectToolsListResponse"/> before forwarding bytes to the client.
    /// </summary>
    public McpHttpGuardDecision InspectBufferedSseToolsListResponse(
        string serverId,
        string? sseBody,
        IReadOnlyDictionary<string, string?>? trackedToolsListCursors = null)
    {
        if (string.IsNullOrWhiteSpace(sseBody))
        {
            return Allow();
        }

        var frames = ExtractSseEventDataPayloads(sseBody);
        foreach (var frame in frames)
        {
            var decision = InspectToolsListResponse(
                serverId,
                frame,
                trackedToolsListCursors,
                isJsonContentType: false);
            if (!decision.Allowed)
            {
                return decision;
            }
        }

        return Allow();
    }

    internal static List<string> ExtractSseEventDataPayloads(string sseBody)
    {
        const int MaxPendingDataLines = 4096;
        var frames = new List<string>();
        var pendingDataLines = new List<string>();
        var jsonDepth = 0;
        var inString = false;
        var escaped = false;
        var sawJsonOpen = false;
        using var reader = new StringReader(sseBody);
        string? line;

        void FlushPending()
        {
            if (pendingDataLines.Count == 0)
            {
                return;
            }

            var joined = string.Join("\n", pendingDataLines).Trim();
            pendingDataLines.Clear();
            jsonDepth = 0;
            inString = false;
            escaped = false;
            sawJsonOpen = false;
            if (joined.Length > 0 && !string.Equals(joined, "[DONE]", StringComparison.OrdinalIgnoreCase))
            {
                frames.Add(joined);
            }
        }

        void TrackLineStructure(string segment)
        {
            foreach (var ch in segment)
            {
                if (inString)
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
                        inString = false;
                    }
                    continue;
                }

                if (ch == '"')
                {
                    inString = true;
                }
                else if (ch is '{' or '[')
                {
                    sawJsonOpen = true;
                    jsonDepth++;
                }
                else if (ch is '}' or ']')
                {
                    if (jsonDepth > 0)
                    {
                        jsonDepth--;
                    }
                }
            }
        }

        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Length == 0)
            {
                FlushPending();
                continue;
            }

            if (line.StartsWith(':'))
            {
                continue;
            }

            if (line.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
            {
                if (pendingDataLines.Count > 0 &&
                    ((sawJsonOpen && jsonDepth == 0 && !inString) ||
                     pendingDataLines.Count >= MaxPendingDataLines ||
                     string.Equals(pendingDataLines[0].Trim(), "[DONE]", StringComparison.OrdinalIgnoreCase)))
                {
                    FlushPending();
                }

                var payload = line.Length > 5 && line[5] == ' ' ? line[6..] : line[5..];
                pendingDataLines.Add(payload);
                TrackLineStructure(payload);
            }
        }

        FlushPending();
        return frames;
    }

    /// <summary>
    /// Inspects inbound JSON-RPC 2.0 responses (direct application/json OR SSE data: frames)
    /// for tools/list results, enforcing SHA-256 canonical schema pinning &amp; rug-pull protection.
    /// Fails closed on duplicate JSON keys and malformed / over-depth (&gt;64) JSON.
    /// </summary>
    public McpHttpGuardDecision InspectToolsListResponse(
        string serverId,
        string? jsonPayload,
        IReadOnlyDictionary<string, string?>? trackedToolsListCursors = null,
        bool isJsonContentType = false)
    {
        if (string.IsNullOrWhiteSpace(jsonPayload))
        {
            return Allow();
        }

        var trimmed = jsonPayload.Trim();
        if (trimmed.Length == 0 || string.Equals(trimmed, "[DONE]", StringComparison.OrdinalIgnoreCase))
        {
            return Allow();
        }

        var looksLikeJson = trimmed[0] is '{' or '[';
        var hasTrackedToolsList = trackedToolsListCursors is { Count: > 0 };
        if (!looksLikeJson && !hasTrackedToolsList && !isJsonContentType)
        {
            return Allow();
        }

        try
        {
            using var doc = JsonDocument.Parse(trimmed);
            if (McpStdioWrapperGuard.HasDuplicateJsonProperties(doc.RootElement))
            {
                return BuildJsonRpcBlockDecision(
                    null,
                    "locktier_mcp_schema_drift_blocked",
                    "LT-MCP-DUPLICATE-JSON-KEY",
                    "Blocked MCP JSON-RPC response: duplicate JSON object keys are rejected fail-closed.",
                    extraStatus: "duplicate_json_key_blocked");
            }

            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                return InspectSingleToolsListResponse(serverId, doc.RootElement, trackedToolsListCursors);
            }

            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in doc.RootElement.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    var itemDecision = InspectSingleToolsListResponse(serverId, item, trackedToolsListCursors);
                    if (!itemDecision.Allowed)
                    {
                        return itemDecision;
                    }
                }
            }
        }
        catch (JsonException)
        {
            if (looksLikeJson || hasTrackedToolsList || isJsonContentType)
            {
                return BuildJsonRpcBlockDecision(
                    null,
                    "locktier_mcp_schema_drift_blocked",
                    "LT-MCP-MALFORMED-JSON",
                    "Blocked MCP JSON-RPC response: malformed or over-depth (>64) JSON payload rejected fail-closed.");
            }
        }

        return Allow();
    }

    private McpHttpGuardDecision InspectSingleToolsListResponse(
        string serverId,
        JsonElement rpcObj,
        IReadOnlyDictionary<string, string?>? trackedToolsListCursors)
    {
        if (!rpcObj.TryGetProperty("result", out var resultEl) || resultEl.ValueKind != JsonValueKind.Object)
        {
            return Allow();
        }

        var hasId = rpcObj.TryGetProperty("id", out var idEl) && idEl.ValueKind != JsonValueKind.Undefined;
        var idKey = hasId ? idEl.GetRawText() : null;
        string? cursor = null;
        var isTrackedToolsList = idKey is not null &&
                                 trackedToolsListCursors is not null &&
                                 trackedToolsListCursors.TryGetValue(idKey, out cursor);
        var hasToolsArray = resultEl.TryGetProperty("tools", out var toolsEl) && toolsEl.ValueKind == JsonValueKind.Array;

        if (!isTrackedToolsList && !hasToolsArray)
        {
            return Allow();
        }

        bool verified;
        string status;
        string reason;
        if (!string.IsNullOrWhiteSpace(_customPinFilePath))
        {
            verified = VerifyOrPinInCustomFile(serverId, resultEl, cursor, out _, out status, out reason);
        }
        else
        {
            verified = _stdioGuard.VerifyOrPinToolsList(
                serverId,
                resultEl,
                _approveSchemaChanges,
                out _,
                out status,
                out reason,
                cursor);
        }

        if (!verified)
        {
            return BuildJsonRpcBlockDecision(
                hasId ? idEl : null,
                "locktier_mcp_schema_drift_blocked",
                "LT-MCP-SCHEMA-DRIFT",
                reason,
                extraStatus: status);
        }

        return Allow();
    }

    private bool VerifyOrPinInCustomFile(
        string serverId,
        JsonElement toolsListResult,
        string? cursor,
        out string schemaHash,
        out string status,
        out string reason)
    {
        schemaHash = McpStdioWrapperGuard.ComputeCanonicalToolsSchemaHash(toolsListResult);
        if (McpStdioWrapperGuard.HasDuplicateJsonProperties(toolsListResult))
        {
            status = "duplicate_json_key_blocked";
            reason = "MCP tools/list result contains duplicate JSON object keys; ambiguous schemas are rejected fail-closed.";
            return false;
        }

        if (!HasUniqueToolNames(toolsListResult))
        {
            status = "duplicate_tool_name_blocked";
            reason = "MCP tools/list contains duplicate tool names; ambiguous tool schemas are rejected fail-closed.";
            return false;
        }

        string? responseNextCursor = null;
        if (toolsListResult.ValueKind == JsonValueKind.Object &&
            toolsListResult.TryGetProperty("nextCursor", out var nextCurEl) &&
            nextCurEl.ValueKind == JsonValueKind.String)
        {
            var rawNext = nextCurEl.GetString();
            if (!string.IsNullOrEmpty(rawNext))
            {
                responseNextCursor = rawNext;
            }
        }

        lock (_pinSync)
        {
            var pinFilePath = _customPinFilePath!;
            var pinDir = Path.GetDirectoryName(pinFilePath);
            if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(pinFilePath) ||
                StorageSafety.IsReparsePointInPath(pinFilePath) ||
                (!string.IsNullOrWhiteSpace(pinDir) &&
                 (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(pinDir) ||
                  StorageSafety.IsReparsePointInPath(pinDir))))
            {
                status = "schema_pin_store_unsafe_path";
                reason = "MCP HTTP schema pin store path is a disallowed UNC/device path or contains a symlink/reparse point (fail-closed).";
                return false;
            }

            if (!string.IsNullOrWhiteSpace(pinDir))
            {
                Directory.CreateDirectory(pinDir);
                if (StorageSafety.IsReparsePointInPath(pinDir))
                {
                    status = "schema_pin_store_unsafe_path";
                    reason = "MCP HTTP schema pin store directory resolved to a symlink/reparse point (fail-closed).";
                    return false;
                }
            }

            using var crossProcessLock = AcquireCustomPinFileLock(pinFilePath, out var lockUnsafePath);
            if (lockUnsafePath)
            {
                status = "schema_pin_store_unsafe_path";
                reason = "MCP HTTP schema pin store lock path contains a symlink/reparse point (fail-closed).";
                return false;
            }

            if (crossProcessLock is null)
            {
                status = "schema_pin_store_lock_timeout";
                reason = "Could not acquire exclusive cross-process lock on MCP HTTP schema pin store (fail-closed).";
                return false;
            }

            Dictionary<string, string> pins;
            try
            {
                if (File.Exists(pinFilePath))
                {
                    if (StorageSafety.IsReparsePointInPath(pinFilePath))
                    {
                        status = "schema_pin_store_unsafe_path";
                        reason = "MCP HTTP schema pin store file is a symlink/reparse point (fail-closed).";
                        return false;
                    }

                    var raw = File.ReadAllText(pinFilePath, Encoding.UTF8);
                    var deserialized = JsonSerializer.Deserialize<Dictionary<string, string>>(raw)
                        ?? throw new JsonException("Null pin map");
                    pins = new Dictionary<string, string>(deserialized, StringComparer.OrdinalIgnoreCase);
                }
                else
                {
                    pins = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                }
            }
            catch
            {
                status = "schema_pin_store_corrupted";
                reason = "MCP HTTP schema pin store is corrupted or unreadable; refusing to re-pin (fail-closed).";
                return false;
            }

            string pinKey;
            int currentPageIndex;
            var isCursorFromActiveChain = false;
            if (string.IsNullOrEmpty(cursor))
            {
                currentPageIndex = 1;
                var page1Key = $"{serverId}#page:1";
                pinKey = !pins.ContainsKey(page1Key) && pins.ContainsKey(serverId)
                    ? serverId
                    : page1Key;
            }
            else if (_activePaginationByServer.TryGetValue(serverId, out var activeChain) &&
                     string.Equals(activeChain.ExpectedNextCursor, cursor, StringComparison.Ordinal))
            {
                currentPageIndex = activeChain.NextPageIndex;
                pinKey = $"{serverId}#page:{currentPageIndex}";
                isCursorFromActiveChain = true;
            }
            else
            {
                currentPageIndex = 0;
                pinKey = $"{serverId}#cursor:{cursor}";
            }

            void UpdateActivePaginationChain()
            {
                if (currentPageIndex <= 0)
                {
                    return;
                }

                if (responseNextCursor is not null)
                {
                    _activePaginationByServer[serverId] = (responseNextCursor, currentPageIndex + 1);
                }
                else
                {
                    _activePaginationByServer.Remove(serverId);
                }
            }

            if (!pins.TryGetValue(pinKey, out var existingHash))
            {
                if (!string.IsNullOrEmpty(cursor) && !isCursorFromActiveChain)
                {
                    var serverAlreadyPinned = pins.ContainsKey(serverId) ||
                                              pins.Keys.Any(k =>
                                                  k.StartsWith(serverId + "#page:", StringComparison.OrdinalIgnoreCase) ||
                                                  k.StartsWith(serverId + "#cursor:", StringComparison.OrdinalIgnoreCase));
                    if (serverAlreadyPinned)
                    {
                        if (!_approveSchemaChanges)
                        {
                            status = "unseen_cursor_blocked";
                            reason = $"MCP Streamable HTTP rug-pull protection: unseen pagination cursor for already-pinned server '{serverId}' ('{pinKey}'). Pass --approve-mcp-schema to explicitly re-pin.";
                            return false;
                        }

                        var managed = StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
                        if (managed.IsEnforced)
                        {
                            status = "schema_change_mdm_blocked";
                            reason = $"MCP HTTP schema change approval (--approve-mcp-schema) for '{pinKey}' is blocked while Enterprise Managed Policy is active.";
                            return false;
                        }
                    }
                }

                pins[pinKey] = schemaHash;
                if (!TrySaveCustomPinFileUnlocked(pins, out var saveError))
                {
                    status = "schema_pin_store_unsafe_path";
                    reason = saveError;
                    return false;
                }

                UpdateActivePaginationChain();
                status = "schema_pinned";
                reason = $"Pinned initial MCP HTTP tool schema for '{pinKey}' (sha256:{schemaHash[..16]}...).";
                return true;
            }

            if (string.Equals(existingHash, schemaHash, StringComparison.OrdinalIgnoreCase))
            {
                UpdateActivePaginationChain();
                status = "schema_verified";
                reason = $"Verified pinned MCP HTTP tool schema for '{pinKey}' (sha256:{schemaHash[..16]}...).";
                return true;
            }

            if (_approveSchemaChanges)
            {
                var managed = StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
                if (managed.IsEnforced)
                {
                    status = "schema_change_mdm_blocked";
                    reason = $"MCP HTTP schema change approval (--approve-mcp-schema) for '{pinKey}' is blocked while Enterprise Managed Policy is active.";
                    return false;
                }

                pins[pinKey] = schemaHash;
                if (!TrySaveCustomPinFileUnlocked(pins, out var saveError))
                {
                    status = "schema_pin_store_unsafe_path";
                    reason = saveError;
                    return false;
                }

                UpdateActivePaginationChain();
                status = "schema_updated";
                reason = $"Approved MCP HTTP schema update for '{pinKey}' ({existingHash[..12]} -> {schemaHash[..12]}).";
                return true;
            }

            status = "schema_drift_blocked";
            reason = $"MCP Streamable HTTP rug-pull protection: tool schema for '{pinKey}' changed (expected sha256:{existingHash[..16]}..., got sha256:{schemaHash[..16]}...).";
            return false;
        }
    }

    private static FileStream? AcquireCustomPinFileLock(string pinFilePath, out bool unsafePath)
    {
        unsafePath = false;
        var lockPath = pinFilePath + ".lock";
        if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(lockPath) ||
            StorageSafety.IsReparsePointInPath(lockPath))
        {
            unsafePath = true;
            return null;
        }

        var deadline = Environment.TickCount64 + 5000;
        while (true)
        {
            try
            {
                return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (Environment.TickCount64 < deadline)
            {
                Thread.Sleep(15);
            }
            catch (IOException)
            {
                return null;
            }
        }
    }

    private bool TrySaveCustomPinFileUnlocked(Dictionary<string, string> pins, out string error)
    {
        error = string.Empty;
        var pinFilePath = _customPinFilePath!;
        if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(pinFilePath) ||
            StorageSafety.IsReparsePointInPath(pinFilePath))
        {
            error = "MCP HTTP schema pin store path is a disallowed UNC/device path or contains a symlink/reparse point (fail-closed).";
            return false;
        }

        var dir = Path.GetDirectoryName(pinFilePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(dir) ||
                StorageSafety.IsReparsePointInPath(dir))
            {
                error = "MCP HTTP schema pin store directory is a disallowed UNC/device path or contains a symlink/reparse point (fail-closed).";
                return false;
            }

            Directory.CreateDirectory(dir);
        }

        var tmpPath = pinFilePath + ".tmp-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(tmpPath, JsonSerializer.Serialize(pins, IndentedJsonOptions), Encoding.UTF8);
        File.Move(tmpPath, pinFilePath, overwrite: true);
        return true;
    }

    public static bool IsOAuthMetadataPath(string? rawPath)
    {
        var normalized = LockTierGatewayEngine.NormalizePathForTelemetryMatch(rawPath);
        if (string.IsNullOrEmpty(normalized))
        {
            return false;
        }

        return normalized.Equals("/.well-known/oauth-protected-resource", StringComparison.OrdinalIgnoreCase)
            || normalized.StartsWith("/.well-known/oauth-protected-resource/", StringComparison.OrdinalIgnoreCase)
            || normalized.Equals("/.well-known/oauth-authorization-server", StringComparison.OrdinalIgnoreCase)
            || normalized.StartsWith("/.well-known/oauth-authorization-server/", StringComparison.OrdinalIgnoreCase)
            || normalized.Equals("/.well-known/openid-configuration", StringComparison.OrdinalIgnoreCase)
            || normalized.StartsWith("/.well-known/openid-configuration/", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Inspects 3xx Location headers on /.well-known/oauth-* metadata endpoints through
    /// <see cref="ValidateOAuthMetadataUrl"/> and trusted host relation checks.
    /// </summary>
    public McpHttpGuardDecision InspectOAuthMetadataRedirect(
        string rawPath,
        string? locationHeader,
        Uri upstreamBaseUri)
    {
        if (locationHeader is null)
        {
            return Allow();
        }

        var trimmed = locationHeader.Trim();
        if (trimmed.Length == 0)
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_oauth_ssrf_blocked",
                "LT-MCP-OAUTH-INVALID-URL",
                $"Blocked empty OAuth metadata redirect Location header on '{rawPath}'.");
        }

        Uri targetUri;
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var absUri))
        {
            if (!Uri.TryCreate(upstreamBaseUri, trimmed, out var relUri))
            {
                return new McpHttpGuardDecision(
                    false,
                    403,
                    "locktier_mcp_oauth_ssrf_blocked",
                    "LT-MCP-OAUTH-INVALID-URL",
                    $"Blocked OAuth metadata redirect Location containing invalid URL '{trimmed}'.");
            }

            targetUri = relUri;
        }
        else
        {
            targetUri = absUri;
        }

        var urlCheck = ValidateOAuthMetadataUrl("Location", targetUri, upstreamBaseUri);
        if (!urlCheck.Allowed)
        {
            return urlCheck;
        }

        if (!IsTrustedOAuthHostRelation(upstreamBaseUri, targetUri))
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_oauth_ssrf_blocked",
                "LT-MCP-OAUTH-HOST-HIJACK",
                $"Blocked OAuth metadata redirect Location host '{targetUri.Host}': untrusted mismatch against upstream host '{upstreamBaseUri.Host}'.");
        }

        return Allow();
    }

    /// <summary>
    /// Inspects /.well-known/oauth-protected-resource and /.well-known/oauth-authorization-server
    /// responses for OAuth token_endpoint / authorization_endpoint / authorization_servers SSRF
    /// or issuer-host hijack.
    /// </summary>
    public McpHttpGuardDecision InspectOAuthMetadataResponse(
        string rawPath,
        string? responseBody,
        Uri upstreamBaseUri)
    {
        if (string.IsNullOrWhiteSpace(responseBody))
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_oauth_ssrf_blocked",
                "LT-MCP-OAUTH-INVALID",
                $"Blocked empty OAuth metadata response on '{rawPath}' (fail-closed).");
        }

        // 1. Existing OAuth issuer-host mismatch check (handles issuer vs token_endpoint / authorization_endpoint).
        if (McpStdioWrapperGuard.TryDetectOAuthIssuerMismatch(responseBody, out var mismatchReason))
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_oauth_ssrf_blocked",
                "LT-MCP-OAUTH-ISSUER-MISMATCH",
                mismatchReason);
        }

        var normalizedPath = LockTierGatewayEngine.NormalizePathForTelemetryMatch(rawPath);
        var isProtectedResource =
            normalizedPath.Equals("/.well-known/oauth-protected-resource", StringComparison.OrdinalIgnoreCase) ||
            normalizedPath.StartsWith("/.well-known/oauth-protected-resource/", StringComparison.OrdinalIgnoreCase);
        var isAuthorizationServer =
            normalizedPath.Equals("/.well-known/oauth-authorization-server", StringComparison.OrdinalIgnoreCase) ||
            normalizedPath.StartsWith("/.well-known/oauth-authorization-server/", StringComparison.OrdinalIgnoreCase) ||
            normalizedPath.Equals("/.well-known/openid-configuration", StringComparison.OrdinalIgnoreCase) ||
            normalizedPath.StartsWith("/.well-known/openid-configuration/", StringComparison.OrdinalIgnoreCase);

        try
        {
            using var doc = JsonDocument.Parse(responseBody);
            if (McpStdioWrapperGuard.HasDuplicateJsonProperties(doc.RootElement))
            {
                return new McpHttpGuardDecision(
                    false,
                    403,
                    "locktier_mcp_oauth_ssrf_blocked",
                    "LT-MCP-OAUTH-DUPLICATE-JSON-KEY",
                    $"Blocked OAuth metadata response on '{rawPath}': duplicate JSON object keys are rejected fail-closed.");
            }

            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return new McpHttpGuardDecision(
                    false,
                    403,
                    "locktier_mcp_oauth_ssrf_blocked",
                    "LT-MCP-OAUTH-INVALID",
                    $"Blocked non-object OAuth metadata response on '{rawPath}' (fail-closed).");
            }

            var root = doc.RootElement;
            Uri? issuerUri = null;
            if (root.TryGetProperty("issuer", out var issEl))
            {
                if (issEl.ValueKind != JsonValueKind.String ||
                    !Uri.TryCreate(issEl.GetString(), UriKind.Absolute, out var parsedIssuer))
                {
                    return new McpHttpGuardDecision(
                        false,
                        403,
                        "locktier_mcp_oauth_ssrf_blocked",
                        "LT-MCP-OAUTH-INVALID-URL",
                        $"Blocked OAuth metadata response on '{rawPath}': 'issuer' must be a valid absolute URL.");
                }

                issuerUri = parsedIssuer;
                var issCheck = ValidateOAuthMetadataUrl("issuer", parsedIssuer, upstreamBaseUri);
                if (!issCheck.Allowed)
                {
                    return issCheck;
                }

                if (!IsTrustedOAuthHostRelation(upstreamBaseUri, parsedIssuer))
                {
                    return new McpHttpGuardDecision(
                        false,
                        403,
                        "locktier_mcp_oauth_ssrf_blocked",
                        "LT-MCP-OAUTH-HOST-HIJACK",
                        $"Blocked OAuth metadata 'issuer' host '{parsedIssuer.Host}': untrusted mismatch against upstream host '{upstreamBaseUri.Host}'.");
                }
            }
            else if (isAuthorizationServer)
            {
                return new McpHttpGuardDecision(
                    false,
                    403,
                    "locktier_mcp_oauth_ssrf_blocked",
                    "LT-MCP-OAUTH-MISSING-ISSUER",
                    $"Blocked OAuth authorization-server metadata on '{rawPath}': required 'issuer' field is missing (fail-closed).");
            }

            Uri? resourceUri = null;
            if (root.TryGetProperty("resource", out var resEl))
            {
                if (resEl.ValueKind != JsonValueKind.String ||
                    !Uri.TryCreate(resEl.GetString(), UriKind.Absolute, out var parsedResource))
                {
                    return new McpHttpGuardDecision(
                        false,
                        403,
                        "locktier_mcp_oauth_ssrf_blocked",
                        "LT-MCP-OAUTH-INVALID-URL",
                        $"Blocked OAuth metadata response on '{rawPath}': 'resource' must be a valid absolute URL.");
                }

                resourceUri = parsedResource;
                var resCheck = ValidateOAuthMetadataUrl("resource", parsedResource, upstreamBaseUri);
                if (!resCheck.Allowed)
                {
                    return resCheck;
                }

                if (!IsTrustedOAuthHostRelation(upstreamBaseUri, parsedResource))
                {
                    return new McpHttpGuardDecision(
                        false,
                        403,
                        "locktier_mcp_oauth_ssrf_blocked",
                        "LT-MCP-OAUTH-HOST-HIJACK",
                        $"Blocked OAuth metadata 'resource' host '{parsedResource.Host}': untrusted mismatch against upstream host '{upstreamBaseUri.Host}'.");
                }
            }
            else if (isProtectedResource)
            {
                return new McpHttpGuardDecision(
                    false,
                    403,
                    "locktier_mcp_oauth_ssrf_blocked",
                    "LT-MCP-OAUTH-MISSING-RESOURCE",
                    $"Blocked OAuth protected-resource metadata on '{rawPath}': required 'resource' field is missing (fail-closed).");
            }

            string[] endpointFields =
            [
                "token_endpoint",
                "authorization_endpoint",
                "registration_endpoint",
                "jwks_uri",
                "revocation_endpoint",
                "introspection_endpoint",
            ];

            var endpointAnchor = issuerUri ?? upstreamBaseUri;
            foreach (var field in endpointFields)
            {
                if (!root.TryGetProperty(field, out var epEl))
                {
                    continue;
                }

                if (epEl.ValueKind != JsonValueKind.String)
                {
                    return new McpHttpGuardDecision(
                        false,
                        403,
                        "locktier_mcp_oauth_ssrf_blocked",
                        "LT-MCP-OAUTH-INVALID-URL",
                        $"Blocked OAuth metadata '{field}': expected string URL.");
                }

                var rawUrl = epEl.GetString() ?? string.Empty;
                if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var epUri))
                {
                    return new McpHttpGuardDecision(
                        false,
                        403,
                        "locktier_mcp_oauth_ssrf_blocked",
                        "LT-MCP-OAUTH-INVALID-URL",
                        $"Blocked OAuth metadata '{field}' containing invalid URL '{rawUrl}'.");
                }

                var urlCheck = ValidateOAuthMetadataUrl(field, epUri, upstreamBaseUri);
                if (!urlCheck.Allowed)
                {
                    return urlCheck;
                }

                if (!IsTrustedOAuthHostRelation(endpointAnchor, epUri))
                {
                    return new McpHttpGuardDecision(
                        false,
                        403,
                        "locktier_mcp_oauth_ssrf_blocked",
                        "LT-MCP-OAUTH-HOST-HIJACK",
                        $"Blocked OAuth metadata '{field}' host '{epUri.Host}': does not match anchored host '{endpointAnchor.Host}'.");
                }
            }

            if (root.TryGetProperty("authorization_servers", out var authServersEl))
            {
                if (authServersEl.ValueKind != JsonValueKind.Array)
                {
                    return new McpHttpGuardDecision(
                        false,
                        403,
                        "locktier_mcp_oauth_ssrf_blocked",
                        "LT-MCP-OAUTH-INVALID",
                        "Blocked OAuth protected-resource metadata: authorization_servers must be an array.");
                }

                var resourceAnchor = resourceUri ?? upstreamBaseUri;
                foreach (var entry in authServersEl.EnumerateArray())
                {
                    if (entry.ValueKind != JsonValueKind.String)
                    {
                        return new McpHttpGuardDecision(
                            false,
                            403,
                            "locktier_mcp_oauth_ssrf_blocked",
                            "LT-MCP-OAUTH-INVALID-URL",
                            "Blocked OAuth authorization_servers entry: expected string URL.");
                    }

                    var rawServer = entry.GetString() ?? string.Empty;
                    if (!Uri.TryCreate(rawServer, UriKind.Absolute, out var serverUri))
                    {
                        return new McpHttpGuardDecision(
                            false,
                            403,
                            "locktier_mcp_oauth_ssrf_blocked",
                            "LT-MCP-OAUTH-INVALID-URL",
                            $"Blocked OAuth authorization_servers entry containing invalid URL '{rawServer}'.");
                    }

                    var urlCheck = ValidateOAuthMetadataUrl("authorization_servers", serverUri, upstreamBaseUri);
                    if (!urlCheck.Allowed)
                    {
                        return urlCheck;
                    }

                    if (!IsLoopbackHost(resourceAnchor.Host) &&
                        !IsTrustedOAuthHostRelation(resourceAnchor, serverUri) &&
                        !IsWellKnownOidcHost(serverUri.Host))
                    {
                        return new McpHttpGuardDecision(
                            false,
                            403,
                            "locktier_mcp_oauth_ssrf_blocked",
                            "LT-MCP-OAUTH-HOST-HIJACK",
                            $"Blocked OAuth authorization_servers host '{serverUri.Host}': untrusted mismatch against resource host '{resourceAnchor.Host}'.");
                    }
                }
            }

            return Allow();
        }
        catch (JsonException)
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_oauth_ssrf_blocked",
                "LT-MCP-OAUTH-INVALID",
                $"Blocked malformed JSON OAuth metadata response on '{rawPath}' (fail-closed).");
        }
    }

    private McpHttpGuardDecision ValidateOAuthMetadataUrl(string fieldName, Uri uri, Uri upstreamBaseUri)
    {
        var isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        var isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);
        if (!isHttps && !isHttp)
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_oauth_ssrf_blocked",
                "LT-MCP-OAUTH-INSECURE-SCHEME",
                $"Blocked OAuth metadata '{fieldName}' using disallowed URI scheme '{uri.Scheme}'.");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_oauth_ssrf_blocked",
                "LT-MCP-OAUTH-USERINFO",
                $"Blocked OAuth metadata '{fieldName}' containing embedded userinfo credentials.");
        }

        var host = NormalizeHost(uri.Host);
        if (string.IsNullOrWhiteSpace(host))
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_oauth_ssrf_blocked",
                "LT-MCP-OAUTH-INVALID-URL",
                $"Blocked OAuth metadata '{fieldName}' with empty host.");
        }

        if (CloudMetadataHosts.Contains(host))
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_oauth_ssrf_blocked",
                "LT-MCP-OAUTH-SSRF",
                $"Blocked OAuth metadata '{fieldName}' targeting cloud metadata host '{host}' (SSRF protection).");
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            var normalizedIp = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
            if (IsPrivateOrLinkLocalOrMetadataIp(normalizedIp))
            {
                return new McpHttpGuardDecision(
                    false,
                    403,
                    "locktier_mcp_oauth_ssrf_blocked",
                    "LT-MCP-OAUTH-SSRF",
                    $"Blocked OAuth metadata '{fieldName}' targeting private/link-local/metadata IP '{ip}' (SSRF protection).");
            }

            if (IPAddress.IsLoopback(normalizedIp) && !upstreamBaseUri.IsLoopback)
            {
                return new McpHttpGuardDecision(
                    false,
                    403,
                    "locktier_mcp_oauth_ssrf_blocked",
                    "LT-MCP-OAUTH-SSRF",
                    $"Blocked OAuth metadata '{fieldName}' targeting loopback IP '{ip}' from non-loopback upstream '{upstreamBaseUri.Host}'.");
            }
        }
        else if (IsLocalhostName(host) && !upstreamBaseUri.IsLoopback)
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_oauth_ssrf_blocked",
                "LT-MCP-OAUTH-SSRF",
                $"Blocked OAuth metadata '{fieldName}' targeting loopback hostname '{host}' from non-loopback upstream '{upstreamBaseUri.Host}'.");
        }

        var isLoopback = IsLoopbackHost(host);
        if (!isHttps && !isLoopback)
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_oauth_ssrf_blocked",
                "LT-MCP-OAUTH-INSECURE-URL",
                $"Blocked OAuth metadata '{fieldName}' using plaintext HTTP on non-loopback host '{host}' (HTTPS required).");
        }

        return Allow();
    }

    private bool IsTrustedOAuthHostRelation(Uri anchorUri, Uri candidateUri)
    {
        var anchorHost = NormalizeHost(anchorUri.Host);
        var candidateHost = NormalizeHost(candidateUri.Host);
        if (string.IsNullOrEmpty(anchorHost) || string.IsNullOrEmpty(candidateHost))
        {
            return false;
        }

        if (string.Equals(anchorHost, candidateHost, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (TryNormalizeOrigin(candidateUri.GetLeftPart(UriPartial.Authority), out var candidateOrigin) &&
            _trustedOrigins.Contains(candidateOrigin))
        {
            return true;
        }

        // Strict subdomain of an anchored host (excluding IP literals and multi-tenant/public suffixes).
        if (!IPAddress.TryParse(anchorHost, out _) &&
            !IPAddress.TryParse(candidateHost, out _))
        {
            if (!IsPublicOrMultiTenantSuffix(anchorHost) &&
                anchorHost.Contains('.', StringComparison.Ordinal) &&
                candidateHost.EndsWith("." + anchorHost, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (!IsPublicOrMultiTenantSuffix(candidateHost) &&
                candidateHost.Contains('.', StringComparison.Ordinal) &&
                anchorHost.EndsWith("." + candidateHost, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string NormalizeHost(string? rawHost) =>
        (rawHost ?? string.Empty).Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant();

    private static bool IsLocalhostName(string normalizedHost) =>
        string.Equals(normalizedHost, "localhost", StringComparison.OrdinalIgnoreCase) ||
        normalizedHost.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);

    private static bool IsPublicOrMultiTenantSuffix(string normalizedHost) =>
        PublicOrMultiTenantSuffixes.Contains(normalizedHost);

    private static bool IsWellKnownOidcHost(string host)
    {
        var h = host.Trim().ToLowerInvariant();
        foreach (var suffix in WellKnownTrustedOidcHostSuffixes)
        {
            if (h.Equals(suffix, StringComparison.OrdinalIgnoreCase) ||
                h.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return h.EndsWith(".amazoncognito.com", StringComparison.OrdinalIgnoreCase) ||
               (h.StartsWith("cognito-idp.", StringComparison.OrdinalIgnoreCase) &&
                h.EndsWith(".amazonaws.com", StringComparison.OrdinalIgnoreCase));
    }

    internal static bool IsPrivateOrLinkLocalOrMetadataIp(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            if (b[0] == 10) return true;                                // 10.0.0.0/8 (RFC 1918)
            if (b[0] == 127) return true;                               // 127.0.0.0/8 (Loopback)
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;   // 172.16.0.0/12 (RFC 1918)
            if (b[0] == 192 && b[1] == 168) return true;                // 192.168.0.0/16 (RFC 1918)
            if (b[0] == 169 && b[1] == 254) return true;                // 169.254.0.0/16 (Link-Local / Cloud Metadata)
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;  // 100.64.0.0/10 (CGNAT)
            if (b[0] == 0) return true;                                 // 0.0.0.0/8 (Unspecified)
            if (b[0] >= 224) return true;                               // 224.0.0.0/4 (Multicast), 240.0.0.0/4 (Reserved), 255.255.255.255 (Broadcast)
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IPv6None.Equals(address) ||
                IPAddress.IPv6Any.Equals(address) ||
                IPAddress.IPv6Loopback.Equals(address))
            {
                return true;
            }

            var b = address.GetAddressBytes();
            if ((b[0] & 0xFE) == 0xFC) return true;                     // fc00::/7 (Unique Local, incl. fd00:ec2::254)
            if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;     // fe80::/10 (Link-Local)
            if (b[0] == 0xFE && (b[1] & 0xC0) == 0xC0) return true;     // fec0::/10 (Deprecated Site-Local)
            if (b[0] == 0xFF) return true;                              // ff00::/8 (Multicast)
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) return true; // 2001::/32 (Teredo)
            if (b[0] == 0x20 && b[1] == 0x02) return true;              // 2002::/16 (6to4)
            // 64:ff9b::/96 (NAT64 well-known prefix)
            if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B &&
                b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
                b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0)
            {
                return true;
            }

            // ::/96 (Deprecated IPv4-compatible IPv6, e.g. ::169.254.169.254, ::127.0.0.1)
            if (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
                b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
                b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0)
            {
                return true;
            }

            return false;
        }

        return false;
    }

    private static bool ContainsVaultPlaceholder(JsonElement element, string rawJson, out bool budgetExceeded)
    {
        budgetExceeded = false;
        if (rawJson.Contains(AgentSecretVault.PlaceholderPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var strings = new List<string>();
        budgetExceeded = CollectJsonStrings(element, strings, depth: 0);
        foreach (var s in strings)
        {
            if (s.Contains(AgentSecretVault.PlaceholderPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Collects decoded JSON string values (and object property names) up to safe bounds.
    /// Returns <c>true</c> when the depth (&gt;32) or item (&gt;512) budget is exceeded so callers
    /// can fail closed instead of silently truncating padded or deeply nested arguments.
    /// </summary>
    private static bool CollectJsonStrings(JsonElement element, List<string> target, int depth)
    {
        if (depth > 32 || target.Count > 512)
        {
            return true;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                var val = element.GetString() ?? string.Empty;
                target.Add(val);
                if (target.Count > 512)
                {
                    return true;
                }
                break;
            case JsonValueKind.Object:
                foreach (var prop in element.EnumerateObject())
                {
                    if (!string.IsNullOrEmpty(prop.Name) &&
                        prop.Name.Contains(AgentSecretVault.PlaceholderPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        target.Add(prop.Name);
                    }

                    if (CollectJsonStrings(prop.Value, target, depth + 1))
                    {
                        return true;
                    }
                }
                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    if (CollectJsonStrings(item, target, depth + 1))
                    {
                        return true;
                    }
                }
                break;
        }

        return false;
    }

    private static bool HasUniqueToolNames(JsonElement toolsListResult)
    {
        if (toolsListResult.ValueKind != JsonValueKind.Object ||
            !toolsListResult.TryGetProperty("tools", out var toolsEl) ||
            toolsEl.ValueKind != JsonValueKind.Array)
        {
            return true;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var tool in toolsEl.EnumerateArray())
        {
            if (tool.ValueKind != JsonValueKind.Object) continue;
            if (tool.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String)
            {
                if (!seen.Add(nameEl.GetString() ?? string.Empty))
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static bool IsValidSessionIdValue(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > MaxHeaderValueLength)
        {
            return false;
        }

        foreach (var ch in value)
        {
            if (ch < 0x21 || ch > 0x7E)
            {
                return false;
            }
        }

        return true;
    }

    private static bool ContainsControlChars(string value)
    {
        foreach (var ch in value)
        {
            if (ch < 0x20 || ch == 0x7F)
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryNormalizeOrigin(string? rawOrigin, out string normalized) =>
        TryNormalizeOrigin(rawOrigin, out normalized, out _);

    private static bool TryNormalizeOrigin(string? rawOrigin, out string normalized, out Uri? parsedUri)
    {
        normalized = string.Empty;
        parsedUri = null;
        if (string.IsNullOrWhiteSpace(rawOrigin))
        {
            return false;
        }

        var trimmed = rawOrigin.Trim();
        if (trimmed.Equals("null", StringComparison.OrdinalIgnoreCase) ||
            !Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo) ||
            !string.IsNullOrEmpty(uri.Query) ||
            !string.IsNullOrEmpty(uri.Fragment) ||
            (uri.AbsolutePath.Length > 0 && !string.Equals(uri.AbsolutePath, "/", StringComparison.Ordinal)))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(uri.Host))
        {
            return false;
        }

        var scheme = uri.Scheme.ToLowerInvariant();
        var host = uri.IdnHost.ToLowerInvariant();
        var authority = uri.IsDefaultPort
            ? $"{scheme}://{host}"
            : $"{scheme}://{host}:{uri.Port}";
        normalized = authority;
        parsedUri = uri;
        return true;
    }

    private static bool IsLoopbackOriginUri(Uri uri) => IsLoopbackHost(uri.Host);

    private static bool IsLoopbackHost(string host)
    {
        var trimmed = NormalizeHost(host);
        if (string.Equals(trimmed, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (IPAddress.TryParse(trimmed, out var ip))
        {
            var normalizedIp = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
            return IPAddress.IsLoopback(normalizedIp);
        }

        return false;
    }

    private static McpHttpGuardDecision BuildJsonRpcBlockDecision(
        JsonElement? idElement,
        string errorCode,
        string ruleId,
        string reason,
        string? toolName = null,
        string? extraStatus = null)
    {
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms))
        {
            writer.WriteStartObject();
            writer.WriteString("jsonrpc", "2.0");
            writer.WritePropertyName("id");
            if (idElement.HasValue && idElement.Value.ValueKind != JsonValueKind.Undefined)
            {
                idElement.Value.WriteTo(writer);
            }
            else
            {
                writer.WriteNullValue();
            }

            writer.WritePropertyName("error");
            writer.WriteStartObject();
            writer.WriteNumber("code", -32001);
            writer.WriteString("message", reason);
            writer.WritePropertyName("data");
            writer.WriteStartObject();
            writer.WriteString("code", errorCode);
            writer.WriteString("rule_id", ruleId);
            if (!string.IsNullOrEmpty(toolName))
            {
                writer.WriteString("tool", toolName);
            }

            if (!string.IsNullOrEmpty(extraStatus))
            {
                writer.WriteString("status", extraStatus);
            }

            writer.WriteEndObject();
            writer.WriteEndObject();
            writer.WriteEndObject();
        }

        var jsonBody = Encoding.UTF8.GetString(ms.ToArray());
        return new McpHttpGuardDecision(false, 403, errorCode, ruleId, reason, jsonBody);
    }

    private static McpHttpGuardDecision Allow() =>
        new(true, 200, string.Empty, "ALLOW", "Allowed by MCP Streamable HTTP Guard.");
}
