// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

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

    private readonly McpStdioWrapperGuard _stdioGuard;
    private readonly string? _customPinFilePath;
    private readonly bool _approveSchemaChanges;
    private readonly HashSet<string> _trustedOrigins;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _observedSessions = new(StringComparer.Ordinal);
    private readonly object _pinSync = new();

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

        if (_observedSessions.Count >= 4096)
        {
            var cutoff = DateTimeOffset.UtcNow - TimeSpan.FromHours(1);
            foreach (var kv in _observedSessions)
            {
                if (kv.Value < cutoff)
                {
                    _observedSessions.TryRemove(kv.Key, out _);
                }
            }
        }

        _observedSessions[sessionId] = DateTimeOffset.UtcNow;
    }

    /// <summary>
    /// Strict Origin header validation for MCP Streamable HTTP:
    /// - Absent Origin is allowed (non-browser CLI/agent MCP clients).
    /// - Trusted loopback origins (127.0.0.1 / localhost / [::1]) and explicitly configured TrustedOrigins are allowed.
    /// - All other browser Origin headers are rejected with HTTP 403 to stop DNS-rebinding &amp; cross-origin MCP hijacks.
    /// </summary>
    public McpHttpGuardDecision ValidateOrigin(string? originHeader)
    {
        if (originHeader is null)
        {
            return Allow();
        }

        var trimmed = originHeader.Trim();
        if (trimmed.Length == 0)
        {
            return Allow();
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

        if (IsLoopbackOriginUri(parsedUri) || _trustedOrigins.Contains(normalized))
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

            RecordSessionId(sessionId);
        }

        return Allow();
    }

    /// <summary>
    /// Inspects outbound JSON-RPC 2.0 MCP HTTP requests (single object or batch array):
    /// - Tracks tools/list request IDs and optional pagination cursors.
    /// - Inspects tools/call through Vault Rehydration Boundary, PreToolUse command/exfil guard, and Payment Guard.
    /// - Inspects resources/read and prompts/get against sensitive credential stores.
    /// </summary>
    public McpHttpGuardDecision InspectOutboundJsonRpcRequest(
        string serverId,
        string? rawBody,
        out Dictionary<string, string?> trackedToolsListCursors)
    {
        trackedToolsListCursors = new Dictionary<string, string?>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(rawBody))
        {
            return Allow();
        }

        var trimmed = rawBody.TrimStart();
        if (trimmed.Length == 0 || trimmed[0] is not ('{' or '['))
        {
            return Allow();
        }

        try
        {
            using var doc = JsonDocument.Parse(rawBody);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                return InspectSingleJsonRpcRequest(serverId, doc.RootElement, trackedToolsListCursors);
            }

            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in doc.RootElement.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    var itemDecision = InspectSingleJsonRpcRequest(serverId, item, trackedToolsListCursors);
                    if (!itemDecision.Allowed)
                    {
                        return itemDecision;
                    }
                }
            }
        }
        catch (JsonException)
        {
            // Non-JSON or malformed payload is handled by upstream / gateway DLP.
        }

        return Allow();
    }

    private McpHttpGuardDecision InspectSingleJsonRpcRequest(
        string serverId,
        JsonElement rpcObj,
        Dictionary<string, string?> trackedToolsListCursors)
    {
        if (!rpcObj.TryGetProperty("method", out var methodEl) || methodEl.ValueKind != JsonValueKind.String)
        {
            return Allow();
        }

        var method = methodEl.GetString() ?? string.Empty;
        var hasId = rpcObj.TryGetProperty("id", out var idEl) && idEl.ValueKind != JsonValueKind.Undefined;
        var idKey = hasId ? idEl.GetRawText() : null;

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

            // 1. Secret Vault Rehydration Boundary: refuse lt_vault_* placeholders inside tool arguments.
            if (ContainsVaultPlaceholder(paramsEl, rawArgsJson))
            {
                return BuildJsonRpcBlockDecision(
                    hasId ? idEl : null,
                    "locktier_mcp_vault_boundary_blocked",
                    "LT-MCP-VAULT-BOUNDARY",
                    $"Blocked MCP tools/call '{toolName}': refusing lt_vault_* secret placeholder inside tool arguments (Secret Vault Rehydration Boundary).");
            }

            // 2. Hidden Unicode / prompt smuggling inside tool name or arguments.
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

            // 3. Deterministic PreToolUse guard (git exfil, secret exfil, duplicate keys, OAuth hijack) + Payment Guard.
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

            // 4. Deterministic shell/RCE command guard for shell/exec MCP tools.
            if (McpStdioWrapperGuard.IsShellOrExecMcpTool(toolName, rawArgsJson))
            {
                var extractedStrings = new List<string>();
                CollectJsonStrings(paramsEl, extractedStrings, depth: 0);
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
            if (rpcObj.TryGetProperty("params", out var rpParams))
            {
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
        }

        return Allow();
    }

    /// <summary>
    /// Inspects inbound JSON-RPC 2.0 responses (direct application/json OR SSE data: frames)
    /// for tools/list results, enforcing SHA-256 canonical schema pinning &amp; rug-pull protection.
    /// </summary>
    public McpHttpGuardDecision InspectToolsListResponse(
        string serverId,
        string? jsonPayload,
        IReadOnlyDictionary<string, string?>? trackedToolsListCursors = null)
    {
        if (string.IsNullOrWhiteSpace(jsonPayload))
        {
            return Allow();
        }

        var trimmed = jsonPayload.TrimStart();
        if (trimmed.Length == 0 || trimmed[0] is not ('{' or '['))
        {
            return Allow();
        }

        try
        {
            using var doc = JsonDocument.Parse(trimmed);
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
            // Ignore non-JSON payloads (e.g., SSE [DONE] or keepalive).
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

        var pinKey = string.IsNullOrEmpty(cursor) ? serverId : $"{serverId}#cursor:{cursor}";

        lock (_pinSync)
        {
            Dictionary<string, string> pins;
            try
            {
                if (File.Exists(_customPinFilePath!))
                {
                    var raw = File.ReadAllText(_customPinFilePath!, Encoding.UTF8);
                    pins = JsonSerializer.Deserialize<Dictionary<string, string>>(raw)
                        ?? throw new JsonException("Null pin map");
                }
                else
                {
                    pins = new Dictionary<string, string>(StringComparer.Ordinal);
                }
            }
            catch
            {
                status = "schema_pin_store_corrupted";
                reason = "MCP HTTP schema pin store is corrupted or unreadable; refusing to re-pin (fail-closed).";
                return false;
            }

            if (!pins.TryGetValue(pinKey, out var existingHash))
            {
                pins[pinKey] = schemaHash;
                SaveCustomPinFileUnlocked(pins);
                status = "schema_pinned";
                reason = $"Pinned initial MCP HTTP tool schema for '{pinKey}' (sha256:{schemaHash[..16]}...).";
                return true;
            }

            if (string.Equals(existingHash, schemaHash, StringComparison.OrdinalIgnoreCase))
            {
                status = "schema_verified";
                reason = $"Verified pinned MCP HTTP tool schema for '{pinKey}' (sha256:{schemaHash[..16]}...).";
                return true;
            }

            if (_approveSchemaChanges)
            {
                pins[pinKey] = schemaHash;
                SaveCustomPinFileUnlocked(pins);
                status = "schema_updated";
                reason = $"Approved MCP HTTP schema update for '{pinKey}' ({existingHash[..12]} -> {schemaHash[..12]}).";
                return true;
            }

            status = "schema_drift_blocked";
            reason = $"MCP Streamable HTTP rug-pull protection: tool schema for '{pinKey}' changed (expected sha256:{existingHash[..16]}..., got sha256:{schemaHash[..16]}...).";
            return false;
        }
    }

    private void SaveCustomPinFileUnlocked(Dictionary<string, string> pins)
    {
        var dir = Path.GetDirectoryName(_customPinFilePath!);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var tmpPath = _customPinFilePath! + ".tmp";
        File.WriteAllText(tmpPath, JsonSerializer.Serialize(pins, IndentedJsonOptions), Encoding.UTF8);
        File.Move(tmpPath, _customPinFilePath!, overwrite: true);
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

        try
        {
            using var doc = JsonDocument.Parse(responseBody);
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
            if (root.TryGetProperty("issuer", out var issEl) &&
                issEl.ValueKind == JsonValueKind.String &&
                Uri.TryCreate(issEl.GetString(), UriKind.Absolute, out var parsedIssuer))
            {
                issuerUri = parsedIssuer;
                var issCheck = ValidateOAuthMetadataUrl("issuer", parsedIssuer, upstreamBaseUri);
                if (!issCheck.Allowed)
                {
                    return issCheck;
                }
            }

            Uri? resourceUri = null;
            if (root.TryGetProperty("resource", out var resEl) &&
                resEl.ValueKind == JsonValueKind.String &&
                Uri.TryCreate(resEl.GetString(), UriKind.Absolute, out var parsedResource))
            {
                resourceUri = parsedResource;
                var resCheck = ValidateOAuthMetadataUrl("resource", parsedResource, upstreamBaseUri);
                if (!resCheck.Allowed)
                {
                    return resCheck;
                }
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

            foreach (var field in endpointFields)
            {
                if (!root.TryGetProperty(field, out var epEl) || epEl.ValueKind != JsonValueKind.String)
                {
                    continue;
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

                if (issuerUri is not null && !IsTrustedOAuthHostRelation(issuerUri, epUri))
                {
                    return new McpHttpGuardDecision(
                        false,
                        403,
                        "locktier_mcp_oauth_ssrf_blocked",
                        "LT-MCP-OAUTH-HOST-HIJACK",
                        $"Blocked OAuth metadata '{field}' host '{epUri.Host}': does not match issuer host '{issuerUri.Host}'.");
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

                foreach (var entry in authServersEl.EnumerateArray())
                {
                    if (entry.ValueKind != JsonValueKind.String)
                    {
                        continue;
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

                    if (resourceUri is not null &&
                        !IsLoopbackHost(resourceUri.Host) &&
                        !IsTrustedOAuthHostRelation(resourceUri, serverUri) &&
                        !IsWellKnownOidcHost(serverUri.Host))
                    {
                        return new McpHttpGuardDecision(
                            false,
                            403,
                            "locktier_mcp_oauth_ssrf_blocked",
                            "LT-MCP-OAUTH-HOST-HIJACK",
                            $"Blocked OAuth authorization_servers host '{serverUri.Host}': untrusted mismatch against resource host '{resourceUri.Host}'.");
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

        var host = uri.Host.Trim().Trim('[', ']');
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
            if (IsPrivateOrLinkLocalOrMetadataIp(ip))
            {
                return new McpHttpGuardDecision(
                    false,
                    403,
                    "locktier_mcp_oauth_ssrf_blocked",
                    "LT-MCP-OAUTH-SSRF",
                    $"Blocked OAuth metadata '{fieldName}' targeting private/link-local/metadata IP '{ip}' (SSRF protection).");
            }

            if (IPAddress.IsLoopback(ip) && !upstreamBaseUri.IsLoopback)
            {
                return new McpHttpGuardDecision(
                    false,
                    403,
                    "locktier_mcp_oauth_ssrf_blocked",
                    "LT-MCP-OAUTH-SSRF",
                    $"Blocked OAuth metadata '{fieldName}' targeting loopback IP '{ip}' from non-loopback upstream '{upstreamBaseUri.Host}'.");
            }
        }
        else if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) && !upstreamBaseUri.IsLoopback)
        {
            return new McpHttpGuardDecision(
                false,
                403,
                "locktier_mcp_oauth_ssrf_blocked",
                "LT-MCP-OAUTH-SSRF",
                $"Blocked OAuth metadata '{fieldName}' targeting 'localhost' from non-loopback upstream '{upstreamBaseUri.Host}'.");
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
        if (string.Equals(anchorUri.Host, candidateUri.Host, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (candidateUri.Host.EndsWith("." + anchorUri.Host, StringComparison.OrdinalIgnoreCase) ||
            anchorUri.Host.EndsWith("." + candidateUri.Host, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (TryNormalizeOrigin(candidateUri.GetLeftPart(UriPartial.Authority), out var candidateOrigin) &&
            _trustedOrigins.Contains(candidateOrigin))
        {
            return true;
        }

        var anchorParent = GetParentRegistrableDomain(anchorUri.Host);
        var candidateParent = GetParentRegistrableDomain(candidateUri.Host);
        return anchorParent is not null &&
               candidateParent is not null &&
               string.Equals(anchorParent, candidateParent, StringComparison.OrdinalIgnoreCase);
    }

    private static string? GetParentRegistrableDomain(string host)
    {
        var trimmed = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (IPAddress.TryParse(trimmed.Trim('[', ']'), out _))
        {
            return null;
        }

        var parts = trimmed.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            return null;
        }

        return parts[^2] + "." + parts[^1];
    }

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
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;   // 172.16.0.0/12 (RFC 1918)
            if (b[0] == 192 && b[1] == 168) return true;                // 192.168.0.0/16 (RFC 1918)
            if (b[0] == 169 && b[1] == 254) return true;                // 169.254.0.0/16 (Link-Local / Cloud Metadata)
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;  // 100.64.0.0/10 (CGNAT)
            if (b[0] == 0) return true;                                 // 0.0.0.0/8 (Unspecified)
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IPv6None.Equals(address) || IPAddress.IPv6Any.Equals(address))
            {
                return true;
            }

            var b = address.GetAddressBytes();
            if ((b[0] & 0xFE) == 0xFC) return true;                     // fc00::/7 (Unique Local, incl. fd00:ec2::254)
            if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;     // fe80::/10 (Link-Local)
            return false;
        }

        return false;
    }

    private static bool ContainsVaultPlaceholder(JsonElement paramsEl, string rawArgsJson)
    {
        if (rawArgsJson.Contains(AgentSecretVault.PlaceholderPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var strings = new List<string>();
        CollectJsonStrings(paramsEl, strings, depth: 0);
        foreach (var s in strings)
        {
            if (s.Contains(AgentSecretVault.PlaceholderPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static void CollectJsonStrings(JsonElement element, List<string> target, int depth)
    {
        if (depth > 32 || target.Count > 512)
        {
            return;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                var val = element.GetString();
                if (!string.IsNullOrEmpty(val))
                {
                    target.Add(val);
                }
                break;
            case JsonValueKind.Object:
                foreach (var prop in element.EnumerateObject())
                {
                    CollectJsonStrings(prop.Value, target, depth + 1);
                }
                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    CollectJsonStrings(item, target, depth + 1);
                }
                break;
        }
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
        var trimmed = host.Trim().Trim('[', ']');
        if (string.Equals(trimmed, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(trimmed, out var ip) && IPAddress.IsLoopback(ip);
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
