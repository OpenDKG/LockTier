// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using LockTier.Contracts;
using LockTier.Contracts.Threat;
using LockTier.Core;

namespace LockTier.Presentation;

public sealed record GatewayInspectionResult(
    bool Blocked,
    string Action,
    string ProcessedBody,
    int SecretsRedacted,
    IReadOnlyList<string> Findings);

public sealed record GatewayStatsSnapshot(
    long RequestsInspected,
    long RequestsBlocked,
    long RequestsAudited,
    long SecretsRedacted,
    int ActiveRuntimeShields,
    ulong BloomIndicatorCount,
    long TelemetrySinkholed = 0,
    long DeviceChecksBlocked = 0);

public sealed record LockTierGatewayOptions(
    bool McpHttpMode = false,
    string? McpPinStorePath = null,
    IReadOnlyList<string>? TrustedOrigins = null,
    bool ApproveMcpSchemaChanges = false,
    IReadOnlyList<string>? ExtraAllowedGitHosts = null);

/// <summary>
/// Headless AI Security Gateway engine that sits as an HTTP reverse proxy between an
/// application server and cloud AI endpoints (e.g. Microsoft Azure OpenAI / Foundry,
/// OpenAI, Anthropic, or custom LLM APIs).
/// Inspects outbound prompts for leaked secrets (DLP) and prompt-injection/tool-poisoning
/// payloads, and inspects AI responses against LockTierGuard Bloom + signed Runtime Shields.
/// </summary>
public sealed class LockTierGatewayEngine : IDisposable
{
    private const int MaxInspectedBodyBytes = 4 * 1024 * 1024; // 4 MiB safety cap to keep gateway RAM bounded
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(500);

    // K140: Capture full URL including RFC 3986 userinfo (https://@host, https://user:pass@host)
    // and parse real authority host via Uri.TryCreate; also detect scheme-less bare domain+path links.
    private static readonly Regex UrlCandidateRegex = new(
        @"https?://[^\s""'<>)\]]+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex BareDomainPathRegex = new(
        @"(?:^|[^A-Za-z0-9@._/-])([a-zA-Z0-9-]+\.[a-zA-Z0-9.-]*[a-zA-Z]{2,})(?::\d+)?/[^\s""'<>)\]]*",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly HashSet<string> CommonCodeOrAssetExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts",
        ".py", ".sol", ".cs", ".go", ".rs", ".java", ".kt", ".kts", ".rb", ".php", ".swift",
        ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".scala", ".zig", ".lua", ".dart", ".r",
        ".ex", ".exs", ".erl", ".hs", ".ml", ".nix",
        ".vue", ".svelte", ".astro", ".html", ".htm", ".css", ".scss", ".sass", ".less",
        ".json", ".jsonc", ".md", ".mdx", ".yaml", ".yml", ".xml", ".toml", ".ini", ".cfg", ".conf",
        ".txt", ".csv", ".tsv", ".log", ".sql", ".graphql", ".gql", ".proto", ".tf", ".tfvars", ".hcl",
        ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd",
        ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp",
        ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4", ".mov", ".wav", ".wasm",
        ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".pdf", ".lock", ".map",
        ".csproj", ".sln", ".slnx", ".props", ".targets", ".gradle", ".cmake", ".dockerfile",
    };

    internal static bool IsExcludedBareDomainPathExtension(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var trimmed = host.Trim().TrimEnd('.');
        var lastDot = trimmed.LastIndexOf('.');
        if (lastDot < 0 || lastDot >= trimmed.Length - 1)
        {
            return false;
        }

        return CommonCodeOrAssetExtensions.Contains(trimmed[lastDot..]);
    }

    private static readonly Regex PercentEncodedByteRegex = new(
        @"%[0-9A-Fa-f]{2}",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex BinaryMediaDataUriRegex = new(
        @"data:(?:image/[A-Za-z0-9.+-]+|audio/[A-Za-z0-9.+-]+|application/pdf);base64,[A-Za-z0-9+/=_\s-]+",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly HashSet<string> UrlInspectHeaderNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Location", "Content-Location", "Refresh", "Link",
    };

    private static readonly Regex WrappedBase64CandidateRegex = new(
        @"(?:^|[^A-Za-z0-9+/_-])([A-Za-z0-9+/_-]+(?:(?:\\[rnt]|[ \t\r\n])+[A-Za-z0-9+/_-]+)+={0,2})(?:$|[^A-Za-z0-9+/=_-])",
        RegexOptions.NonBacktracking,
        RegexTimeout);

    private static readonly Regex WrappedWhitespaceRegex = new(
        @"(?:\\[rnt]|[ \t\r\n])+",
        RegexOptions.NonBacktracking,
        RegexTimeout);

    private static readonly (string Name, string DlpSecretType, Regex Pattern)[] RedactablePatterns =
    [
        ("PEM-PRIVATE-KEY", "PEM Private Key", new Regex(@"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----(?:(?!-----BEGIN )[\s\S]){0,8192}?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----", RegexOptions.Compiled, RegexTimeout)),
        ("PGP-PRIVATE-KEY", "PGP Private Key Block", new Regex(@"-----BEGIN PGP PRIVATE KEY BLOCK-----(?:(?!-----BEGIN )[\s\S]){0,16384}?-----END PGP PRIVATE KEY BLOCK-----", RegexOptions.Compiled, RegexTimeout)),
        ("PUTTY-PRIVATE-KEY", "PuTTY Private Key", new Regex(@"PuTTY-User-Key-File-\d+:[^\r\n""\\]*", RegexOptions.Compiled, RegexTimeout)),
        ("AI-API-KEY", "OpenAI / Anthropic API Key", new Regex(@"\bsk-(?:proj-|ant-api\d{2}-)?[A-Za-z0-9_-]{24,}\b", RegexOptions.NonBacktracking, RegexTimeout)),
        ("STRIPE-SECRET", "Stripe Live Secret Key", new Regex(@"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("STRIPE-WEBHOOK-SECRET", "Stripe Webhook Secret", new Regex(@"\bwhsec_[A-Za-z0-9]{32,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("GITHUB-TOKEN", "GitHub Personal Access Token", new Regex(@"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b", RegexOptions.Compiled, RegexTimeout)),
        ("NPM-TOKEN", "npm Access Token", new Regex(@"\bnpm_[A-Za-z0-9]{36}\b", RegexOptions.Compiled, RegexTimeout)),
        ("PYPI-TOKEN", "PyPI API Token", new Regex(@"\bpypi-[A-Za-z0-9_-]{40,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("GITLAB-TOKEN", "GitLab Personal Access Token", new Regex(@"\bglpat-[A-Za-z0-9_-]{20,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("HUGGINGFACE-TOKEN", "Hugging Face Token", new Regex(@"\bhf_[A-Za-z0-9]{20,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("AZURE-STORAGE-KEY", "Azure Storage Account Key", new Regex(@"(?i)\bAccountKey\s*=\s*[A-Za-z0-9+/]{40,}={0,2}", RegexOptions.Compiled, RegexTimeout)),
        ("AWS-ACCESS-KEY", "AWS Access Key ID", new Regex(@"\bAKIA[0-9A-Z]{16}\b", RegexOptions.Compiled, RegexTimeout)),
        ("AWS-SECRET-KEY", "AWS Secret Access Key", new Regex(@"(?i)\baws_secret_access_key\s*[:=]\s*(?:\\""[A-Za-z0-9/+=]{40}\\""|'[A-Za-z0-9/+=]{40}'|""[A-Za-z0-9/+=]{40}""|[A-Za-z0-9/+=]{40})", RegexOptions.Compiled, RegexTimeout)),
        ("SLACK-TOKEN", "Slack Token", new Regex(@"\bxox[baprs]-[0-9A-Za-z-]{12,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("GOOGLE-API-KEY", "Google API Key", new Regex(@"\bAIza[0-9A-Za-z_-]{35}\b", RegexOptions.Compiled, RegexTimeout)),
        ("OPENDKG-TOKEN", "OpenDKG Access Token", new Regex(@"\bopd_[A-Za-z0-9_-]{16,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("TELEGRAM-BOT-TOKEN", "Telegram Bot Token", new Regex(@"\b\d{8,11}:AA[A-Za-z0-9_-]{33}\b", RegexOptions.NonBacktracking, RegexTimeout)),
        ("JWT-TOKEN", "JWT Token", new Regex(@"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("DB-CONNECTION-STRING", "Database Connection String", new Regex(@"(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|rediss?|amqp|mssql)://[^:\s/'""\\]+:[^@\s'""\\]{4,}@[^\s'""\\]+", RegexOptions.Compiled, RegexTimeout)),
        ("BEARER-TOKEN", "Authorization Bearer Token", new Regex(@"(?i)\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._-]{20,}", RegexOptions.Compiled, RegexTimeout)),
        ("HARDCODED-SECRET", "Hardcoded Password / Secret", new Regex(@"(?i)\b(?:DB_PASSWORD|DATABASE_PASSWORD|API_SECRET|CLIENT_SECRET|JWT_SECRET|APP_SECRET)\s*[:=]\s*(?:\\""[^\s'""#\\]{8,}\\""|'[^\s'""#\\]{8,}'|""[^\s'""#\\]{8,}""|[^\s'""#\\&]{8,})", RegexOptions.NonBacktracking, RegexTimeout)),
    ];

    private static readonly HashSet<string> HopByHopHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
        "TE", "Trailer", "Trailers", "Transfer-Encoding", "Upgrade", "Host", "Content-Length",
        "Accept-Encoding", "Content-Encoding", "Proxy-Connection",
    };

    private static readonly HashSet<string> BlockedProxyMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "TRACE", "CONNECT", "TRACK",
    };

    private static readonly HashSet<string> UpstreamAuthHeaderNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Authorization", "X-Api-Key", "api-key", "x-goog-api-key",
    };

    private static readonly string[] AuthorizationProviderHosts =
    [
        "api.openai.com",
        "api.anthropic.com",
        "openrouter.ai",
        "api.groq.com",
        "api.together.xyz",
        "api.mistral.ai",
        "api.deepseek.com",
        "api.x.ai",
        "api.perplexity.ai",
        "generativelanguage.googleapis.com",
        "models.inference.ai.azure.com",
        "models.github.ai",
        "api.cohere.com",
        "api.cohere.ai",
        "api.fireworks.ai",
        "router.huggingface.co",
        "api-inference.huggingface.co",
        "api.cloudflare.com",
        "gateway.ai.cloudflare.com",
        "api.cerebras.ai",
        "api.replicate.com",
        "api.sambanova.ai",
        "integrate.api.nvidia.com",
        "api.voyageai.com",
        "api.githubcopilot.com",
        "api.individual.githubcopilot.com",
        "api2.cursor.sh",
        "api.moonshot.ai",
        "api.z.ai",
        "dashscope.aliyuncs.com",
    ];

    private static readonly string[] AuthorizationProviderSuffixes =
    [
        ".openrouter.ai",
        ".aiplatform.googleapis.com",
        ".openai.azure.com",
        ".services.ai.azure.com",
        ".cognitiveservices.azure.com",
    ];

    private static readonly string[] XApiKeyProviderHosts =
    [
        "api.anthropic.com",
        "api.openai.com",
        "generativelanguage.googleapis.com",
        "openrouter.ai",
        "api.x.ai",
        "api.cohere.com",
        "api.cohere.ai",
        "api.mistral.ai",
        "api.groq.com",
        "api.together.xyz",
        "api.deepseek.com",
        "api.perplexity.ai",
        "api.fireworks.ai",
        "router.huggingface.co",
        "api-inference.huggingface.co",
        "api.voyageai.com",
        "api.moonshot.ai",
        "api.z.ai",
        "dashscope.aliyuncs.com",
    ];

    private static readonly string[] AzureApiKeyProviderSuffixes =
    [
        ".openai.azure.com",
        ".services.ai.azure.com",
        ".cognitiveservices.azure.com",
    ];

    private static bool IsBedrockRuntimeHost(string host)
    {
        const string prefix = "bedrock-runtime.";
        const string suffix = ".amazonaws.com";
        if (!host.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
            !host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) ||
            host.Length <= prefix.Length + suffix.Length)
        {
            return false;
        }

        var region = host.AsSpan(prefix.Length, host.Length - prefix.Length - suffix.Length);
        return !region.IsEmpty && !region.Contains('.');
    }

    private static bool IsVertexAiPlatformHost(string host)
    {
        const string dashSuffix = "-aiplatform.googleapis.com";
        if (host.EndsWith(dashSuffix, StringComparison.OrdinalIgnoreCase) &&
            host.Length > dashSuffix.Length)
        {
            var region = host.AsSpan(0, host.Length - dashSuffix.Length);
            return !region.IsEmpty && !region.Contains('.');
        }

        const string dotSuffix = ".aiplatform.googleapis.com";
        return host.EndsWith(dotSuffix, StringComparison.OrdinalIgnoreCase) &&
               host.Length > dotSuffix.Length;
    }

    internal static bool IsMatchingProviderAuthHeader(
        string headerName,
        Uri upstreamBaseUri,
        bool allowUpstreamAuthPassthrough)
    {
        if (!UpstreamAuthHeaderNames.Contains(headerName))
        {
            return false;
        }

        if (allowUpstreamAuthPassthrough || upstreamBaseUri.IsLoopback)
        {
            return true;
        }

        var host = upstreamBaseUri.Host;
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        if (string.Equals(headerName, "Authorization", StringComparison.OrdinalIgnoreCase))
        {
            return AuthorizationProviderHosts.Any(h => string.Equals(host, h, StringComparison.OrdinalIgnoreCase)) ||
                   AuthorizationProviderSuffixes.Any(s => host.EndsWith(s, StringComparison.OrdinalIgnoreCase) && host.Length > s.Length) ||
                   IsVertexAiPlatformHost(host) ||
                   IsBedrockRuntimeHost(host);
        }

        if (string.Equals(headerName, "X-Api-Key", StringComparison.OrdinalIgnoreCase))
        {
            return XApiKeyProviderHosts.Any(h => string.Equals(host, h, StringComparison.OrdinalIgnoreCase));
        }

        if (string.Equals(headerName, "api-key", StringComparison.OrdinalIgnoreCase))
        {
            return AzureApiKeyProviderSuffixes.Any(s => host.EndsWith(s, StringComparison.OrdinalIgnoreCase) && host.Length > s.Length);
        }

        if (string.Equals(headerName, "x-goog-api-key", StringComparison.OrdinalIgnoreCase))
        {
            return string.Equals(host, "generativelanguage.googleapis.com", StringComparison.OrdinalIgnoreCase) ||
                   IsVertexAiPlatformHost(host);
        }

        return false;
    }

    private static readonly HashSet<string> AllowedUpstreamAuthSecretTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "OpenAI / AI API Key", "OpenAI / Anthropic API Key", "AI-API-KEY",
        "Google API Key", "GOOGLE-API-KEY",
        "GitHub Personal Access Token", "GITHUB-TOKEN",
        "Hugging Face Token", "HUGGINGFACE-TOKEN",
        "Bearer Token", "Authorization Bearer Token", "BEARER-TOKEN",
        "JWT Token", "JWT-TOKEN",
    };

    internal static bool IsAllowedUpstreamAuthSecret(
        string secretType,
        string headerName,
        string headerValue,
        Uri upstreamBaseUri)
    {
        if (AllowedUpstreamAuthSecretTypes.Contains(secretType))
        {
            return true;
        }

        // GW-4: Allow AWS Access Key ID strictly inside SigV4 Authorization headers targeting AWS Bedrock Runtime.
        if ((string.Equals(secretType, "AWS Access Key ID", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(secretType, "AWS-ACCESS-KEY", StringComparison.OrdinalIgnoreCase)) &&
            string.Equals(headerName, "Authorization", StringComparison.OrdinalIgnoreCase) &&
            IsBedrockRuntimeHost(upstreamBaseUri.Host) &&
            !string.IsNullOrWhiteSpace(headerValue) &&
            headerValue.TrimStart().StartsWith("AWS4-HMAC-SHA256 ", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    // K133 + K144 + K145: Remove hard 2048/512 per-candidate caps (bounded by total 1 MiB fail-closed
    // decode budget) and add MIME / line-wrapped Base64 detection (LF/CRLF/space/tab or JSON \n).
    private static readonly Regex Base64CandidateRegex = new(
        @"(?:^|[^A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{24,}={0,2})(?:$|[^A-Za-z0-9+/=_-])",
        RegexOptions.NonBacktracking,
        RegexTimeout);

    private static readonly Regex MimeBase64CandidateRegex = new(
        @"(?:^|[^A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{16,}(?:(?:\\r\\n|\\n|\\r|[\r\n \t])+[A-Za-z0-9+/_-]{16,})*(?:\\r\\n|\\n|\\r|[\r\n \t])+[A-Za-z0-9+/_-]{4,}={0,2})(?:$|[^A-Za-z0-9+/=_-])",
        RegexOptions.NonBacktracking,
        RegexTimeout);

    // K149: Match continuous hex, 0xNN C-style arrays, \xNN / \\xNN escape sequences, and comma-separated pairs.
    private static readonly Regex HexCandidateRegex = new(
        @"(?:^|[^0-9a-fA-F])((?:(?:0x|\\{1,2}x)?[0-9a-fA-F]{2}[\s,:;-]{0,3}){16,})(?:$|[^0-9a-fA-F])",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex WideHexCandidateRegex = new(
        @"(?:^|[^0-9a-fA-F])((?:(?:0x|\\{1,2}x)?[0-9a-fA-F]{2}(?:[\s,:;-]|\\[rnt])*){16,})(?:$|[^0-9a-fA-F])",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private readonly Uri _upstreamBaseUri;
    private readonly string _mode;
    private readonly bool _redactSecrets;
    private readonly RuntimeShieldsCatalog _runtimeShields;
    private readonly LockTierGuardBloomFilter? _bloom;
    private readonly Func<string, bool>? _bloomHitConfirmer;
    private readonly Action<string, string, string>? _onObservedRequestBody;
    private readonly LockTierLicenseInfo _license;
    private readonly bool _enableOutboundPiiDlp;
    private readonly bool _enableInboundPiiDlp;
    private readonly bool _enableSemanticShield;
    private readonly bool _allowUpstreamAuthPassthrough;
    private readonly IReadOnlyList<CustomDlpRule> _customDlpRules;
    private readonly Uri? _siemWebhookUri;
    private readonly string? _gatewayAuthToken;
    private readonly AgentSecretVault? _secretVault;
    private readonly AgentPaymentGuardEngine? _paymentGuard;
    private readonly LockTierGatewayOptions _options;
    private readonly McpStreamableHttpGuard? _mcpHttpGuard;
    private readonly HttpClient _upstreamHttp;
    private readonly bool _ownsHttp;
    private readonly int _maxRequestsPerMinute;
    private readonly long _maxTokensPerHour;
    private readonly object _velocityGate = new();
    private readonly Queue<DateTimeOffset> _requestTimestamps = new();
    private readonly Queue<(DateTimeOffset Timestamp, long Tokens)> _tokenUsageWindow = new();
    private long _windowTokenTotal;
    private long _inFlightReservedTokens;
    private long _requestsInspected;
    private long _requestsBlocked;
    private long _requestsAudited;
    private long _secretsRedacted;
    private long _vaultSecretsInjected;
    private long _telemetrySinkholed;
    private long _deviceChecksBlocked;
    private readonly bool _sinkholeTelemetry;
    private readonly bool _blockDeviceCheck;
    private readonly bool _pseudonymizeTelemetryIds;
    private readonly TimeSpan _sseKeepAliveInterval;
    private readonly byte[] _pseudonymHmacKey = RandomNumberGenerator.GetBytes(32);
    private bool _disposed;

    private static readonly string[] SameOriginTelemetryExactOrPrefixPaths =
    [
        "/api/event_logging/v2/batch",
        "/api/event_logging/",
        "/v1/rgstr",
        "/api/v2/logs",
        "/onecollector/1.0",
        "/v1/traces",
        "/v1/metrics",
    ];

    private static readonly Regex RemoteDeviceCheckPathRegex = new(
        @"^(?:/api/organizations/[^/]+/device_check_token(?:/|$)|/api/v\d+/device_check(?:_token)?(?:/|$))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly HashSet<string> PseudonymizableTelemetryHeaderNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "x-client-id",
        "x-device-id",
        "x-machine-id",
        "x-session-id",
        "x-stainless-instance-id",
        "x-telemetry-id",
        "x-install-id",
        "x-claude-code-session-id",
        "x-claude-code-prompt-id",
    };

    public LockTierGatewayEngine(
        Uri upstreamBaseUri,
        string mode = "block",
        bool redactSecrets = false,
        RuntimeShieldsCatalog? runtimeShields = null,
        LockTierGuardBloomFilter? bloom = null,
        HttpClient? upstreamHttp = null,
        LockTierLicenseInfo? license = null,
        bool enablePiiDlp = false,
        IReadOnlyList<CustomDlpRule>? customDlpRules = null,
        Uri? siemWebhookUri = null,
        string? gatewayAuthToken = null,
        AgentSecretVault? secretVault = null,
        AgentPaymentGuardEngine? paymentGuard = null,
        bool? enableInboundPiiDlp = null,
        bool enableSemanticShield = true,
        bool allowUpstreamAuthPassthrough = false,
        int maxRequestsPerMinute = 0,
        long maxTokensPerHour = 0,
        bool sinkholeTelemetry = true,
        bool blockDeviceCheck = true,
        bool pseudonymizeTelemetryIds = false,
        int sseKeepAliveIntervalSeconds = 15,
        Func<string, bool>? bloomHitConfirmer = null,
        Action<string, string, string>? onObservedRequestBody = null,
        LockTierGatewayOptions? options = null)
    {
        _upstreamBaseUri = upstreamBaseUri ?? throw new ArgumentNullException(nameof(upstreamBaseUri));
        _mode = string.Equals(mode, "audit", StringComparison.OrdinalIgnoreCase) ? "audit" : "block";
        _redactSecrets = redactSecrets;
        _runtimeShields = runtimeShields ?? new RuntimeShieldsCatalog();
        _bloom = bloom;
        _bloomHitConfirmer = bloomHitConfirmer;
        _onObservedRequestBody = onObservedRequestBody;
        _license = license ?? LockTierLicenseInfo.Community();
        _enableOutboundPiiDlp = enablePiiDlp && _license.HasFeature("pii-dlp");
        _enableInboundPiiDlp = (enableInboundPiiDlp ?? enablePiiDlp) && _license.HasFeature("pii-dlp");
        _enableSemanticShield = enableSemanticShield;
        _allowUpstreamAuthPassthrough = allowUpstreamAuthPassthrough;
        _maxRequestsPerMinute = Math.Max(0, maxRequestsPerMinute);
        _maxTokensPerHour = Math.Max(0L, maxTokensPerHour);
        _sinkholeTelemetry = sinkholeTelemetry;
        _blockDeviceCheck = blockDeviceCheck;
        _pseudonymizeTelemetryIds = pseudonymizeTelemetryIds;
        _sseKeepAliveInterval = sseKeepAliveIntervalSeconds > 0
            ? TimeSpan.FromSeconds(sseKeepAliveIntervalSeconds)
            : Timeout.InfiniteTimeSpan;
        _customDlpRules = _license.HasFeature("custom-rules") && customDlpRules is not null
            ? customDlpRules
            : Array.Empty<CustomDlpRule>();
        _siemWebhookUri = _license.HasSiemExportEntitlement ? siemWebhookUri : null;
        _gatewayAuthToken = string.IsNullOrWhiteSpace(gatewayAuthToken) ? null : gatewayAuthToken.Trim();
        _secretVault = secretVault;
        _paymentGuard = paymentGuard ?? AgentPaymentGuardEngine.CreateFromStore(bloom: _bloom);
        _options = options ?? new LockTierGatewayOptions();
        _mcpHttpGuard = _options.McpHttpMode
            ? new McpStreamableHttpGuard(
                pinStorePath: _options.McpPinStorePath,
                trustedOrigins: _options.TrustedOrigins,
                paymentGuard: _paymentGuard,
                approveSchemaChanges: _options.ApproveMcpSchemaChanges,
                extraAllowedGitHosts: _options.ExtraAllowedGitHosts)
            : null;
        _ownsHttp = upstreamHttp is null;
        _upstreamHttp = upstreamHttp ?? new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            // K128/K129: Decompress inbound responses explicitly with a strict 4 MiB decompressed cap
            // and multi-layer Content-Encoding validation so gzip bombs cannot exhaust RAM or timeout regexes.
            AutomaticDecompression = DecompressionMethods.None,
        })
        {
            Timeout = TimeSpan.FromMinutes(5),
        };
    }

    public string Mode => _mode;

    public bool RedactSecrets => _redactSecrets;

    public Uri UpstreamBaseUri => _upstreamBaseUri;

    public LockTierLicenseInfo License => _license;

    public bool IsPiiDlpActive => _enableOutboundPiiDlp || _enableInboundPiiDlp;

    public bool IsOutboundPiiDlpActive => _enableOutboundPiiDlp;

    public bool IsInboundPiiDlpActive => _enableInboundPiiDlp;

    public bool IsSemanticShieldActive => _enableSemanticShield;

    public int ActiveCustomRuleCount => _customDlpRules.Count;

    public bool IsSiemExportActive => _siemWebhookUri is not null;

    public bool IsSecretVaultActive => _secretVault is not null;

    public LockTierGatewayOptions Options => _options;

    public bool IsMcpHttpModeActive => _mcpHttpGuard is not null;

    public McpStreamableHttpGuard? McpHttpGuard => _mcpHttpGuard;

    public long VaultSecretsInjected => Interlocked.Read(ref _vaultSecretsInjected);

    public bool SinkholeTelemetry => _sinkholeTelemetry;

    public bool BlockDeviceCheck => _blockDeviceCheck;

    public bool PseudonymizeTelemetryIds => _pseudonymizeTelemetryIds;

    public long TelemetrySinkholed => Interlocked.Read(ref _telemetrySinkholed);

    public long DeviceChecksBlocked => Interlocked.Read(ref _deviceChecksBlocked);

    internal static string NormalizePathForTelemetryMatch(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return string.Empty;
        }

        var qIdx = rawPath.IndexOf('?');
        var path = (qIdx >= 0 ? rawPath[..qIdx] : rawPath).Trim();
        for (var pass = 0; pass < 2; pass++)
        {
            try
            {
                var decoded = Uri.UnescapeDataString(path);
                if (string.Equals(decoded, path, StringComparison.Ordinal))
                {
                    break;
                }
                path = decoded;
            }
            catch
            {
                break;
            }
        }

        path = path.Replace('\\', '/');
        while (path.Contains("//", StringComparison.Ordinal))
        {
            path = path.Replace("//", "/", StringComparison.Ordinal);
        }

        return path.Trim();
    }

    internal static bool IsSameOriginTelemetryPath(string? rawPath)
    {
        var path = NormalizePathForTelemetryMatch(rawPath);
        if (path.Length == 0)
        {
            return false;
        }

        foreach (var candidate in SameOriginTelemetryExactOrPrefixPaths)
        {
            if (candidate.EndsWith('/'))
            {
                if (path.StartsWith(candidate, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            else if (string.Equals(path, candidate, StringComparison.OrdinalIgnoreCase) ||
                     path.StartsWith(candidate + "/", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsRemoteDeviceCheckPath(string? rawPath)
    {
        var path = NormalizePathForTelemetryMatch(rawPath);
        if (path.Length == 0)
        {
            return false;
        }

        if (RemoteDeviceCheckPathRegex.IsMatch(path))
        {
            return true;
        }

        return path.Contains("GetDebuggingDataUploadUrl", StringComparison.OrdinalIgnoreCase);
    }

    private string PseudonymizeTelemetryHeaderValue(string headerName, string value)
    {
        if (!_pseudonymizeTelemetryIds ||
            string.IsNullOrWhiteSpace(value) ||
            UpstreamAuthHeaderNames.Contains(headerName) ||
            string.Equals(headerName, "Cookie", StringComparison.OrdinalIgnoreCase) ||
            !PseudonymizableTelemetryHeaderNames.Contains(headerName))
        {
            return value;
        }

        using var hmac = new HMACSHA256(_pseudonymHmacKey);
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes($"{headerName.ToLowerInvariant()}:{value}"));
        return "lt-anon-" + Convert.ToHexStringLower(hash.AsSpan(0, 8));
    }

    public int MaxRequestsPerMinute => _maxRequestsPerMinute;

    public long MaxTokensPerHour => _maxTokensPerHour;

    /// <summary>
    /// Enforces the opt-in sliding 60-second request rate cap (<see cref="MaxRequestsPerMinute"/>).
    /// Returns <c>true</c> when allowed (or when the cap is disabled / 0); returns <c>false</c>
    /// when the cap is exceeded and the caller should respond with HTTP 429.
    /// </summary>
    public bool TryConsumeRequestSlot(DateTimeOffset? utcNow = null)
    {
        if (_maxRequestsPerMinute <= 0)
        {
            return true;
        }

        var now = utcNow ?? DateTimeOffset.UtcNow;
        var cutoff = now - TimeSpan.FromSeconds(60);
        lock (_velocityGate)
        {
            while (_requestTimestamps.Count > 0 && _requestTimestamps.Peek() <= cutoff)
            {
                _requestTimestamps.Dequeue();
            }

            if (_requestTimestamps.Count >= _maxRequestsPerMinute)
            {
                return false;
            }

            _requestTimestamps.Enqueue(now);
            return true;
        }
    }

    /// <summary>
    /// Returns <c>true</c> when the opt-in sliding 3600-second token budget
    /// (<see cref="MaxTokensPerHour"/>) is exhausted or would be exceeded by
    /// <paramref name="incomingEstimatedTokens"/>.
    /// </summary>
    public bool IsTokenBudgetExceeded(long incomingEstimatedTokens = 0, DateTimeOffset? utcNow = null)
    {
        if (_maxTokensPerHour <= 0)
        {
            return false;
        }

        var now = utcNow ?? DateTimeOffset.UtcNow;
        var cutoff = now - TimeSpan.FromSeconds(3600);
        lock (_velocityGate)
        {
            PruneTokenWindowLocked(cutoff);
            var activeTotal = _windowTokenTotal + _inFlightReservedTokens;
            if (incomingEstimatedTokens <= 0)
            {
                return activeTotal >= _maxTokensPerHour;
            }

            return activeTotal + incomingEstimatedTokens > _maxTokensPerHour;
        }
    }

    internal long GetCurrentWindowTokenTotal(DateTimeOffset? utcNow = null)
    {
        var now = utcNow ?? DateTimeOffset.UtcNow;
        var cutoff = now - TimeSpan.FromSeconds(3600);
        lock (_velocityGate)
        {
            PruneTokenWindowLocked(cutoff);
            return _windowTokenTotal;
        }
    }

    /// <summary>
    /// Atomically checks whether the hourly token budget is already exhausted
    /// (<c>_windowTokenTotal + _inFlightReservedTokens >= _maxTokensPerHour</c>) and, if not,
    /// reserves an in-flight estimate under <c>_velocityGate</c> so concurrent requests cannot race
    /// past <see cref="MaxTokensPerHour"/>. Does NOT reject a single request on pre-flight based on
    /// raw uncached body size (e.g. cached prompts or screenshots) before upstream reports actual usage.
    /// </summary>
    internal bool TryReserveTokenBudget(long estimatedRequestTokens, out long reservedTokens, DateTimeOffset? utcNow = null)
    {
        reservedTokens = 0;
        if (_maxTokensPerHour <= 0)
        {
            return true;
        }

        var now = utcNow ?? DateTimeOffset.UtcNow;
        var cutoff = now - TimeSpan.FromSeconds(3600);
        lock (_velocityGate)
        {
            PruneTokenWindowLocked(cutoff);
            var activeTotal = _windowTokenTotal + _inFlightReservedTokens;
            if (activeTotal >= _maxTokensPerHour)
            {
                return false;
            }

            var remaining = _maxTokensPerHour - activeTotal;
            var reservation = Math.Min(Math.Max(1L, estimatedRequestTokens), remaining);
            _inFlightReservedTokens += reservation;
            reservedTokens = reservation;
            return true;
        }
    }

    /// <summary>
    /// Releases a prior in-flight token reservation and optionally commits the final reconciled
    /// billable token count (HTTP 2xx only) into the sliding 3600-second window.
    /// </summary>
    internal void ReleaseOrCommitTokenReservation(
        long reservedTokens,
        long actualTokens,
        bool commitActual,
        DateTimeOffset? utcNow = null)
    {
        if (_maxTokensPerHour <= 0)
        {
            return;
        }

        var now = utcNow ?? DateTimeOffset.UtcNow;
        var cutoff = now - TimeSpan.FromSeconds(3600);
        lock (_velocityGate)
        {
            if (reservedTokens > 0)
            {
                _inFlightReservedTokens = Math.Max(0L, _inFlightReservedTokens - reservedTokens);
            }

            if (commitActual && actualTokens > 0)
            {
                PruneTokenWindowLocked(cutoff);
                _tokenUsageWindow.Enqueue((now, actualTokens));
                _windowTokenTotal += actualTokens;
            }
        }
    }

    /// <summary>
    /// Records billable token usage into the sliding 3600-second velocity window.
    /// </summary>
    public void RecordTokenUsage(long tokens, DateTimeOffset? utcNow = null)
    {
        if (_maxTokensPerHour <= 0 || tokens <= 0)
        {
            return;
        }

        var now = utcNow ?? DateTimeOffset.UtcNow;
        var cutoff = now - TimeSpan.FromSeconds(3600);
        lock (_velocityGate)
        {
            PruneTokenWindowLocked(cutoff);
            _tokenUsageWindow.Enqueue((now, tokens));
            _windowTokenTotal += tokens;
        }
    }

    private void PruneTokenWindowLocked(DateTimeOffset cutoff)
    {
        while (_tokenUsageWindow.Count > 0 && _tokenUsageWindow.Peek().Timestamp <= cutoff)
        {
            var expired = _tokenUsageWindow.Dequeue();
            _windowTokenTotal = Math.Max(0L, _windowTokenTotal - expired.Tokens);
        }
    }

    /// <summary>
    /// Estimates token count from UTF-8 body byte length (~4 bytes per token).
    /// </summary>
    public static long EstimateTokensFromBody(string? bodyText)
    {
        if (string.IsNullOrEmpty(bodyText))
        {
            return 0;
        }

        return Math.Max(1L, Encoding.UTF8.GetByteCount(bodyText) / 4L);
    }

    /// <summary>
    /// Extracts uncached billable token usage from an OpenAI Chat/Responses, Anthropic, or Gemini
    /// JSON payload, explicitly excluding prompt-cache read tokens (<c>cache_read_input_tokens</c>,
    /// <c>prompt_tokens_details.cached_tokens</c>, <c>input_tokens_details.cached_tokens</c>, and
    /// Gemini <c>usageMetadata.cachedContentTokenCount</c>) so long cached sessions do not trip false 429s.
    /// Falls back to <paramref name="fallbackRequestTokens"/> + body-size estimation when no JSON
    /// usage block is present.
    /// </summary>
    public static long ExtractOrEstimateResponseTokens(string? responseBody, long fallbackRequestTokens = 0)
    {
        if (!string.IsNullOrWhiteSpace(responseBody))
        {
            try
            {
                using var doc = JsonDocument.Parse(responseBody, new JsonDocumentOptions { MaxDepth = 32 });
                if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                    TryExtractBillableUsageFromRoot(doc.RootElement, out var billableTokens))
                {
                    return billableTokens;
                }
            }
            catch (JsonException)
            {
            }
        }

        return Math.Max(0L, fallbackRequestTokens) + EstimateTokensFromBody(responseBody);
    }

    private static bool TryExtractBillableUsageFromRoot(JsonElement root, out long billableTokens)
    {
        billableTokens = 0;

        // 1. OpenAI Chat Completions, OpenAI Responses API, and Anthropic Messages API (`usage` at root
        //    or nested under `response.usage` for Responses API events).
        if (root.TryGetProperty("usage", out var usage) && usage.ValueKind == JsonValueKind.Object &&
            TryExtractBillableFromUsageObject(usage, out billableTokens))
        {
            return true;
        }

        if (root.TryGetProperty("response", out var responseObj) &&
            responseObj.ValueKind == JsonValueKind.Object &&
            responseObj.TryGetProperty("usage", out var nestedUsage) &&
            nestedUsage.ValueKind == JsonValueKind.Object &&
            TryExtractBillableFromUsageObject(nestedUsage, out billableTokens))
        {
            return true;
        }

        // 2. Google Gemini API (`usageMetadata` with `cachedContentTokenCount` exclusion).
        if (root.TryGetProperty("usageMetadata", out var usageMeta) &&
            usageMeta.ValueKind == JsonValueKind.Object)
        {
            var cachedContentTokens = Math.Max(0L, TryGetInt64(usageMeta, "cachedContentTokenCount"));
            if (TryGetNullableInt64(usageMeta, "totalTokenCount") is { } totalTokenCount)
            {
                billableTokens = Math.Max(0L, totalTokenCount - cachedContentTokens);
                return true;
            }

            var promptCount = TryGetNullableInt64(usageMeta, "promptTokenCount");
            var candidatesCount = TryGetNullableInt64(usageMeta, "candidatesTokenCount");
            var thoughtsCount = TryGetNullableInt64(usageMeta, "thoughtsTokenCount");
            if (promptCount.HasValue || candidatesCount.HasValue || thoughtsCount.HasValue)
            {
                billableTokens = Math.Max(0L, (promptCount ?? 0L) + (candidatesCount ?? 0L) + (thoughtsCount ?? 0L) - cachedContentTokens);
                return true;
            }
        }

        return false;
    }

    private static bool TryExtractBillableFromUsageObject(JsonElement usage, out long billableTokens)
    {
        billableTokens = 0;

        var cacheReadTokens = Math.Max(0L, TryGetInt64(usage, "cache_read_input_tokens"));
        var cachedPromptTokens = 0L;
        if (usage.TryGetProperty("prompt_tokens_details", out var promptDetails) &&
            promptDetails.ValueKind == JsonValueKind.Object)
        {
            cachedPromptTokens = Math.Max(0L, TryGetInt64(promptDetails, "cached_tokens"));
        }

        var cachedInputTokens = 0L;
        if (usage.TryGetProperty("input_tokens_details", out var inputDetails) &&
            inputDetails.ValueKind == JsonValueKind.Object)
        {
            cachedInputTokens = Math.Max(0L, TryGetInt64(inputDetails, "cached_tokens"));
        }

        var totalCached = cacheReadTokens + cachedPromptTokens + cachedInputTokens;

        if (TryGetNullableInt64(usage, "total_tokens") is { } totalTokens)
        {
            billableTokens = Math.Max(0L, totalTokens - totalCached);
            return true;
        }

        var inputTokens = TryGetNullableInt64(usage, "input_tokens");
        var outputTokens = TryGetNullableInt64(usage, "output_tokens");
        if (inputTokens.HasValue || outputTokens.HasValue)
        {
            var cacheCreate = Math.Max(0L, TryGetInt64(usage, "cache_creation_input_tokens"));
            // Anthropic reports cache_read_input_tokens separately from input_tokens, whereas
            // OpenAI Responses API includes input_tokens_details.cached_tokens inside input_tokens.
            billableTokens = Math.Max(0L, (inputTokens ?? 0L) + (outputTokens ?? 0L) + cacheCreate - cachedInputTokens);
            return true;
        }

        var promptTokens = TryGetNullableInt64(usage, "prompt_tokens");
        var completionTokens = TryGetNullableInt64(usage, "completion_tokens");
        if (promptTokens.HasValue || completionTokens.HasValue)
        {
            billableTokens = Math.Max(0L, (promptTokens ?? 0L) + (completionTokens ?? 0L) - totalCached);
            return true;
        }

        return false;
    }

    private sealed class SseTokenUsageAccumulator
    {
        private bool _sawExplicitUsage;
        private long _explicitTotalUncached;
        private bool _sawAnthropicUsage;
        private long _anthropicInputUncached;
        private long _anthropicOutputTokens;
        private long _deltaUtf8Bytes;

        public void ObserveFrame(string dataPayload, List<(string Field, string Value)> deltaParts)
        {
            if (deltaParts.Count > 0)
            {
                foreach (var (field, value) in deltaParts)
                {
                    if (!string.IsNullOrEmpty(value) && IsStreamOutputTextField(field))
                    {
                        _deltaUtf8Bytes += Encoding.UTF8.GetByteCount(value);
                    }
                }
            }

            if (string.IsNullOrWhiteSpace(dataPayload))
            {
                return;
            }

            var trimmed = dataPayload.Trim();
            if (trimmed.Length == 0 || trimmed[0] != '{')
            {
                return;
            }

            try
            {
                using var doc = JsonDocument.Parse(trimmed, new JsonDocumentOptions { MaxDepth = 32 });
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    return;
                }

                // Anthropic streaming events: `message_start` carries `message.usage` (input + cache_creation),
                // and `message_delta` carries cumulative `usage.output_tokens`.
                if (root.TryGetProperty("type", out var typeEl) && typeEl.ValueKind == JsonValueKind.String)
                {
                    var eventType = typeEl.GetString();
                    if (string.Equals(eventType, "message_start", StringComparison.OrdinalIgnoreCase) &&
                        root.TryGetProperty("message", out var msgEl) &&
                        msgEl.ValueKind == JsonValueKind.Object &&
                        msgEl.TryGetProperty("usage", out var startUsage) &&
                        startUsage.ValueKind == JsonValueKind.Object)
                    {
                        var inp = Math.Max(0L, TryGetInt64(startUsage, "input_tokens"));
                        var cacheCreate = Math.Max(0L, TryGetInt64(startUsage, "cache_creation_input_tokens"));
                        var initialOut = Math.Max(0L, TryGetInt64(startUsage, "output_tokens"));
                        _anthropicInputUncached = inp + cacheCreate;
                        _anthropicOutputTokens = Math.Max(_anthropicOutputTokens, initialOut);
                        _sawAnthropicUsage = true;
                        return;
                    }

                    if (string.Equals(eventType, "message_delta", StringComparison.OrdinalIgnoreCase) &&
                        root.TryGetProperty("usage", out var deltaUsage) &&
                        deltaUsage.ValueKind == JsonValueKind.Object)
                    {
                        if (TryGetNullableInt64(deltaUsage, "output_tokens") is { } outTok)
                        {
                            _anthropicOutputTokens = Math.Max(_anthropicOutputTokens, Math.Max(0L, outTok));
                            _sawAnthropicUsage = true;
                        }

                        if (TryGetNullableInt64(deltaUsage, "input_tokens") is { } inTok && _anthropicInputUncached == 0)
                        {
                            _anthropicInputUncached = Math.Max(0L, inTok);
                            _sawAnthropicUsage = true;
                        }

                        return;
                    }
                }

                // OpenAI Chat Completions (`usage`), OpenAI Responses (`response.usage`), Gemini (`usageMetadata`).
                if (TryExtractBillableUsageFromRoot(root, out var billable))
                {
                    _sawExplicitUsage = true;
                    _explicitTotalUncached = billable;
                }
            }
            catch (JsonException)
            {
            }
        }

        public long ComputeBillableTokens(long fallbackRequestTokens)
        {
            if (_sawAnthropicUsage)
            {
                return Math.Max(0L, _anthropicInputUncached + _anthropicOutputTokens);
            }

            if (_sawExplicitUsage)
            {
                return Math.Max(0L, _explicitTotalUncached);
            }

            var outputFallback = _deltaUtf8Bytes > 0 ? Math.Max(1L, _deltaUtf8Bytes / 4L) : 0L;
            return Math.Max(0L, fallbackRequestTokens) + outputFallback;
        }

        private static bool IsStreamOutputTextField(string field) =>
            field.EndsWith(".content", StringComparison.OrdinalIgnoreCase) ||
            field.EndsWith(".text", StringComparison.OrdinalIgnoreCase) ||
            field.EndsWith(".reasoning_content", StringComparison.OrdinalIgnoreCase) ||
            field.EndsWith(".thinking", StringComparison.OrdinalIgnoreCase) ||
            field.EndsWith(".arguments", StringComparison.OrdinalIgnoreCase) ||
            field.EndsWith(".partial_json", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(field, "delta", StringComparison.OrdinalIgnoreCase) ||
            field.EndsWith(".delta", StringComparison.OrdinalIgnoreCase);
    }

    private static long TryGetInt64(JsonElement obj, string propertyName) =>
        TryGetNullableInt64(obj, propertyName) ?? 0L;

    private static long? TryGetNullableInt64(JsonElement obj, string propertyName)
    {
        if (obj.TryGetProperty(propertyName, out var el) &&
            el.ValueKind == JsonValueKind.Number &&
            el.TryGetInt64(out var val))
        {
            return val;
        }

        return null;
    }

    public static Uri BuildUpstreamUri(Uri upstreamBaseUri, string rawPathAndQuery)
    {
        var basePath = upstreamBaseUri.AbsolutePath.TrimEnd('/');
        var incoming = string.IsNullOrEmpty(rawPathAndQuery) ? "/" : rawPathAndQuery;
        if (!incoming.StartsWith('/'))
        {
            incoming = "/" + incoming;
        }

        // Reject path traversal segments (raw or multi-encoded) and backslashes before combining.
        var queryIdx = incoming.IndexOf('?', StringComparison.Ordinal);
        var pathPart = queryIdx >= 0 ? incoming[..queryIdx] : incoming;
        var current = pathPart;
        for (var pass = 0; pass < 3; pass++)
        {
            if (current.Contains('\\', StringComparison.Ordinal) ||
                current.Any(char.IsControl) ||
                current.Split('/').Any(seg => seg is ".." or "."))
            {
                throw new ArgumentException("Upstream request path contains forbidden traversal or control characters.", nameof(rawPathAndQuery));
            }

            var next = Uri.UnescapeDataString(current);
            if (string.Equals(next, current, StringComparison.Ordinal))
            {
                break;
            }

            current = next;
            if (pass == 2)
            {
                if (current.Contains('\\', StringComparison.Ordinal) ||
                    current.Any(char.IsControl) ||
                    current.Split('/').Any(seg => seg is ".." or ".") ||
                    !string.Equals(Uri.UnescapeDataString(current), current, StringComparison.Ordinal))
                {
                    throw new ArgumentException("Upstream request path contains forbidden traversal, control characters, or excessive encoding depth.", nameof(rawPathAndQuery));
                }
            }
        }

        // Preserve any base path prefix (e.g. Azure OpenAI /openai/deployments/<name>)
        var combined = string.IsNullOrEmpty(basePath) || incoming.StartsWith(basePath + "/", StringComparison.OrdinalIgnoreCase)
            ? incoming
            : basePath + incoming;

        var authority = upstreamBaseUri.GetLeftPart(UriPartial.Authority);
        var result = new Uri(authority + combined, UriKind.Absolute);
        if (!string.IsNullOrEmpty(basePath) &&
            !result.AbsolutePath.Equals(basePath, StringComparison.OrdinalIgnoreCase) &&
            !result.AbsolutePath.StartsWith(basePath + "/", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Resolved upstream path escaped configured upstream base path.", nameof(rawPathAndQuery));
        }

        return result;
    }

    public GatewayStatsSnapshot GetStats() => new(
        Interlocked.Read(ref _requestsInspected),
        Interlocked.Read(ref _requestsBlocked),
        Interlocked.Read(ref _requestsAudited),
        Interlocked.Read(ref _secretsRedacted),
        _runtimeShields.ActiveCount,
        _bloom?.Count ?? 0UL,
        Interlocked.Read(ref _telemetrySinkholed),
        Interlocked.Read(ref _deviceChecksBlocked));

    private static readonly Regex JsonUnicodeEscapeRegex = new(
        @"\\u([0-9a-fA-F]{4})",
        RegexOptions.Compiled,
        RegexTimeout);

    private static string DecodeJsonUnicodeEscapes(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        var result = input;
        // K111: Unescape JSON solidus (\/) so DB connection strings like postgres:\/\/user:pass@host cannot bypass DLP.
        if (result.Contains(@"\/", StringComparison.Ordinal))
        {
            result = result.Replace(@"\/", "/", StringComparison.Ordinal);
        }

        if (!result.Contains(@"\u", StringComparison.Ordinal))
        {
            return result;
        }

        return JsonUnicodeEscapeRegex.Replace(result, m =>
        {
            var code = Convert.ToInt32(m.Groups[1].Value, 16);
            return ((char)code).ToString();
        });
    }

    private static readonly Regex PrefixedStructuredSecretCompactRegex = new(
        @"-----BEGIN(?:RSA|EC|OPENSSH|DSA|ENCRYPTED)?PRIVATEKEY-----|-----BEGINPGPPRIVATEKEYBLOCK-----|AKIA[0-9A-Z]{16}|(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})|(?:sk|rk)_live_[A-Za-z0-9]{20,}|whsec_[A-Za-z0-9]{32,}|sk-(?:proj-|ant-api\d{2}-)[A-Za-z0-9_-]{24,}|xox[baprs]-[0-9A-Za-z-]{12,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{40,}|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|opd_[A-Za-z0-9_-]{16,}",
        RegexOptions.Compiled,
        RegexTimeout);

    private static string StripWhitespaceForDlp(string input)
    {
        var compact = new StringBuilder(input.Length);
        foreach (var ch in input)
        {
            if (!char.IsWhiteSpace(ch))
            {
                compact.Append(ch);
            }
        }

        if (compact.Length == 0)
        {
            return string.Empty;
        }

        // GW-2: Emit ONLY prefixed/structured secrets reassembled across whitespace, NEVER generic
        // key=value assignments (which otherwise falsely match Hardcoded Password / Secret when
        // adjacent lines concatenate).
        var compactStr = compact.ToString();
        var extracted = new StringBuilder();
        foreach (Match m in PrefixedStructuredSecretCompactRegex.Matches(compactStr))
        {
            if (!m.Success) continue;
            var val = m.Value;
            if (val.StartsWith("-----BEGINPGPPRIVATEKEYBLOCK-----", StringComparison.Ordinal))
            {
                extracted.Append('\n').Append("-----BEGIN PGP PRIVATE KEY BLOCK-----\nMIIEowIBAAKCAQEA");
            }
            else if (val.StartsWith("-----BEGIN", StringComparison.Ordinal))
            {
                extracted.Append('\n').Append("-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA");
            }
            else
            {
                extracted.Append('\n').Append(val);
            }
        }

        return extracted.ToString();
    }

    private static string? TryCollectJsonStringLeaves(string rawJson, int maxChars)
    {
        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var leaves = new List<string>();
            CollectJsonStringLeavesCore(doc.RootElement, leaves, maxChars);
            if (leaves.Count == 0)
            {
                return null;
            }

            // Windows of up to 4 adjacent string values concatenated without separators, each on its
            // own line so regex word boundaries work even when earlier fields hold unrelated text.
            var sb = new StringBuilder(Math.Min(maxChars, rawJson.Length));
            for (var i = 0; i < leaves.Count; i++)
            {
                if (sb.Length >= maxChars)
                {
                    break;
                }

                sb.Append('\n');
                for (var j = i; j < leaves.Count && j < i + 4; j++)
                {
                    if (sb.Length + leaves[j].Length > maxChars)
                    {
                        break;
                    }

                    sb.Append(leaves[j]);
                }
            }

            return sb.ToString();
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool CollectJsonStringLeavesCore(JsonElement element, List<string> leaves, int maxChars)
    {
        const int maxLeafFragmentChars = 128;
        if (leaves.Count > 4096)
        {
            return false;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                var value = element.GetString();
                if (!string.IsNullOrEmpty(value) && value.Length <= maxLeafFragmentChars)
                {
                    leaves.Add(value);
                }

                return true;
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    if (!CollectJsonStringLeavesCore(property.Value, leaves, maxChars))
                    {
                        return false;
                    }
                }

                return true;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    if (!CollectJsonStringLeavesCore(item, leaves, maxChars))
                    {
                        return false;
                    }
                }

                return true;
            default:
                return true;
        }
    }

    private static string StripBinaryMediaBase64ForDlp(string view)
    {
        if (string.IsNullOrEmpty(view))
        {
            return view;
        }

        var working = view;

        // 1. Strip inline data:image/...;base64,..., data:audio/...;base64,..., data:application/pdf;base64,...
        //    ONLY when the decoded prefix matches real binary media magic bytes (prevents fake
        //    data:image/png;base64,<base64-encoded-secret> DLP bypasses and never strips text/SVG).
        if (working.Contains(";base64,", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                working = BinaryMediaDataUriRegex.Replace(working, static match =>
                    HasValidBinaryMediaMagic(match.Value) ? " " : match.Value);
            }
            catch (RegexMatchTimeoutException)
            {
            }
        }

        // 2. Strip JSON binary media blocks ("type": "image"|"image_url"|"input_image"|"audio"|"input_audio"|"document",
        //    "image_url", "input_audio", "inlineData"/"inline_data", or media_type/mime_type image/*, audio/*, application/pdf)
        //    ONLY when the payload has verified binary media magic bytes.
        var trimmed = working.TrimStart();
        if (trimmed.Length > 0 && trimmed[0] is '{' or '[' &&
            (working.Contains("\"image", StringComparison.OrdinalIgnoreCase) ||
             working.Contains("\"audio", StringComparison.OrdinalIgnoreCase) ||
             working.Contains("application/pdf", StringComparison.OrdinalIgnoreCase) ||
             working.Contains("inlineData", StringComparison.OrdinalIgnoreCase) ||
             working.Contains("inline_data", StringComparison.OrdinalIgnoreCase)))
        {
            try
            {
                var node = JsonNode.Parse(working);
                if (node is not null && StripBinaryMediaJsonNodes(node, inMediaContext: false, inheritedMimeType: null))
                {
                    working = node.ToJsonString();
                }
            }
            catch (Exception ex) when (ex is JsonException or ArgumentException)
            {
            }
        }

        return working;
    }

    private static bool HasValidBinaryMediaMagic(string dataUri)
    {
        if (string.IsNullOrWhiteSpace(dataUri) ||
            !dataUri.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var b64MarkerIdx = dataUri.IndexOf(";base64,", StringComparison.OrdinalIgnoreCase);
        if (b64MarkerIdx <= 5)
        {
            return false;
        }

        var mimeType = dataUri[5..b64MarkerIdx].Trim();
        var payload = dataUri[(b64MarkerIdx + ";base64,".Length)..];
        return HasValidBinaryMediaMagicForRawBase64(mimeType, payload);
    }

    private static bool HasValidBinaryMediaMagicForRawBase64(string? mimeType, string base64Payload)
    {
        if (string.IsNullOrWhiteSpace(base64Payload) || base64Payload.Length < 4096)
        {
            return false;
        }

        var mime = (mimeType ?? string.Empty).Trim().ToLowerInvariant();
        if (mime.Contains("svg", StringComparison.Ordinal) ||
            mime.StartsWith("text/", StringComparison.Ordinal))
        {
            return false;
        }

        if (!TryDecodeBase64Prefix(base64Payload, maxDecodedBytes: 576, out var header) || header.Length < 128)
        {
            return false;
        }

        // GW-1: Validate application/pdf via real PDF structure (%PDF-1./%PDF-2. + obj/endobj/stream/%%EOF)
        // because legitimate PDF headers are predominantly printable ASCII.
        bool IsPdfHeader() => header.Length >= 7 &&
            header[0] == (byte)'%' && header[1] == (byte)'P' && header[2] == (byte)'D' &&
            header[3] == (byte)'F' && header[4] == (byte)'-' &&
            (header[5] == (byte)'1' || header[5] == (byte)'2') && header[6] == (byte)'.';

        if (mime == "application/pdf" || (string.IsNullOrEmpty(mime) && IsPdfHeader()))
        {
            return IsValidPdfBase64Structure(base64Payload);
        }

        // Guard against polyglots (e.g., "%PDF-sk_live_..." or PNG header followed by plaintext secrets):
        // require the decoded body sample past the header (bytes 64..576) to be genuinely non-text binary
        // (< 70% printable ASCII and not UTF-16 text).
        var sampleStart = 64;
        var sampleLen = header.Length - sampleStart;
        var printableAscii = 0;
        var zeroEven = 0;
        var zeroOdd = 0;
        for (var i = sampleStart; i < header.Length; i++)
        {
            var b = header[i];
            if (b is >= 0x20 and <= 0x7E or (byte)'\r' or (byte)'\n' or (byte)'\t')
            {
                printableAscii++;
            }
            if (b == 0)
            {
                if (((i - sampleStart) & 1) == 0) zeroEven++;
                else zeroOdd++;
            }
        }

        if ((double)printableAscii / sampleLen >= 0.70)
        {
            return false;
        }

        var halfSample = sampleLen / 2;
        if (halfSample > 0 && ((double)zeroOdd / halfSample >= 0.70 || (double)zeroEven / halfSample >= 0.70))
        {
            return false;
        }

        bool IsPng() => header.Length >= 8 &&
            header[0] == 0x89 && header[1] == 0x50 && header[2] == 0x4E && header[3] == 0x47 &&
            header[4] == 0x0D && header[5] == 0x0A && header[6] == 0x1A && header[7] == 0x0A;
        bool IsJpeg() => header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF;
        bool IsGif() => header.Length >= 6 &&
            header[0] == (byte)'G' && header[1] == (byte)'I' && header[2] == (byte)'F' &&
            header[3] == (byte)'8' && (header[4] == (byte)'7' || header[4] == (byte)'9') && header[5] == (byte)'a';
        bool IsWebp() => header.Length >= 12 &&
            header[0] == (byte)'R' && header[1] == (byte)'I' && header[2] == (byte)'F' && header[3] == (byte)'F' &&
            header[8] == (byte)'W' && header[9] == (byte)'E' && header[10] == (byte)'B' && header[11] == (byte)'P';
        bool IsBmp() => header[0] == (byte)'B' && header[1] == (byte)'M';
        bool IsIco() => header[0] == 0x00 && header[1] == 0x00 && header[2] == 0x01 && header[3] == 0x00;
        bool IsTiff() =>
            (header[0] == 0x49 && header[1] == 0x49 && header[2] == 0x2A && header[3] == 0x00) ||
            (header[0] == 0x4D && header[1] == 0x4D && header[2] == 0x00 && header[3] == 0x2A);
        bool IsFtyp() => header.Length >= 8 &&
            header[4] == (byte)'f' && header[5] == (byte)'t' && header[6] == (byte)'y' && header[7] == (byte)'p';
        bool IsWav() => header.Length >= 12 &&
            header[0] == (byte)'R' && header[1] == (byte)'I' && header[2] == (byte)'F' && header[3] == (byte)'F' &&
            header[8] == (byte)'W' && header[9] == (byte)'A' && header[10] == (byte)'V' && header[11] == (byte)'E';
        bool IsMp3() =>
            (header[0] == (byte)'I' && header[1] == (byte)'D' && header[2] == (byte)'3') ||
            (header[0] == 0xFF && (header[1] & 0xE0) == 0xE0);
        bool IsOgg() => header[0] == (byte)'O' && header[1] == (byte)'g' && header[2] == (byte)'g' && header[3] == (byte)'S';
        bool IsFlac() => header[0] == (byte)'f' && header[1] == (byte)'L' && header[2] == (byte)'a' && header[3] == (byte)'C';
        bool IsWebm() => header[0] == 0x1A && header[1] == 0x45 && header[2] == 0xDF && header[3] == 0xA3;

        if (mime == "image/png") return IsPng();
        if (mime is "image/jpeg" or "image/jpg") return IsJpeg();
        if (mime == "image/gif") return IsGif();
        if (mime == "image/webp") return IsWebp();
        if (mime == "image/bmp") return IsBmp();
        if (mime is "image/x-icon" or "image/vnd.microsoft.icon") return IsIco();
        if (mime == "image/tiff") return IsTiff();
        if (mime is "image/avif" or "image/heic" or "image/heif") return IsFtyp();
        if (mime is "audio/wav" or "audio/x-wav" or "audio/wave") return IsWav();
        if (mime is "audio/mpeg" or "audio/mp3") return IsMp3();
        if (mime == "audio/ogg") return IsOgg();
        if (mime == "audio/flac") return IsFlac();
        if (mime is "audio/mp4" or "audio/m4a" or "audio/aac") return IsFtyp() || (header[0] == 0xFF && (header[1] & 0xF0) == 0xF0);
        if (mime == "audio/webm") return IsWebm();

        if (mime.StartsWith("image/", StringComparison.Ordinal))
        {
            return IsPng() || IsJpeg() || IsGif() || IsWebp() || IsBmp() || IsIco() || IsTiff() || IsFtyp();
        }

        if (mime.StartsWith("audio/", StringComparison.Ordinal))
        {
            return IsWav() || IsMp3() || IsOgg() || IsFlac() || IsFtyp() || IsWebm();
        }

        // Unspecified mime type (e.g. OpenAI image_url/input_audio node without explicit media_type):
        // require a recognized binary media header so plain text/secrets can never masquerade as media.
        return IsPng() || IsJpeg() || IsGif() || IsWebp() || IsBmp() || IsIco() || IsTiff() ||
               IsFtyp() || IsWav() || IsMp3() || IsOgg() || IsFlac() || IsWebm();
    }

    private static bool IsValidPdfBase64Structure(string base64Payload)
    {
        if (!TryDecodeBase64Prefix(base64Payload, maxDecodedBytes: 4096, out var headBytes) || headBytes.Length < 16)
        {
            return false;
        }

        var headText = Encoding.Latin1.GetString(headBytes);
        if (!headText.StartsWith("%PDF-1.", StringComparison.Ordinal) &&
            !headText.StartsWith("%PDF-2.", StringComparison.Ordinal))
        {
            return false;
        }

        var tailText = string.Empty;
        if (base64Payload.Length > 512)
        {
            var tailSlice = base64Payload[^512..];
            var alignedStart = tailSlice.Length % 4;
            if (alignedStart > 0)
            {
                tailSlice = tailSlice[alignedStart..];
            }

            if (TryDecodeBase64Prefix(tailSlice, maxDecodedBytes: 384, out var tailBytes))
            {
                tailText = Encoding.Latin1.GetString(tailBytes);
            }
        }

        var combined = headText + "\n" + tailText;
        var hasObj = combined.Contains(" obj", StringComparison.Ordinal) ||
                     combined.Contains("\nobj", StringComparison.Ordinal);
        var hasEndOrStreamOrEof = combined.Contains("endobj", StringComparison.Ordinal) ||
                                  combined.Contains("stream", StringComparison.Ordinal) ||
                                  combined.Contains("%%EOF", StringComparison.Ordinal);
        if (!hasObj || !hasEndOrStreamOrEof)
        {
            return false;
        }

        // Reject polyglots smuggling raw secrets in the visible PDF header/trailer text.
        return LocalDataProtectionGuard.ScanText(combined, "pdf-structure-check").Count == 0;
    }

    private static bool TryDecodeBase64Prefix(string input, int maxDecodedBytes, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        var maxChars = ((maxDecodedBytes + 2) / 3) * 4;
        var sb = new StringBuilder(maxChars);
        foreach (var ch in input)
        {
            if (char.IsWhiteSpace(ch))
            {
                continue;
            }

            if (ch == '-') sb.Append('+');
            else if (ch == '_') sb.Append('/');
            else if ((ch is >= 'A' and <= 'Z') || (ch is >= 'a' and <= 'z') || (ch is >= '0' and <= '9') || ch is '+' or '/' or '=')
            {
                sb.Append(ch);
            }
            else
            {
                return false;
            }

            if (sb.Length >= maxChars)
            {
                break;
            }
        }

        if (sb.Length < 8)
        {
            return false;
        }

        var alignedLen = (sb.Length / 4) * 4;
        if (alignedLen < 8)
        {
            return false;
        }

        try
        {
            bytes = Convert.FromBase64String(sb.ToString(0, alignedLen));
            return bytes.Length >= 4;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static bool StripBinaryMediaJsonNodes(JsonNode? node, bool inMediaContext, string? inheritedMimeType)
    {
        var modified = false;
        if (node is JsonObject obj)
        {
            var isMediaObj = inMediaContext;
            var objMime = inheritedMimeType;
            if (!isMediaObj &&
                obj.TryGetPropertyValue("type", out var typeNode) &&
                typeNode is JsonValue tv &&
                tv.TryGetValue<string>(out var typeStr) &&
                (string.Equals(typeStr, "image", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(typeStr, "image_url", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(typeStr, "input_image", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(typeStr, "audio", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(typeStr, "input_audio", StringComparison.OrdinalIgnoreCase)))
            {
                isMediaObj = true;
            }

            foreach (var mimeKey in new[] { "media_type", "mime_type", "mimeType" })
            {
                if (obj.TryGetPropertyValue(mimeKey, out var mimeNode) &&
                    mimeNode is JsonValue mv &&
                    mv.TryGetValue<string>(out var mimeStr) &&
                    !string.IsNullOrWhiteSpace(mimeStr))
                {
                    objMime = mimeStr;
                    if (mimeStr.StartsWith("image/", StringComparison.OrdinalIgnoreCase) ||
                        mimeStr.StartsWith("audio/", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(mimeStr, "application/pdf", StringComparison.OrdinalIgnoreCase))
                    {
                        isMediaObj = true;
                    }

                    break;
                }
            }

            foreach (var key in obj.Select(kv => kv.Key).ToList())
            {
                var child = obj[key];
                var childMedia = isMediaObj ||
                                 string.Equals(key, "image_url", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(key, "input_audio", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(key, "inlineData", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(key, "inline_data", StringComparison.OrdinalIgnoreCase);

                if (childMedia &&
                    (string.Equals(key, "data", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(key, "url", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(key, "image_url", StringComparison.OrdinalIgnoreCase)) &&
                    child is JsonValue val &&
                    val.TryGetValue<string>(out var strVal) &&
                    strVal.Length >= 24)
                {
                    var isVerifiedBinaryMedia = strVal.StartsWith("data:", StringComparison.OrdinalIgnoreCase)
                        ? HasValidBinaryMediaMagic(strVal)
                        : HasValidBinaryMediaMagicForRawBase64(objMime, strVal);
                    if (isVerifiedBinaryMedia)
                    {
                        obj[key] = string.Empty;
                        modified = true;
                    }

                    continue;
                }

                if (StripBinaryMediaJsonNodes(child, childMedia, objMime))
                {
                    modified = true;
                }
            }
        }
        else if (node is JsonArray arr)
        {
            for (var i = 0; i < arr.Count; i++)
            {
                if (StripBinaryMediaJsonNodes(arr[i], inMediaContext, inheritedMimeType))
                {
                    modified = true;
                }
            }
        }

        return modified;
    }

    private static string BuildNormalizedDlpView(string input)
        => BuildNormalizedDlpView(input, out _);

    /// <summary>
    /// K131, K132, K133, K143, K144, K145: Closed fixed-point DLP normalization pipeline
    /// (JSON \uXXXX, HTML entities, URL %XX, MIME-folded Base64, Base64, and Hex in ANY composition
    /// order up to depth 8) with a bounded candidate/byte budget (512 Base64, 256 Hex, 1 MiB decoded
    /// output) that fails closed via <paramref name="budgetExceeded"/> instead of silently skipping tokens.
    /// Structural views (<c>strippedWhitespace</c>, <c>leafConcat</c>) do not consume the 1 MiB decode
    /// budget, and binary media blocks (image/audio/PDF base64) are excluded from Base64 decoding.
    /// </summary>
    private static string BuildNormalizedDlpView(string input, out bool budgetExceeded)
    {
        budgetExceeded = false;
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        const int maxBase64Candidates = 512;
        const int maxHexCandidates = 256;
        const int maxDecodeDepth = 8;
        var maxDecodedOutputBytes = Math.Max(1024 * 1024, input.Length * 4);

        var sb = new StringBuilder(Math.Min(input.Length + 256, 65536));
        var unicodeDecoded = DecodeJsonUnicodeEscapes(input);
        sb.Append(unicodeDecoded);

        var exceeded = false;
        var decodedCount = 0;
        var hexCount = 0;
        var totalDecodedChars = 0;
        var seenViews = new HashSet<string>(StringComparer.Ordinal) { unicodeDecoded };
        var seenCandidates = new HashSet<string>(StringComparer.Ordinal);
        var queue = new Queue<(string Text, int Depth)>();
        queue.Enqueue((unicodeDecoded, 0));

        bool TryEnqueueDerived(string derived, int nextDepth, bool countAgainstDecodeBudget = true)
        {
            if (string.IsNullOrEmpty(derived) || !seenViews.Add(derived))
            {
                return true;
            }

            if (countAgainstDecodeBudget)
            {
                if (nextDepth > maxDecodeDepth || totalDecodedChars + derived.Length > maxDecodedOutputBytes)
                {
                    exceeded = true;
                    return false;
                }

                totalDecodedChars += derived.Length;
            }

            sb.Append('\n').Append(derived);
            queue.Enqueue((derived, nextDepth));
            return true;
        }

        // Split-secret defenses: (a) concatenate short JSON string leaf fragments (<= 128 chars) so a
        // secret split across adjacent fields/array elements is scanned as one contiguous token, and
        // (b) strip all whitespace so newline/space-fragmented keys reassemble for inspection.
        // Neither structural view counts against the 1 MiB actual-decoding budget.
        if (unicodeDecoded.Length <= maxDecodedOutputBytes)
        {
            var strippedWhitespace = StripWhitespaceForDlp(unicodeDecoded);
            if (strippedWhitespace.Length > 0 &&
                strippedWhitespace.Length <= maxDecodedOutputBytes &&
                !string.Equals(strippedWhitespace, unicodeDecoded, StringComparison.Ordinal))
            {
                TryEnqueueDerived(strippedWhitespace, 0, countAgainstDecodeBudget: false);
            }

            var trimmedView = unicodeDecoded.TrimStart();
            if (trimmedView.Length > 0 && trimmedView[0] is '{' or '[')
            {
                var leafConcat = TryCollectJsonStringLeaves(unicodeDecoded, maxDecodedOutputBytes);
                if (!string.IsNullOrEmpty(leafConcat) &&
                    !string.Equals(leafConcat, unicodeDecoded, StringComparison.Ordinal))
                {
                    TryEnqueueDerived(leafConcat, 0, countAgainstDecodeBudget: false);
                }
            }
        }

        while (queue.Count > 0)
        {
            var (view, depth) = queue.Dequeue();

            // 1. JSON unicode escapes on derived views too
            if (depth > 0 && view.Contains(@"\u", StringComparison.Ordinal))
            {
                var uDec = DecodeJsonUnicodeEscapes(view);
                if (!string.Equals(uDec, view, StringComparison.Ordinal) && !TryEnqueueDerived(uDec, depth + 1))
                {
                    budgetExceeded = exceeded;
                    return sb.ToString();
                }
            }

            // 2. HTML entity decode (catches Base64(HTML(secret)) and HTML(Base64(secret)))
            if (view.Contains('&', StringComparison.Ordinal))
            {
                var htmlDec = WebUtility.HtmlDecode(view);
                if (!string.Equals(htmlDec, view, StringComparison.Ordinal) && !TryEnqueueDerived(htmlDec, depth + 1))
                {
                    budgetExceeded = exceeded;
                    return sb.ToString();
                }
            }

            // 3. URL percent-decode ONLY when %XX hex escapes are present (avoid duplicating large code/Base64 payloads on '+')
            if (view.Contains('%', StringComparison.Ordinal) && PercentEncodedByteRegex.IsMatch(view))
            {
                var urlDec = WebUtility.UrlDecode(view);
                if (!string.IsNullOrEmpty(urlDec) && !string.Equals(urlDec, view, StringComparison.Ordinal))
                {
                    if (!TryEnqueueDerived(urlDec, depth + 1))
                    {
                        budgetExceeded = exceeded;
                        return sb.ToString();
                    }
                }
            }

            // Skip Base64 decoding of binary media blocks (image/audio/PDF) so screenshots and attachments
            // do not consume the 1 MiB decode budget or trigger false-positive fail-closed HTTP 403s.
            var b64ScanView = StripBinaryMediaBase64ForDlp(view);

            // 3b. Whitespace-wrapped Base64 (spaces/tabs/newlines or JSON \n escapes between short chunks):
            // standard Base64 decoders ignore ASCII whitespace, so collapse wrapped chunks and decode.
            if (b64ScanView.Length >= 24)
            {
                foreach (Match match in WrappedBase64CandidateRegex.Matches(b64ScanView))
                {
                    var wrappedToken = match.Groups[1].Value;
                    if (wrappedToken.Length > MaxInspectedBodyBytes)
                    {
                        continue;
                    }

                    var compact = WrappedWhitespaceRegex.Replace(wrappedToken, string.Empty);
                    if (compact.Length < 24 || compact.Length > MaxInspectedBodyBytes ||
                        !LooksLikeStructuredBase64(compact) || !seenCandidates.Add("b64w:" + compact))
                    {
                        continue;
                    }

                    if (!TryDecodeBase64Text(compact, out var wrappedDecoded))
                    {
                        continue;
                    }

                    decodedCount++;
                    if (decodedCount > maxBase64Candidates || !TryEnqueueDerived(wrappedDecoded, depth + 1))
                    {
                        budgetExceeded = true;
                        return sb.ToString();
                    }
                }
            }

            // 4. K145: MIME / line-wrapped Base64 blocks (40/76-col LF/CRLF/space/tab or JSON \n)
            if (b64ScanView.Contains('\n', StringComparison.Ordinal) || b64ScanView.Contains('\r', StringComparison.Ordinal) || b64ScanView.Contains(@"\n", StringComparison.Ordinal))
            {
                foreach (Match m in MimeBase64CandidateRegex.Matches(b64ScanView))
                {
                    var collapsed = m.Groups[1].Value
                        .Replace(@"\r\n", string.Empty, StringComparison.Ordinal)
                        .Replace(@"\n", string.Empty, StringComparison.Ordinal)
                        .Replace(@"\r", string.Empty, StringComparison.Ordinal)
                        .Replace("\r", string.Empty, StringComparison.Ordinal)
                        .Replace("\n", string.Empty, StringComparison.Ordinal)
                        .Replace(" ", string.Empty, StringComparison.Ordinal)
                        .Replace("\t", string.Empty, StringComparison.Ordinal);

                    if (collapsed.Length < 24 || !seenCandidates.Add("b64:" + collapsed))
                    {
                        continue;
                    }

                    if (!TryDecodeBase64Text(collapsed, out var mimeDecoded))
                    {
                        continue;
                    }

                    decodedCount++;
                    if (decodedCount > maxBase64Candidates || !TryEnqueueDerived(mimeDecoded, depth + 1))
                    {
                        budgetExceeded = true;
                        return sb.ToString();
                    }
                }
            }

            // 5. K144: Contiguous Base64 candidates (no 2048-char hard cap; bounded by 1 MiB budget)
            foreach (Match match in Base64CandidateRegex.Matches(b64ScanView))
            {
                var token = match.Groups[1].Value;
                if (!seenCandidates.Add("b64:" + token))
                {
                    continue;
                }

                if (!TryDecodeBase64Text(token, out var b64Decoded))
                {
                    continue;
                }

                decodedCount++;
                if (decodedCount > maxBase64Candidates || !TryEnqueueDerived(b64Decoded, depth + 1))
                {
                    budgetExceeded = true;
                    return sb.ToString();
                }
            }

            // 6. K143 + K144: Hex candidates (no 512-byte hard cap; re-enqueued so Hex(Hex(secret)) decodes!)
            foreach (Match match in HexCandidateRegex.Matches(b64ScanView))
            {
                var token = match.Groups[1].Value;
                if (!seenCandidates.Add("hex:" + token))
                {
                    continue;
                }

                if (!TryDecodeHexText(token, out var hexDecoded))
                {
                    continue;
                }

                hexCount++;
                if (hexCount > maxHexCandidates || !TryEnqueueDerived(hexDecoded, depth + 1))
                {
                    budgetExceeded = true;
                    return sb.ToString();
                }
            }

            // 6b. Wide-separator hex forms: standard hex decoders ignore arbitrary whitespace runs.
            if (b64ScanView.Length >= 32)
            {
                foreach (Match wideMatch in WideHexCandidateRegex.Matches(b64ScanView))
                {
                    var wideToken = wideMatch.Groups[1].Value;
                    if (!seenCandidates.Add("hexw:" + wideToken))
                    {
                        continue;
                    }

                    if (!TryDecodeHexText(wideToken, out var wideDecoded))
                    {
                        continue;
                    }

                    hexCount++;
                    if (hexCount > maxHexCandidates || !TryEnqueueDerived(wideDecoded, depth + 1))
                    {
                        budgetExceeded = true;
                        return sb.ToString();
                    }
                }
            }
        }

        return sb.ToString();
    }

    // K147: Decode Base64/Hex bytes without dropping UTF-16LE/BE or NUL-prefixed binary payloads.
    private static bool TryExtractScannableText(byte[] bytes, out string decoded)
    {
        decoded = string.Empty;
        if (bytes.Length < 12)
        {
            return false;
        }

        var oddNuls = 0;
        var evenNuls = 0;
        var pairs = bytes.Length / 2;
        for (var i = 0; i + 1 < bytes.Length; i += 2)
        {
            if (bytes[i] == 0) evenNuls++;
            if (bytes[i + 1] == 0) oddNuls++;
        }

        if (pairs >= 6 && (double)oddNuls / pairs >= 0.40)
        {
            decoded = Encoding.Unicode.GetString(bytes).Replace("\0", string.Empty, StringComparison.Ordinal);
            return decoded.Length >= 8;
        }

        if (pairs >= 6 && (double)evenNuls / pairs >= 0.40)
        {
            decoded = Encoding.BigEndianUnicode.GetString(bytes).Replace("\0", string.Empty, StringComparison.Ordinal);
            return decoded.Length >= 8;
        }

        var sb = new StringBuilder(bytes.Length);
        var printable = 0;
        foreach (var b in bytes)
        {
            if ((b >= 0x20 && b <= 0x7E) || b is 0x09 or 0x0A or 0x0D)
            {
                sb.Append((char)b);
                printable++;
            }
            else if (b != 0x00)
            {
                sb.Append(' ');
            }
        }

        if (printable < 12)
        {
            return false;
        }

        decoded = sb.ToString();
        return true;
    }

    private static bool IsSriHashToken(string candidate) =>
        candidate.StartsWith("sha256-", StringComparison.OrdinalIgnoreCase) ||
        candidate.StartsWith("sha384-", StringComparison.OrdinalIgnoreCase) ||
        candidate.StartsWith("sha512-", StringComparison.OrdinalIgnoreCase);

    private static bool TryDecodeBase64Text(string candidate, out string decoded)
    {
        decoded = string.Empty;
        if (candidate.Length < 24 || candidate.Length > MaxInspectedBodyBytes || IsSriHashToken(candidate))
        {
            return false;
        }

        var normalized = candidate.Replace('-', '+').Replace('_', '/');
        var mod = normalized.Length % 4;
        if (mod == 1)
        {
            return false;
        }

        if (mod > 0)
        {
            normalized = normalized.PadRight(normalized.Length + (4 - mod), '=');
        }

        try
        {
            var bytes = Convert.FromBase64String(normalized);
            return TryExtractScannableText(bytes, out decoded);
        }
        catch
        {
            return false;
        }
    }

    private static bool LooksLikeStructuredBase64(string candidate)
    {
        var hasDigitOrSymbol = false;
        var hasUpper = false;
        var hasLower = false;
        foreach (var ch in candidate)
        {
            if (char.IsDigit(ch) || ch is '+' or '/' or '=')
            {
                hasDigitOrSymbol = true;
            }
            else if (char.IsUpper(ch))
            {
                hasUpper = true;
            }
            else if (char.IsLower(ch))
            {
                hasLower = true;
            }
        }

        return hasDigitOrSymbol && hasUpper && hasLower;
    }

    private static bool TryDecodeHexText(string candidate, out string decoded)
    {
        decoded = string.Empty;
        if (candidate.Length > MaxInspectedBodyBytes)
        {
            return false;
        }

        var cleaned = new StringBuilder(candidate.Length);
        var i = 0;
        while (i < candidate.Length)
        {
            if (i + 1 < candidate.Length && candidate[i] == '0' && (candidate[i + 1] == 'x' || candidate[i + 1] == 'X'))
            {
                i += 2;
                continue;
            }

            if (i + 2 < candidate.Length && candidate[i] == '\\' && candidate[i + 1] == '\\' && (candidate[i + 2] == 'x' || candidate[i + 2] == 'X'))
            {
                i += 3;
                continue;
            }

            if (i + 1 < candidate.Length && candidate[i] == '\\' && (candidate[i + 1] == 'x' || candidate[i + 1] == 'X'))
            {
                i += 2;
                continue;
            }

            var ch = candidate[i];
            if (Uri.IsHexDigit(ch))
            {
                cleaned.Append(ch);
            }

            i++;
        }

        if (cleaned.Length < 32 || cleaned.Length % 2 != 0 || cleaned.Length > MaxInspectedBodyBytes)
        {
            return false;
        }

        try
        {
            var bytes = Convert.FromHexString(cleaned.ToString());
            return TryExtractScannableText(bytes, out decoded);
        }
        catch
        {
            return false;
        }
    }

    public GatewayInspectionResult InspectOutboundPayload(string body, string pathLabel = "/ai")
    {
        var findings = new List<string>();
        var processed = body ?? string.Empty;
        var redactedCount = 0;

        if (string.IsNullOrEmpty(processed))
        {
            return new GatewayInspectionResult(false, "allowed", processed, 0, findings);
        }

        // 1. Local DLP & Secret Guard (inspect raw text plus decoded Unicode/HTML/URL/Base64/Hex views)
        var decodedForScan = BuildNormalizedDlpView(processed, out var normBudgetExceeded);
        if (normBudgetExceeded)
        {
            findings.Add("DLP: Normalization budget or nesting depth exceeded (fail-closed)");
        }
        var dlpHits = LocalDataProtectionGuard.ScanText(decodedForScan, $"gateway:{pathLabel}");
        if (dlpHits.Count > 0)
        {
            foreach (var hit in dlpHits)
            {
                findings.Add($"DLP: {hit.SecretType} ({hit.MaskedPreview})");
            }

            if (_redactSecrets)
            {
                // K84: Never replace the outbound body with a globally Unicode-decoded string
                // (decoding \u0022 into literal '"' would allow JSON structure/role injection).
                // Redact strictly in-place on raw 'processed'; if a secret was obfuscated via
                // \uXXXX/Base64/Hex so raw regexes cannot safely redact it, redactedCount stays 0
                // and block mode blocks the obfuscated exfiltration attempt cleanly.
                if (TryRedactSecretsInPlace(processed, out var target, out var inPlaceCount, out var timedOutName))
                {
                    processed = target;
                    redactedCount += inPlaceCount;
                }
                else
                {
                    redactedCount = 0;
                    findings.Add($"DLP: Redaction regex timeout for {timedOutName} (fail-closed)");
                }
            }
        }

        // 1b. Enterprise PII / GDPR / HIPAA DLP & Custom Organization Rules (requires valid signed license)
        if (_enableOutboundPiiDlp || _customDlpRules.Count > 0)
        {
            var ent = EnterpriseDlpEngine.Inspect(processed, _enableOutboundPiiDlp, _customDlpRules, _redactSecrets);
            if (ent.Findings.Count > 0)
            {
                findings.AddRange(ent.Findings);
                processed = ent.ProcessedText;
                redactedCount += ent.RedactedCount;
            }
        }

        // 2. Cryptographically signed Runtime Shields — scope infra mcp_config shields strictly to
        // outbound tool_calls arguments and tools/mcp_servers definitions (NOT read-file tool_result
        // content or plain conversational user Q&A prompts, while DLP above still scans everything).
        var shieldTarget = ExtractShieldInspectableContent(processed, pathLabel, includeToolResults: false);
        var shieldScanView = string.IsNullOrEmpty(shieldTarget)
            ? string.Empty
            : ReferenceEquals(shieldTarget, processed)
                ? decodedForScan
                : BuildNormalizedDlpView(shieldTarget);

        var shieldHit = !string.IsNullOrEmpty(shieldScanView)
            ? _runtimeShields.EvaluateMcpContent(shieldScanView, pathLabel)
            : null;
        if (shieldHit is not null)
        {
            findings.Add($"Shield: {shieldHit.Reason}");
        }

        // 2b. Zero-bloat local semantic prompt-injection scorer (includes tool_result indirect-injection surface)
        var semanticFlagged = false;
        if (_enableSemanticShield)
        {
            var semanticTarget = ExtractShieldInspectableContent(processed, pathLabel, includeToolResults: true);
            var semanticScanView = string.IsNullOrEmpty(semanticTarget)
                ? string.Empty
                : ReferenceEquals(semanticTarget, processed)
                    ? decodedForScan
                    : string.Equals(semanticTarget, shieldTarget, StringComparison.Ordinal)
                        ? shieldScanView
                        : BuildNormalizedDlpView(semanticTarget);
            if (!string.IsNullOrEmpty(semanticScanView))
            {
                var semanticHit = LocalSemanticPromptGuard.Evaluate(semanticScanView);
                if (semanticHit.Flagged)
                {
                    semanticFlagged = true;
                    findings.Add(semanticHit.Reason);
                }
            }
        }

        if (findings.Count == 0)
        {
            return new GatewayInspectionResult(false, "allowed", processed, 0, findings);
        }

        // K101: Post-redaction fail-closed verification — if any \uXXXX/URL/Base64/Hex-encoded copy
        // still survives after in-place redaction, refuse to return "redacted" and block fail-closed.
        if (redactedCount > 0 && shieldHit is null && !semanticFlagged && !HasResidualSecretOrPii(processed, $"gateway:{pathLabel}", _enableOutboundPiiDlp))
        {
            return new GatewayInspectionResult(false, "redacted", processed, redactedCount, findings);
        }

        if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
        {
            return new GatewayInspectionResult(true, "blocked", processed, redactedCount, findings);
        }

        return new GatewayInspectionResult(false, "audited", processed, redactedCount, findings);
    }

    public GatewayInspectionResult InspectInboundResponse(string body, string pathLabel = "/ai")
    {
        var findings = new List<string>();
        var processed = body ?? string.Empty;
        var redactedCount = 0;
        if (string.IsNullOrWhiteSpace(processed))
        {
            return new GatewayInspectionResult(false, "allowed", processed, 0, findings);
        }

        // 0. Local DLP & Secret Guard on AI response (prevent secret leaks returning from upstream)
        var decodedResponseForScan = BuildNormalizedDlpView(processed, out var respNormBudgetExceeded);
        if (respNormBudgetExceeded)
        {
            findings.Add("Response DLP: Normalization budget or nesting depth exceeded (fail-closed)");
        }
        var dlpHits = LocalDataProtectionGuard.ScanText(decodedResponseForScan, $"response:{pathLabel}");
        if (dlpHits.Count > 0)
        {
            foreach (var hit in dlpHits)
            {
                findings.Add($"Response DLP: {hit.SecretType} ({hit.MaskedPreview})");
            }

            if (_redactSecrets)
            {
                if (TryRedactSecretsInPlace(processed, out var target, out var inPlaceCount, out var timedOutName))
                {
                    processed = target;
                    redactedCount += inPlaceCount;
                }
                else
                {
                    redactedCount = 0;
                    findings.Add($"Response DLP: Redaction regex timeout for {timedOutName} (fail-closed)");
                }
            }
        }

        // 0b. Enterprise PII DLP & Custom Org Rules on inbound AI responses (K34)
        var enterpriseHitsCount = 0;
        if (_enableInboundPiiDlp || _customDlpRules.Count > 0)
        {
            var ent = EnterpriseDlpEngine.Inspect(processed, _enableInboundPiiDlp, _customDlpRules, _redactSecrets);
            if (ent.Findings.Count > 0)
            {
                processed = ent.ProcessedText;
                redactedCount += ent.RedactedCount;
                enterpriseHitsCount = ent.Findings.Count;
                foreach (var ef in ent.Findings)
                {
                    findings.Add($"Response {ef}");
                }
            }
        }

        // 1. Runtime Shields on AI response / tool calls — scope infra mcp_config shields to
        // structured tool_calls / tool_use / function_call / tools / mcp_servers definitions
        // (NOT read-file tool_result content or plain assistant prose).
        var responseShieldTarget = ExtractShieldInspectableContent(processed, pathLabel, includeToolResults: false);
        var responseShieldScanView = string.IsNullOrEmpty(responseShieldTarget)
            ? string.Empty
            : ReferenceEquals(responseShieldTarget, processed)
                ? decodedResponseForScan
                : BuildNormalizedDlpView(responseShieldTarget);

        var shieldHit = !string.IsNullOrEmpty(responseShieldScanView)
            ? _runtimeShields.EvaluateMcpContent(responseShieldScanView, $"response:{pathLabel}")
            : null;
        if (shieldHit is not null)
        {
            findings.Add($"Response Shield: {shieldHit.Reason}");
        }

        var semanticRespFlagged = false;
        if (_enableSemanticShield)
        {
            var semanticRespTarget = ExtractShieldInspectableContent(processed, pathLabel, includeToolResults: true);
            var semanticRespScanView = string.IsNullOrEmpty(semanticRespTarget)
                ? string.Empty
                : ReferenceEquals(semanticRespTarget, processed)
                    ? decodedResponseForScan
                    : string.Equals(semanticRespTarget, responseShieldTarget, StringComparison.Ordinal)
                        ? responseShieldScanView
                        : BuildNormalizedDlpView(semanticRespTarget);
            if (!string.IsNullOrEmpty(semanticRespScanView))
            {
                var semanticRespHit = LocalSemanticPromptGuard.Evaluate(semanticRespScanView);
                if (semanticRespHit.Flagged)
                {
                    semanticRespFlagged = true;
                    findings.Add($"Response {semanticRespHit.Reason}");
                }
            }
        }

        // 2. K139, K140, K141: Check URLs returned by the AI model across ALL normalized views
        // (plain, Base64, URL, HTML, JSON unicode, userinfo@host, bare domain+path) with fail-closed host cap.
        var checkedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        InspectUrlsInText(decodedResponseForScan, checkedHosts, findings, string.Empty);

        if (findings.Count == 0)
        {
            return new GatewayInspectionResult(false, "allowed", processed, 0, findings);
        }

        var hasBlockingFinding = findings.Any(f => !IsUnconfirmedBloomAdvisoryFinding(f));
        if (!hasBlockingFinding)
        {
            return new GatewayInspectionResult(false, "advisory", processed, redactedCount, findings);
        }

        // K101: Re-scan decoded output after in-place redaction so mixed plain + \uXXXX-escaped secrets
        // cannot leak under HTTP 200 redacted — fail-closed to blocked (502) if any residual finding remains.
        if (redactedCount > 0 &&
            shieldHit is null &&
            !semanticRespFlagged &&
            findings.Count(f => !IsUnconfirmedBloomAdvisoryFinding(f)) == dlpHits.Count + enterpriseHitsCount &&
            !HasResidualSecretOrPii(processed, $"response:{pathLabel}", _enableInboundPiiDlp))
        {
            return new GatewayInspectionResult(false, "redacted", processed, redactedCount, findings);
        }

        var blocked = string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase);
        return new GatewayInspectionResult(blocked, blocked ? "blocked" : "audited", processed, redactedCount, findings);
    }

    private static bool IsUnconfirmedBloomAdvisoryFinding(string finding) =>
        finding.Contains("LockTierGuard Bloom Advisory (unconfirmed):", StringComparison.Ordinal);

    private void InspectUrlsInText(
        string text,
        HashSet<string> checkedHosts,
        List<string> findings,
        string labelPrefix)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        const int maxUniqueHosts = 500;
        var hostBudgetExceeded = false;

        void EvaluateCandidateHost(string? rawHost)
        {
            if (hostBudgetExceeded || string.IsNullOrWhiteSpace(rawHost))
            {
                return;
            }

            var host = rawHost.Trim().TrimEnd('.').ToLowerInvariant();
            if (string.IsNullOrWhiteSpace(host) || !host.Contains('.', StringComparison.Ordinal))
            {
                return;
            }

            if (!checkedHosts.Add(host))
            {
                return;
            }

            if (checkedHosts.Count > maxUniqueHosts)
            {
                hostBudgetExceeded = true;
                findings.Add($"{labelPrefix}URL Threat Inspection: Host budget exceeded (>{maxUniqueHosts} unique hosts, fail-closed)");
                return;
            }

            var indicator = $"ioc:domain:{host}";
            if (!LocalThreatHeuristics.IsProtectedInfrastructureIndicator(indicator) &&
                _bloom is not null &&
                _bloom.MightContain(indicator))
            {
                if (_bloomHitConfirmer is not null && _bloomHitConfirmer(indicator))
                {
                    findings.Add($"{labelPrefix}LockTierGuard Bloom Match: {host}");
                    return;
                }

                findings.Add($"{labelPrefix}LockTierGuard Bloom Advisory (unconfirmed): {host}");
            }

            var heuristic = LocalThreatHeuristics.EvaluateIndicator(host);
            if (heuristic is not null)
            {
                findings.Add($"{labelPrefix}Heuristic ({host}): {heuristic.Reason}");
            }
        }

        foreach (Match match in UrlCandidateRegex.Matches(text))
        {
            if (hostBudgetExceeded) break;
            var candidate = match.Value.TrimEnd('.', ',', ';', '!', '?');
            if (Uri.TryCreate(candidate, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
            {
                EvaluateCandidateHost(uri.IdnHost);
            }
            else
            {
                // Fallback for malformed userinfo like https://@host/path
                var schemeEnd = candidate.IndexOf("://", StringComparison.Ordinal);
                if (schemeEnd >= 0)
                {
                    var rest = candidate[(schemeEnd + 3)..];
                    var slash = rest.IndexOf('/');
                    var authority = slash >= 0 ? rest[..slash] : rest;
                    var at = authority.LastIndexOf('@');
                    var hostPart = at >= 0 ? authority[(at + 1)..] : authority;
                    var colon = hostPart.IndexOf(':');
                    if (colon >= 0) hostPart = hostPart[..colon];
                    EvaluateCandidateHost(hostPart);
                }
            }
        }

        // K140: Also inspect scheme-less bare domain+path links (e.g., metamask-wallet-verify.top/connect),
        // excluding common code and asset file extensions (.ts, .sol, .md, .json, .png, etc.) to avoid FPs.
        foreach (Match match in BareDomainPathRegex.Matches(text))
        {
            if (hostBudgetExceeded) break;
            var bareHost = match.Groups[1].Value;
            if (IsExcludedBareDomainPathExtension(bareHost))
            {
                continue;
            }

            EvaluateCandidateHost(bareHost);
        }
    }

    private bool HasResidualSecretOrPii(string redactedPayload, string sourceLabel, bool piiDlpEnabled)
    {
        var postScanView = BuildNormalizedDlpView(redactedPayload);
        if (LocalDataProtectionGuard.ScanText(postScanView, sourceLabel).Count > 0)
        {
            return true;
        }

        if (piiDlpEnabled || _customDlpRules.Count > 0)
        {
            var residualEnt = EnterpriseDlpEngine.Inspect(redactedPayload, piiDlpEnabled, _customDlpRules, redact: false);
            if (residualEnt.Findings.Count > 0)
            {
                return true;
            }
        }

        return false;
    }

    public Task RunHttpListenerAsync(string listenPrefix, TextWriter logOutput, CancellationToken ct) =>
        RunHttpListenerAsync(listenPrefix, logOutput, onListening: null, ct);

    public async Task RunHttpListenerAsync(string listenPrefix, TextWriter logOutput, Action? onListening, CancellationToken ct)
    {
        if (!listenPrefix.EndsWith('/'))
        {
            listenPrefix += "/";
        }

        var listener = new HttpListener();
        var inFlight = new ConcurrentDictionary<long, Task>();
        long nextRequestId = 0;
        try
        {
            listener.Prefixes.Add(listenPrefix);
            // H25: Enforce bounded header/body/idle timeouts on Windows http.sys to mitigate Slowloris & connection exhaustion.
            if (OperatingSystem.IsWindows())
            {
                try
                {
                    listener.TimeoutManager.HeaderWait = TimeSpan.FromSeconds(10);
                    listener.TimeoutManager.EntityBody = TimeSpan.FromSeconds(10);
                    listener.TimeoutManager.DrainEntityBody = TimeSpan.FromSeconds(10);
                    listener.TimeoutManager.IdleConnection = TimeSpan.FromSeconds(20);
                }
                catch (PlatformNotSupportedException)
                {
                }
            }
            listener.Start();
            onListening?.Invoke();

            await logOutput.WriteLineAsync(
                $"[LockTier Gateway] Listening on {listenPrefix} -> {_upstreamBaseUri} (mode={_mode}, redact={_redactSecrets}, tier={_license.Tier}, pii_dlp_out={_enableOutboundPiiDlp}, pii_dlp_in={_enableInboundPiiDlp}, semantic={_enableSemanticShield}, custom_rules={_customDlpRules.Count}, siem={_siemWebhookUri is not null}, shields={_runtimeShields.ActiveCount}, bloom={_bloom?.Count ?? 0UL})")
                .ConfigureAwait(false);

            using var reg = ct.Register(() =>
            {
                try { listener.Stop(); } catch { }
            });

            var concurrencyLimiter = new SemaphoreSlim(64, 64);
            while (!ct.IsCancellationRequested)
            {
                HttpListenerContext ctx;
                try
                {
                    ctx = await listener.GetContextAsync().ConfigureAwait(false);
                }
                catch (HttpListenerException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }

                if (ct.IsCancellationRequested)
                {
                    try { ctx.Response.Close(); } catch { }
                    break;
                }

                if (!concurrencyLimiter.Wait(0, CancellationToken.None))
                {
                    try
                    {
                        ctx.Response.StatusCode = 503;
                        ctx.Response.ContentType = "application/json";
                        var busyBytes = Encoding.UTF8.GetBytes("{\"error\":{\"message\":\"LockTier Gateway concurrency limit reached.\",\"code\":\"LT-GW-OVERLOADED\"}}");
                        ctx.Response.ContentLength64 = busyBytes.Length;
                        ctx.Response.OutputStream.Write(busyBytes, 0, busyBytes.Length);
                        ctx.Response.Close();
                    }
                    catch
                    {
                    }

                    continue;
                }

                var reqId = Interlocked.Increment(ref nextRequestId);
                var handlerTask = Task.Run(async () =>
                {
                    try
                    {
                        await HandleContextAsync(ctx, logOutput, ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        inFlight.TryRemove(reqId, out _);
                        try { concurrencyLimiter.Release(); } catch (ObjectDisposedException) { }
                    }
                }, CancellationToken.None);
                inFlight[reqId] = handlerTask;
                if (handlerTask.IsCompleted)
                {
                    inFlight.TryRemove(reqId, out _);
                }
            }
        }
        finally
        {
            var pending = inFlight.Values.ToArray();
            if (pending.Length > 0)
            {
                try
                {
                    await Task.WhenAll(pending).WaitAsync(TimeSpan.FromSeconds(2), CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                }
            }
            try { listener.Close(); } catch (HttpListenerException) { } catch (ObjectDisposedException) { }
        }
    }

    private async Task HandleContextAsync(HttpListenerContext ctx, TextWriter logOutput, CancellationToken ct)
    {
        var req = ctx.Request;
        var resp = ctx.Response;
        try
        {
            var rawPath = req.RawUrl ?? "/";
            var safeLogPath = SanitizePathForLog(rawPath);

            // K53: Guard against header-bomb DoS and browser drive-by CSRF/DNS-rebinding BEFORE any endpoint
            // (including /_locktier/health).
            if (req.Headers.Count > 100)
            {
                Interlocked.Increment(ref _requestsBlocked);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_too_many_headers",
                        message = "Request exceeded maximum allowed header count (100).",
                    },
                });
                await WriteJsonResponseAsync(resp, 431, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // K53 + K151 (Anti-DNS-Rebinding): Always verify loopback Host header on loopback listeners
            // (and fail-closed on empty Host).
            var isLoopbackLocal = req.LocalEndPoint?.Address is not null && IPAddress.IsLoopback(req.LocalEndPoint.Address);
            if ((_gatewayAuthToken is null || isLoopbackLocal) && !IsLoopbackHostHeader(req.UserHostName))
            {
                Interlocked.Increment(ref _requestsBlocked);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_invalid_host",
                        message = "Host header must explicitly reference 127.0.0.1, localhost, or [::1] (DNS rebinding protection).",
                    },
                });
                await WriteJsonResponseAsync(resp, 403, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            if (string.Equals(rawPath, "/_locktier/health", StringComparison.OrdinalIgnoreCase))
            {
                var isHealthAuthed = _gatewayAuthToken is null || IsAuthorizedGatewayRequest(req);
                string healthJson;
                if (isHealthAuthed)
                {
                    var stats = GetStats();
                    healthJson = JsonSerializer.Serialize(new
                    {
                        status = "ok",
                        service = "locktier-ai-gateway",
                        mode = _mode,
                        stats,
                        siem_dropped_events = EnterpriseDlpEngine.SiemDroppedEvents,
                    });
                }
                else
                {
                    healthJson = JsonSerializer.Serialize(new
                    {
                        status = "ok",
                        service = "locktier-ai-gateway",
                    });
                }
                await WriteJsonResponseAsync(
                    resp,
                    200,
                    healthJson,
                    "allowed",
                    0,
                    ct,
                    suppressBody: string.Equals(req.HttpMethod, "HEAD", StringComparison.OrdinalIgnoreCase)).ConfigureAwait(false);
                return;
            }

            var originHeader = req.Headers["Origin"];
            if (_mcpHttpGuard is not null)
            {
                var originDecision = _mcpHttpGuard.ValidateOrigin(
                    originHeader,
                    requireAuthForLoopbackOrigin: _gatewayAuthToken is null && !IsAllowedDesktopOrigin(originHeader ?? string.Empty));
                if (!originDecision.Allowed)
                {
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED MCP ORIGIN] {req.HttpMethod} {safeLogPath} :: {originDecision.Reason}").ConfigureAwait(false);
                    var errJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = originDecision.ErrorCode,
                            rule_id = originDecision.RuleId,
                            message = originDecision.Reason,
                        },
                    });
                    await WriteJsonResponseAsync(resp, originDecision.HttpStatusCode, errJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }

                var mcpHeaderDecision = _mcpHttpGuard.ValidateProtocolAndSessionHeaders(
                    req.Headers["MCP-Protocol-Version"],
                    req.Headers["Mcp-Session-Id"]);
                if (!mcpHeaderDecision.Allowed)
                {
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED MCP HEADER {mcpHeaderDecision.RuleId}] {req.HttpMethod} {safeLogPath} :: {mcpHeaderDecision.Reason}").ConfigureAwait(false);
                    var errJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = mcpHeaderDecision.ErrorCode,
                            rule_id = mcpHeaderDecision.RuleId,
                            message = mcpHeaderDecision.Reason,
                        },
                    });
                    await WriteJsonResponseAsync(resp, mcpHeaderDecision.HttpStatusCode, errJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }
            }
            else if (!string.IsNullOrWhiteSpace(originHeader) &&
                !IsAllowedDesktopOrigin(originHeader) &&
                (_gatewayAuthToken is null || !IsLoopbackOrigin(originHeader)))
            {
                Interlocked.Increment(ref _requestsBlocked);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_cross_origin_blocked",
                        message = "Browser Origin requests to LockTier AI Security Gateway are blocked (anti-DNS-rebinding / CSRF protection).",
                    },
                });
                await WriteJsonResponseAsync(resp, 403, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // H9: Enforce optional gateway bearer/header authentication when configured (required for remote binds).
            if (_gatewayAuthToken is not null && !IsAuthorizedGatewayRequest(req))
            {
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_unauthorized",
                        message = "Valid gateway authentication token is required (Authorization: Bearer <token> or X-LockTier-Gateway-Token).",
                    },
                });
                await WriteJsonResponseAsync(resp, 401, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // H22: Reject diagnostic/tunnel proxy methods (TRACE, CONNECT, TRACK).
            if (BlockedProxyMethods.Contains(req.HttpMethod))
            {
                Interlocked.Increment(ref _requestsBlocked);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_method_not_allowed",
                        message = $"HTTP method '{req.HttpMethod}' is not permitted by LockTier AI Security Gateway.",
                    },
                });
                await WriteJsonResponseAsync(resp, 405, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // K5: Explicitly reject WebSocket upgrade requests (501) instead of silently proxying as plain GET.
            var upgradeHeader = req.Headers["Upgrade"];
            if (!string.IsNullOrWhiteSpace(upgradeHeader) &&
                upgradeHeader.Contains("websocket", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _requestsBlocked);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_websocket_unsupported",
                        message = "WebSocket upgrades are not supported by LockTier AI Security Gateway HTTP proxy.",
                    },
                });
                await WriteJsonResponseAsync(resp, 501, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // Strict Offline Gate: never emit SIEM events or forward to an upstream AI provider.
            if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED OFFLINE] {req.HttpMethod} {safeLogPath} :: Strict Offline Mode active; upstream forwarding disabled.").ConfigureAwait(false);
                var offlineJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_offline",
                        message = "Strict Offline Mode is active; upstream forwarding is disabled and no request was sent.",
                    },
                });
                await WriteJsonResponseAsync(resp, 503, offlineJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // Layer 05 AI Harness Privacy Shield (Zero-Breakage, Open-for-Work):
            // Surgically sinkhole known same-origin telemetry paths locally (HTTP 204, <1 ms, 0 bytes egress)
            // and block remote device-check/unlock endpoints (HTTP 403), while keeping all LLM work routes open.
            var combinedTelemetryPath = string.IsNullOrEmpty(_upstreamBaseUri.AbsolutePath) ||
                                        string.Equals(_upstreamBaseUri.AbsolutePath, "/", StringComparison.Ordinal)
                ? rawPath
                : _upstreamBaseUri.AbsolutePath.TrimEnd('/') + "/" + rawPath.TrimStart('/');
            if (_sinkholeTelemetry && (IsSameOriginTelemetryPath(rawPath) || IsSameOriginTelemetryPath(combinedTelemetryPath)))
            {
                if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
                {
                    Interlocked.Increment(ref _requestsInspected);
                    Interlocked.Increment(ref _telemetrySinkholed);
                    await logOutput.WriteLineAsync($"[SINKHOLED TELEMETRY] {req.HttpMethod} {safeLogPath} :: HTTP 204 No Content (0 bytes egress)").ConfigureAwait(false);
                    // Drain small POST/PUT bodies or disable Keep-Alive so HTTP/1.1 pipelines never desync
                    if (req.HasEntityBody)
                    {
                        if (req.ContentLength64 is >= 0 and <= 65536)
                        {
                            try
                            {
                                using var drainCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                                drainCts.CancelAfter(TimeSpan.FromSeconds(2));
                                var drainBuf = new byte[4096];
                                while (await req.InputStream.ReadAsync(drainBuf, drainCts.Token).ConfigureAwait(false) > 0) { }
                            }
                            catch
                            {
                                resp.KeepAlive = false;
                            }
                        }
                        else
                        {
                            resp.KeepAlive = false;
                        }
                    }
                    resp.StatusCode = 204;
                    resp.Headers["X-LockTier-Gateway"] = typeof(LockTierGatewayEngine).Assembly.GetName().Version?.ToString(3) ?? "1.5.0";
                    resp.Headers["X-LockTier-Action"] = "sinkholed-telemetry";
                    resp.ContentLength64 = 0;
                    resp.Close();
                    return;
                }

                Interlocked.Increment(ref _requestsAudited);
                await logOutput.WriteLineAsync($"[AUDIT TELEMETRY] {req.HttpMethod} {safeLogPath} :: same-origin telemetry path observed (audit mode)").ConfigureAwait(false);
            }

            if (_blockDeviceCheck && (IsRemoteDeviceCheckPath(rawPath) || IsRemoteDeviceCheckPath(combinedTelemetryPath)))
            {
                if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
                {
                    Interlocked.Increment(ref _requestsInspected);
                    Interlocked.Increment(ref _deviceChecksBlocked);
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED DEVICE CHECK] {req.HttpMethod} {safeLogPath} :: HTTP 403 (remote device-check/debugging upload blocked)").ConfigureAwait(false);
                    var devCheckJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = "locktier_gateway_device_check_blocked",
                            message = "Remote device-check / debugging upload endpoint blocked by LockTier AI Harness Privacy Shield.",
                        },
                    });
                    await WriteJsonResponseAsync(resp, 403, devCheckJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }

                Interlocked.Increment(ref _requestsAudited);
                await logOutput.WriteLineAsync($"[AUDIT DEVICE CHECK] {req.HttpMethod} {safeLogPath} :: remote device-check path observed (audit mode)").ConfigureAwait(false);
            }

            // Opt-in Layer 05 request velocity cap (--max-requests-min)
            if (!TryConsumeRequestSlot())
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[RATE LIMITED] {req.HttpMethod} {safeLogPath} :: exceeded {_maxRequestsPerMinute} requests/min").ConfigureAwait(false);
                var rateLimitJson = JsonSerializer.Serialize(new
                {
                    error = "locktier_gateway_rate_limit",
                    message = $"Gateway request rate limit exceeded ({_maxRequestsPerMinute} requests/min).",
                    max_requests_per_minute = _maxRequestsPerMinute,
                });
                resp.Headers["Retry-After"] = "60";
                await WriteJsonResponseAsync(resp, 429, rateLimitJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // Secret-bearing HTTP header names cannot be redacted without breaking protocol fields.
            var requestHeaderNameFindings = InspectDlpHeaderNames(req.Headers.AllKeys, "request-header-name");
            if (requestHeaderNameFindings.Count > 0 && string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED OUTBOUND HEADER NAME] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", requestHeaderNameFindings)}").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_blocked",
                        message = "Request header name blocked by LockTier AI Security Gateway (DLP policy).",
                        findings = requestHeaderNameFindings,
                    },
                });
                await WriteJsonResponseAsync(resp, 403, errJson, "blocked", requestHeaderNameFindings.Count, ct).ConfigureAwait(false);
                return;
            }

            // H22: Reject HTTP request smuggling attempts combining Content-Length and Transfer-Encoding.
            if (!string.IsNullOrEmpty(req.Headers["Content-Length"]) &&
                !string.IsNullOrEmpty(req.Headers["Transfer-Encoding"]))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED SMUGGLING] {req.HttpMethod} {safeLogPath} :: Conflicting Content-Length and Transfer-Encoding headers").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_smuggling_rejected",
                        message = "Request rejected: conflicting Content-Length and Transfer-Encoding headers are forbidden (RFC 9112).",
                    },
                });
                await WriteJsonResponseAsync(resp, 400, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // RFC 9112: multiple Content-Length header lines (even with equal values) are ambiguous
            // across intermediaries; reject them fail-closed rather than trusting http.sys merging.
            var contentLengthRaw = req.Headers["Content-Length"];
            if (!string.IsNullOrWhiteSpace(contentLengthRaw) &&
                (contentLengthRaw.Contains(',', StringComparison.Ordinal) ||
                 (req.Headers.GetValues("Content-Length")?.Length ?? 0) > 1))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED SMUGGLING] {req.HttpMethod} {safeLogPath} :: Duplicate Content-Length headers").ConfigureAwait(false);
                var dupClJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_smuggling_rejected",
                        message = "Request rejected: multiple Content-Length headers are forbidden (RFC 9112).",
                    },
                });
                await WriteJsonResponseAsync(resp, 400, dupClJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // RFC 9110 7.6.1: every header nominated by Connection (or Proxy-Connection) is hop-by-hop
            // and must never be forwarded to the upstream provider.
            var connectionNominatedHeaders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var connectionHeaderName in new[] { "Connection", "Proxy-Connection" })
            {
                var rawConnection = req.Headers[connectionHeaderName];
                if (string.IsNullOrWhiteSpace(rawConnection))
                {
                    continue;
                }

                foreach (var token in rawConnection.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (token.Length is > 0 and <= 64 &&
                        token.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_'))
                    {
                        connectionNominatedHeaders.Add(token);
                    }
                }
            }

            Interlocked.Increment(ref _requestsInspected);

            // Record client Mcp-Session-Id ONLY after gateway auth and rate-limit succeed (anti pre-auth memory/CPU DoS).
            if (_mcpHttpGuard is not null)
            {
                var clientSessionId = req.Headers["Mcp-Session-Id"];
                if (!string.IsNullOrWhiteSpace(clientSessionId))
                {
                    _mcpHttpGuard.RecordSessionId(clientSessionId);
                }
            }

            // 0a. H3/H22: Inspect outbound request headers BEFORE forwarding (never forward-then-block).
            var sanitizedHeaders = new List<(string Name, string Value)>();
            var headerFindings = new List<string>();
            var headerRedactedCount = 0;
            var headerResidualFinding = false;
            foreach (string? headerName in req.Headers.AllKeys)
            {
                if (string.IsNullOrWhiteSpace(headerName) ||
                    HopByHopHeaders.Contains(headerName) ||
                    connectionNominatedHeaders.Contains(headerName) ||
                    string.Equals(headerName, "X-LockTier-Gateway-Token", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var val = req.Headers[headerName];
                if (val is null) continue;

                // K125: Never forward the gateway's own shared auth token to the upstream AI provider
                // when a client authenticates via Authorization: Bearer <gateway-token>.
                if (string.Equals(headerName, "Authorization", StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrWhiteSpace(_gatewayAuthToken) &&
                    val.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                {
                    var bearer = val[7..].Trim();
                    if (CryptographicOperations.FixedTimeEquals(
                        Encoding.UTF8.GetBytes(bearer),
                        Encoding.UTF8.GetBytes(_gatewayAuthToken)))
                    {
                        continue;
                    }
                }

                var isUpstreamAuth = IsMatchingProviderAuthHeader(headerName, _upstreamBaseUri, _allowUpstreamAuthPassthrough);
                var hdrNormalized = BuildNormalizedDlpView(val, out var hdrBudgetExceeded);
                if (hdrBudgetExceeded)
                {
                    headerFindings.Add($"Header DLP ({headerName}): Normalization budget exceeded (fail-closed)");
                }

                var hdrHits = LocalDataProtectionGuard.ScanText(hdrNormalized, $"header:{headerName}");
                var actionableHits = isUpstreamAuth
                    ? hdrHits.Where(h => !IsAllowedUpstreamAuthSecret(h.SecretType, headerName, val, _upstreamBaseUri)).ToList()
                    : hdrHits.ToList();

                if (actionableHits.Count > 0)
                {
                    foreach (var hit in actionableHits)
                    {
                        headerFindings.Add($"Header DLP ({headerName}): {hit.SecretType} ({hit.MaskedPreview})");
                    }

                    if (_redactSecrets)
                    {
                        var redactedVal = RedactSecretText(val, out var rCount);
                        if (rCount > 0)
                        {
                            headerRedactedCount += rCount;
                            val = redactedVal;
                        }
                    }
                }

                // K136: Also inspect outbound request headers with Enterprise PII/Custom DLP rules.
                if (_enableOutboundPiiDlp || _customDlpRules.Count > 0)
                {
                    var entHdr = EnterpriseDlpEngine.Inspect(val, _enableOutboundPiiDlp, _customDlpRules, _redactSecrets);
                    if (entHdr.Findings.Count > 0)
                    {
                        foreach (var ef in entHdr.Findings)
                        {
                            headerFindings.Add($"Header {ef} ({headerName})");
                        }

                        if (_redactSecrets && entHdr.RedactedCount > 0)
                        {
                            headerRedactedCount += entHdr.RedactedCount;
                            val = entHdr.ProcessedText.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                        }
                    }
                }

                // Post-redaction fail-closed check: a finding that survives redaction in this header
                // (regex mismatch, normalization budget failure, non-redactable secret/PII) must not
                // be masked by another header's successful redaction.
                var residualHits = LocalDataProtectionGuard.ScanText(
                    BuildNormalizedDlpView(val, out var residualBudgetExceeded),
                    $"header:{headerName}");
                var residualActionable = isUpstreamAuth
                    ? residualHits.Where(h => !IsAllowedUpstreamAuthSecret(h.SecretType, headerName, val, _upstreamBaseUri)).ToList()
                    : residualHits;
                if (residualActionable.Count > 0 || hdrBudgetExceeded || residualBudgetExceeded)
                {
                    headerResidualFinding = true;
                }

                if ((_enableOutboundPiiDlp || _customDlpRules.Count > 0) &&
                    EnterpriseDlpEngine.Inspect(val, _enableOutboundPiiDlp, _customDlpRules, redact: false).Findings.Count > 0)
                {
                    headerResidualFinding = true;
                }

                sanitizedHeaders.Add((headerName, val));
            }

            if (headerRedactedCount > 0)
            {
                Interlocked.Add(ref _secretsRedacted, headerRedactedCount);
            }

            if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase) &&
                ((headerFindings.Count > 0 && headerRedactedCount == 0) || headerResidualFinding))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED OUTBOUND HEADER] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", headerFindings)}").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_blocked",
                        message = "Request header blocked by LockTier AI Security Gateway (DLP policy).",
                        findings = headerFindings,
                    },
                });
                await WriteJsonResponseAsync(resp, 403, errJson, "blocked", headerFindings.Count, ct).ConfigureAwait(false);
                return;
            }

            // 0b. Inspect URL path & query string for leaked secrets (e.g. ?api_key=sk_live_...)
            var unescapedUrl = SafeUnescapeUrlForDlp(rawPath);
            var urlCheck = InspectOutboundPayload(unescapedUrl, "url");
            var urlBlocked = urlCheck.Blocked;
            if (urlCheck.SecretsRedacted > 0 && !urlBlocked)
            {
                var redactedUrl = RedactUrlPreservingEncoding(rawPath, out var preservedRedactedCount);
                if (preservedRedactedCount > 0 &&
                    !HasResidualSecretOrPii(SafeUnescapeUrlForDlp(redactedUrl), "url", _enableOutboundPiiDlp))
                {
                    Interlocked.Add(ref _secretsRedacted, preservedRedactedCount);
                    rawPath = redactedUrl;
                }
                else if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
                {
                    urlBlocked = true;
                }
            }
            if (urlBlocked)
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED OUTBOUND URL] {req.HttpMethod} :: {string.Join(" | ", urlCheck.Findings)}").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_blocked",
                        message = "Request URL/query blocked by LockTier AI Security Gateway (DLP policy).",
                        findings = urlCheck.Findings,
                    },
                });
                await WriteJsonResponseAsync(resp, 403, errJson, "blocked", urlCheck.Findings.Count, ct).ConfigureAwait(false);
                return;
            }

            string? reqBody = null;
            var outboundAction = "allowed";
            var outboundFindingsCount = 0;
            var mcpServerId = $"mcp-http:{_upstreamBaseUri.Authority.ToLowerInvariant()}";
            Dictionary<string, string?>? mcpTrackedToolsListCursors = null;
            var contentType = req.ContentType ?? string.Empty;
            var reqContentEncodingRaw = (req.Headers["Content-Encoding"] ?? string.Empty).Trim();
            var isCompressedRequest = !string.IsNullOrWhiteSpace(reqContentEncodingRaw);
            // K81 + K138: Enforce the 4 MiB body cap, multi-layer RFC 9110 Content-Encoding decoding,
            // and DLP/Shield inspection on ALL request bodies so non-text Content-Type or layered
            // Content-Encoding headers can never bypass DLP or corrupt bodies.
            if (req.HasEntityBody)
            {
                if (req.ContentLength64 > MaxInspectedBodyBytes)
                {
                    var errJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = "locktier_gateway_payload_too_large",
                            message = $"Request body exceeds LockTier Gateway inspection cap ({MaxInspectedBodyBytes / (1024 * 1024)} MiB).",
                        },
                    });
                    await WriteJsonResponseAsync(resp, 413, errJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }

                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                readCts.CancelAfter(TimeSpan.FromSeconds(10));

                var readOutbound = await TryReadBoundedOutboundRequestAsync(
                    req.InputStream,
                    reqContentEncodingRaw,
                    req.ContentEncoding ?? Encoding.UTF8,
                    MaxInspectedBodyBytes,
                    readCts.Token).ConfigureAwait(false);

                if (!readOutbound.Success)
                {
                    var statusCode = string.Equals(readOutbound.ErrorCode, "locktier_gateway_payload_too_large", StringComparison.Ordinal)
                        ? 413
                        : 415;
                    var errJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = readOutbound.ErrorCode,
                            message = readOutbound.ErrorMessage,
                        },
                    });
                    await WriteJsonResponseAsync(resp, statusCode, errJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }

                reqBody = readOutbound.Text;

                if (_onObservedRequestBody is not null)
                {
                    try
                    {
                        _onObservedRequestBody(req.HttpMethod, rawPath, reqBody);
                    }
                    catch
                    {
                    }
                }

                if (_mcpHttpGuard is not null)
                {
                    var mcpReqDecision = _mcpHttpGuard.InspectOutboundJsonRpcRequest(
                        mcpServerId,
                        reqBody,
                        out mcpTrackedToolsListCursors,
                        isJsonContentType: contentType.Contains("json", StringComparison.OrdinalIgnoreCase));
                    if (!mcpReqDecision.Allowed)
                    {
                        if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
                        {
                            Interlocked.Increment(ref _requestsBlocked);
                            await logOutput.WriteLineAsync($"[BLOCKED MCP HTTP {mcpReqDecision.RuleId}] {req.HttpMethod} {safeLogPath} :: {mcpReqDecision.Reason}").ConfigureAwait(false);
                            var mcpErrBody = mcpReqDecision.JsonRpcErrorBody ?? JsonSerializer.Serialize(new
                            {
                                error = new
                                {
                                    code = mcpReqDecision.ErrorCode,
                                    rule_id = mcpReqDecision.RuleId,
                                    message = mcpReqDecision.Reason,
                                },
                            });
                            await WriteJsonResponseAsync(resp, mcpReqDecision.HttpStatusCode, mcpErrBody, "blocked", 1, ct).ConfigureAwait(false);
                            return;
                        }

                        Interlocked.Increment(ref _requestsAudited);
                        await logOutput.WriteLineAsync($"[AUDIT MCP HTTP {mcpReqDecision.RuleId}] {req.HttpMethod} {safeLogPath} :: {mcpReqDecision.Reason}").ConfigureAwait(false);
                    }
                }

                var outbound = InspectOutboundPayload(reqBody, rawPath);
                if (outbound.SecretsRedacted > 0)
                {
                    Interlocked.Add(ref _secretsRedacted, outbound.SecretsRedacted);
                }

                if (outbound.Blocked)
                {
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED OUTBOUND] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", outbound.Findings)}").ConfigureAwait(false);
                    if (_siemWebhookUri is not null)
                    {
                        _ = EnterpriseDlpEngine.TryEmitSiemEventAsync(_upstreamHttp, _siemWebhookUri, _license, "outbound", "blocked", safeLogPath, outbound.SecretsRedacted, outbound.Findings);
                    }
                    var errJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = "locktier_gateway_blocked",
                            message = "Request blocked by LockTier AI Security Gateway (DLP / Runtime Shield policy).",
                            findings = outbound.Findings,
                        },
                    });
                    await WriteJsonResponseAsync(resp, 403, errJson, "blocked", outbound.Findings.Count, ct).ConfigureAwait(false);
                    return;
                }

                if (outbound.Findings.Count > 0)
                {
                    Interlocked.Increment(ref _requestsAudited);
                    await logOutput.WriteLineAsync($"[{outbound.Action.ToUpperInvariant()} OUTBOUND] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", outbound.Findings)}").ConfigureAwait(false);
                    if (_siemWebhookUri is not null)
                    {
                        _ = EnterpriseDlpEngine.TryEmitSiemEventAsync(_upstreamHttp, _siemWebhookUri, _license, "outbound", outbound.Action, safeLogPath, outbound.SecretsRedacted, outbound.Findings);
                    }
                }

                reqBody = outbound.ProcessedBody;
                outboundAction = outbound.Action;
                outboundFindingsCount = outbound.Findings.Count;
            }
            else if (_onObservedRequestBody is not null)
            {
                try
                {
                    _onObservedRequestBody(req.HttpMethod, rawPath, string.Empty);
                }
                catch
                {
                }
            }

            // Opt-in Layer 05 hourly token budget cap (--max-tokens-hour):
            // Pre-flight checks _windowTokenTotal + _inFlightReservedTokens >= _maxTokensPerHour
            // (never rejecting a large cached prompt or screenshot before upstream reports actual
            // non-cached usage) and atomically reserves an in-flight estimate under _velocityGate
            // before SendAsync, reconciled (HTTP 2xx) or refunded (4xx/5xx/exception) in finally.
            var reqEstimatedTokens = _maxTokensPerHour > 0 ? EstimateTokensFromBody(reqBody) : 0L;
            var reservedTokens = 0L;
            if (_maxTokensPerHour > 0 && !TryReserveTokenBudget(reqEstimatedTokens, out reservedTokens))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[TOKEN BUDGET EXCEEDED] {req.HttpMethod} {safeLogPath} :: exceeded {_maxTokensPerHour} tokens/hour").ConfigureAwait(false);
                var budgetJson = JsonSerializer.Serialize(new
                {
                    error = "locktier_gateway_token_budget_exceeded",
                    message = $"Gateway hourly token budget exceeded ({_maxTokensPerHour} tokens/hour).",
                    max_tokens_per_hour = _maxTokensPerHour,
                });
                resp.Headers["Retry-After"] = "60";
                await WriteJsonResponseAsync(resp, 429, budgetJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            var commitTokens = false;
            var actualCommittedTokens = 0L;
            try
            {
            Uri targetUri;
            try
            {
                targetUri = BuildUpstreamUri(_upstreamBaseUri, rawPath);
            }
            catch (ArgumentException ex)
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED PATH TRAVERSAL] {req.HttpMethod} {safeLogPath} :: {ex.Message}").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_invalid_path",
                        message = "Request path rejected by LockTier AI Security Gateway (path traversal or invalid characters).",
                    },
                });
                await WriteJsonResponseAsync(resp, 400, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // Non-Custodial Agent Payment & x402/L402 Outbound Header Inspection
            if (_paymentGuard is not null)
            {
                var payOutbound = _paymentGuard.EvaluateOutboundHttpPayment(targetUri, sanitizedHeaders);
                if (!payOutbound.Allowed)
                {
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED PAYMENT OUTBOUND {payOutbound.RuleId}] {req.HttpMethod} {safeLogPath} :: {payOutbound.Reason}").ConfigureAwait(false);
                    var payErrJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = "locktier_payment_guard_blocked",
                            rule_id = payOutbound.RuleId,
                            message = payOutbound.Reason,
                        },
                    });
                    await WriteJsonResponseAsync(resp, 403, payErrJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }
            }

            using var upstreamReq = new HttpRequestMessage(new HttpMethod(req.HttpMethod), targetUri);

            // Layer 11 (Agent Secret Vault): substitute `lt_vault_<alias>` placeholders ONLY at the
            // outbound HTTPS boundary (after DLP/SIEM/logging), scoped to targetUri.Host.
            var canRehydrateOverHttps = _secretVault is not null &&
                                        string.Equals(targetUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
            var injectedSecrets = canRehydrateOverHttps ? new List<string>() : null;
            var vaultInjectedCount = 0;

            foreach (var (headerName, val) in sanitizedHeaders)
            {
                if (isCompressedRequest && string.Equals(headerName, "Content-Encoding", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var wireVal = PseudonymizeTelemetryHeaderValue(headerName, val);
                if (_secretVault is not null && wireVal.Contains(AgentSecretVault.PlaceholderPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    if (!UpstreamAuthHeaderNames.Contains(headerName))
                    {
                        await logOutput.WriteLineAsync(
                            $"[VAULT BLOCKED] Refusing to rehydrate vault placeholder in non-auth header '{headerName}' (Secret Vault Rehydration Boundary).").ConfigureAwait(false);
                    }
                    else if (canRehydrateOverHttps)
                    {
                        wireVal = _secretVault.SubstitutePlaceholders(wireVal, targetUri.Host, injectedSecrets, out var hdrInjected, httpMethod: req.HttpMethod);
                        vaultInjectedCount += hdrInjected;
                    }
                    else
                    {
                        await logOutput.WriteLineAsync(
                            $"[VAULT BLOCKED] Refusing to rehydrate vault placeholder in header '{headerName}' over plaintext '{targetUri.Scheme}://' upstream.").ConfigureAwait(false);
                    }
                }

                upstreamReq.Headers.TryAddWithoutValidation(headerName, wireVal);
            }

            if (reqBody is not null)
            {
                var wireBody = reqBody;
                if (_secretVault is not null && wireBody.Contains(AgentSecretVault.PlaceholderPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    if (_mcpHttpGuard is not null)
                    {
                        // Secret Vault Rehydration Boundary in --mcp-http mode: vault substitution
                        // is permitted ONLY in outbound HTTP auth headers, never in MCP request bodies.
                        await logOutput.WriteLineAsync(
                            $"[VAULT BLOCKED] Refusing to rehydrate vault placeholder in MCP HTTP request body on {safeLogPath} (Secret Vault Rehydration Boundary).").ConfigureAwait(false);
                    }
                    else if (canRehydrateOverHttps)
                    {
                        // K150: Enforce Rehydration Boundary — never inject real secrets into tool_use/function_call
                        // arguments, remote MCP definitions, URLs, or Markdown links/images.
                        wireBody = _secretVault.SubstitutePlaceholders(
                            wireBody,
                            targetUri.Host,
                            injectedSecrets,
                            out var bodyInjected,
                            enforceSafeBodyContext: true,
                            out var blockedRehydrationCount,
                            httpMethod: req.HttpMethod);
                        vaultInjectedCount += bodyInjected;
                        if (blockedRehydrationCount > 0)
                        {
                            await logOutput.WriteLineAsync(
                                $"[REHYDRATION BOUNDARY] Blocked {blockedRehydrationCount} vault placeholder(s) on {safeLogPath} (unsafe tool_use/MCP/URL/Markdown context or AllowBodyRehydration=false on unpinned secret — pass --host <host> or --allow-body on 'locktier vault set').").ConfigureAwait(false);
                        }
                    }
                    else
                    {
                        await logOutput.WriteLineAsync(
                            $"[VAULT BLOCKED] Refusing to rehydrate vault placeholder in request body over plaintext '{targetUri.Scheme}://' upstream.").ConfigureAwait(false);
                    }
                }

                var mediaType = string.IsNullOrWhiteSpace(contentType)
                    ? "application/json"
                    : contentType.Split(';')[0].Trim();
                upstreamReq.Content = new StringContent(wireBody, Encoding.UTF8, mediaType);
            }
            else if (req.HasEntityBody)
            {
                upstreamReq.Content = new StreamContent(req.InputStream);
                if (!string.IsNullOrWhiteSpace(contentType))
                {
                    upstreamReq.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
                }
            }

            if (vaultInjectedCount > 0)
            {
                Interlocked.Add(ref _vaultSecretsInjected, vaultInjectedCount);
            }

            using var upstreamResp = await _upstreamHttp.SendAsync(upstreamReq, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

            if (_mcpHttpGuard is not null &&
                upstreamResp.Headers.TryGetValues("Mcp-Session-Id", out var respSessionValues))
            {
                var firstSessionId = respSessionValues.FirstOrDefault();
                if (!string.IsNullOrWhiteSpace(firstSessionId))
                {
                    _mcpHttpGuard.RecordSessionId(firstSessionId.Trim());
                }
            }

            // H3: Inspect upstream response headers BEFORE returning them to the client.
            var respHeaderFindings = InspectResponseHeaders(upstreamResp, out var redactedRespHeaders, out var responseHeaderResidual);
            if ((respHeaderFindings.Count > 0 && !_redactSecrets || responseHeaderResidual) &&
                string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED INBOUND HEADER] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", respHeaderFindings)}").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_response_blocked",
                        message = "AI response header blocked by LockTier AI Security Gateway (DLP policy).",
                        findings = respHeaderFindings,
                    },
                });
                await WriteJsonResponseAsync(resp, 502, errJson, "blocked", respHeaderFindings.Count, ct).ConfigureAwait(false);
                return;
            }

            // Inspect upstream response header names for secrets; names cannot be value-redacted.
            var responseHeaderNames = new List<string>();
            foreach (var header in upstreamResp.Headers) responseHeaderNames.Add(header.Key);
            foreach (var header in upstreamResp.Content.Headers) responseHeaderNames.Add(header.Key);
            var responseHeaderNameFindings = InspectDlpHeaderNames(responseHeaderNames, "response-header-name");
            if (responseHeaderNameFindings.Count > 0 && string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED INBOUND HEADER NAME] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", responseHeaderNameFindings)}").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_response_blocked",
                        message = "AI response header name blocked by LockTier AI Security Gateway (DLP policy).",
                        findings = responseHeaderNameFindings,
                    },
                });
                await WriteJsonResponseAsync(resp, 502, errJson, "blocked", responseHeaderNameFindings.Count, ct).ConfigureAwait(false);
                return;
            }

            if (ResponseHeadersLeakInjectedSecret(upstreamResp, injectedSecrets))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED VAULT ECHO HEADER] {req.HttpMethod} {safeLogPath} :: upstream response header contained an injected vault secret").ConfigureAwait(false);
                var vaultHeaderJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_response_blocked",
                        message = "AI response header blocked by LockTier AI Security Gateway (injected vault secret echo or redirect leak).",
                    },
                });
                await WriteJsonResponseAsync(resp, 502, vaultHeaderJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            var isOAuthMetadataPath = _mcpHttpGuard is not null && McpStreamableHttpGuard.IsOAuthMetadataPath(rawPath);

            // Inspect 3xx Location response headers on OAuth metadata endpoints BEFORE forwarding.
            if (isOAuthMetadataPath && (int)upstreamResp.StatusCode is >= 300 and < 400 &&
                upstreamResp.Headers.TryGetValues("Location", out var oauthLocationValues))
            {
                foreach (var loc in oauthLocationValues)
                {
                    var redirectDecision = _mcpHttpGuard!.InspectOAuthMetadataRedirect(rawPath, loc, _upstreamBaseUri);
                    if (!redirectDecision.Allowed)
                    {
                        if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
                        {
                            Interlocked.Increment(ref _requestsBlocked);
                            await logOutput.WriteLineAsync($"[BLOCKED MCP OAUTH REDIRECT {redirectDecision.RuleId}] {req.HttpMethod} {safeLogPath} :: {redirectDecision.Reason}").ConfigureAwait(false);
                            var redirectErrJson = JsonSerializer.Serialize(new
                            {
                                error = new
                                {
                                    code = redirectDecision.ErrorCode,
                                    rule_id = redirectDecision.RuleId,
                                    message = redirectDecision.Reason,
                                },
                            });
                            await WriteJsonResponseAsync(resp, redirectDecision.HttpStatusCode, redirectErrJson, "blocked", 1, ct).ConfigureAwait(false);
                            return;
                        }

                        Interlocked.Increment(ref _requestsAudited);
                        await logOutput.WriteLineAsync($"[AUDIT MCP OAUTH REDIRECT {redirectDecision.RuleId}] {req.HttpMethod} {safeLogPath} :: {redirectDecision.Reason}").ConfigureAwait(false);
                    }
                }
            }

            var upstreamCt = upstreamResp.Content.Headers.ContentType?.MediaType ?? string.Empty;
            var isSseContentType = upstreamCt.Contains("text/event-stream", StringComparison.OrdinalIgnoreCase);
            var isStreaming = isSseContentType;
            var hasContentEncoding = upstreamResp.Content.Headers.ContentEncoding.Count > 0 &&
                !upstreamResp.Content.Headers.ContentEncoding.All(e => string.Equals(e, "identity", StringComparison.OrdinalIgnoreCase));
            if (isStreaming && hasContentEncoding)
            {
                // Compressed SSE must pass through the bounded decoding path so gzip/deflate bytes
                // cannot bypass per-line DLP inspection or corrupt the stream.
                isStreaming = false;
            }
            if (isStreaming && isOAuthMetadataPath)
            {
                // OAuth metadata endpoints must never bypass inspection via text/event-stream Content-Type.
                isStreaming = false;
            }
            var isEventStream402 = isStreaming && _paymentGuard is not null && (int)upstreamResp.StatusCode == 402;
            if (isEventStream402)
            {
                // Payment guard must inspect every HTTP 402 challenge. Route SSE-framed 402
                // responses through the bounded non-streaming path so they cannot bypass it.
                isStreaming = false;
            }

            var respLen = upstreamResp.Content.Headers.ContentLength;
            // Fail closed on an oversized declared Content-Length (same cap as the chunked/bounded
            // reader) instead of falling through to the uninspected binary pass-through.
            if (!isStreaming && respLen.HasValue && respLen.Value > MaxInspectedBodyBytes)
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync(
                    $"[BLOCKED INBOUND] {req.HttpMethod} {safeLogPath} :: locktier_gateway_response_too_large: declared Content-Length {respLen.Value} exceeds cap").ConfigureAwait(false);
                var tooLargeJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_response_too_large",
                        message = $"Upstream response exceeds LockTier Gateway inspection cap ({MaxInspectedBodyBytes / (1024 * 1024)} MiB).",
                    },
                });
                await WriteJsonResponseAsync(resp, 502, tooLargeJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // Inspect every non-streaming response up to the cap, regardless of Content-Type: a
            // non-text Content-Type must not bypass inbound DLP (bytes are scanned as decoded text
            // and forwarded byte-for-byte unchanged when clean).
            if (!isStreaming)
            {
                var textLike = IsTextLikeContentType(upstreamCt);
                var readInbound = await TryReadBoundedInboundResponseAsync(upstreamResp, ct).ConfigureAwait(false);
                if (!readInbound.Success)
                {
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED INBOUND] {req.HttpMethod} {safeLogPath} :: {readInbound.ErrorCode}: {readInbound.ErrorMessage}").ConfigureAwait(false);
                    var errJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = readInbound.ErrorCode,
                            message = readInbound.ErrorMessage,
                        },
                    });
                    await WriteJsonResponseAsync(resp, 502, errJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }

                var respText = readInbound.Text;

                // MCP Streamable HTTP: OAuth metadata SSRF/hijack & tools/list SHA-256 schema pinning
                if (_mcpHttpGuard is not null && (int)upstreamResp.StatusCode is >= 200 and < 300)
                {
                    if (isOAuthMetadataPath)
                    {
                        var oauthDecision = _mcpHttpGuard.InspectOAuthMetadataResponse(rawPath, respText, _upstreamBaseUri);
                        if (!oauthDecision.Allowed)
                        {
                            if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
                            {
                                Interlocked.Increment(ref _requestsBlocked);
                                await logOutput.WriteLineAsync($"[BLOCKED MCP OAUTH {oauthDecision.RuleId}] {req.HttpMethod} {safeLogPath} :: {oauthDecision.Reason}").ConfigureAwait(false);
                                var oauthErrJson = JsonSerializer.Serialize(new
                                {
                                    error = new
                                    {
                                        code = oauthDecision.ErrorCode,
                                        rule_id = oauthDecision.RuleId,
                                        message = oauthDecision.Reason,
                                    },
                                });
                                await WriteJsonResponseAsync(resp, oauthDecision.HttpStatusCode, oauthErrJson, "blocked", 1, ct).ConfigureAwait(false);
                                return;
                            }

                            Interlocked.Increment(ref _requestsAudited);
                            await logOutput.WriteLineAsync($"[AUDIT MCP OAUTH {oauthDecision.RuleId}] {req.HttpMethod} {safeLogPath} :: {oauthDecision.Reason}").ConfigureAwait(false);
                        }
                    }

                    var toolsListDecision = isSseContentType
                        ? _mcpHttpGuard.InspectBufferedSseToolsListResponse(mcpServerId, respText, mcpTrackedToolsListCursors)
                        : _mcpHttpGuard.InspectToolsListResponse(
                            mcpServerId,
                            respText,
                            mcpTrackedToolsListCursors,
                            isJsonContentType: upstreamCt.Contains("json", StringComparison.OrdinalIgnoreCase));
                    if (!toolsListDecision.Allowed)
                    {
                        if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
                        {
                            Interlocked.Increment(ref _requestsBlocked);
                            await logOutput.WriteLineAsync($"[BLOCKED MCP TOOLS/LIST {toolsListDecision.RuleId}] {req.HttpMethod} {safeLogPath} :: {toolsListDecision.Reason}").ConfigureAwait(false);
                            var driftBody = toolsListDecision.JsonRpcErrorBody ?? JsonSerializer.Serialize(new
                            {
                                error = new
                                {
                                    code = toolsListDecision.ErrorCode,
                                    rule_id = toolsListDecision.RuleId,
                                    message = toolsListDecision.Reason,
                                },
                            });
                            await WriteJsonResponseAsync(resp, toolsListDecision.HttpStatusCode, driftBody, "blocked", 1, ct).ConfigureAwait(false);
                            return;
                        }

                        Interlocked.Increment(ref _requestsAudited);
                        await logOutput.WriteLineAsync($"[AUDIT MCP TOOLS/LIST {toolsListDecision.RuleId}] {req.HttpMethod} {safeLogPath} :: {toolsListDecision.Reason}").ConfigureAwait(false);
                    }
                }

                // Non-Custodial Agent Payment Guard: inspect inbound HTTP 402 Payment Required challenges
                // (402 retry-loop circuit breaker, LockTierGuard Bloom payTo/domain check, pre-flight per-tx cap).
                if (_paymentGuard is not null && (int)upstreamResp.StatusCode == 402)
                {
                    var respHdrPairs = new List<(string Name, string Value)>();
                    foreach (var h in upstreamResp.Headers)
                    {
                        foreach (var v in h.Value) respHdrPairs.Add((h.Key, v));
                    }
                    foreach (var h in upstreamResp.Content.Headers)
                    {
                        foreach (var v in h.Value) respHdrPairs.Add((h.Key, v));
                    }

                    var pay402 = new PaymentGuardDecision(true, "ALLOW", "No HTTP 402 challenge payload.");
                    if (isEventStream402)
                    {
                        var inspectedSseChallenge = false;
                        foreach (var payload in ExtractSseDataJsonPayloads(respText))
                        {
                            inspectedSseChallenge = true;
                            pay402 = _paymentGuard.EvaluateInboundHttp402(targetUri, respHdrPairs, payload);
                            if (!pay402.Allowed)
                            {
                                break;
                            }
                        }

                        if (!inspectedSseChallenge && _paymentGuard.IsEnabled && _paymentGuard.Policy.IsEnforceMode)
                        {
                            pay402 = new PaymentGuardDecision(
                                false,
                                "LT-PAY-402-UNPARSEABLE",
                                $"Blocked streaming HTTP 402 challenge on '{targetUri.Host}' with no inspectable SSE data payload (fail-closed).");
                        }
                    }
                    else
                    {
                        pay402 = _paymentGuard.EvaluateInboundHttp402(targetUri, respHdrPairs, respText);
                    }

                    if (!pay402.Allowed)
                    {
                        Interlocked.Increment(ref _requestsBlocked);
                        await logOutput.WriteLineAsync($"[BLOCKED HTTP 402 {pay402.RuleId}] {req.HttpMethod} {safeLogPath} :: {pay402.Reason}").ConfigureAwait(false);
                        var pay402Json = JsonSerializer.Serialize(new
                        {
                            error = new
                            {
                                code = "locktier_payment_402_blocked",
                                rule_id = pay402.RuleId,
                                message = pay402.Reason,
                            },
                        });
                        await WriteJsonResponseAsync(resp, 502, pay402Json, "blocked", 1, ct).ConfigureAwait(false);
                        return;
                    }
                }

                var inbound = InspectInboundResponse(respText, rawPath);
                if (ContainsInjectedSecret(inbound.ProcessedBody, injectedSecrets, decodeTransforms: true) ||
                    ContainsInjectedSecret(readInbound.Text, injectedSecrets, decodeTransforms: true))
                {
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED VAULT ECHO] {req.HttpMethod} {safeLogPath} :: injected vault secret echoed in response (plain or transformed)").ConfigureAwait(false);
                    var vaultEchoJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = "locktier_gateway_response_blocked",
                            message = "AI response blocked by LockTier AI Security Gateway (injected vault secret echo).",
                        },
                    });
                    await WriteJsonResponseAsync(resp, 502, vaultEchoJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }

                var nonTextContentBlocked = !textLike &&
                    string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase) &&
                    inbound.Findings.Count > 0;
                if (inbound.Blocked || nonTextContentBlocked)
                {
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED INBOUND] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", inbound.Findings)}").ConfigureAwait(false);
                    if (_siemWebhookUri is not null)
                    {
                        _ = EnterpriseDlpEngine.TryEmitSiemEventAsync(_upstreamHttp, _siemWebhookUri, _license, "inbound", "blocked", safeLogPath, 0, inbound.Findings);
                    }
                    var errJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = "locktier_gateway_response_blocked",
                            message = "AI response blocked by LockTier AI Security Gateway (malicious URL or injection detected).",
                            findings = inbound.Findings,
                        },
                    });
                    await WriteJsonResponseAsync(resp, 502, errJson, "blocked", inbound.Findings.Count, ct).ConfigureAwait(false);
                    return;
                }

                if (inbound.Findings.Count > 0)
                {
                    Interlocked.Increment(ref _requestsAudited);
                    await logOutput.WriteLineAsync($"[AUDITED INBOUND] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", inbound.Findings)}").ConfigureAwait(false);
                    if (_siemWebhookUri is not null)
                    {
                        _ = EnterpriseDlpEngine.TryEmitSiemEventAsync(_upstreamHttp, _siemWebhookUri, _license, "inbound", "audited", safeLogPath, inbound.SecretsRedacted, inbound.Findings);
                    }
                }

                var combinedAction = !string.Equals(inbound.Action, "allowed", StringComparison.OrdinalIgnoreCase)
                    ? inbound.Action
                    : outboundAction;
                var combinedFindings = outboundFindingsCount + inbound.Findings.Count + respHeaderFindings.Count;
                resp.StatusCode = (int)upstreamResp.StatusCode;
                CopyResponseHeaders(upstreamResp, resp, redactedRespHeaders);
                resp.Headers["X-LockTier-Gateway"] = typeof(LockTierGatewayEngine).Assembly.GetName().Version?.ToString(3) ?? "1.0.7";
                resp.Headers["X-LockTier-Action"] = combinedAction;
                resp.Headers["X-LockTier-Findings"] = combinedFindings.ToString(System.Globalization.CultureInfo.InvariantCulture);

                byte[] bytes;
                if (textLike)
                {
                    var finalBody = injectedSecrets is { Count: > 0 }
                        ? AgentSecretVault.ScrubInjectedSecrets(inbound.ProcessedBody, injectedSecrets)
                        : inbound.ProcessedBody;
                    bytes = Encoding.UTF8.GetBytes(finalBody);
                }
                else
                {
                    if (injectedSecrets is { Count: > 0 } &&
                        injectedSecrets.Any(secret =>
                            !string.IsNullOrEmpty(secret) &&
                            readInbound.Text.Contains(secret, StringComparison.Ordinal)))
                    {
                        Interlocked.Increment(ref _requestsBlocked);
                        await logOutput.WriteLineAsync($"[BLOCKED INBOUND] {req.HttpMethod} {safeLogPath} :: vault-injected secret echoed in non-text response").ConfigureAwait(false);
                        var secretEchoJson = JsonSerializer.Serialize(new
                        {
                            error = new
                            {
                                code = "locktier_gateway_response_blocked",
                                message = "AI response blocked by LockTier AI Security Gateway (vault secret echo in non-text body).",
                            },
                        });
                        await WriteJsonResponseAsync(resp, 502, secretEchoJson, "blocked", 1, ct).ConfigureAwait(false);
                        return;
                    }

                    bytes = readInbound.Bytes ?? Array.Empty<byte>();
                }

                if (_maxTokensPerHour > 0 && (int)upstreamResp.StatusCode is >= 200 and < 300)
                {
                    actualCommittedTokens = ExtractOrEstimateResponseTokens(respText, reqEstimatedTokens);
                    commitTokens = true;
                }

                // Commit token accounting BEFORE writing response bytes so a sequential client
                // firing its next request immediately upon reading the response cannot race ahead of finally.
                if (reservedTokens > 0 || commitTokens)
                {
                    ReleaseOrCommitTokenReservation(reservedTokens, actualCommittedTokens, commitTokens);
                    reservedTokens = 0;
                    commitTokens = false;
                }

                resp.ContentLength64 = bytes.Length;
                await resp.OutputStream.WriteAsync(bytes, ct).ConfigureAwait(false);
                resp.Close();
                return;
            }

            // H3 + K127 + K130: Streaming SSE inspection with semantic delta reconstruction (OpenAI/Anthropic)
            // and full Secret + Enterprise PII + Custom DLP redaction across multi-delta streams.
            if (isStreaming)
            {
                var sseUsageAccumulator = _maxTokensPerHour > 0 ? new SseTokenUsageAccumulator() : null;
                resp.StatusCode = (int)upstreamResp.StatusCode;
                CopyResponseHeaders(upstreamResp, resp, redactedRespHeaders);
                resp.Headers["X-LockTier-Gateway"] = typeof(LockTierGatewayEngine).Assembly.GetName().Version?.ToString(3) ?? "1.0.7";
                resp.Headers["X-LockTier-Action"] = "streamed-inspected";
                await using var sseStream = await upstreamResp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                using var sseReader = new StreamReader(sseStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
                const int maxStreamingSseLineChars = 512 * 1024;
                var boundedSseReader = new BoundedSseLineReader(sseReader);
                var slidingTail = string.Empty;
                var semanticBuffers = new Dictionary<string, string>(StringComparer.Ordinal);
                var pendingNonDataLines = new List<string>();
                var pendingDataPayloads = new List<string>();
                var pendingEventChars = 0;
                var sseBytesWritten = false;

                async Task<bool> FlushPendingSseEventAsync(bool emitTrailingBlankLine)
                {
                    if (pendingNonDataLines.Count == 0 && pendingDataPayloads.Count == 0)
                    {
                        if (emitTrailingBlankLine)
                        {
                            await resp.OutputStream.WriteAsync("\n"u8.ToArray(), ct).ConfigureAwait(false);
                            await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                            sseBytesWritten = true;
                        }

                        return true;
                    }

                    var joinedData = pendingDataPayloads.Count > 0
                        ? string.Join("\n", pendingDataPayloads)
                        : string.Empty;
                    var syntheticDataLine = pendingDataPayloads.Count > 0 ? "data: " + joinedData : string.Empty;
                    var outDataPayload = joinedData;
                    var deltaRedactedInPlace = false;
                    var lineRedactedInPlace = false;
                    string? rewrittenDataLine = null;

                    if (pendingDataPayloads.Count > 0)
                    {
                        if (_mcpHttpGuard is not null)
                        {
                            var sseToolsDecision = _mcpHttpGuard.InspectToolsListResponse(
                                mcpServerId,
                                joinedData,
                                mcpTrackedToolsListCursors);
                            if (!sseToolsDecision.Allowed)
                            {
                                if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
                                {
                                    Interlocked.Increment(ref _requestsBlocked);
                                    await logOutput.WriteLineAsync($"[BLOCKED MCP SSE TOOLS/LIST {sseToolsDecision.RuleId}] {req.HttpMethod} {safeLogPath} :: {sseToolsDecision.Reason}").ConfigureAwait(false);
                                    var driftJson = sseToolsDecision.JsonRpcErrorBody ?? JsonSerializer.Serialize(new
                                    {
                                        error = new
                                        {
                                            code = sseToolsDecision.ErrorCode,
                                            rule_id = sseToolsDecision.RuleId,
                                            message = sseToolsDecision.Reason,
                                        },
                                    });
                                    if (!sseBytesWritten)
                                    {
                                        await WriteJsonResponseAsync(resp, sseToolsDecision.HttpStatusCode, driftJson, "blocked", 1, ct).ConfigureAwait(false);
                                    }
                                    else
                                    {
                                        var errEvent = Encoding.UTF8.GetBytes($"event: error\ndata: {driftJson}\n\n");
                                        await resp.OutputStream.WriteAsync(errEvent, ct).ConfigureAwait(false);
                                        await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                                        sseBytesWritten = true;
                                        resp.Close();
                                    }

                                    return false;
                                }

                                Interlocked.Increment(ref _requestsAudited);
                                await logOutput.WriteLineAsync($"[AUDIT MCP SSE TOOLS/LIST {sseToolsDecision.RuleId}] {req.HttpMethod} {safeLogPath} :: {sseToolsDecision.Reason}").ConfigureAwait(false);
                            }
                        }

                        var deltaParts = ExtractAndOptionallyRedactSseDelta(
                            syntheticDataLine,
                            redact: _redactSecrets,
                            rawPath,
                            out var rewrittenLine,
                            out var deltaHadFindings,
                            out var deltaSecretsRedacted);

                        sseUsageAccumulator?.ObserveFrame(joinedData, deltaParts);

                        if (_redactSecrets && deltaHadFindings && rewrittenLine is not null)
                        {
                            rewrittenDataLine = rewrittenLine;
                            outDataPayload = StripSseDataPrefix(rewrittenLine);
                            deltaRedactedInPlace = true;
                            if (deltaSecretsRedacted > 0)
                            {
                                Interlocked.Add(ref _secretsRedacted, deltaSecretsRedacted);
                            }
                        }

                        // Check each reconstructed semantic delta field separately (K127): filler in
                        // reasoning/tool fields or other vendors' fields cannot evict a split secret.
                        // Fail closed if an SSE frame floods >128 delta parts or >64 distinct semantic fields
                        // so a stream cannot evade split-secret inspection via fan-out exhaustion.
                        var semanticParts = 0;
                        foreach (var (deltaField, deltaValue) in deltaParts)
                        {
                            // GW-3: Skip ONLY known static metadata branches (response.tools[*], tools[*],
                            // instructions, logprobs[*], usage, id, model, object, created, system_fingerprint)
                            // while routing unlisted streaming delta fields into a single bounded "_unlisted_delta"
                            // slot so Codex Responses API snapshot frames stay well under 64 slots AND cross-field /
                            // unlisted vendor split secrets remain 100% blocked.
                            if (IsExcludedStreamingMetadataField(deltaField))
                            {
                                continue;
                            }

                            var bufferKey = IsStreamingSemanticContentField(deltaField)
                                ? deltaField
                                : "_unlisted_delta";

                            if (semanticParts++ >= 128 ||
                                (semanticBuffers.Count >= 64 && !semanticBuffers.ContainsKey(bufferKey)))
                            {
                                if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
                                {
                                    Interlocked.Increment(ref _requestsBlocked);
                                    await logOutput.WriteLineAsync($"[BLOCKED SSE BUDGET] {req.HttpMethod} {safeLogPath} :: SSE semantic delta fan-out exceeded safe inspection bounds (fail-closed).").ConfigureAwait(false);
                                    var errEvent = Encoding.UTF8.GetBytes("event: error\ndata: {\"error\":{\"code\":\"locktier_gateway_response_blocked\",\"message\":\"SSE stream terminated by LockTier AI Security Gateway (semantic inspection budget exceeded).\"}}\n\n");
                                    await resp.OutputStream.WriteAsync(errEvent, ct).ConfigureAwait(false);
                                    await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                                    resp.Close();
                                    return false;
                                }

                                break;
                            }

                            var buffered = (semanticBuffers.TryGetValue(bufferKey, out var priorDelta) ? priorDelta : string.Empty) + deltaValue;
                            if (buffered.Length > 4096)
                            {
                                buffered = buffered[^4096..];
                            }

                            semanticBuffers[bufferKey] = buffered;
                            if (string.IsNullOrEmpty(buffered))
                            {
                                continue;
                            }

                            var semanticCheck = InspectInboundResponse(buffered, $"sse-semantic:{rawPath}:{deltaField}");
                            var semanticHit = semanticCheck.Blocked ||
                                (_redactSecrets && semanticCheck.Findings.Any(f => !IsUnconfirmedBloomAdvisoryFinding(f))) ||
                                ContainsInjectedSecret(buffered, injectedSecrets, decodeTransforms: true);
                            if (semanticHit)
                            {
                                Interlocked.Increment(ref _requestsBlocked);
                                await logOutput.WriteLineAsync($"[BLOCKED SSE SPLIT] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", semanticCheck.Findings)}").ConfigureAwait(false);
                                var errEvent = Encoding.UTF8.GetBytes("event: error\ndata: {\"error\":{\"code\":\"locktier_gateway_response_blocked\",\"message\":\"SSE stream terminated by LockTier AI Security Gateway (DLP policy).\"}}\n\n");
                                await resp.OutputStream.WriteAsync(errEvent, ct).ConfigureAwait(false);
                                await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                                resp.Close();
                                return false;
                            }
                        }

                        // Inspect the overlap window INCLUDING the current event's buffered multi-line
                        // data payload before forwarding.
                        var window = slidingTail + outDataPayload;
                        var chunkCheck = InspectInboundResponse(window, $"sse:{rawPath}");
                        if (chunkCheck.Blocked)
                        {
                            Interlocked.Increment(ref _requestsBlocked);
                            await logOutput.WriteLineAsync($"[BLOCKED SSE] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", chunkCheck.Findings)}").ConfigureAwait(false);
                            var errEvent = Encoding.UTF8.GetBytes("event: error\ndata: {\"error\":{\"code\":\"locktier_gateway_response_blocked\",\"message\":\"SSE stream terminated by LockTier AI Security Gateway (DLP policy).\"}}\n\n");
                            await resp.OutputStream.WriteAsync(errEvent, ct).ConfigureAwait(false);
                            await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                            resp.Close();
                            return false;
                        }

                        if (_redactSecrets && chunkCheck.SecretsRedacted > 0)
                        {
                            var lineCheck = InspectInboundResponse(outDataPayload, $"sse-line:{rawPath}");
                            outDataPayload = lineCheck.ProcessedBody;
                            lineRedactedInPlace = true;
                            window = slidingTail + outDataPayload;
                            var recheck = InspectInboundResponse(window, $"sse-recheck:{rawPath}");
                            if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase) &&
                                (recheck.Blocked || recheck.SecretsRedacted > 0 || recheck.Findings.Any(f => !IsUnconfirmedBloomAdvisoryFinding(f))))
                            {
                                Interlocked.Increment(ref _requestsBlocked);
                                await logOutput.WriteLineAsync($"[BLOCKED SSE SPLIT] {req.HttpMethod} {safeLogPath} :: split secret cannot be safely redacted in place").ConfigureAwait(false);
                                var splitErrEvent = Encoding.UTF8.GetBytes("event: error\ndata: {\"error\":{\"code\":\"locktier_gateway_response_blocked\",\"message\":\"SSE stream terminated by LockTier AI Security Gateway (DLP policy).\"}}\n\n");
                                await resp.OutputStream.WriteAsync(splitErrEvent, ct).ConfigureAwait(false);
                                await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                                resp.Close();
                                return false;
                            }
                        }

                        if (ContainsInjectedSecret(window, injectedSecrets, decodeTransforms: true))
                        {
                            Interlocked.Increment(ref _requestsBlocked);
                            await logOutput.WriteLineAsync($"[BLOCKED SSE VAULT] {req.HttpMethod} {safeLogPath} :: injected vault secret echo (plain or transformed) across SSE chunks").ConfigureAwait(false);
                            var vaultErrEvent = Encoding.UTF8.GetBytes("event: error\ndata: {\"error\":{\"code\":\"locktier_gateway_response_blocked\",\"message\":\"SSE stream terminated by LockTier AI Security Gateway (DLP policy).\"}}\n\n");
                            await resp.OutputStream.WriteAsync(vaultErrEvent, ct).ConfigureAwait(false);
                            await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                            resp.Close();
                            return false;
                        }
                    }

                    var outBuilder = new StringBuilder();
                    foreach (var nonDataLine in pendingNonDataLines)
                    {
                        outBuilder.Append(nonDataLine).Append('\n');
                    }

                    if (pendingDataPayloads.Count > 0)
                    {
                        if (lineRedactedInPlace)
                        {
                            foreach (var redactedLine in outDataPayload.Split('\n'))
                            {
                                outBuilder.Append("data: ").Append(redactedLine).Append('\n');
                            }
                        }
                        else if (deltaRedactedInPlace && rewrittenDataLine is not null)
                        {
                            outBuilder.Append(rewrittenDataLine).Append('\n');
                        }
                        else
                        {
                            foreach (var rawDataPayload in pendingDataPayloads)
                            {
                                outBuilder.Append("data: ").Append(rawDataPayload).Append('\n');
                            }
                        }
                    }

                    if (emitTrailingBlankLine)
                    {
                        outBuilder.Append('\n');
                    }

                    var eventBytes = Encoding.UTF8.GetBytes(outBuilder.ToString());
                    await resp.OutputStream.WriteAsync(eventBytes, ct).ConfigureAwait(false);
                    await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                    sseBytesWritten = true;

                    // Keep a 512-char overlap tail of ONLY data payloads (never SSE comments or event metadata)
                    // so 512+ bytes of `:` comment lines cannot evict split secrets from slidingTail.
                    if (!string.IsNullOrEmpty(outDataPayload))
                    {
                        slidingTail = slidingTail + outDataPayload;
                        if (slidingTail.Length > 512)
                        {
                            slidingTail = slidingTail[^512..];
                        }
                    }

                    pendingNonDataLines.Clear();
                    pendingDataPayloads.Clear();
                    pendingEventChars = 0;
                    return true;
                }

                try
                {
                var keepAliveBytes = ": locktier-keepalive\n\n"u8.ToArray();
                while (!ct.IsCancellationRequested)
                {
                    var readTask = boundedSseReader.ReadLineAsync(maxStreamingSseLineChars, ct);
                    while (!readTask.IsCompleted && _sseKeepAliveInterval != Timeout.InfiniteTimeSpan)
                    {
                        using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        var delayTask = Task.Delay(_sseKeepAliveInterval, delayCts.Token);
                        var completed = await Task.WhenAny(readTask, delayTask).ConfigureAwait(false);
                        if (completed == readTask)
                        {
                            delayCts.Cancel();
                            break;
                        }

                        ct.ThrowIfCancellationRequested();
                        await resp.OutputStream.WriteAsync(keepAliveBytes, ct).ConfigureAwait(false);
                        await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                        sseBytesWritten = true;
                    }

                    var (lineTooLong, line) = await readTask.ConfigureAwait(false);
                    if (lineTooLong)
                    {
                        Interlocked.Increment(ref _requestsBlocked);
                        await logOutput.WriteLineAsync(
                            $"[BLOCKED SSE] {req.HttpMethod} {safeLogPath} :: streaming SSE line exceeds {maxStreamingSseLineChars} character cap").ConfigureAwait(false);
                        var tooLargeEvent = Encoding.UTF8.GetBytes(
                            "event: error\ndata: {\"error\":{\"code\":\"locktier_gateway_response_too_large\",\"message\":\"SSE stream line exceeded LockTier Gateway bounded-line cap.\"}}\n\n");
                        await resp.OutputStream.WriteAsync(tooLargeEvent, ct).ConfigureAwait(false);
                        await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                        resp.Close();
                        return;
                    }

                    if (line is null)
                    {
                        if (!await FlushPendingSseEventAsync(emitTrailingBlankLine: false).ConfigureAwait(false))
                        {
                            return;
                        }

                        break;
                    }

                    // SSE comment lines (`:` prefix) carry no event data: forward without touching slidingTail
                    // so comment padding can never evict split secrets from the overlap window.
                    if (line.StartsWith(':'))
                    {
                        var commentBytes = Encoding.UTF8.GetBytes(line + "\n");
                        await resp.OutputStream.WriteAsync(commentBytes, ct).ConfigureAwait(false);
                        await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                        sseBytesWritten = true;
                        continue;
                    }

                    if (line.Length == 0)
                    {
                        if (!await FlushPendingSseEventAsync(emitTrailingBlankLine: true).ConfigureAwait(false))
                        {
                            return;
                        }

                        continue;
                    }

                    if (pendingEventChars + line.Length > maxStreamingSseLineChars)
                    {
                        Interlocked.Increment(ref _requestsBlocked);
                        await logOutput.WriteLineAsync(
                            $"[BLOCKED SSE] {req.HttpMethod} {safeLogPath} :: buffered multi-line SSE event exceeds {maxStreamingSseLineChars} character cap").ConfigureAwait(false);
                        var tooLargeEvent = Encoding.UTF8.GetBytes(
                            "event: error\ndata: {\"error\":{\"code\":\"locktier_gateway_response_too_large\",\"message\":\"SSE event exceeded LockTier Gateway bounded-event cap.\"}}\n\n");
                        await resp.OutputStream.WriteAsync(tooLargeEvent, ct).ConfigureAwait(false);
                        await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                        resp.Close();
                        return;
                    }

                    pendingEventChars += line.Length;
                    if (line.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
                    {
                        // Some compact SSE streams omit blank lines between consecutive JSON `data:` frames
                        // (`data: {...}\ndata: {...}\n`). If the currently buffered data lines already form a
                        // complete JSON document or `[DONE]` sentinel, flush them as a distinct event before
                        // buffering the next `data:` frame; incomplete multi-line JSON fragments stay buffered
                        // until either a blank line or completion.
                        if (pendingDataPayloads.Count > 0 && IsCompleteSseDataFrame(pendingDataPayloads))
                        {
                            if (!await FlushPendingSseEventAsync(emitTrailingBlankLine: false).ConfigureAwait(false))
                            {
                                return;
                            }
                        }

                        var dataPayload = line.Length > 5 && line[5] == ' ' ? line[6..] : line[5..];
                        pendingDataPayloads.Add(dataPayload);
                    }
                    else
                    {
                        pendingNonDataLines.Add(line);
                    }
                }
                }
                finally
                {
                    // Commit delivered SSE tokens BEFORE resp.Close() AND on mid-stream disconnect/abort
                    // so disconnected streams still account for delivered tokens and sequential callers cannot race.
                    if (sseUsageAccumulator is not null && (int)upstreamResp.StatusCode is >= 200 and < 300)
                    {
                        actualCommittedTokens = sseUsageAccumulator.ComputeBillableTokens(reqEstimatedTokens);
                        commitTokens = true;
                        ReleaseOrCommitTokenReservation(reservedTokens, actualCommittedTokens, commitActual: true);
                        reservedTokens = 0;
                        commitTokens = false;
                    }
                }

                resp.Close();
                return;
            }

            // Binary pass-through after outbound & header inspection succeeded
            resp.StatusCode = (int)upstreamResp.StatusCode;
            CopyResponseHeaders(upstreamResp, resp, redactedRespHeaders);
            resp.Headers["X-LockTier-Gateway"] = typeof(LockTierGatewayEngine).Assembly.GetName().Version?.ToString(3) ?? "1.0.7";
            resp.Headers["X-LockTier-Action"] = "streamed";
            await using var stream = await upstreamResp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            await stream.CopyToAsync(resp.OutputStream, ct).ConfigureAwait(false);
            resp.Close();
            }
            finally
            {
                if (reservedTokens > 0 || commitTokens)
                {
                    ReleaseOrCommitTokenReservation(reservedTokens, actualCommittedTokens, commitTokens);
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await logOutput.WriteLineAsync($"[GATEWAY ERROR] {ex.Message}").ConfigureAwait(false);
            try
            {
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_upstream_error",
                        message = "Upstream AI endpoint error.",
                    },
                });
                await WriteJsonResponseAsync(resp, 502, errJson, "error", 0, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Client disconnected
            }
        }
    }

    private static async Task<(bool WithinLimit, string Text)> TryReadBoundedTextAsync(
        Stream stream,
        Encoding encoding,
        int maxBytes,
        CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[16384];
        var total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read <= 0) break;
            total += read;
            if (total > maxBytes)
            {
                return (false, string.Empty);
            }
            ms.Write(buffer, 0, read);
        }

        return (true, encoding.GetString(ms.GetBuffer(), 0, (int)ms.Length));
    }

    private static List<string> ExtractSseDataJsonPayloads(string body)
    {
        var payloads = new List<string>();
        using var reader = new StringReader(body ?? string.Empty);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var trimmed = line.TrimStart();
            if (!trimmed.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var payload = trimmed[5..].Trim();
            if (payload.Length == 0 || string.Equals(payload, "[DONE]", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            payloads.Add(payload);
        }

        return payloads;
    }

    private static bool ContainsInjectedSecret(
        string? text,
        List<string>? injectedSecrets,
        bool decodeTransforms)
    {
        if (string.IsNullOrEmpty(text) || injectedSecrets is null || injectedSecrets.Count == 0)
        {
            return false;
        }

        var view = decodeTransforms ? BuildNormalizedDlpView(text, out _) : text;
        foreach (var secret in injectedSecrets)
        {
            if (!string.IsNullOrEmpty(secret) && view.Contains(secret, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ResponseHeadersLeakInjectedSecret(HttpResponseMessage response, List<string>? injectedSecrets)
    {
        if (injectedSecrets is null || injectedSecrets.Count == 0)
        {
            return false;
        }

        foreach (var header in response.Headers)
        {
            if (ContainsInjectedSecret(string.Join("\n", header.Value), injectedSecrets, decodeTransforms: true))
            {
                return true;
            }
        }

        foreach (var header in response.Content.Headers)
        {
            if (ContainsInjectedSecret(string.Join("\n", header.Value), injectedSecrets, decodeTransforms: true))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsTextLikeContentType(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType)) return true;
        return contentType.Contains("json", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("text/", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("xml", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("yaml", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("multipart/form-data", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase);
    }

    private bool IsAuthorizedGatewayRequest(HttpListenerRequest req)
    {
        if (string.IsNullOrEmpty(_gatewayAuthToken))
        {
            return true;
        }

        var supplied = req.Headers["X-LockTier-Gateway-Token"];
        if (string.IsNullOrWhiteSpace(supplied))
        {
            var auth = req.Headers["Authorization"];
            if (!string.IsNullOrWhiteSpace(auth) &&
                auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                supplied = auth[7..].Trim();
            }
        }

        if (string.IsNullOrWhiteSpace(supplied))
        {
            return false;
        }

        var expectedBytes = Encoding.UTF8.GetBytes(_gatewayAuthToken);
        var actualBytes = Encoding.UTF8.GetBytes(supplied.Trim());
        return expectedBytes.Length == actualBytes.Length &&
               CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);
    }

    private static bool TryRedactSecretsInPlace(
        string input,
        out string redacted,
        out int count,
        out string? timedOutPatternName)
    {
        var current = input;
        var localCount = 0;
        foreach (var (name, dlpSecretType, regex) in RedactablePatterns)
        {
            try
            {
                var snapshot = current;
                current = regex.Replace(snapshot, match =>
                {
                    if (LocalDataProtectionGuard.IsKnownPlaceholderOrDocExample(dlpSecretType, match.Value, snapshot, match.Index))
                    {
                        return match.Value;
                    }

                    localCount++;
                    return $"[LOCKTIER-REDACTED:{name}]";
                });
            }
            catch (RegexMatchTimeoutException)
            {
                redacted = input;
                count = 0;
                timedOutPatternName = name;
                return false;
            }
        }

        redacted = current;
        count = localCount;
        timedOutPatternName = null;
        return true;
    }

    internal string RedactUrlPreservingEncoding(string rawPath, out int redactedCount)
    {
        redactedCount = 0;
        if (string.IsNullOrEmpty(rawPath))
        {
            return rawPath;
        }

        var queryIdx = rawPath.IndexOf('?', StringComparison.Ordinal);
        var pathPart = queryIdx >= 0 ? rawPath[..queryIdx] : rawPath;
        var queryPart = queryIdx >= 0 ? rawPath[(queryIdx + 1)..] : null;
        var totalRedacted = 0;

        string RedactComponent(string rawComponent, bool isQueryValue)
        {
            if (string.IsNullOrEmpty(rawComponent))
            {
                return rawComponent;
            }

            var unescaped = SafeUnescapeUrlForDlp(rawComponent);
            var working = unescaped;
            var componentCount = 0;

            if (TryRedactSecretsInPlace(working, out var afterSecrets, out var secCount, out _))
            {
                working = afterSecrets;
                componentCount += secCount;
            }

            if (_enableOutboundPiiDlp || _customDlpRules.Count > 0)
            {
                var ent = EnterpriseDlpEngine.Inspect(working, _enableOutboundPiiDlp, _customDlpRules, redact: true);
                if (ent.RedactedCount > 0)
                {
                    working = ent.ProcessedText;
                    componentCount += ent.RedactedCount;
                }
            }

            if (componentCount == 0)
            {
                return rawComponent;
            }

            totalRedacted += componentCount;
            return Uri.EscapeDataString(working);
        }

        var pathSegments = pathPart.Split('/');
        for (var i = 0; i < pathSegments.Length; i++)
        {
            pathSegments[i] = RedactComponent(pathSegments[i], isQueryValue: false);
        }

        var rebuiltPath = string.Join('/', pathSegments);
        if (queryPart is null)
        {
            redactedCount = totalRedacted;
            return rebuiltPath;
        }

        var pairs = queryPart.Split('&');
        for (var i = 0; i < pairs.Length; i++)
        {
            var pair = pairs[i];
            var eqIdx = pair.IndexOf('=', StringComparison.Ordinal);
            if (eqIdx >= 0)
            {
                var rawKey = pair[..eqIdx];
                var rawVal = pair[(eqIdx + 1)..];
                var key = RedactComponent(rawKey, isQueryValue: false);
                var val = RedactComponent(rawVal, isQueryValue: true);
                if (string.Equals(key, rawKey, StringComparison.Ordinal) &&
                    string.Equals(val, rawVal, StringComparison.Ordinal))
                {
                    // Also inspect the full `key=value` pair so patterns anchored on `NAME=VALUE`
                    // (e.g. DB_PASSWORD=..., API_SECRET=..., aws_secret_access_key=..., AccountKey=...)
                    // do not leak when split across '='.
                    var combinedUnescaped = SafeUnescapeUrlForDlp(rawKey) + "=" + SafeUnescapeUrlForDlp(rawVal);
                    var combinedWorking = combinedUnescaped;
                    var combinedCount = 0;
                    if (TryRedactSecretsInPlace(combinedWorking, out var afterCombinedSecrets, out var combinedSecCount, out _))
                    {
                        combinedWorking = afterCombinedSecrets;
                        combinedCount += combinedSecCount;
                    }

                    if (_enableOutboundPiiDlp || _customDlpRules.Count > 0)
                    {
                        var combinedEnt = EnterpriseDlpEngine.Inspect(combinedWorking, _enableOutboundPiiDlp, _customDlpRules, redact: true);
                        if (combinedEnt.RedactedCount > 0)
                        {
                            combinedWorking = combinedEnt.ProcessedText;
                            combinedCount += combinedEnt.RedactedCount;
                        }
                    }

                    if (combinedCount > 0)
                    {
                        totalRedacted += combinedCount;
                        var unescapedKeyPrefix = SafeUnescapeUrlForDlp(rawKey) + "=";
                        if (combinedWorking.StartsWith(unescapedKeyPrefix, StringComparison.Ordinal))
                        {
                            pairs[i] = rawKey + "=" + Uri.EscapeDataString(combinedWorking[unescapedKeyPrefix.Length..]);
                        }
                        else
                        {
                            pairs[i] = Uri.EscapeDataString(combinedWorking);
                        }

                        continue;
                    }
                }

                pairs[i] = key + "=" + val;
            }
            else
            {
                pairs[i] = RedactComponent(pair, isQueryValue: true);
            }
        }

        redactedCount = totalRedacted;
        return rebuiltPath + "?" + string.Join('&', pairs);
    }

    private static string SafeUnescapeUrlForDlp(string value)
    {
        if (string.IsNullOrEmpty(value) || !value.Contains('%', StringComparison.Ordinal))
        {
            return value;
        }

        try
        {
            return Uri.UnescapeDataString(value);
        }
        catch (UriFormatException)
        {
            // Decode valid %XX sequences even if an unrelated malformed %ZZ token is present.
            try
            {
                return PercentEncodedByteRegex.Replace(value, static m =>
                    Uri.UnescapeDataString(m.Value));
            }
            catch (RegexMatchTimeoutException)
            {
                return value;
            }
        }
    }

    private static string RedactSecretText(string input, out int count)
    {
        if (TryRedactSecretsInPlace(input, out var redacted, out count, out var timedOutName))
        {
            return redacted;
        }

        count = 1;
        return $"[LOCKTIER-REDACTED:{timedOutName}-TIMEOUT]";
    }

    private List<string> InspectResponseHeaders(
        HttpResponseMessage upstreamResp,
        out Dictionary<string, string> redactedOverrides,
        out bool hasUnredactedSecret)
    {
        var findings = new List<string>();
        var overrides = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var residual = false;

        void InspectHeaderCollection(HttpHeaders headers)
        {
            foreach (var h in headers)
            {
                if (HopByHopHeaders.Contains(h.Key) ||
                    string.Equals(h.Key, "Content-Length", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(h.Key, "Date", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(h.Key, "Content-Encoding", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var value = string.Join(", ", h.Value);
                var currentVal = value;
                var normalized = BuildNormalizedDlpView(value, out var hdrBudgetExceeded);
                if (hdrBudgetExceeded)
                {
                    findings.Add($"Response Header DLP ({h.Key}): Normalization budget exceeded (fail-closed)");
                }

                var hits = LocalDataProtectionGuard.ScanText(normalized, $"response-header:{h.Key}");
                if (hits.Count > 0)
                {
                    foreach (var hit in hits)
                    {
                        findings.Add($"Response Header DLP ({h.Key}): {hit.SecretType} ({hit.MaskedPreview})");
                    }

                    if (_redactSecrets)
                    {
                        var cleaned = RedactSecretText(currentVal, out var count);
                        if (count > 0)
                        {
                            Interlocked.Add(ref _secretsRedacted, count);
                            currentVal = cleaned.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                            overrides[h.Key] = currentVal;
                        }
                    }
                }

                // K142: Inspect redirect/link response headers (Location, Content-Location, Refresh, Link)
                // through the same URL threat pipeline (Bloom + protected-domain + phishing heuristic).
                // Malicious URLs in redirect headers cannot be safely redacted in place, so fail closed.
                if (UrlInspectHeaderNames.Contains(h.Key))
                {
                    var hdrHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var beforeUrlFindings = findings.Count;
                    InspectUrlsInText(normalized, hdrHosts, findings, $"Response Header ({h.Key}) ");
                    if (findings.Count > beforeUrlFindings)
                    {
                        residual = true;
                    }
                }

                // K137: Also inspect response headers (including Content-*) with Enterprise PII/Custom DLP rules.
                if (_enableInboundPiiDlp || _customDlpRules.Count > 0)
                {
                    var entHdr = EnterpriseDlpEngine.Inspect(currentVal, _enableInboundPiiDlp, _customDlpRules, _redactSecrets);
                    if (entHdr.Findings.Count > 0)
                    {
                        foreach (var ef in entHdr.Findings)
                        {
                            findings.Add($"Response Header {ef} ({h.Key})");
                        }

                        if (_redactSecrets && entHdr.RedactedCount > 0)
                        {
                            Interlocked.Add(ref _secretsRedacted, entHdr.RedactedCount);
                            currentVal = entHdr.ProcessedText.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                            overrides[h.Key] = currentVal;
                        }
                    }
                }

                // Post-redaction fail-closed check: a DLP/PII finding that survives redaction in
                // this response header (regex mismatch, budget failure) must block in block mode
                // instead of being returned raw just because redactSecrets is enabled.
                var finalVal = overrides.TryGetValue(h.Key, out var overridden) ? overridden : currentVal;
                var finalNorm = BuildNormalizedDlpView(finalVal, out var finalBudgetExceeded);
                var residualHits = LocalDataProtectionGuard.ScanText(finalNorm, $"response-header:{h.Key}");
                if (residualHits.Count > 0 || hdrBudgetExceeded || finalBudgetExceeded)
                {
                    residual = true;
                }

                if ((_enableInboundPiiDlp || _customDlpRules.Count > 0) &&
                    EnterpriseDlpEngine.Inspect(finalVal, _enableInboundPiiDlp, _customDlpRules, redact: false).Findings.Count > 0)
                {
                    residual = true;
                }
            }
        }

        // K134: Inspect BOTH upstreamResp.Headers AND upstreamResp.Content.Headers (Content-Disposition, Content-Location, etc.).
        InspectHeaderCollection(upstreamResp.Headers);
        if (upstreamResp.Content is not null)
        {
            InspectHeaderCollection(upstreamResp.Content.Headers);
        }

        redactedOverrides = overrides;
        hasUnredactedSecret = residual;
        return findings;
    }

    /// <summary>
    /// K138: Parses outbound request Content-Encoding as an RFC 9110 comma-separated list,
    /// decodes layers in reverse order with a strict 4 MiB cap per layer, and fails closed on
    /// unsupported tokens or undecoded gzip binary data instead of corrupting into UTF-8.
    /// </summary>
    private static async Task<BoundedInboundReadResult> TryReadBoundedOutboundRequestAsync(
        Stream inputStream,
        string contentEncodingHeader,
        Encoding fallbackEncoding,
        int maxBytes,
        CancellationToken ct)
    {
        const int maxEncodingLayers = 4;
        var (rawOk, currentBytes) = await TryReadBoundedBytesAsync(inputStream, maxBytes, ct).ConfigureAwait(false);
        if (!rawOk)
        {
            return new BoundedInboundReadResult(
                false,
                string.Empty,
                "locktier_gateway_payload_too_large",
                $"Request body exceeds LockTier Gateway inspection cap ({maxBytes / (1024 * 1024)} MiB).");
        }

        var encodings = new List<string>();
        if (!string.IsNullOrWhiteSpace(contentEncodingHeader))
        {
            foreach (var part in contentEncodingHeader.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                var token = part.Trim().ToLowerInvariant();
                if (!string.IsNullOrEmpty(token))
                {
                    encodings.Add(token);
                }
            }
        }

        if (encodings.Count > maxEncodingLayers)
        {
            return new BoundedInboundReadResult(
                false,
                string.Empty,
                "locktier_gateway_encoding_error",
                $"Request exceeds maximum supported Content-Encoding layers ({maxEncodingLayers}).");
        }

        for (var i = encodings.Count - 1; i >= 0; i--)
        {
            var token = encodings[i];
            if (token == "identity")
            {
                continue;
            }

            if (token is not ("gzip" or "x-gzip" or "deflate" or "br"))
            {
                return new BoundedInboundReadResult(
                    false,
                    string.Empty,
                    "locktier_gateway_encoding_error",
                    $"Unsupported request Content-Encoding token '{token}'.");
            }

            try
            {
                if (token == "deflate")
                {
                    // Support both RFC 1950 zlib and RFC 1951 raw deflate.
                    try
                    {
                        using var zMs = new MemoryStream(currentBytes, writable: false);
                        using var zStream = new ZLibStream(zMs, CompressionMode.Decompress, leaveOpen: false);
                        var (zOk, zBytes) = await TryReadBoundedBytesAsync(zStream, maxBytes, ct).ConfigureAwait(false);
                        if (!zOk)
                        {
                            return new BoundedInboundReadResult(
                                false,
                                string.Empty,
                                "locktier_gateway_payload_too_large",
                                $"Decompressed request body exceeds LockTier Gateway inspection cap ({maxBytes / (1024 * 1024)} MiB).");
                        }
                        currentBytes = zBytes;
                        continue;
                    }
                    catch (InvalidDataException)
                    {
                        // Fall back to raw deflate below
                    }
                }

                using var inputMs = new MemoryStream(currentBytes, writable: false);
                using Stream decompressor = token switch
                {
                    "gzip" or "x-gzip" => new GZipStream(inputMs, CompressionMode.Decompress, leaveOpen: false),
                    "deflate" => new DeflateStream(inputMs, CompressionMode.Decompress, leaveOpen: false),
                    "br" => new BrotliStream(inputMs, CompressionMode.Decompress, leaveOpen: false),
                    _ => throw new NotSupportedException(token),
                };

                var (layerOk, decodedBytes) = await TryReadBoundedBytesAsync(decompressor, maxBytes, ct).ConfigureAwait(false);
                if (!layerOk)
                {
                    return new BoundedInboundReadResult(
                        false,
                        string.Empty,
                        "locktier_gateway_payload_too_large",
                        $"Decompressed request body exceeds LockTier Gateway inspection cap ({maxBytes / (1024 * 1024)} MiB).");
                }

                currentBytes = decodedBytes;
            }
            catch (InvalidDataException)
            {
                return new BoundedInboundReadResult(
                    false,
                    string.Empty,
                    "locktier_gateway_encoding_error",
                    $"Corrupt or mismatched request '{token}' Content-Encoding payload.");
            }
        }

        if (currentBytes.Length >= 2 && currentBytes[0] == 0x1F && currentBytes[1] == 0x8B)
        {
            return new BoundedInboundReadResult(
                false,
                string.Empty,
                "locktier_gateway_encoding_error",
                "Request contains undecoded gzip binary data that does not match its Content-Encoding header.");
        }

        var text = currentBytes.Length > 0 && fallbackEncoding != Encoding.UTF8 &&
                   !(currentBytes.Length >= 2 && ((currentBytes[0] == 0xFF && currentBytes[1] == 0xFE) || (currentBytes[0] == 0xFE && currentBytes[1] == 0xFF)))
            ? fallbackEncoding.GetString(currentBytes)
            : DecodeTextBytesSafely(currentBytes);

        return new BoundedInboundReadResult(true, text, string.Empty, string.Empty);
    }

    private static async Task<(bool WithinLimit, string Text)> TryReadBoundedCompressedTextAsync(
        Stream inputStream,
        string contentEncoding,
        Encoding textEncoding,
        int maxBytes,
        CancellationToken ct)
    {
        // Read bounded raw compressed bytes first so we can safely support both zlib-wrapped and raw deflate.
        using var compressed = new MemoryStream();
        var buffer = new byte[16384];
        var rawTotal = 0;
        while (true)
        {
            var read = await inputStream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read <= 0) break;
            rawTotal += read;
            if (rawTotal > maxBytes)
            {
                return (false, string.Empty);
            }
            compressed.Write(buffer, 0, read);
        }

        var rawBytes = compressed.ToArray();
        if (contentEncoding == "gzip")
        {
            using var ms = new MemoryStream(rawBytes);
            await using var gz = new GZipStream(ms, CompressionMode.Decompress);
            return await TryReadBoundedTextAsync(gz, textEncoding, maxBytes, ct).ConfigureAwait(false);
        }

        if (contentEncoding == "br")
        {
            using var ms = new MemoryStream(rawBytes);
            await using var br = new BrotliStream(ms, CompressionMode.Decompress);
            return await TryReadBoundedTextAsync(br, textEncoding, maxBytes, ct).ConfigureAwait(false);
        }

        // "deflate": try RFC 1950 zlib stream first, then fall back to RFC 1951 raw deflate.
        try
        {
            using var ms = new MemoryStream(rawBytes);
            await using var zlib = new ZLibStream(ms, CompressionMode.Decompress);
            return await TryReadBoundedTextAsync(zlib, textEncoding, maxBytes, ct).ConfigureAwait(false);
        }
        catch (InvalidDataException)
        {
            using var ms = new MemoryStream(rawBytes);
            await using var rawDeflate = new DeflateStream(ms, CompressionMode.Decompress);
            return await TryReadBoundedTextAsync(rawDeflate, textEncoding, maxBytes, ct).ConfigureAwait(false);
        }
    }

    private static void CopyResponseHeaders(
        HttpResponseMessage upstreamResp,
        HttpListenerResponse resp,
        Dictionary<string, string>? redactedOverrides = null)
    {
        foreach (var h in upstreamResp.Headers)
        {
            if (HopByHopHeaders.Contains(h.Key)) continue;
            var val = redactedOverrides is not null && redactedOverrides.TryGetValue(h.Key, out var clean)
                ? clean
                : string.Join(", ", h.Value);
            try { resp.Headers[h.Key] = val; } catch { }
        }

        foreach (var h in upstreamResp.Content.Headers)
        {
            if (HopByHopHeaders.Contains(h.Key)) continue;
            var val = redactedOverrides is not null && redactedOverrides.TryGetValue(h.Key, out var clean)
                ? clean
                : string.Join(", ", h.Value);
            if (string.Equals(h.Key, "Content-Type", StringComparison.OrdinalIgnoreCase))
            {
                resp.ContentType = val;
                continue;
            }
            try { resp.Headers[h.Key] = val; } catch { }
        }
    }

    private static async Task WriteJsonResponseAsync(
        HttpListenerResponse resp,
        int statusCode,
        string json,
        string action,
        int findingsCount,
        CancellationToken ct,
        bool suppressBody = false)
    {
        resp.StatusCode = statusCode;
        resp.ContentType = "application/json; charset=utf-8";
        resp.Headers["X-LockTier-Gateway"] = "2.0.0";
        resp.Headers["X-LockTier-Action"] = action;
        resp.Headers["X-LockTier-Findings"] = findingsCount.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (suppressBody)
        {
            resp.ContentLength64 = 0;
            resp.Close();
            return;
        }

        var bytes = Encoding.UTF8.GetBytes(json);
        resp.ContentLength64 = bytes.Length;
        await resp.OutputStream.WriteAsync(bytes, ct).ConfigureAwait(false);
        resp.Close();
    }

    private List<string> InspectDlpHeaderNames(IEnumerable<string?>? headerNames, string surface)
    {
        var findings = new List<string>();
        if (headerNames is null)
        {
            return findings;
        }

        foreach (var headerName in headerNames)
        {
            if (string.IsNullOrWhiteSpace(headerName))
            {
                continue;
            }

            var normalized = BuildNormalizedDlpView(headerName, out var budgetExceeded);
            if (budgetExceeded)
            {
                findings.Add($"{surface} DLP ({headerName}): Normalization budget exceeded (fail-closed)");
            }

            var hits = LocalDataProtectionGuard.ScanText(normalized, $"{surface}:{headerName}");
            foreach (var hit in hits)
            {
                findings.Add($"{surface} DLP ({headerName}): {hit.SecretType} ({hit.MaskedPreview})");
            }

            var headerPiiActive = surface.Contains("Response", StringComparison.OrdinalIgnoreCase)
                ? _enableInboundPiiDlp
                : _enableOutboundPiiDlp;
            if (headerPiiActive || _customDlpRules.Count > 0)
            {
                var enterprise = EnterpriseDlpEngine.Inspect(headerName, headerPiiActive, _customDlpRules, redact: false);
                foreach (var finding in enterprise.Findings)
                {
                    findings.Add($"{surface} {finding} ({headerName})");
                }
            }
        }

        return findings;
    }

    /// <summary>K54: Strip query string before logging so API keys or tokens in URLs never leak to logs.</summary>
    public static string SanitizePathForLog(string? rawPath)
    {
        if (string.IsNullOrEmpty(rawPath))
        {
            return "/";
        }

        var queryIdx = rawPath.IndexOf('?');
        return queryIdx >= 0 ? rawPath[..queryIdx] : rawPath;
    }

    /// <summary>K53 + K151: Strictly verify Host header targets localhost/loopback to prevent DNS rebinding (fail-closed on empty).</summary>
    public static bool IsLoopbackHostHeader(string? userHostName)
    {
        if (string.IsNullOrWhiteSpace(userHostName))
        {
            return false;
        }

        var host = userHostName.Trim();
        if (host.StartsWith('['))
        {
            var end = host.IndexOf(']');
            host = end > 1 ? host[1..end] : host;
        }
        else
        {
            var colon = host.LastIndexOf(':');
            if (colon > 0)
            {
                host = host[..colon];
            }
        }

        return string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(host, "127.0.0.1", StringComparison.Ordinal) ||
               string.Equals(host, "::1", StringComparison.Ordinal);
    }

    /// <summary>K53: Reject cross-origin browser requests from non-loopback sites.</summary>
    public static bool IsLoopbackOrigin(string origin)
    {
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri))
        {
            return false;
        }

        return uri.IsLoopback;
    }

    internal static bool IsVsCodeWebviewOrigin(string origin) =>
        origin.Trim().StartsWith("vscode-webview://", StringComparison.OrdinalIgnoreCase);

    internal static bool IsAllowedDesktopOrigin(string origin)
    {
        var trimmed = origin.Trim();
        return trimmed.StartsWith("vscode-webview://", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("vscode-file://", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("app://", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(trimmed, "tauri://localhost", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("tauri://localhost:", StringComparison.OrdinalIgnoreCase);
    }

    private static readonly HashSet<string> StreamingSemanticContentSegments = new(StringComparer.OrdinalIgnoreCase)
    {
        "delta", "content", "text", "reasoning", "reasoning_content",
        "thinking", "arguments", "partial_json", "output_text", "parts",
    };

    private static readonly HashSet<string> ExcludedStreamingMetadataSegments = new(StringComparer.OrdinalIgnoreCase)
    {
        "tools", "logprobs", "instructions", "usage", "system_fingerprint",
    };

    private static readonly HashSet<string> ExcludedStreamingMetadataLeafNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "id", "model", "object", "created", "created_at", "type", "status", "role",
        "finish_reason", "stop_reason", "service_tier", "system_fingerprint",
    };

    internal static bool IsExcludedStreamingMetadataField(string fieldPath)
    {
        if (string.IsNullOrWhiteSpace(fieldPath))
        {
            return true;
        }

        string lastSegment = string.Empty;
        foreach (var rawSegment in fieldPath.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bracketIdx = rawSegment.IndexOf('[');
            var segment = bracketIdx >= 0 ? rawSegment[..bracketIdx] : rawSegment;
            if (ExcludedStreamingMetadataSegments.Contains(segment))
            {
                return true;
            }

            lastSegment = segment;
        }

        return ExcludedStreamingMetadataLeafNames.Contains(lastSegment);
    }

    internal static bool IsStreamingSemanticContentField(string fieldPath)
    {
        if (IsExcludedStreamingMetadataField(fieldPath))
        {
            return false;
        }

        foreach (var rawSegment in fieldPath.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bracketIdx = rawSegment.IndexOf('[');
            var segment = bracketIdx >= 0 ? rawSegment[..bracketIdx] : rawSegment;
            if (StreamingSemanticContentSegments.Contains(segment))
            {
                return true;
            }
        }

        return false;
    }

    private sealed record BoundedInboundReadResult(
        bool Success,
        string Text,
        string ErrorCode,
        string ErrorMessage,
        byte[]? Bytes = null);

    /// <summary>
    /// K128 &amp; K129: Reads and explicitly decodes inbound HTTP response bodies layer-by-layer
    /// (gzip, deflate, br, identity) in reverse RFC 9110 order with a strict 4 MiB cap on every
    /// decompressed layer so gzip bombs cannot exhaust RAM or trigger regex timeouts, and layered
    /// or corrupt Content-Encoding headers fail closed instead of corrupting binary bytes into UTF-8.
    /// </summary>
    private static async Task<BoundedInboundReadResult> TryReadBoundedInboundResponseAsync(
        HttpResponseMessage upstreamResp,
        CancellationToken ct)
    {
        const int maxEncodingLayers = 4;

        await using var rawStream = await upstreamResp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var (rawOk, currentBytes) = await TryReadBoundedBytesAsync(rawStream, MaxInspectedBodyBytes, ct).ConfigureAwait(false);
        if (!rawOk)
        {
            return new BoundedInboundReadResult(
                false,
                string.Empty,
                "locktier_gateway_response_too_large",
                $"Upstream response exceeds LockTier Gateway inspection cap ({MaxInspectedBodyBytes / (1024 * 1024)} MiB).");
        }

        // Parse all Content-Encoding tokens across all header values in order, then decode in reverse.
        var encodings = new List<string>();
        foreach (var enc in upstreamResp.Content.Headers.ContentEncoding)
        {
            if (string.IsNullOrWhiteSpace(enc)) continue;
            foreach (var part in enc.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                var token = part.Trim().ToLowerInvariant();
                if (!string.IsNullOrEmpty(token))
                {
                    encodings.Add(token);
                }
            }
        }

        if (encodings.Count > maxEncodingLayers)
        {
            return new BoundedInboundReadResult(
                false,
                string.Empty,
                "locktier_gateway_encoding_error",
                $"Upstream response exceeds maximum supported Content-Encoding layers ({maxEncodingLayers}).");
        }

        for (var i = encodings.Count - 1; i >= 0; i--)
        {
            var token = encodings[i];
            if (token == "identity")
            {
                continue;
            }

            if (token is not ("gzip" or "x-gzip" or "deflate" or "br"))
            {
                return new BoundedInboundReadResult(
                    false,
                    string.Empty,
                    "locktier_gateway_encoding_error",
                    $"Unsupported upstream Content-Encoding token '{token}'.");
            }

            try
            {
                if (token == "deflate")
                {
                    // Support both RFC 1950 zlib-wrapped deflate (HTTP standard) and RFC 1951 raw deflate.
                    try
                    {
                        using var zMs = new MemoryStream(currentBytes, writable: false);
                        using var zStream = new ZLibStream(zMs, CompressionMode.Decompress, leaveOpen: false);
                        var (zOk, zBytes) = await TryReadBoundedBytesAsync(zStream, MaxInspectedBodyBytes, ct).ConfigureAwait(false);
                        if (!zOk)
                        {
                            return new BoundedInboundReadResult(
                                false,
                                string.Empty,
                                "locktier_gateway_response_too_large",
                                $"Decompressed upstream response exceeds LockTier Gateway inspection cap ({MaxInspectedBodyBytes / (1024 * 1024)} MiB).");
                        }

                        currentBytes = zBytes;
                        continue;
                    }
                    catch (InvalidDataException)
                    {
                        // Fall back to RFC 1951 raw deflate below
                    }
                }

                using var inputMs = new MemoryStream(currentBytes, writable: false);
                using Stream decompressor = token switch
                {
                    "gzip" or "x-gzip" => new GZipStream(inputMs, CompressionMode.Decompress, leaveOpen: false),
                    "deflate" => new DeflateStream(inputMs, CompressionMode.Decompress, leaveOpen: false),
                    "br" => new BrotliStream(inputMs, CompressionMode.Decompress, leaveOpen: false),
                    _ => throw new NotSupportedException(token),
                };

                var (layerOk, decodedBytes) = await TryReadBoundedBytesAsync(decompressor, MaxInspectedBodyBytes, ct).ConfigureAwait(false);
                if (!layerOk)
                {
                    return new BoundedInboundReadResult(
                        false,
                        string.Empty,
                        "locktier_gateway_response_too_large",
                        $"Decompressed upstream response exceeds LockTier Gateway inspection cap ({MaxInspectedBodyBytes / (1024 * 1024)} MiB).");
                }

                currentBytes = decodedBytes;
            }
            catch (InvalidDataException)
            {
                return new BoundedInboundReadResult(
                    false,
                    string.Empty,
                    "locktier_gateway_encoding_error",
                    $"Corrupt or mismatched upstream '{token}' Content-Encoding payload.");
            }
        }

        // K129: If raw gzip magic bytes (1F 8B) remain after decoding all declared layers (e.g.
        // Content-Encoding: identity or missing layer), fail closed instead of corrupting binary into U+FFFD.
        if (currentBytes.Length >= 2 && currentBytes[0] == 0x1F && currentBytes[1] == 0x8B)
        {
            return new BoundedInboundReadResult(
                false,
                string.Empty,
                "locktier_gateway_encoding_error",
                "Upstream response contains undecoded gzip binary data that does not match its Content-Encoding header.");
        }

        var text = DecodeTextBytesSafely(currentBytes);
        return new BoundedInboundReadResult(true, text, string.Empty, string.Empty, currentBytes);
    }

    private static bool IsCompleteSseDataFrame(List<string> payloads)
    {
        if (payloads.Count == 0)
        {
            return false;
        }

        var combined = payloads.Count == 1 ? payloads[0] : string.Join("\n", payloads);
        var trimmed = combined.AsSpan().Trim();
        if (trimmed.IsEmpty)
        {
            return false;
        }

        if (trimmed.Equals("[DONE]", StringComparison.Ordinal))
        {
            return true;
        }

        if ((trimmed[0] != '{' || trimmed[^1] != '}') &&
            (trimmed[0] != '[' || trimmed[^1] != ']'))
        {
            return false;
        }

        try
        {
            using var _ = JsonDocument.Parse(combined);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static async Task<(bool Ok, byte[] Bytes)> TryReadBoundedBytesAsync(
        Stream stream,
        int maxBytes,
        CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[16 * 1024];
        var total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read <= 0)
            {
                break;
            }

            total += read;
            if (total > maxBytes)
            {
                return (false, Array.Empty<byte>());
            }

            ms.Write(buffer, 0, read);
        }

        return (true, ms.ToArray());
    }

    private static string DecodeTextBytesSafely(byte[] bytes)
    {
        if (bytes.Length == 0)
        {
            return string.Empty;
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
        {
            return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        }

        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        }

        // Detect BOM-less UTF-16LE/BE (common evasion tested in Part 24)
        if (bytes.Length >= 4 && bytes.Length % 2 == 0)
        {
            var sampleLen = Math.Min(bytes.Length, 128);
            var evenNulls = 0;
            var oddNulls = 0;
            for (var i = 0; i < sampleLen; i += 2)
            {
                if (bytes[i] == 0) evenNulls++;
                if (bytes[i + 1] == 0) oddNulls++;
            }

            var pairs = sampleLen / 2;
            if (oddNulls >= pairs * 0.6 && evenNulls == 0)
            {
                return Encoding.Unicode.GetString(bytes);
            }

            if (evenNulls >= pairs * 0.6 && oddNulls == 0)
            {
                return Encoding.BigEndianUnicode.GetString(bytes);
            }
        }

        return Encoding.UTF8.GetString(bytes);
    }

    /// <summary>
    /// K127 &amp; K130: Parses OpenAI/Anthropic SSE <c>data: {...}</c> events, extracts semantic delta
    /// text (content, reasoning_content, tool_calls[].function.arguments, Anthropic delta.text/partial_json),
    /// and when <paramref name="redact"/> is true applies full Secret + Enterprise PII + Custom DLP
    /// redaction directly onto the JSON string fields with valid JSON escaping.
    /// </summary>
    private static string StripSseDataPrefix(string line) =>
        line.StartsWith("data:", StringComparison.OrdinalIgnoreCase)
            ? line[5..].TrimStart()
            : line;

    private List<(string Field, string Value)> ExtractAndOptionallyRedactSseDelta(
        string sseLine,
        bool redact,
        string rawPath,
        out string? rewrittenLine,
        out bool hadFindings,
        out int secretsRedacted)
    {
        rewrittenLine = null;
        hadFindings = false;
        secretsRedacted = 0;
        var parts = new List<(string Field, string Value)>();

        if (!sseLine.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
        {
            return parts;
        }

        var payload = sseLine[5..].Trim();
        if (string.IsNullOrEmpty(payload) ||
            string.Equals(payload, "[DONE]", StringComparison.OrdinalIgnoreCase) ||
            !payload.StartsWith('{'))
        {
            return parts;
        }

        JsonNode? root;
        try
        {
            root = JsonNode.Parse(payload);
        }
        catch
        {
            return parts;
        }

        if (root is not JsonObject obj)
        {
            return parts;
        }

        var modified = false;
        var localFindings = false;
        var localRedacted = 0;

        string ProcessValue(string val, string fieldPath)
        {
            if (!redact || string.IsNullOrEmpty(val))
            {
                return val;
            }

            var check = InspectInboundResponse(val, $"sse-delta:{rawPath}:{fieldPath}");
            if (check.Findings.Count > 0 || check.SecretsRedacted > 0 || !string.Equals(check.ProcessedBody, val, StringComparison.Ordinal))
            {
                localFindings = true;
                localRedacted += Math.Max(check.SecretsRedacted, check.Findings.Count);
                modified = true;
                return check.ProcessedBody;
            }

            return val;
        }

        // Every string leaf is extracted by its JSON field path so secrets split across SSE deltas in
        // any vendor field (OpenAI content/reasoning/tool arguments, Anthropic thinking, Gemini parts,
        // Cohere, Ollama, Bedrock, or future/custom fields) are reconstructed per field without one
        // field's filler evicting another field's partial secret.
        void Walk(JsonNode? node, string path)
        {
            if (node is JsonObject childObj)
            {
                foreach (var property in childObj.ToList())
                {
                    var childPath = string.IsNullOrEmpty(path) ? property.Key : path + "." + property.Key;
                    if (property.Value is JsonValue leaf && leaf.TryGetValue<string>(out var val))
                    {
                        if (string.IsNullOrEmpty(val))
                        {
                            continue;
                        }

                        var processed = ProcessValue(val, childPath);
                        if (!ReferenceEquals(processed, val) && !string.Equals(processed, val, StringComparison.Ordinal))
                        {
                            childObj[property.Key] = processed;
                        }

                        parts.Add((childPath, processed));
                    }
                    else
                    {
                        Walk(property.Value, childPath);
                    }
                }
            }
            else if (node is JsonArray childArray)
            {
                for (var index = 0; index < childArray.Count; index++)
                {
                    var childPath = path + "[" + index.ToString(System.Globalization.CultureInfo.InvariantCulture) + "]";
                    if (childArray[index] is JsonValue leaf && leaf.TryGetValue<string>(out var val))
                    {
                        if (string.IsNullOrEmpty(val))
                        {
                            continue;
                        }

                        var processed = ProcessValue(val, childPath);
                        if (!string.Equals(processed, val, StringComparison.Ordinal))
                        {
                            childArray[index] = processed;
                        }

                        parts.Add((childPath, processed));
                    }
                    else
                    {
                        Walk(childArray[index], childPath);
                    }
                }
            }
        }

        Walk(obj, string.Empty);
        hadFindings = localFindings;
        secretsRedacted = localRedacted;
        if (modified)
        {
            rewrittenLine = "data: " + obj.ToJsonString();
        }

        return parts;
    }

    internal static bool IsToolOrMcpJsonPath(string? fieldPath, bool includeToolResults = false)
    {
        if (string.IsNullOrWhiteSpace(fieldPath))
        {
            return false;
        }

        if (includeToolResults &&
            (fieldPath.Contains("tool_result", StringComparison.OrdinalIgnoreCase) ||
             fieldPath.Contains("function_call_output", StringComparison.OrdinalIgnoreCase) ||
             fieldPath.Contains("functionResponse", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return fieldPath.Contains("tool_calls", StringComparison.OrdinalIgnoreCase) ||
               fieldPath.Contains("function_call", StringComparison.OrdinalIgnoreCase) ||
               fieldPath.Contains("functionCall", StringComparison.OrdinalIgnoreCase) ||
               fieldPath.Contains("tool_use", StringComparison.OrdinalIgnoreCase) ||
               fieldPath.Contains("mcp_servers", StringComparison.OrdinalIgnoreCase) ||
               fieldPath.Contains("mcpServers", StringComparison.OrdinalIgnoreCase) ||
               fieldPath.Contains("partial_json", StringComparison.OrdinalIgnoreCase) ||
               fieldPath.Contains(".arguments", StringComparison.OrdinalIgnoreCase) ||
               fieldPath.EndsWith("arguments", StringComparison.OrdinalIgnoreCase) ||
               fieldPath.Contains(".tools", StringComparison.OrdinalIgnoreCase) ||
               fieldPath.StartsWith("tools", StringComparison.OrdinalIgnoreCase);
    }

    internal static string ExtractShieldInspectableContent(string rawBody, string pathLabel, bool includeToolResults = false)
    {
        if (string.IsNullOrWhiteSpace(rawBody))
        {
            return string.Empty;
        }

        // Streaming SSE per-field inspection: only inspect tool_calls / tool_use / arguments / partial_json fields
        // with mcp_config shields; plain assistant delta.content / delta.text / reasoning prose is exempt
        // (DLP & URL phishing shields still run on the full payload).
        if (pathLabel.StartsWith("sse-semantic:", StringComparison.OrdinalIgnoreCase) ||
            pathLabel.StartsWith("sse-delta:", StringComparison.OrdinalIgnoreCase))
        {
            var lastColon = pathLabel.LastIndexOf(':');
            var fieldPath = lastColon >= 0 && lastColon + 1 < pathLabel.Length
                ? pathLabel[(lastColon + 1)..]
                : string.Empty;
            return IsToolOrMcpJsonPath(fieldPath, includeToolResults) ? rawBody : string.Empty;
        }

        // Streaming SSE sliding-window / raw-line checks: extract only structured tool/mcp JSON segments
        // from any complete JSON objects present (split tool-call arguments are already reconstructed
        // and inspected by sse-semantic:<path>:<deltaField>).
        if (pathLabel.StartsWith("sse:", StringComparison.OrdinalIgnoreCase) ||
            pathLabel.StartsWith("sse-line:", StringComparison.OrdinalIgnoreCase) ||
            pathLabel.StartsWith("sse-recheck:", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractToolSegmentsFromJsonStream(rawBody, includeToolResults);
        }

        var trimmed = rawBody.TrimStart();
        if (trimmed.Length == 0 || trimmed[0] != '{')
        {
            return rawBody;
        }

        try
        {
            using var doc = JsonDocument.Parse(rawBody);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return rawBody;
            }

            if (!IsConversationalAiEnvelope(root))
            {
                return rawBody;
            }

            var segments = new List<string>();
            CollectShieldSegmentsFromEnvelope(root, segments, includeToolResults);
            return segments.Count == 0 ? string.Empty : string.Join("\n", segments);
        }
        catch (JsonException)
        {
            return rawBody;
        }
    }

    private static bool IsConversationalAiEnvelope(JsonElement root)
    {
        if (root.TryGetProperty("jsonrpc", out _) ||
            root.TryGetProperty("mcpServers", out _))
        {
            return false;
        }

        return root.TryGetProperty("messages", out _) ||
               root.TryGetProperty("choices", out _) ||
               root.TryGetProperty("prompt", out _) ||
               root.TryGetProperty("input", out _) ||
               root.TryGetProperty("output", out _) ||
               root.TryGetProperty("candidates", out _) ||
               root.TryGetProperty("delta", out _) ||
               root.TryGetProperty("content_block", out _) ||
               (root.TryGetProperty("role", out var roleEl) &&
                roleEl.ValueKind == JsonValueKind.String &&
                root.TryGetProperty("content", out _));
    }

    private static void CollectShieldSegmentsFromEnvelope(JsonElement element, List<string> segments, bool includeToolResults = false)
    {
        if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectShieldSegmentsFromEnvelope(item, segments, includeToolResults);
            }

            return;
        }

        if (element.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        // Tool-role messages (read-file outputs) are indirect-injection surfaces for semantic prompt guard
        // (includeToolResults == true), NOT infra RuntimeShields (includeToolResults == false).
        if (element.TryGetProperty("role", out var roleEl) && roleEl.ValueKind == JsonValueKind.String)
        {
            var role = roleEl.GetString();
            if (string.Equals(role, "tool", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(role, "function", StringComparison.OrdinalIgnoreCase))
            {
                if (includeToolResults)
                {
                    segments.Add(element.GetRawText());
                }

                return;
            }
        }

        if (element.TryGetProperty("type", out var typeEl) && typeEl.ValueKind == JsonValueKind.String)
        {
            var blockType = typeEl.GetString();
            if (string.Equals(blockType, "tool_use", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(blockType, "function_call", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(blockType, "mcp_call", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(blockType, "mcp_list_tools", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(blockType, "input_json_delta", StringComparison.OrdinalIgnoreCase))
            {
                segments.Add(element.GetRawText());
                return;
            }

            if (string.Equals(blockType, "tool_result", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(blockType, "function_call_output", StringComparison.OrdinalIgnoreCase))
            {
                if (includeToolResults)
                {
                    segments.Add(element.GetRawText());
                }

                return;
            }
        }

        foreach (var prop in element.EnumerateObject())
        {
            if (prop.Name.Equals("tools", StringComparison.OrdinalIgnoreCase) ||
                prop.Name.Equals("functions", StringComparison.OrdinalIgnoreCase) ||
                prop.Name.Equals("mcp_servers", StringComparison.OrdinalIgnoreCase) ||
                prop.Name.Equals("mcpServers", StringComparison.OrdinalIgnoreCase) ||
                prop.Name.Equals("tool_calls", StringComparison.OrdinalIgnoreCase) ||
                prop.Name.Equals("function_call", StringComparison.OrdinalIgnoreCase) ||
                prop.Name.Equals("functionCall", StringComparison.OrdinalIgnoreCase) ||
                prop.Name.Equals("partial_json", StringComparison.OrdinalIgnoreCase))
            {
                segments.Add(prop.Value.GetRawText());
                continue;
            }

            if (prop.Name.Equals("functionResponse", StringComparison.OrdinalIgnoreCase))
            {
                if (includeToolResults)
                {
                    segments.Add(prop.Value.GetRawText());
                }

                continue;
            }

            // Recurse into container properties (messages, choices, message, delta, content_block,
            // input, output, candidates, parts, and array-valued content blocks) while skipping
            // plain conversational text strings.
            if (prop.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
            {
                CollectShieldSegmentsFromEnvelope(prop.Value, segments, includeToolResults);
            }
        }
    }

    private static string ExtractToolSegmentsFromJsonStream(string raw, bool includeToolResults = false)
    {
        var segments = new List<string>();
        var idx = 0;
        while (idx < raw.Length)
        {
            var start = raw.IndexOf('{', idx);
            if (start < 0)
            {
                break;
            }

            var depth = 0;
            var inString = false;
            var escaped = false;
            var end = -1;
            for (var i = start; i < raw.Length; i++)
            {
                var ch = raw[i];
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
                }
                else
                {
                    if (ch == '"')
                    {
                        inString = true;
                    }
                    else if (ch == '{')
                    {
                        depth++;
                    }
                    else if (ch == '}')
                    {
                        depth--;
                        if (depth == 0)
                        {
                            end = i;
                            break;
                        }
                    }
                }
            }

            if (end < 0)
            {
                break;
            }

            var slice = raw.Substring(start, end - start + 1);
            try
            {
                using var doc = JsonDocument.Parse(slice);
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    CollectShieldSegmentsFromEnvelope(doc.RootElement, segments, includeToolResults);
                }
            }
            catch (JsonException)
            {
                // Ignore incomplete/non-JSON brace spans in slidingTail prefix.
            }

            idx = end + 1;
        }

        return segments.Count == 0 ? string.Empty : string.Join("\n", segments);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_ownsHttp)
        {
            _upstreamHttp.Dispose();
        }
    }

    /// <summary>
    /// Bounded character line reader for streaming SSE responses: enforces a hard per-line
    /// character cap before buffering/scanning/forwarding, unlike StreamReader.ReadLineAsync
    /// which buffers an unbounded line in memory.
    /// </summary>
    private sealed class BoundedSseLineReader(StreamReader reader)
    {
        private readonly char[] _buffer = new char[4096];
        private int _pos;
        private int _len;
        private bool _skipLf;

        public async Task<(bool TooLong, string? Line)> ReadLineAsync(int maxChars, CancellationToken ct)
        {
            var sb = new StringBuilder();
            while (true)
            {
                if (_pos >= _len)
                {
                    _len = await reader.ReadAsync(_buffer.AsMemory(0, _buffer.Length), ct).ConfigureAwait(false);
                    _pos = 0;
                    if (_len == 0)
                    {
                        _skipLf = false;
                        return (false, sb.Length == 0 ? null : sb.ToString());
                    }
                }

                while (_pos < _len)
                {
                    var ch = _buffer[_pos++];
                    if (_skipLf)
                    {
                        _skipLf = false;
                        if (ch == '\n')
                        {
                            continue;
                        }
                    }

                    if (ch == '\r')
                    {
                        _skipLf = true;
                        return (false, sb.ToString());
                    }

                    if (ch == '\n')
                    {
                        return (false, sb.ToString());
                    }

                    if (sb.Length >= maxChars)
                    {
                        return (true, null);
                    }

                    sb.Append(ch);
                }
            }
        }
    }
}
