// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace LockTier.Contracts.Dkg;

public sealed record OpenDkgRelayFindingRequest
{
    public string ContextGraphId { get; init; } = "locktier-security-memory";

    public string Indicator { get; init; } = string.Empty;

    public string IndicatorType { get; init; } = "domain";

    public string Category { get; init; } = "ai-analyst-triage";

    public string Severity { get; init; } = "medium";

    public string Summary { get; init; } = string.Empty;

    public string SourceComponent { get; init; } = "LockTier.AiAnalyst";

    public string ObservedUtc { get; init; } = string.Empty;
}

public sealed record OpenDkgRelayNetworkStats
{
    public string ContextGraphId { get; init; } = string.Empty;

    public int GraphAssets { get; init; }

    public long DownloadedTriples { get; init; }

    public int VerifiedRules { get; init; }

    public int CommunityThreats { get; init; }

    public int FindingsLogged { get; init; }

    public string SyncedAtUtc { get; init; } = string.Empty;
}

public sealed record OpenDkgRelayHealthResult
{
    public bool Ok { get; init; }

    public string Service { get; init; } = string.Empty;

    public string Version { get; init; } = string.Empty;

    public int FindingsCount { get; init; }

    public int QueuedCount { get; init; }

    public OpenDkgRelayNetworkStats? NetworkStats { get; init; }
}

public sealed record OpenDkgRelayFindingItem
{
    public string Id { get; init; } = string.Empty;

    [JsonPropertyName("context_graph_id")]
    public string ContextGraphId { get; init; } = string.Empty;

    public string Indicator { get; init; } = string.Empty;

    [JsonPropertyName("indicator_type")]
    public string IndicatorType { get; init; } = string.Empty;

    public string Category { get; init; } = string.Empty;

    public string Severity { get; init; } = string.Empty;

    public string Summary { get; init; } = string.Empty;

    [JsonPropertyName("source_component")]
    public string SourceComponent { get; init; } = string.Empty;

    [JsonPropertyName("observed_utc")]
    public string ObservedUtc { get; init; } = string.Empty;

    [JsonPropertyName("received_utc")]
    public string ReceivedUtc { get; init; } = string.Empty;

    [JsonPropertyName("dkg_status")]
    public string DkgStatus { get; init; } = string.Empty;
}

public sealed record OpenDkgRelayFindingsResult
{
    public bool Ok { get; init; }

    public int Count { get; init; }

    public IReadOnlyList<OpenDkgRelayFindingItem> Items { get; init; } = [];
}

public sealed record OpenDkgRelaySubmitResult
{
    public bool Ok { get; init; }

    public string Id { get; init; } = string.Empty;

    public string Status { get; init; } = string.Empty;

    public string? Ual { get; init; }

    public bool Deduplicated { get; init; }

    public string? Error { get; init; }
}

/// <summary>
/// Lightweight HTTPS client for the OpenDKG Community Relay (<c>https://relay.opendkg.org</c>).
/// Allows users to opt-in share sanitized findings without running a heavy local DKG node.
/// Strictly opt-in (only called on explicit user action), HTTPS-only, and never follows redirects.
/// </summary>
public sealed class OpenDkgRelayClient : IDisposable
{
    public const string DefaultRelayUrl = "https://relay.opendkg.org";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        PropertyNameCaseInsensitive = true,
    };

    private const int MaxResponseBytes = 2 * 1024 * 1024;

    private static async Task<string?> TryReadBoundedStringAsync(HttpContent content, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength is > MaxResponseBytes)
        {
            return null;
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        var buffer = new byte[16 * 1024];
        using var ms = new MemoryStream();
        while (true)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read <= 0)
            {
                break;
            }

            if (ms.Length + read > MaxResponseBytes)
            {
                return null;
            }

            ms.Write(buffer, 0, read);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private readonly Uri _baseUri;
    private readonly HttpClient _http;
    private readonly bool _ownsHttpClient;

    public OpenDkgRelayClient(Uri? baseUri = null, HttpClient? httpClient = null)
    {
        var resolved = baseUri ?? new Uri(DefaultRelayUrl, UriKind.Absolute);
        var isHttp = string.Equals(resolved.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);
        var isHttps = string.Equals(resolved.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        if (!isHttps && !(isHttp && resolved.IsLoopback))
        {
            throw new ArgumentException("OpenDKG Relay URL must use HTTPS (or HTTP loopback for tests).", nameof(baseUri));
        }

        _baseUri = resolved;
        _ownsHttpClient = false;
        _http = httpClient ?? SharedSafeClient;
    }

    private static readonly HttpClient SharedSafeClient = CreateSafeClient();

    private static HttpClient CreateSafeClient()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(5),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(90),
        };
        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(15),
        };
    }

    private static bool IsOfflineEnvActive() => StrictOfflineGate.IsActive();

    public async Task<OpenDkgRelayHealthResult> GetHealthAsync(CancellationToken cancellationToken = default)
    {
        if (IsOfflineEnvActive())
        {
            return new OpenDkgRelayHealthResult { Ok = false };
        }

        var version = typeof(OpenDkgRelayClient).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
        using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_baseUri, "/v1/health"));
        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        message.Headers.UserAgent.ParseAdd($"LockTier/{version}");

        using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            return new OpenDkgRelayHealthResult { Ok = false };
        }

        var body = await TryReadBoundedStringAsync(response.Content, cancellationToken).ConfigureAwait(false);
        if (body is null)
        {
            return new OpenDkgRelayHealthResult { Ok = false };
        }

        return JsonSerializer.Deserialize<OpenDkgRelayHealthResult>(body, JsonOptions)
               ?? new OpenDkgRelayHealthResult { Ok = false };
    }

    public async Task<OpenDkgRelayFindingsResult> GetFindingsAsync(
        int limit = 100,
        CancellationToken cancellationToken = default)
    {
        if (IsOfflineEnvActive())
        {
            return new OpenDkgRelayFindingsResult { Ok = false };
        }

        var bounded = Math.Clamp(limit, 1, 500);
        var version = typeof(OpenDkgRelayClient).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
        using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_baseUri, $"/v1/findings?limit={bounded}"));
        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        message.Headers.UserAgent.ParseAdd($"LockTier/{version}");

        using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            return new OpenDkgRelayFindingsResult { Ok = false };
        }

        var body = await TryReadBoundedStringAsync(response.Content, cancellationToken).ConfigureAwait(false);
        if (body is null)
        {
            return new OpenDkgRelayFindingsResult { Ok = false };
        }

        return JsonSerializer.Deserialize<OpenDkgRelayFindingsResult>(body, JsonOptions)
               ?? new OpenDkgRelayFindingsResult { Ok = false };
    }

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(500);

    private static readonly (Regex Pattern, string Replacement)[] SummaryRedactionRules =
    [
        (new Regex(@"-----BEGIN\s*[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,4096}?(?:-----END\s*[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "<PEM_KEY>"),
        (new Regex(@"(?:sk-[A-Za-z0-9_-]{8,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|glpat-[A-Za-z0-9_-]{12,}|npm_[A-Za-z0-9]{16,}|pypi-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|ya29\.[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|lt_vault_[A-Za-z0-9_-]{2,})", RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "<SECRET>"),
        (new Regex(@"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "<JWT>"),
        (new Regex(@"(?i)(authorization|proxy-authorization|x-api-key|x-auth-token)\s*[:=]\s*(?:(?:bearer|basic|token|apikey|digest)\s+)?[^\s,;]+", RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "$1: <REDACTED>"),
        (new Regex(@"(?i)bearer\s+(?!<)[^\s,;]+", RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "Bearer <REDACTED>"),
        (new Regex(@"(?i)(?<=://)[^/\s""'?#@]{1,128}@", RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "<REDACTED>@"),
        (new Regex(@"(?i)([A-Za-z0-9_.-]{0,48}(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key|credential)[A-Za-z0-9_.-]{0,16})\s*([=:])\s*(?:""[^""]*""|'[^']*'|[^\s,;]+)", RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "$1$2<REDACTED>"),
        (new Regex(@"(?i)[A-Z]:[\\/]+(?:[^\\/\r\n""'<>|:*?]+[\\/]+)*[^\\/\r\n""'<>|:*?\s]*", RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "<PATH>"),
        (new Regex(@"\\\\[A-Za-z0-9._-]+\\[^\s""'<>|]+", RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "<PATH>"),
        (new Regex(@"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "<EMAIL>"),
        (new Regex(@"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "<UUID>"),
        (new Regex(@"\b(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b", RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "<PRIV_IP>"),
        (new Regex(@"(?i)(?<![0-9a-f:])(?:(?:fe[89ab][0-9a-f]|f[cd][0-9a-f]{2}):[0-9a-f:]{1,35}(?:%[A-Za-z0-9._-]+)?|::1)(?![0-9a-f:])", RegexOptions.Compiled | RegexOptions.CultureInvariant, RegexTimeout), "<PRIV_IP>"),
    ];

    private static readonly Regex UnixPathRule = new(
        @"/(?:(?:Users|home|etc|var|opt|tmp|private|root|Library|mnt|Volumes)/[^\s""'<>|;,)]*)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly System.Buffers.SearchValues<char> UrlTokenSeparators =
        System.Buffers.SearchValues.Create(" \t\r\n\"'<>()[]{};,");

    private static bool IsInsideHttpUrl(string text, int matchIndex)
    {
        var lookbackStart = Math.Max(0, matchIndex - 256);
        var slice = text.AsSpan(lookbackStart, matchIndex - lookbackStart);
        var lastSep = slice.LastIndexOfAny(UrlTokenSeparators);
        var token = lastSep >= 0 ? slice[(lastSep + 1)..] : slice;
        return token.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
               token.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
    }

    public static string SanitizeSummary(string? summary, int maxChars = 400)
    {
        if (string.IsNullOrWhiteSpace(summary) || maxChars <= 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder(Math.Min(summary.Length, 4096));
        foreach (var ch in summary)
        {
            if (sb.Length >= 4096) break;
            if (char.IsControl(ch) && ch is not (' ' or '\t')) continue;
            var cat = char.GetUnicodeCategory(ch);
            if (cat is System.Globalization.UnicodeCategory.Format or System.Globalization.UnicodeCategory.Surrogate) continue;
            sb.Append(ch);
        }

        var text = sb.ToString().Trim();
        try
        {
            foreach (var (pattern, replacement) in SummaryRedactionRules)
            {
                text = pattern.Replace(text, replacement);
            }

            text = UnixPathRule.Replace(text, m => IsInsideHttpUrl(text, m.Index) ? m.Value : "<PATH>");
        }
        catch (RegexMatchTimeoutException)
        {
            return "<REDACTED>";
        }

        return text.Length > maxChars ? text[..maxChars] : text;
    }

    public static bool IsSafePublicIndicator(string? indicator)
    {
        if (string.IsNullOrWhiteSpace(indicator))
        {
            return false;
        }

        var trimmed = indicator.Trim();
        if (trimmed.Length < 3 || trimmed.Length > 256 || trimmed.Any(char.IsControl) || trimmed.Any(char.IsWhiteSpace))
        {
            return false;
        }

        // Reject local filesystem paths, emails, or embedded secrets.
        if ((trimmed.Length >= 2 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':') ||
            trimmed.StartsWith("\\\\", StringComparison.Ordinal) ||
            trimmed.StartsWith('/') ||
            trimmed.Contains('@', StringComparison.Ordinal))
        {
            return false;
        }

        if (SanitizeSummary(trimmed, 256) != trimmed)
        {
            return false;
        }

        var bare = trimmed;
        if (bare.StartsWith("ioc:ip:", StringComparison.OrdinalIgnoreCase)) bare = bare["ioc:ip:".Length..];
        else if (bare.StartsWith("ioc:domain:", StringComparison.OrdinalIgnoreCase)) bare = bare["ioc:domain:".Length..];
        else if (bare.StartsWith("ioc:url:", StringComparison.OrdinalIgnoreCase)) bare = bare["ioc:url:".Length..];

        if (Uri.TryCreate(bare, UriKind.Absolute, out var parsedUri) &&
            !string.IsNullOrWhiteSpace(parsedUri.IdnHost))
        {
            bare = parsedUri.IdnHost.Trim('[', ']');
        }

        bare = bare.TrimEnd('.');

        if (IPAddress.TryParse(bare, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            {
                return false;
            }

            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                var b = ip.GetAddressBytes();
                if (b[0] == 10 || b[0] == 127 || b[0] == 0 ||
                    (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                    (b[0] == 192 && b[1] == 168) ||
                    (b[0] == 169 && b[1] == 254) ||
                    (b[0] == 100 && b[1] >= 64 && b[1] <= 127))
                {
                    return false;
                }
            }
            else
            {
                var b6 = ip.GetAddressBytes();
                var isIpv4Compatible = true;
                for (var idx = 0; idx < 12; idx++)
                {
                    if (b6[idx] != 0)
                    {
                        isIpv4Compatible = false;
                        break;
                    }
                }

                if (isIpv4Compatible ||
                    ip.IsIPv6LinkLocal ||
                    ip.IsIPv6SiteLocal ||
                    ip.IsIPv6Multicast ||
                    (b6[0] & 0xFE) == 0xFC)
                {
                    return false;
                }
            }
        }
        else if (bare.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                 bare.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ||
                 bare.EndsWith(".lan", StringComparison.OrdinalIgnoreCase) ||
                 bare.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) ||
                 bare.EndsWith(".home.arpa", StringComparison.OrdinalIgnoreCase) ||
                 bare.EndsWith(".corp", StringComparison.OrdinalIgnoreCase) ||
                 bare.EndsWith(".intranet", StringComparison.OrdinalIgnoreCase) ||
                 bare.EndsWith(".home", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    public async Task<OpenDkgRelaySubmitResult> SubmitFindingAsync(
        OpenDkgRelayFindingRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (IsOfflineEnvActive())
        {
            return new OpenDkgRelaySubmitResult { Ok = false, Error = "offline_mode" };
        }

        if (!IsSafePublicIndicator(request.Indicator))
        {
            return new OpenDkgRelaySubmitResult
            {
                Ok = false,
                Error = "invalid_or_private_indicator",
            };
        }

        var sanitizedRequest = request with
        {
            ContextGraphId = SanitizeSummary(request.ContextGraphId, maxChars: 64),
            Indicator = request.Indicator.Trim(),
            IndicatorType = SanitizeSummary(request.IndicatorType, maxChars: 32),
            Category = SanitizeSummary(request.Category, maxChars: 64),
            Severity = SanitizeSummary(request.Severity, maxChars: 24),
            Summary = SanitizeSummary(request.Summary, maxChars: 400),
            SourceComponent = SanitizeSummary(request.SourceComponent, maxChars: 64),
            ObservedUtc = SanitizeSummary(request.ObservedUtc, maxChars: 40),
        };

        var version = typeof(OpenDkgRelayClient).Assembly.GetName().Version?.ToString(3) ?? "1.3.3";
        using var message = new HttpRequestMessage(HttpMethod.Post, new Uri(_baseUri, "/v1/findings"));
        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        message.Headers.UserAgent.ParseAdd($"LockTier/{version}");
        message.Content = new StringContent(
            JsonSerializer.Serialize(sanitizedRequest, JsonOptions),
            Encoding.UTF8,
            "application/json");

        using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        var body = await TryReadBoundedStringAsync(response.Content, cancellationToken).ConfigureAwait(false);
        if (body is null)
        {
            return new OpenDkgRelaySubmitResult
            {
                Ok = false,
                Error = "response_too_large",
            };
        }

        try
        {
            var parsed = JsonSerializer.Deserialize<OpenDkgRelaySubmitResult>(body, JsonOptions);
            if (parsed is not null)
            {
                return parsed;
            }
        }
        catch (JsonException)
        {
        }

        return new OpenDkgRelaySubmitResult
        {
            Ok = false,
            Error = $"HTTP {(int)response.StatusCode}",
        };
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _http.Dispose();
        }
    }
}
