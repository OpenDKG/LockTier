// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;

namespace LockTier.Contracts.Reputation;

public sealed record VirusTotalHashReport(
    bool Found,
    int Malicious,
    int Suspicious,
    int Undetected,
    int Harmless,
    string? Name,
    string? Type,
    DateTimeOffset? LastAnalysisUtc)
{
    public string Summary => Found
        ? $"{Malicious} malicious, {Suspicious} suspicious, {Undetected} undetected, {Harmless} harmless"
        : "Hash not found by VirusTotal";
}

/// <summary>
/// Hash-only VirusTotal client. It sends only the SHA-256, never a file, path or URL. The caller
/// must opt in and supply the user's own API key.
/// </summary>
public sealed class VirusTotalClient : IDisposable
{
    private static readonly Uri BaseUri = new("https://www.virustotal.com/api/v3/files/");
    private const int MaxResponseBytes = 2 * 1024 * 1024;

    private readonly HttpClient _http;

    private readonly bool _ownsHttpClient;

    public VirusTotalClient(HttpClient? httpClient = null)
    {
        if (httpClient is null)
        {
            _http = new HttpClient(
                new SocketsHttpHandler
                {
                    AllowAutoRedirect = false,
                    UseProxy = false,
                },
                disposeHandler: true)
            {
                Timeout = TimeSpan.FromSeconds(15),
            };
            _ownsHttpClient = true;
        }
        else
        {
            _http = httpClient;
            _ownsHttpClient = false;
        }
    }

    public async Task<VirusTotalHashReport> LookupHashAsync(
        string sha256,
        string apiKey,
        CancellationToken cancellationToken)
    {
        if (!IsSha256(sha256))
        {
            throw new ArgumentException("A 64-character SHA-256 hex string is required.", nameof(sha256));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(apiKey);

        if (StrictOfflineGate.IsActive())
        {
            throw new InvalidOperationException("Strict Offline Mode is active; VirusTotal lookups are blocked.");
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(BaseUri, sha256.ToUpperInvariant()));
        request.Headers.TryAddWithoutValidation("x-apikey", apiKey.Trim());

        using var response = await _http
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return new VirusTotalHashReport(false, 0, 0, 0, 0, null, null, null);
        }

        if ((int)response.StatusCode is >= 300 and < 400)
        {
            throw new HttpRequestException(
                $"VirusTotal endpoint returned redirect HTTP {(int)response.StatusCode}; redirects are not followed.");
        }

        response.EnsureSuccessStatusCode();

        var body = await ReadBoundedStringAsync(response, MaxResponseBytes, cancellationToken)
            .ConfigureAwait(false);
        using var document = JsonDocument.Parse(body);
        if (document.RootElement.ValueKind != JsonValueKind.Object ||
            !document.RootElement.TryGetProperty("data", out var data) ||
            data.ValueKind != JsonValueKind.Object ||
            !data.TryGetProperty("attributes", out var attributes) ||
            attributes.ValueKind != JsonValueKind.Object ||
            !attributes.TryGetProperty("last_analysis_stats", out var stats) ||
            stats.ValueKind != JsonValueKind.Object)
        {
            throw new JsonException("VirusTotal response did not match the expected schema.");
        }

        const long MinUnixSeconds = -62_135_596_800L;
        const long MaxUnixSeconds = 253_402_300_799L;
        DateTimeOffset? lastAnalysis = null;
        if (attributes.TryGetProperty("last_analysis_date", out var lastDate) &&
            lastDate.ValueKind == JsonValueKind.Number &&
            lastDate.TryGetInt64(out var seconds))
        {
            if (seconds < MinUnixSeconds || seconds > MaxUnixSeconds)
            {
                throw new JsonException("VirusTotal response contained an out-of-range last_analysis_date timestamp.");
            }

            lastAnalysis = DateTimeOffset.FromUnixTimeSeconds(seconds);
        }

        return new VirusTotalHashReport(
            true,
            ReadInt(stats, "malicious"),
            ReadInt(stats, "suspicious"),
            ReadInt(stats, "undetected"),
            ReadInt(stats, "harmless"),
            attributes.TryGetProperty("meaningful_name", out var name) && name.ValueKind == JsonValueKind.String
                ? name.GetString()
                : null,
            attributes.TryGetProperty("type_description", out var type) && type.ValueKind == JsonValueKind.String
                ? type.GetString()
                : null,
            lastAnalysis);
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _http.Dispose();
        }
    }

    private static async Task<string> ReadBoundedStringAsync(
        HttpResponseMessage response,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentLength is long contentLength && contentLength > maxBytes)
        {
            throw new InvalidDataException($"VirusTotal response exceeded the {maxBytes}-byte limit.");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > maxBytes)
            {
                throw new InvalidDataException($"VirusTotal response exceeded the {maxBytes}-byte limit.");
            }

            buffer.Write(chunk, 0, read);
        }

        return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }

    private static bool IsSha256(string? hash) =>
        !string.IsNullOrWhiteSpace(hash) &&
        hash.Length == 64 &&
        hash.All(character =>
            character is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F');

    private static int ReadInt(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) &&
        value.ValueKind == JsonValueKind.Number &&
        value.TryGetInt32(out var number)
            ? number
            : 0;
}
