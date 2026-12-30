// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using LockTier.Contracts;

namespace LockTier.Presentation.Scanning;

/// <summary>
/// Zero-API-key hash-only known-good lookup against CIRCL Hashlookup (NSRL + OS vendor baselines).
/// Sends ONLY the 64-char hex SHA-256 hash when online; strictly honors LOCKTIER_OFFLINE=1 and MDM ForceStrictOffline.
/// </summary>
public sealed class CirclNsrlClient : IDisposable
{
    public const string DefaultEndpointBase = "https://hashlookup.circl.lu/lookup/sha256/";
    private const int MaxCacheEntries = 4096;

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly string _endpointBase;
    private readonly Func<bool> _isOffline;
    private readonly ConcurrentDictionary<string, CacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);

    public CirclNsrlClient(
        HttpMessageHandler? handler = null,
        string? endpointBase = null,
        Func<bool>? isOfflineCheck = null)
    {
        _endpointBase = string.IsNullOrWhiteSpace(endpointBase)
            ? DefaultEndpointBase
            : endpointBase.TrimEnd('/') + "/";
        _isOffline = isOfflineCheck ?? StrictOfflineGate.IsActive;

        if (handler is not null)
        {
            _http = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(4) };
            _ownsHttp = true;
        }
        else
        {
            _http = new HttpClient { Timeout = TimeSpan.FromSeconds(4) };
            _ownsHttp = true;
        }

        _http.DefaultRequestHeaders.UserAgent.ParseAdd("LockTier-DeepScanner/1.5");
        _http.DefaultRequestHeaders.Accept.ParseAdd("application/json");
    }

    public async Task<CirclNsrlResult> LookupSha256Async(string sha256, CancellationToken ct = default)
    {
        var normalized = (sha256 ?? string.Empty).Trim().ToLowerInvariant();
        if (normalized.Length != 64 || !normalized.All(Uri.IsHexDigit))
        {
            return new CirclNsrlResult(false, false, false, null, null, null, "Invalid SHA-256 hash.");
        }

        if (_cache.TryGetValue(normalized, out var cached) &&
            cached.ExpiresUtc > DateTimeOffset.UtcNow)
        {
            return cached.Result;
        }

        if (_isOffline())
        {
            return new CirclNsrlResult(
                Checked: false,
                IsKnownGood: false,
                SkippedOffline: true,
                FileName: null,
                ProductName: null,
                Source: null,
                Summary: "Skipped (Strict Offline mode active).");
        }

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, _endpointBase + normalized);
            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

            if (resp.StatusCode == HttpStatusCode.NotFound)
            {
                var notFound = new CirclNsrlResult(
                    Checked: true,
                    IsKnownGood: false,
                    SkippedOffline: false,
                    FileName: null,
                    ProductName: null,
                    Source: null,
                    Summary: "Not listed in CIRCL NSRL known-good baseline.");
                PutCache(normalized, notFound, TimeSpan.FromMinutes(30));
                return notFound;
            }

            if (!resp.IsSuccessStatusCode)
            {
                return new CirclNsrlResult(
                    Checked: false,
                    IsKnownGood: false,
                    SkippedOffline: false,
                    FileName: null,
                    ProductName: null,
                    Source: null,
                    Summary: $"CIRCL NSRL lookup unavailable (HTTP {(int)resp.StatusCode}).");
            }

            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return new CirclNsrlResult(false, false, false, null, null, null, "Unexpected CIRCL NSRL response.");
            }

            var fileName = TryGetString(root, "FileName");
            var product = TryGetString(root, "ProductCode") ?? TryGetString(root, "OpSystemCode");
            var source = TryGetString(root, "source") ?? "NSRL";
            var trust = root.TryGetProperty("hashlookup:trust", out var trustEl) && trustEl.TryGetInt32(out var tVal)
                ? tVal
                : 50;

            var isKnownGood = trust >= 50 && (!string.IsNullOrWhiteSpace(fileName) || !string.IsNullOrWhiteSpace(source));
            var label = !string.IsNullOrWhiteSpace(fileName)
                ? $"Known-good in CIRCL {source} ({fileName})"
                : $"Known-good in CIRCL {source}";

            var result = new CirclNsrlResult(
                Checked: true,
                IsKnownGood: isKnownGood,
                SkippedOffline: false,
                FileName: fileName,
                ProductName: product,
                Source: source,
                Summary: isKnownGood ? label : "Listed in CIRCL Hashlookup with low trust.");
            PutCache(normalized, result, TimeSpan.FromHours(6));
            return result;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new CirclNsrlResult(
                Checked: false,
                IsKnownGood: false,
                SkippedOffline: false,
                FileName: null,
                ProductName: null,
                Source: null,
                Summary: $"CIRCL NSRL lookup skipped ({ex.Message}).");
        }
    }

    private void PutCache(string key, CirclNsrlResult result, TimeSpan ttl)
    {
        if (_cache.Count >= MaxCacheEntries)
        {
            var now = DateTimeOffset.UtcNow;
            foreach (var kv in _cache)
            {
                if (kv.Value.ExpiresUtc <= now)
                {
                    _cache.TryRemove(kv.Key, out _);
                }
            }

            if (_cache.Count >= MaxCacheEntries)
            {
                foreach (var oldest in _cache.OrderBy(kv => kv.Value.ExpiresUtc).Take(MaxCacheEntries / 4))
                {
                    _cache.TryRemove(oldest.Key, out _);
                }
            }
        }

        _cache[key] = new CacheEntry(result, DateTimeOffset.UtcNow.Add(ttl));
    }

    private static string? TryGetString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()?.Trim()
            : null;

    public void Dispose()
    {
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }

    private readonly record struct CacheEntry(CirclNsrlResult Result, DateTimeOffset ExpiresUtc);
}
