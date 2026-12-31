// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using LockTier.Contracts;
using LockTier.Contracts.Privacy;

namespace LockTier.Service;

public sealed record PrivacyShieldSourceUpdateResult(
    bool Success,
    IReadOnlyList<PrivacyShieldStoredRule> Rules,
    IReadOnlyList<PrivacyShieldSourceStatus> Sources,
    string? Error);

/// <summary>
/// Downloads only catalogued HTTPS lists, applies hard size/entry limits, normalizes domains and
/// returns a new ruleset built from all reachable selected sources.
/// </summary>
public sealed class PrivacyShieldSourceUpdater : IDisposable
{
    private const int MaxBytes = 20 * 1024 * 1024;

    private const int MaxDownloadAttempts = 3;

    private const int MaxRedirects = 3;

    // Keep room for every selected source so large ad/tracking lists cannot consume the cap before
    // threat-intelligence, phishing, or telemetry feeds are imported.
    private const int SourceReserve = 25_000;

    private readonly HttpClient _http;

    public PrivacyShieldSourceUpdater(HttpClient? httpClient = null)
    {
        _http = httpClient ?? CreateDefaultHttpClient();
        if (_http.DefaultRequestHeaders.UserAgent.Count == 0)
        {
            _http.DefaultRequestHeaders.UserAgent.ParseAdd("LockTier-PrivacyShield/0.1");
        }
    }

    private static HttpClient CreateDefaultHttpClient()
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            UseCookies = false,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            AutomaticDecompression = DecompressionMethods.All,
            ConnectCallback = ConnectWithAddressFallbackAsync,
        };
        return new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMinutes(3),
        };
    }

    private static bool IsPublicRoutableAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (IPAddress.IsLoopback(address) ||
            address.Equals(IPAddress.Any) ||
            address.Equals(IPAddress.IPv6Any) ||
            address.Equals(IPAddress.Broadcast))
        {
            return false;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            if (b[0] == 0 ||
                b[0] == 10 ||
                (b[0] == 100 && (b[1] & 0xC0) == 64) ||
                b[0] == 127 ||
                (b[0] == 169 && b[1] == 254) ||
                (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                (b[0] == 192 && b[1] == 0 && (b[2] == 0 || b[2] == 2)) ||
                (b[0] == 192 && b[1] == 168) ||
                (b[0] == 198 && (b[1] == 18 || b[1] == 19)) ||
                (b[0] == 198 && b[1] == 51 && b[2] == 100) ||
                (b[0] == 203 && b[1] == 0 && b[2] == 113) ||
                b[0] >= 224)
            {
                return false;
            }

            return true;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.IsIPv6SiteLocal)
            {
                return false;
            }

            var b = address.GetAddressBytes();
            // ULA fc00::/7
            if ((b[0] & 0xFE) == 0xFC)
            {
                return false;
            }

            // Documentation 2001:db8::/32
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8)
            {
                return false;
            }

            // 6to4 2002::/16 (embeds arbitrary IPv4, could tunnel to loopback/RFC1918)
            if (b[0] == 0x20 && b[1] == 0x02)
            {
                return false;
            }

            // Teredo 2001:0000::/32
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00)
            {
                return false;
            }

            // IPv4-compatible IPv6 ::w.x.y.z
            if (b.AsSpan(0, 12).IndexOfAnyExcept((byte)0) < 0)
            {
                return false;
            }

            // NAT64 well-known prefix 64:ff9b::/96
            if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B &&
                b.AsSpan(4, 8).IndexOfAnyExcept((byte)0) < 0)
            {
                return IsPublicRoutableAddress(new IPAddress(b.AsSpan(12, 4)));
            }

            return true;
        }

        return false;
    }

    private static async ValueTask<Stream> ConnectWithAddressFallbackAsync(
        SocketsHttpConnectionContext context,
        CancellationToken cancellationToken)
    {
        if (StrictOfflineGate.IsActive())
        {
            throw new HttpRequestException("Strict Offline Mode is active; blocklist source updates are blocked.");
        }

        var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, cancellationToken)
            .ConfigureAwait(false);
        if (addresses.Length == 0)
        {
            throw new SocketException((int)SocketError.HostNotFound);
        }

        // Prefer IPv4 first on networks where IPv6 routes or local resolvers refuse/reset TLS feeds,
        // while refusing any non-public/loopback/RFC1918/link-local/ULA/metadata IP addresses.
        var ordered = addresses
            .Where(IsPublicRoutableAddress)
            .OrderBy(address => address.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
            .ToArray();
        if (ordered.Length == 0)
        {
            throw new SocketException((int)SocketError.AccessDenied);
        }

        Exception? lastException = null;
        foreach (var address in ordered)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true,
            };
            try
            {
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                connectCts.CancelAfter(TimeSpan.FromSeconds(8));
                await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), connectCts.Token)
                    .ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                lastException = new SocketException((int)SocketError.TimedOut);
                socket.Dispose();
            }
            catch (SocketException exception) when (!cancellationToken.IsCancellationRequested)
            {
                lastException = exception;
                socket.Dispose();
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        throw lastException ?? new SocketException((int)SocketError.ConnectionRefused);
    }

    public async Task<PrivacyShieldSourceUpdateResult> UpdateAsync(
        IReadOnlyList<PrivacyShieldSourceInfo> sources,
        CancellationToken cancellationToken)
    {
        if (StrictOfflineGate.IsActive())
        {
            return new PrivacyShieldSourceUpdateResult(
                false,
                [],
                [],
                "Strict Offline Mode is active; blocklist source updates are blocked.");
        }

        if (sources.Count == 0)
        {
            return new PrivacyShieldSourceUpdateResult(
                false,
                [],
                [],
                "Select at least one catalogued source before updating.");
        }

        // Import threat-intelligence and phishing feeds first so they never lose priority to bulk lists.
        var orderedSources = sources
            .OrderBy(source => (source.Category & (PrivacyCategory.Malware | PrivacyCategory.Phishing)) != 0 ? 0 : 1)
            .ToArray();

        var rules = new List<PrivacyShieldStoredRule>();
        var statuses = new List<PrivacyShieldSourceStatus>();
        var index = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var succeededCount = 0;
        var failedSources = new List<string>();

        for (var sourceIndex = 0; sourceIndex < orderedSources.Length; sourceIndex++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (StrictOfflineGate.IsActive())
            {
                return new PrivacyShieldSourceUpdateResult(
                    false,
                    [],
                    statuses,
                    "Strict Offline Mode is active; blocklist source updates are blocked.");
            }
            var source = orderedSources[sourceIndex];
            var remainingSources = orderedSources.Length - sourceIndex - 1;
            var reserve = Math.Min(
                SourceReserve,
                PrivacyShieldPolicy.MaxRules / Math.Max(2, orderedSources.Length * 2));
            var sourceLimit = Math.Max(
                1,
                PrivacyShieldPolicy.MaxRules - (remainingSources * reserve));

            if (rules.Count >= sourceLimit)
            {
                statuses.Add(new PrivacyShieldSourceStatus(
                    source.Id,
                    source.Name,
                    source.License,
                    Enabled: true,
                    Entries: 0,
                    UpdatedUtc: null,
                    Error: "The combined ruleset reached the local rule limit."));
                failedSources.Add(source.Id);
                continue;
            }

            try
            {
                var domains = await DownloadAndParseAsync(source, cancellationToken).ConfigureAwait(false);
                if (domains.Count == 0)
                {
                    throw new InvalidDataException("The source contained no valid domains.");
                }

                var added = 0;
                var upgraded = 0;
                var now = DateTimeOffset.UtcNow;
                foreach (var domain in domains)
                {
                    if (rules.Count >= sourceLimit)
                    {
                        break;
                    }

                    if (PrivacyShieldPolicy.IsProtectedDomain(domain))
                    {
                        continue;
                    }

                    if (index.TryGetValue(domain, out var existingIndex))
                    {
                        // A malware source upgrades a duplicate already listed as an ad or tracker,
                        // so a blocked malware domain is never categorised as advertising. The first
                        // source keeps the attribution; the category only grows.
                        var existing = rules[existingIndex];
                        var merged = existing.Category | source.Category;
                        if (merged != existing.Category)
                        {
                            rules[existingIndex] = existing with { Category = merged };
                            upgraded++;
                        }

                        continue;
                    }

                    index[domain] = rules.Count;
                    rules.Add(new PrivacyShieldStoredRule(domain, source.Id, source.Category, now));
                    added++;
                }

                statuses.Add(new PrivacyShieldSourceStatus(
                    source.Id,
                    source.Name,
                    source.License,
                    Enabled: true,
                    Entries: added + upgraded,
                    UpdatedUtc: now,
                    Error: null));
                succeededCount++;
            }
            catch (Exception exception) when (!cancellationToken.IsCancellationRequested &&
                                              exception is HttpRequestException or IOException or InvalidDataException or
                                              TaskCanceledException or ArgumentException)
            {
                failedSources.Add(source.Id);
                statuses.Add(new PrivacyShieldSourceStatus(
                    source.Id,
                    source.Name,
                    source.License,
                    Enabled: true,
                    Entries: 0,
                    UpdatedUtc: null,
                    Error: FormatErrorMessage(exception)));
            }
        }

        if (succeededCount == 0)
        {
            return new PrivacyShieldSourceUpdateResult(
                false,
                [],
                statuses,
                "All selected blocklist sources failed; the previous ruleset was kept.");
        }

        var warning = failedSources.Count == 0
            ? null
            : $"Updated from {succeededCount} of {orderedSources.Length} sources; {failedSources.Count} failed ({string.Join(", ", failedSources)}).";

        return new PrivacyShieldSourceUpdateResult(
            true,
            rules,
            statuses,
            warning);
    }

    public void Dispose() => _http.Dispose();

    private async Task<IReadOnlyList<string>> DownloadAndParseAsync(
        PrivacyShieldSourceInfo source,
        CancellationToken cancellationToken)
    {
        using var buffer = await DownloadWithRetriesAsync(source.Url, cancellationToken).ConfigureAwait(false);
        if (!string.IsNullOrWhiteSpace(source.Sha256))
        {
            var digest = buffer.TryGetBuffer(out var segment)
                ? Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(segment))
                : Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(buffer.ToArray()));
            if (!string.Equals(digest, source.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The source content does not match its pinned SHA-256.");
            }
        }

        buffer.Position = 0;
        using var reader = new StreamReader(buffer, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 16 * 1024, leaveOpen: true);
        return PrivacyShieldPolicy.ParseList(reader, PrivacyShieldPolicy.MaxRules);
    }

    private async Task<MemoryStream> DownloadWithRetriesAsync(string url, CancellationToken cancellationToken)
    {
        Exception? lastException = null;
        for (var attempt = 1; attempt <= MaxDownloadAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                return await DownloadAsync(url, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (IsTransient(exception, cancellationToken) && attempt < MaxDownloadAttempts)
            {
                lastException = exception;
                await Task.Delay(TimeSpan.FromMilliseconds(400 * attempt), cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        if (lastException is not null)
        {
            throw lastException;
        }

        return await DownloadAsync(url, cancellationToken).ConfigureAwait(false);
    }

    private static bool IsTransient(Exception exception, CancellationToken callerToken)
    {
        if (callerToken.IsCancellationRequested)
        {
            return false;
        }

        if (exception is HttpRequestException httpException)
        {
            return httpException.StatusCode is null
                or >= HttpStatusCode.InternalServerError
                or HttpStatusCode.RequestTimeout
                or HttpStatusCode.TooManyRequests;
        }

        return exception is IOException or TaskCanceledException;
    }

    private static string FormatErrorMessage(Exception exception)
    {
        if (exception.InnerException is { Message.Length: > 0 } inner &&
            !exception.Message.Contains(inner.Message, StringComparison.OrdinalIgnoreCase))
        {
            return $"{exception.Message} ({inner.Message})";
        }

        return exception.Message;
    }

    private static bool IsRedirectStatusCode(HttpStatusCode statusCode) =>
        statusCode is HttpStatusCode.MovedPermanently
            or HttpStatusCode.Found
            or HttpStatusCode.SeeOther
            or HttpStatusCode.TemporaryRedirect
            or HttpStatusCode.PermanentRedirect;

    private async Task<MemoryStream> DownloadAsync(string url, CancellationToken cancellationToken)
    {
        if (StrictOfflineGate.IsActive())
        {
            throw new HttpRequestException("Strict Offline Mode is active; blocklist source updates are blocked.");
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out var currentUri) ||
            currentUri.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("Blocklist sources must use HTTPS.");
        }

        HttpResponseMessage? response = null;
        try
        {
            for (var redirectCount = 0; ; redirectCount++)
            {
                if (StrictOfflineGate.IsActive())
                {
                    throw new HttpRequestException("Strict Offline Mode is active; blocklist source updates are blocked.");
                }

                response = await _http
                    .GetAsync(currentUri, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                    .ConfigureAwait(false);

                if (!IsRedirectStatusCode(response.StatusCode))
                {
                    break;
                }

                if (redirectCount >= MaxRedirects)
                {
                    throw new HttpRequestException(
                        $"Blocklist source exceeded the maximum of {MaxRedirects} redirects.",
                        null,
                        response.StatusCode);
                }

                var location = response.Headers.Location;
                if (location is null)
                {
                    throw new HttpRequestException(
                        "Blocklist source returned a redirect without a Location header.",
                        null,
                        response.StatusCode);
                }

                var nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
                if (!string.Equals(nextUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                {
                    throw new HttpRequestException(
                        "Blocklist source redirected to a non-HTTPS URL.",
                        null,
                        response.StatusCode);
                }

                response.Dispose();
                response = null;
                currentUri = nextUri;
            }

            response.EnsureSuccessStatusCode();

            await using var stream = await response.Content
                .ReadAsStreamAsync(cancellationToken)
                .ConfigureAwait(false);
            var buffer = new MemoryStream();
            try
            {
                var chunk = new byte[16 * 1024];
                int read;
                while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
                {
                    if (buffer.Length + read > MaxBytes)
                    {
                        throw new InvalidDataException("The blocklist exceeded the 20 MB import limit.");
                    }

                    buffer.Write(chunk, 0, read);
                }

                return buffer;
            }
            catch
            {
                await buffer.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            response?.Dispose();
        }
    }
}
