// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using LockTier.Contracts;

namespace LockTier.Presentation;

/// <summary>
/// Checks GitHub Releases on startup and at most once every 6 hours when opted in, and exposes
/// whether a newer stable release is available. Installer downloads require an explicit user action.
/// </summary>
public sealed class UpdateCheckService : IDisposable
{
    public const string DefaultReleasesPageUrl = ProjectLinks.Releases;
    public const string PinnedReleaseSpkiBase64 = LockTierGuardTrustVerifier.PinnedFeedSpkiBase64;
    private const string RepositoryWebPrefix = DefaultReleasesPageUrl + "/tag/";
    private const string WindowsInstallerName = "LockTier-Setup.exe";
    private const string ChecksumsFileName = "SHA256SUMS.txt";
    private const string ChecksumsSignatureFileName = "SHA256SUMS.txt.sig";
    private const long MaxInstallerBytes = 512L * 1024 * 1024;
    private const int MaxReleaseMetadataBytes = 1024 * 1024;
    private const int MaxChecksumsBytes = 256 * 1024;
    private const int MaxChecksumsSignatureChars = 512;
    public static readonly TimeSpan MinimumCheckInterval = TimeSpan.FromHours(6);

    private readonly Version _currentVersion;
    private readonly UpdateSettingsStore _settingsStore;
    private readonly HttpClient _http;
    private readonly bool _ownsHttpClient;
    private readonly Uri _releaseEndpoint;
    private readonly TimeProvider _timeProvider;
    private readonly string _pinnedSpkiBase64;
    private readonly SemaphoreSlim _checkGate = new(1, 1);
    private readonly ConcurrentDictionary<string, byte> _activePartialPaths = new(StringComparer.OrdinalIgnoreCase);

    private bool _checkForUpdates;
    private string _dismissedVersion;
    private string _latestVersion = string.Empty;
    private string _releaseDateText = string.Empty;
    private string _summaryText = string.Empty;
    private string _releaseNotesText = string.Empty;
    private string _releaseUrl = DefaultReleasesPageUrl;
    private InstallerAsset? _platformInstaller;
    private string? _lastEtag;
    private bool _isUpdateAvailable;
    private bool _lastCheckSucceeded;
    private bool _lastDownloadSignatureVerified;
    private bool _disposed;

    public UpdateCheckService(
        Version currentVersion,
        UpdateSettingsStore? settingsStore = null,
        HttpClient? httpClient = null,
        Uri? releaseEndpoint = null,
        TimeProvider? timeProvider = null,
        string? overrideReleaseSpkiBase64 = null)
    {
        ArgumentNullException.ThrowIfNull(currentVersion);
        _currentVersion = NormalizeVersion(currentVersion);
        _settingsStore = settingsStore ?? new UpdateSettingsStore();
        _ownsHttpClient = httpClient is null;
        _http = httpClient ?? new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(10),
        };
        _releaseEndpoint = releaseEndpoint ?? new Uri(ProjectLinks.LatestReleaseApi, UriKind.Absolute);
        _timeProvider = timeProvider ?? TimeProvider.System;
        _pinnedSpkiBase64 = string.IsNullOrWhiteSpace(overrideReleaseSpkiBase64)
            ? PinnedReleaseSpkiBase64
            : overrideReleaseSpkiBase64.Trim();

        var settings = _settingsStore.Load();
        _checkForUpdates = settings.CheckForUpdates;
        _dismissedVersion = NormalizeDismissed(settings.DismissedVersion);
    }

    public event EventHandler? Changed;

    public bool CheckForUpdates => _checkForUpdates;

    public string LatestVersion => _latestVersion;

    public string ReleaseDateText => _releaseDateText;

    public string SummaryText => _summaryText;

    public string ReleaseNotesText => _releaseNotesText;

    public string ReleaseUrl => _releaseUrl;

    public string DismissedVersion => _dismissedVersion;

    public bool IsUpdateAvailable => _isUpdateAvailable;

    public bool LastCheckSucceeded => _lastCheckSucceeded;

    public bool HasDirectInstaller => _platformInstaller is not null;

    public bool HasSignedChecksums => _platformInstaller?.ChecksumsUri is not null && _platformInstaller.ChecksumsSigUri is not null;

    public bool LastDownloadSignatureVerified => _lastDownloadSignatureVerified;

    private sealed record InstallerAsset(
        string FileName,
        Uri DownloadUri,
        long Size,
        string Sha256,
        Uri? ChecksumsUri = null,
        Uri? ChecksumsSigUri = null,
        string? ReleaseTag = null);

    /// <summary>
    /// Verifies a detached base64-encoded ECDSA P-256 SHA-256 signature (DER or IEEE P1363)
    /// over <c>SHA256SUMS.txt</c> bytes against the pinned LockTier release public key.
    /// </summary>
    public static bool VerifyChecksumsSignature(
        ReadOnlySpan<byte> checksumsBytes,
        string? signatureBase64,
        string? overrideSpkiBase64 = null)
    {
        if (checksumsBytes.IsEmpty ||
            checksumsBytes.Length > MaxChecksumsBytes ||
            string.IsNullOrWhiteSpace(signatureBase64))
        {
            return false;
        }

        var trimmedSig = signatureBase64.Trim();
        if (trimmedSig.Length > MaxChecksumsSignatureChars)
        {
            return false;
        }

        try
        {
            var sigBytes = Convert.FromBase64String(trimmedSig);
            if (sigBytes.Length < 64 || sigBytes.Length > 128)
            {
                return false;
            }

            var spki = string.IsNullOrWhiteSpace(overrideSpkiBase64)
                ? PinnedReleaseSpkiBase64
                : overrideSpkiBase64.Trim();
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(spki), out _);
            if (ecdsa.VerifyData(checksumsBytes, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                return true;
            }

            return sigBytes.Length == 64 &&
                   ecdsa.VerifyData(checksumsBytes, sigBytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return false;
        }
    }

    /// <summary>Downloads the verified Windows installer for the detected release.</summary>
    public Task<string> DownloadWindowsInstallerAsync(
        CancellationToken cancellationToken,
        IProgress<int>? progress = null) =>
        DownloadPlatformInstallerAsync(cancellationToken, progress);

    /// <summary>Downloads the verified platform release package (Windows EXE, Ubuntu DEB, or macOS ZIP).</summary>
    public async Task<string> DownloadPlatformInstallerAsync(
        CancellationToken cancellationToken,
        IProgress<int>? progress = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            // Strict Offline Mode / LOCKTIER_OFFLINE=1 / MDM ForceStrictOffline: fail closed with
            // zero HTTP and no filesystem side effects, even when update metadata was cached earlier.
            throw new InvalidOperationException(
                "Strict Offline Mode is active; the update installer download was blocked and no request was sent.");
        }

        var asset = _platformInstaller;
        if (!_isUpdateAvailable || asset is null)
        {
            throw new InvalidOperationException("This release does not provide a verifiable package for this platform.");
        }

        var safeFileName = Path.GetFileName(asset.FileName);
        if (string.IsNullOrWhiteSpace(safeFileName) ||
            !string.Equals(safeFileName, asset.FileName, StringComparison.Ordinal))
        {
            throw new InvalidDataException("The release asset file name is invalid.");
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromMinutes(15));
        var token = timeout.Token;
        var settingsDirectory = Path.GetDirectoryName(Path.GetFullPath(_settingsStore.SettingsPath))!;
        var directory = Path.Combine(settingsDirectory, "updates");
        if (StorageSafety.IsReparsePointInPath(settingsDirectory) ||
            StorageSafety.IsReparsePointInPath(directory))
        {
            throw new InvalidOperationException("The updates directory contains a symbolic link or junction.");
        }

        Directory.CreateDirectory(directory);
        var installerPath = Path.Combine(directory, safeFileName);
        var partialPath = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".partial");
        if (StorageSafety.IsReparsePointInPath(installerPath) ||
            StorageSafety.IsReparsePointInPath(partialPath))
        {
            throw new InvalidOperationException("The installer destination path contains a symbolic link or junction.");
        }
        var fullPartialPath = Path.GetFullPath(partialPath);
        _activePartialPaths.TryAdd(fullPartialPath, 0);
        progress?.Report(0);
        try
        {
            using var response = await SendGetWithValidatedRedirectsAsync(
                asset.DownloadUri, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            var maxBytes = asset.Size > 0 ? asset.Size : MaxInstallerBytes;
            if (response.Content.Headers.ContentLength is long contentLength)
            {
                if (asset.Size > 0 ? contentLength != asset.Size : contentLength <= 0 || contentLength > MaxInstallerBytes)
                {
                    throw new InvalidDataException("The installer size does not match the published release.");
                }
            }

            var expectedBytes = asset.Size > 0
                ? asset.Size
                : (response.Content.Headers.ContentLength is long cl && cl > 0 ? cl : 0);

            await using var input = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long total = 0;
            var reportedPercentage = 0;
            await using (var output = new FileStream(
                             partialPath, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                             bufferSize: 64 * 1024, useAsync: true))
            {
                var buffer = new byte[64 * 1024];
                int read;
                while ((read = await input.ReadAsync(buffer, token).ConfigureAwait(false)) != 0)
                {
                    total += read;
                    if (total > maxBytes)
                    {
                        throw new InvalidDataException("The installer is larger than the published release.");
                    }

                    hash.AppendData(buffer, 0, read);
                    await output.WriteAsync(buffer.AsMemory(0, read), token).ConfigureAwait(false);
                    if (expectedBytes > 0)
                    {
                        var percentage = (int)Math.Min(100, total * 100 / expectedBytes);
                        if (percentage > reportedPercentage)
                        {
                            reportedPercentage = percentage;
                            progress?.Report(percentage);
                        }
                    }
                }
            }

            var actualSha256 = Convert.ToHexString(hash.GetHashAndReset());
            var sizeValid = asset.Size > 0 ? total == asset.Size : total > 0;
            if (!sizeValid ||
                !string.Equals(actualSha256, asset.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The installer failed SHA-256 verification.");
            }

            _lastDownloadSignatureVerified = false;
            if (asset.ChecksumsUri is null || asset.ChecksumsSigUri is null)
            {
                throw new InvalidDataException(
                    "Release does not provide signed SHA256SUMS.txt and SHA256SUMS.txt.sig for ECDSA P-256 verification.");
            }

            await VerifySignedChecksumsForDownloadAsync(
                asset.FileName,
                actualSha256,
                asset.ChecksumsUri,
                asset.ChecksumsSigUri,
                asset.ReleaseTag,
                token).ConfigureAwait(false);
            _lastDownloadSignatureVerified = true;

            token.ThrowIfCancellationRequested();
            if (StorageSafety.IsReparsePointInPath(directory) ||
                StorageSafety.IsReparsePointInPath(installerPath))
            {
                throw new InvalidOperationException("The installer destination path contains a symbolic link or junction.");
            }

            File.Move(partialPath, installerPath, overwrite: true);
            return installerPath;
        }
        finally
        {
            try
            {
                File.Delete(partialPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
            finally
            {
                _activePartialPaths.TryRemove(fullPartialPath, out _);
            }
        }
    }

    /// <summary>Updates the user opt-in/opt-out setting and persists it without network traffic.</summary>
    public void SetCheckForUpdatesEnabled(bool enabled)
    {
        var current = _settingsStore.Load();
        _checkForUpdates = enabled;
        _settingsStore.Save(current with { CheckForUpdates = enabled });
        if (!enabled)
        {
            ClearAvailableState();
        }
        else
        {
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    /// <summary>Remembers the current latest release as dismissed until an even newer release appears.</summary>
    public void Dismiss()
    {
        if (string.IsNullOrWhiteSpace(_latestVersion))
        {
            _isUpdateAvailable = false;
            Changed?.Invoke(this, EventArgs.Empty);
            return;
        }

        var current = _settingsStore.Load();
        _dismissedVersion = _latestVersion;
        _settingsStore.Save(current with { DismissedVersion = _dismissedVersion });
        _isUpdateAvailable = false;
        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>
    /// Checks GitHub Releases if update checking is enabled and at least <see cref="MinimumCheckInterval"/>
    /// has elapsed since the previous check attempt. Failures stay completely silent.
    /// </summary>
    public Task<bool> CheckIfDueAsync(CancellationToken cancellationToken = default) =>
        CheckCoreAsync(force: false, bypassCooldown: false, cancellationToken);

    /// <summary>
    /// Checks GitHub Releases immediately at startup when automatic update checking is enabled,
    /// bypassing the interval cooldown while still honoring the user's dismissed version.
    /// </summary>
    public Task<bool> CheckOnStartupAsync(CancellationToken cancellationToken = default) =>
        CheckCoreAsync(force: false, bypassCooldown: true, cancellationToken);

    /// <summary>
    /// Checks GitHub Releases immediately when requested by the user, bypassing the interval cooldown.
    /// </summary>
    public Task<bool> CheckNowAsync(CancellationToken cancellationToken = default) =>
        CheckCoreAsync(force: true, bypassCooldown: true, cancellationToken);

    private async Task<bool> CheckCoreAsync(bool force, bool bypassCooldown, CancellationToken cancellationToken)
    {
        if (_disposed || StrictOfflineGate.IsActive())
        {
            return false;
        }

        var entered = false;
        try
        {
            await _checkGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            entered = true;
            if (_disposed || StrictOfflineGate.IsActive())
            {
                return false;
            }

            var settings = _settingsStore.Load();
            _checkForUpdates = settings.CheckForUpdates;
            _dismissedVersion = NormalizeDismissed(settings.DismissedVersion);

            if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
            {
                // Strict Offline Mode / LOCKTIER_OFFLINE=1: zero outbound network requests, including update checks.
                return false;
            }

            if (!force && !settings.CheckForUpdates)
            {
                ClearAvailableState();
                return false;
            }

            var now = _timeProvider.GetUtcNow();
            if (!force &&
                !bypassCooldown &&
                settings.LastCheckedUtc != DateTimeOffset.MinValue &&
                now - settings.LastCheckedUtc < MinimumCheckInterval)
            {
                return _isUpdateAvailable;
            }

            // Record attempt timestamp before hitting the network so rate limits, 404s, or offline restarts
            // cannot trigger retry storms against unauthenticated GitHub quotas.
            _settingsStore.Save(settings with
            {
                LastCheckedUtc = now,
            });
            _lastCheckSucceeded = false;

            using var request = new HttpRequestMessage(HttpMethod.Get, _releaseEndpoint);
            request.Headers.UserAgent.Clear();
            request.Headers.UserAgent.Add(new ProductInfoHeaderValue("LockTier", FormatVersion(_currentVersion)));
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            if (!force && !string.IsNullOrWhiteSpace(_lastEtag))
            {
                request.Headers.TryAddWithoutValidation("If-None-Match", _lastEtag);
            }

            using var response = await SendWithValidatedRedirectsAsync(
                uri =>
                {
                    var req = new HttpRequestMessage(HttpMethod.Get, uri);
                    req.Headers.UserAgent.Clear();
                    req.Headers.UserAgent.Add(new ProductInfoHeaderValue("LockTier", FormatVersion(_currentVersion)));
                    req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
                    if (!force && !string.IsNullOrWhiteSpace(_lastEtag) && uri == _releaseEndpoint)
                    {
                        req.Headers.TryAddWithoutValidation("If-None-Match", _lastEtag);
                    }

                    return req;
                },
                _releaseEndpoint,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotModified)
            {
                _lastCheckSucceeded = true;
                ClearDismissedVersionIfForced(force);
                return _isUpdateAvailable;
            }

            if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests)
            {
                return await TryCheckViaWebReleaseRedirectAsync(force, cancellationToken).ConfigureAwait(false);
            }

            if (!response.IsSuccessStatusCode)
            {
                return false;
            }

            if (response.Headers.ETag?.Tag is { Length: > 0 } etag)
            {
                _lastEtag = etag;
            }

            var json = await ReadBoundedStringAsync(response, MaxReleaseMetadataBytes, cancellationToken)
                .ConfigureAwait(false);
            if (_disposed || (!force && !_checkForUpdates))
            {
                return false;
            }

            return ApplyReleaseJson(json, force);
        }
        catch (Exception exception) when (exception is
                     HttpRequestException or TaskCanceledException or OperationCanceledException or
                     JsonException or InvalidDataException or IOException or ObjectDisposedException)
        {
            _lastCheckSucceeded = false;
            return false;
        }
        finally
        {
            if (entered)
            {
                try
                {
                    _checkGate.Release();
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }
    }

    /// <summary>Parses a stable numeric tag such as <c>v0.17</c> or <c>0.45.0</c>, rejecting prereleases.</summary>
    public static bool TryParseStableVersion(string? rawVersion, out Version version)
    {
        version = new Version(0, 0, 0, 0);
        if (string.IsNullOrWhiteSpace(rawVersion))
        {
            return false;
        }

        var trimmed = rawVersion.Trim();
        if (trimmed.StartsWith('v') || trimmed.StartsWith('V'))
        {
            trimmed = trimmed[1..].Trim();
        }

        // Ignore semver prereleases (-alpha, -rc.1, etc.).
        if (trimmed.Contains('-', StringComparison.Ordinal))
        {
            return false;
        }

        var plusIndex = trimmed.IndexOf('+', StringComparison.Ordinal);
        if (plusIndex >= 0)
        {
            trimmed = trimmed[..plusIndex];
        }

        if (!Version.TryParse(trimmed, out var parsed) || parsed.Major < 0 || parsed.Minor < 0)
        {
            return false;
        }

        version = NormalizeVersion(parsed);
        return true;
    }

    /// <summary>Compares normalized stable versions so <c>0.17</c> and <c>0.17.0</c> are equal.</summary>
    public static bool IsNewerVersion(Version candidate, Version current)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        ArgumentNullException.ThrowIfNull(current);
        return NormalizeVersion(candidate) > NormalizeVersion(current);
    }

    public static string FormatVersion(Version version)
    {
        ArgumentNullException.ThrowIfNull(version);
        var normalized = NormalizeVersion(version);
        return normalized.Revision > 0
            ? $"{normalized.Major}.{normalized.Minor}.{normalized.Build}.{normalized.Revision}"
            : $"{normalized.Major}.{normalized.Minor}.{normalized.Build}";
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _checkGate.Dispose();
        if (_ownsHttpClient)
        {
            _http.Dispose();
        }
    }

    private bool ApplyReleaseJson(string json, bool force = false)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        _lastCheckSucceeded = true;
        ClearDismissedVersionIfForced(force);
        var isDraft = root.TryGetProperty("draft", out var draftProp) && draftProp.ValueKind == JsonValueKind.True;
        var isPrerelease = root.TryGetProperty("prerelease", out var preProp) && preProp.ValueKind == JsonValueKind.True;
        if (isDraft || isPrerelease)
        {
            ClearAvailableState();
            return false;
        }

        var tagName = root.TryGetProperty("tag_name", out var tagProp) && tagProp.ValueKind == JsonValueKind.String
            ? tagProp.GetString()
            : null;
        if (!TryParseStableVersion(tagName, out var remoteVersion))
        {
            ClearAvailableState();
            return false;
        }

        if (!IsNewerVersion(remoteVersion, _currentVersion))
        {
            ClearAvailableState();
            TryCleanupStaleDownloadedInstallers();
            return false;
        }

        var formattedRemote = FormatVersion(remoteVersion);
        var dateText = root.TryGetProperty("published_at", out var pubProp) &&
                       pubProp.ValueKind == JsonValueKind.String &&
                       pubProp.TryGetDateTimeOffset(out var publishedUtc)
            ? publishedUtc.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
            : string.Empty;
        var rawBody = root.TryGetProperty("body", out var bodyProp) && bodyProp.ValueKind == JsonValueKind.String
            ? bodyProp.GetString()
            : null;
        var summary = SummarizeBody(rawBody);
        var releaseNotes = FormatReleaseNotes(rawBody);
        var htmlUrl = root.TryGetProperty("html_url", out var urlProp) &&
                      urlProp.ValueKind == JsonValueKind.String &&
                      urlProp.GetString() is { } candidateUrl &&
                      IsSafeReleaseWebUrl(candidateUrl)
            ? candidateUrl
            : DefaultReleasesPageUrl;

        _latestVersion = formattedRemote;
        _releaseDateText = dateText;
        _summaryText = summary;
        _releaseNotesText = releaseNotes;
        _releaseUrl = htmlUrl;
        _platformInstaller = ReadPlatformInstaller(root, tagName!);
        _isUpdateAvailable = (_checkForUpdates || force) &&
                             !string.Equals(_dismissedVersion, formattedRemote, StringComparison.Ordinal);

        Changed?.Invoke(this, EventArgs.Empty);
        return _isUpdateAvailable;
    }

    private static readonly HashSet<string> AllowedRedirectHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "raw.githubusercontent.com",
    };

    private static bool IsAllowedRedirectTarget(Uri initialUri, Uri targetUri)
    {
        if (!targetUri.IsAbsoluteUri)
        {
            return false;
        }

        if (!string.Equals(targetUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return AllowedRedirectHosts.Contains(targetUri.Host) ||
               string.Equals(targetUri.Host, initialUri.Host, StringComparison.OrdinalIgnoreCase);
    }

    private Task<HttpResponseMessage> SendGetWithValidatedRedirectsAsync(
        Uri initialUri,
        HttpCompletionOption completionOption,
        CancellationToken cancellationToken) =>
        SendWithValidatedRedirectsAsync(
            uri => new HttpRequestMessage(HttpMethod.Get, uri),
            initialUri,
            completionOption,
            cancellationToken);

    private async Task<HttpResponseMessage> SendWithValidatedRedirectsAsync(
        Func<Uri, HttpRequestMessage> createRequest,
        Uri initialUri,
        HttpCompletionOption completionOption,
        CancellationToken cancellationToken)
    {
        const int maxRedirects = 5;
        var currentUri = initialUri;
        for (var hop = 0; hop <= maxRedirects; hop++)
        {
            using var req = createRequest(currentUri);
            var response = await _http.SendAsync(req, completionOption, cancellationToken).ConfigureAwait(false);
            var status = (int)response.StatusCode;
            if (status is 301 or 302 or 303 or 307 or 308 && response.Headers.Location is { } location)
            {
                var nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
                response.Dispose();
                if (hop == maxRedirects || !IsAllowedRedirectTarget(initialUri, nextUri))
                {
                    throw new HttpRequestException($"Blocked unapproved redirect target '{nextUri}'.");
                }

                currentUri = nextUri;
                continue;
            }

            return response;
        }

        throw new HttpRequestException("Too many redirects while contacting update endpoint.");
    }

    private async Task<bool> TryCheckViaWebReleaseRedirectAsync(bool force, CancellationToken cancellationToken)
    {
        var latestWebUri = new Uri(DefaultReleasesPageUrl + "/latest", UriKind.Absolute);
        using var request = new HttpRequestMessage(HttpMethod.Head, latestWebUri);
        request.Headers.UserAgent.Clear();
        request.Headers.UserAgent.Add(new ProductInfoHeaderValue("LockTier", FormatVersion(_currentVersion)));

        using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        if (_disposed || (!force && !_checkForUpdates))
        {
            return false;
        }

        Uri? resolvedUri = null;
        if (response.Headers.Location is { } location)
        {
            resolvedUri = location.IsAbsoluteUri
                ? location
                : new Uri(latestWebUri, location);
        }
        else if (response.IsSuccessStatusCode && response.RequestMessage?.RequestUri is { } finalUri)
        {
            resolvedUri = finalUri;
        }

        if (resolvedUri is null)
        {
            return false;
        }

        var resolvedText = resolvedUri.AbsoluteUri;
        if (!IsSafeReleaseWebUrl(resolvedText))
        {
            return false;
        }

        var rawSegment = resolvedText[RepositoryWebPrefix.Length..];
        var separatorIndex = rawSegment.IndexOfAny(['/', '?', '#']);
        if (separatorIndex >= 0)
        {
            rawSegment = rawSegment[..separatorIndex];
        }

        var tagName = Uri.UnescapeDataString(rawSegment).Trim();
        if (ContainsPathTraversal(tagName) || !TryParseStableVersion(tagName, out var remoteVersion))
        {
            _lastCheckSucceeded = true;
            ClearDismissedVersionIfForced(force);
            ClearAvailableState();
            return false;
        }

        _lastCheckSucceeded = true;
        ClearDismissedVersionIfForced(force);
        if (!IsNewerVersion(remoteVersion, _currentVersion))
        {
            ClearAvailableState();
            TryCleanupStaleDownloadedInstallers();
            return false;
        }

        var formattedRemote = FormatVersion(remoteVersion);
        _latestVersion = formattedRemote;
        _releaseDateText = string.Empty;
        _summaryText = $"LockTier {formattedRemote}";
        _releaseNotesText = string.Empty;
        _releaseUrl = RepositoryWebPrefix + Uri.EscapeDataString(tagName);
        _platformInstaller = await TryReadPlatformInstallerFromChecksumsAsync(tagName, cancellationToken)
            .ConfigureAwait(false);
        _isUpdateAvailable = (_checkForUpdates || force) &&
                             !string.Equals(_dismissedVersion, formattedRemote, StringComparison.Ordinal);

        Changed?.Invoke(this, EventArgs.Empty);
        return _isUpdateAvailable;
    }

    private void TryCleanupStaleDownloadedInstallers()
    {
        try
        {
            var settingsDirectory = Path.GetDirectoryName(Path.GetFullPath(_settingsStore.SettingsPath));
            if (string.IsNullOrWhiteSpace(settingsDirectory))
            {
                return;
            }

            var updatesDirectory = Path.Combine(settingsDirectory, "updates");
            if (!Directory.Exists(updatesDirectory) || StorageSafety.IsReparsePointInPath(updatesDirectory))
            {
                return;
            }

            var currentExe = Environment.ProcessPath;
            foreach (var file in Directory.EnumerateFiles(updatesDirectory))
            {
                if (StorageSafety.IsReparsePointInPath(file))
                {
                    continue;
                }

                var fullPath = Path.GetFullPath(file);
                if (_activePartialPaths.ContainsKey(fullPath))
                {
                    continue;
                }

                var name = Path.GetFileName(file);
                var isStalePackage =
                    string.Equals(name, WindowsInstallerName, StringComparison.OrdinalIgnoreCase) ||
                    name.EndsWith(".partial", StringComparison.OrdinalIgnoreCase) ||
                    (name.StartsWith("LockTier-", StringComparison.OrdinalIgnoreCase) &&
                     (name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) ||
                      name.EndsWith(".deb", StringComparison.OrdinalIgnoreCase))) ||
                    (name.StartsWith("locktier-firewall_", StringComparison.OrdinalIgnoreCase) &&
                     name.EndsWith(".deb", StringComparison.OrdinalIgnoreCase));
                if (!isStalePackage)
                {
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(currentExe) &&
                    string.Equals(fullPath, Path.GetFullPath(currentExe), StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                try
                {
                    File.Delete(file);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private async Task<InstallerAsset?> TryReadPlatformInstallerFromChecksumsAsync(
        string tag,
        CancellationToken cancellationToken)
    {
        try
        {
            var checksumsUri = new Uri(
                $"{DefaultReleasesPageUrl}/download/{Uri.EscapeDataString(tag)}/SHA256SUMS.txt",
                UriKind.Absolute);
            using var response = await SendWithValidatedRedirectsAsync(
                uri =>
                {
                    var req = new HttpRequestMessage(HttpMethod.Get, uri);
                    req.Headers.UserAgent.Clear();
                    req.Headers.UserAgent.Add(new ProductInfoHeaderValue("LockTier", FormatVersion(_currentVersion)));
                    return req;
                },
                checksumsUri,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return null;
            }

            var text = await ReadBoundedStringAsync(response, MaxChecksumsBytes, cancellationToken)
                .ConfigureAwait(false);
            return ParsePlatformInstallerFromChecksums(
                text,
                tag,
                OperatingSystem.IsWindows(),
                OperatingSystem.IsLinux(),
                OperatingSystem.IsMacOS());
        }
        catch (Exception exception) when (exception is
                     HttpRequestException or TaskCanceledException or OperationCanceledException or
                     InvalidDataException or IOException or ObjectDisposedException)
        {
            return null;
        }
    }

    private static InstallerAsset? ParsePlatformInstallerFromChecksums(
        string checksumsText,
        string tag,
        bool isWindows,
        bool isLinux,
        bool isMacOS)
    {
        if (string.IsNullOrWhiteSpace(checksumsText) || ContainsPathTraversal(tag))
        {
            return null;
        }

        foreach (var rawLine in checksumsText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.StartsWith('#') || line.Length < 66)
            {
                continue;
            }

            var splitIndex = line.IndexOfAny([' ', '\t']);
            if (splitIndex != 64)
            {
                continue;
            }

            var sha256 = line[..64];
            if (!sha256.All(Uri.IsHexDigit))
            {
                continue;
            }

            var fileName = line[64..].TrimStart(' ', '\t', '*').Trim();
            var safeFileName = Path.GetFileName(fileName);
            if (string.IsNullOrWhiteSpace(safeFileName) ||
                !string.Equals(safeFileName, fileName, StringComparison.Ordinal) ||
                ContainsPathTraversal(fileName) ||
                !IsMatchingPlatformAsset(fileName, isWindows, isLinux, isMacOS))
            {
                continue;
            }

            var escapedTag = Uri.EscapeDataString(tag);
            var downloadUri = new Uri(
                $"{DefaultReleasesPageUrl}/download/{escapedTag}/{Uri.EscapeDataString(fileName)}",
                UriKind.Absolute);
            var checksumsUri = new Uri(
                $"{DefaultReleasesPageUrl}/download/{escapedTag}/{ChecksumsFileName}",
                UriKind.Absolute);
            var checksumsSigUri = new Uri(
                $"{DefaultReleasesPageUrl}/download/{escapedTag}/{ChecksumsSignatureFileName}",
                UriKind.Absolute);
            return new InstallerAsset(
                fileName,
                downloadUri,
                Size: 0,
                Sha256: sha256,
                ChecksumsUri: checksumsUri,
                ChecksumsSigUri: checksumsSigUri,
                ReleaseTag: tag);
        }

        return null;
    }

    private void ClearDismissedVersionIfForced(bool force)
    {
        if (!force)
        {
            return;
        }

        _dismissedVersion = string.Empty;
        var current = _settingsStore.Load();
        if (!string.IsNullOrEmpty(current.DismissedVersion))
        {
            _settingsStore.Save(current with { DismissedVersion = string.Empty });
        }
    }

    private void ClearAvailableState()
    {
        var changed = _isUpdateAvailable || !string.IsNullOrEmpty(_latestVersion);
        _isUpdateAvailable = false;
        _latestVersion = string.Empty;
        _releaseDateText = string.Empty;
        _summaryText = string.Empty;
        _releaseNotesText = string.Empty;
        _releaseUrl = DefaultReleasesPageUrl;
        _platformInstaller = null;
        _lastEtag = null;
        if (changed)
        {
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    internal static bool IsMatchingPlatformAsset(
        string? assetName,
        bool isWindows,
        bool isLinux,
        bool isMacOS,
        System.Runtime.InteropServices.Architecture? architecture = null)
    {
        if (string.IsNullOrWhiteSpace(assetName))
        {
            return false;
        }

        var arch = architecture ?? System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture;

        if (isWindows)
        {
            return string.Equals(assetName, WindowsInstallerName, StringComparison.Ordinal);
        }

        if (isLinux)
        {
            var debSuffix = arch == System.Runtime.InteropServices.Architecture.Arm64 ? "_arm64.deb" : "_amd64.deb";
            return assetName.StartsWith("locktier-firewall_", StringComparison.Ordinal) &&
                   assetName.EndsWith(debSuffix, StringComparison.Ordinal);
        }

        if (isMacOS)
        {
            var macSuffix = arch == System.Runtime.InteropServices.Architecture.Arm64
                ? "-osx-arm64-adhoc.zip"
                : "-osx-x64-adhoc.zip";
            return assetName.StartsWith("LockTier-", StringComparison.Ordinal) &&
                   assetName.EndsWith(macSuffix, StringComparison.Ordinal);
        }

        return false;
    }

    private static InstallerAsset? ReadPlatformInstaller(JsonElement release, string tag)
    {
        if (ContainsPathTraversal(tag) ||
            !release.TryGetProperty("assets", out var assets) ||
            assets.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        Uri? checksumsUri = null;
        Uri? checksumsSigUri = null;
        foreach (var asset in assets.EnumerateArray())
        {
            if (asset.ValueKind != JsonValueKind.Object ||
                !asset.TryGetProperty("name", out var nProp) ||
                nProp.ValueKind != JsonValueKind.String ||
                !asset.TryGetProperty("browser_download_url", out var uProp) ||
                uProp.ValueKind != JsonValueKind.String)
            {
                continue;
            }

            var name = nProp.GetString();
            var rawUrl = uProp.GetString();
            if (string.Equals(name, ChecksumsFileName, StringComparison.Ordinal))
            {
                var expected = $"{DefaultReleasesPageUrl}/download/{Uri.EscapeDataString(tag)}/{ChecksumsFileName}";
                if (IsSafeReleaseDownloadUrl(rawUrl, expected))
                {
                    checksumsUri = new Uri(expected, UriKind.Absolute);
                }
            }
            else if (string.Equals(name, ChecksumsSignatureFileName, StringComparison.Ordinal))
            {
                var expected = $"{DefaultReleasesPageUrl}/download/{Uri.EscapeDataString(tag)}/{ChecksumsSignatureFileName}";
                if (IsSafeReleaseDownloadUrl(rawUrl, expected))
                {
                    checksumsSigUri = new Uri(expected, UriKind.Absolute);
                }
            }
        }

        if (checksumsUri is null || checksumsSigUri is null)
        {
            return null;
        }

        foreach (var asset in assets.EnumerateArray())
        {
            if (asset.ValueKind != JsonValueKind.Object ||
                !asset.TryGetProperty("name", out var nameProp) ||
                nameProp.ValueKind != JsonValueKind.String ||
                nameProp.GetString() is not { } assetName ||
                ContainsPathTraversal(assetName) ||
                !IsMatchingPlatformAsset(
                    assetName,
                    OperatingSystem.IsWindows(),
                    OperatingSystem.IsLinux(),
                    OperatingSystem.IsMacOS()))
            {
                continue;
            }

            var downloadUri = new Uri(
                $"{DefaultReleasesPageUrl}/download/{Uri.EscapeDataString(tag)}/{Uri.EscapeDataString(assetName)}");
            if (!asset.TryGetProperty("browser_download_url", out var url) ||
                url.ValueKind != JsonValueKind.String ||
                !IsSafeReleaseDownloadUrl(url.GetString(), downloadUri.AbsoluteUri) ||
                !asset.TryGetProperty("size", out var length) ||
                length.ValueKind != JsonValueKind.Number ||
                !length.TryGetInt64(out var size) || size <= 0 || size > MaxInstallerBytes ||
                !asset.TryGetProperty("digest", out var digest) ||
                digest.ValueKind != JsonValueKind.String ||
                digest.GetString() is not { Length: 71 } digestText ||
                !digestText.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase) ||
                !digestText[7..].All(Uri.IsHexDigit))
            {
                return null;
            }

            return new InstallerAsset(
                assetName,
                downloadUri,
                size,
                digestText[7..],
                ChecksumsUri: checksumsUri,
                ChecksumsSigUri: checksumsSigUri,
                ReleaseTag: tag);
        }

        return null;
    }

    private const string ReleaseTagHeaderPrefix = "# locktier-release:";

    private async Task VerifySignedChecksumsForDownloadAsync(
        string expectedFileName,
        string actualSha256,
        Uri checksumsUri,
        Uri checksumsSigUri,
        string? expectedReleaseTag,
        CancellationToken cancellationToken)
    {
        using var sumsResp = await SendGetWithValidatedRedirectsAsync(checksumsUri, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        sumsResp.EnsureSuccessStatusCode();
        var sumsBytes = await ReadBoundedBytesAsync(sumsResp, MaxChecksumsBytes, cancellationToken)
            .ConfigureAwait(false);
        if (sumsBytes.Length == 0 || sumsBytes.Length > MaxChecksumsBytes)
        {
            throw new InvalidDataException("Release SHA256SUMS.txt size is out of bounds.");
        }

        using var sigResp = await SendGetWithValidatedRedirectsAsync(checksumsSigUri, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        sigResp.EnsureSuccessStatusCode();
        var sigText = await ReadBoundedStringAsync(sigResp, MaxChecksumsSignatureChars * 4, cancellationToken)
            .ConfigureAwait(false);
        if (!VerifyChecksumsSignature(sumsBytes, sigText, _pinnedSpkiBase64))
        {
            throw new InvalidDataException("Release SHA256SUMS.txt failed ECDSA P-256 signature verification.");
        }

        var text = System.Text.Encoding.UTF8.GetString(sumsBytes);
        var matched = false;
        string? signedReleaseTag = null;
        foreach (var rawLine in text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.StartsWith(ReleaseTagHeaderPrefix, StringComparison.OrdinalIgnoreCase))
            {
                var headerTag = line[ReleaseTagHeaderPrefix.Length..].Trim();
                if (signedReleaseTag is not null || string.IsNullOrWhiteSpace(headerTag))
                {
                    throw new InvalidDataException("Signed SHA256SUMS.txt contains an invalid or duplicate release tag header.");
                }

                signedReleaseTag = headerTag;
                continue;
            }

            if (line.StartsWith('#') || line.Length < 66)
            {
                continue;
            }

            var splitIndex = line.IndexOfAny([' ', '\t']);
            if (splitIndex != 64)
            {
                continue;
            }

            var sha = line[..64];
            var fileName = line[64..].TrimStart(' ', '\t', '*').Trim();
            if (string.Equals(fileName, expectedFileName, StringComparison.Ordinal))
            {
                if (!string.Equals(sha, actualSha256, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException("Downloaded installer SHA-256 does not match signed SHA256SUMS.txt.");
                }

                matched = true;
            }
        }

        if (string.IsNullOrWhiteSpace(signedReleaseTag))
        {
            throw new InvalidDataException(
                "Signed SHA256SUMS.txt is missing the required '# locktier-release:' tag header.");
        }

        if (string.IsNullOrWhiteSpace(expectedReleaseTag) ||
            !string.Equals(signedReleaseTag, expectedReleaseTag.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                $"Signed SHA256SUMS.txt release tag '{signedReleaseTag}' does not match expected release '{expectedReleaseTag}'.");
        }

        if (!matched)
        {
            throw new InvalidDataException("Signed SHA256SUMS.txt does not contain an entry for the downloaded installer.");
        }
    }

    private static bool ContainsPathTraversal(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        if (value.Contains("..", StringComparison.Ordinal) ||
            value.Contains('\\', StringComparison.Ordinal) ||
            value.Contains("%2e", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("%5c", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var unescaped = Uri.UnescapeDataString(value);
        return unescaped.Contains("..", StringComparison.Ordinal) ||
               unescaped.Contains('\\', StringComparison.Ordinal);
    }

    private static bool IsSafeReleaseWebUrl(string? candidateUrl)
    {
        if (string.IsNullOrWhiteSpace(candidateUrl) ||
            ContainsPathTraversal(candidateUrl) ||
            !candidateUrl.StartsWith(RepositoryWebPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!Uri.TryCreate(candidateUrl, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !uri.AbsoluteUri.StartsWith(RepositoryWebPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return !ContainsPathTraversal(uri.AbsolutePath);
    }

    private static bool IsSafeReleaseDownloadUrl(string? candidateUrl, string expectedUrl) =>
        !string.IsNullOrWhiteSpace(candidateUrl) &&
        !ContainsPathTraversal(candidateUrl) &&
        string.Equals(candidateUrl, expectedUrl, StringComparison.Ordinal);

    private static async Task<byte[]> ReadBoundedBytesAsync(
        HttpResponseMessage response,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentLength is long contentLength && contentLength > maxBytes)
        {
            throw new InvalidDataException($"Response body exceeded the {maxBytes}-byte limit.");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var memory = new MemoryStream();
        var buffer = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (memory.Length + read > maxBytes)
            {
                throw new InvalidDataException($"Response body exceeded the {maxBytes}-byte limit.");
            }

            memory.Write(buffer, 0, read);
        }

        return memory.ToArray();
    }

    private static async Task<string> ReadBoundedStringAsync(
        HttpResponseMessage response,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        var bytes = await ReadBoundedBytesAsync(response, maxBytes, cancellationToken).ConfigureAwait(false);
        return System.Text.Encoding.UTF8.GetString(bytes);
    }

    private static Version NormalizeVersion(Version version) => new(
        Math.Max(0, version.Major),
        Math.Max(0, version.Minor),
        version.Build >= 0 ? version.Build : 0,
        version.Revision >= 0 ? version.Revision : 0);

    private static string NormalizeDismissed(string? version) =>
        TryParseStableVersion(version, out var parsed) ? FormatVersion(parsed) : string.Empty;

    private static string SummarizeBody(string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return string.Empty;
        }

        foreach (var rawLine in body.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim().TrimStart('#', '-', '*', '>').Trim();
            if (string.IsNullOrWhiteSpace(line) ||
                line.StartsWith("Released:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            const int maxLength = 200;
            return line.Length <= maxLength
                ? line
                : line[..(maxLength - 3)].TrimEnd() + "...";
        }

        return string.Empty;
    }

    private static string FormatReleaseNotes(string? body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return string.Empty;
        }

        const int maxBullets = 6;
        const int maxBulletLength = 190;
        const int maxTotalLength = 1600;
        var items = new List<string>();
        var bulletCount = 0;

        foreach (var rawLine in body.Split(['\r', '\n']))
        {
            var isIndented = rawLine.StartsWith("  ", StringComparison.Ordinal) ||
                             rawLine.StartsWith('\t');
            var trimmed = rawLine.Trim();
            if (string.IsNullOrWhiteSpace(trimmed))
            {
                continue;
            }

            if (trimmed.StartsWith("---", StringComparison.Ordinal) ||
                trimmed.StartsWith("***", StringComparison.Ordinal))
            {
                continue;
            }

            var isBullet = trimmed.StartsWith("- ", StringComparison.Ordinal) ||
                           trimmed.StartsWith("* ", StringComparison.Ordinal);
            if (isIndented && isBullet)
            {
                continue;
            }

            if (trimmed.StartsWith('#'))
            {
                var heading = StripIssueRefs(StripMarkdownLinks(trimmed.TrimStart('#').Trim())).Trim();
                if (heading.StartsWith("Downloads", StringComparison.OrdinalIgnoreCase) ||
                    heading.StartsWith("Assets", StringComparison.OrdinalIgnoreCase) ||
                    heading.StartsWith("Checksums", StringComparison.OrdinalIgnoreCase) ||
                    heading.StartsWith("SHA-256", StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                if (items.Count == 0 &&
                    (heading.StartsWith("LockTier ", StringComparison.OrdinalIgnoreCase) ||
                     heading.Equals("What's New", StringComparison.OrdinalIgnoreCase) ||
                     heading.Equals("Highlights", StringComparison.OrdinalIgnoreCase) ||
                     heading.Equals("Release Notes", StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(heading))
                {
                    items.Add(heading);
                }

                continue;
            }

            var text = isBullet
                ? trimmed[2..].Trim()
                : trimmed.StartsWith("> ", StringComparison.Ordinal)
                    ? trimmed[2..].Trim()
                    : trimmed;

            text = text.Replace("**", string.Empty, StringComparison.Ordinal)
                       .Replace("__", string.Empty, StringComparison.Ordinal)
                       .Replace("`", string.Empty, StringComparison.Ordinal);
            text = StripMarkdownLinks(text);
            text = StripIssueRefs(text);
            if (isBullet && text.EndsWith(':'))
            {
                text = text[..^1].TrimEnd();
            }

            if (string.IsNullOrWhiteSpace(text))
            {
                continue;
            }

            if (isBullet)
            {
                if (bulletCount >= maxBullets)
                {
                    continue;
                }

                text = ShortenBullet(text, maxBulletLength);
                items.Add("• " + text);
                bulletCount++;
            }
            else
            {
                items.Add(ShortenBullet(text, maxBulletLength));
            }
        }

        if (items.Count == 0)
        {
            return string.Empty;
        }

        var separator = items.Any(item => item.Length > 85)
            ? Environment.NewLine + Environment.NewLine
            : Environment.NewLine;
        var joined = string.Join(separator, items);
        return joined.Length <= maxTotalLength
            ? joined
            : joined[..(maxTotalLength - 1)].TrimEnd() + "…";
    }

    private static string ShortenBullet(string text, int maxLength)
    {
        if (text.Length <= maxLength)
        {
            return text;
        }

        var sentenceEnd = text.IndexOf(". ", 50, StringComparison.Ordinal);
        if (sentenceEnd >= 50 && sentenceEnd < maxLength)
        {
            return text[..(sentenceEnd + 1)];
        }

        var cut = text.LastIndexOf(' ', maxLength - 1);
        return (cut > 40 ? text[..cut] : text[..(maxLength - 1)]).TrimEnd(' ', ',', ';') + "…";
    }

    private static string StripMarkdownLinks(string text)
    {
        if (!text.Contains('[', StringComparison.Ordinal))
        {
            return text;
        }

        var sb = new System.Text.StringBuilder(text.Length);
        var i = 0;
        while (i < text.Length)
        {
            if (text[i] == '[')
            {
                var closeBracket = text.IndexOf("](", i + 1, StringComparison.Ordinal);
                if (closeBracket > i + 1)
                {
                    var closeParen = text.IndexOf(')', closeBracket + 2);
                    if (closeParen > closeBracket + 2)
                    {
                        sb.Append(text, i + 1, closeBracket - i - 1);
                        i = closeParen + 1;
                        continue;
                    }
                }
            }

            sb.Append(text[i]);
            i++;
        }

        return sb.ToString();
    }

    private static string StripIssueRefs(string text)
    {
        var result = text;
        while (true)
        {
            var start = result.IndexOf(" (#", StringComparison.Ordinal);
            if (start < 0)
            {
                break;
            }

            var end = result.IndexOf(')', start + 3);
            if (end < 0)
            {
                break;
            }

            var validRef = true;
            for (var k = start + 2; k < end; k++)
            {
                var c = result[k];
                if (!char.IsAsciiDigit(c) && c != '#' && c != ',' && c != ' ')
                {
                    validRef = false;
                    break;
                }
            }

            if (!validRef)
            {
                break;
            }

            result = string.Concat(result.AsSpan(0, start), result.AsSpan(end + 1));
        }

        return result.Trim();
    }
}
