// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Contracts;

namespace LockTier.Presentation.Scanning;

/// <summary>
/// Zero-API-key dependency vulnerability scanner using OSV.dev (<c>https://api.osv.dev/v1/querybatch</c>).
/// Parses <c>package-lock.json</c>, <c>Cargo.lock</c>, <c>packages.lock.json</c>, <c>requirements*.txt</c>, and <c>go.sum</c>.
/// Sends ONLY package name, ecosystem, and version when online; strictly honors LOCKTIER_OFFLINE=1 and MDM ForceStrictOffline.
/// </summary>
public sealed class OsvDependencyScanner : IDisposable
{
    public const string DefaultBatchEndpoint = "https://api.osv.dev/v1/querybatch";
    public const string DefaultVulnEndpointBase = "https://api.osv.dev/v1/vulns/";
    public const int MaxResponseBytes = 4 * 1024 * 1024;
    private const int BatchSize = 100;
    private const int MaxPackagesPerScan = 2000;
    private const int MaxPaginationRounds = 10;
    private const int MaxHydrationConcurrency = 4;
    private const int MaxHydratedVulnsPerScan = 200;

    private static readonly Regex RequirementsLineRx = new(
        @"^\s*(?<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*\[[^\]]+\])?\s*==\s*(?<ver>[A-Za-z0-9.+_-]+)",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex CargoNameRx = new(
        @"^\s*name\s*=\s*""(?<val>[^""]+)""",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex CargoVerRx = new(
        @"^\s*version\s*=\s*""(?<val>[^""]+)""",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex CargoSourceRx = new(
        @"^\s*source\s*=\s*""(?<val>[^""]+)""",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly string _endpoint;
    private readonly string _vulnEndpointBase;
    private readonly Func<bool> _isOffline;

    public OsvDependencyScanner(
        HttpMessageHandler? handler = null,
        string? endpoint = null,
        Func<bool>? isOfflineCheck = null)
    {
        _endpoint = string.IsNullOrWhiteSpace(endpoint) ? DefaultBatchEndpoint : endpoint.Trim();
        _vulnEndpointBase = DeriveVulnEndpointBase(_endpoint);
        _isOffline = isOfflineCheck ?? (() => StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive());
        if (handler is not null)
        {
            _http = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(10) };
        }
        else
        {
            var socketsHandler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                ConnectTimeout = TimeSpan.FromSeconds(5),
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            };
            _http = new HttpClient(socketsHandler, disposeHandler: true) { Timeout = TimeSpan.FromSeconds(10) };
        }
        _ownsHttp = true;
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("LockTier-DeepScanner/1.5");
    }

    public sealed record ParsedPackage(string Ecosystem, string Name, string Version, string LockfilePath);

    public sealed record OsvScanReport(
        int LockfilesParsed,
        int PackagesParsed,
        bool SkippedOffline,
        IReadOnlyList<OsvVulnerabilityInfo> Vulnerabilities,
        string Summary,
        bool HasError = false,
        string? ErrorMessage = null);

    public async Task<OsvScanReport> ScanPathAsync(string targetPath, CancellationToken ct = default)
    {
        var lockfiles = DiscoverLockfiles(targetPath);
        if (lockfiles.Count == 0)
        {
            return new OsvScanReport(0, 0, false, Array.Empty<OsvVulnerabilityInfo>(), "No supported lockfiles found.");
        }

        var packages = new List<ParsedPackage>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var lf in lockfiles)
        {
            foreach (var pkg in ParseLockfile(lf))
            {
                if (packages.Count >= MaxPackagesPerScan)
                {
                    break;
                }

                var key = $"{pkg.Ecosystem}|{pkg.Name}|{pkg.Version}";
                if (seen.Add(key))
                {
                    packages.Add(pkg);
                }
            }
        }

        if (packages.Count == 0)
        {
            return new OsvScanReport(lockfiles.Count, 0, false, Array.Empty<OsvVulnerabilityInfo>(), "Lockfiles contained no pinned package versions.");
        }

        if (_isOffline())
        {
            return new OsvScanReport(
                lockfiles.Count,
                packages.Count,
                SkippedOffline: true,
                Array.Empty<OsvVulnerabilityInfo>(),
                $"Parsed {packages.Count} packages from {lockfiles.Count} lockfile(s), but OSV.dev query was skipped (Strict Offline mode active).");
        }

        var rawMatches = new List<(ParsedPackage Pkg, string Id, string? Summary, string? Severity, string? FixedVer, string? Range, bool NeedsHydration)>();
        var seenMatches = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var errors = new List<string>();

        for (var offset = 0; offset < packages.Count; offset += BatchSize)
        {
            ct.ThrowIfCancellationRequested();
            var pending = packages
                .Skip(offset)
                .Take(BatchSize)
                .Select(p => (Pkg: p, PageToken: (string?)null))
                .ToList();

            for (var round = 0; round < MaxPaginationRounds && pending.Count > 0; round++)
            {
                ct.ThrowIfCancellationRequested();
                var queries = pending.Select(item =>
                {
                    var q = new Dictionary<string, object?>
                    {
                        ["version"] = item.Pkg.Version,
                        ["package"] = new { name = item.Pkg.Name, ecosystem = item.Pkg.Ecosystem },
                    };
                    if (!string.IsNullOrWhiteSpace(item.PageToken))
                    {
                        q["page_token"] = item.PageToken;
                    }
                    return q;
                }).ToArray();

                var nextPending = new List<(ParsedPackage Pkg, string? PageToken)>();
                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Post, _endpoint)
                    {
                        Content = new StringContent(JsonSerializer.Serialize(new { queries }), Encoding.UTF8, "application/json"),
                    };
                    using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                    if (!resp.IsSuccessStatusCode)
                    {
                        errors.Add($"OSV.dev querybatch returned HTTP {(int)resp.StatusCode}");
                        break;
                    }

                    var body = await ReadBoundedUtf8Async(resp.Content, MaxResponseBytes, ct).ConfigureAwait(false);
                    using var doc = JsonDocument.Parse(body);
                    if (!doc.RootElement.TryGetProperty("results", out var resultsEl) ||
                        resultsEl.ValueKind != JsonValueKind.Array)
                    {
                        errors.Add("OSV.dev querybatch returned an unexpected JSON payload.");
                        break;
                    }

                    var idx = 0;
                    foreach (var resItem in resultsEl.EnumerateArray())
                    {
                        if (idx >= pending.Count)
                        {
                            break;
                        }

                        var current = pending[idx++];
                        if (resItem.ValueKind != JsonValueKind.Object)
                        {
                            continue;
                        }

                        if (resItem.TryGetProperty("vulns", out var vulnsEl) &&
                            vulnsEl.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var vuln in vulnsEl.EnumerateArray())
                            {
                                var id = vuln.TryGetProperty("id", out var idEl) && idEl.ValueKind == JsonValueKind.String
                                    ? idEl.GetString()?.Trim()
                                    : null;
                                if (string.IsNullOrWhiteSpace(id))
                                {
                                    id = "OSV-UNKNOWN";
                                }

                                var dedupeKey = $"{current.Pkg.Ecosystem}|{current.Pkg.Name}|{current.Pkg.Version}|{id}";
                                if (!seenMatches.Add(dedupeKey))
                                {
                                    continue;
                                }

                                var hasSummary = vuln.TryGetProperty("summary", out var sumEl) && sumEl.ValueKind == JsonValueKind.String;
                                var hasAffected = vuln.TryGetProperty("affected", out var affEl) && affEl.ValueKind == JsonValueKind.Array;
                                var hasSeverity = (vuln.TryGetProperty("database_specific", out var dbEl) && dbEl.ValueKind == JsonValueKind.Object) ||
                                                  (vuln.TryGetProperty("severity", out var sevEl) && sevEl.ValueKind == JsonValueKind.Array);

                                if (hasSummary || hasAffected || hasSeverity)
                                {
                                    var summary = hasSummary
                                        ? (sumEl.GetString() ?? "Known vulnerability reported by OSV.dev.")
                                        : "Known vulnerability reported by OSV.dev.";
                                    var severity = ExtractSeverity(vuln);
                                    var (fixedVer, range) = ExtractAffectedInfo(vuln, current.Pkg.Name, current.Pkg.Ecosystem);
                                    rawMatches.Add((current.Pkg, id, summary, severity, fixedVer, range, false));
                                }
                                else
                                {
                                    rawMatches.Add((current.Pkg, id, null, null, null, null, true));
                                }
                            }
                        }

                        if (resItem.TryGetProperty("next_page_token", out var nextTokenEl) &&
                            nextTokenEl.ValueKind == JsonValueKind.String)
                        {
                            var nextToken = nextTokenEl.GetString()?.Trim();
                            if (!string.IsNullOrWhiteSpace(nextToken))
                            {
                                nextPending.Add((current.Pkg, nextToken));
                            }
                        }
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException or InvalidDataException)
                {
                    errors.Add($"OSV.dev query failed ({ex.Message})");
                    break;
                }

                pending = nextPending;
            }
        }

        // Hydrate minimal batch vuln entries via bounded concurrent GET /v1/vulns/{id}
        var idsToHydrate = rawMatches
            .Where(m => m.NeedsHydration && !string.Equals(m.Id, "OSV-UNKNOWN", StringComparison.OrdinalIgnoreCase))
            .Select(m => m.Id)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(MaxHydratedVulnsPerScan)
            .ToList();

        var hydratedMap = new ConcurrentDictionary<string, (string Summary, string Severity, JsonElement VulnElement)>(StringComparer.OrdinalIgnoreCase);
        if (idsToHydrate.Count > 0)
        {
            using var gate = new SemaphoreSlim(MaxHydrationConcurrency, MaxHydrationConcurrency);
            var hydrationErrors = new ConcurrentBag<string>();
            var tasks = idsToHydrate.Select(async vulnId =>
            {
                await gate.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    var url = _vulnEndpointBase + Uri.EscapeDataString(vulnId);
                    using var req = new HttpRequestMessage(HttpMethod.Get, url);
                    using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                    if (!resp.IsSuccessStatusCode)
                    {
                        hydrationErrors.Add($"OSV.dev vuln hydration for {vulnId} returned HTTP {(int)resp.StatusCode}");
                        return;
                    }

                    var body = await ReadBoundedUtf8Async(resp.Content, MaxResponseBytes, ct).ConfigureAwait(false);
                    using var doc = JsonDocument.Parse(body);
                    var root = doc.RootElement;
                    if (root.ValueKind != JsonValueKind.Object)
                    {
                        return;
                    }

                    var summary = root.TryGetProperty("summary", out var sumEl) && sumEl.ValueKind == JsonValueKind.String
                        ? sumEl.GetString()
                        : null;
                    if (string.IsNullOrWhiteSpace(summary) &&
                        root.TryGetProperty("details", out var detEl) &&
                        detEl.ValueKind == JsonValueKind.String)
                    {
                        var det = detEl.GetString()?.Trim();
                        if (!string.IsNullOrWhiteSpace(det))
                        {
                            summary = det.Length <= 240 ? det : det[..240] + "…";
                        }
                    }

                    var severity = ExtractSeverity(root);
                    hydratedMap[vulnId] = (
                        string.IsNullOrWhiteSpace(summary) ? "Known vulnerability reported by OSV.dev." : summary!,
                        severity,
                        root.Clone());
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException or InvalidDataException)
                {
                    hydrationErrors.Add($"OSV.dev vuln hydration for {vulnId} failed ({ex.Message})");
                }
                finally
                {
                    gate.Release();
                }
            }).ToArray();

            await Task.WhenAll(tasks).ConfigureAwait(false);
            foreach (var err in hydrationErrors)
            {
                errors.Add(err);
            }
        }

        var findings = new List<OsvVulnerabilityInfo>(rawMatches.Count);
        foreach (var m in rawMatches)
        {
            var summary = m.Summary ?? "Known vulnerability reported by OSV.dev.";
            var severity = m.Severity ?? "HIGH";
            var fixedVer = m.FixedVer;
            var range = m.Range;
            if (m.NeedsHydration && hydratedMap.TryGetValue(m.Id, out var hydrated))
            {
                summary = hydrated.Summary;
                severity = hydrated.Severity;
                (fixedVer, range) = ExtractAffectedInfo(hydrated.VulnElement, m.Pkg.Name, m.Pkg.Ecosystem);
            }

            findings.Add(new OsvVulnerabilityInfo(
                PackageName: m.Pkg.Name,
                PackageVersion: m.Pkg.Version,
                Ecosystem: m.Pkg.Ecosystem,
                LockfilePath: m.Pkg.LockfilePath,
                VulnerabilityId: m.Id,
                Severity: severity,
                Summary: summary,
                FixedVersion: fixedVer,
                AffectedRange: range));
        }

        var hasError = errors.Count > 0;
        var errorMessage = hasError ? string.Join("; ", errors.Distinct(StringComparer.Ordinal)) : null;
        var reportSummary = hasError
            ? findings.Count == 0
                ? $"OSV.dev dependency scan failed across {packages.Count} dependencies ({lockfiles.Count} lockfile(s)): {errorMessage}"
                : $"Found {findings.Count} known vulnerability match(es) across {packages.Count} dependencies ({lockfiles.Count} lockfile(s)), with partial OSV.dev errors: {errorMessage}"
            : findings.Count == 0
                ? $"Scanned {packages.Count} dependencies across {lockfiles.Count} lockfile(s) via OSV.dev: 0 known vulnerabilities."
                : $"Found {findings.Count} known vulnerability match(es) across {packages.Count} dependencies ({lockfiles.Count} lockfile(s)).";

        return new OsvScanReport(lockfiles.Count, packages.Count, false, findings, reportSummary, hasError, errorMessage);
    }

    public static IReadOnlyList<string> DiscoverLockfiles(string targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath) ||
            LockTier.Core.RuntimeGuards.RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(targetPath))
        {
            return Array.Empty<string>();
        }

        var full = Path.GetFullPath(targetPath);
        if (PathSafety.IsReparsePointInPath(full))
        {
            return Array.Empty<string>();
        }

        if (File.Exists(full))
        {
            return IsSupportedLockfileName(Path.GetFileName(full)) ? [full] : Array.Empty<string>();
        }

        if (!Directory.Exists(full))
        {
            return Array.Empty<string>();
        }

        var found = new List<string>();
        var queue = new Queue<(string Dir, int Depth)>();
        queue.Enqueue((full, 0));

        while (queue.Count > 0 && found.Count < 32)
        {
            var (dir, depth) = queue.Dequeue();
            if (depth > 4)
            {
                continue;
            }

            try
            {
                foreach (var file in Directory.EnumerateFiles(dir))
                {
                    if (IsSupportedLockfileName(Path.GetFileName(file)) && !PathSafety.IsReparsePointInPath(file))
                    {
                        found.Add(file);
                    }
                }

                foreach (var sub in Directory.EnumerateDirectories(dir))
                {
                    var name = Path.GetFileName(sub);
                    if (name is "node_modules" or ".git" or "bin" or "obj" or "target" or ".venv" or "venv")
                    {
                        continue;
                    }

                    if (!PathSafety.IsReparsePointInPath(sub))
                    {
                        queue.Enqueue((sub, depth + 1));
                    }
                }
            }
            catch
            {
            }
        }

        return found;
    }

    public static bool IsSupportedLockfileName(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        return name.Equals("package-lock.json", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Cargo.lock", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("packages.lock.json", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("go.sum", StringComparison.OrdinalIgnoreCase) ||
               (name.StartsWith("requirements", StringComparison.OrdinalIgnoreCase) &&
                name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase));
    }

    public static IReadOnlyList<ParsedPackage> ParseLockfile(string lockfilePath)
    {
        var name = Path.GetFileName(lockfilePath);
        try
        {
            if (LockTier.Core.RuntimeGuards.RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(lockfilePath) ||
                StorageSafety.IsReparsePointInPath(lockfilePath))
            {
                return Array.Empty<ParsedPackage>();
            }

            var stream = LockTier.Core.RuntimeGuards.RuntimeGuardFileSafety.TryOpenSafeReadStream(lockfilePath, maxBytes: 32 * 1024 * 1024, allowEmpty: false);
            if (stream is null)
            {
                return Array.Empty<ParsedPackage>();
            }

            using (stream)
            {
                if (stream.CanSeek && (stream.Length <= 0 || stream.Length > 32 * 1024 * 1024))
                {
                    return Array.Empty<ParsedPackage>();
                }

                if (name.Equals("package-lock.json", StringComparison.OrdinalIgnoreCase))
                {
                    return ParseNpmPackageLock(stream, lockfilePath);
                }

                if (name.Equals("Cargo.lock", StringComparison.OrdinalIgnoreCase))
                {
                    return ParseCargoLock(stream, lockfilePath);
                }

                if (name.Equals("packages.lock.json", StringComparison.OrdinalIgnoreCase))
                {
                    return ParseNuGetLock(stream, lockfilePath);
                }

                if (name.Equals("go.sum", StringComparison.OrdinalIgnoreCase))
                {
                    return ParseGoSum(stream, lockfilePath);
                }

                if (name.StartsWith("requirements", StringComparison.OrdinalIgnoreCase) &&
                    name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
                {
                    return ParseRequirementsTxt(stream, lockfilePath);
                }
            }
        }
        catch
        {
        }

        return Array.Empty<ParsedPackage>();
    }

    private static List<ParsedPackage> ParseNpmPackageLock(Stream stream, string path)
    {
        var list = new List<ParsedPackage>();
        using var doc = JsonDocument.Parse(stream);
        var root = doc.RootElement;
        if (root.TryGetProperty("packages", out var packagesEl) && packagesEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in packagesEl.EnumerateObject())
            {
                if (string.IsNullOrEmpty(prop.Name) || prop.Value.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                // Skip workspace symlinks (link: true) and local workspace definitions outside node_modules/
                if (prop.Value.TryGetProperty("link", out var linkEl) && linkEl.ValueKind == JsonValueKind.True)
                {
                    continue;
                }

                var nmIdx = prop.Name.LastIndexOf("node_modules/", StringComparison.OrdinalIgnoreCase);
                if (nmIdx < 0)
                {
                    continue;
                }

                var pkgName = prop.Name[(nmIdx + "node_modules/".Length)..];
                if (prop.Value.TryGetProperty("version", out var verEl) &&
                    verEl.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrWhiteSpace(pkgName))
                {
                    var ver = verEl.GetString()?.Trim();
                    if (!string.IsNullOrWhiteSpace(ver))
                    {
                        list.Add(new ParsedPackage("npm", pkgName, ver, path));
                    }
                }
            }
        }
        else if (root.TryGetProperty("dependencies", out var depsEl) && depsEl.ValueKind == JsonValueKind.Object)
        {
            ParseNpmV1DependenciesRecursive(depsEl, path, list, depth: 0);
        }

        return list;
    }

    private static void ParseNpmV1DependenciesRecursive(
        JsonElement depsEl,
        string path,
        List<ParsedPackage> list,
        int depth)
    {
        if (depth > 32 || list.Count >= MaxPackagesPerScan)
        {
            return;
        }

        foreach (var prop in depsEl.EnumerateObject())
        {
            if (list.Count >= MaxPackagesPerScan)
            {
                break;
            }

            if (prop.Value.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            if (prop.Value.TryGetProperty("version", out var verEl) &&
                verEl.ValueKind == JsonValueKind.String)
            {
                var ver = verEl.GetString()?.Trim();
                if (!string.IsNullOrWhiteSpace(ver) &&
                    !ver.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
                {
                    list.Add(new ParsedPackage("npm", prop.Name, ver, path));
                }
            }

            if (prop.Value.TryGetProperty("dependencies", out var nestedEl) &&
                nestedEl.ValueKind == JsonValueKind.Object)
            {
                ParseNpmV1DependenciesRecursive(nestedEl, path, list, depth + 1);
            }
        }
    }

    private static List<ParsedPackage> ParseCargoLock(Stream stream, string path)
    {
        var list = new List<ParsedPackage>();
        string? currentName = null;
        string? currentVer = null;
        string? currentSource = null;

        void FlushCurrent()
        {
            if (!string.IsNullOrWhiteSpace(currentName) &&
                !string.IsNullOrWhiteSpace(currentVer) &&
                !string.IsNullOrWhiteSpace(currentSource) &&
                currentSource.StartsWith("registry+", StringComparison.OrdinalIgnoreCase))
            {
                list.Add(new ParsedPackage("crates.io", currentName, currentVer, path));
            }
        }

        using var reader = new StreamReader(stream, leaveOpen: true);
        while (reader.ReadLine() is { } rawLine)
        {
            var line = rawLine.Trim();
            if (line == "[[package]]")
            {
                FlushCurrent();
                currentName = null;
                currentVer = null;
                currentSource = null;
                continue;
            }

            var nm = CargoNameRx.Match(line);
            if (nm.Success)
            {
                currentName = nm.Groups["val"].Value.Trim();
                continue;
            }

            var vm = CargoVerRx.Match(line);
            if (vm.Success)
            {
                currentVer = vm.Groups["val"].Value.Trim();
                continue;
            }

            var sm = CargoSourceRx.Match(line);
            if (sm.Success)
            {
                currentSource = sm.Groups["val"].Value.Trim();
            }
        }

        FlushCurrent();
        return list;
    }

    private static List<ParsedPackage> ParseNuGetLock(Stream stream, string path)
    {
        var list = new List<ParsedPackage>();
        using var doc = JsonDocument.Parse(stream);
        if (!doc.RootElement.TryGetProperty("dependencies", out var depsEl) ||
            depsEl.ValueKind != JsonValueKind.Object)
        {
            return list;
        }

        foreach (var tfm in depsEl.EnumerateObject())
        {
            if (tfm.Value.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            foreach (var pkg in tfm.Value.EnumerateObject())
            {
                if (pkg.Value.ValueKind == JsonValueKind.Object &&
                    pkg.Value.TryGetProperty("resolved", out var resEl) &&
                    resEl.ValueKind == JsonValueKind.String)
                {
                    var ver = resEl.GetString()?.Trim();
                    if (!string.IsNullOrWhiteSpace(ver))
                    {
                        list.Add(new ParsedPackage("NuGet", pkg.Name, ver, path));
                    }
                }
            }
        }

        return list;
    }

    private static List<ParsedPackage> ParseRequirementsTxt(Stream stream, string path)
    {
        var list = new List<ParsedPackage>();
        using var reader = new StreamReader(stream, leaveOpen: true);
        while (reader.ReadLine() is { } line)
        {
            if (string.IsNullOrWhiteSpace(line) || line.TrimStart().StartsWith('#'))
            {
                continue;
            }

            var match = RequirementsLineRx.Match(line);
            if (match.Success)
            {
                list.Add(new ParsedPackage("PyPI", match.Groups["name"].Value, match.Groups["ver"].Value, path));
            }
        }

        return list;
    }

    private static List<ParsedPackage> ParseGoSum(Stream stream, string path)
    {
        var list = new List<ParsedPackage>();
        using var reader = new StreamReader(stream, leaveOpen: true);
        while (reader.ReadLine() is { } line)
        {
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
            {
                continue;
            }

            var module = parts[0].Trim();
            var ver = parts[1].Trim();
            if (ver.EndsWith("/go.mod", StringComparison.Ordinal))
            {
                ver = ver[..^"/go.mod".Length];
            }

            ver = ver.TrimStart('v');
            if (!string.IsNullOrWhiteSpace(module) && !string.IsNullOrWhiteSpace(ver))
            {
                list.Add(new ParsedPackage("Go", module, ver, path));
            }
        }

        return list;
    }

    private static string ExtractSeverity(JsonElement vuln)
    {
        if (vuln.TryGetProperty("database_specific", out var dbSpec) &&
            dbSpec.ValueKind == JsonValueKind.Object &&
            dbSpec.TryGetProperty("severity", out var sevEl) &&
            sevEl.ValueKind == JsonValueKind.String)
        {
            return sevEl.GetString()!.Trim().ToUpperInvariant();
        }

        if (vuln.TryGetProperty("severity", out var sevArr) &&
            sevArr.ValueKind == JsonValueKind.Array &&
            sevArr.GetArrayLength() > 0)
        {
            var first = sevArr[0];
            if (first.TryGetProperty("score", out var scoreEl) && scoreEl.ValueKind == JsonValueKind.String)
            {
                return scoreEl.GetString() ?? "HIGH";
            }
        }

        return "HIGH";
    }

    internal static (string? FixedVersion, string? AffectedRange) ExtractAffectedInfo(
        JsonElement vuln,
        string? packageName = null,
        string? ecosystem = null)
    {
        if (!vuln.TryGetProperty("affected", out var affArr) || affArr.ValueKind != JsonValueKind.Array)
        {
            return (null, null);
        }

        var hasTargetPackage = !string.IsNullOrWhiteSpace(packageName);
        var hasAnyPackageObject = false;

        string? matchedFixed = null;
        string? matchedIntro = null;
        string? fallbackFixed = null;
        string? fallbackIntro = null;

        foreach (var aff in affArr.EnumerateArray())
        {
            if (aff.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            var hasPkgObj = aff.TryGetProperty("package", out var pkgEl) && pkgEl.ValueKind == JsonValueKind.Object;
            if (hasPkgObj)
            {
                hasAnyPackageObject = true;
            }

            if (hasTargetPackage)
            {
                if (hasPkgObj)
                {
                    if (!AffectedPackageMatches(pkgEl, packageName!, ecosystem))
                    {
                        continue;
                    }

                    ExtractRangeEvents(aff, ref matchedIntro, ref matchedFixed);
                }
                else
                {
                    ExtractRangeEvents(aff, ref fallbackIntro, ref fallbackFixed);
                }
            }
            else
            {
                ExtractRangeEvents(aff, ref matchedIntro, ref matchedFixed);
            }
        }

        var useFallback = hasTargetPackage && matchedIntro is null && matchedFixed is null && !hasAnyPackageObject;
        var introduced = useFallback ? fallbackIntro : matchedIntro;
        var fixedVer = useFallback ? fallbackFixed : matchedFixed;

        var affectedRange = introduced is not null && fixedVer is not null
            ? $">={introduced}, <{fixedVer}"
            : introduced is not null
                ? $">={introduced}"
                : null;
        return (fixedVer, affectedRange);
    }

    private static void ExtractRangeEvents(JsonElement aff, ref string? introduced, ref string? fixedVer)
    {
        if (!aff.TryGetProperty("ranges", out var ranges) || ranges.ValueKind != JsonValueKind.Array)
        {
            return;
        }

        foreach (var range in ranges.EnumerateArray())
        {
            if (!range.TryGetProperty("events", out var events) || events.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (var ev in events.EnumerateArray())
            {
                if (introduced is null &&
                    ev.TryGetProperty("introduced", out var introEl) &&
                    introEl.ValueKind == JsonValueKind.String)
                {
                    introduced = introEl.GetString();
                }

                if (fixedVer is null &&
                    ev.TryGetProperty("fixed", out var fixEl) &&
                    fixEl.ValueKind == JsonValueKind.String)
                {
                    fixedVer = fixEl.GetString();
                }
            }
        }
    }

    private static bool AffectedPackageMatches(JsonElement pkgEl, string targetName, string? targetEcosystem)
    {
        var affName = pkgEl.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String
            ? nameEl.GetString()?.Trim()
            : null;
        if (string.IsNullOrWhiteSpace(affName))
        {
            return false;
        }

        var affEco = pkgEl.TryGetProperty("ecosystem", out var ecoEl) && ecoEl.ValueKind == JsonValueKind.String
            ? ecoEl.GetString()?.Trim()
            : null;
        if (!string.IsNullOrWhiteSpace(targetEcosystem) &&
            !string.IsNullOrWhiteSpace(affEco) &&
            !string.Equals(affEco, targetEcosystem.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var effectiveEco = !string.IsNullOrWhiteSpace(targetEcosystem) ? targetEcosystem : affEco;
        return string.Equals(
            NormalizeOsvPackageName(affName, effectiveEco),
            NormalizeOsvPackageName(targetName, effectiveEco),
            StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeOsvPackageName(string name, string? ecosystem)
    {
        var trimmed = name.Trim();
        if (string.Equals(ecosystem?.Trim(), "PyPI", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed.Replace('_', '-').Replace('.', '-');
        }

        return trimmed;
    }

    private static string DeriveVulnEndpointBase(string batchEndpoint)
    {
        if (batchEndpoint.EndsWith("/querybatch", StringComparison.OrdinalIgnoreCase))
        {
            return batchEndpoint[..^"/querybatch".Length] + "/vulns/";
        }

        return DefaultVulnEndpointBase;
    }

    private static async Task<string> ReadBoundedUtf8Async(HttpContent content, int maxBytes, CancellationToken ct)
    {
        if (content.Headers.ContentLength is long len && len > maxBytes)
        {
            throw new InvalidDataException($"Response exceeded {maxBytes} byte safety limit.");
        }

        await using var stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[16384];
        var total = 0;
        while (true)
        {
            var toRead = Math.Min(buffer.Length, (maxBytes - total) + 1);
            var read = await stream.ReadAsync(buffer.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > maxBytes)
            {
                throw new InvalidDataException($"Response exceeded {maxBytes} byte safety limit.");
            }

            ms.Write(buffer, 0, read);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    public void Dispose()
    {
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }
}
