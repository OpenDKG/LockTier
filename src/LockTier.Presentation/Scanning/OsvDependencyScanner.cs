// SPDX-License-Identifier: GPL-3.0-or-later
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
    private const int BatchSize = 100;
    private const int MaxPackagesPerScan = 2000;

    private static readonly Regex RequirementsLineRx = new(
        @"^\s*(?<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*(?<ver>[A-Za-z0-9.+_-]+)",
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

    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly string _endpoint;
    private readonly Func<bool> _isOffline;

    public OsvDependencyScanner(
        HttpMessageHandler? handler = null,
        string? endpoint = null,
        Func<bool>? isOfflineCheck = null)
    {
        _endpoint = string.IsNullOrWhiteSpace(endpoint) ? DefaultBatchEndpoint : endpoint.Trim();
        _isOffline = isOfflineCheck ?? StrictOfflineGate.IsActive;
        _http = handler is not null
            ? new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(10) }
            : new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        _ownsHttp = true;
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("LockTier-DeepScanner/1.5");
    }

    public sealed record ParsedPackage(string Ecosystem, string Name, string Version, string LockfilePath);

    public sealed record OsvScanReport(
        int LockfilesParsed,
        int PackagesParsed,
        bool SkippedOffline,
        IReadOnlyList<OsvVulnerabilityInfo> Vulnerabilities,
        string Summary);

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

        var findings = new List<OsvVulnerabilityInfo>();
        for (var offset = 0; offset < packages.Count; offset += BatchSize)
        {
            ct.ThrowIfCancellationRequested();
            var slice = packages.Skip(offset).Take(BatchSize).ToList();
            var payload = new
            {
                queries = slice.Select(p => new
                {
                    version = p.Version,
                    package = new { name = p.Name, ecosystem = p.Ecosystem },
                }).ToArray(),
            };

            using var req = new HttpRequestMessage(HttpMethod.Post, _endpoint)
            {
                Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json"),
            };
            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                continue;
            }

            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(body);
            if (!doc.RootElement.TryGetProperty("results", out var resultsEl) ||
                resultsEl.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            var idx = 0;
            foreach (var resItem in resultsEl.EnumerateArray())
            {
                if (idx >= slice.Count)
                {
                    break;
                }

                var pkg = slice[idx++];
                if (!resItem.TryGetProperty("vulns", out var vulnsEl) ||
                    vulnsEl.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (var vuln in vulnsEl.EnumerateArray())
                {
                    var id = vuln.TryGetProperty("id", out var idEl) && idEl.ValueKind == JsonValueKind.String
                        ? idEl.GetString() ?? "OSV-UNKNOWN"
                        : "OSV-UNKNOWN";
                    var summary = vuln.TryGetProperty("summary", out var sumEl) && sumEl.ValueKind == JsonValueKind.String
                        ? sumEl.GetString() ?? "Known vulnerability reported by OSV.dev."
                        : "Known vulnerability reported by OSV.dev.";
                    var severity = ExtractSeverity(vuln);
                    var (fixedVer, range) = ExtractAffectedInfo(vuln);

                    findings.Add(new OsvVulnerabilityInfo(
                        PackageName: pkg.Name,
                        PackageVersion: pkg.Version,
                        Ecosystem: pkg.Ecosystem,
                        LockfilePath: pkg.LockfilePath,
                        VulnerabilityId: id,
                        Severity: severity,
                        Summary: summary,
                        FixedVersion: fixedVer,
                        AffectedRange: range));
                }
            }
        }

        var reportSummary = findings.Count == 0
            ? $"Scanned {packages.Count} dependencies across {lockfiles.Count} lockfile(s) via OSV.dev: 0 known vulnerabilities."
            : $"Found {findings.Count} known vulnerability match(es) across {packages.Count} dependencies ({lockfiles.Count} lockfile(s)).";

        return new OsvScanReport(lockfiles.Count, packages.Count, false, findings, reportSummary);
    }

    public static IReadOnlyList<string> DiscoverLockfiles(string targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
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
            var info = new FileInfo(lockfilePath);
            if (!info.Exists || info.Length <= 0 || info.Length > 32 * 1024 * 1024)
            {
                return Array.Empty<ParsedPackage>();
            }

            if (name.Equals("package-lock.json", StringComparison.OrdinalIgnoreCase))
            {
                return ParseNpmPackageLock(lockfilePath);
            }

            if (name.Equals("Cargo.lock", StringComparison.OrdinalIgnoreCase))
            {
                return ParseCargoLock(lockfilePath);
            }

            if (name.Equals("packages.lock.json", StringComparison.OrdinalIgnoreCase))
            {
                return ParseNuGetLock(lockfilePath);
            }

            if (name.Equals("go.sum", StringComparison.OrdinalIgnoreCase))
            {
                return ParseGoSum(lockfilePath);
            }

            if (name.StartsWith("requirements", StringComparison.OrdinalIgnoreCase) &&
                name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
            {
                return ParseRequirementsTxt(lockfilePath);
            }
        }
        catch
        {
        }

        return Array.Empty<ParsedPackage>();
    }

    private static List<ParsedPackage> ParseNpmPackageLock(string path)
    {
        var list = new List<ParsedPackage>();
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var root = doc.RootElement;
        if (root.TryGetProperty("packages", out var packagesEl) && packagesEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in packagesEl.EnumerateObject())
            {
                if (string.IsNullOrEmpty(prop.Name) || prop.Value.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var pkgName = prop.Name;
                var nmIdx = pkgName.LastIndexOf("node_modules/", StringComparison.OrdinalIgnoreCase);
                if (nmIdx >= 0)
                {
                    pkgName = pkgName[(nmIdx + "node_modules/".Length)..];
                }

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
            foreach (var prop in depsEl.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.Object &&
                    prop.Value.TryGetProperty("version", out var verEl) &&
                    verEl.ValueKind == JsonValueKind.String)
                {
                    var ver = verEl.GetString()?.Trim();
                    if (!string.IsNullOrWhiteSpace(ver))
                    {
                        list.Add(new ParsedPackage("npm", prop.Name, ver, path));
                    }
                }
            }
        }

        return list;
    }

    private static List<ParsedPackage> ParseCargoLock(string path)
    {
        var list = new List<ParsedPackage>();
        string? currentName = null;
        string? currentVer = null;

        foreach (var rawLine in File.ReadLines(path))
        {
            var line = rawLine.Trim();
            if (line == "[[package]]")
            {
                if (!string.IsNullOrWhiteSpace(currentName) && !string.IsNullOrWhiteSpace(currentVer))
                {
                    list.Add(new ParsedPackage("crates.io", currentName, currentVer, path));
                }

                currentName = null;
                currentVer = null;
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
            }
        }

        if (!string.IsNullOrWhiteSpace(currentName) && !string.IsNullOrWhiteSpace(currentVer))
        {
            list.Add(new ParsedPackage("crates.io", currentName, currentVer, path));
        }

        return list;
    }

    private static List<ParsedPackage> ParseNuGetLock(string path)
    {
        var list = new List<ParsedPackage>();
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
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

    private static List<ParsedPackage> ParseRequirementsTxt(string path)
    {
        var list = new List<ParsedPackage>();
        foreach (var line in File.ReadLines(path))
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

    private static List<ParsedPackage> ParseGoSum(string path)
    {
        var list = new List<ParsedPackage>();
        foreach (var line in File.ReadLines(path))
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

    private static (string? FixedVersion, string? AffectedRange) ExtractAffectedInfo(JsonElement vuln)
    {
        string? fixedVer = null;
        string? introduced = null;

        if (vuln.TryGetProperty("affected", out var affArr) && affArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var aff in affArr.EnumerateArray())
            {
                if (!aff.TryGetProperty("ranges", out var ranges) || ranges.ValueKind != JsonValueKind.Array)
                {
                    continue;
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
        }

        var affectedRange = introduced is not null && fixedVer is not null
            ? $">={introduced}, <{fixedVer}"
            : introduced is not null
                ? $">={introduced}"
                : null;
        return (fixedVer, affectedRange);
    }

    public void Dispose()
    {
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }
}
