// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace LockTier.Presentation;

public sealed record AiHarnessBinaryEntry(
    string HarnessName,
    string RelativePath,
    string FullPath,
    string Extension,
    long SizeBytes,
    string Sha256);

public sealed record AiHarnessBinaryScanResult(
    bool BaselineExisted,
    bool HasAdvisory,
    int TotalWatchedFiles,
    IReadOnlyList<AiHarnessBinaryEntry> AddedFiles,
    IReadOnlyList<AiHarnessBinaryEntry> ModifiedFiles,
    IReadOnlyList<string> RemovedFiles,
    string Summary,
    DateTimeOffset ScannedUtc);

/// <summary>
/// Layer 04 &amp; 09 Passive Binary Watch (Advisory ONLY — never blocks IDE/CLI startup or updates).
/// Snapshots SHA-256 baselines of AI app resource binaries (.bin, .wasm, .node, .asar) and surfaces
/// an amber advisory if an update drops a new native/WASM/binary artifact until the user clicks
/// "Review &amp; Accept Baseline".
/// </summary>
public sealed class AiHarnessBinaryWatcher
{
    private static readonly HashSet<string> WatchedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".bin", ".wasm", ".node", ".asar",
    };

    private static readonly HashSet<string> AdvisoryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".bin", ".wasm", ".node",
    };

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
    };

    private readonly string _baselinePath;
    private readonly IReadOnlyList<(string Name, string RootDir)> _roots;

    public AiHarnessBinaryWatcher(
        string? localAppDataDirectory = null,
        IReadOnlyList<(string Name, string RootDir)>? customRoots = null)
    {
        var localApp = string.IsNullOrWhiteSpace(localAppDataDirectory)
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : Path.GetFullPath(localAppDataDirectory);
        _baselinePath = Path.Combine(localApp, "LockTier", "ai-harness-binary-baseline.json");
        _roots = customRoots ?? DiscoverDefaultRoots(localApp);
    }

    public string BaselinePath => _baselinePath;

    public AiHarnessBinaryScanResult Scan(bool initializeBaselineIfMissing = true)
    {
        var current = CollectCurrentEntries();
        var baseline = LoadBaseline();
        var now = DateTimeOffset.UtcNow;

        if (baseline is null)
        {
            if (initializeBaselineIfMissing)
            {
                SaveBaseline(current, now);
            }

            return new AiHarnessBinaryScanResult(
                BaselineExisted: false,
                HasAdvisory: false,
                TotalWatchedFiles: current.Count,
                AddedFiles: [],
                ModifiedFiles: [],
                RemovedFiles: [],
                Summary: current.Count == 0
                    ? "No installed AI harness binary resources detected yet."
                    : $"Baseline initialized with {current.Count} watched binary resource(s) (passive watch).",
                ScannedUtc: now);
        }

        var baselineMap = baseline.Entries.ToDictionary(
            e => MakeKey(e.HarnessName, e.RelativePath),
            StringComparer.OrdinalIgnoreCase);
        var currentMap = current.ToDictionary(
            e => MakeKey(e.HarnessName, e.RelativePath),
            StringComparer.OrdinalIgnoreCase);

        var added = new List<AiHarnessBinaryEntry>();
        var modified = new List<AiHarnessBinaryEntry>();
        var removed = new List<string>();

        foreach (var entry in current)
        {
            var key = MakeKey(entry.HarnessName, entry.RelativePath);
            if (!baselineMap.TryGetValue(key, out var prev))
            {
                added.Add(entry);
            }
            else if (!string.Equals(prev.Sha256, entry.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                modified.Add(entry);
            }
        }

        foreach (var prev in baseline.Entries)
        {
            var key = MakeKey(prev.HarnessName, prev.RelativePath);
            if (!currentMap.ContainsKey(key))
            {
                removed.Add($"{prev.HarnessName}: {prev.RelativePath}");
            }
        }

        var hasNewNativeBinary = added.Any(a => AdvisoryExtensions.Contains(a.Extension));
        var summary = hasNewNativeBinary
            ? $"Advisory: {added.Count(a => AdvisoryExtensions.Contains(a.Extension))} new .bin/.wasm/.node file(s) appeared since baseline (app launch is never blocked)."
            : added.Count > 0 || modified.Count > 0
                ? $"Baseline drift observed ({added.Count} added, {modified.Count} updated, {removed.Count} removed) — no new native .bin/.wasm/.node artifacts."
                : $"Clean: {current.Count} watched binary resource(s) match accepted baseline.";

        return new AiHarnessBinaryScanResult(
            BaselineExisted: true,
            HasAdvisory: hasNewNativeBinary,
            TotalWatchedFiles: current.Count,
            AddedFiles: added,
            ModifiedFiles: modified,
            RemovedFiles: removed,
            Summary: summary,
            ScannedUtc: now);
    }

    public AiHarnessBinaryScanResult AcceptBaseline()
    {
        var current = CollectCurrentEntries();
        var now = DateTimeOffset.UtcNow;
        SaveBaseline(current, now);
        return new AiHarnessBinaryScanResult(
            BaselineExisted: true,
            HasAdvisory: false,
            TotalWatchedFiles: current.Count,
            AddedFiles: [],
            ModifiedFiles: [],
            RemovedFiles: [],
            Summary: $"Accepted new baseline with {current.Count} watched binary resource(s).",
            ScannedUtc: now);
    }

    private List<AiHarnessBinaryEntry> CollectCurrentEntries()
    {
        var entries = new List<AiHarnessBinaryEntry>();
        const int maxEntriesPerRoot = 1500;

        foreach (var (name, rootDir) in _roots)
        {
            if (string.IsNullOrWhiteSpace(rootDir) ||
                !Directory.Exists(rootDir) ||
                StorageSafety.IsReparsePointInPath(rootDir))
            {
                continue;
            }

            var count = 0;
            try
            {
                var stack = new Stack<(string Dir, int Depth)>();
                stack.Push((rootDir, 0));
                while (stack.Count > 0 && count < maxEntriesPerRoot)
                {
                    var (dir, depth) = stack.Pop();
                    if (depth > 6)
                    {
                        continue;
                    }

                    IEnumerable<string> files;
                    try { files = Directory.EnumerateFiles(dir); }
                    catch { continue; }

                    foreach (var file in files)
                    {
                        if (count >= maxEntriesPerRoot) break;
                        var ext = Path.GetExtension(file);
                        if (!WatchedExtensions.Contains(ext))
                        {
                            continue;
                        }

                        try
                        {
                            var fi = new FileInfo(file);
                            if (!fi.Exists || (fi.Attributes & FileAttributes.ReparsePoint) != 0)
                            {
                                continue;
                            }

                            var sha = ComputeSha256(file);
                            var rel = Path.GetRelativePath(rootDir, file).Replace('\\', '/');
                            entries.Add(new AiHarnessBinaryEntry(name, rel, file, ext.ToLowerInvariant(), fi.Length, sha));
                            count++;
                        }
                        catch
                        {
                        }
                    }

                    IEnumerable<string> subDirs;
                    try { subDirs = Directory.EnumerateDirectories(dir); }
                    catch { continue; }

                    foreach (var sub in subDirs)
                    {
                        try
                        {
                            var di = new DirectoryInfo(sub);
                            if ((di.Attributes & FileAttributes.ReparsePoint) != 0)
                            {
                                continue;
                            }

                            stack.Push((sub, depth + 1));
                        }
                        catch
                        {
                        }
                    }
                }
            }
            catch
            {
            }
        }

        return entries;
    }

    private BaselineDocument? LoadBaseline()
    {
        if (!File.Exists(_baselinePath) || StorageSafety.IsReparsePointInPath(_baselinePath))
        {
            return null;
        }

        try
        {
            var json = File.ReadAllText(_baselinePath, Encoding.UTF8);
            return JsonSerializer.Deserialize<BaselineDocument>(json, JsonOptions);
        }
        catch
        {
            return null;
        }
    }

    private void SaveBaseline(IReadOnlyList<AiHarnessBinaryEntry> entries, DateTimeOffset timestamp)
    {
        var dir = Path.GetDirectoryName(_baselinePath);
        if (string.IsNullOrWhiteSpace(dir))
        {
            return;
        }

        Directory.CreateDirectory(dir);
        if (StorageSafety.IsReparsePointInPath(dir) || StorageSafety.IsReparsePointInPath(_baselinePath))
        {
            return;
        }

        var doc = new BaselineDocument
        {
            UpdatedUtc = timestamp.ToString("O", CultureInfo.InvariantCulture),
            Entries = entries.ToList(),
        };
        var json = JsonSerializer.Serialize(doc, JsonOptions);
        var tmp = _baselinePath + $".tmp-{Guid.NewGuid():N}";
        try
        {
            File.WriteAllText(tmp, json, new UTF8Encoding(false));
            File.Move(tmp, _baselinePath, overwrite: true);
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
        }
    }

    private static string ComputeSha256(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return Convert.ToHexStringLower(SHA256.HashData(fs));
    }

    private static string MakeKey(string harnessName, string relativePath) =>
        $"{harnessName}::{relativePath}";

    private static List<(string Name, string RootDir)> DiscoverDefaultRoots(string localAppData)
    {
        var roots = new List<(string Name, string RootDir)>();
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (OperatingSystem.IsWindows())
        {
            roots.Add(("Cursor", Path.Combine(localAppData, "Programs", "cursor", "resources")));
            roots.Add(("VS Code", Path.Combine(localAppData, "Programs", "Microsoft VS Code", "resources")));
            roots.Add(("Windsurf", Path.Combine(localAppData, "Programs", "Windsurf", "resources")));
            roots.Add(("Devin Desktop", Path.Combine(localAppData, "Programs", "Devin", "resources")));
            roots.Add(("Claude Desktop", Path.Combine(localAppData, "AnthropicClaude")));
            roots.Add(("Antigravity", Path.Combine(localAppData, "Programs", "Antigravity", "resources")));
        }
        else if (OperatingSystem.IsMacOS())
        {
            roots.Add(("Cursor", "/Applications/Cursor.app/Contents/Resources"));
            roots.Add(("VS Code", "/Applications/Visual Studio Code.app/Contents/Resources"));
            roots.Add(("Windsurf", "/Applications/Windsurf.app/Contents/Resources"));
            roots.Add(("Devin Desktop", "/Applications/Devin.app/Contents/Resources"));
            roots.Add(("Claude Desktop", "/Applications/Claude.app/Contents/Resources"));
        }
        else
        {
            roots.Add(("VS Code", "/usr/share/code/resources"));
            roots.Add(("Cursor", "/opt/Cursor/resources"));
            roots.Add(("Windsurf", "/usr/share/windsurf/resources"));
            roots.Add(("Devin Desktop", "/opt/Devin/resources"));
        }

        if (!string.IsNullOrWhiteSpace(home))
        {
            roots.Add(("Claude Code", Path.Combine(home, ".claude")));
            roots.Add(("Codex CLI", Path.Combine(home, ".codex")));
            roots.Add(("OpenCode", Path.Combine(home, ".opencode")));
        }

        return roots;
    }

    private sealed class BaselineDocument
    {
        public string UpdatedUtc { get; set; } = string.Empty;
        public List<AiHarnessBinaryEntry> Entries { get; set; } = [];
    }
}
