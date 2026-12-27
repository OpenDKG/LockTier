// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Privacy;

namespace LockTier.Service;

/// <summary>
/// Stores the compiled, validated source rules atomically using transparent GZip compression
/// (~90% smaller on disk than raw JSON while remaining backward-compatible with legacy
/// uncompressed <c>privacy-shield-rules.json</c> files). The previous file is retained as a
/// rollback copy; malformed files are ignored rather than partially applied.
/// </summary>
public sealed class PrivacyShieldRuleStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true,
    };

    private readonly string _path;

    public PrivacyShieldRuleStore(string? path = null)
    {
        _path = path ?? PrivacyShieldPaths.Resolve("privacy-shield-rules.json");
    }

    public string RulesPath => _path;

    public string PreviousPath => _path + ".previous";

    public IReadOnlyList<PrivacyShieldStoredRule> Load()
    {
        var primary = TryLoadFromPath(_path);
        if (primary.Count > 0)
        {
            return primary;
        }

        // H6: Fall back to the previous verified ruleset snapshot if the primary file is missing
        // or corrupted on restart so Privacy Shield never drops into a 0-rule fail-open state.
        return TryLoadFromPath(PreviousPath);
    }

    private static List<PrivacyShieldStoredRule> TryLoadFromPath(string path)
    {
        if (!File.Exists(path))
        {
            return [];
        }

        try
        {
            // Stream the ruleset directly (auto-detecting GZip 0x1F 0x8B vs legacy plain JSON)
            // instead of allocating a ~90 MB string on the Large Object Heap.
            using var fileStream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: 64 * 1024,
                FileOptions.SequentialScan);
            if (fileStream.Length == 0)
            {
                return [];
            }

            var b0 = fileStream.ReadByte();
            var b1 = fileStream.ReadByte();
            fileStream.Position = 0;
            var isGzip = b0 == 0x1F && b1 == 0x8B;

            List<PrivacyShieldStoredRule>? loaded;
            if (isGzip)
            {
                using var gzip = new GZipStream(fileStream, CompressionMode.Decompress, leaveOpen: true);
                loaded = JsonSerializer.Deserialize<List<PrivacyShieldStoredRule>>(gzip, JsonOptions);
            }
            else
            {
                loaded = JsonSerializer.Deserialize<List<PrivacyShieldStoredRule>>(fileStream, JsonOptions);
            }

            if (loaded is null || loaded.Count == 0)
            {
                return [];
            }

            var sourcePool = new Dictionary<string, string>(StringComparer.Ordinal);
            for (var i = 0; i < loaded.Count; i++)
            {
                var item = loaded[i];
                if (!sourcePool.TryGetValue(item.SourceId, out var pooledSource))
                {
                    pooledSource = item.SourceId;
                    sourcePool[pooledSource] = pooledSource;
                }
                else if (!ReferenceEquals(item.SourceId, pooledSource))
                {
                    loaded[i] = item with { SourceId = pooledSource };
                }
            }

            return loaded;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            return [];
        }
    }

    public bool Save(IReadOnlyList<PrivacyShieldStoredRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);

        try
        {
            var directory = Path.GetDirectoryName(_path)
                ?? throw new InvalidOperationException("Privacy Shield rules path has no directory.");
            Directory.CreateDirectory(directory);

            var temporary = _path + ".tmp-" + Guid.NewGuid().ToString("N");
            using (var fileStream = new FileStream(
                       temporary,
                       FileMode.Create,
                       FileAccess.Write,
                       FileShare.None,
                       bufferSize: 64 * 1024))
            using (var gzip = new GZipStream(fileStream, CompressionLevel.Fastest, leaveOpen: false))
            {
                JsonSerializer.Serialize(gzip, rules, JsonOptions);
            }

            ServiceFiles.SetOwnerOnly(temporary);

            if (File.Exists(_path))
            {
                File.Copy(_path, PreviousPath, overwrite: true);
                ServiceFiles.SetOwnerOnly(PreviousPath);
            }

            File.Move(temporary, _path, overwrite: true);
            return true;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }
}
