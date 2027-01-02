// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using LockTier.Contracts.Threat;

namespace LockTier.Service;

/// <summary>
/// Durable queue of indicator candidates and their outcome. Stored in the service account's local
/// profile next to the blocked-query history: it holds domains an agent fetched, not general
/// browsing data, and only what the user chose to consider sharing.
/// </summary>
public sealed class ThreatShareStore
{
    public const int MaxItems = 500;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    private readonly object _gate = new();

    private readonly string _path;

    public ThreatShareStore(string? path = null)
    {
        _path = path ?? Path.Combine(
            LockTier.Contracts.LockTierPaths.ServicePrivateDataDirectory,
            "threat-share.json");
    }

    public string StorePath => _path;

    private const long MaxStoreBytes = 4L * 1024 * 1024;

    public IReadOnlyList<ThreatShareItem> Load()
    {
        lock (_gate)
        {
            try
            {
                if (!File.Exists(_path) || LockTier.Contracts.PathSafety.IsReparsePointInPath(_path))
                {
                    return [];
                }

                var info = new FileInfo(_path);
                if (info.Length <= 0 || info.Length > MaxStoreBytes)
                {
                    return [];
                }

                return JsonSerializer.Deserialize<List<ThreatShareItem>>(
                           File.ReadAllText(_path),
                           JsonOptions)
                       ?? [];
            }
            catch (Exception exception) when (exception is
                         IOException or UnauthorizedAccessException or JsonException)
            {
                return [];
            }
        }
    }

    public bool Save(IReadOnlyList<ThreatShareItem> items)
    {
        lock (_gate)
        {
            string? temp = null;
            try
            {
                var directory = Path.GetDirectoryName(_path)
                    ?? throw new InvalidOperationException("Threat share store path has no directory.");
                if (LockTier.Contracts.PathSafety.IsReparsePointInPath(directory) ||
                    LockTier.Contracts.PathSafety.IsReparsePointInPath(_path))
                {
                    return false;
                }

                Directory.CreateDirectory(directory);

                var bounded = items.Count <= MaxItems ? items : items.TakeLast(MaxItems).ToArray();
                temp = _path + ".tmp-" + Guid.NewGuid().ToString("N");
                var options = new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                };
                if (!OperatingSystem.IsWindows())
                {
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }

                using (var stream = new FileStream(temp, options))
                using (var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)))
                {
                    writer.Write(JsonSerializer.Serialize(bounded, JsonOptions));
                }

                ServiceFiles.SetOwnerOnly(temp);
                if (LockTier.Contracts.PathSafety.IsReparsePointInPath(_path))
                {
                    return false;
                }

                File.Move(temp, _path, overwrite: true);
                temp = null;
                return true;
            }
            catch (Exception exception) when (exception is
                         IOException or UnauthorizedAccessException or JsonException)
            {
                return false;
            }
            finally
            {
                if (temp is not null)
                {
                    try { if (File.Exists(temp)) File.Delete(temp); } catch { }
                }
            }
        }
    }
}
