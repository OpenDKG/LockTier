// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Privacy;

namespace LockTier.Service;

/// <summary>Per-user Privacy Shield configuration. No DNS query history is stored here.</summary>
public sealed class PrivacyShieldSettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
    };

    private readonly string _path;

    public PrivacyShieldSettingsStore(string? path = null)
    {
        _path = path ?? PrivacyShieldPaths.Resolve("privacy-shield.json");
    }

    public string SettingsPath => _path;

    public PrivacyShieldSettings Load()
    {
        return TryLoad(out var settings) ? settings : new PrivacyShieldSettings();
    }

    private readonly object _cacheGate = new();
    private (long Length, long LastWriteTicks)? _cachedStamp;
    private PrivacyShieldSettings? _cachedSettings;

    public bool TryLoad(out PrivacyShieldSettings settings)
    {
        settings = new PrivacyShieldSettings();
        try
        {
            var info = new FileInfo(_path);
            if (!info.Exists)
            {
                lock (_cacheGate)
                {
                    _cachedStamp = null;
                    _cachedSettings = null;
                }

                return false;
            }

            var stamp = (info.Length, info.LastWriteTimeUtc.Ticks);
            lock (_cacheGate)
            {
                if (_cachedSettings is not null && _cachedStamp == stamp)
                {
                    settings = _cachedSettings;
                    return true;
                }
            }

            var raw = File.ReadAllText(_path);
            if (string.IsNullOrWhiteSpace(raw))
            {
                return false;
            }

            var parsed = JsonSerializer.Deserialize<PrivacyShieldSettings>(raw, JsonOptions);
            if (parsed is null)
            {
                return false;
            }

            // One-time upgrade migration: pre-v1.5.5 installs had all 7 legacy categories (127)
            // enabled before PrivacyCategory.AiTelemetry (128) existed. Automatically opt those
            // upgrading installs into AiTelemetry once, while respecting any subsequent user opt-out.
            if (parsed.Enabled &&
                ((int)parsed.Categories & (int)PrivacyCategory.AiTelemetry) == 0 &&
                ((int)parsed.Categories & 0x7F) == 0x7F)
            {
                var dir = Path.GetDirectoryName(_path);
                var marker = string.IsNullOrWhiteSpace(dir) ? null : Path.Combine(dir, "ai-telemetry-migrated-v157.marker");
                if (marker is not null &&
                    !File.Exists(marker) &&
                    !LockTier.Contracts.PathSafety.IsReparsePointInPath(marker))
                {
                    var migrated = parsed with { Categories = parsed.Categories | PrivacyCategory.AiTelemetry };
                    try
                    {
                        Save(migrated);
                        parsed = migrated;
                        var refreshedInfo = new FileInfo(_path);
                        if (refreshedInfo.Exists)
                        {
                            stamp = (refreshedInfo.Length, refreshedInfo.LastWriteTimeUtc.Ticks);
                        }

                        File.WriteAllText(marker, "1\n");
                    }
                    catch
                    {
                    }
                }
            }

            lock (_cacheGate)
            {
                _cachedStamp = stamp;
                _cachedSettings = parsed;
            }

            settings = parsed;
            return true;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    public string? BackupCorruptFile()
    {
        try
        {
            if (!File.Exists(_path))
            {
                return null;
            }

            var backupPath = $"{_path}.corrupt-{DateTimeOffset.UtcNow:yyyyMMddHHmmssfff}";
            File.Move(_path, backupPath, overwrite: false);
            return backupPath;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public bool Save(PrivacyShieldSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        try
        {
            var directory = Path.GetDirectoryName(_path)
                ?? throw new InvalidOperationException("Privacy Shield settings path has no directory.");
            Directory.CreateDirectory(directory);

            var temporary = _path + ".tmp-" + Guid.NewGuid().ToString("N");
            File.WriteAllText(
                temporary,
                JsonSerializer.Serialize(settings, JsonOptions),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            ServiceFiles.SetOwnerOnly(temporary);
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
