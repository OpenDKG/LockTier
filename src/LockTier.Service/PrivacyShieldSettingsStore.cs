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

    public bool TryLoad(out PrivacyShieldSettings settings)
    {
        settings = new PrivacyShieldSettings();
        try
        {
            if (!File.Exists(_path))
            {
                return false;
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
