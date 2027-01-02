// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using LockTier.Contracts.Ai;

namespace LockTier.Presentation;

/// <summary>Bounded local audit of structured AI findings. No prompts, provider responses or secrets are stored.</summary>
public sealed class AiFindingStore
{
    public const int MaxFindings = 50;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    private readonly string _path;

    public AiFindingStore(string? path = null)
    {
        _path = path ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "LockTier",
            "ai-findings.json");
    }

    public string FindingsPath => _path;

    private const int MaxFindingsFileBytes = 2 * 1024 * 1024;
    private static readonly object StoreLock = new();

    public IReadOnlyList<AiFinding> LoadRecent(int max = MaxFindings)
    {
        try
        {
            if (!File.Exists(_path) || StorageSafety.IsReparsePointInPath(_path))
            {
                return [];
            }

            return (JsonSerializer.Deserialize<List<AiFinding>>(
                        StorageSafety.ReadTextBounded(_path, MaxFindingsFileBytes),
                        JsonOptions)
                    ?? [])
                .OrderByDescending(finding => finding.AnalysisTimestampUtc)
                .Take(Math.Clamp(max, 1, MaxFindings))
                .ToArray();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            return [];
        }
    }

    public bool Save(AiFinding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        try
        {
            lock (StoreLock)
            {
                var directory = Path.GetDirectoryName(_path)
                    ?? throw new InvalidOperationException("AI finding path has no directory.");
                if (StorageSafety.IsReparsePointInPath(directory) || StorageSafety.IsReparsePointInPath(_path))
                {
                    return false;
                }

                var findings = LoadRecent(MaxFindings)
                    .Where(item => !string.Equals(item.FindingId, finding.FindingId, StringComparison.Ordinal))
                    .Prepend(finding)
                    .Take(MaxFindings)
                    .ToArray();

                Directory.CreateDirectory(directory);
                StorageSafety.WriteTextAtomically(_path, JsonSerializer.Serialize(findings, JsonOptions));
                return true;
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    public void Clear()
    {
        try
        {
            lock (StoreLock)
            {
                if (File.Exists(_path) && !StorageSafety.IsReparsePointInPath(_path))
                {
                    File.Delete(_path);
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }
}
