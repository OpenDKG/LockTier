// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Persists the optional 48-hour Guided Learning Baseline window so users can review signed
/// applications in calm batches instead of getting hit by per-connection alert fatigue.
/// </summary>
public sealed class GuidedBaselineStore
{
    public static readonly TimeSpan DefaultWindow = TimeSpan.FromHours(48);

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };

    private readonly string _path;

    public GuidedBaselineStore(string? path = null)
    {
        _path = path ?? Path.Combine(
            LockTier.Contracts.LockTierPaths.UserDataDirectory,
            "guided-baseline.json");
    }

    public static GuidedBaselineStore Shared { get; } = new();

    public sealed record GuidedBaselineState(
        bool Enabled,
        DateTimeOffset? StartedUtc,
        DateTimeOffset? ExpiresUtc)
    {
        public bool IsActiveAt(DateTimeOffset nowUtc) =>
            Enabled && ExpiresUtc is { } exp && exp > nowUtc;

        public TimeSpan RemainingAt(DateTimeOffset nowUtc) =>
            IsActiveAt(nowUtc) ? ExpiresUtc!.Value - nowUtc : TimeSpan.Zero;
    }

    public GuidedBaselineState Load()
    {
        try
        {
            if (!File.Exists(_path) || LockTier.Contracts.PathSafety.IsReparsePointInPath(_path))
            {
                return new GuidedBaselineState(false, null, null);
            }

            var info = new FileInfo(_path);
            if (info.Length <= 0 || info.Length > 16 * 1024)
            {
                return new GuidedBaselineState(false, null, null);
            }

            return JsonSerializer.Deserialize<GuidedBaselineState>(File.ReadAllText(_path), JsonOptions)
                ?? new GuidedBaselineState(false, null, null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new GuidedBaselineState(false, null, null);
        }
    }

    public GuidedBaselineState StartWindow(DateTimeOffset? nowUtc = null)
    {
        var now = nowUtc ?? DateTimeOffset.UtcNow;
        var state = new GuidedBaselineState(true, now, now.Add(DefaultWindow));
        Save(state);
        return state;
    }

    public GuidedBaselineState StopWindow()
    {
        var state = new GuidedBaselineState(false, null, null);
        Save(state);
        return state;
    }

    public void Save(GuidedBaselineState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        try
        {
            var dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var tmp = _path + ".tmp-" + Guid.NewGuid().ToString("N");
            var options = new FileStreamOptions
            {
                Mode = FileMode.Create,
                Access = FileAccess.Write,
                Share = FileShare.None,
            };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var stream = new FileStream(tmp, options))
            using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
            {
                writer.Write(JsonSerializer.Serialize(state, JsonOptions));
            }

            File.Move(tmp, _path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
        }
    }
}
