// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.Json.Serialization;
using LockTier.Contracts.Firewall;
using LockTier.Core.Firewall;

namespace LockTier.Infrastructure.Unix.Filter;

/// <summary>The daemon's durable record of the rules it owns, with the generation of the last publication.</summary>
public sealed record ManagedRuleState
{
    public const int CurrentSchemaVersion = 1;

    public int SchemaVersion { get; init; } = CurrentSchemaVersion;

    public long Generation { get; init; }

    public IReadOnlyList<ManagedRule> Rules { get; init; } = [];
}

/// <summary>
/// <c>filter/managed-rules.json</c> (0600): the Unix equivalent of the LockTier-named Windows
/// Firewall rules. Every entry is LockTier-owned by construction; records written before the
/// recovery feature carry no ownership group and get the marker on load. Shared by the macOS
/// adapter (which also publishes <c>rules.json</c> for LockTierFilter) and the Linux adapter.
/// </summary>
public sealed class ManagedRuleStore
{
    private static readonly JsonSerializerOptions StateJson = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    private readonly string _path;

    public ManagedRuleStore(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        _path = path;
    }

    public string Path => _path;

    /// <summary>True when the last Load() encountered an unreadable/corrupt managed-rules.json (fail-closed against overwrite).</summary>
    public bool IsDegraded { get; private set; }

    public string? LastLoadError { get; private set; }

    private readonly object _cacheGate = new();
    private (long Length, long LastWriteTicks)? _cachedStamp;
    private ManagedRuleState? _cachedState;

    public ManagedRuleState Load()
    {
        try
        {
            var info = new FileInfo(_path);
            if (!info.Exists)
            {
                lock (_cacheGate)
                {
                    _cachedStamp = null;
                    _cachedState = null;
                }

                IsDegraded = false;
                LastLoadError = null;
                return new ManagedRuleState();
            }

            var stamp = (info.Length, info.LastWriteTimeUtc.Ticks);
            lock (_cacheGate)
            {
                if (_cachedState is not null && _cachedStamp == stamp)
                {
                    IsDegraded = false;
                    LastLoadError = null;
                    return _cachedState with { Rules = [.. _cachedState.Rules] };
                }
            }

            var state = JsonSerializer.Deserialize<ManagedRuleState>(File.ReadAllText(_path), StateJson);
            if (state is not { SchemaVersion: ManagedRuleState.CurrentSchemaVersion })
            {
                IsDegraded = true;
                LastLoadError = $"Unsupported or null schema version in '{_path}'.";
                return new ManagedRuleState();
            }

            var normalized = state with
            {
                Rules = (state.Rules ?? [])
                    .Where(rule => rule.ManagedRuleId != Guid.Empty)
                    .Select(rule => string.IsNullOrWhiteSpace(rule.OwnershipGroup)
                        ? rule with { OwnershipGroup = OwnedRuleOwnership.GroupName }
                        : rule)
                    .ToList(),
            };

            lock (_cacheGate)
            {
                _cachedStamp = stamp;
                _cachedState = normalized;
            }

            IsDegraded = false;
            LastLoadError = null;
            return normalized with { Rules = [.. normalized.Rules] };
        }
        catch (FileNotFoundException)
        {
            IsDegraded = false;
            LastLoadError = null;
            return new ManagedRuleState();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            IsDegraded = true;
            LastLoadError = exception.Message;
            return new ManagedRuleState();
        }
    }

    public void Save(ManagedRuleState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (IsDegraded)
        {
            throw new InvalidOperationException(
                $"Refusing to overwrite '{_path}' while the existing rule store is unreadable or corrupt ({LastLoadError ?? "load error"}).");
        }

        FilterRulesFile.WriteAtomic(_path, JsonSerializer.Serialize(state, StateJson) + "\n", FilterRulesFile.PrivateMode);
        lock (_cacheGate)
        {
            _cachedStamp = null;
            _cachedState = null;
        }
    }
}
