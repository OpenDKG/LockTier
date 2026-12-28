// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Core.Enforcement;

/// <summary>Result of recording a blocked agent action against the per-session denial budget.</summary>
public sealed record DenialBudgetResult(
    string BucketKey,
    int CountInWindow,
    int Threshold,
    bool Tripped,
    bool NewlyTripped)
{
    /// <summary>Normalized offending agent identifier so lockdown can be scoped to this agent only.</summary>
    public string AgentId { get; init; } = string.Empty;

    /// <summary>UTC timestamp until which the offending agent's scoped lockdown/cooldown remains active.</summary>
    public DateTimeOffset? CooldownUntilUtc { get; init; }
}

/// <summary>
/// Per-session and per-agent denial-budget circuit breaker for AI agents.
/// Tracks blocked enforcement verdicts in a sliding time window; once an agent exceeds the
/// configured per-session threshold (default: 5 blocks within 60 seconds) or the secondary
/// per-agent ceiling across rotated sessions (default: 2x threshold within 60 seconds), the
/// breaker trips for that offending <c>agentId</c> with an automatic cooldown so LockTier can
/// scope OS-level Agent Lockdown to the offending agent instead of globally locking down all
/// agents or letting a session-rotating agent probe indefinitely for bypasses.
/// </summary>
public sealed class AgentDenialBudgetTracker
{
    public const int DefaultMaxDenials = 5;
    public static readonly TimeSpan DefaultWindow = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan DefaultRetryDeduplicationWindow = TimeSpan.FromSeconds(20);
    public static readonly TimeSpan DefaultLockdownCooldown = TimeSpan.FromMinutes(5);

    private const int MaxTrackedBuckets = 256;
    private const int MaxTrackedRetriesPerBucket = 64;

    private readonly int _threshold;
    private readonly int _agentCeiling;
    private readonly TimeSpan _window;
    private readonly TimeSpan _retryDeduplicationWindow;
    private readonly TimeSpan _lockdownCooldown;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, BucketState> _buckets = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, BucketState> _agentBuckets = new(StringComparer.OrdinalIgnoreCase);

    public AgentDenialBudgetTracker(
        int threshold = DefaultMaxDenials,
        TimeSpan? window = null,
        TimeSpan? retryDeduplicationWindow = null,
        int? agentCeiling = null,
        TimeSpan? lockdownCooldown = null)
    {
        if (threshold < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(threshold), "Denial budget threshold must be at least 1.");
        }

        _threshold = threshold;
        _agentCeiling = agentCeiling ?? Math.Max(threshold * 2, threshold);
        if (_agentCeiling < threshold)
        {
            throw new ArgumentOutOfRangeException(nameof(agentCeiling), "Per-agent denial ceiling must be at least the per-session threshold.");
        }

        _window = window ?? DefaultWindow;
        if (_window <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(window), "Denial budget window must be positive.");
        }

        _retryDeduplicationWindow = retryDeduplicationWindow ?? DefaultRetryDeduplicationWindow;
        if (_retryDeduplicationWindow < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(retryDeduplicationWindow), "Retry deduplication window cannot be negative.");
        }

        _lockdownCooldown = lockdownCooldown ?? DefaultLockdownCooldown;
        if (_lockdownCooldown < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(lockdownCooldown), "Lockdown cooldown cannot be negative.");
        }
    }

    public int Threshold => _threshold;

    public int AgentCeiling => _agentCeiling;

    public TimeSpan Window => _window;

    public TimeSpan RetryDeduplicationWindow => _retryDeduplicationWindow;

    public TimeSpan LockdownCooldown => _lockdownCooldown;

    /// <summary>True while <paramref name="agentId"/> is inside its scoped auto-cooldown window.</summary>
    public bool IsAgentInCooldown(string agentId, DateTimeOffset utcNow)
    {
        var agent = NormalizeAgentId(agentId);
        lock (_gate)
        {
            return _agentBuckets.TryGetValue(agent, out var agentState) &&
                   agentState.CooldownUntilUtc is { } until &&
                   utcNow < until;
        }
    }

    public DenialBudgetResult RecordBlock(
        string agentId,
        string? sessionId,
        DateTimeOffset utcNow,
        string? target = null,
        string? ruleId = null)
    {
        var agent = NormalizeAgentId(agentId);
        var key = BuildKey(agent, sessionId);
        lock (_gate)
        {
            PruneStaleBucketsLocked(_buckets, utcNow);
            PruneStaleBucketsLocked(_agentBuckets, utcNow);

            if (!_buckets.TryGetValue(key, out var state))
            {
                state = new BucketState();
                _buckets[key] = state;
            }

            if (!_agentBuckets.TryGetValue(agent, out var agentState))
            {
                agentState = new BucketState();
                _agentBuckets[agent] = agentState;
            }

            PruneWindow(state, _threshold, utcNow);
            PruneWindow(agentState, _agentCeiling, utcNow);
            state.LastSeenUtc = utcNow;
            agentState.LastSeenUtc = utcNow;

            // Only deduplicate identical retries when a non-empty target is present so blocks
            // without a target (same ruleId, empty target) cannot be collapsed to evade the budget.
            if (_retryDeduplicationWindow > TimeSpan.Zero &&
                !string.IsNullOrWhiteSpace(target))
            {
                PruneRetries(state, utcNow);
                var retryKey = $"{target.Trim()}|{(ruleId ?? string.Empty).Trim()}";
                if (state.RecentRetries.TryGetValue(retryKey, out var lastRetryUtc) &&
                    utcNow >= lastRetryUtc &&
                    utcNow - lastRetryUtc < _retryDeduplicationWindow)
                {
                    var currentCount = state.Timestamps.Count;
                    var currentlyTripped = currentCount >= _threshold || agentState.Timestamps.Count >= _agentCeiling;
                    return new DenialBudgetResult(key, currentCount, _threshold, currentlyTripped, NewlyTripped: false)
                    {
                        AgentId = agent,
                        CooldownUntilUtc = agentState.CooldownUntilUtc is { } activeUntil && utcNow < activeUntil
                            ? activeUntil
                            : null,
                    };
                }

                if (state.RecentRetries.Count >= MaxTrackedRetriesPerBucket)
                {
                    state.RecentRetries.Clear();
                }

                state.RecentRetries[retryKey] = utcNow;
            }

            state.Timestamps.Enqueue(utcNow);
            agentState.Timestamps.Enqueue(utcNow);

            var sessionCount = state.Timestamps.Count;
            var agentCount = agentState.Timestamps.Count;
            var sessionTripped = sessionCount >= _threshold;
            var agentTripped = agentCount >= _agentCeiling;

            var sessionNewlyTripped = sessionTripped && !state.TrippedInCurrentWindow;
            if (sessionNewlyTripped)
            {
                state.TrippedInCurrentWindow = true;
            }

            var agentNewlyTripped = agentTripped && !agentState.TrippedInCurrentWindow;
            if (agentNewlyTripped)
            {
                agentState.TrippedInCurrentWindow = true;
            }

            var tripped = sessionTripped || agentTripped;
            var newlyTripped = sessionNewlyTripped || agentNewlyTripped;
            if (newlyTripped && _lockdownCooldown > TimeSpan.Zero)
            {
                var candidateUntil = utcNow <= DateTimeOffset.MaxValue - _lockdownCooldown
                    ? utcNow + _lockdownCooldown
                    : DateTimeOffset.MaxValue;
                if (agentState.CooldownUntilUtc is null || candidateUntil > agentState.CooldownUntilUtc)
                {
                    agentState.CooldownUntilUtc = candidateUntil;
                }
            }

            var effectiveCount = agentTripped && !sessionTripped ? agentCount : sessionCount;
            var effectiveThreshold = agentTripped && !sessionTripped ? _agentCeiling : _threshold;
            var effectiveKey = agentTripped && !sessionTripped ? agent : key;
            var cooldownUntil = agentState.CooldownUntilUtc is { } until && utcNow < until ? until : (DateTimeOffset?)null;

            return new DenialBudgetResult(effectiveKey, effectiveCount, effectiveThreshold, tripped, newlyTripped)
            {
                AgentId = agent,
                CooldownUntilUtc = cooldownUntil,
            };
        }
    }

    public void Reset(string agentId, string? sessionId)
    {
        var agent = NormalizeAgentId(agentId);
        var key = BuildKey(agent, sessionId);
        lock (_gate)
        {
            _buckets.Remove(key);
            if (string.IsNullOrWhiteSpace(sessionId))
            {
                _agentBuckets.Remove(agent);
            }
        }
    }

    public void ResetAgent(string agentId)
    {
        var agent = NormalizeAgentId(agentId);
        var prefix = agent + "::";
        lock (_gate)
        {
            _agentBuckets.Remove(agent);
            var matchingKeys = _buckets.Keys
                .Where(k => k.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .ToList();
            foreach (var k in matchingKeys)
            {
                _buckets.Remove(k);
            }
        }
    }

    private void PruneWindow(BucketState state, int threshold, DateTimeOffset utcNow)
    {
        var cutoff = SafeCutoff(utcNow);
        while (state.Timestamps.Count > 0 && state.Timestamps.Peek() < cutoff)
        {
            state.Timestamps.Dequeue();
        }

        if (state.Timestamps.Count < threshold)
        {
            state.TrippedInCurrentWindow = false;
        }
    }

    private void PruneStaleBucketsLocked(Dictionary<string, BucketState> buckets, DateTimeOffset utcNow)
    {
        if (buckets.Count < MaxTrackedBuckets)
        {
            return;
        }

        var cutoff = SafeCutoff(utcNow);
        var staleKeys = new List<string>();
        foreach (var pair in buckets)
        {
            if (pair.Value.LastSeenUtc < cutoff)
            {
                staleKeys.Add(pair.Key);
            }
        }

        foreach (var key in staleKeys)
        {
            buckets.Remove(key);
        }

        // Enforce a hard upper bound of MaxTrackedBuckets even when all entries are within the
        // active window, evicting the oldest entries first so unique session floods cannot grow
        // memory unboundedly.
        while (buckets.Count >= MaxTrackedBuckets)
        {
            string? oldestKey = null;
            var oldestTime = DateTimeOffset.MaxValue;
            foreach (var pair in buckets)
            {
                if (oldestKey is null || pair.Value.LastSeenUtc < oldestTime)
                {
                    oldestKey = pair.Key;
                    oldestTime = pair.Value.LastSeenUtc;
                }
            }

            if (oldestKey is null)
            {
                break;
            }

            buckets.Remove(oldestKey);
        }
    }

    private DateTimeOffset SafeCutoff(DateTimeOffset utcNow) =>
        utcNow > DateTimeOffset.MinValue + _window
            ? utcNow - _window
            : DateTimeOffset.MinValue;

    private static string NormalizeAgentId(string? agentId) =>
        string.IsNullOrWhiteSpace(agentId) ? "unknown" : agentId.Trim();

    private static string BuildKey(string agent, string? sessionId)
    {
        var session = string.IsNullOrWhiteSpace(sessionId) ? "default" : sessionId.Trim();
        return $"{agent}::{session}";
    }

    private void PruneRetries(BucketState state, DateTimeOffset utcNow)
    {
        if (state.RecentRetries.Count == 0)
        {
            return;
        }

        var cutoff = utcNow > DateTimeOffset.MinValue + _retryDeduplicationWindow
            ? utcNow - _retryDeduplicationWindow
            : DateTimeOffset.MinValue;
        List<string>? expired = null;
        foreach (var pair in state.RecentRetries)
        {
            if (pair.Value <= cutoff)
            {
                expired ??= [];
                expired.Add(pair.Key);
            }
        }

        if (expired is not null)
        {
            foreach (var key in expired)
            {
                state.RecentRetries.Remove(key);
            }
        }
    }

    private sealed class BucketState
    {
        public Queue<DateTimeOffset> Timestamps { get; } = new();
        public Dictionary<string, DateTimeOffset> RecentRetries { get; } = new(StringComparer.OrdinalIgnoreCase);
        public DateTimeOffset LastSeenUtc { get; set; }
        public bool TrippedInCurrentWindow { get; set; }
        public DateTimeOffset? CooldownUntilUtc { get; set; }
    }
}
