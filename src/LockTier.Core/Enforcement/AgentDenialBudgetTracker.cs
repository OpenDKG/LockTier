// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Core.Enforcement;

/// <summary>Result of recording a blocked agent action against the per-session denial budget.</summary>
public sealed record DenialBudgetResult(
    string BucketKey,
    int CountInWindow,
    int Threshold,
    bool Tripped,
    bool NewlyTripped);

/// <summary>
/// Per-session denial-budget circuit breaker for AI agents.
/// Tracks blocked enforcement verdicts in a sliding time window; once an agent exceeds the
/// configured threshold (default: 5 blocks within 60 seconds), the breaker trips so LockTier can
/// automatically engage OS-level Agent Lockdown instead of letting a prompt-injected or looping
/// agent probe indefinitely for bypasses.
/// </summary>
public sealed class AgentDenialBudgetTracker
{
    public const int DefaultMaxDenials = 5;
    public static readonly TimeSpan DefaultWindow = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan DefaultRetryDeduplicationWindow = TimeSpan.FromSeconds(8);

    private const int MaxTrackedBuckets = 256;
    private const int MaxTrackedRetriesPerBucket = 64;

    private readonly int _threshold;
    private readonly TimeSpan _window;
    private readonly TimeSpan _retryDeduplicationWindow;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, BucketState> _buckets = new(StringComparer.OrdinalIgnoreCase);

    public AgentDenialBudgetTracker(
        int threshold = DefaultMaxDenials,
        TimeSpan? window = null,
        TimeSpan? retryDeduplicationWindow = null)
    {
        if (threshold < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(threshold), "Denial budget threshold must be at least 1.");
        }

        _threshold = threshold;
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
    }

    public int Threshold => _threshold;

    public TimeSpan Window => _window;

    public TimeSpan RetryDeduplicationWindow => _retryDeduplicationWindow;

    public DenialBudgetResult RecordBlock(
        string agentId,
        string? sessionId,
        DateTimeOffset utcNow,
        string? target = null,
        string? ruleId = null)
    {
        var key = BuildKey(agentId, sessionId);
        lock (_gate)
        {
            PruneStaleBucketsLocked(utcNow);

            if (!_buckets.TryGetValue(key, out var state))
            {
                state = new BucketState();
                _buckets[key] = state;
            }

            PruneWindow(state, utcNow);
            state.LastSeenUtc = utcNow;

            if (_retryDeduplicationWindow > TimeSpan.Zero &&
                (!string.IsNullOrWhiteSpace(target) || !string.IsNullOrWhiteSpace(ruleId)))
            {
                PruneRetries(state, utcNow);
                var retryKey = $"{(target ?? string.Empty).Trim()}|{(ruleId ?? string.Empty).Trim()}";
                if (state.RecentRetries.TryGetValue(retryKey, out var lastRetryUtc) &&
                    utcNow >= lastRetryUtc &&
                    utcNow - lastRetryUtc < _retryDeduplicationWindow)
                {
                    var currentCount = state.Timestamps.Count;
                    return new DenialBudgetResult(key, currentCount, _threshold, currentCount >= _threshold, NewlyTripped: false);
                }

                if (state.RecentRetries.Count >= MaxTrackedRetriesPerBucket)
                {
                    state.RecentRetries.Clear();
                }

                state.RecentRetries[retryKey] = utcNow;
            }

            state.Timestamps.Enqueue(utcNow);

            var count = state.Timestamps.Count;
            var tripped = count >= _threshold;
            var newlyTripped = tripped && !state.TrippedInCurrentWindow;
            if (newlyTripped)
            {
                state.TrippedInCurrentWindow = true;
            }

            return new DenialBudgetResult(key, count, _threshold, tripped, newlyTripped);
        }
    }

    public void Reset(string agentId, string? sessionId)
    {
        var key = BuildKey(agentId, sessionId);
        lock (_gate)
        {
            _buckets.Remove(key);
        }
    }

    private void PruneWindow(BucketState state, DateTimeOffset utcNow)
    {
        var cutoff = SafeCutoff(utcNow);
        while (state.Timestamps.Count > 0 && state.Timestamps.Peek() < cutoff)
        {
            state.Timestamps.Dequeue();
        }

        if (state.Timestamps.Count < _threshold)
        {
            state.TrippedInCurrentWindow = false;
        }
    }

    private void PruneStaleBucketsLocked(DateTimeOffset utcNow)
    {
        if (_buckets.Count < MaxTrackedBuckets)
        {
            return;
        }

        var cutoff = SafeCutoff(utcNow);
        var staleKeys = new List<string>();
        foreach (var pair in _buckets)
        {
            if (pair.Value.LastSeenUtc < cutoff)
            {
                staleKeys.Add(pair.Key);
            }
        }

        foreach (var key in staleKeys)
        {
            _buckets.Remove(key);
        }

        // Enforce a hard upper bound of MaxTrackedBuckets even when all entries are within the
        // active window, evicting the oldest entries first so unique session floods cannot grow
        // memory unboundedly.
        while (_buckets.Count >= MaxTrackedBuckets)
        {
            string? oldestKey = null;
            var oldestTime = DateTimeOffset.MaxValue;
            foreach (var pair in _buckets)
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

            _buckets.Remove(oldestKey);
        }
    }

    private DateTimeOffset SafeCutoff(DateTimeOffset utcNow) =>
        utcNow > DateTimeOffset.MinValue + _window
            ? utcNow - _window
            : DateTimeOffset.MinValue;

    private static string BuildKey(string agentId, string? sessionId)
    {
        var agent = string.IsNullOrWhiteSpace(agentId) ? "unknown" : agentId.Trim();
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
    }
}
