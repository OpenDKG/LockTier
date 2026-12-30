// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.NetworkInformation;
using LockTier.Contracts.Privacy;

namespace LockTier.Service.Hosting.Dns;

/// <summary>
/// Keeps a running <see cref="DnsProxyServer"/> pointed at live upstreams when the platform
/// redirects system DNS to it (<see cref="IPrivacyDnsPlatform.RediscoversUpstreams"/>). The
/// system resolvers are re-read every <see cref="PollInterval"/>, or every
/// <see cref="FailingPollInterval"/> while the proxy reports an upstream failure streak of at
/// least <see cref="FailureStreakThreshold"/>. A changed set is swapped in without touching the
/// listeners. The pure decision lives in <see cref="Decide"/> so it is unit-tested.
/// </summary>
public static class UpstreamRediscovery
{
    public static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(10);

    public static readonly TimeSpan FailingPollInterval = TimeSpan.FromSeconds(2);

    public const int FailureStreakThreshold = 3;

    /// <summary>
    /// The upstream list to switch to, or null to keep the current one. Loopback addresses are
    /// never upstreams (they are this resolver: the platform returns the saved pre-redirect
    /// servers instead); an empty or loopback-only discovery keeps the current list, because
    /// "nothing found" during a network transition must not drop a working upstream. The same
    /// set in the same order is not a change, however long the failure streak is.
    /// </summary>
    public static IReadOnlyList<IPEndPoint>? Decide(
        IReadOnlyList<IPEndPoint> current,
        IReadOnlyList<IPEndPoint> discovered)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(discovered);

        var candidates = new List<IPEndPoint>();
        foreach (var endpoint in discovered)
        {
            if (!IPAddress.IsLoopback(endpoint.Address) && !candidates.Contains(endpoint))
            {
                candidates.Add(endpoint);
            }
        }

        if (candidates.Count == 0)
        {
            return null;
        }

        return candidates.SequenceEqual(current) ? null : candidates;
    }

    /// <summary>Whether a discovery is due at <paramref name="now"/>.</summary>
    public static bool IsDue(DateTimeOffset lastDiscovery, DateTimeOffset now, long failureStreak)
    {
        var interval = failureStreak >= FailureStreakThreshold ? FailingPollInterval : PollInterval;
        return now - lastDiscovery >= interval;
    }

    /// <summary>
    /// Whether a running resolver should be watched at all: true whenever the platform redirects
    /// system DNS to it, even when an explicit upstream is configured, so
    /// <see cref="DnsUpstream.PreservedSystemResolvers"/> is refreshed/cleared on network changes.
    /// An explicit upstream (IP, list or DoH URL) itself is never replaced by discovery.
    /// </summary>
    public static bool ShouldWatch(IPrivacyDnsPlatform platform, PrivacyShieldSettings settings)
    {
        ArgumentNullException.ThrowIfNull(platform);
        ArgumentNullException.ThrowIfNull(settings);
        return platform.RediscoversUpstreams;
    }

    /// <summary>
    /// One discovery: re-reads the system resolvers, refreshes/clears
    /// <see cref="DnsUpstream.PreservedSystemResolvers"/> even when an explicit upstream is set,
    /// and when no explicit upstream is configured applies the start path's selection
    /// (<see cref="DnsUpstream.SelectSystemTargets"/> with the settings' <c>EncryptDnsViaDoh</c>) and
    /// swaps the result into <paramref name="server"/> when it differs from the targets in use.
    /// Returns true when the server's active upstreams changed.
    /// </summary>
    public static bool Rediscover(
        DnsProxyServer server,
        IPrivacyDnsPlatform platform,
        Action<string> log,
        PrivacyShieldSettings settings)
    {
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(platform);
        ArgumentNullException.ThrowIfNull(log);
        ArgumentNullException.ThrowIfNull(settings);

        var streak = server.UpstreamFailureStreak;
        IReadOnlyList<IPEndPoint> discovered;
        try
        {
            discovered = platform.DiscoverUpstreams();
        }
#pragma warning disable CA1031 // A failed tool call must not end the watch; the next tick retries.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            log($"upstream rediscovery failed: {exception.Message}");
            return false;
        }

        // Loopback-free, de-duplicated discovery; null when nothing usable was found.
        var candidates = Decide([], discovered);
        if (candidates is not null)
        {
            DnsUpstream.CapturePreservedSystemResolvers(candidates);
        }

        if (!string.IsNullOrWhiteSpace(settings.UpstreamDns))
        {
            if (streak >= FailureStreakThreshold)
            {
                server.RecycleDohConnections(force: false);
            }

            return false;
        }

        var replacement = candidates is null
            ? null
            : DnsUpstream.SelectSystemTargets(candidates, settings.EncryptDnsViaDoh);
        if (replacement is null || replacement.Count == 0 || replacement.SequenceEqual(server.Targets))
        {
            if (streak >= FailureStreakThreshold)
            {
                server.RecycleDohConnections(force: false);
                log($"upstreams unchanged ({server.Upstream}) after {streak} consecutive failures");
            }

            return false;
        }

        var previous = server.Upstream;
        server.UpdateTargets(replacement);
        log($"upstreams changed: {previous} -> {server.Upstream}" +
            (streak > 0 ? $" (after {streak} consecutive failures)" : string.Empty));
        return true;
    }

    internal static bool IsStaticDohConfigured(DnsProxyServer server, PrivacyShieldSettings settings) =>
        !string.IsNullOrWhiteSpace(settings.UpstreamDns) &&
        server.Targets.Count > 0 &&
        server.Targets.All(target => target.IsDoh);

    /// <summary>
    /// Watches <paramref name="server"/> until <paramref name="cancellationToken"/> fires: ticks
    /// every <see cref="FailingPollInterval"/>, runs <see cref="Rediscover"/> when
    /// <see cref="IsDue"/> or when <see cref="NetworkChange.NetworkAddressChanged"/> fires.
    /// When static DoH upstreams are configured, avoids spawning OS DNS inspection subprocesses
    /// every 10s idle / 2s offline and only refreshes preserved system resolvers on network changes.
    /// </summary>
    public static async Task WatchAsync(
        DnsProxyServer server,
        IPrivacyDnsPlatform platform,
        Action<string> log,
        PrivacyShieldSettings settings,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(platform);
        ArgumentNullException.ThrowIfNull(log);
        ArgumentNullException.ThrowIfNull(settings);

        var staticDoh = IsStaticDohConfigured(server, settings);
        log(staticDoh
            ? "upstream rediscovery active: event-driven on network changes (static DoH upstream configured; idle polling disabled)"
            : $"upstream rediscovery active: every {PollInterval.TotalSeconds:0} s, every {FailingPollInterval.TotalSeconds:0} s after {FailureStreakThreshold} consecutive upstream failures");

        using var networkChangedSignal = new SemaphoreSlim(0, 1);
        void OnNetworkChanged(object? sender, EventArgs e)
        {
            if (networkChangedSignal.CurrentCount == 0)
            {
                try
                {
                    networkChangedSignal.Release();
                }
                catch (SemaphoreFullException)
                {
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }

        NetworkChange.NetworkAddressChanged += OnNetworkChanged;
        try
        {
            var last = DateTimeOffset.UtcNow;
            while (!cancellationToken.IsCancellationRequested)
            {
                bool signaled;
                try
                {
                    if (staticDoh)
                    {
                        await networkChangedSignal.WaitAsync(cancellationToken).ConfigureAwait(false);
                        signaled = true;
                    }
                    else
                    {
                        signaled = await networkChangedSignal
                            .WaitAsync(FailingPollInterval, cancellationToken)
                            .ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                var now = DateTimeOffset.UtcNow;
                if (!signaled && !IsDue(last, now, server.UpstreamFailureStreak))
                {
                    continue;
                }

                last = now;
                Rediscover(server, platform, log, settings);
            }
        }
        finally
        {
            NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
        }
    }
}
