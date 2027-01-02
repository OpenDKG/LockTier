// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using LockTier.Contracts;
using LockTier.Contracts.Privacy;

namespace LockTier.Service.Hosting.Dns;

/// <summary>
/// Small loopback DNS filter used by the opt-in Privacy Shield module. It evaluates only the
/// question name, forwards allowed queries to the configured upstream and never changes the
/// system DNS configuration itself (that is the job of <see cref="IPrivacyDnsPlatform"/>).
/// Attribution of a blocked query to the querying app goes through <see cref="IDnsAppAttributor"/>.
/// </summary>
public sealed class DnsProxyServer : IAsyncDisposable
{
    private const int MaxUpstreamResponseBytes = 65535;

    private const int DefaultUdpPayloadSize = 512;

    private const int MaxUdpPayloadSize = 65507;

    private const int MaxTcpQueriesPerConnection = 64;

    // Bound concurrent in-flight lookups so a loopback packet flood cannot pin one outbound socket
    // and task per query inside the privileged service (resource exhaustion/DoS). Keep TCP on a
    // separate, smaller semaphore so idle loopback TCP sockets cannot starve UDP DNS queries.
    public const int MaxInFlightQueries = 256;

    public const int MaxTcpInFlightQueries = 48;

    private readonly SemaphoreSlim _inFlight = new(MaxInFlightQueries, MaxInFlightQueries);

    private readonly SemaphoreSlim _tcpInFlight = new(MaxTcpInFlightQueries, MaxTcpInFlightQueries);

    private static readonly TimeSpan UpstreamTimeout = TimeSpan.FromSeconds(5);

    private static readonly TimeSpan TcpReadTimeout = TimeSpan.FromSeconds(3);

    private static readonly TimeSpan TcpIdleTimeout = TimeSpan.FromSeconds(10);

    private static readonly TimeSpan TcpClientTimeout = TimeSpan.FromSeconds(10);

    private static readonly TimeSpan MultiTargetAttemptTimeout = TimeSpan.FromMilliseconds(3500);

    private static readonly TimeSpan BootstrapUdpTimeout = TimeSpan.FromMilliseconds(2500);

    private static readonly IPEndPoint[] PublicBootstrapResolvers =
    [
        new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53),
        new IPEndPoint(IPAddress.Parse("9.9.9.9"), 53),
    ];

    private readonly UdpClient _udp4;

    private readonly UdpClient? _udp6;

    private readonly TcpListener? _tcp4;

    private readonly TcpListener? _tcp6;

    private volatile PrivacyShieldPolicy _policy;

    /// <summary>Atomically swaps the active DNS filter policy without dropping port 53 listeners.</summary>
    public void UpdatePolicy(PrivacyShieldPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        _policy = policy;
    }

    // Swapped as a whole by UpdateTargets; forwarders read it once per query.
    private volatile IReadOnlyList<DnsUpstreamTarget> _targets;

    // Created when the first DoH target appears (constructor or a later swap).
    private volatile HttpClient? _httpClient;

    private volatile Dictionary<string, IPAddress> _bootstrapByHost =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, (IPAddress Address, DateTimeOffset ExpiresUtc)> _resolvedBootstrapCache =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, Task<IPAddress?>> _resolvingHosts =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly HttpMessageHandler? _dohHandler;

    private readonly Action<PrivacyShieldBlockedEvent>? _onBlocked;

    private readonly Action? _onNetworkOrPowerChanged;

    private const long NetworkOrPowerDebounceMs = 500;

    private readonly object _dohRecycleGate = new();

    private long _lastDohRecycleTicks;

    private long _lastNetworkOrPowerEventTicks;

    private volatile bool _disposed;

    private readonly NetworkAddressChangedEventHandler _networkAddressChangedHandler;

    private readonly WindowsPowerResumeMonitor? _powerResumeMonitor;

    private readonly CancellationTokenSource _cancellation = new();

    private readonly Task _loop4;

    private readonly Task? _loop6;

    private readonly Task? _tcpLoop4;

    private readonly Task? _tcpLoop6;

    private readonly ConcurrentDictionary<string, long> _blockedDomains =
        new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentQueue<PrivacyShieldBlockedEvent> _recentBlocked = new();

    private readonly IDnsAppAttributor? _attributor;

    private long _queries;

    private long _allowed;

    private long _blocked;

    private long _errors;

    private long _upstreamFailureStreak;

    /// <summary>DoH host to bootstrap address map currently used by the DoH connect callback.</summary>
    public IReadOnlyDictionary<string, IPAddress> CurrentDohBootstrapAddresses => _bootstrapByHost;

    public DnsProxyServer(
        PrivacyShieldPolicy policy,
        IReadOnlyList<IPEndPoint> upstreams,
        int port,
        Action<PrivacyShieldBlockedEvent>? onBlocked = null,
        IDnsAppAttributor? attributor = null)
        : this(
            policy,
            (upstreams ?? throw new ArgumentNullException(nameof(upstreams)))
                .Select(endpoint => new DnsUpstreamTarget(endpoint))
                .ToArray(),
            port,
            onBlocked,
            dohHandler: null,
            attributor)
    {
    }

    public DnsProxyServer(
        PrivacyShieldPolicy policy,
        IReadOnlyList<DnsUpstreamTarget> targets,
        int port,
        Action<PrivacyShieldBlockedEvent>? onBlocked = null,
        HttpMessageHandler? dohHandler = null,
        IDnsAppAttributor? attributor = null,
        Action? onNetworkOrPowerChanged = null)
    {
        _policy = policy ?? throw new ArgumentNullException(nameof(policy));
        _targets = targets ?? throw new ArgumentNullException(nameof(targets));
        _onBlocked = onBlocked;
        _attributor = attributor;
        _dohHandler = dohHandler;
        _onNetworkOrPowerChanged = onNetworkOrPowerChanged;
        _lastNetworkOrPowerEventTicks = unchecked(Environment.TickCount64 - NetworkOrPowerDebounceMs);
        _networkAddressChangedHandler = OnNetworkAddressChanged;
        ValidateTargets(targets);

        _udp4 = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
        var networkSubscribed = false;
        try
        {
            DisableWindowsUdpConnReset(_udp4);
            Port = ((IPEndPoint)_udp4.Client.LocalEndPoint!).Port;

            try
            {
                _udp6 = new UdpClient(new IPEndPoint(IPAddress.IPv6Loopback, Port));
                DisableWindowsUdpConnReset(_udp6);
            }
            catch (SocketException exception)
            {
                _udp6 = null;
                Ipv6BindError = exception.Message;
            }

            try
            {
                _tcp4 = new TcpListener(IPAddress.Loopback, Port);
                _tcp4.Start();
            }
            catch (SocketException)
            {
                _tcp4 = null;
            }

            try
            {
                _tcp6 = new TcpListener(IPAddress.IPv6Loopback, Port);
                _tcp6.Start();
            }
            catch (SocketException)
            {
                _tcp6 = null;
            }

            EnsureDohClient(targets);

            NetworkChange.NetworkAddressChanged += _networkAddressChangedHandler;
            networkSubscribed = true;
            if (OperatingSystem.IsWindows())
            {
                _powerResumeMonitor = WindowsPowerResumeMonitor.TryStart(OnPowerResumed);
            }

            _loop4 = ReceiveLoopAsync(_udp4, _cancellation.Token);
            _loop6 = _udp6 is null ? null : ReceiveLoopAsync(_udp6, _cancellation.Token);
            _tcpLoop4 = _tcp4 is null ? null : AcceptLoopAsync(_tcp4, _cancellation.Token);
            _tcpLoop6 = _tcp6 is null ? null : AcceptLoopAsync(_tcp6, _cancellation.Token);
        }
        catch
        {
            HttpClient? httpClientToDispose;
            lock (_dohRecycleGate)
            {
                _disposed = true;
                httpClientToDispose = _httpClient;
                _httpClient = null;
            }

            if (networkSubscribed)
            {
                NetworkChange.NetworkAddressChanged -= _networkAddressChangedHandler;
            }

            _powerResumeMonitor?.Dispose();
            _udp4.Dispose();
            _udp6?.Dispose();
            _tcp4?.Stop();
            _tcp6?.Stop();
            httpClientToDispose?.Dispose();
            _cancellation.Dispose();
            _inFlight.Dispose();
            _tcpInFlight.Dispose();
            throw;
        }
    }

    public int Port { get; }

    /// <summary>True when the IPv6 loopback (<c>[::1]</c>) UDP listener bound successfully.</summary>
    public bool IsIpv6Listening => _udp6 is not null;

    /// <summary>Error text when binding <c>[::1]:Port</c> failed, or null when bound.</summary>
    public string? Ipv6BindError { get; }

    public string BindAddress
    {
        get
        {
            var address = _udp6 is null ? "127.0.0.1" : "127.0.0.1, ::1";
            return _tcp4 is null && _tcp6 is null ? address + " (UDP only)" : address;
        }
    }

    public string Upstream => string.Join(", ", _targets.Select(target => target.DisplayText));

    /// <summary>The plain endpoints of the upstreams in use right now (snapshot).</summary>
    public IReadOnlyList<IPEndPoint> Upstreams => _targets
        .Where(target => target.PlainEndpoint is not null)
        .Select(target => target.PlainEndpoint!)
        .ToArray();

    /// <summary>The upstream targets in use right now (snapshot).</summary>
    public IReadOnlyList<DnsUpstreamTarget> Targets => _targets;

    /// <summary>
    /// Consecutive allowed queries that no upstream answered; reset by the next answered query.
    /// A growing streak means the upstreams are gone (network change), not that a domain is bad.
    /// </summary>
    public long UpstreamFailureStreak => Interlocked.Read(ref _upstreamFailureStreak);

    /// <summary>
    /// Replaces the upstream list with plain UDP/TCP endpoints without touching the listeners
    /// (same meaning as the endpoint constructor: no DoH upgrade).
    /// </summary>
    public void UpdateUpstreams(IReadOnlyList<IPEndPoint> upstreams)
    {
        ArgumentNullException.ThrowIfNull(upstreams);
        if (upstreams.Count == 0)
        {
            throw new ArgumentException("At least one upstream DNS endpoint is required.", nameof(upstreams));
        }

        UpdateTargets(upstreams.Select(endpoint => new DnsUpstreamTarget(endpoint)).ToArray());
    }

    /// <summary>
    /// Replaces the upstream targets without touching the listeners (used when the system
    /// resolvers change while Privacy Shield is on). Queries in flight finish against the old list.
    /// </summary>
    public void UpdateTargets(IReadOnlyList<DnsUpstreamTarget> targets)
    {
        ValidateTargets(targets);
        var copy = targets.ToArray();
        EnsureDohClient(copy);
        _targets = copy;
        Interlocked.Exchange(ref _upstreamFailureStreak, 0);
    }

    private static void ValidateTargets(IReadOnlyList<DnsUpstreamTarget> targets)
    {
        if (targets.Count == 0)
        {
            throw new ArgumentException("At least one upstream DNS target is required.", nameof(targets));
        }

        if (targets.Any(target => target is null || (!target.IsDoh && target.PlainEndpoint is null)))
        {
            throw new ArgumentException("Every upstream DNS target must specify a DoH URI or IP endpoint.", nameof(targets));
        }
    }

    private void EnsureDohClient(IReadOnlyList<DnsUpstreamTarget> targets)
    {
        _bootstrapByHost = BuildBootstrapMap(targets);
        _resolvedBootstrapCache.Clear();
        if (!targets.Any(target => target.IsDoh))
        {
            return;
        }

        lock (_dohRecycleGate)
        {
            if (_disposed || _cancellation.IsCancellationRequested)
            {
                return;
            }

            if (_httpClient is null)
            {
                _httpClient = _dohHandler is not null
                    ? new HttpClient(_dohHandler, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan }
                    : CreateDohHttpClient();
            }
        }
    }

    private static Dictionary<string, IPAddress> BuildBootstrapMap(IReadOnlyList<DnsUpstreamTarget> targets)
    {
        var bootstrapByHost = new Dictionary<string, IPAddress>(StringComparer.OrdinalIgnoreCase);
        foreach (var target in targets)
        {
            if (target.DohUri is not null &&
                target.BootstrapAddress is not null &&
                !DnsUpstream.IsDisallowedUpstreamAddress(target.BootstrapAddress))
            {
                bootstrapByHost.TryAdd(target.DohUri.DnsSafeHost, target.BootstrapAddress);
            }
        }

        return bootstrapByHost;
    }

    private void NoteForwardResult(bool answered)
    {
        if (answered)
        {
            Interlocked.Exchange(ref _upstreamFailureStreak, 0);
        }
        else
        {
            var streak = Interlocked.Increment(ref _upstreamFailureStreak);
            if (streak >= 3 && streak % 3 == 0)
            {
                // Recycle stale pooled HTTP/2 DoH sockets after consecutive failures even when
                // configured DoH targets are static (e.g. after sleep/wake or NAT/VPN reset).
                RecycleDohConnections(force: false);
            }
        }
    }

    /// <summary>
    /// Replaces the pooled DoH <see cref="HttpClient"/> / <see cref="SocketsHttpHandler"/> and clears
    /// cached custom-DoH bootstrap IPs so half-open sockets left behind by sleep/wake or network
    /// changes do not cause prolonged DNS blackouts.
    /// </summary>
    public void RecycleDohConnections(bool force = false)
    {
        _resolvedBootstrapCache.Clear();
        if (_dohHandler is not null || _disposed || _cancellation.IsCancellationRequested)
        {
            return;
        }

        if (!_targets.Any(target => target.IsDoh))
        {
            return;
        }

        HttpClient? previous = null;
        lock (_dohRecycleGate)
        {
            if (_disposed || _cancellation.IsCancellationRequested)
            {
                return;
            }

            var nowTicks = Environment.TickCount64;
            if (!force && unchecked(nowTicks - _lastDohRecycleTicks) < 2_000)
            {
                return;
            }

            _lastDohRecycleTicks = nowTicks;
            previous = _httpClient;
            _httpClient = CreateDohHttpClient();
        }

        if (previous is not null)
        {
            // Dispose the old pool after a short grace window so in-flight DoH requests finish cleanly.
            _ = Task.Delay(TimeSpan.FromSeconds(10)).ContinueWith(
                static (_, state) => ((HttpClient)state!).Dispose(),
                previous,
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e) => HandleNetworkOrPowerChange();

    private void OnPowerResumed() => HandleNetworkOrPowerChange();

    private void HandleNetworkOrPowerChange()
    {
        if (_disposed || _cancellation.IsCancellationRequested)
        {
            return;
        }

        var nowTicks = Environment.TickCount64;
        var previousTicks = Volatile.Read(ref _lastNetworkOrPowerEventTicks);
        if (unchecked(nowTicks - previousTicks) < NetworkOrPowerDebounceMs)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _lastNetworkOrPowerEventTicks, nowTicks, previousTicks) != previousTicks)
        {
            return;
        }

        RecycleDohConnections(force: true);
        NotifyNetworkOrPowerChanged();
    }

    private void NotifyNetworkOrPowerChanged()
    {
        if (_onNetworkOrPowerChanged is not { } callback)
        {
            return;
        }

        _ = Task.Run(() =>
        {
            try
            {
                callback();
            }
            catch
            {
                // Best-effort notification (e.g. refreshing WFP port-853 VPN process exemptions).
            }
        });
    }

    public PrivacyShieldStatus Snapshot(PrivacyShieldSettings settings)
    {
        var top = _blockedDomains
            .OrderByDescending(pair => pair.Value)
            .ThenBy(pair => pair.Key, StringComparer.OrdinalIgnoreCase)
            .Take(10)
            .Select(pair => new PrivacyShieldTopDomain(pair.Key, pair.Value))
            .ToArray();

        var allDoh = _targets.All(target => target.IsDoh);
        var anyDoh = _targets.Any(target => target.IsDoh);
        // The DoH port comes from each configured URL, so do not name one fixed port here.
        var transportNote = allDoh
            ? "Outbound queries are encrypted with DoH (HTTPS)."
            : anyDoh
                ? "Outbound queries prefer DoH (HTTPS); non-DoH upstreams remain plain DNS."
                : "Outbound queries use plain UDP/TCP DNS.";

        var ipv6Warning = _udp6 is null
            ? $" IPv6 loopback ([::1]:{Port}) listener failed to bind ({Ipv6BindError ?? "unavailable"}); IPv6 DNS redirect is disabled."
            : string.Empty;

        return new PrivacyShieldStatus
        {
            State = "Active",
            Enabled = true,
            Running = true,
            Port = Port,
            BindAddress = BindAddress,
            Upstream = Upstream,
            Queries = Interlocked.Read(ref _queries),
            Allowed = Interlocked.Read(ref _allowed),
            Blocked = Interlocked.Read(ref _blocked),
            Errors = Interlocked.Read(ref _errors),
            RuleCount = _policy.RuleCount,
            TopBlocked = top,
            RecentBlocked = _recentBlocked
                .ToArray()
                .Reverse()
                .Take(50)
                .ToArray(),
            Detail = $"Resolved {Interlocked.Read(ref _allowed)} and blocked {Interlocked.Read(ref _blocked)} queries. " +
                     $"{transportNote}{ipv6Warning} " +
                     "DNS filtering is not complete traffic filtering; DoH/DoT/DoQ and hardcoded IPs bypass local filtering.",
        };
    }

    public async ValueTask DisposeAsync()
    {
        HttpClient? httpClientToDispose;
        lock (_dohRecycleGate)
        {
            _disposed = true;
            httpClientToDispose = _httpClient;
            _httpClient = null;
        }

        await _cancellation.CancelAsync().ConfigureAwait(false);
        NetworkChange.NetworkAddressChanged -= _networkAddressChangedHandler;
        _powerResumeMonitor?.Dispose();
        _udp4.Dispose();
        _udp6?.Dispose();
        _tcp4?.Stop();
        _tcp6?.Stop();
        httpClientToDispose?.Dispose();

        try
        {
            await _loop4.ConfigureAwait(false);
            if (_loop6 is not null)
            {
                await _loop6.ConfigureAwait(false);
            }

            if (_tcpLoop4 is not null)
            {
                await _tcpLoop4.ConfigureAwait(false);
            }

            if (_tcpLoop6 is not null)
            {
                await _tcpLoop6.ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }

        _cancellation.Dispose();
        _inFlight.Dispose();
        _tcpInFlight.Dispose();
    }

    private static void DisableWindowsUdpConnReset(UdpClient client)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            // SIO_UDP_CONNRESET (-1744830452): prevent ICMP Port Unreachable from causing
            // WSAECONNRESET spin-loops on ReceiveAsync.
            client.Client.IOControl((IOControlCode)(-1744830452), [0, 0, 0, 0], null);
        }
        catch
        {
        }
    }

    private async Task ReceiveLoopAsync(UdpClient client, CancellationToken cancellationToken)
    {
        var consecutiveSocketErrors = 0;
        while (!cancellationToken.IsCancellationRequested)
        {
            UdpReceiveResult request;
            try
            {
                request = await client.ReceiveAsync(cancellationToken).ConfigureAwait(false);
                consecutiveSocketErrors = 0;
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (SocketException)
            {
                Interlocked.Increment(ref _errors);
                consecutiveSocketErrors++;
                var backoffMs = Math.Min(500, 50 * (1 << Math.Min(consecutiveSocketErrors - 1, 4)));
                try
                {
                    await Task.Delay(backoffMs, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                continue;
            }

            if (!_inFlight.Wait(0, CancellationToken.None))
            {
                Interlocked.Increment(ref _errors);
                _ = SendAsync(client, DnsProtocol.BuildError(request.Buffer, 2), request.RemoteEndPoint);
                continue;
            }

            _ = HandleQueryAsync(client, request, cancellationToken);
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken cancellationToken)
    {
        var consecutiveSocketErrors = 0;
        while (!cancellationToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
                consecutiveSocketErrors = 0;
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (SocketException)
            {
                Interlocked.Increment(ref _errors);
                consecutiveSocketErrors++;
                var backoffMs = Math.Min(500, 50 * (1 << Math.Min(consecutiveSocketErrors - 1, 4)));
                try
                {
                    await Task.Delay(backoffMs, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                continue;
            }

            if (!_tcpInFlight.Wait(0, CancellationToken.None))
            {
                Interlocked.Increment(ref _errors);
                client.Dispose();
                continue;
            }

            _ = HandleTcpClientAsync(client, cancellationToken);
        }
    }

    private async Task HandleTcpClientAsync(TcpClient client, CancellationToken cancellationToken)
    {
        try
        {
            await HandleTcpClientCoreAsync(client, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                _tcpInFlight.Release();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private async Task HandleTcpClientCoreAsync(TcpClient client, CancellationToken cancellationToken)
    {
        var queryReceived = false;
        using (client)
        using (var stream = client.GetStream())
        {
            try
            {
                for (var queryIndex = 0; queryIndex < MaxTcpQueriesPerConnection && !cancellationToken.IsCancellationRequested; queryIndex++)
                {
                    queryReceived = false;
                    using var lengthTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    lengthTimeout.CancelAfter(queryIndex == 0 ? TcpReadTimeout : TcpIdleTimeout);

                    var lengthBytes = await ReadExactAsync(stream, 2, lengthTimeout.Token).ConfigureAwait(false);
                    if (lengthBytes is null)
                    {
                        return;
                    }

                    var length = (lengthBytes[0] << 8) | lengthBytes[1];
                    if (length is <= 0 or > DnsProtocol.MaxQueryBytes)
                    {
                        Interlocked.Increment(ref _errors);
                        return;
                    }

                    using var bodyTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    bodyTimeout.CancelAfter(TcpReadTimeout);
                    var query = await ReadExactAsync(stream, length, bodyTimeout.Token).ConfigureAwait(false);
                    if (query is null)
                    {
                        return;
                    }

                    queryReceived = true;
                    Interlocked.Increment(ref _queries);
                    if (!DnsProtocol.TryParseQuery(query, out var parsed) || parsed is null)
                    {
                        Interlocked.Increment(ref _errors);
                        using var errWriteTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                        errWriteTimeout.CancelAfter(TcpClientTimeout);
                        await WriteTcpAsync(stream, DnsProtocol.BuildError(query, 1), errWriteTimeout.Token)
                            .ConfigureAwait(false);
                        return;
                    }

                    var decision = _policy.Evaluate(parsed.Domain);
                    byte[] response;
                    if (decision.InvalidDomain)
                    {
                        // Fail closed (FORMERR) when the query name cannot be normalized for policy evaluation
                        // rather than forwarding raw bytes upstream uninspected.
                        Interlocked.Increment(ref _errors);
                        response = DnsProtocol.BuildResponse(query, parsed.QuestionEnd, 1);
                    }
                    else if (decision.Blocked)
                    {
                        Interlocked.Increment(ref _blocked);
                        RecordBlocked(
                            parsed.Domain,
                            decision,
                            client.Client.RemoteEndPoint as IPEndPoint,
                            tcp: true,
                            cancellationToken);
                        response = DnsProtocol.BuildBlockedNxDomainWithSoa(query, parsed.QuestionEnd);
                    }
                    else
                    {
                        var forwarded = await ForwardToTargetsAsync(
                            parsed.Domain,
                            query,
                            parsed.QuestionEnd,
                            preferTcpForPlain: true,
                            cancellationToken).ConfigureAwait(false);
                        if (forwarded is null)
                        {
                            Interlocked.Increment(ref _errors);
                            response = DnsProtocol.BuildResponse(query, parsed.QuestionEnd, 2);
                        }
                        else
                        {
                            Interlocked.Increment(ref _allowed);
                            response = forwarded;
                        }
                    }

                    using var writeTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    writeTimeout.CancelAfter(TcpClientTimeout);
                    await WriteTcpAsync(stream, response, writeTimeout.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
            catch (Exception exception) when (exception is
                         IOException or SocketException or OperationCanceledException or ObjectDisposedException)
            {
                if (queryReceived)
                {
                    Interlocked.Increment(ref _errors);
                }
            }
        }
    }

    private async Task<byte[]?> ForwardToTargetsAsync(
        string domain,
        byte[] query,
        int questionEnd,
        bool preferTcpForPlain,
        CancellationToken cancellationToken)
    {
        // Strict Offline Mode fails closed before any DoH, UDP or TCP upstream is touched: the
        // caller answers the allowed query with a local SERVFAIL. Blocklist decisions happen
        // earlier and remain purely local.
        if (StrictOfflineGate.IsActive())
        {
            return null;
        }

        var response = await ForwardToTargetsCoreAsync(domain, query, questionEnd, preferTcpForPlain, cancellationToken)
            .ConfigureAwait(false);
        NoteForwardResult(response is not null);
        return response;
    }

    private async Task<byte[]?> ForwardToTargetsCoreAsync(
        string domain,
        byte[] query,
        int questionEnd,
        bool preferTcpForPlain,
        CancellationToken cancellationToken)
    {
        var targets = _targets;
        var attemptTimeout = targets.Count > 1 ? MultiTargetAttemptTimeout : UpstreamTimeout;

        // Route private/LAN/corporate/VPN suffixes (e.g. *.local, *.lan, *.ts.net, *.corp,
        // *.mshome.net, fritz.box, *.private, *.ddev.site, *.test, single-label hostnames, private
        // reverse DNS) to preserved non-loopback system resolvers when outbound targets use DoH,
        // and NEVER fall through to public DoH when local resolvers are missing or fail.
        if (DnsUpstream.IsLocalOrPrivateDomain(domain) &&
            targets.Any(target => target.IsDoh))
        {
            var localResolvers = DnsUpstream.PreservedSystemResolvers;
            if (_dohHandler is null)
            {
                foreach (var localEndpoint in localResolvers)
                {
                    var localResponse = preferTcpForPlain
                        ? await ForwardTcpEndpointAsync(localEndpoint, query, questionEnd, MultiTargetAttemptTimeout, cancellationToken)
                            .ConfigureAwait(false)
                        : await ForwardUdpEndpointAsync(localEndpoint, query, questionEnd, MultiTargetAttemptTimeout, cancellationToken)
                            .ConfigureAwait(false);
                    if (localResponse is not null)
                    {
                        return localResponse;
                    }
                }
            }

            // Return NXDOMAIN when no local resolvers exist, or SERVFAIL when local resolvers failed
            // to respond — never leak private names to public DoH upstreams.
            return DnsProtocol.BuildResponse(query, questionEnd, localResolvers.Count == 0 ? (byte)3 : (byte)2);
        }

        foreach (var target in targets)
        {
            if (target.IsDoh && target.DohUri is not null)
            {
                var dohResponse = await ForwardDohAsync(
                    target.DohUri,
                    query,
                    questionEnd,
                    attemptTimeout,
                    cancellationToken).ConfigureAwait(false);
                if (dohResponse is not null)
                {
                    return dohResponse;
                }

                if (!target.FallbackToPlainAllowed || target.PlainEndpoint is null)
                {
                    continue;
                }
            }

            if (target.PlainEndpoint is not null)
            {
                var plainResponse = preferTcpForPlain
                    ? await ForwardTcpEndpointAsync(target.PlainEndpoint, query, questionEnd, attemptTimeout, cancellationToken)
                        .ConfigureAwait(false)
                    : await ForwardUdpEndpointAsync(target.PlainEndpoint, query, questionEnd, attemptTimeout, cancellationToken)
                        .ConfigureAwait(false);
                if (plainResponse is not null)
                {
                    return plainResponse;
                }
            }
        }

        return null;
    }

    private async Task<byte[]?> ForwardDohAsync(
        Uri dohUri,
        byte[] query,
        int questionEnd,
        TimeSpan attemptTimeout,
        CancellationToken cancellationToken)
    {
        var httpClient = _httpClient;
        if (httpClient is null)
        {
            return null;
        }

        var wireQuery = (byte[])query.Clone();
        // RFC 8484 §4.1: DoH wire messages use ID = 0; restore the client's original ID on return.
        wireQuery[0] = 0;
        wireQuery[1] = 0;

        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, dohUri)
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
                Content = new ByteArrayContent(wireQuery),
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(attemptTimeout);

            using var response = await httpClient
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token)
                .ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return null;
            }

            await using var body = await response.Content
                .ReadAsStreamAsync(timeout.Token)
                .ConfigureAwait(false);
            var buffer = await ReadBoundedAsync(body, MaxUpstreamResponseBytes, timeout.Token)
                .ConfigureAwait(false);
            if (buffer is null || buffer.Length < questionEnd)
            {
                return null;
            }

            buffer[0] = query[0];
            buffer[1] = query[1];
            return DnsProtocol.IsMatchingResponse(query, questionEnd, buffer)
                ? buffer
                : null;
        }
        catch (Exception exception) when (exception is
                     HttpRequestException or IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
            return null;
        }
    }

    private static async Task<byte[]?> ReadBoundedAsync(
        Stream stream,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        using var memory = new MemoryStream(Math.Min(maxBytes, 4096));
        var chunk = new byte[Math.Min(maxBytes + 1, 4096)];
        var total = 0;
        while (true)
        {
            var remaining = (maxBytes + 1) - total;
            var toRead = Math.Min(chunk.Length, remaining);
            var read = await stream
                .ReadAsync(chunk.AsMemory(0, toRead), cancellationToken)
                .ConfigureAwait(false);
            if (read == 0)
            {
                return memory.ToArray();
            }

            total += read;
            if (total > maxBytes)
            {
                // Response exceeded MaxUpstreamResponseBytes.
                return null;
            }

            memory.Write(chunk, 0, read);
        }
    }

    private HttpClient CreateDohHttpClient()
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            UseCookies = false,
            AllowAutoRedirect = false,
            EnableMultipleHttp2Connections = true,
            ConnectTimeout = UpstreamTimeout,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(90),
            KeepAlivePingPolicy = HttpKeepAlivePingPolicy.Always,
            KeepAlivePingDelay = TimeSpan.FromSeconds(30),
            KeepAlivePingTimeout = TimeSpan.FromSeconds(10),
            ConnectCallback = async (context, cancellationToken) =>
            {
                var host = context.DnsEndPoint.Host;
                if ((!_bootstrapByHost.TryGetValue(host, out var bootstrapIp) ||
                     DnsUpstream.IsDisallowedUpstreamAddress(bootstrapIp)) &&
                    (!DnsUpstream.TryResolveBootstrapAddress(host, out bootstrapIp) ||
                     bootstrapIp is null ||
                     DnsUpstream.IsDisallowedUpstreamAddress(bootstrapIp)))
                {
                    bootstrapIp = await ResolveCustomDohBootstrapAsync(host, cancellationToken)
                        .ConfigureAwait(false);
                }

                if (bootstrapIp is null || DnsUpstream.IsDisallowedUpstreamAddress(bootstrapIp))
                {
                    throw new SocketException((int)SocketError.HostNotFound);
                }

                var socket = new Socket(bootstrapIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                {
                    NoDelay = true,
                };
                try
                {
                    await socket
                        .ConnectAsync(new IPEndPoint(bootstrapIp, context.DnsEndPoint.Port), cancellationToken)
                        .ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
    }

    /// <summary>
    /// Resolves and caches custom DoH hostnames (NextDNS, Mullvad, ControlD, OpenDNS, etc.) via
    /// direct non-loopback UDP DNS queries instead of calling <c>Dns.GetHostAddressesAsync</c>
    /// back into <c>127.0.0.1:53</c>, avoiding bootstrap deadlocks.
    /// </summary>
    private async Task<IPAddress?> ResolveCustomDohBootstrapAsync(string host, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return null;
        }

        if (_resolvedBootstrapCache.TryGetValue(host, out var cached) &&
            cached.ExpiresUtc > DateTimeOffset.UtcNow &&
            !DnsUpstream.IsDisallowedUpstreamAddress(cached.Address) &&
            !DnsUpstream.IsPrivateOrVpnAddress(cached.Address))
        {
            return cached.Address;
        }

        Task<IPAddress?>? created = null;
        var inflight = _resolvingHosts.GetOrAdd(host, key =>
        {
            created = ResolveAndCacheBootstrapHostAndCleanupAsync(key, () => created);
            return created;
        });
        if (inflight.IsCompleted)
        {
            _resolvingHosts.TryRemove(new KeyValuePair<string, Task<IPAddress?>>(host, inflight));
        }

        return await inflight.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<IPAddress?> ResolveAndCacheBootstrapHostAndCleanupAsync(
        string host,
        Func<Task<IPAddress?>?> selfTask)
    {
        try
        {
            return await ResolveAndCacheBootstrapHostAsync(host).ConfigureAwait(false);
        }
        finally
        {
            var task = selfTask();
            if (task is not null)
            {
                _resolvingHosts.TryRemove(new KeyValuePair<string, Task<IPAddress?>>(host, task));
            }
        }
    }

    private async Task<IPAddress?> ResolveAndCacheBootstrapHostAsync(string host)
    {
        if (StrictOfflineGate.IsActive())
        {
            return null;
        }

        var resolvers = new List<IPEndPoint>();
        var seen = new HashSet<IPEndPoint>();
        foreach (var endpoint in DnsUpstream.PreservedSystemResolvers.Concat(PublicBootstrapResolvers))
        {
            if (!DnsUpstream.IsDisallowedUpstreamAddress(endpoint.Address) && seen.Add(endpoint))
            {
                resolvers.Add(endpoint);
            }
        }

        using var totalTimeout = CancellationTokenSource.CreateLinkedTokenSource(_cancellation.Token);
        totalTimeout.CancelAfter(TimeSpan.FromSeconds(5));
        var ct = totalTimeout.Token;

        foreach (var qtype in new ushort[] { 1, 28 }) // A first, then AAAA
        {
            if (ct.IsCancellationRequested)
            {
                return null;
            }

            var query = BuildBootstrapQuery(host, qtype);
            if (query is null)
            {
                return null;
            }

            foreach (var resolver in resolvers)
            {
                if (ct.IsCancellationRequested)
                {
                    return null;
                }

                byte[]? response;
                try
                {
                    response = await ForwardUdpEndpointAsync(
                        resolver,
                        query,
                        query.Length,
                        BootstrapUdpTimeout,
                        ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    return null;
                }

                if (response is not null &&
                    TryExtractBootstrapAddress(response, query.Length, qtype, out var resolvedIp, out var ttlSeconds) &&
                    resolvedIp is not null &&
                    !DnsUpstream.IsDisallowedUpstreamAddress(resolvedIp) &&
                    !DnsUpstream.IsPrivateOrVpnAddress(resolvedIp))
                {
                    var ttl = TimeSpan.FromSeconds(Math.Clamp(ttlSeconds, 60, 300));
                    _resolvedBootstrapCache[host] = (resolvedIp, DateTimeOffset.UtcNow + ttl);
                    return resolvedIp;
                }
            }
        }

        return null;
    }

    private static byte[]? BuildBootstrapQuery(string host, ushort qtype)
    {
        var trimmed = host.Trim().TrimEnd('.');
        if (trimmed.Length == 0 || trimmed.Length > 253)
        {
            return null;
        }

        var labels = trimmed.Split('.');
        var nameBytes = 1; // trailing zero label
        foreach (var label in labels)
        {
            if (label.Length is 0 or > 63)
            {
                return null;
            }

            nameBytes += 1 + label.Length;
        }

        var query = new byte[DnsProtocol.HeaderLength + nameBytes + 4];
        var id = (ushort)RandomNumberGenerator.GetInt32(1, 65535);
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(0, 2), id);
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(2, 2), 0x0100); // RD=1
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(4, 2), 1); // QDCOUNT=1

        var offset = DnsProtocol.HeaderLength;
        foreach (var label in labels)
        {
            query[offset++] = (byte)label.Length;
            Encoding.ASCII.GetBytes(label, query.AsSpan(offset, label.Length));
            offset += label.Length;
        }

        query[offset++] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(offset, 2), qtype);
        BinaryPrimitives.WriteUInt16BigEndian(query.AsSpan(offset + 2, 2), 1); // IN
        return query;
    }

    private static bool TryExtractBootstrapAddress(
        ReadOnlySpan<byte> response,
        int questionEnd,
        ushort expectedType,
        out IPAddress? address,
        out uint ttlSeconds)
    {
        address = null;
        ttlSeconds = 300;
        if (response.Length < questionEnd || (response[3] & 0x0F) != 0)
        {
            return false;
        }

        var answerCount = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(6, 2));
        var offset = questionEnd;
        for (var i = 0; i < answerCount; i++)
        {
            if (!TrySkipDnsName(response, ref offset) || offset + 10 > response.Length)
            {
                return false;
            }

            var type = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(offset, 2));
            var rrClass = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(offset + 2, 2));
            var ttl = BinaryPrimitives.ReadUInt32BigEndian(response.Slice(offset + 4, 4));
            var rdLength = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(offset + 8, 2));
            offset += 10;
            if (offset + rdLength > response.Length)
            {
                return false;
            }

            if (rrClass == 1 && type == expectedType)
            {
                if (expectedType == 1 && rdLength == 4)
                {
                    address = new IPAddress(response.Slice(offset, 4));
                    ttlSeconds = ttl;
                    return true;
                }

                if (expectedType == 28 && rdLength == 16)
                {
                    address = new IPAddress(response.Slice(offset, 16));
                    ttlSeconds = ttl;
                    return true;
                }
            }

            offset += rdLength;
        }

        return false;
    }

    private static bool TrySkipDnsName(ReadOnlySpan<byte> packet, ref int offset)
    {
        var steps = 0;
        while (offset < packet.Length)
        {
            if (++steps > 128)
            {
                return false;
            }

            var len = packet[offset];
            if (len == 0)
            {
                offset++;
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (offset + 2 > packet.Length)
                {
                    return false;
                }

                offset += 2;
                return true;
            }

            if ((len & 0xC0) != 0 || offset + 1 + len > packet.Length)
            {
                return false;
            }

            offset += 1 + len;
        }

        return false;
    }

    private static async Task<byte[]?> ForwardTcpEndpointAsync(
        IPEndPoint upstream,
        byte[] query,
        int questionEnd,
        TimeSpan attemptTimeout,
        CancellationToken cancellationToken)
    {
        try
        {
            using var client = new TcpClient(upstream.AddressFamily);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(attemptTimeout);
            await client.ConnectAsync(upstream, timeout.Token).ConfigureAwait(false);

            using var stream = client.GetStream();
            await WriteTcpAsync(stream, query, timeout.Token).ConfigureAwait(false);
            var lengthBytes = await ReadExactAsync(stream, 2, timeout.Token).ConfigureAwait(false);
            if (lengthBytes is null)
            {
                return null;
            }

            var length = (lengthBytes[0] << 8) | lengthBytes[1];
            if (length is <= 0 or > MaxUpstreamResponseBytes)
            {
                return null;
            }

            var response = await ReadExactAsync(stream, length, timeout.Token).ConfigureAwait(false);
            if (response is not null && DnsProtocol.IsMatchingResponse(query, questionEnd, response))
            {
                return response;
            }
        }
        catch (Exception exception) when (exception is
                     IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
        }

        return null;
    }

    private static async Task WriteTcpAsync(
        Stream stream,
        byte[] response,
        CancellationToken cancellationToken)
    {
        var totalLength = 2 + response.Length;
        var rented = System.Buffers.ArrayPool<byte>.Shared.Rent(totalLength);
        try
        {
            rented[0] = (byte)(response.Length >> 8);
            rented[1] = (byte)response.Length;
            Buffer.BlockCopy(response, 0, rented, 2, response.Length);
            await stream.WriteAsync(rented.AsMemory(0, totalLength), cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static async Task<byte[]?> ReadExactAsync(
        Stream stream,
        int count,
        CancellationToken cancellationToken)
    {
        var buffer = new byte[count];
        var offset = 0;
        while (offset < count)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return null;
            }

            offset += read;
        }

        return buffer;
    }

    private async Task HandleQueryAsync(
        UdpClient client,
        UdpReceiveResult request,
        CancellationToken cancellationToken)
    {
        try
        {
            await HandleQueryCoreAsync(client, request, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                _inFlight.Release();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private async Task HandleQueryCoreAsync(
        UdpClient client,
        UdpReceiveResult request,
        CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _queries);
        var query = request.Buffer;

        if (query.Length == 0 || query.Length > DnsProtocol.MaxQueryBytes)
        {
            Interlocked.Increment(ref _errors);
            return;
        }

        if (!DnsProtocol.TryParseQuery(query, out var parsed) || parsed is null)
        {
            Interlocked.Increment(ref _errors);
            await SendAsync(client, DnsProtocol.BuildError(query, 1), request.RemoteEndPoint).ConfigureAwait(false);
            return;
        }

        var decision = _policy.Evaluate(parsed.Domain);
        if (decision.InvalidDomain)
        {
            // Fail closed (FORMERR) when the query name cannot be normalized for policy evaluation
            // rather than forwarding raw bytes upstream uninspected.
            Interlocked.Increment(ref _errors);
            await SendAsync(
                client,
                DnsProtocol.BuildResponse(query, parsed.QuestionEnd, 1),
                request.RemoteEndPoint).ConfigureAwait(false);
            return;
        }

        if (decision.Blocked)
        {
            Interlocked.Increment(ref _blocked);
            RecordBlocked(parsed.Domain, decision, request.RemoteEndPoint, tcp: false, cancellationToken);
            await SendAsync(
                client,
                DnsProtocol.BuildBlockedNxDomainWithSoa(query, parsed.QuestionEnd),
                request.RemoteEndPoint).ConfigureAwait(false);
            return;
        }

        var upstreamResponse = await ForwardToTargetsAsync(
            parsed.Domain,
            query,
            parsed.QuestionEnd,
            preferTcpForPlain: false,
            cancellationToken).ConfigureAwait(false);
        if (upstreamResponse is null)
        {
            Interlocked.Increment(ref _errors);
            await SendAsync(
                client,
                DnsProtocol.BuildResponse(query, parsed.QuestionEnd, 2),
                request.RemoteEndPoint).ConfigureAwait(false);
            return;
        }

        var clientMaxUdpBytes = ReadEdnsUdpPayloadSize(query, parsed.QuestionEnd);
        var udpResponse = upstreamResponse.Length > clientMaxUdpBytes
            ? BuildTruncatedUdpResponse(upstreamResponse, parsed.QuestionEnd)
            : upstreamResponse;

        Interlocked.Increment(ref _allowed);
        await SendAsync(client, udpResponse, request.RemoteEndPoint).ConfigureAwait(false);
    }

    /// <summary>
    /// Reads the client's advertised EDNS0 UDP payload size from the query's OPT RR (RFC 6891),
    /// defaulting to 512 bytes when no OPT record is present.
    /// </summary>
    private static int ReadEdnsUdpPayloadSize(ReadOnlySpan<byte> query, int questionEnd)
    {
        if (query.Length <= questionEnd)
        {
            return DefaultUdpPayloadSize;
        }

        var anCount = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(6, 2));
        var nsCount = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(8, 2));
        var arCount = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(10, 2));
        if (arCount == 0)
        {
            return DefaultUdpPayloadSize;
        }

        var offset = questionEnd;
        var skipBeforeAdditional = anCount + nsCount;
        for (var i = 0; i < skipBeforeAdditional; i++)
        {
            if (!TrySkipDnsName(query, ref offset) || offset + 10 > query.Length)
            {
                return DefaultUdpPayloadSize;
            }

            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(offset + 8, 2));
            offset += 10 + rdLen;
            if (offset > query.Length)
            {
                return DefaultUdpPayloadSize;
            }
        }

        for (var i = 0; i < arCount; i++)
        {
            var nameStart = offset;
            if (!TrySkipDnsName(query, ref offset) || offset + 10 > query.Length)
            {
                return DefaultUdpPayloadSize;
            }

            var rrType = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(offset, 2));
            var rrClass = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(offset + 2, 2));
            var rdLen = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(offset + 8, 2));
            offset += 10 + rdLen;
            if (offset > query.Length)
            {
                return DefaultUdpPayloadSize;
            }

            // RFC 6891 §6.1.2: OPT RR has NAME = 0 (root, 1 byte) and TYPE = 41.
            if (rrType == 41 && offset - (10 + rdLen) == nameStart + 1 && query[nameStart] == 0)
            {
                return Math.Clamp((int)rrClass, DefaultUdpPayloadSize, MaxUdpPayloadSize);
            }
        }

        return DefaultUdpPayloadSize;
    }

    /// <summary>
    /// Builds an RFC 1035 truncated UDP response (TC=1) containing the header and question section
    /// so stub resolvers immediately retry over TCP instead of receiving an oversized datagram.
    /// </summary>
    private static byte[] BuildTruncatedUdpResponse(ReadOnlySpan<byte> upstreamResponse, int questionEnd)
    {
        var length = Math.Clamp(questionEnd, DnsProtocol.HeaderLength, upstreamResponse.Length);
        var truncated = upstreamResponse[..length].ToArray();
        truncated[2] |= 0x02; // Set TC (TrunCation) bit
        BinaryPrimitives.WriteUInt16BigEndian(truncated.AsSpan(6, 2), 0); // ANCOUNT
        BinaryPrimitives.WriteUInt16BigEndian(truncated.AsSpan(8, 2), 0); // NSCOUNT
        BinaryPrimitives.WriteUInt16BigEndian(truncated.AsSpan(10, 2), 0); // ARCOUNT
        return truncated;
    }

    private static async Task<byte[]?> ForwardUdpEndpointAsync(
        IPEndPoint upstream,
        byte[] query,
        int questionEnd,
        TimeSpan attemptTimeout,
        CancellationToken cancellationToken)
    {
        try
        {
            using var socket = new Socket(
                upstream.AddressFamily,
                SocketType.Dgram,
                ProtocolType.Udp);
            await socket.ConnectAsync(upstream, cancellationToken).ConfigureAwait(false);
            await socket.SendAsync(query, SocketFlags.None, cancellationToken).ConfigureAwait(false);

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(attemptTimeout);
            var rented = System.Buffers.ArrayPool<byte>.Shared.Rent(MaxUpstreamResponseBytes);
            try
            {
                var received = await socket
                    .ReceiveAsync(rented.AsMemory(0, MaxUpstreamResponseBytes), SocketFlags.None, timeout.Token)
                    .ConfigureAwait(false);
                if (received > 0 && DnsProtocol.IsMatchingResponse(query, questionEnd, rented.AsSpan(0, received)))
                {
                    var result = new byte[received];
                    Buffer.BlockCopy(rented, 0, result, 0, received);
                    return result;
                }
            }
            finally
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(rented);
            }
        }
        catch (Exception exception) when (exception is
                     SocketException or OperationCanceledException or ObjectDisposedException)
        {
        }

        return null;
    }

    private static async Task SendAsync(UdpClient client, byte[] response, IPEndPoint remote)
    {
        if (response.Length == 0)
        {
            return;
        }

        try
        {
            await client.SendAsync(response, response.Length, remote).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
        {
        }
    }

    private void RecordBlocked(
        string domain,
        DnsPolicyDecision decision,
        IPEndPoint? source,
        bool tcp,
        CancellationToken cancellationToken)
    {
        if (_blockedDomains.Count < 256 || _blockedDomains.ContainsKey(domain))
        {
            _blockedDomains.AddOrUpdate(domain, 1, (_, count) => count + 1);
        }

        var app = ResolveApp(source, tcp);
        var blocked = new PrivacyShieldBlockedEvent(
            domain,
            decision.Category,
            DateTimeOffset.UtcNow)
        {
            AppName = app.Name,
            AppPath = app.Path,
            AgentName = app.AgentName,
            AgentPath = app.AgentPath,
            MatchedRule = decision.MatchedRule ?? domain,
            SourceId = decision.SourceId,
            DetectionReason = "dns-blocklist-match",
            IsListDerived = decision.SourceId is not ("" or "starter" or "custom"),
            LookupBlocked = true,
        };
        _recentBlocked.Enqueue(blocked);
        while (_recentBlocked.Count > 50)
        {
            _recentBlocked.TryDequeue(out _);
        }

        if (cancellationToken.IsCancellationRequested)
        {
            return;
        }

        try
        {
            _onBlocked?.Invoke(blocked);
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or ObjectDisposedException or InvalidOperationException)
        {
            // History persistence is best effort and must never fail a DNS response.
        }
    }

    private DnsAppIdentity ResolveApp(IPEndPoint? source, bool tcp)
    {
        if (_attributor is null || source is null || source.Port <= 0)
        {
            return DnsAppIdentity.Unknown;
        }

        try
        {
            return _attributor.Resolve(source, tcp) ?? DnsAppIdentity.Unknown;
        }
#pragma warning disable CA1031 // Attribution is best effort and must never fail a DNS response.
        catch (Exception)
#pragma warning restore CA1031
        {
            return DnsAppIdentity.Unknown;
        }
    }

    /// <summary>
    /// Subscribes to Windows suspend/resume notifications via <c>PowerRegisterSuspendResumeNotification</c>
    /// (works in Session 0 Windows Services as well as interactive apps without extra NuGet dependencies).
    /// </summary>
    private sealed class WindowsPowerResumeMonitor : IDisposable
    {
        private const uint DeviceNotifyCallback = 2;
        private const uint PbtApmResumeSuspend = 0x0007;
        private const uint PbtApmResumeAutomatic = 0x0012;

        private readonly Action _onResume;
        private readonly DeviceNotifyCallbackRoutine _callbackDelegate;
        private IntPtr _registrationHandle;
        private int _disposed;

        private WindowsPowerResumeMonitor(Action onResume)
        {
            _onResume = onResume;
            _callbackDelegate = OnPowerEvent;
        }

        public static WindowsPowerResumeMonitor? TryStart(Action onResume)
        {
            if (!OperatingSystem.IsWindows())
            {
                return null;
            }

            var monitor = new WindowsPowerResumeMonitor(onResume);
            try
            {
                var parameters = new DeviceNotifySubscribeParameters
                {
                    Callback = monitor._callbackDelegate,
                    Context = IntPtr.Zero,
                };
                var status = PowerRegisterSuspendResumeNotification(
                    DeviceNotifyCallback,
                    ref parameters,
                    out monitor._registrationHandle);
                if (status != 0)
                {
                    monitor._registrationHandle = IntPtr.Zero;
                    return null;
                }

                return monitor;
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or PlatformNotSupportedException)
            {
                return null;
            }
        }

        private uint OnPowerEvent(IntPtr context, uint type, IntPtr setting)
        {
            try
            {
                if (Volatile.Read(ref _disposed) == 0 &&
                    (type == PbtApmResumeSuspend || type == PbtApmResumeAutomatic))
                {
                    ThreadPool.QueueUserWorkItem(static state =>
                    {
                        try
                        {
                            ((Action)state!)();
                        }
                        catch
                        {
                            // Best-effort resume callback; never crash the thread pool.
                        }
                    }, _onResume);
                }
            }
            catch
            {
                // Never allow a managed exception to cross the unmanaged powrprof.dll callback boundary.
            }

            return 0;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            var handle = Interlocked.Exchange(ref _registrationHandle, IntPtr.Zero);
            if (handle != IntPtr.Zero)
            {
                try
                {
                    _ = PowerUnregisterSuspendResumeNotification(handle);
                }
                catch
                {
                }
            }
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate uint DeviceNotifyCallbackRoutine(IntPtr context, uint type, IntPtr setting);

        [StructLayout(LayoutKind.Sequential)]
        private struct DeviceNotifySubscribeParameters
        {
            public DeviceNotifyCallbackRoutine Callback;
            public IntPtr Context;
        }

        [DllImport("powrprof.dll", SetLastError = false)]
        private static extern uint PowerRegisterSuspendResumeNotification(
            uint flags,
            ref DeviceNotifySubscribeParameters recipient,
            out IntPtr registrationHandle);

        [DllImport("powrprof.dll", SetLastError = false)]
        private static extern uint PowerUnregisterSuspendResumeNotification(IntPtr registrationHandle);
    }
}
