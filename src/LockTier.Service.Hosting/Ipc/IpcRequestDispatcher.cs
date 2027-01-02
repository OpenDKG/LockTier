// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Text.Json;
using LockTier.Contracts;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.History;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.NetworkRecovery;
using LockTier.Contracts.Privacy;
using LockTier.Contracts.Protection;
using LockTier.Contracts.Threat;
using LockTier.Core.Protection;

namespace LockTier.Service.Hosting.Ipc;

/// <summary>
/// Transport-independent request loop of the local service endpoint. A platform transport (the
/// Windows named pipe with DACL + SID check, the macOS Unix socket with peer-uid check) accepts and
/// authenticates a client, then hands the stream and the caller identity to
/// <see cref="HandleConnectionAsync"/>. Messages are bounded and only named commands are
/// dispatched. There is no generic exec path.
/// </summary>
public sealed class IpcRequestDispatcher
{
    public const int MaxRequestsPerSecond = 100;

    // G2: Keep per-line read timeout tight (5s) so stalled/half-open envelopes without a newline
    // cannot starve concurrent pipe slots.
    public static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(5);

    // A client that pipelines requests and never reads responses must not pin an IPC worker slot
    // forever on a full transport buffer; response writes share the same tight timeout.
    public static readonly TimeSpan WriteTimeout = TimeSpan.FromSeconds(5);

    private static readonly JsonDocumentOptions FrameProbeOptions = new()
    {
        MaxDepth = IpcJson.Options.MaxDepth,
    };

    private readonly ClientActivity? _clientActivity;

    private readonly Func<ConnectionSnapshot?> _snapshotProvider;

    private readonly Func<ServiceHealth> _healthProvider;

    private readonly Func<HistoryQuery, CancellationToken, Task<HistoryPage>>? _historyQuery;

    private readonly Func<ThroughputHistoryQuery, CancellationToken, Task<ThroughputHistory>>? _throughputHistory;

    private readonly Func<CancellationToken, Task<FirewallRulesSnapshot>>? _rulesQuery;

    private readonly Func<RuleSpec, string, CancellationToken, Task<RuleApplyResult>>? _ruleApply;

    private readonly Func<Guid, string, CancellationToken, Task<RuleApplyResult>>? _ruleRemove;

    private readonly Func<Guid, CancellationToken, Task<EffectiveRuleReport>>? _ruleVerify;

    private readonly Func<CancellationToken, Task<PrivacyShieldStatus>>? _privacyStatus;

    private readonly Func<PrivacyShieldSettings, CancellationToken, Task<PrivacyShieldStatus>>? _privacyConfigure;

    private readonly Func<CancellationToken, Task<PrivacyShieldStatus>>? _privacySourcesUpdate;

    private readonly Func<CancellationToken, Task<PrivacyShieldStatus>>? _privacyHistoryClear;

    private readonly Func<CancellationToken, Task<ProtectionStatus>>? _protectionStatus;

    private readonly Func<ProtectionEnableRequest, string, CancellationToken, Task<ProtectionStatus>>? _protectionEnable;

    private readonly Func<string, CancellationToken, Task<ProtectionStatus>>? _protectionDisable;

    private readonly Func<ProtectionDecideRequest, string, CancellationToken, Task<ProtectionStatus>>? _protectionDecide;

    private readonly Func<ProtectionDismissRequest, CancellationToken, Task<ProtectionStatus>>? _protectionDismiss;

    private readonly Func<ProtectionLockdownRequest, string, CancellationToken, Task<ProtectionStatus>>? _protectionLockdown;

    private readonly Func<CancellationToken, Task<ThreatShareQueueStatus>>? _threatShareStatus;

    private readonly Func<ThreatShareEnqueueRequest, CancellationToken, Task<ThreatShareQueueStatus>>? _threatShareEnqueue;

    private readonly Func<ThreatShareVerifyRequest, CancellationToken, Task<ThreatShareQueueStatus>>? _threatShareVerify;

    private readonly Func<ThreatShareDismissRequest, CancellationToken, Task<ThreatShareQueueStatus>>? _threatShareDismiss;

    private readonly Func<ThreatShareRecordRequest, CancellationToken, Task<ThreatShareQueueStatus>>? _threatShareRecord;

    private readonly Func<string, CancellationToken, Task<NetworkRecoveryCaptureResult>>? _networkRecoveryCapture;

    private readonly Func<string, CancellationToken, Task<NetworkRecoveryRestoreResult>>? _networkRecoveryRestore;

    private readonly Func<CancellationToken, Task<EnforcementStatusDto>>? _enforcementStatus;

    private readonly Func<EnforcementEvaluateRequest, string, CancellationToken, Task<EnforcementVerdictDto>>? _enforcementEvaluate;

    private readonly Func<CancellationToken, Task<EnforcementReceiptsSnapshotDto>>? _enforcementReceipts;

    private readonly Func<McpVerifyPinRequest, string, CancellationToken, Task<McpVerifyPinResponse>>? _mcpVerifyPin;

    private static readonly string DefaultRuntimeGuardsConfigPath =
        Path.Combine(LockTierPaths.MachineDataDirectory, "runtime-guards.json");

    private readonly Func<CancellationToken, Task<RuntimeGuardsStatusDto>>? _runtimeGuardsStatus;

    private readonly Func<CancellationToken, Task<RuntimeGuardsConfigDto?>> _runtimeGuardsConfigProvider;

    private static readonly SemaphoreSlim RuntimeGuardsConfigGate = new(1, 1);

    private static readonly SemaphoreSlim PrivacyConfigGate = new(1, 1);

    private readonly Func<RuntimeGuardsEventsRequest, CancellationToken, Task<RuntimeGuardsEventsResponse>>? _runtimeGuardsEvents;

    private readonly Func<RuntimeGuardsConfigDto, string, CancellationToken, Task<RuntimeGuardsStatusDto>>? _runtimeGuardsConfigure;

    private readonly Func<RuntimeGuardsAcknowledgeRequest, string, CancellationToken, Task<RuntimeGuardsStatusDto>>? _runtimeGuardsAcknowledge;

    private readonly Func<bool> _writeGateOpen;

    private const long RateWindowMs = 1_000;

    private const long RateBucketStaleMs = 60_000;

    private const int MaxTrackedRateBuckets = 1_024;

    private readonly ConcurrentDictionary<string, CallerRateBucket> _callerRateBuckets = new(StringComparer.Ordinal);

    private long _lastRateBucketSweepTickMs;

    private readonly Action<string>? _log;

    private sealed class CallerRateBucket
    {
        public readonly object Sync = new();
        public long WindowStartTickMs;
        public int Count;
        public long LastSeenTickMs;
    }

    /// <param name="handlers">Command handlers.</param>
    /// <param name="writeGateOpen">Firewall write gate; defaults to <see cref="LockTier.Core.Firewall.FirewallWriteGate.IsOpen"/>.</param>
    /// <param name="log">Optional diagnostic sink.</param>
    /// <param name="runtimeGuardsConfigProvider">Optional provider for persisted <see cref="RuntimeGuardsConfigDto"/>; defaults to reading <c>runtime-guards.json</c> from machine state.</param>
    public IpcRequestDispatcher(
        IpcRequestHandlers handlers,
        Func<bool>? writeGateOpen = null,
        Action<string>? log = null,
        Func<CancellationToken, Task<RuntimeGuardsConfigDto?>>? runtimeGuardsConfigProvider = null)
    {
        ArgumentNullException.ThrowIfNull(handlers);

        _clientActivity = handlers.ClientActivity;
        _snapshotProvider = handlers.SnapshotProvider ?? throw new ArgumentException("SnapshotProvider is required.", nameof(handlers));
        _healthProvider = handlers.HealthProvider ?? throw new ArgumentException("HealthProvider is required.", nameof(handlers));
        _historyQuery = handlers.HistoryQuery;
        _throughputHistory = handlers.ThroughputHistory;
        _rulesQuery = handlers.RulesQuery;
        _ruleApply = handlers.RuleApply;
        _ruleRemove = handlers.RuleRemove;
        _ruleVerify = handlers.RuleVerify;
        _privacyStatus = handlers.PrivacyStatus;
        _privacyConfigure = handlers.PrivacyConfigure;
        _privacySourcesUpdate = handlers.PrivacySourcesUpdate;
        _privacyHistoryClear = handlers.PrivacyHistoryClear;
        _protectionStatus = handlers.ProtectionStatus;
        _protectionEnable = handlers.ProtectionEnable;
        _protectionDisable = handlers.ProtectionDisable;
        _protectionDecide = handlers.ProtectionDecide;
        _protectionDismiss = handlers.ProtectionDismiss;
        _protectionLockdown = handlers.ProtectionLockdown;
        _threatShareStatus = handlers.ThreatShareStatus;
        _threatShareEnqueue = handlers.ThreatShareEnqueue;
        _threatShareVerify = handlers.ThreatShareVerify;
        _threatShareDismiss = handlers.ThreatShareDismiss;
        _threatShareRecord = handlers.ThreatShareRecord;
        _networkRecoveryCapture = handlers.NetworkRecoveryCapture;
        _networkRecoveryRestore = handlers.NetworkRecoveryRestore;
        _enforcementStatus = handlers.EnforcementStatus;
        _enforcementEvaluate = handlers.EnforcementEvaluate;
        _enforcementReceipts = handlers.EnforcementReceipts;
        _mcpVerifyPin = handlers.McpVerifyPin;
        _runtimeGuardsStatus = handlers.RuntimeGuardsStatus;
        _runtimeGuardsConfigProvider = runtimeGuardsConfigProvider
            ?? (_ => Task.FromResult(TryLoadPersistedRuntimeGuardsConfig(DefaultRuntimeGuardsConfigPath)));
        _runtimeGuardsEvents = handlers.RuntimeGuardsEvents;
        _runtimeGuardsConfigure = handlers.RuntimeGuardsConfigure;
        _runtimeGuardsAcknowledge = handlers.RuntimeGuardsAcknowledge;
        _writeGateOpen = writeGateOpen ?? (() => LockTier.Core.Firewall.FirewallWriteGate.IsOpen);
        _log = log;
    }

    /// <summary>
    /// Serves one authenticated connection until the client closes it, idles out, exceeds the
    /// message bound or the rate limit, or <paramref name="cancellationToken"/> fires.
    /// The transport must say who the caller is and what it may do: there is deliberately no
    /// overload that takes a bare actor string. Commands outside the caller's classes
    /// (<see cref="IpcCaller.Permits"/>) are refused with <see cref="IpcErrorCodes.Unauthorized"/>.
    /// </summary>
    public async Task HandleConnectionAsync(Stream stream, IpcCaller caller, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentException.ThrowIfNullOrWhiteSpace(caller.Actor);

        var reader = new IpcLineReader(stream);

        while (!cancellationToken.IsCancellationRequested)
        {
            string? line;

            try
            {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                idle.CancelAfter(IdleTimeout);

                line = await reader
                    .ReadLineAsync(IpcProtocol.MaxMessageBytes, idle.Token)
                    .ConfigureAwait(false);
            }
            catch (IpcMessageTooLargeException)
            {
                await TryWriteErrorAsync(
                    stream,
                    Guid.Empty,
                    IpcErrorCodes.MessageTooLarge,
                    $"Message exceeded {IpcProtocol.MaxMessageBytes} bytes.",
                    cancellationToken).ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception exception) when (exception is IOException or ObjectDisposedException)
            {
                return;
            }

            if (line is null)
            {
                return;
            }

            _clientActivity?.Touch();

            if (!TryConsumeRateBudget(caller.Actor))
            {
                await TryWriteErrorAsync(
                    stream,
                    Guid.Empty,
                    IpcErrorCodes.InvalidRequest,
                    "Rate limit exceeded.",
                    cancellationToken).ConfigureAwait(false);
                return;
            }

            try
            {
                if (!await ProcessAsync(stream, line, caller, cancellationToken).ConfigureAwait(false))
                {
                    return;
                }
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception exception) when (exception is IOException or ObjectDisposedException)
            {
                return;
            }
        }
    }

    private bool TryConsumeRateBudget(string actor)
    {
        var nowTickMs = Environment.TickCount64;
        MaybeSweepStaleRateBuckets(nowTickMs);

        var bucket = _callerRateBuckets.GetOrAdd(
            actor,
            static (_, tick) => new CallerRateBucket
            {
                WindowStartTickMs = tick,
                LastSeenTickMs = tick,
            },
            nowTickMs);

        lock (bucket.Sync)
        {
            bucket.LastSeenTickMs = nowTickMs;
            if (nowTickMs - bucket.WindowStartTickMs >= RateWindowMs)
            {
                bucket.WindowStartTickMs = nowTickMs;
                bucket.Count = 0;
            }

            bucket.Count++;
            return bucket.Count <= MaxRequestsPerSecond;
        }
    }

    private void MaybeSweepStaleRateBuckets(long nowTickMs)
    {
        if (_callerRateBuckets.Count <= MaxTrackedRateBuckets / 2)
        {
            var lastSweep = Interlocked.Read(ref _lastRateBucketSweepTickMs);
            if (nowTickMs - lastSweep < RateBucketStaleMs)
            {
                return;
            }

            if (Interlocked.CompareExchange(ref _lastRateBucketSweepTickMs, nowTickMs, lastSweep) != lastSweep)
            {
                return;
            }
        }
        else
        {
            Interlocked.Exchange(ref _lastRateBucketSweepTickMs, nowTickMs);
        }

        foreach (var entry in _callerRateBuckets)
        {
            long lastSeen;
            lock (entry.Value.Sync)
            {
                lastSeen = entry.Value.LastSeenTickMs;
            }

            if (nowTickMs - lastSeen >= RateBucketStaleMs)
            {
                _callerRateBuckets.TryRemove(entry);
            }
        }

        if (_callerRateBuckets.Count > MaxTrackedRateBuckets)
        {
            var overflow = _callerRateBuckets.Count - MaxTrackedRateBuckets;
            foreach (var entry in _callerRateBuckets)
            {
                if (overflow-- <= 0)
                {
                    break;
                }

                _callerRateBuckets.TryRemove(entry);
            }
        }
    }

    private static bool IsValidCommandType(string? commandType)
    {
        if (string.IsNullOrEmpty(commandType) || commandType.Length > 64)
        {
            return false;
        }

        foreach (var ch in commandType)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not '.' and not '_' and not '-')
            {
                return false;
            }
        }

        return true;
    }

    private static bool HasDuplicateJsonKeys(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name) || HasDuplicateJsonKeys(property.Value))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasDuplicateJsonKeys(item))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static async Task WriteLineBoundedAsync(
        Stream stream,
        string line,
        CancellationToken cancellationToken)
    {
        using var writeTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        writeTimeout.CancelAfter(WriteTimeout);
        await IpcLineProtocol.WriteLineAsync(stream, line, writeTimeout.Token).ConfigureAwait(false);
    }

    private async Task<bool> ProcessAsync(
        Stream stream,
        string line,
        IpcCaller caller,
        CancellationToken cancellationToken)
    {
        var actorSid = caller.Actor;
        IpcEnvelope? envelope;

        try
        {
            using (var probe = JsonDocument.Parse(line, FrameProbeOptions))
            {
                if (HasDuplicateJsonKeys(probe.RootElement))
                {
                    await WriteErrorAsync(
                        stream,
                        Guid.Empty,
                        IpcErrorCodes.InvalidRequest,
                        "Duplicate JSON object keys are not allowed in IPC frames.",
                        cancellationToken).ConfigureAwait(false);
                    return false;
                }
            }

            envelope = JsonSerializer.Deserialize<IpcEnvelope>(line, IpcJson.Options);
        }
        catch (JsonException)
        {
            await WriteErrorAsync(
                stream,
                Guid.Empty,
                IpcErrorCodes.InvalidRequest,
                "Malformed JSON envelope.",
                cancellationToken).ConfigureAwait(false);
            return false;
        }

        if (envelope is null)
        {
            await WriteErrorAsync(
                stream,
                Guid.Empty,
                IpcErrorCodes.InvalidRequest,
                "Empty envelope.",
                cancellationToken).ConfigureAwait(false);
            return false;
        }

        if (!IpcProtocol.IsSupported(envelope.Version))
        {
            await WriteErrorAsync(
                stream,
                envelope.Id,
                IpcErrorCodes.InvalidRequest,
                $"Unsupported protocol version {envelope.Version}.",
                cancellationToken).ConfigureAwait(false);
            return true;
        }

        if (!IsValidCommandType(envelope.Type))
        {
            await WriteErrorAsync(
                stream,
                envelope.Id,
                IpcErrorCodes.InvalidRequest,
                "Command type is invalid.",
                cancellationToken).ConfigureAwait(false);
            return true;
        }

        var commandClass = IpcCommandAccess.Classify(envelope.Type);
        if (!caller.Permits(commandClass))
        {
            var kind = commandClass == IpcCommandClass.PrivateRead ? "private read" : "write";
            _log?.Invoke($"Denied '{envelope.Type}' for {actorSid}: {kind} commands are not allowed for this caller.");
            await WriteErrorAsync(
                stream,
                envelope.Id,
                IpcErrorCodes.Unauthorized,
                caller.DenialMessage(commandClass, envelope.Type),
                cancellationToken).ConfigureAwait(false);
            return true;
        }

        try
        {
            switch (envelope.Type)
            {
                case IpcCommandTypes.ServiceHealth:
                    var health = _healthProvider();
                    await WriteResultAsync(
                        stream,
                        envelope.Id,
                        caller.CanReadPrivate ? health : IpcCommandAccess.RedactHealth(health),
                        cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.Capabilities:
                    await WriteResultAsync(stream, envelope.Id, CreateCapabilities(), cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.Snapshot:
                    var snapshot = _snapshotProvider();
                    if (snapshot is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.ServiceUnavailable,
                            "The monitoring worker has not produced a snapshot yet.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    await WriteResultAsync(stream, envelope.Id, snapshot, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.HistoryQuery:
                    if (_historyQuery is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "History is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    if (envelope.Payload is not { } payload)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "History query payload is required.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    HistoryQuery? query;
                    try
                    {
                        query = payload.Deserialize<HistoryQuery>(IpcJson.Options);
                    }
                    catch (JsonException)
                    {
                        query = null;
                    }

                    if (query is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "History query payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var page = await _historyQuery(query, cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, page, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ThroughputHistory:
                    if (_throughputHistory is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Throughput history is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var throughputQuery = DeserializePayload<ThroughputHistoryQuery>(envelope.Payload);
                    if (throughputQuery is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Throughput history payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var throughput = await _throughputHistory(throughputQuery, cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, throughput, cancellationToken)
                        .ConfigureAwait(false);
                    break;

                case IpcCommandTypes.RulesQuery:
                    if (_rulesQuery is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Firewall rule query is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var firewall = await _rulesQuery(cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, firewall, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.RuleApply:
                    if (_ruleApply is null || !_writeGateOpen())
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Firewall writes are disabled on this service.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var spec = DeserializePayload<RuleSpec>(envelope.Payload);
                    if (spec is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Rule apply payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    if (!Enum.IsDefined(spec.Direction) || !Enum.IsDefined(spec.Action))
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Rule apply payload contains an unsupported direction or action.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    // A same-user process can reach this pipe. Inbound allow is the one rule shape
                    // that opens a listening port to the network, so it is not accepted here even
                    // for the allowed SID; the interactive UI cannot request it either.
                    if (IpcRulePolicy.IsRejected(spec))
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Inbound allow rules are not accepted over the local pipe.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    if (spec.Direction == FirewallDirection.Outbound &&
                        spec.Action == FirewallAction.Block &&
                        ProtectedProcesses.IsCriticalSystemProcess(null, spec.AppPath))
                    {
                        _log?.Invoke($"Refused '{envelope.Type}' outbound block for a protected executable from {actorSid}.");
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            ProtectedProcesses.BlockRefusal(null, spec.AppPath),
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    spec = spec with { CreatedBy = actorSid };
                    var applied = await _ruleApply(spec, actorSid, cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, applied, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.RuleRemove:
                    if (_ruleRemove is null || !_writeGateOpen())
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Firewall writes are disabled on this service.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var removeReference = DeserializePayload<RuleReference>(envelope.Payload);
                    if (removeReference is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Rule remove payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var removed = await _ruleRemove(removeReference.ManagedRuleId, actorSid, cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, removed, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.RuleVerify:
                    if (_ruleVerify is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Rule verification is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var verifyReference = DeserializePayload<RuleReference>(envelope.Payload);
                    if (verifyReference is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Rule verify payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var report = await _ruleVerify(verifyReference.ManagedRuleId, cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, report, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ProtectionStatus:
                    if (_protectionStatus is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "LockTier Shield is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var protectionStatus = await _protectionStatus(cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, protectionStatus, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ProtectionEnable:
                    if (_protectionEnable is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "LockTier Shield is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var enableRequest = DeserializePayload<ProtectionEnableRequest>(envelope.Payload)
                                        ?? new ProtectionEnableRequest();
                    var enabledStatus = await _protectionEnable(enableRequest, actorSid, cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, enabledStatus, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ProtectionDisable:
                    if (_protectionDisable is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "LockTier Shield is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var disabledStatus = await _protectionDisable(actorSid, cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, disabledStatus, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ProtectionDecide:
                    if (_protectionDecide is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "LockTier Shield is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var decideRequest = DeserializePayload<ProtectionDecideRequest>(envelope.Payload);
                    if (decideRequest is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Decision payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    if (!Enum.IsDefined(decideRequest.Action))
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Decision payload contains an unsupported action.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    // The desktop never offers to block core OS processes, Microsoft-signed
                    // executables or LockTier itself, but any same-user process can reach this
                    // endpoint. Enforce the same list here so a caller cannot cut DNS/DHCP or lock
                    // LockTier out by sending a block decision the UI would never send.
                    if (decideRequest.Action == ProtectionDecisionAction.Block &&
                        ProtectedProcesses.IsCriticalSystemProcess(decideRequest.AppName, decideRequest.AppPath))
                    {
                        _log?.Invoke($"Refused '{envelope.Type}' block for a protected executable from {actorSid}.");
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            ProtectedProcesses.BlockRefusal(decideRequest.AppName, decideRequest.AppPath),
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var decidedStatus = await _protectionDecide(decideRequest, actorSid, cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, decidedStatus, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ProtectionDismiss:
                    if (_protectionDismiss is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "LockTier Shield is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var dismissRequest = DeserializePayload<ProtectionDismissRequest>(envelope.Payload);
                    if (dismissRequest is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Dismiss payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var dismissedStatus = await _protectionDismiss(dismissRequest, cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, dismissedStatus, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ProtectionLockdown:
                    if (_protectionLockdown is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "LockTier Shield is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    // K29: Reject null/empty payloads on protection.lockdown so a missing payload
                    // cannot silently default Enabled=false and unlock an active lockdown.
                    if (envelope.Payload is not { ValueKind: JsonValueKind.Object } lockdownObj ||
                        !HasJsonPropertyIgnoreCase(lockdownObj, "enabled"))
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Protection lockdown payload must explicitly include 'enabled'.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var lockdownRequest = DeserializePayload<ProtectionLockdownRequest>(envelope.Payload);
                    if (lockdownRequest is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Protection lockdown payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }
                    var lockdownStatus = await _protectionLockdown(lockdownRequest, actorSid, cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, lockdownStatus, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ThreatShareStatus:
                    if (_threatShareStatus is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Threat sharing is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var shareStatus = await _threatShareStatus(cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, shareStatus, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ThreatShareEnqueue:
                    if (_threatShareEnqueue is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Threat sharing is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var enqueueRequest = DeserializePayload<ThreatShareEnqueueRequest>(envelope.Payload);
                    if (enqueueRequest is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Threat share payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    // H20: Reject out-of-vocabulary reasons explicitly instead of silently dropping with ok:true.
                    var normalizedReason = (enqueueRequest.Reason ?? string.Empty).Trim().ToLowerInvariant();
                    if (!ThreatShareVocabulary.Reasons.Contains(normalizedReason, StringComparer.Ordinal))
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            $"Invalid threat share reason '{enqueueRequest.Reason}'. Allowed reasons: {string.Join(", ", ThreatShareVocabulary.Reasons)}.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var enqueued = await _threatShareEnqueue(
                            enqueueRequest with { Reason = normalizedReason },
                            cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, enqueued, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ThreatShareVerify:
                    if (_threatShareVerify is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Threat sharing is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var verifyRequest = DeserializePayload<ThreatShareVerifyRequest>(envelope.Payload);
                    if (verifyRequest is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Threat share verify payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var verified = await _threatShareVerify(verifyRequest, cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, verified, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ThreatShareDismiss:
                    if (_threatShareDismiss is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Threat sharing is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var dismissShare = DeserializePayload<ThreatShareDismissRequest>(envelope.Payload);
                    if (dismissShare is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Threat share dismiss payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var dismissed = await _threatShareDismiss(dismissShare, cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, dismissed, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ThreatShareRecord:
                    if (_threatShareRecord is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Threat sharing is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var recordRequest = DeserializePayload<ThreatShareRecordRequest>(envelope.Payload);
                    if (recordRequest is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Threat share record payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var recorded = await _threatShareRecord(recordRequest, cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, recorded, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.NetworkRecoveryCapture:
                    if (_networkRecoveryCapture is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Network recovery is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    // The request never carries adapter ids, DNS servers or rule names. The service
                    // captures machine state itself and the snapshot store validates it.
                    if (envelope.Payload is not null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Network recovery capture does not accept client-supplied state.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var captured = await _networkRecoveryCapture(actorSid, cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, captured, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.NetworkRecoveryRestore:
                    if (_networkRecoveryRestore is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Network recovery is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    // Restore is limited to the validated machine snapshot; arbitrary DNS servers
                    // or rule names are never accepted over the pipe.
                    if (envelope.Payload is not null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Network recovery restore does not accept client-supplied state.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var restored = await _networkRecoveryRestore(actorSid, cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, restored, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.EnforcementStatus:
                    if (_enforcementStatus is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Agent enforcement is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var enforcementStatus = await _enforcementStatus(cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, enforcementStatus, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.EnforcementEvaluate:
                    if (_enforcementEvaluate is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Agent enforcement is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var enforcementRequest = DeserializePayload<EnforcementEvaluateRequest>(envelope.Payload);
                    if (enforcementRequest is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "An enforcement evaluate payload is required.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var enforcementVerdict = await _enforcementEvaluate(
                        enforcementRequest, actorSid, cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, enforcementVerdict, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.McpVerifyPin:
                    if (_mcpVerifyPin is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "MCP pin verification is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var pinRequest = DeserializePayload<McpVerifyPinRequest>(envelope.Payload);
                    if (pinRequest is null || string.IsNullOrWhiteSpace(pinRequest.ServerId))
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "An mcp.verify_pin payload with a non-empty serverId is required.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var pinResponse = await _mcpVerifyPin(
                        pinRequest, actorSid, cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, pinResponse, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.RuntimeGuardsStatus:
                    if (_runtimeGuardsStatus is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Runtime guards are not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var rgStatus = await _runtimeGuardsStatus(cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, rgStatus, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.RuntimeGuardsEvents:
                    if (_runtimeGuardsEvents is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Runtime guards are not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var rgEventsRequest = envelope.Payload is null
                        ? new RuntimeGuardsEventsRequest()
                        : DeserializePayload<RuntimeGuardsEventsRequest>(envelope.Payload);
                    if (rgEventsRequest is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Runtime guards events payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    if (rgEventsRequest.SinceSequence is < 0)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Runtime guards sinceSequence must be non-negative.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var rgEventsResponse = await _runtimeGuardsEvents(rgEventsRequest, cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, rgEventsResponse, cancellationToken)
                        .ConfigureAwait(false);
                    break;

                case IpcCommandTypes.RuntimeGuardsConfigure:
                    if (_runtimeGuardsConfigure is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Runtime guards are not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    if (envelope.Payload is not { ValueKind: JsonValueKind.Object } rgConfigObj ||
                        !HasAnyJsonProperty(rgConfigObj))
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Runtime guards configuration payload must be a non-empty JSON object.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var rgConfig = DeserializePayload<RuntimeGuardsConfigDto>(envelope.Payload);
                    if (rgConfig is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Runtime guards configuration payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var hasMode = HasJsonPropertyIgnoreCase(rgConfigObj, nameof(RuntimeGuardsConfigDto.Mode));
                    if (hasMode)
                    {
                        var trimmedMode = rgConfig.Mode?.Trim();
                        if (!string.Equals(trimmedMode, "audit", StringComparison.OrdinalIgnoreCase) &&
                            !string.Equals(trimmedMode, "block", StringComparison.OrdinalIgnoreCase))
                        {
                            await WriteErrorAsync(
                                stream,
                                envelope.Id,
                                IpcErrorCodes.InvalidRequest,
                                "Runtime guards mode must be 'audit' or 'block'.",
                                cancellationToken).ConfigureAwait(false);
                            break;
                        }
                    }

                    // Preserve omitted mode, boolean toggles, and path/marker collections on partial JSON
                    // payloads so sending e.g. {"mode":"block"} never wipes user paths or re-enables guards.
                    var hasEnabled = HasJsonPropertyIgnoreCase(rgConfigObj, nameof(RuntimeGuardsConfigDto.Enabled));
                    var hasAntiRansomware = HasJsonPropertyIgnoreCase(rgConfigObj, nameof(RuntimeGuardsConfigDto.AntiRansomwareEnabled));
                    var hasWorm = HasJsonPropertyIgnoreCase(rgConfigObj, nameof(RuntimeGuardsConfigDto.WormGuardEnabled));
                    var hasPersistence = HasJsonPropertyIgnoreCase(rgConfigObj, nameof(RuntimeGuardsConfigDto.PersistenceGuardEnabled));
                    var hasDownloads = HasJsonPropertyIgnoreCase(rgConfigObj, nameof(RuntimeGuardsConfigDto.DownloadsWatcherEnabled));
                    var hasWatchedPaths = HasJsonPropertyIgnoreCase(rgConfigObj, nameof(RuntimeGuardsConfigDto.WatchedPaths));
                    var hasDownloadsPath = HasJsonPropertyIgnoreCase(rgConfigObj, nameof(RuntimeGuardsConfigDto.DownloadsPath));
                    var hasStartupDirs = HasJsonPropertyIgnoreCase(rgConfigObj, nameof(RuntimeGuardsConfigDto.StartupDirs));
                    var hasRansomwareExtensions = HasJsonPropertyIgnoreCase(rgConfigObj, nameof(RuntimeGuardsConfigDto.RansomwareExtensions));
                    var hasRansomwareNoteMarkers = HasJsonPropertyIgnoreCase(rgConfigObj, nameof(RuntimeGuardsConfigDto.RansomwareNoteMarkers));

                    await RuntimeGuardsConfigGate.WaitAsync(cancellationToken).ConfigureAwait(false);
                    try
                    {
                        var needsMerge = !hasMode || !hasEnabled || !hasAntiRansomware || !hasWorm || !hasPersistence || !hasDownloads ||
                                         !hasWatchedPaths || !hasDownloadsPath || !hasStartupDirs || !hasRansomwareExtensions || !hasRansomwareNoteMarkers;
                        if (needsMerge)
                        {
                            var persistedConfig = await _runtimeGuardsConfigProvider(cancellationToken).ConfigureAwait(false);
                            if (persistedConfig is not null)
                            {
                                var preservedMode = !hasMode && !string.IsNullOrWhiteSpace(persistedConfig.Mode)
                                    ? persistedConfig.Mode
                                    : (rgConfig.Mode ?? "audit");
                                rgConfig = rgConfig with
                                {
                                    Mode = preservedMode,
                                    Enabled = hasEnabled ? rgConfig.Enabled : persistedConfig.Enabled,
                                    AntiRansomwareEnabled = hasAntiRansomware ? rgConfig.AntiRansomwareEnabled : persistedConfig.AntiRansomwareEnabled,
                                    WormGuardEnabled = hasWorm ? rgConfig.WormGuardEnabled : persistedConfig.WormGuardEnabled,
                                    PersistenceGuardEnabled = hasPersistence ? rgConfig.PersistenceGuardEnabled : persistedConfig.PersistenceGuardEnabled,
                                    DownloadsWatcherEnabled = hasDownloads ? rgConfig.DownloadsWatcherEnabled : persistedConfig.DownloadsWatcherEnabled,
                                    WatchedPaths = hasWatchedPaths ? rgConfig.WatchedPaths : persistedConfig.WatchedPaths,
                                    DownloadsPath = hasDownloadsPath ? rgConfig.DownloadsPath : persistedConfig.DownloadsPath,
                                    StartupDirs = hasStartupDirs ? rgConfig.StartupDirs : persistedConfig.StartupDirs,
                                    RansomwareExtensions = hasRansomwareExtensions ? rgConfig.RansomwareExtensions : persistedConfig.RansomwareExtensions,
                                    RansomwareNoteMarkers = hasRansomwareNoteMarkers ? rgConfig.RansomwareNoteMarkers : persistedConfig.RansomwareNoteMarkers,
                                };
                            }
                            else if (_runtimeGuardsStatus is not null)
                            {
                                var currentRgStatus = await _runtimeGuardsStatus(cancellationToken).ConfigureAwait(false);
                                if (currentRgStatus is not null)
                                {
                                    var preservedMode = !hasMode && !string.IsNullOrWhiteSpace(currentRgStatus.Mode)
                                        ? currentRgStatus.Mode
                                        : (rgConfig.Mode ?? "audit");
                                    var preservedEnabled = hasEnabled || currentRgStatus.IsAiOnly
                                        ? rgConfig.Enabled
                                        : currentRgStatus.Active;
                                    var preserveSubGuards = currentRgStatus.Active && !currentRgStatus.IsAiOnly;
                                    var preservedAntiRansomware = hasAntiRansomware || !preserveSubGuards ||
                                                                  (hasWatchedPaths && currentRgStatus.WatchedPaths.Count == 0)
                                        ? rgConfig.AntiRansomwareEnabled
                                        : currentRgStatus.AntiRansomwareWatching;
                                    var preservedWorm = hasWorm || !preserveSubGuards
                                        ? rgConfig.WormGuardEnabled
                                        : currentRgStatus.WormGuardActive;
                                    var preservedPersistence = hasPersistence || !preserveSubGuards
                                        ? rgConfig.PersistenceGuardEnabled
                                        : currentRgStatus.PersistenceActive;
                                    var preservedDownloads = hasDownloads || !preserveSubGuards ||
                                                             (hasDownloadsPath && string.IsNullOrWhiteSpace(currentRgStatus.DownloadsPath))
                                        ? rgConfig.DownloadsWatcherEnabled
                                        : currentRgStatus.DownloadsWatching;

                                    rgConfig = rgConfig with
                                    {
                                        Mode = preservedMode,
                                        Enabled = preservedEnabled,
                                        AntiRansomwareEnabled = preservedAntiRansomware,
                                        WormGuardEnabled = preservedWorm,
                                        PersistenceGuardEnabled = preservedPersistence,
                                        DownloadsWatcherEnabled = preservedDownloads,
                                        WatchedPaths = hasWatchedPaths ? rgConfig.WatchedPaths : currentRgStatus.WatchedPaths,
                                        DownloadsPath = hasDownloadsPath ? rgConfig.DownloadsPath : currentRgStatus.DownloadsPath,
                                    };
                                }
                            }
                        }

                        var rgConfigValidationError = ValidateRuntimeGuardsConfigBounds(rgConfig);
                        if (rgConfigValidationError is not null)
                        {
                            await WriteErrorAsync(
                                stream,
                                envelope.Id,
                                IpcErrorCodes.InvalidRequest,
                                rgConfigValidationError,
                                cancellationToken).ConfigureAwait(false);
                            break;
                        }

                        RuntimeGuardsStatusDto rgConfigured;
                        try
                        {
                            rgConfigured = await _runtimeGuardsConfigure(rgConfig, actorSid, cancellationToken)
                                .ConfigureAwait(false);
                        }
                        catch (ArgumentException ex)
                        {
                            await WriteErrorAsync(
                                stream,
                                envelope.Id,
                                IpcErrorCodes.InvalidRequest,
                                ex.Message,
                                cancellationToken).ConfigureAwait(false);
                            break;
                        }

                        await WriteResultAsync(stream, envelope.Id, rgConfigured, cancellationToken)
                            .ConfigureAwait(false);
                    }
                    finally
                    {
                        RuntimeGuardsConfigGate.Release();
                    }
                    break;

                case IpcCommandTypes.RuntimeGuardsAcknowledge:
                    if (_runtimeGuardsAcknowledge is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Runtime guards are not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var rgAck = DeserializePayload<RuntimeGuardsAcknowledgeRequest>(envelope.Payload);
                    if (rgAck is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Runtime guards acknowledge payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    if (!rgAck.AcknowledgeAll && (rgAck.EventIds is null || rgAck.EventIds.Count == 0))
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Runtime guards acknowledge requires acknowledgeAll=true or at least one eventId.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    if (rgAck.EventIds is not null)
                    {
                        if (rgAck.EventIds.Count > 500)
                        {
                            await WriteErrorAsync(
                                stream,
                                envelope.Id,
                                IpcErrorCodes.InvalidRequest,
                                "Runtime guards acknowledge eventIds cannot exceed 500 entries.",
                                cancellationToken).ConfigureAwait(false);
                            break;
                        }

                        var invalidId = false;
                        foreach (var id in rgAck.EventIds)
                        {
                            if (string.IsNullOrWhiteSpace(id) || id.Length > 64)
                            {
                                invalidId = true;
                                break;
                            }
                        }

                        if (invalidId)
                        {
                            await WriteErrorAsync(
                                stream,
                                envelope.Id,
                                IpcErrorCodes.InvalidRequest,
                                "Each runtime guards eventId must be non-empty and at most 64 characters.",
                                cancellationToken).ConfigureAwait(false);
                            break;
                        }
                    }

                    var rgAcked = await _runtimeGuardsAcknowledge(rgAck, actorSid, cancellationToken)
                        .ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, rgAcked, cancellationToken)
                        .ConfigureAwait(false);
                    break;

                case IpcCommandTypes.EnforcementReceipts:
                    if (_enforcementReceipts is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Agent enforcement receipts are not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var receipts = await _enforcementReceipts(cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, receipts, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.PrivacyStatus:
                    if (_privacyStatus is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Privacy Shield is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var privacyStatus = await _privacyStatus(cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, privacyStatus, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.PrivacyConfigure:
                    if (_privacyConfigure is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Privacy Shield configuration is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    // H11: Reject empty or partial payloads (such as {}) that omit 'enabled',
                    // preventing accidental or malicious kill-switch resets of Privacy Shield.
                    if (envelope.Payload is not { ValueKind: JsonValueKind.Object } privacyObj ||
                        !HasJsonPropertyIgnoreCase(privacyObj, "enabled"))
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Privacy Shield settings payload must explicitly include 'enabled' and cannot be empty.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var privacySettings = DeserializePayload<PrivacyShieldSettings>(envelope.Payload);
                    if (privacySettings is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Privacy Shield settings payload is invalid.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    // K60: Reject out-of-range ports explicitly instead of silently clamping 0/-1 -> 1 or 99999 -> 65535.
                    if (HasJsonPropertyIgnoreCase(privacyObj, nameof(PrivacyShieldSettings.Port)) &&
                        (privacySettings.Port < 1 || privacySettings.Port > 65535))
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.InvalidRequest,
                            "Privacy Shield port must be between 1 and 65535.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    await PrivacyConfigGate.WaitAsync(cancellationToken).ConfigureAwait(false);
                    try
                    {
                        // K28: Merge partial privacy.configure payloads with the currently persisted settings
                        // so omitted hardening fields (blockedDomains, enabledSourceIds, profile, categories, etc.)
                        // are never silently wiped to defaults.
                        if (_privacyStatus is not null)
                        {
                            var existingStatus = await _privacyStatus(cancellationToken).ConfigureAwait(false);
                            var current = existingStatus?.Settings;
                            if (current is not null)
                            {
                                privacySettings = MergePrivacySettings(current, privacySettings, privacyObj);
                            }
                        }

                        var privacyResult = await _privacyConfigure(privacySettings, cancellationToken)
                            .ConfigureAwait(false);
                        await WriteResultAsync(stream, envelope.Id, privacyResult, cancellationToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        PrivacyConfigGate.Release();
                    }
                    break;

                case IpcCommandTypes.PrivacySourcesUpdate:
                    if (_privacySourcesUpdate is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Privacy Shield source updates are not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var sourceResult = await _privacySourcesUpdate(cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, sourceResult, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.PrivacyHistoryClear:
                    if (_privacyHistoryClear is null)
                    {
                        await WriteErrorAsync(
                            stream,
                            envelope.Id,
                            IpcErrorCodes.NotSupported,
                            "Privacy Shield history is not available in this build.",
                            cancellationToken).ConfigureAwait(false);
                        break;
                    }

                    var historyResult = await _privacyHistoryClear(cancellationToken).ConfigureAwait(false);
                    await WriteResultAsync(stream, envelope.Id, historyResult, cancellationToken).ConfigureAwait(false);
                    break;

                case IpcCommandTypes.ConfigGet:
                case IpcCommandTypes.ConfigSet:
                case IpcCommandTypes.DiagnosticsExport:
                case IpcCommandTypes.LiveEvents:
                    await WriteErrorAsync(
                        stream,
                        envelope.Id,
                        IpcErrorCodes.NotSupported,
                        $"Command '{envelope.Type}' is not implemented in {ProductMilestone.Current}.",
                        cancellationToken).ConfigureAwait(false);
                    break;

                default:
                    await WriteErrorAsync(
                        stream,
                        envelope.Id,
                        IpcErrorCodes.UnknownCommand,
                        $"Unknown command '{envelope.Type}'.",
                        cancellationToken).ConfigureAwait(false);
                    break;
            }

            return true;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            await WriteErrorAsync(
                stream,
                envelope.Id,
                IpcErrorCodes.InternalError,
                "The service failed to process the request.",
                cancellationToken).ConfigureAwait(false);
            _log?.Invoke($"Request '{envelope.Type}' failed: {exception.Message}");
            return true;
        }
    }

    private ServiceCapabilities CreateCapabilities()
    {
        var commands = new List<string>
        {
            IpcCommandTypes.ServiceHealth,
            IpcCommandTypes.Capabilities,
            IpcCommandTypes.Snapshot,
        };

        if (_historyQuery is not null)
        {
            commands.Add(IpcCommandTypes.HistoryQuery);
        }

        if (_throughputHistory is not null)
        {
            commands.Add(IpcCommandTypes.ThroughputHistory);
        }

        if (_rulesQuery is not null)
        {
            commands.Add(IpcCommandTypes.RulesQuery);
        }

        if (_privacyStatus is not null)
        {
            commands.Add(IpcCommandTypes.PrivacyStatus);
        }

        if (_privacyConfigure is not null)
        {
            commands.Add(IpcCommandTypes.PrivacyConfigure);
        }

        if (_privacySourcesUpdate is not null)
        {
            commands.Add(IpcCommandTypes.PrivacySourcesUpdate);
        }

        if (_privacyHistoryClear is not null)
        {
            commands.Add(IpcCommandTypes.PrivacyHistoryClear);
        }

        if (_protectionStatus is not null)
        {
            commands.Add(IpcCommandTypes.ProtectionStatus);
        }

        if (_protectionEnable is not null)
        {
            commands.Add(IpcCommandTypes.ProtectionEnable);
        }

        if (_protectionDisable is not null)
        {
            commands.Add(IpcCommandTypes.ProtectionDisable);
        }

        if (_protectionDecide is not null)
        {
            commands.Add(IpcCommandTypes.ProtectionDecide);
        }

        if (_protectionDismiss is not null)
        {
            commands.Add(IpcCommandTypes.ProtectionDismiss);
        }

        if (_protectionLockdown is not null)
        {
            commands.Add(IpcCommandTypes.ProtectionLockdown);
        }

        if (_threatShareStatus is not null)
        {
            commands.Add(IpcCommandTypes.ThreatShareStatus);
        }

        if (_threatShareEnqueue is not null)
        {
            commands.Add(IpcCommandTypes.ThreatShareEnqueue);
        }

        if (_threatShareVerify is not null)
        {
            commands.Add(IpcCommandTypes.ThreatShareVerify);
        }

        if (_threatShareDismiss is not null)
        {
            commands.Add(IpcCommandTypes.ThreatShareDismiss);
        }

        if (_threatShareRecord is not null)
        {
            commands.Add(IpcCommandTypes.ThreatShareRecord);
        }

        if (_networkRecoveryCapture is not null)
        {
            commands.Add(IpcCommandTypes.NetworkRecoveryCapture);
        }

        if (_networkRecoveryRestore is not null)
        {
            commands.Add(IpcCommandTypes.NetworkRecoveryRestore);
        }

        if (_enforcementStatus is not null)
        {
            commands.Add(IpcCommandTypes.EnforcementStatus);
        }

        if (_enforcementEvaluate is not null)
        {
            commands.Add(IpcCommandTypes.EnforcementEvaluate);
        }

        if (_enforcementReceipts is not null)
        {
            commands.Add(IpcCommandTypes.EnforcementReceipts);
        }

        if (_mcpVerifyPin is not null)
        {
            commands.Add(IpcCommandTypes.McpVerifyPin);
        }

        if (_runtimeGuardsStatus is not null)
        {
            commands.Add(IpcCommandTypes.RuntimeGuardsStatus);
        }

        if (_runtimeGuardsEvents is not null)
        {
            commands.Add(IpcCommandTypes.RuntimeGuardsEvents);
        }

        if (_runtimeGuardsConfigure is not null)
        {
            commands.Add(IpcCommandTypes.RuntimeGuardsConfigure);
        }

        if (_runtimeGuardsAcknowledge is not null)
        {
            commands.Add(IpcCommandTypes.RuntimeGuardsAcknowledge);
        }

        if (_writeGateOpen())
        {
            if (_ruleApply is not null)
            {
                commands.Add(IpcCommandTypes.RuleApply);
            }

            if (_ruleRemove is not null)
            {
                commands.Add(IpcCommandTypes.RuleRemove);
            }
        }

        // rule.verify is read-only and dispatched without the write gate, so advertise it whenever
        // the service can serve it. It stays a private read in IpcCommandAccess: the report names
        // rule and application paths, so the per-connection read check still applies.
        if (_ruleVerify is not null)
        {
            commands.Add(IpcCommandTypes.RuleVerify);
        }

        return new ServiceCapabilities
        {
            ProtocolVersion = IpcProtocol.CurrentVersion,
            Commands = commands,
            Monitoring = true,
            FirewallWrites = _writeGateOpen(),
            Milestone = ProductMilestone.Current,
        };
    }

    private static T? DeserializePayload<T>(JsonElement? payload)
        where T : class
    {
        if (payload is not { } element)
        {
            return null;
        }

        try
        {
            return element.Deserialize<T>(IpcJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool HasAnyJsonProperty(JsonElement obj)
    {
        foreach (var _ in obj.EnumerateObject())
        {
            return true;
        }

        return false;
    }

    private static string? ValidateRuntimeGuardsConfigBounds(RuntimeGuardsConfigDto config)
    {
        if (config.WatchedPaths is not null)
        {
            if (config.WatchedPaths.Count > 16)
            {
                return "Runtime guards watchedPaths cannot exceed 16 entries.";
            }

            foreach (var p in config.WatchedPaths)
            {
                if (p is not null && p.Length > 1024)
                {
                    return "Each runtime guards watchedPath must be at most 1024 characters.";
                }
            }
        }

        if (config.StartupDirs is not null)
        {
            if (config.StartupDirs.Count > 16)
            {
                return "Runtime guards startupDirs cannot exceed 16 entries.";
            }

            foreach (var p in config.StartupDirs)
            {
                if (p is not null && p.Length > 1024)
                {
                    return "Each runtime guards startupDir must be at most 1024 characters.";
                }
            }
        }

        if (config.DownloadsPath is not null && config.DownloadsPath.Length > 1024)
        {
            return "Runtime guards downloadsPath must be at most 1024 characters.";
        }

        if (config.RansomwareExtensions is not null)
        {
            if (config.RansomwareExtensions.Count > 256)
            {
                return "Runtime guards ransomwareExtensions cannot exceed 256 entries.";
            }

            foreach (var ext in config.RansomwareExtensions)
            {
                if (ext is not null && ext.Length > 64)
                {
                    return "Each runtime guards ransomwareExtension must be at most 64 characters.";
                }
            }
        }

        if (config.RansomwareNoteMarkers is not null)
        {
            if (config.RansomwareNoteMarkers.Count > 256)
            {
                return "Runtime guards ransomwareNoteMarkers cannot exceed 256 entries.";
            }

            foreach (var marker in config.RansomwareNoteMarkers)
            {
                if (marker is not null && marker.Length > 128)
                {
                    return "Each runtime guards ransomwareNoteMarker must be at most 128 characters.";
                }
            }
        }

        return null;
    }

    private static bool HasJsonPropertyIgnoreCase(JsonElement obj, string propertyName)
    {
        foreach (var property in obj.EnumerateObject())
        {
            if (string.Equals(property.Name, propertyName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static async Task WriteResultAsync<T>(
        Stream stream,
        Guid requestId,
        T result,
        CancellationToken cancellationToken)
    {
        var response = new IpcResponse
        {
            Id = requestId,
            Ok = true,
            Result = JsonSerializer.SerializeToElement(result, IpcJson.Options),
        };

        var payload = JsonSerializer.Serialize(response, IpcJson.Options);
        if (System.Text.Encoding.UTF8.GetByteCount(payload) > IpcProtocol.MaxResponseBytes)
        {
            await WriteErrorAsync(
                stream,
                requestId,
                IpcErrorCodes.InternalError,
                $"IPC response exceeded maximum frame limit ({IpcProtocol.MaxResponseBytes} bytes).",
                cancellationToken).ConfigureAwait(false);
            return;
        }

        await WriteLineBoundedAsync(stream, payload, cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task TryWriteErrorAsync(
        Stream stream,
        Guid requestId,
        string code,
        string message,
        CancellationToken cancellationToken)
    {
        try
        {
            await WriteErrorAsync(stream, requestId, code, message, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or ObjectDisposedException or OperationCanceledException)
        {
        }
    }

    private static async Task WriteErrorAsync(
        Stream stream,
        Guid requestId,
        string code,
        string message,
        CancellationToken cancellationToken)
    {
        var response = new IpcResponse
        {
            Id = requestId,
            Ok = false,
            Error = new IpcError(code, message),
        };

        await WriteLineBoundedAsync(stream, JsonSerializer.Serialize(response, IpcJson.Options), cancellationToken)
            .ConfigureAwait(false);
    }

    internal static RuntimeGuardsConfigDto? TryLoadPersistedRuntimeGuardsConfig(string configPath)
    {
        if (string.IsNullOrWhiteSpace(configPath))
        {
            return null;
        }

        try
        {
            if (!File.Exists(configPath) || PathSafety.IsReparsePointInPath(configPath))
            {
                return null;
            }

            var info = new FileInfo(configPath);
            if (info.Length <= 0 || info.Length > 64 * 1024)
            {
                return null;
            }

            var json = File.ReadAllText(configPath);
            return JsonSerializer.Deserialize<RuntimeGuardsConfigDto>(json, IpcJson.Options);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    private static PrivacyShieldSettings MergePrivacySettings(
        PrivacyShieldSettings current,
        PrivacyShieldSettings incoming,
        JsonElement payload) =>
        current with
        {
            Enabled = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.Enabled)) ? incoming.Enabled : current.Enabled,
            Profile = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.Profile)) ? incoming.Profile : current.Profile,
            Categories = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.Categories)) ? incoming.Categories : current.Categories,
            Port = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.Port)) ? incoming.Port : current.Port,
            UpstreamDns = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.UpstreamDns)) ? incoming.UpstreamDns : current.UpstreamDns,
            EncryptDnsViaDoh = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.EncryptDnsViaDoh)) ? incoming.EncryptDnsViaDoh : current.EncryptDnsViaDoh,
            AllowedDomains = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.AllowedDomains)) ? incoming.AllowedDomains : current.AllowedDomains,
            BlockedDomains = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.BlockedDomains)) ? incoming.BlockedDomains : current.BlockedDomains,
            EnabledSourceIds = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.EnabledSourceIds)) ? incoming.EnabledSourceIds : current.EnabledSourceIds,
            LogQueries = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.LogQueries)) ? incoming.LogQueries : current.LogQueries,
            PreferredAdapterAlias = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.PreferredAdapterAlias)) ? incoming.PreferredAdapterAlias : current.PreferredAdapterAlias,
            AutoPointAdapterDns = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.AutoPointAdapterDns)) ? incoming.AutoPointAdapterDns : current.AutoPointAdapterDns,
            StrictFailClosedDns = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.StrictFailClosedDns)) ? incoming.StrictFailClosedDns : current.StrictFailClosedDns,
            BlockEncryptedDnsBypass = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.BlockEncryptedDnsBypass)) ? incoming.BlockEncryptedDnsBypass : current.BlockEncryptedDnsBypass,
            AutoUpdateSources = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.AutoUpdateSources)) ? incoming.AutoUpdateSources : current.AutoUpdateSources,
            AutoUpdateIntervalHours = HasJsonPropertyIgnoreCase(payload, nameof(PrivacyShieldSettings.AutoUpdateIntervalHours)) ? incoming.AutoUpdateIntervalHours : current.AutoUpdateIntervalHours,
        };
}
