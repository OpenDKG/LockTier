// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Channels;
using LockTier.Core.RuntimeGuards;

namespace LockTier.Infrastructure.Windows.Etw;

/// <summary>
/// Lightweight Win32 real-time ETW consumer over <c>advapi32.dll</c> (zero external NuGet dependencies)
/// subscribing to:
/// <list type="bullet">
///   <item><c>Microsoft-Windows-Kernel-Registry</c> (<c>{70eb4f03-c1de-4f73-a051-33d13d5413bd}</c>)</item>
///   <item><c>Microsoft-Windows-WMI-Activity</c> (<c>{1418ef04-b0b4-4623-bf7e-d74ab47bbdaa}</c>)</item>
///   <item><c>Microsoft-Windows-DNS-Client</c> (<c>{1c95126e-7eea-49a9-a3fe-a378b03ddb4d}</c>, Event IDs 3006/3008)</item>
/// </list>
/// <para>
/// Session hygiene invariants:
/// <list type="bullet">
///   <item>Always stops any stale <c>"LockTier-Recon-Sentinel"</c> ETW session before <c>StartTraceW</c>.</item>
///   <item>Never blocks inside the native ETW callback (enqueues into bounded <c>Channel&lt;ReconEvent&gt;</c>
///   of capacity 4096 with <see cref="BoundedChannelFullMode.DropOldest"/>).</item>
///   <item>Native ETW delegates and logger-name unmanaged memory are rooted inside <c>RunProcessTraceLoop</c>
///   and freed ONLY after <c>ProcessTrace</c> returns (preventing <c>CallbackOnCollectedDelegate</c>/UAF on stop timeout).</item>
///   <item>Gracefully degrades to <c>Unavailable (requires elevated service)</c> on
///   <c>ERROR_ACCESS_DENIED</c> (5), <c>ERROR_NO_SYSTEM_RESOURCES</c> (1450), or any startup failure.</item>
///   <item>Always calls <c>ControlTraceW(EVENT_TRACE_CONTROL_STOP)</c> and <c>CloseTrace</c> cleanly on
///   <see cref="Stop"/> / <see cref="Dispose"/> so Windows' 64-session ETW table is never leaked.</item>
/// </list>
/// </para>
/// </summary>
public sealed class WindowsEtwReconSentinel : ILocalReconSentinel
{
    public const string SessionName = "LockTier-Recon-Sentinel";

    public static readonly Guid KernelRegistryProviderId = new("70eb4f03-c1de-4f73-a051-33d13d5413bd");
    public static readonly Guid WmiActivityProviderId = new("1418ef04-b0b4-4623-bf7e-d74ab47bbdaa");
    public static readonly Guid DnsClientProviderId = new("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");

    // Exact Microsoft-Windows-Kernel-Registry manifest keywords (verified via `wevtutil gp Microsoft-Windows-Kernel-Registry`):
    //   CloseKey      (Event ID 13): 0x0001
    //   QueryValueKey (Event ID  7): 0x0400
    //   CreateKey     (Event ID  1): 0x1000
    //   OpenKey       (Event ID  2): 0x2000
    internal const ulong KernelRegistryKeywordMask = 0x0000_0000_0000_3401UL;

    internal const ushort KernelRegistryCreateKeyEventId = 1;
    internal const ushort KernelRegistryOpenKeyEventId = 2;
    internal const ushort KernelRegistryCloseKeyLegacyEventId = 4;
    internal const ushort KernelRegistryQueryValueKeyEventId = 7;
    internal const ushort KernelRegistryCloseKeyEventId = 13;

    internal const ushort WmiOperationNewEventId = 11;

    private const ushort DnsQueryStartedEventId = 3006;
    private const ushort DnsQueryCompletedEventId = 3008;

    private const ushort EventHeaderFlag32BitHeader = 0x0020;
    private const ushort EventHeaderFlag64BitHeader = 0x0040;

    private const int ChannelCapacity = 4096;
    private const int MaxUserDataScanBytes = 2048;
    private const int MaxPidCacheEntries = 512;
    private const int MaxRegistryKeyObjectCacheEntries = 4096;
    private const long PidCacheTtlMs = 30_000;
    private const long PidNegativeCacheTtlMs = 1_000;

    private const uint ProcessQueryLimitedInformation = 0x1000;

    private const uint ErrorSuccess = 0;
    private const uint ErrorAccessDenied = 5;
    private const uint ErrorNoSystemResources = 1450;

    private const uint EventTraceControlStop = 1;
    private const uint EventControlCodeEnableProvider = 1;
    private const uint WnodeFlagTracedGuid = 0x00020000;
    private const uint EventTraceRealTimeMode = 0x00000100;
    private const uint ProcessTraceModeRealTime = 0x00000100;
    private const uint ProcessTraceModeEventRecord = 0x10000000;
    private const byte TraceLevelInformation = 4;
    private const ulong InvalidProcessTraceHandle = unchecked((ulong)-1);
    private const ulong InvalidProcessTraceHandle32 = 0x0000_0000_FFFF_FFFFUL;

    private readonly object _sync = new();
    private readonly LocalReconBurstDetector _detector;
    private readonly Action<string>? _logMessage;
    private readonly int _ownPid = Environment.ProcessId;
    private readonly Dictionary<int, CachedProcessIdentity> _pidCache = new();
    private readonly RegistryKeyObjectCache _registryKeyCache = new(MaxRegistryKeyObjectCacheEntries);

    private Channel<RawReconTelemetry>? _channel;
    private CancellationTokenSource? _cts;
    private Task? _consumerTask;
    private Thread? _processTraceThread;
    private ulong _sessionHandle;
    private ulong _traceHandle = InvalidProcessTraceHandle;
    private bool _loggedUnavailableOnce;
    private bool _disposed;

    private volatile bool _isAvailable;
    private volatile bool _isRunning;
    private volatile string _statusText = "Stopped";

    public WindowsEtwReconSentinel(
        LocalReconBurstDetector? detector = null,
        Action<string>? logMessage = null)
    {
        _detector = detector ?? new LocalReconBurstDetector();
        _logMessage = logMessage;
    }

    public bool IsAvailable => _isAvailable;
    public bool IsRunning => _isRunning;
    public string StatusText => _statusText;

    public event Action<LocalReconBurstAlert>? AlertRaised;

    public void Start()
    {
        lock (_sync)
        {
            if (_disposed || _isRunning)
            {
                return;
            }

            if (!OperatingSystem.IsWindows())
            {
                MarkUnavailable("Unavailable (Windows ETW only)", logCode: null);
                return;
            }

            // Invariant 1: Always stop any stale "LockTier-Recon-Sentinel" ETW session on startup
            // before calling StartTraceW so we never leak Windows' 64 system-wide ETW sessions.
            StopSessionByNameBestEffort();

            var propsBuffer = AllocateTracePropertiesBuffer(out _);
            var loggerNamePtr = IntPtr.Zero;
            var handedOffToTraceThread = false;
            try
            {
                var startStatus = StartTraceW(out var sessionHandle, SessionName, propsBuffer);
                if (startStatus != ErrorSuccess)
                {
                    var statusText = startStatus is ErrorAccessDenied or ErrorNoSystemResources
                        ? "Unavailable (requires elevated service)"
                        : $"Unavailable (ETW start error {startStatus})";
                    MarkUnavailable(statusText, startStatus);
                    return;
                }

                _sessionHandle = sessionHandle;

                var regStatus = EnableProvider(sessionHandle, KernelRegistryProviderId, TraceLevelInformation, KernelRegistryKeywordMask);
                var wmiStatus = EnableProvider(sessionHandle, WmiActivityProviderId, TraceLevelInformation, ulong.MaxValue);
                var dnsStatus = EnableProvider(sessionHandle, DnsClientProviderId, TraceLevelInformation, ulong.MaxValue);

                var enabledCount =
                    (regStatus == ErrorSuccess ? 1 : 0) +
                    (wmiStatus == ErrorSuccess ? 1 : 0) +
                    (dnsStatus == ErrorSuccess ? 1 : 0);

                if (enabledCount == 0)
                {
                    StopSessionLocked();
                    MarkUnavailable(
                        $"Unavailable (ETW provider enable failed: reg={regStatus}, wmi={wmiStatus}, dns={dnsStatus})",
                        regStatus);
                    return;
                }

                _registryKeyCache.Clear();
                var userDataScratch = new byte[MaxUserDataScanBytes];
                EventRecordCallbackDelegate eventCallback = ptr => OnNativeEventRecord(ptr, userDataScratch);
                EventTraceBufferCallbackDelegate bufferCallback = OnNativeBufferCallback;
                loggerNamePtr = Marshal.StringToHGlobalUni(SessionName);

                var logFile = new EventTraceLogfileW
                {
                    LoggerName = loggerNamePtr,
                    ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord,
                    BufferCallback = Marshal.GetFunctionPointerForDelegate(bufferCallback),
                    EventRecordCallback = Marshal.GetFunctionPointerForDelegate(eventCallback),
                };

                var traceHandle = OpenTraceW(ref logFile);
                if (IsInvalidTraceHandle(traceHandle))
                {
                    var openErr = (uint)Marshal.GetLastWin32Error();
                    GC.KeepAlive(eventCallback);
                    GC.KeepAlive(bufferCallback);
                    StopSessionLocked();
                    MarkUnavailable("Unavailable (requires elevated service)", openErr);
                    return;
                }

                _traceHandle = traceHandle;
                _cts = new CancellationTokenSource();
                _channel = Channel.CreateBounded<RawReconTelemetry>(new BoundedChannelOptions(ChannelCapacity)
                {
                    FullMode = BoundedChannelFullMode.DropOldest,
                    SingleReader = true,
                    SingleWriter = false,
                });

                var ct = _cts.Token;
                var reader = _channel.Reader;
                _consumerTask = Task.Run(() => ConsumeLoopAsync(reader, ct), CancellationToken.None);

                _isAvailable = true;
                _isRunning = true;
                _statusText = enabledCount == 3
                    ? "Active (ETW real-time)"
                    : $"Degraded (ETW partial: {enabledCount}/3 providers)";

                var capturedLoggerNamePtr = loggerNamePtr;
                _processTraceThread = new Thread(() =>
                    RunProcessTraceLoop(traceHandle, eventCallback, bufferCallback, capturedLoggerNamePtr))
                {
                    IsBackground = true,
                    Name = "LockTier-ETW-Recon",
                };
                _processTraceThread.Start();
                handedOffToTraceThread = true;

                _logMessage?.Invoke(
                    enabledCount == 3
                        ? $"Windows ETW Local Recon Sentinel started on session '{SessionName}'."
                        : $"Windows ETW Local Recon Sentinel started in degraded mode ({enabledCount}/3 providers: reg={regStatus}, wmi={wmiStatus}, dns={dnsStatus}).");
            }
            catch (Exception ex)
            {
                _isRunning = false;
                _channel?.Writer.TryComplete();
                try { _cts?.Cancel(); } catch { }
                try { _cts?.Dispose(); } catch { }
                _cts = null;
                _channel = null;
                _consumerTask = null;
                _processTraceThread = null;
                StopSessionLocked();
                CloseTraceLocked();
                MarkUnavailable("Unavailable (requires elevated service)", logCode: null, ex);
            }
            finally
            {
                if (!handedOffToTraceThread && loggerNamePtr != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(loggerNamePtr);
                }

                if (propsBuffer != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(propsBuffer);
                }
            }
        }
    }

    public void Stop()
    {
        Thread? traceThread;
        Task? consumerTask;
        CancellationTokenSource? cts;

        lock (_sync)
        {
            if (!_isRunning && _sessionHandle == 0 && IsInvalidTraceHandle(_traceHandle))
            {
                return;
            }

            _isRunning = false;
            if (_isAvailable)
            {
                _statusText = "Stopped";
            }

            cts = _cts;
            _cts = null;

            _channel?.Writer.TryComplete();
            _channel = null;

            // Stop session and close trace handle FIRST so BufferCallback returns 0 and ProcessTrace exits immediately.
            StopSessionLocked();
            CloseTraceLocked();

            traceThread = _processTraceThread;
            _processTraceThread = null;

            consumerTask = _consumerTask;
            _consumerTask = null;
        }

        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            try { cts.Dispose(); } catch { }
        }

        if (traceThread is not null && traceThread.IsAlive)
        {
            try { traceThread.Join(TimeSpan.FromSeconds(2)); } catch { }
        }

        if (consumerTask is not null)
        {
            try { consumerTask.Wait(TimeSpan.FromSeconds(1)); } catch { }
        }

        // NOTE: Never free eventCallback, bufferCallback, or loggerNamePtr here!
        // RunProcessTraceLoop owns them and releases them in its finally block AFTER ProcessTrace returns.
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
        }

        Stop();
    }

    private void RunProcessTraceLoop(
        ulong traceHandle,
        EventRecordCallbackDelegate eventCallback,
        EventTraceBufferCallbackDelegate bufferCallback,
        IntPtr loggerNamePtr)
    {
        try
        {
            var handles = new[] { traceHandle };
            _ = ProcessTrace(handles, 1, IntPtr.Zero, IntPtr.Zero);
        }
        catch
        {
            // Never allow native ETW thread exceptions to crash the host service.
        }
        finally
        {
            // Keep both unmanaged callback delegates rooted until AFTER ProcessTrace has returned.
            GC.KeepAlive(eventCallback);
            GC.KeepAlive(bufferCallback);

            if (loggerNamePtr != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(loggerNamePtr);
            }

            // If the ETW session was stopped externally while we were running, reflect the stopped state
            // and release the trace handle, channel, and CTS so nothing leaks.
            var handleToClose = InvalidProcessTraceHandle;
            Channel<RawReconTelemetry>? channelToComplete = null;
            CancellationTokenSource? ctsToCancel = null;

            lock (_sync)
            {
                if (_traceHandle == traceHandle)
                {
                    handleToClose = _traceHandle;
                    _traceHandle = InvalidProcessTraceHandle;
                    _isRunning = false;
                    if (_isAvailable)
                    {
                        _statusText = "Stopped";
                    }

                    channelToComplete = _channel;
                    _channel = null;

                    ctsToCancel = _cts;
                    _cts = null;

                    _processTraceThread = null;
                    _consumerTask = null;
                }
            }

            if (!IsInvalidTraceHandle(handleToClose))
            {
                try { _ = CloseTrace(handleToClose); } catch { }
            }

            channelToComplete?.Writer.TryComplete();

            if (ctsToCancel is not null)
            {
                try { ctsToCancel.Cancel(); } catch { }
                try { ctsToCancel.Dispose(); } catch { }
            }
        }
    }

    private uint OnNativeBufferCallback(IntPtr logFile) => _isRunning ? 1u : 0u;

    private void OnNativeEventRecord(IntPtr eventRecordPtr, byte[] userDataScratch)
    {
        if (eventRecordPtr == IntPtr.Zero || !_isRunning)
        {
            return;
        }

        var channel = _channel;
        if (channel is null)
        {
            return;
        }

        try
        {
            var record = Marshal.PtrToStructure<EventRecord>(eventRecordPtr);
            if (record.UserData == IntPtr.Zero || record.UserDataLength < 4)
            {
                return;
            }

            var copyLen = Math.Min((int)record.UserDataLength, userDataScratch.Length);
            Marshal.Copy(record.UserData, userDataScratch, 0, copyLen);
            var userDataSpan = new ReadOnlySpan<byte>(userDataScratch, 0, copyLen);

            var providerId = record.EventHeader.ProviderId;
            var eventId = record.EventHeader.EventDescriptor.Id;
            var pid = unchecked((int)record.EventHeader.ProcessId);

            ReconCategory category;
            string? target;

            if (providerId == KernelRegistryProviderId)
            {
                if (pid <= 4 || pid == _ownPid)
                {
                    return;
                }

                var pointerSize = ResolveEventPointerSize(record.EventHeader.Flags);
                target = ProcessKernelRegistryEvent(_registryKeyCache, eventId, userDataSpan, pointerSize);
                if (target is null)
                {
                    return;
                }

                category = ReconCategory.RegistryFingerprint;
            }
            else if (providerId == WmiActivityProviderId)
            {
                if (eventId != WmiOperationNewEventId)
                {
                    return;
                }

                string? parsedOperation = null;
                if (TryParseWmiActivityEvent11(userDataSpan, out var clientPid, out parsedOperation) &&
                    clientPid != 0)
                {
                    pid = unchecked((int)clientPid);
                }

                if (pid <= 4 || pid == _ownPid)
                {
                    return;
                }

                if (!string.IsNullOrEmpty(parsedOperation) &&
                    LocalReconBurstDetector.IsSensitiveWmiQuery(parsedOperation))
                {
                    target = parsedOperation;
                }
                else
                {
                    target = ExtractSensitiveTargetFromSpan(ReconCategory.WmiRecon, userDataSpan);
                }

                if (target is null)
                {
                    return;
                }

                category = ReconCategory.WmiRecon;
            }
            else if (providerId == DnsClientProviderId)
            {
                if (pid <= 4 || pid == _ownPid)
                {
                    return;
                }

                if (eventId != DnsQueryStartedEventId && eventId != DnsQueryCompletedEventId)
                {
                    return;
                }

                target = ExtractSensitiveTargetFromSpan(ReconCategory.DnsRecon, userDataSpan);
                if (target is null)
                {
                    return;
                }

                category = ReconCategory.DnsRecon;
            }
            else
            {
                return;
            }

            // Strictly non-blocking write (DropOldest when full) — NEVER block inside ETW callback.
            channel.Writer.TryWrite(new RawReconTelemetry(pid, category, target, DateTimeOffset.UtcNow));
        }
        catch
        {
            // Never throw across native P/Invoke callback boundary.
        }
    }

    private async Task ConsumeLoopAsync(ChannelReader<RawReconTelemetry> reader, CancellationToken ct)
    {
        try
        {
            await foreach (var item in reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                var (processName, processPath) = ResolveProcessIdentityCached(item.Pid);
                var alert = _detector.RecordEvent(new ReconEvent(
                    Pid: item.Pid,
                    ProcessName: processName,
                    ProcessPath: processPath,
                    Category: item.Category,
                    Target: item.Target,
                    TimestampUtc: item.TimestampUtc));

                if (alert is not null)
                {
                    try
                    {
                        AlertRaised?.Invoke(alert);
                    }
                    catch
                    {
                        // Listener failures must not terminate the ETW consumer loop.
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch
        {
            // Never crash background consumer task.
        }
    }

    private (string ProcessName, string ProcessPath) ResolveProcessIdentityCached(int pid)
    {
        var nowTick = Environment.TickCount64;
        if (_pidCache.TryGetValue(pid, out var cached))
        {
            var ttl = cached.IsNegative ? PidNegativeCacheTtlMs : PidCacheTtlMs;
            if (unchecked(nowTick - cached.CachedAtTick) < ttl)
            {
                return (cached.ProcessName, cached.ProcessPath);
            }
        }

        if (_pidCache.Count >= MaxPidCacheEntries)
        {
            _pidCache.Clear();
        }

        var name = string.Empty;
        var path = string.Empty;

        if (OperatingSystem.IsWindows() && TryQueryFullProcessImageName(pid, out var fullPath))
        {
            path = fullPath;
            name = Path.GetFileName(fullPath);
        }
        else
        {
            try
            {
                using var proc = Process.GetProcessById(pid);
                name = proc.ProcessName;
                try
                {
                    path = proc.MainModule?.FileName ?? string.Empty;
                }
                catch
                {
                    path = string.Empty;
                }
            }
            catch
            {
                // Process may have exited or be inaccessible.
            }
        }

        var isNegative = string.IsNullOrEmpty(path);
        _pidCache[pid] = new CachedProcessIdentity(name, path, nowTick, isNegative);
        return (name, path);
    }

    private static bool TryQueryFullProcessImageName(int pid, out string fullPath)
    {
        fullPath = string.Empty;
        if (pid <= 0)
        {
            return false;
        }

        var handle = OpenProcess(ProcessQueryLimitedInformation, inheritHandle: false, unchecked((uint)pid));
        if (handle == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            var buffer = ArrayPool<char>.Shared.Rent(1024);
            try
            {
                var length = (uint)buffer.Length;
                if (QueryFullProcessImageNameW(handle, 0, buffer, ref length) && length > 0 && length <= buffer.Length)
                {
                    fullPath = new string(buffer, 0, (int)length);
                    return true;
                }
            }
            finally
            {
                ArrayPool<char>.Shared.Return(buffer);
            }
        }
        catch
        {
        }
        finally
        {
            _ = CloseHandle(handle);
        }

        return false;
    }

    /// <summary>
    /// Parses the structured <c>UserData</c> layout of <c>Microsoft-Windows-WMI-Activity</c> Event ID 11
    /// (<c>Operation_New</c>):
    /// <c>CorrelationId</c> (UTF-16Z), <c>GroupOperationId</c> (u32), <c>OperationId</c> (u32),
    /// <c>Operation</c> (UTF-16Z), <c>ClientMachine</c> (UTF-16Z), <c>ClientMachineFQDN</c> (UTF-16Z),
    /// <c>User</c> (UTF-16Z), <c>ClientProcessId</c> (u32).
    /// </summary>
    internal static bool TryParseWmiActivityEvent11(
        ReadOnlySpan<byte> userData,
        out uint clientProcessId,
        out string? operation)
    {
        clientProcessId = 0;
        operation = null;

        var offset = 0;
        // 1. CorrelationId (UTF-16Z)
        if (!TrySkipUtf16Z(userData, ref offset))
        {
            return false;
        }

        // 2. GroupOperationId (u32) + 3. OperationId (u32)
        if (offset + 8 > userData.Length)
        {
            return false;
        }

        offset += 8;

        // 4. Operation (UTF-16Z)
        if (!TryReadUtf16Z(userData, ref offset, out var opStr))
        {
            return false;
        }

        // 5. ClientMachine (UTF-16Z)
        if (!TrySkipUtf16Z(userData, ref offset))
        {
            return false;
        }

        // 6. ClientMachineFQDN (UTF-16Z)
        if (!TrySkipUtf16Z(userData, ref offset))
        {
            return false;
        }

        // 7. User (UTF-16Z)
        if (!TrySkipUtf16Z(userData, ref offset))
        {
            return false;
        }

        // 8. ClientProcessId (u32)
        if (offset + 4 > userData.Length)
        {
            return false;
        }

        clientProcessId = BinaryPrimitives.ReadUInt32LittleEndian(userData.Slice(offset, 4));
        operation = opStr;
        return true;
    }

    /// <summary>
    /// Resolves a Kernel-Registry <c>OpenKey</c>/<c>CreateKey</c> base path from its <c>BaseObject</c>
    /// parent handle when <paramref name="baseName"/> is empty (e.g. relative <c>RegOpenKeyEx(hParent, "SubKey")</c>).
    /// </summary>
    internal static string ResolveRegistryBaseName(
        RegistryKeyObjectCache keyCache,
        ulong baseObject,
        string baseName)
    {
        if (string.IsNullOrEmpty(baseName) &&
            baseObject != 0 &&
            keyCache.TryGet(baseObject, out var parentPath))
        {
            return parentPath;
        }

        return baseName;
    }

    /// <summary>
    /// Correlates <c>Microsoft-Windows-Kernel-Registry</c> <c>OpenKey</c>/<c>CreateKey</c>,
    /// <c>CloseKey</c>, and <c>QueryValueKey</c> events via a bounded <c>KeyObject -&gt; KeyPath</c> LRU cache.
    /// </summary>
    internal static string? ProcessKernelRegistryEvent(
        RegistryKeyObjectCache keyCache,
        ushort eventId,
        ReadOnlySpan<byte> userData,
        int pointerSize = 8)
    {
        if (pointerSize != 4 && pointerSize != 8)
        {
            pointerSize = IntPtr.Size;
        }

        if (eventId is KernelRegistryCloseKeyEventId or KernelRegistryCloseKeyLegacyEventId)
        {
            if (TryReadPointerValue(userData, 0, pointerSize, out var closeKeyObj) && closeKeyObj != 0)
            {
                keyCache.Remove(closeKeyObj);
            }

            return null;
        }

        if (eventId is KernelRegistryCreateKeyEventId or KernelRegistryOpenKeyEventId)
        {
            // Layout: BaseObject (ptr), KeyObject (ptr), Status (u32), Disposition (u32), BaseName (UTF-16Z), RelativeName (UTF-16Z)
            var minHeaderBytes = (pointerSize * 2) + 8;
            if (userData.Length >= minHeaderBytes + 2 &&
                TryReadPointerValue(userData, 0, pointerSize, out var baseObject) &&
                TryReadPointerValue(userData, pointerSize, pointerSize, out var keyObject))
            {
                var offset = minHeaderBytes;
                if (TryReadUtf16Z(userData, ref offset, out var baseName))
                {
                    var relativeName = string.Empty;
                    if (offset < userData.Length)
                    {
                        _ = TryReadUtf16Z(userData, ref offset, out relativeName);
                    }

                    baseName = ResolveRegistryBaseName(keyCache, baseObject, baseName);
                    var keyPath = CombineRegistryKeyPath(baseName, relativeName);
                    if (keyObject != 0 && !string.IsNullOrEmpty(keyPath))
                    {
                        keyCache.Set(keyObject, keyPath);
                    }

                    if (!string.IsNullOrEmpty(keyPath) &&
                        LocalReconBurstDetector.IsSensitiveRegistryPath(keyPath))
                    {
                        return keyPath;
                    }

                    return null;
                }
            }

            return ExtractSensitiveTargetFromSpan(ReconCategory.RegistryFingerprint, userData);
        }

        if (eventId == KernelRegistryQueryValueKeyEventId)
        {
            // Layout: KeyObject (ptr), Status (u32), Type (u32), DataSize (u32), ValueName (UTF-16Z), ...
            var minHeaderBytes = pointerSize + 12;
            if (userData.Length >= minHeaderBytes + 2 &&
                TryReadPointerValue(userData, 0, pointerSize, out var keyObject))
            {
                var offset = minHeaderBytes;
                if (TryReadUtf16Z(userData, ref offset, out var valueName))
                {
                    if (keyObject != 0 && keyCache.TryGet(keyObject, out var keyPath))
                    {
                        var combined = string.IsNullOrEmpty(valueName)
                            ? keyPath
                            : $"{keyPath.TrimEnd('\\')}\\{valueName}";
                        if (LocalReconBurstDetector.IsSensitiveRegistryPath(combined))
                        {
                            return combined;
                        }
                    }

                    if (!string.IsNullOrEmpty(valueName) &&
                        LocalReconBurstDetector.IsSensitiveRegistryPath(valueName))
                    {
                        return valueName;
                    }

                    return null;
                }
            }

            return ExtractSensitiveTargetFromSpan(ReconCategory.RegistryFingerprint, userData);
        }

        return ExtractSensitiveTargetFromSpan(ReconCategory.RegistryFingerprint, userData);
    }

    /// <summary>
    /// Scans an ETW <c>UserData</c> payload for a sensitive UTF-16LE target string matching
    /// <paramref name="category"/> without invoking TDH or blocking.
    /// </summary>
    internal static string? ExtractSensitiveTargetFromUserData(
        ReconCategory category,
        IntPtr userDataPtr,
        int byteLength)
    {
        if (userDataPtr == IntPtr.Zero || byteLength < 8)
        {
            return null;
        }

        var rented = ArrayPool<byte>.Shared.Rent(byteLength);
        try
        {
            Marshal.Copy(userDataPtr, rented, 0, byteLength);
            return ExtractSensitiveTargetFromSpan(category, new ReadOnlySpan<byte>(rented, 0, byteLength));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    public static string? ExtractSensitiveTargetFromSpan(ReconCategory category, ReadOnlySpan<byte> data)
    {
        if (data.Length < 8)
        {
            return null;
        }

        // DNS-Client events 3006/3008 place QueryName as a null-terminated UTF-16LE string at offset 0.
        // Always return directly here so rejected localhost/.local/IP queries NEVER fall through
        // to extract ServerList (8.8.8.8) or QueryResults (192.168.1.5).
        if (category == ReconCategory.DnsRecon)
        {
            var firstStr = ReadNullTerminatedUtf16(data, 0);
            return !string.IsNullOrEmpty(firstStr) && LocalReconBurstDetector.IsSensitiveDnsQuery(firstStr)
                ? firstStr
                : null;
        }

        // Scan both even (0) and odd (1) byte alignments for printable UTF-16LE runs without
        // allocating managed strings for non-matching events.
        for (var alignment = 0; alignment <= 1; alignment++)
        {
            var aligned = data.Slice(alignment);
            var charCount = aligned.Length / 2;
            var runStart = -1;
            for (var i = 0; i <= charCount; i++)
            {
                var ch = i < charCount
                    ? (char)(aligned[i * 2] | (aligned[(i * 2) + 1] << 8))
                    : '\0';

                var isPrintable = ch >= 0x20 && ch <= 0x7E;
                if (isPrintable)
                {
                    if (runStart < 0)
                    {
                        runStart = i;
                    }
                }
                else if (runStart >= 0)
                {
                    var runLen = i - runStart;
                    if (runLen >= 4)
                    {
                        var runBytes = aligned.Slice(runStart * 2, runLen * 2);
                        if (LocalReconBurstDetector.ContainsSensitiveMarkerUtf16Le(category, runBytes))
                        {
                            var candidate = Encoding.Unicode.GetString(runBytes);
                            if (LocalReconBurstDetector.IsSensitiveTarget(category, candidate))
                            {
                                return candidate;
                            }
                        }
                    }

                    runStart = -1;
                }
            }
        }

        return null;
    }

    private static string? ReadNullTerminatedUtf16(ReadOnlySpan<byte> data, int byteOffset)
    {
        var maxChars = (data.Length - byteOffset) / 2;
        var len = 0;
        var hasDot = false;
        while (len < maxChars)
        {
            var idx = byteOffset + (len * 2);
            var b0 = data[idx];
            var b1 = data[idx + 1];
            if (b0 == 0 && b1 == 0)
            {
                break;
            }

            if (b0 == (byte)'.' && b1 == 0)
            {
                hasDot = true;
            }

            len++;
        }

        if (len < 4 || !hasDot)
        {
            return null;
        }

        return Encoding.Unicode.GetString(data.Slice(byteOffset, len * 2));
    }

    private static bool TrySkipUtf16Z(ReadOnlySpan<byte> data, ref int offset)
    {
        var pos = offset;
        while (pos + 1 < data.Length)
        {
            if (data[pos] == 0 && data[pos + 1] == 0)
            {
                offset = pos + 2;
                return true;
            }

            pos += 2;
        }

        return false;
    }

    private static bool TryReadUtf16Z(ReadOnlySpan<byte> data, ref int offset, out string value)
    {
        var start = offset;
        var pos = start;
        while (pos + 1 < data.Length)
        {
            if (data[pos] == 0 && data[pos + 1] == 0)
            {
                value = pos > start
                    ? Encoding.Unicode.GetString(data.Slice(start, pos - start))
                    : string.Empty;
                offset = pos + 2;
                return true;
            }

            pos += 2;
        }

        value = string.Empty;
        return false;
    }

    private static bool TryReadPointerValue(ReadOnlySpan<byte> data, int offset, int pointerSize, out ulong value)
    {
        value = 0;
        if (offset < 0 || offset + pointerSize > data.Length)
        {
            return false;
        }

        value = pointerSize == 4
            ? BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4))
            : BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(offset, 8));
        return true;
    }

    private static string CombineRegistryKeyPath(string baseName, string relativeName)
    {
        var b = baseName.Trim();
        var r = relativeName.Trim();
        if (b.Length == 0)
        {
            return r;
        }

        if (r.Length == 0)
        {
            return b;
        }

        return $"{b.TrimEnd('\\')}\\{r.TrimStart('\\')}";
    }

    private static int ResolveEventPointerSize(ushort headerFlags)
    {
        if ((headerFlags & EventHeaderFlag64BitHeader) != 0)
        {
            return 8;
        }

        if ((headerFlags & EventHeaderFlag32BitHeader) != 0)
        {
            return 4;
        }

        return IntPtr.Size;
    }

    private static bool IsInvalidTraceHandle(ulong handle) =>
        handle == 0 || handle == InvalidProcessTraceHandle || handle == InvalidProcessTraceHandle32;

    private void MarkUnavailable(string statusText, uint? logCode, Exception? exception = null)
    {
        _isAvailable = false;
        _isRunning = false;
        _statusText = statusText;

        if (!_loggedUnavailableOnce && _logMessage is not null)
        {
            _loggedUnavailableOnce = true;
            if (exception is not null)
            {
                _logMessage($"Windows ETW Local Recon Sentinel unavailable: {statusText} ({exception.Message}).");
            }
            else
            {
                _logMessage($"Windows ETW Local Recon Sentinel unavailable: {statusText} (Win32 code {logCode ?? 0}).");
            }
        }
    }

    private static uint EnableProvider(ulong sessionHandle, Guid providerId, byte level, ulong matchAnyKeyword)
    {
        var guid = providerId;
        return EnableTraceEx2(
            sessionHandle,
            ref guid,
            EventControlCodeEnableProvider,
            level,
            matchAnyKeyword,
            matchAllKeyword: 0,
            timeout: 0,
            enableParameters: IntPtr.Zero);
    }

    private void StopSessionLocked()
    {
        var handle = _sessionHandle;
        _sessionHandle = 0;

        var propsBuffer = AllocateTracePropertiesBuffer(out _);
        try
        {
            _ = ControlTraceW(handle, handle == 0 ? SessionName : null, propsBuffer, EventTraceControlStop);
        }
        catch
        {
        }
        finally
        {
            if (propsBuffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(propsBuffer);
            }
        }
    }

    private void CloseTraceLocked()
    {
        var handle = _traceHandle;
        _traceHandle = InvalidProcessTraceHandle;
        if (!IsInvalidTraceHandle(handle))
        {
            try
            {
                _ = CloseTrace(handle);
            }
            catch
            {
            }
        }
    }

    private static void StopSessionByNameBestEffort()
    {
        var propsBuffer = AllocateTracePropertiesBuffer(out _);
        try
        {
            _ = ControlTraceW(0, SessionName, propsBuffer, EventTraceControlStop);
        }
        catch
        {
        }
        finally
        {
            if (propsBuffer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(propsBuffer);
            }
        }
    }

    private static IntPtr AllocateTracePropertiesBuffer(out uint totalSize)
    {
        var structSize = Marshal.SizeOf<EventTraceProperties>();
        var nameBytes = (SessionName.Length + 1) * 2;
        totalSize = (uint)(structSize + nameBytes + 512);
        var buffer = Marshal.AllocHGlobal((int)totalSize);

        // Zero-initialize unmanaged buffer.
        for (var i = 0; i < totalSize; i++)
        {
            Marshal.WriteByte(buffer, i, 0);
        }

        var props = new EventTraceProperties
        {
            Wnode = new WnodeHeader
            {
                BufferSize = totalSize,
                ClientContext = 1, // QPC clock resolution
                Flags = WnodeFlagTracedGuid,
            },
            BufferSize = 64,
            MinimumBuffers = 4,
            MaximumBuffers = 32,
            LogFileMode = EventTraceRealTimeMode,
            FlushTimer = 1,
            LoggerNameOffset = (uint)structSize,
            LogFileNameOffset = 0,
        };

        Marshal.StructureToPtr(props, buffer, fDeleteOld: false);

        var nameEncoded = Encoding.Unicode.GetBytes(SessionName + '\0');
        Marshal.Copy(nameEncoded, 0, IntPtr.Add(buffer, structSize), nameEncoded.Length);
        return buffer;
    }

    /// <summary>
    /// Thread-safe bounded LRU cache mapping kernel registry <c>KeyObject</c> pointers to full key paths.
    /// </summary>
    internal sealed class RegistryKeyObjectCache
    {
        private readonly object _sync = new();
        private readonly int _capacity;
        private readonly Dictionary<ulong, LinkedListNode<(ulong KeyObject, string KeyPath)>> _map;
        private readonly LinkedList<(ulong KeyObject, string KeyPath)> _lru = new();

        public RegistryKeyObjectCache(int capacity = MaxRegistryKeyObjectCacheEntries)
        {
            _capacity = Math.Max(1, capacity);
            _map = new Dictionary<ulong, LinkedListNode<(ulong KeyObject, string KeyPath)>>(Math.Min(_capacity, 256));
        }

        public int Count
        {
            get
            {
                lock (_sync)
                {
                    return _map.Count;
                }
            }
        }

        public void Set(ulong keyObject, string keyPath)
        {
            lock (_sync)
            {
                if (_map.TryGetValue(keyObject, out var existing))
                {
                    existing.Value = (keyObject, keyPath);
                    _lru.Remove(existing);
                    _lru.AddFirst(existing);
                    return;
                }

                var node = new LinkedListNode<(ulong KeyObject, string KeyPath)>((keyObject, keyPath));
                _lru.AddFirst(node);
                _map[keyObject] = node;

                while (_map.Count > _capacity && _lru.Last is { } oldest)
                {
                    _lru.RemoveLast();
                    _map.Remove(oldest.Value.KeyObject);
                }
            }
        }

        public bool TryGet(ulong keyObject, out string keyPath)
        {
            lock (_sync)
            {
                if (_map.TryGetValue(keyObject, out var node))
                {
                    _lru.Remove(node);
                    _lru.AddFirst(node);
                    keyPath = node.Value.KeyPath;
                    return true;
                }

                keyPath = string.Empty;
                return false;
            }
        }

        public void Remove(ulong keyObject)
        {
            lock (_sync)
            {
                if (_map.TryGetValue(keyObject, out var node))
                {
                    _lru.Remove(node);
                    _map.Remove(keyObject);
                }
            }
        }

        public void Clear()
        {
            lock (_sync)
            {
                _map.Clear();
                _lru.Clear();
            }
        }
    }

    private readonly record struct RawReconTelemetry(
        int Pid,
        ReconCategory Category,
        string Target,
        DateTimeOffset TimestampUtc);

    private readonly record struct CachedProcessIdentity(
        string ProcessName,
        string ProcessPath,
        long CachedAtTick,
        bool IsNegative);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void EventRecordCallbackDelegate(IntPtr eventRecord);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint EventTraceBufferCallbackDelegate(IntPtr logFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        uint processId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess,
        uint dwFlags,
        [Out] char[] lpExeName,
        ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint StartTraceW(
        out ulong sessionHandle,
        [MarshalAs(UnmanagedType.LPWStr)] string sessionName,
        IntPtr properties);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ControlTraceW(
        ulong sessionHandle,
        [MarshalAs(UnmanagedType.LPWStr)] string? sessionName,
        IntPtr properties,
        uint controlCode);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint EnableTraceEx2(
        ulong traceHandle,
        ref Guid providerId,
        uint controlCode,
        byte level,
        ulong matchAnyKeyword,
        ulong matchAllKeyword,
        uint timeout,
        IntPtr enableParameters);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern ulong OpenTraceW(ref EventTraceLogfileW logFile);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint ProcessTrace(
        [In] ulong[] handleArray,
        uint handleCount,
        IntPtr startTime,
        IntPtr endTime);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern uint CloseTrace(ulong traceHandle);

    [StructLayout(LayoutKind.Sequential)]
    private struct WnodeHeader
    {
        public uint BufferSize;
        public uint ProviderId;
        public ulong HistoricalContext;
        public long TimeStamp;
        public Guid Guid;
        public uint ClientContext;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTraceProperties
    {
        public WnodeHeader Wnode;
        public uint BufferSize;
        public uint MinimumBuffers;
        public uint MaximumBuffers;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint FlushTimer;
        public uint EnableFlags;
        public int AgeLimit;
        public uint NumberOfBuffers;
        public uint FreeBuffers;
        public uint EventsLost;
        public uint BuffersWritten;
        public uint LogBuffersLost;
        public uint RealTimeBuffersLost;
        public IntPtr LoggerThreadId;
        public uint LogFileNameOffset;
        public uint LoggerNameOffset;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventDescriptor
    {
        public ushort Id;
        public byte Version;
        public byte Channel;
        public byte Level;
        public byte Opcode;
        public ushort Task;
        public ulong Keyword;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventHeader
    {
        public ushort Size;
        public ushort HeaderType;
        public ushort Flags;
        public ushort EventProperty;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid ProviderId;
        public EventDescriptor EventDescriptor;
        public uint KernelTime;
        public uint UserTime;
        public Guid ActivityId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EtwBufferContext
    {
        public byte ProcessorNumber;
        public byte Alignment;
        public ushort LoggerId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventRecord
    {
        public EventHeader EventHeader;
        public EtwBufferContext BufferContext;
        public ushort ExtendedDataCount;
        public ushort UserDataLength;
        public IntPtr ExtendedData;
        public IntPtr UserData;
        public IntPtr UserContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemTime
    {
        public ushort Year;
        public ushort Month;
        public ushort DayOfWeek;
        public ushort Day;
        public ushort Hour;
        public ushort Minute;
        public ushort Second;
        public ushort Milliseconds;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TimeZoneInformation
    {
        public int Bias;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string StandardName;
        public SystemTime StandardDate;
        public int StandardBias;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string DaylightName;
        public SystemTime DaylightDate;
        public int DaylightBias;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TraceLogfileHeader
    {
        public uint BufferSize;
        public uint Version;
        public uint ProviderVersion;
        public uint NumberOfProcessors;
        public long EndTime;
        public uint TimerResolution;
        public uint MaximumFileSize;
        public uint LogFileMode;
        public uint BuffersWritten;
        public uint StartBuffers;
        public uint PointerSize;
        public uint EventsLost;
        public uint CpuSpeedInMHz;
        public IntPtr LoggerName;
        public IntPtr LogFileName;
        public TimeZoneInformation TimeZone;
        public long BootTime;
        public long PerfFreq;
        public long StartTime;
        public uint ReservedFlags;
        public uint BuffersLost;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTraceHeader
    {
        public ushort Size;
        public ushort FieldTypeFlags;
        public uint Version;
        public uint ThreadId;
        public uint ProcessId;
        public long TimeStamp;
        public Guid Guid;
        public uint KernelTime;
        public uint UserTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTrace
    {
        public EventTraceHeader Header;
        public uint InstanceId;
        public uint ParentInstanceId;
        public Guid ParentGuid;
        public IntPtr MofData;
        public uint MofLength;
        public uint ClientContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventTraceLogfileW
    {
        public IntPtr LogFileName;
        public IntPtr LoggerName;
        public long CurrentTime;
        public uint BuffersRead;
        public uint ProcessTraceMode;
        public EventTrace CurrentEvent;
        public TraceLogfileHeader LogfileHeader;
        public IntPtr BufferCallback;
        public uint BufferSize;
        public uint Filled;
        public uint EventsLost;
        public IntPtr EventRecordCallback;
        public uint IsKernelTrace;
        public IntPtr Context;
    }
}
