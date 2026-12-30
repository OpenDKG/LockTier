// SPDX-License-Identifier: GPL-3.0-or-later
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

    private const ushort DnsQueryStartedEventId = 3006;
    private const ushort DnsQueryCompletedEventId = 3008;

    private const int ChannelCapacity = 4096;
    private const int MaxUserDataScanBytes = 2048;
    private const int MaxPidCacheEntries = 512;
    private const long PidCacheTtlMs = 30_000;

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

    private readonly object _sync = new();
    private readonly LocalReconBurstDetector _detector;
    private readonly Action<string>? _logMessage;
    private readonly int _ownPid = Environment.ProcessId;
    private readonly Dictionary<int, CachedProcessIdentity> _pidCache = new();

    private Channel<RawReconTelemetry>? _channel;
    private CancellationTokenSource? _cts;
    private Task? _consumerTask;
    private Thread? _processTraceThread;
    private EventRecordCallbackDelegate? _pinnedCallback;
    private IntPtr _loggerNamePtr;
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

            var propsBuffer = AllocateTracePropertiesBuffer(out var propsSize);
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

                EnableProviderBestEffort(sessionHandle, KernelRegistryProviderId, TraceLevelInformation, ulong.MaxValue);
                EnableProviderBestEffort(sessionHandle, WmiActivityProviderId, TraceLevelInformation, ulong.MaxValue);
                EnableProviderBestEffort(sessionHandle, DnsClientProviderId, TraceLevelInformation, ulong.MaxValue);

                _pinnedCallback = OnNativeEventRecord;
                _loggerNamePtr = Marshal.StringToHGlobalUni(SessionName);

                var logFile = new EventTraceLogfileW
                {
                    LoggerName = _loggerNamePtr,
                    ProcessTraceMode = ProcessTraceModeRealTime | ProcessTraceModeEventRecord,
                    EventRecordCallback = Marshal.GetFunctionPointerForDelegate(_pinnedCallback),
                };

                var traceHandle = OpenTraceW(ref logFile);
                if (traceHandle == InvalidProcessTraceHandle)
                {
                    var openErr = (uint)Marshal.GetLastWin32Error();
                    StopSessionLocked();
                    FreeNativeResourcesLocked();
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

                _processTraceThread = new Thread(() => RunProcessTraceLoop(traceHandle))
                {
                    IsBackground = true,
                    Name = "LockTier-ETW-Recon",
                };
                _processTraceThread.Start();

                _isAvailable = true;
                _isRunning = true;
                _statusText = "Active (ETW real-time)";
                _logMessage?.Invoke($"Windows ETW Local Recon Sentinel started on session '{SessionName}'.");
            }
            catch (Exception ex)
            {
                StopSessionLocked();
                FreeNativeResourcesLocked();
                MarkUnavailable("Unavailable (requires elevated service)", logCode: null, ex);
            }
            finally
            {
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
            if (!_isRunning && _sessionHandle == 0 && _traceHandle == InvalidProcessTraceHandle)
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

            // Stop session and close trace handle FIRST so ProcessTrace unblocks immediately.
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

        lock (_sync)
        {
            FreeNativeResourcesLocked();
        }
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

    private static void RunProcessTraceLoop(ulong traceHandle)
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
    }

    private void OnNativeEventRecord(IntPtr eventRecordPtr)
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
            var pid = unchecked((int)record.EventHeader.ProcessId);
            if (pid <= 4 || pid == _ownPid)
            {
                return;
            }

            if (record.UserData == IntPtr.Zero || record.UserDataLength < 8)
            {
                return;
            }

            var providerId = record.EventHeader.ProviderId;
            ReconCategory category;
            if (providerId == KernelRegistryProviderId)
            {
                category = ReconCategory.RegistryFingerprint;
            }
            else if (providerId == WmiActivityProviderId)
            {
                category = ReconCategory.WmiRecon;
            }
            else if (providerId == DnsClientProviderId)
            {
                var eventId = record.EventHeader.EventDescriptor.Id;
                if (eventId != DnsQueryStartedEventId && eventId != DnsQueryCompletedEventId)
                {
                    return;
                }

                category = ReconCategory.DnsRecon;
            }
            else
            {
                return;
            }

            var target = ExtractSensitiveTargetFromUserData(
                category,
                record.UserData,
                Math.Min((int)record.UserDataLength, MaxUserDataScanBytes));
            if (target is null)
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
        if (_pidCache.TryGetValue(pid, out var cached) &&
            unchecked(nowTick - cached.CachedAtTick) < PidCacheTtlMs)
        {
            return (cached.ProcessName, cached.ProcessPath);
        }

        if (_pidCache.Count >= MaxPidCacheEntries)
        {
            _pidCache.Clear();
        }

        var name = string.Empty;
        var path = string.Empty;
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
            // Process may have exited or be protected.
        }

        _pidCache[pid] = new CachedProcessIdentity(name, path, nowTick);
        return (name, path);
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

        var buffer = new byte[byteLength];
        Marshal.Copy(userDataPtr, buffer, 0, byteLength);
        return ExtractSensitiveTargetFromSpan(category, buffer);
    }

    public static string? ExtractSensitiveTargetFromSpan(ReconCategory category, ReadOnlySpan<byte> data)
    {
        if (data.Length < 8)
        {
            return null;
        }

        // DNS-Client events 3006/3008 place QueryName as a null-terminated UTF-16LE string at offset 0.
        if (category == ReconCategory.DnsRecon)
        {
            var firstStr = ReadNullTerminatedUtf16(data, 0);
            if (!string.IsNullOrEmpty(firstStr) && LocalReconBurstDetector.IsSensitiveDnsQuery(firstStr))
            {
                return firstStr;
            }
        }

        // Scan aligned 2-byte offsets for printable UTF-16LE runs (Kernel-Registry paths & WMI WQL queries).
        var charCount = data.Length / 2;
        var runStart = -1;
        for (var i = 0; i <= charCount; i++)
        {
            var ch = i < charCount
                ? (char)(data[i * 2] | (data[i * 2 + 1] << 8))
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
                if (runLen >= 6)
                {
                    var candidate = Encoding.Unicode.GetString(data.Slice(runStart * 2, runLen * 2));
                    if (LocalReconBurstDetector.IsSensitiveTarget(category, candidate))
                    {
                        return candidate;
                    }
                }

                runStart = -1;
            }
        }

        return null;
    }

    private static string? ReadNullTerminatedUtf16(ReadOnlySpan<byte> data, int byteOffset)
    {
        var maxChars = (data.Length - byteOffset) / 2;
        var len = 0;
        while (len < maxChars)
        {
            var idx = byteOffset + (len * 2);
            if (data[idx] == 0 && data[idx + 1] == 0)
            {
                break;
            }

            len++;
        }

        if (len < 4)
        {
            return null;
        }

        return Encoding.Unicode.GetString(data.Slice(byteOffset, len * 2));
    }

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

    private static void EnableProviderBestEffort(ulong sessionHandle, Guid providerId, byte level, ulong matchAnyKeyword)
    {
        var guid = providerId;
        _ = EnableTraceEx2(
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
        if (handle != InvalidProcessTraceHandle && handle != 0)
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

    private void FreeNativeResourcesLocked()
    {
        if (_loggerNamePtr != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(_loggerNamePtr);
            _loggerNamePtr = IntPtr.Zero;
        }

        _pinnedCallback = null;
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

    private readonly record struct RawReconTelemetry(
        int Pid,
        ReconCategory Category,
        string Target,
        DateTimeOffset TimestampUtc);

    private readonly record struct CachedProcessIdentity(
        string ProcessName,
        string ProcessPath,
        long CachedAtTick);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void EventRecordCallbackDelegate(IntPtr eventRecord);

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
