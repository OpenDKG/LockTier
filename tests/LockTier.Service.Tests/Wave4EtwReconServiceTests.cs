// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Ipc;
using LockTier.Core;
using LockTier.Core.RuntimeGuards;
using LockTier.Infrastructure.Windows.Etw;
using LockTier.Service;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class Wave4EtwReconServiceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "locktier-etw-recon-" + Guid.NewGuid().ToString("N"));

    public Wave4EtwReconServiceTests()
    {
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_dir))
            {
                Directory.Delete(_dir, recursive: true);
            }
        }
        catch
        {
        }
    }

    [Fact]
    public void RuntimeGuardsController_ingests_local_recon_burst_alert_as_recon_event_and_disposes_sentinel()
    {
        var fakeSentinel = new FakeLocalReconSentinel();
        var controller = new RuntimeGuardsController(
            logger: NullLogger<RuntimeGuardsController>.Instance,
            stateDirectory: _dir,
            loadManagedPolicy: () => EnterpriseManagedPolicy.Inactive(),
            isAiOnlyOverride: () => false,
            reconSentinel: fakeSentinel);

        controller.StartWatchers();
        Assert.Equal(1, fakeSentinel.StartCalls);

        var status = controller.GetStatus();
        Assert.True(status.EtwReconSentinelAvailable);
        Assert.True(status.EtwReconSentinelRunning);
        Assert.Equal("Active (ETW real-time)", status.EtwReconSentinelStatus);

        fakeSentinel.Emit(new LocalReconBurstAlert(
            Pid: 4242,
            ProcessName: "node.exe",
            ProcessPath: @"C:\Users\dev\.cursor\node.exe",
            DistinctQueryCount: 15,
            Categories: [ReconCategory.RegistryFingerprint, ReconCategory.WmiRecon, ReconCategory.DnsRecon],
            SampleTargets: [@"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid", "SELECT * FROM Win32_BIOS"],
            IsAiHarnessOrRuntime: true,
            Severity: "high",
            Summary: "AI harness/runtime 'node.exe' (PID 4242) performed 15 sensitive local recon queries within 10s across Registry fingerprinting, WMI host recon, direct DNS recon.",
            TimestampUtc: DateTimeOffset.UtcNow));

        var eventsResponse = controller.GetEvents(new RuntimeGuardsEventsRequest(SinceSequence: null, Limit: 50, IncludeAcknowledged: false));
        var reconEvent = Assert.Single(eventsResponse.Events, e => e.Category == "recon");
        Assert.Equal("recon", reconEvent.Guard);
        Assert.Equal("recon", reconEvent.Category);
        Assert.Equal("FLAGGED", reconEvent.Decision);
        Assert.Equal("high", reconEvent.Severity);
        Assert.Contains("AI Runtime: node.exe", reconEvent.SourceLabel, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("15 sensitive local recon queries", reconEvent.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(@"C:\Users\dev\.cursor\node.exe", reconEvent.FilePath);

        controller.Dispose();
        Assert.True(fakeSentinel.StopCalls >= 1);
        Assert.Equal(1, fakeSentinel.DisposeCalls);
    }

    [Fact]
    public void RuntimeGuardsController_keeps_etw_recon_sentinel_active_in_ai_only_profile_without_host_watchers()
    {
        var fakeSentinel = new FakeLocalReconSentinel();
        using var controller = new RuntimeGuardsController(
            logger: NullLogger<RuntimeGuardsController>.Instance,
            stateDirectory: _dir,
            loadManagedPolicy: () => EnterpriseManagedPolicy.Inactive(),
            isAiOnlyOverride: () => true,
            reconSentinel: fakeSentinel);

        controller.StartWatchers();
        Assert.Equal(1, fakeSentinel.StartCalls);

        var status = controller.GetStatus();
        Assert.True(status.IsAiOnly);
        Assert.False(status.AntiRansomwareWatching);
        Assert.False(status.DownloadsWatching);
        Assert.False(status.PersistenceActive);
        Assert.False(status.WormGuardActive);
        Assert.True(status.EtwReconSentinelAvailable);
        Assert.True(status.EtwReconSentinelRunning);

        // Periodic persistence check in ai-only mode must NOT stop the ETW recon sentinel.
        _ = controller.RunPersistenceCheck();
        Assert.True(fakeSentinel.IsRunning);

        fakeSentinel.Emit(new LocalReconBurstAlert(
            Pid: 5150,
            ProcessName: "claude.exe",
            ProcessPath: @"C:\Users\dev\AppData\Local\Claude\claude.exe",
            DistinctQueryCount: 14,
            Categories: [ReconCategory.RegistryFingerprint, ReconCategory.WmiRecon],
            SampleTargets: [@"HKLM\SOFTWARE\Microsoft\SQMClient\MachineId"],
            IsAiHarnessOrRuntime: true,
            Severity: "high",
            Summary: "AI harness/runtime 'claude.exe' (PID 5150) performed 14 sensitive local recon queries within 10s.",
            TimestampUtc: DateTimeOffset.UtcNow));

        var eventsResponse = controller.GetEvents();
        Assert.Single(eventsResponse.Events, e => e.Category == "recon");
    }

    [Fact]
    public void RuntimeGuardsStatusDto_round_trips_etw_fields_and_preserves_backward_compatible_json()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        var dto = new RuntimeGuardsStatusDto(
            Active: true,
            IsAiOnly: false,
            Mode: "audit",
            AntiRansomwareWatching: true,
            DownloadsWatching: true,
            PersistenceActive: true,
            WormGuardActive: true,
            WatchedPaths: [@"C:\Users\dev\Documents"],
            DownloadsPath: @"C:\Users\dev\Downloads",
            UnacknowledgedCount: 2,
            LatestSequence: 42,
            LastPersistenceCheckUtc: DateTimeOffset.UtcNow,
            LastError: null,
            InstanceId: Guid.NewGuid(),
            EtwReconSentinelAvailable: true,
            EtwReconSentinelRunning: true,
            EtwReconSentinelStatus: "Active (ETW real-time)");

        var json = JsonSerializer.Serialize(dto, options);
        var deserialized = JsonSerializer.Deserialize<RuntimeGuardsStatusDto>(json, options);

        Assert.NotNull(deserialized);
        Assert.True(deserialized!.EtwReconSentinelAvailable);
        Assert.True(deserialized.EtwReconSentinelRunning);
        Assert.Equal("Active (ETW real-time)", deserialized.EtwReconSentinelStatus);

        // Older IPC payload without ETW fields must deserialize cleanly to defaults.
        const string legacyJson = """
            {
              "active": true,
              "isAiOnly": false,
              "mode": "audit",
              "antiRansomwareWatching": true,
              "downloadsWatching": false,
              "persistenceActive": true,
              "wormGuardActive": true,
              "watchedPaths": [],
              "downloadsPath": null,
              "unacknowledgedCount": 0,
              "latestSequence": 1,
              "lastPersistenceCheckUtc": null,
              "lastError": null
            }
            """;
        var legacy = JsonSerializer.Deserialize<RuntimeGuardsStatusDto>(legacyJson, options);
        Assert.NotNull(legacy);
        Assert.False(legacy!.EtwReconSentinelAvailable);
        Assert.False(legacy.EtwReconSentinelRunning);
        Assert.Equal("Unavailable", legacy.EtwReconSentinelStatus);
    }

    [Fact]
    public void WindowsEtwReconSentinel_extracts_sensitive_utf16_targets_and_handles_graceful_lifecycle()
    {
        var regPayload = Encoding.Unicode.GetBytes("\0\0\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid\0");
        var regTarget = WindowsEtwReconSentinel.ExtractSensitiveTargetFromSpan(ReconCategory.RegistryFingerprint, regPayload);
        Assert.NotNull(regTarget);
        Assert.Contains("MachineGuid", regTarget!, StringComparison.OrdinalIgnoreCase);

        var wmiPayload = Encoding.Unicode.GetBytes("root\\cimv2\0SELECT SerialNumber FROM Win32_BIOS\0");
        var wmiTarget = WindowsEtwReconSentinel.ExtractSensitiveTargetFromSpan(ReconCategory.WmiRecon, wmiPayload);
        Assert.NotNull(wmiTarget);
        Assert.Contains("Win32_BIOS", wmiTarget!, StringComparison.OrdinalIgnoreCase);

        var dnsPayload = Encoding.Unicode.GetBytes("beacon.umber-finch.example\0\0\0");
        var dnsTarget = WindowsEtwReconSentinel.ExtractSensitiveTargetFromSpan(ReconCategory.DnsRecon, dnsPayload);
        Assert.Equal("beacon.umber-finch.example", dnsTarget);

        // Start + Dispose must never crash regardless of elevation state.
        using var sentinel = new WindowsEtwReconSentinel();
        sentinel.Start();
        Assert.False(string.IsNullOrWhiteSpace(sentinel.StatusText));
        sentinel.Stop();
    }

    [Fact]
    public void WmiActivity_event_11_parser_extracts_client_process_id_and_operation()
    {
        using var ms = new MemoryStream();
        void WriteUtf16Z(string s)
        {
            ms.Write(Encoding.Unicode.GetBytes(s));
            ms.Write(stackalloc byte[2]);
        }

        void WriteUInt32(uint v)
        {
            Span<byte> b = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(b, v);
            ms.Write(b);
        }

        WriteUtf16Z("{11111111-2222-3333-4444-555555555555}"); // CorrelationId
        WriteUInt32(100);                                      // GroupOperationId
        WriteUInt32(200);                                      // OperationId
        WriteUtf16Z("Start IWbemServices::ExecQuery - root\\cimv2 : SELECT SerialNumber FROM Win32_BIOS");
        WriteUtf16Z("WORKSTATION01");                          // ClientMachine
        WriteUtf16Z("workstation01.corp.local");               // ClientMachineFQDN
        WriteUtf16Z("CORP\\dev");                              // User
        WriteUInt32(8844);                                     // ClientProcessId (actual client, NOT svchost.exe)

        var ok = WindowsEtwReconSentinel.TryParseWmiActivityEvent11(
            ms.ToArray(),
            out var clientPid,
            out var operation);

        Assert.True(ok);
        Assert.Equal(8844u, clientPid);
        Assert.NotNull(operation);
        Assert.Contains("Win32_BIOS", operation!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void KernelRegistry_key_object_cache_correlates_open_query_and_evicts_on_close()
    {
        var cache = new WindowsEtwReconSentinel.RegistryKeyObjectCache(capacity: 64);
        const ulong keyObj = 0xFFFF_A100_1234_5678UL;

        // Build OpenKey (Event ID 2): BaseObject (8), KeyObject (8), Status (4), Disposition (4), BaseName, RelativeName
        byte[] BuildOpenKey(ulong keyObject, string baseName, string relativeName)
        {
            using var ms = new MemoryStream();
            Span<byte> hdr = stackalloc byte[24];
            BinaryPrimitives.WriteUInt64LittleEndian(hdr[..8], 0);
            BinaryPrimitives.WriteUInt64LittleEndian(hdr.Slice(8, 8), keyObject);
            BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(16, 4), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(20, 4), 2);
            ms.Write(hdr);
            ms.Write(Encoding.Unicode.GetBytes(baseName));
            ms.Write(stackalloc byte[2]);
            ms.Write(Encoding.Unicode.GetBytes(relativeName));
            ms.Write(stackalloc byte[2]);
            return ms.ToArray();
        }

        // Build QueryValueKey (Event ID 7): KeyObject (8), Status (4), Type (4), DataSize (4), ValueName
        byte[] BuildQueryValueKey(ulong keyObject, string valueName)
        {
            using var ms = new MemoryStream();
            Span<byte> hdr = stackalloc byte[20];
            BinaryPrimitives.WriteUInt64LittleEndian(hdr[..8], keyObject);
            BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(8, 4), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(12, 4), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(hdr.Slice(16, 4), 72);
            ms.Write(hdr);
            ms.Write(Encoding.Unicode.GetBytes(valueName));
            ms.Write(stackalloc byte[2]);
            return ms.ToArray();
        }

        // Build CloseKey (Event ID 13 or 4): KeyObject (8)
        byte[] BuildCloseKey(ulong keyObject)
        {
            var buf = new byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(buf, keyObject);
            return buf;
        }

        var openTarget = WindowsEtwReconSentinel.ProcessKernelRegistryEvent(
            cache,
            WindowsEtwReconSentinel.KernelRegistryOpenKeyEventId,
            BuildOpenKey(keyObj, @"\REGISTRY\MACHINE\SOFTWARE\Microsoft", "Cryptography"));
        Assert.Equal(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography", openTarget);
        Assert.Equal(1, cache.Count);

        var queryTarget = WindowsEtwReconSentinel.ProcessKernelRegistryEvent(
            cache,
            WindowsEtwReconSentinel.KernelRegistryQueryValueKeyEventId,
            BuildQueryValueKey(keyObj, "MachineGuid"));
        Assert.Equal(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography\MachineGuid", queryTarget);

        var closeTarget = WindowsEtwReconSentinel.ProcessKernelRegistryEvent(
            cache,
            WindowsEtwReconSentinel.KernelRegistryCloseKeyEventId,
            BuildCloseKey(keyObj));
        Assert.Null(closeTarget);
        Assert.Equal(0, cache.Count);
    }

    [Theory]
    [InlineData(8)]
    [InlineData(4)]
    public void KernelRegistry_resolves_BaseObject_parent_handle_for_relative_OpenKey_and_CreateKey(int pointerSize)
    {
        var cache = new WindowsEtwReconSentinel.RegistryKeyObjectCache(capacity: 64);
        ulong parentKeyObj = pointerSize == 4 ? 0x9100_1000UL : 0xFFFF_A200_1111_0000UL;
        ulong childKeyObj = pointerSize == 4 ? 0x9100_2000UL : 0xFFFF_A200_2222_0000UL;

        byte[] BuildOpenOrCreateKey(ulong baseObject, ulong keyObject, string baseName, string relativeName)
        {
            using var ms = new MemoryStream();
            var hdr = new byte[(pointerSize * 2) + 8];
            if (pointerSize == 4)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(0, 4), unchecked((uint)baseObject));
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(4, 4), unchecked((uint)keyObject));
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(8, 4), 0);
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(12, 4), 2);
            }
            else
            {
                BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(0, 8), baseObject);
                BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(8, 8), keyObject);
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(16, 4), 0);
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(20, 4), 2);
            }

            ms.Write(hdr);
            ms.Write(Encoding.Unicode.GetBytes(baseName));
            ms.Write(stackalloc byte[2]);
            ms.Write(Encoding.Unicode.GetBytes(relativeName));
            ms.Write(stackalloc byte[2]);
            return ms.ToArray();
        }

        byte[] BuildQueryValueKey(ulong keyObject, string valueName)
        {
            using var ms = new MemoryStream();
            var hdr = new byte[pointerSize + 12];
            if (pointerSize == 4)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(0, 4), unchecked((uint)keyObject));
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(4, 4), 0);
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(8, 4), 1);
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(12, 4), 72);
            }
            else
            {
                BinaryPrimitives.WriteUInt64LittleEndian(hdr.AsSpan(0, 8), keyObject);
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(8, 4), 0);
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(12, 4), 1);
                BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(16, 4), 72);
            }

            ms.Write(hdr);
            ms.Write(Encoding.Unicode.GetBytes(valueName));
            ms.Write(stackalloc byte[2]);
            return ms.ToArray();
        }

        // 1. Open non-sensitive parent key: cached under parentKeyObj, returns null.
        var parentTarget = WindowsEtwReconSentinel.ProcessKernelRegistryEvent(
            cache,
            WindowsEtwReconSentinel.KernelRegistryOpenKeyEventId,
            BuildOpenOrCreateKey(0, parentKeyObj, @"\REGISTRY\MACHINE\SOFTWARE\Microsoft", string.Empty),
            pointerSize);
        Assert.Null(parentTarget);
        Assert.Equal(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft", WindowsEtwReconSentinel.ResolveRegistryBaseName(cache, parentKeyObj, string.Empty));

        // 2. Relative OpenKey(hParent, "Cryptography") with empty BaseName resolves parent handle via BaseObject.
        var childTarget = WindowsEtwReconSentinel.ProcessKernelRegistryEvent(
            cache,
            WindowsEtwReconSentinel.KernelRegistryOpenKeyEventId,
            BuildOpenOrCreateKey(parentKeyObj, childKeyObj, string.Empty, "Cryptography"),
            pointerSize);
        Assert.Equal(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography", childTarget);

        // 3. Subsequent QueryValueKey on childKeyObj correlates to full path + MachineGuid.
        var queryTarget = WindowsEtwReconSentinel.ProcessKernelRegistryEvent(
            cache,
            WindowsEtwReconSentinel.KernelRegistryQueryValueKeyEventId,
            BuildQueryValueKey(childKeyObj, "MachineGuid"),
            pointerSize);
        Assert.Equal(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography\MachineGuid", queryTarget);

        // 4. Clear empties cache cleanly.
        cache.Clear();
        Assert.Equal(0, cache.Count);
        Assert.Equal(string.Empty, WindowsEtwReconSentinel.ResolveRegistryBaseName(cache, parentKeyObj, string.Empty));
    }

    [Fact]
    public void DnsClient_rejected_local_query_does_not_fall_through_to_trailing_fields()
    {
        // QueryName = "localhost" followed by ServerList ("8.8.8.8") and a trailing domain string.
        var payload = Encoding.Unicode.GetBytes("localhost\08.8.8.8\0trailing.example.com\0");
        var result = WindowsEtwReconSentinel.ExtractSensitiveTargetFromSpan(ReconCategory.DnsRecon, payload);
        Assert.Null(result);
    }

    [Fact]
    public async Task RuntimeGuardsController_Dispose_does_not_deadlock_when_sentinel_fires_during_shutdown()
    {
        using var emitterEntered = new ManualResetEventSlim(false);
        using var allowStopFinish = new ManualResetEventSlim(false);
        var sentinel = new ShutdownReentrancySentinel(emitterEntered, allowStopFinish);

        var controller = new RuntimeGuardsController(
            logger: NullLogger<RuntimeGuardsController>.Instance,
            stateDirectory: _dir,
            loadManagedPolicy: () => EnterpriseManagedPolicy.Inactive(),
            isAiOnlyOverride: () => false,
            reconSentinel: sentinel);

        controller.StartWatchers();

        var disposeTask = Task.Run(() => controller.Dispose());
        var completed = await Task.WhenAny(disposeTask, Task.Delay(TimeSpan.FromSeconds(5)));
        Assert.Same(disposeTask, completed);
        await disposeTask;
    }

    private sealed class ShutdownReentrancySentinel(
        ManualResetEventSlim emitterEntered,
        ManualResetEventSlim allowStopFinish) : ILocalReconSentinel
    {
        public bool IsAvailable => true;
        public bool IsRunning { get; private set; }
        public string StatusText => IsRunning ? "Active (ETW real-time)" : "Stopped";

        public event Action<LocalReconBurstAlert>? AlertRaised;

        public void Start() => IsRunning = true;

        public void Stop()
        {
            IsRunning = false;
            // Simulate a background ETW consumer thread firing AlertRaised concurrently with Stop()
            // while Stop() waits for that thread to finish (AB-BA deadlock if controller holds _sync!).
            var bg = new Thread(() =>
            {
                emitterEntered.Set();
                AlertRaised?.Invoke(new LocalReconBurstAlert(
                    Pid: 7777,
                    ProcessName: "probe.exe",
                    ProcessPath: @"C:\Tools\probe.exe",
                    DistinctQueryCount: 15,
                    Categories: [ReconCategory.RegistryFingerprint, ReconCategory.WmiRecon],
                    SampleTargets: ["MachineGuid"],
                    IsAiHarnessOrRuntime: false,
                    Severity: "medium",
                    Summary: "Shutdown race probe.",
                    TimestampUtc: DateTimeOffset.UtcNow));
                allowStopFinish.Set();
            })
            {
                IsBackground = true,
            };
            bg.Start();
            emitterEntered.Wait(TimeSpan.FromSeconds(2));
            bg.Join(TimeSpan.FromSeconds(2));
        }

        public void Dispose() => Stop();
    }

    private sealed class FakeLocalReconSentinel : ILocalReconSentinel
    {
        public bool IsAvailable { get; private set; } = true;
        public bool IsRunning { get; private set; }
        public string StatusText => IsRunning ? "Active (ETW real-time)" : "Stopped";
        public int StartCalls { get; private set; }
        public int StopCalls { get; private set; }
        public int DisposeCalls { get; private set; }

        public event Action<LocalReconBurstAlert>? AlertRaised;

        public void Start()
        {
            StartCalls++;
            IsRunning = true;
        }

        public void Stop()
        {
            StopCalls++;
            IsRunning = false;
        }

        public void Emit(LocalReconBurstAlert alert) => AlertRaised?.Invoke(alert);

        public void Dispose()
        {
            DisposeCalls++;
            IsRunning = false;
        }
    }
}
