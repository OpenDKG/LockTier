// SPDX-License-Identifier: GPL-3.0-or-later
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
