// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Core.RuntimeGuards;
using Xunit;

namespace LockTier.Core.Tests;

public sealed class Wave4EtwReconTests
{
    private static readonly DateTimeOffset BaseTime = new(2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Benign_startup_baseline_1_to_5_queries_produces_zero_alerts()
    {
        var now = BaseTime;
        var detector = new LocalReconBurstDetector(() => now);

        var events = new[]
        {
            new ReconEvent(4100, "node.exe", @"C:\Program Files\nodejs\node.exe", ReconCategory.RegistryFingerprint, @"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid", now),
            new ReconEvent(4100, "node.exe", @"C:\Program Files\nodejs\node.exe", ReconCategory.RegistryFingerprint, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer", now.AddSeconds(1)),
            new ReconEvent(4100, "node.exe", @"C:\Program Files\nodejs\node.exe", ReconCategory.WmiRecon, "SELECT * FROM Win32_OperatingSystem", now.AddSeconds(2)),
            new ReconEvent(4100, "node.exe", @"C:\Program Files\nodejs\node.exe", ReconCategory.WmiRecon, "SELECT * FROM Win32_BIOS", now.AddSeconds(3)),
            new ReconEvent(4100, "node.exe", @"C:\Program Files\nodejs\node.exe", ReconCategory.DnsRecon, "api.github.com", now.AddSeconds(4)),
        };

        var alerts = events.Select(detector.RecordEvent).Where(a => a is not null).ToList();
        Assert.Empty(alerts);
    }

    [Theory]
    [InlineData(0, "System", "")]
    [InlineData(4, "System", "")]
    [InlineData(1024, "svchost.exe", @"C:\Windows\System32\svchost.exe")]
    [InlineData(1025, "MsMpEng.exe", @"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe")]
    [InlineData(1026, "WmiPrvSE.exe", @"C:\Windows\System32\wbem\WmiPrvSE.exe")]
    [InlineData(1027, "customtool.exe", @"C:\Windows\System32\customtool.exe")]
    [InlineData(1028, "LockTier.Service.exe", @"C:\Program Files\LockTier\LockTier.Service.exe")]
    [InlineData(1029, "locktierd", "/usr/local/bin/locktierd")]
    [InlineData(1030, "locktier-neurald", "/usr/local/bin/locktier-neurald")]
    [InlineData(1031, "Explorer.exe", @"C:\Windows\explorer.exe")]
    [InlineData(1032, "TrustedInstaller.exe", @"C:\Windows\servicing\TrustedInstaller.exe")]
    public void Excluded_os_and_locktier_binaries_produce_zero_alerts_even_at_30_plus_queries(
        int pid,
        string processName,
        string processPath)
    {
        var now = BaseTime;
        var detector = new LocalReconBurstDetector(() => now);
        var alerts = new List<LocalReconBurstAlert>();

        for (var i = 0; i < 35; i++)
        {
            var cat = (i % 3) switch
            {
                0 => ReconCategory.RegistryFingerprint,
                1 => ReconCategory.WmiRecon,
                _ => ReconCategory.DnsRecon,
            };
            var target = cat switch
            {
                ReconCategory.RegistryFingerprint => $@"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid\{i}",
                ReconCategory.WmiRecon => $"SELECT * FROM Win32_BIOS WHERE SerialNumber = '{i}'",
                _ => $"recon-{i}.telemetry.example.net",
            };

            var alert = detector.RecordEvent(new ReconEvent(pid, processName, processPath, cat, target, now.AddMilliseconds(i * 50)));
            if (alert is not null)
            {
                alerts.Add(alert);
            }
        }

        Assert.Empty(alerts);
    }

    [Fact]
    public void Umber_finch_style_multi_category_burst_fires_once_tags_ai_harness_and_respects_10m_cooldown()
    {
        var now = BaseTime;
        var detector = new LocalReconBurstDetector(() => now);
        const int pid = 8420;
        const string procName = "node.exe";
        const string procPath = @"C:\Users\dev\AppData\Local\Programs\cursor\resources\app\node.exe";

        var targets = new (ReconCategory Category, string Target)[]
        {
            (ReconCategory.RegistryFingerprint, @"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid"),
            (ReconCategory.RegistryFingerprint, @"HKLM\SOFTWARE\Microsoft\SQMClient\MachineId"),
            (ReconCategory.RegistryFingerprint, @"HKLM\HARDWARE\DESCRIPTION\System\BIOS\SystemProductName"),
            (ReconCategory.RegistryFingerprint, @"HKLM\HARDWARE\DESCRIPTION\System\BIOS\BIOSVendor"),
            (ReconCategory.RegistryFingerprint, @"HKLM\SYSTEM\CurrentControlSet\Control\BitLocker\Status"),
            (ReconCategory.WmiRecon, "SELECT UUID FROM Win32_ComputerSystemProduct"),
            (ReconCategory.WmiRecon, "SELECT SerialNumber FROM Win32_BIOS"),
            (ReconCategory.WmiRecon, "SELECT Product FROM Win32_BaseBoard"),
            (ReconCategory.WmiRecon, "SELECT IsEnabled_InitialValue FROM Win32_TPM"),
            (ReconCategory.DnsRecon, "c2-fingerprint-1.umber-finch.example"),
            (ReconCategory.DnsRecon, "c2-fingerprint-2.umber-finch.example"),
            (ReconCategory.DnsRecon, "c2-fingerprint-3.umber-finch.example"),
            (ReconCategory.RegistryFingerprint, @"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"),
            (ReconCategory.RegistryFingerprint, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer"),
            (ReconCategory.RegistryFingerprint, @"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State"),
            (ReconCategory.WmiRecon, "SELECT displayName FROM AntiVirusProduct"),
        };

        var alerts = new List<LocalReconBurstAlert>();
        for (var i = 0; i < targets.Length; i++)
        {
            var alert = detector.RecordEvent(new ReconEvent(
                pid,
                procName,
                procPath,
                targets[i].Category,
                targets[i].Target,
                now.AddMilliseconds(i * 100)));
            if (alert is not null)
            {
                alerts.Add(alert);
            }
        }

        // Fires once when hitting 12 distinct queries across >=2 categories, then suppressed by 10m cooldown.
        var raised = Assert.Single(alerts);
        Assert.Equal(pid, raised.Pid);
        Assert.Equal(procName, raised.ProcessName);
        Assert.True(raised.IsAiHarnessOrRuntime);
        Assert.Equal("high", raised.Severity);
        Assert.True(raised.DistinctQueryCount >= LocalReconBurstDetector.MultiCategoryDistinctQueryThreshold);
        Assert.Contains(ReconCategory.RegistryFingerprint, raised.Categories);
        Assert.Contains(ReconCategory.WmiRecon, raised.Categories);
        Assert.Contains("node.exe", raised.Summary, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("AI harness/runtime", raised.Summary, StringComparison.OrdinalIgnoreCase);

        // Additional burst 5 minutes later is still deduplicated by the 10-minute cooldown.
        var duringCooldown = now.AddMinutes(5);
        for (var i = 0; i < targets.Length; i++)
        {
            var suppressed = detector.RecordEvent(new ReconEvent(
                pid,
                procName,
                procPath,
                targets[i].Category,
                targets[i].Target,
                duringCooldown.AddMilliseconds(i * 100)));
            Assert.Null(suppressed);
        }

        // After 10 minutes + 1 second, cooldown expires and a fresh burst raises a new alert.
        var afterCooldown = now.AddMinutes(10).AddSeconds(2);
        LocalReconBurstAlert? secondAlert = null;
        for (var i = 0; i < targets.Length; i++)
        {
            secondAlert ??= detector.RecordEvent(new ReconEvent(
                pid,
                procName,
                procPath,
                targets[i].Category,
                targets[i].Target,
                afterCooldown.AddMilliseconds(i * 100)));
        }

        Assert.NotNull(secondAlert);
        Assert.Contains(ReconCategory.DnsRecon, secondAlert!.Categories);
    }

    [Fact]
    public void Single_category_registry_and_wmi_25_burst_fires_once_with_medium_severity_for_non_ai_binary()
    {
        var now = BaseTime;
        var detector = new LocalReconBurstDetector(() => now);
        const int pid = 9100;
        const string procName = "inventory-probe.exe";
        const string procPath = @"C:\Tools\inventory-probe.exe";

        var alerts = new List<LocalReconBurstAlert>();
        for (var i = 1; i <= 26; i++)
        {
            var alert = detector.RecordEvent(new ReconEvent(
                pid,
                procName,
                procPath,
                ReconCategory.RegistryFingerprint,
                $@"HKLM\HARDWARE\DESCRIPTION\System\BIOS\Field{i}",
                now.AddMilliseconds(i * 100)));

            if (i < 25)
            {
                Assert.Null(alert);
            }
            else if (alert is not null)
            {
                alerts.Add(alert);
            }
        }

        var raised = Assert.Single(alerts);
        Assert.False(raised.IsAiHarnessOrRuntime);
        Assert.Equal("medium", raised.Severity);
        Assert.Equal(25, raised.DistinctQueryCount);
        Assert.Equal([ReconCategory.RegistryFingerprint], raised.Categories);
    }

    [Fact]
    public void Queries_outside_10_second_sliding_window_do_not_trigger_burst()
    {
        var now = BaseTime;
        var detector = new LocalReconBurstDetector(() => now);

        for (var i = 0; i < 20; i++)
        {
            var cat = i % 2 == 0 ? ReconCategory.RegistryFingerprint : ReconCategory.WmiRecon;
            var target = cat == ReconCategory.RegistryFingerprint
                ? $@"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid\k{i}"
                : $"SELECT * FROM Win32_Process WHERE ProcessId = {i}";

            // 2 seconds apart -> at most 6 events ever exist in any 10-second window.
            var alert = detector.RecordEvent(new ReconEvent(
                7777,
                "python.exe",
                @"C:\Python312\python.exe",
                cat,
                target,
                now.AddSeconds(i * 2)));
            Assert.Null(alert);
        }
    }

    [Fact]
    public void Bounded_512_pid_cap_evicts_least_recently_used_pid()
    {
        var now = BaseTime;
        var detector = new LocalReconBurstDetector(() => now);

        const int firstPid = 10_000;
        for (var i = 0; i < LocalReconBurstDetector.MaxTrackedPids; i++)
        {
            detector.RecordEvent(new ReconEvent(
                firstPid + i,
                "probe.exe",
                @"C:\Temp\probe.exe",
                ReconCategory.RegistryFingerprint,
                @"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid",
                now));
        }

        Assert.Equal(LocalReconBurstDetector.MaxTrackedPids, detector.TrackedPidCount);

        // Touch firstPid (10_000) so it moves to MRU; now 10_001 is the LRU entry.
        detector.RecordEvent(new ReconEvent(
            firstPid,
            "probe.exe",
            @"C:\Temp\probe.exe",
            ReconCategory.WmiRecon,
            "SELECT * FROM Win32_BIOS",
            now.AddSeconds(1)));

        // Adding a 513th distinct PID must evict 10_001 and keep 10_000 + cap at 512.
        detector.RecordEvent(new ReconEvent(
            firstPid + 999,
            "probe.exe",
            @"C:\Temp\probe.exe",
            ReconCategory.RegistryFingerprint,
            @"HKLM\SOFTWARE\Microsoft\SQMClient\MachineId",
            now.AddSeconds(2)));

        Assert.Equal(LocalReconBurstDetector.MaxTrackedPids, detector.TrackedPidCount);
        Assert.True(detector.IsTrackingPid(firstPid));
        Assert.False(detector.IsTrackingPid(firstPid + 1));
        Assert.True(detector.IsTrackingPid(firstPid + 999));
    }

    [Fact]
    public void Unavailable_sentinel_reports_graceful_status_and_is_safe_to_start_stop_dispose()
    {
        using var sentinel = new UnavailableLocalReconSentinel("Unavailable (Windows ETW only)");
        Assert.False(sentinel.IsAvailable);
        Assert.False(sentinel.IsRunning);
        Assert.Equal("Unavailable (Windows ETW only)", sentinel.StatusText);

        sentinel.Start();
        Assert.False(sentinel.IsRunning);

        sentinel.Stop();
        Assert.False(sentinel.IsRunning);
    }
}
