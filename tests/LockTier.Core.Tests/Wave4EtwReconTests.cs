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
    [InlineData(1025, "MsMpEng.exe", @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe")]
    [InlineData(1026, "WmiPrvSE.exe", @"C:\Windows\System32\wbem\WmiPrvSE.exe")]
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

    [Theory]
    [InlineData(2001, "svchost.exe", @"C:\Temp\svchost.exe")]
    [InlineData(2002, "payload.exe", @"C:\Temp\Windows\System32\payload.exe")]
    [InlineData(2003, "svchost.exe", @"C:\Temp\Windows\System32\svchost.exe")]
    [InlineData(2004, "locktier-agent.exe", @"C:\Temp\locktier-agent.exe")]
    [InlineData(2005, "powershell.exe", @"C:\Windows\System32\powershell.exe")]
    [InlineData(2006, "cmd.exe", @"C:\Windows\System32\cmd.exe")]
    [InlineData(2007, "wmic.exe", @"C:\Windows\System32\wbem\WMIC.exe")]
    [InlineData(2008, "reg.exe", @"C:\Windows\System32\reg.exe")]
    [InlineData(2009, "cscript.exe", @"C:\Windows\System32\cscript.exe")]
    [InlineData(2010, "wscript.exe", @"C:\Windows\System32\wscript.exe")]
    [InlineData(2011, "mshta.exe", @"C:\Windows\System32\mshta.exe")]
    [InlineData(2012, "rundll32.exe", @"C:\Windows\System32\rundll32.exe")]
    [InlineData(2013, "svchost.exe", "")]
    public void Spoofed_names_unanchored_system32_and_lolbins_are_never_excluded(
        int pid,
        string processName,
        string processPath)
    {
        Assert.False(LocalReconBurstDetector.IsExcludedProcess(pid, processName, processPath));
    }

    [Fact]
    public void Real_canonical_svchost_is_excluded()
    {
        Assert.True(LocalReconBurstDetector.IsExcludedProcess(1200, "svchost.exe", @"C:\Windows\System32\svchost.exe"));
    }

    [Theory]
    [InlineData(2101, "svchost.exe", @"C:\Windows\System32\..\Temp\svchost.exe")]
    [InlineData(2102, "svchost.exe", @"C:\Windows\System32\..\..\Users\evil\svchost.exe")]
    [InlineData(2103, "svchost.exe", @"C:/Windows/System32/../Temp/svchost.exe")]
    [InlineData(2104, "MsMpEng.exe", @"C:\ProgramData\Microsoft\Windows Defender\Platform\..\evil\MsMpEng.exe")]
    [InlineData(2105, "LockTier.Service.exe", @"C:\Program Files\LockTier\..\Temp\LockTier.Service.exe")]
    public void Dotdot_path_traversal_segments_are_never_excluded(
        int pid,
        string processName,
        string processPath)
    {
        Assert.False(LocalReconBurstDetector.IsExcludedProcess(pid, processName, processPath));
    }

    [Theory]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Cryptography")]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\SQMClient")]
    [InlineData(@"\REGISTRY\MACHINE\HARDWARE\DESCRIPTION\System\BIOS")]
    [InlineData(@"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows Defender")]
    [InlineData(@"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\FVE")]
    [InlineData(@"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\SecureBoot\State")]
    [InlineData("MachineGuid")]
    [InlineData("MachineId")]
    [InlineData("SystemBiosVersion")]
    [InlineData("BaseBoardProduct")]
    public void Canonical_kernel_registry_paths_and_sensitive_value_names_match(string path)
    {
        Assert.True(LocalReconBurstDetector.IsSensitiveRegistryPath(path));
    }

    [Fact]
    public void ProxyServer_is_dropped_and_dns_burst_with_fewer_than_5_reg_wmi_queries_does_not_fire()
    {
        Assert.False(LocalReconBurstDetector.IsSensitiveRegistryPath(
            @"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer"));

        var now = BaseTime;
        var detector = new LocalReconBurstDetector(() => now);
        const int pid = 6543;
        const string procName = "browser-helper.exe";
        const string procPath = @"C:\Tools\browser-helper.exe";

        // 2 proxy reads (ignored) + 2 real registry/WMI queries (< 5 threshold) + 20 DNS queries -> must NOT fire.
        Assert.Null(detector.RecordEvent(new ReconEvent(pid, procName, procPath, ReconCategory.RegistryFingerprint, @"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer", now)));
        Assert.Null(detector.RecordEvent(new ReconEvent(pid, procName, procPath, ReconCategory.RegistryFingerprint, @"HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer", now.AddMilliseconds(50))));
        Assert.Null(detector.RecordEvent(new ReconEvent(pid, procName, procPath, ReconCategory.RegistryFingerprint, @"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid", now.AddMilliseconds(100))));
        Assert.Null(detector.RecordEvent(new ReconEvent(pid, procName, procPath, ReconCategory.WmiRecon, "SELECT * FROM Win32_BIOS", now.AddMilliseconds(150))));

        for (var i = 0; i < 20; i++)
        {
            var alert = detector.RecordEvent(new ReconEvent(
                pid,
                procName,
                procPath,
                ReconCategory.DnsRecon,
                $"cdn-{i}.example.net",
                now.AddMilliseconds(200 + (i * 50))));
            Assert.Null(alert);
        }
    }

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("192.168.1.5")]
    [InlineData("1.1.1.1")]
    [InlineData("2001:4860:4860::8888")]
    [InlineData("localhost")]
    [InlineData("printer.local")]
    public void IsSensitiveDnsQuery_rejects_raw_ip_literals_and_local_names(string domain)
    {
        Assert.False(LocalReconBurstDetector.IsSensitiveDnsQuery(domain));
    }
}
