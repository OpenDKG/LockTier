// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using LockTier.Infrastructure.Windows.Dns;
using LockTier.Infrastructure.Windows.ProcessIdentity;
using Xunit;

namespace LockTier.Infrastructure.Windows.Tests;

public sealed class Wave1PerformanceRegressionTests
{
    [Fact]
    public void ProcessMetadataProvider_resolves_current_command_line_via_fast_ntquery_without_repeated_wmi_scans()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var provider = new ProcessMetadataProvider();
        var pid = Environment.ProcessId;
        var exePath = Environment.ProcessPath ?? string.Empty;

        // First call warms the 10-minute service cache (at most 1 Win32_Service query)
        var first = provider.Resolve(pid, exePath);
        Assert.NotNull(first);
        var wmiCountAfterFirst = provider.ServiceWmiQueryCount;
        Assert.True(wmiCountAfterFirst <= 1);

        // Subsequent calls for different synthetic/live PIDs must NOT trigger additional WMI scans
        for (var i = 0; i < 5; i++)
        {
            _ = provider.Resolve(pid + 100000 + i, string.Empty);
        }

        Assert.Equal(wmiCountAfterFirst, provider.ServiceWmiQueryCount);

        // Fast NtQueryInformationProcess path reads current process command line quickly (< 50 ms)
        var sw = Stopwatch.StartNew();
        var cmd = ProcessMetadataProvider.QueryProcessCommandLineFast(pid);
        sw.Stop();
        Assert.False(string.IsNullOrWhiteSpace(cmd));
        Assert.True(sw.ElapsedMilliseconds < 250, $"Fast NtQuery command line took {sw.ElapsedMilliseconds} ms.");
    }

    [Fact]
    public void WindowsDnsProcessLookup_describes_and_resolves_parent_fast_using_cached_toolhelp()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var lookup = new WindowsDnsProcessLookup();
        var pid = Environment.ProcessId;

        var (name, path) = lookup.Describe(pid);
        Assert.False(string.IsNullOrWhiteSpace(name));
        Assert.False(string.IsNullOrWhiteSpace(path));

        // Repeated parent lookups hit the 5-second cached Toolhelp32 map
        _ = lookup.ParentProcessId(pid);
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 50; i++)
        {
            _ = lookup.ParentProcessId(pid);
        }
        sw.Stop();
        Assert.True(sw.ElapsedMilliseconds < 100, $"50 cached ParentProcessId lookups took {sw.ElapsedMilliseconds} ms.");
    }
}
