// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Protection;
using LockTier.Core.Protection;
using Xunit;

namespace LockTier.Core.Tests;

public sealed class PendingAppLedgerExpiryTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 30, 22, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Disconnected_pending_app_older_than_24_hours_expires()
    {
        var stale = Pending("stale.exe", Now.AddHours(-30), Now.AddHours(-24).AddMinutes(-1), isConnected: false);

        var result = PendingAppLedger.Merge([stale], [], [], [], Now);

        Assert.Empty(result.Pending);
        Assert.True(result.Changed);
    }

    [Fact]
    public void Disconnected_pending_app_without_last_seen_uses_first_observed_for_expiry()
    {
        var stale = new ProtectionPendingApp
        {
            AppPath = @"C:\Tools\legacy-stale.exe",
            AppName = "legacy-stale.exe",
            SocketCount = 1,
            FirstObservedUtc = Now.AddHours(-25),
            IsConnected = false,
            LastSeenUtc = null,
            LatestConnectionFirstObservedUtc = Now.AddHours(-25),
        };

        var result = PendingAppLedger.Merge([stale], [], [], [], Now);

        Assert.Empty(result.Pending);
        Assert.True(result.Changed);
    }

    [Fact]
    public void Disconnected_pending_app_within_24_hours_remains_pending()
    {
        var recent = Pending("recent.exe", Now.AddHours(-30), Now.AddHours(-23).AddMinutes(-59), isConnected: false);

        var result = PendingAppLedger.Merge([recent], [], [], [], Now);

        var kept = Assert.Single(result.Pending);
        Assert.Equal("recent.exe", kept.AppName);
        Assert.False(kept.IsConnected);
    }

    [Fact]
    public void Connected_pending_app_older_than_24_hours_is_preserved()
    {
        var longLivedExisting = Pending("daemon.exe", Now.AddHours(-48), Now.AddHours(-25), isConnected: true);
        var longLivedDetected = Pending("daemon.exe", Now.AddHours(-48), Now, isConnected: true);

        var result = PendingAppLedger.Merge([longLivedExisting], [], [longLivedDetected], [], Now);

        var kept = Assert.Single(result.Pending);
        Assert.Equal("daemon.exe", kept.AppName);
        Assert.True(kept.IsConnected);
    }

    [Fact]
    public void Mixed_pending_list_expires_only_stale_disconnected_entries()
    {
        var stale = Pending("stale.exe", Now.AddHours(-36), Now.AddHours(-26), isConnected: false);
        var recentDisconnected = Pending("recent.exe", Now.AddHours(-10), Now.AddHours(-2), isConnected: false);
        var activeExisting = Pending("active.exe", Now.AddHours(-30), Now.AddHours(-25), isConnected: true);
        var activeDetected = Pending("active.exe", Now.AddHours(-30), Now, isConnected: true);

        var result = PendingAppLedger.Merge(
            [stale, recentDisconnected, activeExisting],
            [],
            [activeDetected],
            [],
            Now);

        Assert.True(result.Changed);
        Assert.Equal(2, result.Pending.Count);
        Assert.Contains(result.Pending, item => item.AppName == "active.exe" && item.IsConnected);
        Assert.Contains(result.Pending, item => item.AppName == "recent.exe" && !item.IsConnected);
        Assert.DoesNotContain(result.Pending, item => item.AppName == "stale.exe");
    }

    private static ProtectionPendingApp Pending(
        string name,
        DateTimeOffset firstObserved,
        DateTimeOffset lastSeen,
        bool isConnected) => new()
    {
        AppPath = @"C:\Tools\" + name,
        AppName = name,
        SocketCount = 1,
        FirstObservedUtc = firstObserved,
        IsConnected = isConnected,
        LastSeenUtc = lastSeen,
        LatestConnectionFirstObservedUtc = firstObserved,
    };
}
