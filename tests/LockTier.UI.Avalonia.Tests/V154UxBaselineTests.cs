// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using LockTier.UI.Avalonia;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class V154UxBaselineTests
{
    [Fact]
    public void GuidedBaselineStore_starts_persists_expires_and_stops_48h_window()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"lt-baseline-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new GuidedBaselineStore(Path.Combine(tempDir, "guided-baseline.json"));
            var t0 = new DateTimeOffset(2026, 12, 31, 12, 0, 0, TimeSpan.Zero);

            var initial = store.Load();
            Assert.False(initial.IsActiveAt(t0));

            var started = store.StartWindow(t0);
            Assert.True(started.IsActiveAt(t0));
            Assert.True(started.IsActiveAt(t0.AddHours(47)));
            Assert.False(started.IsActiveAt(t0.AddHours(49)));
            Assert.Equal(TimeSpan.FromHours(48), started.RemainingAt(t0));

            var reloaded = store.Load();
            Assert.True(reloaded.IsActiveAt(t0.AddHours(1)));

            var stopped = store.StopWindow();
            Assert.False(stopped.IsActiveAt(t0.AddHours(1)));
            Assert.False(store.Load().IsActiveAt(t0.AddHours(1)));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void BinarySignerBadgeCache_handles_empty_and_missing_paths_without_throwing()
    {
        var empty = BinarySignerBadgeCache.LookupOrQueue(null);
        Assert.Equal(BinarySignerBadgeCache.SignerBadgeState.Unknown, empty.State);
        Assert.False(empty.IsVisible);

        var blank = BinarySignerBadgeCache.LookupOrQueue("   ");
        Assert.Equal(BinarySignerBadgeCache.SignerBadgeState.Unknown, blank.State);
    }
}
