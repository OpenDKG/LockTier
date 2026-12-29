// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class AiHarnessBinaryWatcherTests : IDisposable
{
    private readonly string _root =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-binwatch-{Guid.NewGuid():N}")).FullName;

    public void Dispose()
    {
        try { if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void Scan_initializes_baseline_flags_new_native_binary_and_clears_after_accept()
    {
        var localApp = Directory.CreateDirectory(Path.Combine(_root, "local")).FullName;
        var appRes = Directory.CreateDirectory(Path.Combine(_root, "app", "resources")).FullName;
        File.WriteAllText(Path.Combine(appRes, "app.asar"), "initial-asar-bytes");

        var watcher = new AiHarnessBinaryWatcher(localApp, [("TestIDE", appRes)]);

        // First scan initializes baseline with no advisory
        var first = watcher.Scan();
        Assert.False(first.BaselineExisted);
        Assert.False(first.HasAdvisory);
        Assert.Equal(1, first.TotalWatchedFiles);

        // Normal .asar auto-update modifies existing file -> passive drift, NO new .bin/.wasm/.node advisory
        File.WriteAllText(Path.Combine(appRes, "app.asar"), "updated-asar-bytes-v2");
        var afterUpdate = watcher.Scan();
        Assert.True(afterUpdate.BaselineExisted);
        Assert.False(afterUpdate.HasAdvisory);
        Assert.Single(afterUpdate.ModifiedFiles);

        // New native .wasm/.node/.bin artifact dropped -> raises passive amber advisory
        File.WriteAllText(Path.Combine(appRes, "new_helper.wasm"), "wasm-payload");
        var afterDrop = watcher.Scan();
        Assert.True(afterDrop.HasAdvisory);
        Assert.Contains(afterDrop.AddedFiles, f => f.RelativePath == "new_helper.wasm");

        // Review & Accept Baseline clears advisory
        var accepted = watcher.AcceptBaseline();
        Assert.False(accepted.HasAdvisory);
        Assert.Equal(2, accepted.TotalWatchedFiles);

        var postAccept = watcher.Scan();
        Assert.False(postAccept.HasAdvisory);
    }
}
