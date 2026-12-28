// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class LocalQuarantineStoreTests : IDisposable
{
    private readonly string _root =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-quar-{Guid.NewGuid():N}")).FullName;

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_root))
            {
                Directory.Delete(_root, recursive: true);
            }
        }
        catch
        {
        }
    }

    [Fact]
    public void RestoreFile_only_allows_hash_after_FileMove_succeeds()
    {
        var localAppData = Path.Combine(_root, "local");
        var workDir = Path.Combine(_root, "work");
        Directory.CreateDirectory(workDir);
        var sampleFile = Path.Combine(workDir, "sample.txt");
        File.WriteAllText(sampleFile, "quarantine-payload-test");

        var store = new LocalQuarantineStore(localAppData);
        var qResult = store.QuarantineFile(sampleFile, "unit-test", killRunningProcess: false);
        Assert.True(qResult.Success);
        Assert.NotNull(qResult.Entry);
        var entry = qResult.Entry!;
        Assert.False(store.IsAllowedHash(entry.Sha256));

        // Occupy all 64 restore destination slots so File.Move cannot find a free name and fails
        File.WriteAllText(sampleFile, "occupied-0");
        File.WriteAllText(sampleFile + ".restored", "occupied-1");
        for (var i = 1; i <= 62; i++)
        {
            File.WriteAllText(sampleFile + ".restored." + i, $"occupied-{i + 1}");
        }

        var failedRestore = store.RestoreFile(entry.Id, trustHash: true);
        Assert.False(failedRestore.Success);
        // Hash MUST NOT be allowlisted when File.Move failed
        Assert.False(store.IsAllowedHash(entry.Sha256));

        // Free one slot so File.Move succeeds -> hash must now be allowlisted
        File.Delete(sampleFile + ".restored.62");
        var okRestore = store.RestoreFile(entry.Id, trustHash: true);
        Assert.True(okRestore.Success);
        Assert.True(store.IsAllowedHash(entry.Sha256));
        Assert.Equal("quarantine-payload-test", File.ReadAllText(sampleFile + ".restored.62"));
    }
}
