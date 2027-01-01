// SPDX-License-Identifier: GPL-3.0-or-later
using Xunit;

namespace LockTier.Service.Tests;

public sealed class ServiceInstallerPendingRebootTests
{
    private static readonly string[] ExpectedPreserved =
    [
        @"\??\C:\Program Files\OtherApp\temp.dll", "",
        @"\??\C:\Program Files\LockTier\Service\staged.tmp", @"\??\C:\Program Files\LockTier\Service\staged.dll",
        @"\??\C:\Program Files\LockTierBackup\keep.exe", "",
    ];

    [Fact]
    public void FilterPendingFileRenameOperations_RemovesDeleteEntriesUnderTargetDirectory_AndPreservesOthers()
    {
        var entries = new[]
        {
            @"\??\C:\Program Files\OtherApp\temp.dll", "",
            @"\??\C:\Program Files\LockTier\Service\LockTier.Service.exe", "",
            @"\??\C:\Program Files\LockTier\Service\coreclr.dll", "",
            @"\??\C:\Program Files\LockTier\Service", "",
            @"\??\C:\Program Files\LockTier\Service\staged.tmp", @"\??\C:\Program Files\LockTier\Service\staged.dll",
            @"\??\C:\Program Files\LockTierBackup\keep.exe", "",
        };

        var filtered = ServiceInstaller.FilterPendingFileRenameOperations(
            entries,
            @"C:\Program Files\LockTier\Service",
            out var removed);

        Assert.Equal(3, removed);
        Assert.Equal(ExpectedPreserved, filtered);
    }

    [Fact]
    public void FilterPendingFileRenameOperations_HandlesCaseInsensitiveAndEmptyResult()
    {
        var entries = new[]
        {
            @"\??\c:\program files\locktier\service\locktier.service.exe", "",
            @"!\??\C:\Program Files\LockTier\Service\LockTier.Core.dll", "",
        };

        var filtered = ServiceInstaller.FilterPendingFileRenameOperations(
            entries,
            @"C:\Program Files\LockTier\Service\",
            out var removed);

        Assert.Equal(2, removed);
        Assert.Empty(filtered);
    }
}
