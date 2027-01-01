// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using LockTier.Core;
using LockTier.Service;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class HumanTamperLockMirrorTests : IDisposable
{
    private readonly string _root =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-mirror-{Guid.NewGuid():N}")).FullName;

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
    public void SyncOnce_mirrors_block_to_machine_dir_resists_deletion_and_clears_on_verified_disable()
    {
        var userDir = Directory.CreateDirectory(Path.Combine(_root, "user")).FullName;
        var machineDir = Directory.CreateDirectory(Path.Combine(_root, "machine")).FullName;
        var machineModePath = Path.Combine(machineDir, "agent-guard-mode.txt");

        var store = new HumanTamperLockStore(userDir);
        store.EnableWithPin("739152");

        // 1. Enabling Human Tamper Lock mirrors "block" to Admin/SYSTEM-owned machineDir.
        HumanTamperLockMirrorWorker.SyncOnce(userDir, machineDir);
        Assert.True(File.Exists(machineModePath));
        Assert.Equal("block", File.ReadAllText(machineModePath).Trim());

        // 2. Anti-delete fail-closed: deleting human-tamper-lock.json must NOT clear machineDir lock.
        File.Delete(store.FilePath);
        HumanTamperLockMirrorWorker.SyncOnce(userDir, machineDir);
        Assert.True(File.Exists(machineModePath));
        Assert.Equal("block", File.ReadAllText(machineModePath).Trim());

        // 3. Re-enabling and then disabling with verified PIN cleanly clears the machine-wide mirror.
        store.EnableWithPin("739152");
        Assert.True(store.DisableWithPin("739152"));
        HumanTamperLockMirrorWorker.SyncOnce(userDir, machineDir);
        Assert.False(File.Exists(machineModePath));
    }
}
