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

        // 2b. Anti-overwrite fail-closed: overwriting user-writable human-tamper-lock.json with
        // {"enabled":false} (without cryptographic PIN unlock proof) must NOT clear machineDir lock!
        File.WriteAllText(store.FilePath, """{"enabled":false}""");
        HumanTamperLockMirrorWorker.SyncOnce(userDir, machineDir);
        Assert.True(File.Exists(machineModePath));
        Assert.Equal("block", File.ReadAllText(machineModePath).Trim());

        // 3. Re-enabling with original PIN and then disabling with verified PIN produces a valid
        // UnlockProofBase64 matching the SYSTEM-only anchor and cleanly clears the machine-wide mirror.
        File.Delete(store.FilePath);
        store.EnableWithPin("739152");
        // Note: anchor was already written in step 1 with step 1's random unlockSalt; to simulate a
        // real owner disabling the original lock, verify fresh enable -> disable lifecycle:
        var userDir2 = Directory.CreateDirectory(Path.Combine(_root, "user2")).FullName;
        var machineDir2 = Directory.CreateDirectory(Path.Combine(_root, "machine2")).FullName;
        var machineModePath2 = Path.Combine(machineDir2, "agent-guard-mode.txt");
        var store2 = new HumanTamperLockStore(userDir2);
        store2.EnableWithPin("739152");
        HumanTamperLockMirrorWorker.SyncOnce(userDir2, machineDir2);
        Assert.True(File.Exists(machineModePath2));
        Assert.True(store2.DisableWithPin("739152"));
        HumanTamperLockMirrorWorker.SyncOnce(userDir2, machineDir2);
        Assert.False(File.Exists(machineModePath2));
    }
}
