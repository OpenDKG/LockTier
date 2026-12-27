// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using LockTier.Contracts.Blackbox;
using Xunit;

namespace LockTier.Contracts.Tests;

public sealed class UpgradeDataGuardSecurityTests
{
    [Fact]
    public void VerifyAndRestore_rejects_path_traversal_entries_in_manifest()
    {
        var root = Path.Combine(Path.GetTempPath(), $"locktier-upgradeguard-{Guid.NewGuid():N}");
        var backupDir = Path.Combine(root, "backup");
        var localDir = Path.Combine(root, "local");
        var outsideFile = Path.Combine(root, "outside.txt");
        Directory.CreateDirectory(backupDir);
        Directory.CreateDirectory(localDir);

        try
        {
            File.WriteAllText(outsideFile, "secret");
            var manifest = new
            {
                CreatedUtc = DateTimeOffset.UtcNow,
                Entries = new[]
                {
                    new { RelativePath = "../outside.txt", Length = 6L },
                    new { RelativePath = Path.Combine(root, "outside.txt"), Length = 6L },
                },
            };
            File.WriteAllText(
                Path.Combine(backupDir, "manifest.json"),
                JsonSerializer.Serialize(manifest));

            var result = UpgradeDataGuard.VerifyAndRestore(backupDir, localDir);

            Assert.Empty(result.Restored);
            Assert.Equal(2, result.Failed.Count);
            Assert.False(File.Exists(Path.Combine(localDir, "outside.txt")));
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }

    [Fact]
    public void OpenDkgRelayClient_sanitizes_summaries_and_rejects_private_or_local_indicators()
    {
        var fakeKey = string.Concat("sk", "-proj-", "ABCDEFGHIJKLMNOPQRSTUVWX12345");
        var dirtySummary = $"Leak from C:\\Users\\alice\\project\\.env email alice@corp.example ip 192.168.1.50 key {fakeKey}";
        var clean = LockTier.Contracts.Dkg.OpenDkgRelayClient.SanitizeSummary(dirtySummary);

        Assert.DoesNotContain("alice", clean, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("192.168.1.50", clean, StringComparison.Ordinal);
        Assert.DoesNotContain(fakeKey, clean, StringComparison.Ordinal);
        Assert.Contains("<PATH>", clean, StringComparison.Ordinal);
        Assert.Contains("<EMAIL>", clean, StringComparison.Ordinal);
        Assert.Contains("<PRIV_IP>", clean, StringComparison.Ordinal);
        Assert.Contains("<SECRET>", clean, StringComparison.Ordinal);

        Assert.False(LockTier.Contracts.Dkg.OpenDkgRelayClient.IsSafePublicIndicator("127.0.0.1"));
        Assert.False(LockTier.Contracts.Dkg.OpenDkgRelayClient.IsSafePublicIndicator("192.168.1.50"));
        Assert.False(LockTier.Contracts.Dkg.OpenDkgRelayClient.IsSafePublicIndicator("10.0.0.1"));
        Assert.False(LockTier.Contracts.Dkg.OpenDkgRelayClient.IsSafePublicIndicator(@"C:\Users\alice\secret.txt"));
        Assert.False(LockTier.Contracts.Dkg.OpenDkgRelayClient.IsSafePublicIndicator("alice@corp.example"));
        Assert.False(LockTier.Contracts.Dkg.OpenDkgRelayClient.IsSafePublicIndicator("internal.local"));

        Assert.True(LockTier.Contracts.Dkg.OpenDkgRelayClient.IsSafePublicIndicator("evil-c2.example"));
        Assert.True(LockTier.Contracts.Dkg.OpenDkgRelayClient.IsSafePublicIndicator("198.51.100.42"));
        Assert.True(LockTier.Contracts.Dkg.OpenDkgRelayClient.IsSafePublicIndicator("ioc:domain:bad.example"));
    }

    [Fact]
    public void Capture_and_restore_uses_root_tagged_local_bucket_safely()
    {
        var root = Path.Combine(Path.GetTempPath(), $"locktier-upgradeguard-bucket-{Guid.NewGuid():N}");
        var localDir = Path.Combine(root, "local");
        var backupRoot = Path.Combine(root, "backups");
        var locktierDir = Path.Combine(localDir, "LockTier");
        Directory.CreateDirectory(locktierDir);

        try
        {
            var settingsFile = Path.Combine(locktierDir, "neural-guard-settings.json");
            File.WriteAllText(settingsFile, "{\"enabled\":true}");

            var backup = UpgradeDataGuard.Capture(localDir, backupRoot);
            Assert.NotNull(backup);
            Assert.All(backup!.Entries, e => Assert.DoesNotContain("..", e.RelativePath, StringComparison.Ordinal));
            Assert.Contains(backup.Entries, e => e.RelativePath.Replace('\\', '/').StartsWith("local/LockTier/", StringComparison.Ordinal));

            File.Delete(settingsFile);
            var restored = UpgradeDataGuard.VerifyAndRestore(backup.Directory, localDir);
            Assert.Empty(restored.Failed);
            Assert.True(File.Exists(settingsFile));
            Assert.Equal("{\"enabled\":true}", File.ReadAllText(settingsFile));
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }
}
