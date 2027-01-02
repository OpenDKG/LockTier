// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using LockTier.Core;
using Xunit;

namespace LockTier.Core.Tests;

public sealed class HumanTamperLockTests : IDisposable
{
    private readonly string _dir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-tamperlock-{Guid.NewGuid():N}")).FullName;

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_dir))
            {
                Directory.Delete(_dir, recursive: true);
            }
        }
        catch
        {
        }
    }

    [Fact]
    public void Pin_and_override_code_are_never_stored_in_plaintext_and_override_is_single_use()
    {
        var now = new DateTimeOffset(2027, 1, 1, 22, 0, 0, TimeSpan.Zero);
        var store = new HumanTamperLockStore(_dir, () => now);

        Assert.False(store.IsEnabled());
        Assert.True(store.AuthorizeSensitiveAction(null));

        store.EnableWithPin("842916");
        Assert.True(store.IsEnabled());
        Assert.False(store.AuthorizeSensitiveAction(null));
        Assert.False(store.AuthorizeSensitiveAction("000000"));

        var receipt = store.IssueOverrideCode(TimeSpan.FromSeconds(60));
        Assert.Equal(8, receipt.Code.Length);

        // Plaintext PIN and override code must NEVER appear in the persisted JSON file.
        var persisted = File.ReadAllText(store.FilePath);
        Assert.DoesNotContain("842916", persisted, StringComparison.Ordinal);
        Assert.DoesNotContain(receipt.Code, persisted, StringComparison.Ordinal);

        // Overwriting an active PIN without verifying currentPin must throw.
        Assert.Throws<InvalidOperationException>(() => store.EnableWithPin("999999"));

        // First use succeeds; second use fails (single-use).
        Assert.True(store.AuthorizeSensitiveAction(receipt.Code));
        Assert.False(store.AuthorizeSensitiveAction(receipt.Code));

        // Disabling with wrong PIN fails; right PIN succeeds.
        Assert.False(store.DisableWithPin("111111"));
        Assert.True(store.IsEnabled());
        Assert.True(store.DisableWithPin("842916"));
        Assert.False(store.IsEnabled());
    }

    [Fact]
    public void Expired_override_code_is_rejected()
    {
        var now = new DateTimeOffset(2027, 1, 1, 22, 0, 0, TimeSpan.Zero);
        var store = new HumanTamperLockStore(_dir, () => now);
        store.EnableWithPin("554433");

        var receipt = store.IssueOverrideCode(TimeSpan.FromSeconds(60));
        now = now.AddSeconds(61);

        Assert.False(store.TryConsumeOverrideCode(receipt.Code));
        Assert.False(store.AuthorizeSensitiveAction(receipt.Code));
    }

    [Fact]
    public void Corrupt_lock_file_fails_closed()
    {
        var store = new HumanTamperLockStore(_dir);
        File.WriteAllText(store.FilePath, "{ corrupt json");

        Assert.True(store.IsEnabled());
        Assert.False(store.AuthorizeSensitiveAction(null));
        Assert.False(store.AuthorizeSensitiveAction("123456"));
    }
}
