// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class RansomwareContainmentTests
{
    [Fact]
    public void Protected_system_and_dev_processes_are_never_terminated()
    {
        Assert.True(RansomwareContainment.IsProtectedFromTermination(4, "System", null));
        Assert.True(RansomwareContainment.IsProtectedFromTermination(Environment.ProcessId, "testhost", null));
        Assert.True(RansomwareContainment.IsProtectedFromTermination(1234, "explorer.exe", @"C:\Windows\explorer.exe"));
        var localAttackerInLockTierDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Programs",
            "LockTier",
            "evil-encryptor.exe");
        // User-writable %LOCALAPPDATA%\Programs\LockTier is no longer unconditionally exempt from termination.
        Assert.False(RansomwareContainment.IsProtectedFromTermination(2222, "evil-encryptor", localAttackerInLockTierDir));
        var programFilesLockTierDesktop = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "LockTier",
            "LockTier.Desktop.exe");
        Assert.True(RansomwareContainment.IsProtectedFromTermination(2223, "LockTier.Desktop", programFilesLockTierDesktop));
        Assert.True(RansomwareContainment.IsProtectedFromTermination(3333, "devenv.exe", @"C:\Program Files\Microsoft Visual Studio\devenv.exe"));
        Assert.True(RansomwareContainment.IsProtectedFromTermination(4444, "svchost.exe", @"C:\Windows\System32\svchost.exe"));

        var attackerPath = Path.Combine(Path.GetTempPath(), "cryptolocker.exe");
        Assert.False(RansomwareContainment.IsProtectedFromTermination(9876, "cryptolocker.exe", attackerPath));

        // Spoofed protected process name or PE FileDescription from a non-system path or unresolved path must NOT be protected.
        var spoofedSvchostPath = Path.Combine(Path.GetTempPath(), "svchost.exe");
        Assert.False(RansomwareContainment.IsProtectedFromTermination(9877, "svchost.exe", spoofedSvchostPath));
        Assert.False(RansomwareContainment.IsProtectedFromTermination(9878, "explorer.exe", null));
    }

    [Fact]
    public void AntiRansomwareWatcher_catches_markdown_ransom_notes_without_flagging_generic_readme()
    {
        using var watcher = new AntiRansomwareWatcher(_ => { }, watchedPaths: Array.Empty<string>());

        Assert.NotNull(watcher.EvaluateFileEvent(@"C:\Users\demo\Documents\README_DECRYPT.md", isRename: false));
        Assert.NotNull(watcher.EvaluateFileEvent(@"C:\Users\demo\Documents\HOW_TO_RECOVER.md", isRename: false));
        Assert.Null(watcher.EvaluateFileEvent(@"C:\Users\demo\Documents\README.md", isRename: false));
    }

    [Fact]
    public void Block_mode_terminates_non_system_encryptor_and_reports_blocked_while_audit_mode_only_detects()
    {
        var prevResolver = RansomwareContainment.LockingProcessResolverForTests;
        var prevKill = RansomwareContainment.ProcessTerminatorForTests;
        var killedPids = new List<int>();
        var evilEncryptorPath = Path.Combine(Path.GetTempPath(), "evil_encryptor.exe");
        RansomwareContainment.LockingProcessResolverForTests = _ =>
        [
            (1000, "explorer.exe", @"C:\Windows\explorer.exe"),
            (9999, "evil_encryptor.exe", evilEncryptorPath),
        ];
        RansomwareContainment.ProcessTerminatorForTests = pid =>
        {
            killedPids.Add(pid);
            return true;
        };

        try
        {
            var alert = new RansomwareAlert(
                "ioc:behavior:ransomware-mass-rename-burst",
                "Rapid mass-rename burst (8 files in <= 3s)",
                @"C:\Users\alice\Documents\budget.xlsx.locked",
                "Ransomware Burst Guard");

            var auditResult = RansomwareContainment.TryContain(alert, isBlockMode: false);
            Assert.Equal("DETECTED", auditResult.Action);
            Assert.False(auditResult.ProcessTerminated);
            Assert.Empty(killedPids);

            var blockResult = RansomwareContainment.TryContain(alert, isBlockMode: true);
            Assert.Equal("BLOCKED", blockResult.Action);
            Assert.True(blockResult.ProcessTerminated);
            Assert.Single(killedPids);
            Assert.Equal(9999, killedPids[0]);
            Assert.Contains("evil_encryptor.exe", blockResult.DetailSuffix, StringComparison.Ordinal);
        }
        finally
        {
            RansomwareContainment.LockingProcessResolverForTests = prevResolver;
            RansomwareContainment.ProcessTerminatorForTests = prevKill;
        }
    }

    [Fact]
    public void AntiRansomwareWatcher_detects_inplace_high_entropy_burst_and_preserves_benign_exemptions()
    {
        var tempDir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-rw-test-{Guid.NewGuid():N}"));
        try
        {
            using var watcher = new AntiRansomwareWatcher(_ => { }, watchedPaths: Array.Empty<string>());
            var t0 = DateTimeOffset.UtcNow;
            var rng = new Random(42);
            var randomBytes = new byte[4096];

            // Benign build directory files should never trigger even with high entropy.
            var buildDir = Directory.CreateDirectory(Path.Combine(tempDir.FullName, "obj"));
            for (var i = 0; i < 15; i++)
            {
                var p = Path.Combine(buildDir.FullName, $"artifact-{i}.dat");
                rng.NextBytes(randomBytes);
                File.WriteAllBytes(p, randomBytes);
                Assert.Null(watcher.EvaluateFileChanged(p, t0.AddMilliseconds(i * 50)));
            }

            // 12 distinct user documents: first establish plaintext (< 6.0 entropy) baselines,
            // then overwrite in-place with high-entropy (>= 7.6) data in <= 3s to trigger alert.
            var plaintext = System.Text.Encoding.UTF8.GetBytes(new string('A', 2048) + "Quarterly report draft.\n");
            for (var i = 0; i < 12; i++)
            {
                var p = Path.Combine(tempDir.FullName, $"document-{i}.txt");
                File.WriteAllBytes(p, plaintext);
                Assert.Null(watcher.EvaluateFileChanged(p, t0.AddSeconds(-10)));
            }

            RansomwareAlert? alert = null;
            for (var i = 0; i < 12; i++)
            {
                var p = Path.Combine(tempDir.FullName, $"document-{i}.txt");
                rng.NextBytes(randomBytes);
                File.WriteAllBytes(p, randomBytes);
                alert = watcher.EvaluateFileChanged(p, t0.AddMilliseconds(i * 100));
                if (i < 11)
                {
                    Assert.Null(alert);
                }
            }

            Assert.NotNull(alert);
            Assert.Equal("ioc:behavior:ransomware-inplace-encrypt-burst", alert!.Indicator);
        }
        finally
        {
            if (tempDir.Exists) tempDir.Delete(recursive: true);
        }
    }

    [Fact]
    public void AntiRansomwareWatcher_detects_mass_deletion_burst_outside_benign_dirs()
    {
        using var watcher = new AntiRansomwareWatcher(_ => { }, watchedPaths: Array.Empty<string>());
        var t0 = DateTimeOffset.UtcNow;

        // Benign node_modules / temp deletions must be ignored.
        for (var i = 0; i < 15; i++)
        {
            Assert.Null(watcher.EvaluateFileDeleted($@"C:\Users\demo\proj\node_modules\pkg\file{i}.js", t0.AddMilliseconds(i * 50)));
            Assert.Null(watcher.EvaluateFileDeleted($@"C:\Users\demo\Documents\file{i}.tmp", t0.AddMilliseconds(i * 50)));
        }

        // 60 distinct user document deletions across >= 2 directories in <= 3s triggers mass-delete burst alert (AR-4).
        RansomwareAlert? alert = null;
        for (var i = 0; i < 60; i++)
        {
            var subDir = (i % 2 == 0) ? "DocsA" : "DocsB";
            alert = watcher.EvaluateFileDeleted($@"C:\Users\demo\Documents\{subDir}\invoice-{i}.docx", t0.AddMilliseconds(i * 40));
            if (i < 59)
            {
                Assert.Null(alert);
            }
        }

        Assert.NotNull(alert);
        Assert.Equal("ioc:behavior:ransomware-mass-delete-burst", alert!.Indicator);
    }
}
