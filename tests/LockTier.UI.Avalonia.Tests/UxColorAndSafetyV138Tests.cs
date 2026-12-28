// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using Avalonia.Threading;
using LockTier.Contracts.Monitoring;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class UxColorAndSafetyV138Tests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-ux-v138-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        try
        {
            if (_tempDir.Exists)
            {
                _tempDir.Delete(recursive: true);
            }
        }
        catch
        {
        }
    }

    [Fact]
    public void DeleteQuarantined_requires_two_step_confirmation_before_permanent_delete()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var localAppData = Path.Combine(_tempDir.FullName, "appdata-del");
            var sampleFile = Path.Combine(_tempDir.FullName, "suspect-sample.bin");
            File.WriteAllText(sampleFile, "test-quarantine-payload");

            var quarantineStore = new LocalQuarantineStore(localAppData);
            var qRes = quarantineStore.QuarantineFile(sampleFile, "Unit test quarantine");
            Assert.True(qRes.Success);
            Assert.NotNull(qRes.Entry);

            using var vm = new ThreatShieldPageViewModel(
                modeStore: new LockTierGuardModeStore(localAppData),
                auditStore: new ThreatShieldAuditStore(localAppData),
                enableDownloadsWatcher: false,
                quarantineStore: quarantineStore);

            Dispatcher.UIThread.RunJobs();
            Assert.Single(vm.QuarantinedItems);
            var entry = vm.QuarantinedItems[0];

            // 1st click: arms confirmation, MUST NOT permanently delete
            vm.DeleteQuarantinedCommand.Execute(entry);
            Dispatcher.UIThread.RunJobs();

            Assert.True(vm.HasPendingDeleteConfirmation);
            Assert.Equal(entry.Id, vm.PendingConfirmDeleteId);
            Assert.Single(quarantineStore.GetEntries());
            Assert.Contains("Click Delete again", vm.QuarantineStatusText, StringComparison.OrdinalIgnoreCase);

            // 2nd click within confirmation window: permanently deletes
            vm.DeleteQuarantinedCommand.Execute(entry);
            Dispatcher.UIThread.RunJobs();

            Assert.False(vm.HasPendingDeleteConfirmation);
            Assert.Empty(quarantineStore.GetEntries());
        });
    }

    [Fact]
    public void QuarantineHit_requires_two_step_confirmation_before_isolating_file()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var localAppData = Path.Combine(_tempDir.FullName, "appdata-quar");
            var sampleFile = Path.Combine(_tempDir.FullName, "hit-sample.bin");
            File.WriteAllText(sampleFile, "hit-payload");

            var quarantineStore = new LocalQuarantineStore(localAppData);
            using var vm = new ThreatShieldPageViewModel(
                modeStore: new LockTierGuardModeStore(localAppData),
                auditStore: new ThreatShieldAuditStore(localAppData),
                enableDownloadsWatcher: false,
                quarantineStore: quarantineStore);

            var hit = new ThreatShieldHitRecord(
                DateTimeOffset.UtcNow,
                "evil-dropper.example.com",
                "Malware",
                "BLOCKED",
                "Downloads Guard",
                "Test hit",
                sampleFile);
            vm.SelectedHit = hit;

            Assert.Equal("Quarantine", vm.SelectedHitQuarantineButtonText);

            // 1st click arms confirmation without quarantining
            vm.QuarantineHitCommand.Execute(hit);
            Assert.True(vm.IsSelectedHitQuarantineArmed);
            Assert.Equal("Confirm Quarantine", vm.SelectedHitQuarantineButtonText);
            Assert.True(File.Exists(sampleFile));
            Assert.Empty(quarantineStore.GetEntries());

            // 2nd click executes quarantine
            vm.QuarantineHitCommand.Execute(hit);
            Assert.False(vm.IsSelectedHitQuarantineArmed);
            Assert.Equal("Quarantine", vm.SelectedHitQuarantineButtonText);
            Assert.Single(quarantineStore.GetEntries());
        });
    }

    [Theory]
    [InlineData("cmd.powershell.encoded", false)]
    [InlineData("dlp:aws_access_key", false)]
    [InlineData("persistence:hkcu_run:evil", false)]
    [InlineData("ext:chrome:abcdef", false)]
    [InlineData("skill:mcp-rogue", false)]
    [InlineData("clipboard:clickfix", false)]
    [InlineData("ransomware:canary", false)]
    [InlineData("worm:smb_burst", false)]
    [InlineData("local:heuristic:1", false)]
    [InlineData("neural:c2_beacon", false)]
    [InlineData(@"C:\Users\demo\Downloads\dropper.exe", false)]
    [InlineData("/tmp/payload.sh", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("::1", false)]
    [InlineData("192.168.1.50", false)]
    [InlineData("http://localhost:8080/test", false)]
    [InlineData("evil-phishing-login.xyz", true)]
    [InlineData("https://evil-phishing-login.xyz/auth", true)]
    [InlineData("185.220.101.42", true)]
    [InlineData("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", true)]
    [InlineData("sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", true)]
    public void CanVerifyInCloudRelay_blocks_local_indicators_and_allows_network_or_sha256(
        string indicator,
        bool expectedAllowed)
    {
        var hit = new ThreatShieldHitRecord(
            DateTimeOffset.UtcNow,
            indicator,
            "Malware",
            "BLOCKED",
            "Guard",
            "Test");

        Assert.Equal(expectedAllowed, ThreatShieldPageViewModel.CanVerifyInCloudRelay(hit));
    }

    [Fact]
    public void InspectSelectedHitInRelayCommand_disables_and_blocks_local_indicators()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var localAppData = Path.Combine(_tempDir.FullName, "appdata-relay");
            using var vm = new ThreatShieldPageViewModel(
                modeStore: new LockTierGuardModeStore(localAppData),
                auditStore: new ThreatShieldAuditStore(localAppData),
                enableDownloadsWatcher: false,
                quarantineStore: new LocalQuarantineStore(localAppData));

            var localHit = new ThreatShieldHitRecord(
                DateTimeOffset.UtcNow,
                "cmd.lolbin.powershell",
                "Malware",
                "FLAGGED",
                "Process Guard",
                "Encoded PowerShell");

            vm.SelectedHit = localHit;
            Assert.False(vm.SelectedHitCanVerifyRelay);
            Assert.False(vm.InspectSelectedHitInRelayCommand.CanExecute(localHit));

            var domainHit = new ThreatShieldHitRecord(
                DateTimeOffset.UtcNow,
                "metamask-verify-wallet.xyz",
                "Phishing",
                "BLOCKED",
                "LockTierGuard",
                "Phishing domain");

            vm.SelectedHit = domainHit;
            Assert.True(vm.SelectedHitCanVerifyRelay);
            Assert.True(vm.InspectSelectedHitInRelayCommand.CanExecute(domainHit));
        });
    }

    [Fact]
    public void ThreatShield_populates_LiveHits_before_BlockedHitCount_PropertyChanged_and_marks_TrustRejected_fail()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var localAppData = Path.Combine(_tempDir.FullName, "appdata-race");
            var auditStore = new ThreatShieldAuditStore(localAppData);
            using var vm = new ThreatShieldPageViewModel(
                modeStore: new LockTierGuardModeStore(localAppData),
                auditStore: auditStore,
                enableDownloadsWatcher: false,
                quarantineStore: new LocalQuarantineStore(localAppData));

            var liveHitsCountAtBlockedNotification = -1;
            vm.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(ThreatShieldPageViewModel.BlockedHitCount))
                {
                    liveHitsCountAtBlockedNotification = vm.LiveHits.Count;
                }
            };

            auditStore.RecordHit("evil-c2.example.com", "security:malware", "BLOCKED", "Test", "First hit");
            Dispatcher.UIThread.RunJobs();

            Assert.Equal(1, vm.BlockedHitCount);
            Assert.Equal(1, liveHitsCountAtBlockedNotification);

            vm.IsConnected = true;
            vm.IsChecking = false;
            vm.IsVerifiedSync = false;
            vm.VerificationBadge = "TRUST REJECTED";

            Assert.True(vm.IsVerificationToneFail);
            Assert.False(vm.IsVerificationToneWarn);
        });
    }

    [Fact]
    public void SimpleHome_does_not_show_green_all_clear_when_firewall_is_off()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            var shell = new ShellViewModel(
                new FakeSource(),
                new FakeTimerFactory(),
                uiModeService: new FixedUiModeService(UiMode.Simple));

            var home = shell.SimpleHome;
            Assert.False(home.Firewall.ShieldEnabled);

            // Firewall is OFF (or unknown) -> MUST NOT claim green "All clear" or green Hero shield
            Assert.False(home.IsPendingSectionAllClear);
            Assert.True(home.IsPendingSectionWarning);
            Assert.False(home.IsHeroToneSuccess);
            Assert.DoesNotContain("All clear", home.PendingEmptyHeadlineText, StringComparison.OrdinalIgnoreCase);

            shell.Dispose();
        });
    }

    [Theory]
    [InlineData("STOPPED", false, false, false, true)]
    [InlineData("OFF", false, false, false, true)]
    [InlineData("UNAVAILABLE", false, false, true, false)]
    [InlineData("DOWNLOAD FAILED", false, false, true, false)]
    [InlineData("ERROR", false, false, true, false)]
    [InlineData("DEGRADED", false, true, false, false)]
    [InlineData("DOWNLOADING…", false, true, false, false)]
    [InlineData("STARTING", false, true, false, false)]
    [InlineData("RUNNING · v1.2.0", true, false, false, false)]
    [InlineData("ACTIVE", true, false, false, false)]
    [InlineData("READY · v1.2.0", true, false, false, false)]
    public void NeuralDashboard_status_badge_tone_is_never_green_on_stopped_or_failure(
        string badge,
        bool expectedOk,
        bool expectedWarn,
        bool expectedFail,
        bool expectedIdle)
    {
        var tone = LockTierNeuralDashboardPageViewModel.ClassifyStatusTone(badge);
        Assert.Equal(expectedOk, tone == "ok");
        Assert.Equal(expectedWarn, tone == "warn");
        Assert.Equal(expectedFail, tone == "fail");
        Assert.Equal(expectedIdle, tone == "idle");
    }

    [Fact]
    public void NeuralDashboard_viewmodel_updates_tone_booleans_when_StatusBadge_changes()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            using var vm = new LockTierNeuralDashboardPageViewModel(new NoOpUserInteraction());
            vm.NeuralEnabled = true;

            vm.StatusBadge = "DOWNLOAD FAILED";
            Assert.False(vm.IsStatusToneOk);
            Assert.True(vm.IsStatusToneFail);
            Assert.False(vm.IsStatusToneWarn);
            Assert.False(vm.IsStatusToneIdle);

            vm.StatusBadge = "UNAVAILABLE";
            Assert.False(vm.IsStatusToneOk);
            Assert.True(vm.IsStatusToneFail);

            vm.StatusBadge = "STOPPED";
            Assert.False(vm.IsStatusToneOk);
            Assert.True(vm.IsStatusToneIdle);
            Assert.False(vm.IsStatusToneFail);

            vm.StatusBadge = "RUNNING · v1.2.0";
            Assert.True(vm.IsStatusToneOk);
            Assert.False(vm.IsStatusToneFail);
            Assert.False(vm.IsStatusToneWarn);
            Assert.False(vm.IsStatusToneIdle);
        });
    }

    private sealed class FakeSource : IConnectionSnapshotSource
    {
        public string Name => "test";

        public TimeSpan PollInterval => TimeSpan.FromSeconds(1);

        public Task<ConnectionSnapshot> CaptureAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new ConnectionSnapshot
            {
                CapturedUtc = DateTimeOffset.UtcNow,
                Connections = [],
                ProcessCount = 0,
                SourceName = "test",
            });
    }

    private sealed class FakeTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new FakeTimer(interval);

        private sealed class FakeTimer(TimeSpan interval) : IUiTimer
        {
            public TimeSpan Interval { get; set; } = interval;

            public bool IsEnabled { get; private set; }

            public event EventHandler? Tick
            {
                add { }
                remove { }
            }

            public void Start() => IsEnabled = true;

            public void StopTimer() => IsEnabled = false;

            public void Dispose() { }
        }
    }

    private sealed class NoOpUserInteraction : IUserInteraction
    {
        public Task<bool> ConfirmAsync(
            string title,
            string message,
            string confirmLabel,
            bool destructive,
            CancellationToken cancellationToken) => Task.FromResult(false);

        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task ShowDocumentAsync(string title, string document, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<string?> PickSaveFileAsync(
            string suggestedFileName,
            string extension,
            string typeName,
            CancellationToken cancellationToken) => Task.FromResult<string?>(null);

        public Task<string?> PickOpenFileAsync(
            string title,
            string extension,
            string typeName,
            CancellationToken cancellationToken) => Task.FromResult<string?>(null);

        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task CopyTextAsync(string text, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task OpenExternalAsync(string url, CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }
}
