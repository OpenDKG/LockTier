// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;
using LockTier.Presentation;
using LockTier.Presentation.Scanning;
using LockTier.UI.Avalonia.Controls;
using LockTier.UI.Avalonia.Views;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class Wave3DeepScannerUiTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "locktier-w3-ui-" + Guid.NewGuid().ToString("N"));

    public Wave3DeepScannerUiTests()
    {
        Directory.CreateDirectory(_dir);
    }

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
    public void PageIconConverter_maps_deep_scanner_to_dedicated_icon_key()
    {
        Assert.Equal("LockTier.Icon.DeepScanner", PageIconConverter.ResolveKey("Deep Scanner", "S"));
    }

    [Fact]
    public Task DeepScannerPageViewModel_selects_finding_filters_and_removes_on_mark_benign() =>
        TestAppBuilder.RunOnUiThreadAsync(async () =>
        {
            var sample = Path.Combine(_dir, "sample.exe");
            File.WriteAllText(sample, "test payload");

            var allowlisted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using var engine = CreateMaliciousEngine();

            using var vm = new DeepScannerPageViewModel(
                engine: engine,
                allowBenignSha256Handler: sha => allowlisted.Add(sha),
                isAllowedSha256: sha => allowlisted.Contains(sha),
                isEmberLoadedProvider: () => false);

            Assert.Equal("EMBER2024: Idle 0 MB", vm.EmberChipText);

            var row = await vm.ScanSingleFileAsync(sample);
            Assert.NotNull(row);
            Assert.Equal(DeepScanVerdict.Malicious, row!.Verdict);
            Assert.Same(row, vm.SelectedFinding);
            Assert.Single(vm.FilteredFindings);

            vm.SetVerdictFilterCommand.Execute("Clean");
            Assert.Empty(vm.FilteredFindings);

            vm.SetVerdictFilterCommand.Execute("Malicious");
            Assert.Single(vm.FilteredFindings);

            vm.MarkSelectedBenignCommand.Execute(null);
            Assert.Empty(vm.FilteredFindings);
            Assert.Null(vm.SelectedFinding);
            Assert.Single(allowlisted);

            // Re-scanning the same allowlisted file now normalizes to KnownGood.
            vm.SetVerdictFilterCommand.Execute("All");
            var rescan = await vm.ScanSingleFileAsync(sample);
            Assert.NotNull(rescan);
            Assert.Equal(DeepScanVerdict.KnownGood, rescan!.Verdict);
            Assert.Contains("Allowlisted", rescan.EngineChipsSummary);
        });

    [Fact]
    public async Task DeepScannerPageViewModel_kill_process_blocks_pid_reuse_and_refreshes_can_kill()
    {
        var sample = Path.Combine(_dir, "suspect.exe");
        File.WriteAllText(sample, "payload");
        var otherPath = Path.Combine(_dir, "reused.exe");
        File.WriteAllText(otherPath, "other");
        var scanStartUtc = new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);

        using var engine = CreateMaliciousEngine();
        using var vm = new DeepScannerPageViewModel(
            ui: new AutoConfirmInteraction(),
            engine: engine);

        var row = await vm.ScanSingleFileAsync(sample, processId: 424242, processName: "suspect", processStartTimeUtc: scanStartUtc);
        Assert.NotNull(row);
        Assert.True(vm.CanKillSelectedProcess);

        var killed = false;

        // 1. Fail-closed when live MainModule path is unreadable.
        vm.ProcessLookupOverrideForTests = _ => (true, 424242, "suspect", null, scanStartUtc, () => killed = true);
        await vm.KillSelectedProcessCommand.ExecuteAsync(null);
        Assert.False(killed);
        Assert.Contains("fail-closed", vm.StatusMessage, StringComparison.OrdinalIgnoreCase);
        Assert.True(vm.CanKillSelectedProcess);

        // 2. Fail-closed when live executable path changed (PID reuse).
        vm.ProcessLookupOverrideForTests = _ => (true, 424242, "reused", otherPath, scanStartUtc, () => killed = true);
        await vm.KillSelectedProcessCommand.ExecuteAsync(null);
        Assert.False(killed);
        Assert.Contains("PID reuse", vm.StatusMessage, StringComparison.OrdinalIgnoreCase);

        // 3. Fail-closed when live StartTimeUtc changed (PID reuse).
        vm.ProcessLookupOverrideForTests = _ => (true, 424242, "suspect", sample, scanStartUtc.AddMinutes(5), () => killed = true);
        await vm.KillSelectedProcessCommand.ExecuteAsync(null);
        Assert.False(killed);
        Assert.Contains("PID reuse", vm.StatusMessage, StringComparison.OrdinalIgnoreCase);

        // 4. Fail-closed when live PID resolves to LockTier's own process.
        vm.ProcessLookupOverrideForTests = _ => (true, Environment.ProcessId, "locktier", sample, scanStartUtc, () => killed = true);
        await vm.KillSelectedProcessCommand.ExecuteAsync(null);
        Assert.False(killed);
        Assert.Contains("own process", vm.StatusMessage, StringComparison.OrdinalIgnoreCase);

        // 5. Succeeds when PID, path, and start time match, and refreshes CanKillSelectedProcess to false.
        vm.ProcessLookupOverrideForTests = _ => (true, 424242, "suspect", sample, scanStartUtc.AddSeconds(1), () => killed = true);
        await vm.KillSelectedProcessCommand.ExecuteAsync(null);
        Assert.True(killed);
        Assert.False(vm.CanKillSelectedProcess);
    }

    [Fact]
    public async Task DeepScannerPageViewModel_honors_enable_osv_and_quarantine_guards_and_vt_handler()
    {
        var sample = Path.Combine(_dir, "quarantine-me.exe");
        File.WriteAllText(sample, "payload");

        using var engine = CreateMaliciousEngine();
        using var vm = new DeepScannerPageViewModel(
            ui: new AutoConfirmInteraction(),
            engine: engine,
            quarantineHandler: path =>
            {
                File.Delete(path);
                return Task.FromResult((true, "Moved to Safe Quarantine Vault."));
            },
            vtHashLookupHandler: _ => Task.FromResult<string?>("3/72 engines flagged"));

        // EnableOsv = false skips dependency scan.
        vm.EnableOsv = false;
        await vm.ScanProjectDependenciesAsync(_dir);
        Assert.Contains("disabled", vm.StatusMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(vm.FilteredFindings);

        // VT hash check uses wired handler.
        var row = await vm.ScanSingleFileAsync(sample);
        Assert.NotNull(row);
        Assert.True(vm.CanQuarantineSelectedFile);

        await vm.CheckSelectedVirusTotalCommand.ExecuteAsync(null);
        Assert.Contains("3/72 engines flagged", vm.StatusMessage);

        // Quarantine runs handler, surfaces message, and refreshes CanQuarantineSelectedFile.
        await vm.QuarantineSelectedCommand.ExecuteAsync(null);
        Assert.Equal("Moved to Safe Quarantine Vault.", vm.StatusMessage);
        Assert.False(vm.CanQuarantineSelectedFile);

        // Protected system path cannot be quarantined.
        var protectedPath = OperatingSystem.IsWindows() ? @"C:\Windows\System32\cmd.exe" : "/bin/sh";
        if (File.Exists(protectedPath))
        {
            vm.SelectedFinding = DeepScanFindingRow.FromResult(new DeepScanResult
            {
                TargetKind = DeepScanTargetKind.File,
                Verdict = DeepScanVerdict.Suspicious,
                DisplayName = Path.GetFileName(protectedPath),
                TargetPath = protectedPath,
                Sha256 = new string('a', 64),
            });
            Assert.False(vm.CanQuarantineSelectedFile);
        }
    }

    [Fact]
    public async Task DeepScannerPageViewModel_concurrent_scan_does_not_clear_is_scanning_prematurely()
    {
        var first = Path.Combine(_dir, "first.exe");
        var second = Path.Combine(_dir, "second.exe");
        File.WriteAllText(first, "one");
        File.WriteAllText(second, "two");

        var firstStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowSecondFinish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        using var engine = new DeepFileScannerEngine(
            nsrlClient: new CirclNsrlClient(isOfflineCheck: () => true),
            osAvCorroborator: new OsAvCorroborator(
                runner: (_, _, _) => Task.FromResult((0, "clean", "")),
                defenderPathResolver: () => null,
                clamPathResolver: () => null),
            neuralScanOverride: async (path, _, ct) =>
            {
                if (path.EndsWith("first.exe", StringComparison.OrdinalIgnoreCase))
                {
                    firstStarted.TrySetResult();
                    await Task.Delay(TimeSpan.FromSeconds(10), ct);
                }
                else
                {
                    await allowSecondFinish.Task.WaitAsync(ct);
                }

                return null;
            },
            signatureCheckOverride: _ => false);

        using var vm = new DeepScannerPageViewModel(engine: engine);

        var task1 = vm.ScanSingleFileAsync(first);
        await firstStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(vm.IsScanning);

        // Start second scan while first is still running -> first gets cancelled, IsScanning MUST stay true!
        var task2 = vm.ScanSingleFileAsync(second);
        var result1 = await task1;
        Assert.Null(result1);
        Assert.True(vm.IsScanning);

        allowSecondFinish.TrySetResult();
        var result2 = await task2;
        Assert.NotNull(result2);
        Assert.False(vm.IsScanning);
    }

    [Fact]
    public void DeepScannerView_attaches_drag_drop_on_root_grid_and_stacks_with_proportional_rows_below_1040px()
    {
        TestAppBuilder.RunOnUiThread(() =>
        {
            using var vm = new DeepScannerPageViewModel();
            var view = new DeepScannerView { DataContext = vm };
            var window = new Window { Width = 900, Height = 700, Content = view };
            window.Show();
            Dispatcher.UIThread.RunJobs();

            var rootGrid = view.FindControl<Grid>("DeepScannerRootGrid");
            Assert.NotNull(rootGrid);
            Assert.True(DragDrop.GetAllowDrop(rootGrid!));

            var masterDetail = view.FindControl<Grid>("MasterDetailGrid");
            Assert.NotNull(masterDetail);
            Assert.Equal(3, masterDetail!.RowDefinitions.Count);
            Assert.Equal(GridUnitType.Star, masterDetail.RowDefinitions[0].Height.GridUnitType);
            Assert.Equal(GridUnitType.Star, masterDetail.RowDefinitions[2].Height.GridUnitType);
            Assert.Equal(1.1, masterDetail.RowDefinitions[2].Height.Value, precision: 2);

            window.Close();
        });
    }

    [Fact]
    public async Task SecurityPageViewModel_organizes_integrations_into_two_subtabs_shows_relays_and_opens_deep_scanner()
    {
        var opened = false;
        using var vm = new SecurityPageViewModel(
            new NullUserInteraction(),
            new UnsupportedSecurityDialogs(),
            new UnsupportedApiKeyProtector(),
            new LocalStubTimerFactory(),
            new UnsupportedShellActions());

        vm.AttachOpenDeepScanner(() => opened = true);

        Assert.True(vm.IsModulesTab);
        Assert.False(vm.IsFeedsTab);
        Assert.DoesNotContain(vm.Modules, m => m.Name == "File scanning");
        Assert.Contains(vm.Modules, m => m.Name == "Blackbox" && m.IsIntegrationsTabModule);
        Assert.Contains(vm.Modules, m => m.Name == "OriginTrail DKG" && m.IsIntegrationsTabModule);
        Assert.Contains("Deep Scanner", vm.SecurityStatusText);
        Assert.False(string.IsNullOrWhiteSpace(vm.ReputationDetail));

        // VT lookup when unconfigured returns guidance text.
        var vtMsg = await vm.LookupHashOnVirusTotalAsync(new string('a', 64));
        Assert.NotNull(vtMsg);
        Assert.Contains("VirusTotal", vtMsg, StringComparison.OrdinalIgnoreCase);

        vm.ShowFeedsTabCommand.Execute(null);
        Assert.False(vm.IsModulesTab);
        Assert.True(vm.IsFeedsTab);
        Assert.Contains("YARA-X", vm.YaraForgeStatusText);
        Assert.Contains("0 MB idle", vm.Ember2024StatusText);

        vm.OpenDeepScannerCommand.Execute(null);
        Assert.True(opened);
    }

    [Fact]
    public void ThreatShieldPageViewModel_exposes_allow_benign_hash_and_tuple_quarantine()
    {
        var store = new LocalQuarantineStore(_dir);
        using var vm = new ThreatShieldPageViewModel(quarantineStore: store);

        var hash = new string('b', 64);
        Assert.False(vm.IsAllowedBenignHash(hash));
        vm.AllowBenignHash(hash, "my-tool.exe");
        Assert.True(vm.IsAllowedBenignHash(hash));

        var missing = vm.TryQuarantineExternalFile(Path.Combine(_dir, "does-not-exist.exe"));
        Assert.False(missing.Success);
        Assert.False(string.IsNullOrWhiteSpace(missing.Message));
    }

    [Fact]
    public async Task DeepScannerPageViewModel_hashless_finding_disables_benign_and_vt_and_json_copy_uses_string_enums_and_catches_errors()
    {
        var copied = new List<string>();
        var throwOnCopy = false;
        var ui = new RecordingInteraction(text =>
        {
            if (throwOnCopy)
            {
                throw new InvalidOperationException("clipboard unavailable");
            }

            copied.Add(text);
        });

        using var vm = new DeepScannerPageViewModel(
            ui: ui,
            vtHashLookupHandler: _ => Task.FromResult<string?>("0/72"));

        // Hashless OSV dependency finding: CanMarkSelectedBenign and CanCheckSelectedVirusTotal must be false.
        vm.SelectedFinding = DeepScanFindingRow.FromResult(new DeepScanResult
        {
            TargetKind = DeepScanTargetKind.Dependency,
            Verdict = DeepScanVerdict.Vulnerable,
            DisplayName = "lodash@4.17.20",
            TargetPath = Path.Combine(_dir, "package-lock.json"),
            Sha256 = string.Empty,
        });

        Assert.False(vm.CanMarkSelectedBenign);
        Assert.False(vm.CanCheckSelectedVirusTotal);

        await vm.CheckSelectedVirusTotalCommand.ExecuteAsync(null);
        Assert.Contains("SHA-256", vm.StatusMessage, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("API key", vm.StatusMessage, StringComparison.OrdinalIgnoreCase);

        // JSON report uses string enum names ("Vulnerable", "Dependency").
        await vm.CopySelectedJsonReportCommand.ExecuteAsync(null);
        Assert.Single(copied);
        Assert.Contains("\"Vulnerable\"", copied[0]);
        Assert.Contains("\"Dependency\"", copied[0]);

        // Clipboard failure is caught and reported in StatusMessage.
        throwOnCopy = true;
        await vm.CopySelectedJsonReportCommand.ExecuteAsync(null);
        Assert.Contains("clipboard unavailable", vm.StatusMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DeepScannerPageViewModel_handle_dropped_paths_stops_remaining_items_on_cancellation()
    {
        var first = Path.Combine(_dir, "drop1.exe");
        var second = Path.Combine(_dir, "drop2.exe");
        File.WriteAllText(first, "one");
        File.WriteAllText(second, "two");

        var scannedPaths = new List<string>();
        var firstStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        using var engine = new DeepFileScannerEngine(
            nsrlClient: new CirclNsrlClient(isOfflineCheck: () => true),
            osAvCorroborator: new OsAvCorroborator(
                runner: (_, _, _) => Task.FromResult((0, "clean", "")),
                defenderPathResolver: () => null,
                clamPathResolver: () => null),
            neuralScanOverride: async (path, _, ct) =>
            {
                scannedPaths.Add(path);
                if (path.EndsWith("drop1.exe", StringComparison.OrdinalIgnoreCase))
                {
                    firstStarted.TrySetResult();
                    await Task.Delay(TimeSpan.FromSeconds(10), ct);
                }

                return null;
            },
            signatureCheckOverride: _ => false);

        using var vm = new DeepScannerPageViewModel(engine: engine);

        var dropTask = vm.HandleDroppedPathsAsync([first, second]);
        await firstStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        vm.StopScanCommand.Execute(null);
        await dropTask;

        Assert.Single(scannedPaths);
        Assert.EndsWith("drop1.exe", scannedPaths[0], StringComparison.OrdinalIgnoreCase);
        Assert.False(vm.IsScanning);
    }

    [Fact]
    public void SecurityPageViewModel_probes_yara_rules_and_macos_application_support_and_uses_integrations_tab_modules_for_status()
    {
        using var vm = new SecurityPageViewModel(
            new NullUserInteraction(),
            new UnsupportedSecurityDialogs(),
            new UnsupportedApiKeyProtector(),
            new LocalStubTimerFactory(),
            new UnsupportedShellActions());

        // 1. yara-rules directory under LocalAppData\LockTier is detected.
        var fakeLocalAppData = Path.Combine(_dir, "localappdata");
        var yaraRulesDir = Path.Combine(fakeLocalAppData, "LockTier", "yara-rules");
        Directory.CreateDirectory(yaraRulesDir);
        File.WriteAllText(Path.Combine(yaraRulesDir, "core.yar"), "rule test { condition: true }");

        Assert.True(vm.HasLocalYaraBundle(localAppDataOverride: fakeLocalAppData, homeOverride: _dir, isMacOsOverride: false));

        // 2. macOS ~/Library/Application Support/LockTier/yara-rules and scanner/ember2024/ember2024.onnx are detected.
        var fakeHome = Path.Combine(_dir, "mac-home");
        var macYaraDir = Path.Combine(fakeHome, "Library", "Application Support", "LockTier", "yara-rules");
        var macEmberDir = Path.Combine(fakeHome, "Library", "Application Support", "LockTier", "scanner", "ember2024");
        Directory.CreateDirectory(macYaraDir);
        Directory.CreateDirectory(macEmberDir);
        File.WriteAllText(Path.Combine(macYaraDir, "forge.yara"), "rule mac_test { condition: true }");
        File.WriteAllText(Path.Combine(macEmberDir, "ember2024.onnx"), "fake-onnx");

        var emptyLocalAppData = Path.Combine(_dir, "empty-local");
        Assert.True(vm.HasLocalYaraBundle(localAppDataOverride: emptyLocalAppData, homeOverride: fakeHome, isMacOsOverride: true));
        Assert.True(vm.HasLocalEmberBundle(localAppDataOverride: emptyLocalAppData, homeOverride: fakeHome, isMacOsOverride: true));

        // 3. SecurityStatusTitle/IsSecurityConnected/SecurityStatusBadge reflect IsIntegrationsTabModule (e.g. Blackbox).
        vm.Modules.Clear();
        vm.Modules.Add(new SecurityModule("Blackbox", "CONNECTED", "running", "B", IsConnected: true));
        Assert.True(vm.IsSecurityConnected);
        Assert.Equal("CONNECTED", vm.SecurityStatusBadge);
        Assert.Contains("1 integration connected", vm.SecurityStatusTitle);

        // 4. HasInstallStatus tracks InstallStatusText.
        Assert.False(vm.HasInstallStatus);
        vm.InstallStatusText = "Installing prerequisites...";
        Assert.True(vm.HasInstallStatus);
    }

    private sealed class RecordingInteraction(Action<string> onCopy) : IUserInteraction
    {
        public Task<bool> ConfirmAsync(string title, string message, string confirmLabel, bool destructive, CancellationToken cancellationToken) => Task.FromResult(true);
        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task ShowDocumentAsync(string title, string document, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task<string?> PickSaveFileAsync(string suggestedFileName, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickOpenFileAsync(string title, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task CopyTextAsync(string text, CancellationToken cancellationToken)
        {
            onCopy(text);
            return Task.CompletedTask;
        }
        public Task OpenExternalAsync(string url, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    [Fact]
    public async Task DeepScannerPageViewModel_clear_results_empties_findings_and_resets_filters()
    {
        var sample = Path.Combine(_dir, "sample.bin");
        File.WriteAllText(sample, "test-content");

        using var engine = CreateMaliciousEngine();
        using var vm = new DeepScannerPageViewModel(engine: engine);

        Assert.False(vm.CanClearFindings);
        var row = await vm.ScanSingleFileAsync(sample);
        Assert.NotNull(row);
        Assert.Single(vm.FilteredFindings);
        Assert.True(vm.CanClearFindings);
        Assert.Contains("1/1", vm.FindingsHeaderText, StringComparison.Ordinal);

        vm.SearchQuery = "sample";
        vm.SetVerdictFilterCommand.Execute("Malicious");
        vm.ClearResultsCommand.Execute(null);

        Assert.Empty(vm.FilteredFindings);
        Assert.Null(vm.SelectedFinding);
        Assert.False(vm.HasFindings);
        Assert.True(vm.HasNoFindings);
        Assert.False(vm.CanClearFindings);
        Assert.Equal(string.Empty, vm.SearchQuery);
        Assert.Equal("All", vm.VerdictFilter);
    }

    private static DeepFileScannerEngine CreateMaliciousEngine() => new(
        nsrlClient: new CirclNsrlClient(isOfflineCheck: () => true),
        osAvCorroborator: new OsAvCorroborator(
            runner: (_, _, _) => Task.FromResult((0, "clean", "")),
            defenderPathResolver: () => null,
            clamPathResolver: () => null),
        neuralScanOverride: (_, _, _) => Task.FromResult<NeuralStaticScanResult?>(new NeuralStaticScanResult(
            true, new string('e', 64), 12, "pe",
            [new YaraMatchInfo("LockTier_Test_EICAR", "default", ["test"])],
            "built-in", 0.91f, "ember-2024.1", false, 6.2f, 6.2f, false,
            ["Suspicious API/symbols: VirtualAllocEx"], true, false, true)),
        signatureCheckOverride: _ => false);

    private sealed class AutoConfirmInteraction : IUserInteraction
    {
        public Task<bool> ConfirmAsync(string title, string message, string confirmLabel, bool destructive, CancellationToken cancellationToken) =>
            Task.FromResult(true);
        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task ShowDocumentAsync(string title, string document, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task<string?> PickSaveFileAsync(string suggestedFileName, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickOpenFileAsync(string title, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task CopyTextAsync(string text, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task OpenExternalAsync(string url, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class LocalStubTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new LocalStubTimer();
    }

    private sealed class LocalStubTimer : IUiTimer
    {
        public event EventHandler? Tick { add { } remove { } }
        public TimeSpan Interval { get; set; }
        public bool IsEnabled { get; private set; }
        public void Start() => IsEnabled = true;
        public void Stop() => IsEnabled = false;
        public void StopTimer() => IsEnabled = false;
        public void Dispose() { }
    }
}
