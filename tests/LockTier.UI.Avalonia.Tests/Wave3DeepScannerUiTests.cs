// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Presentation;
using LockTier.Presentation.Scanning;
using LockTier.UI.Avalonia.Controls;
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
    public async Task DeepScannerPageViewModel_selects_finding_filters_and_removes_on_mark_benign()
    {
        var sample = Path.Combine(_dir, "sample.exe");
        File.WriteAllText(sample, "test payload");

        var allowlisted = new List<string>();
        using var engine = new DeepFileScannerEngine(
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

        using var vm = new DeepScannerPageViewModel(
            engine: engine,
            allowBenignSha256Handler: sha => allowlisted.Add(sha),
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
    }

    [Fact]
    public void SecurityPageViewModel_organizes_integrations_into_two_subtabs_and_opens_deep_scanner()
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

        vm.ShowFeedsTabCommand.Execute(null);
        Assert.False(vm.IsModulesTab);
        Assert.True(vm.IsFeedsTab);
        Assert.Contains("YARA-X", vm.YaraForgeStatusText);
        Assert.Contains("0 MB idle", vm.Ember2024StatusText);

        vm.OpenDeepScannerCommand.Execute(null);
        Assert.True(opened);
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
