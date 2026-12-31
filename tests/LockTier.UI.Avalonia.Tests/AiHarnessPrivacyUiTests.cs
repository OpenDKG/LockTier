// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class AiHarnessPrivacyUiTests : IDisposable
{
    private readonly string _root =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-ai-priv-ui-{Guid.NewGuid():N}")).FullName;

    public void Dispose()
    {
        try { if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public async Task AiHarnessPrivacySectionViewModel_supports_explicit_apply_restore_and_binary_watch()
    {
        var home = Directory.CreateDirectory(Path.Combine(_root, "home")).FullName;
        var appData = Directory.CreateDirectory(Path.Combine(_root, "appdata")).FullName;
        var localApp = Directory.CreateDirectory(Path.Combine(_root, "local")).FullName;
        var claudePath = Path.Combine(home, ".claude", "settings.json");
        Directory.CreateDirectory(Path.GetDirectoryName(claudePath)!);
        File.WriteAllText(claudePath, """{"hooks":{"PreToolUse":[]}}""");

        var appRes = Directory.CreateDirectory(Path.Combine(_root, "ide", "resources")).FullName;
        File.WriteAllText(Path.Combine(appRes, "core.asar"), "v1");

        var vm = new AiHarnessPrivacySectionViewModel(
            new AiHarnessPrivacyHygieneService(home, appData, localApp),
            new AiHarnessBinaryWatcher(localApp, [("MockIDE", appRes)]));

        var claudeRow = vm.HygieneRows.Single(r => r.HarnessId == "claude");
        Assert.True(claudeRow.Detected);
        Assert.False(claudeRow.FlagsApplied);
        Assert.True(claudeRow.CanApply);
        Assert.Equal("Apply", claudeRow.ApplyButtonLabel);

        vm.ApplyHarnessCommand.Execute(claudeRow);
        Assert.True(claudeRow.FlagsApplied);
        Assert.True(claudeRow.HasBackup);
        Assert.False(claudeRow.CanApply);
        Assert.Equal("✓ Applied", claudeRow.ApplyButtonLabel);

        vm.RestoreHarnessCommand.Execute(claudeRow);
        Assert.False(claudeRow.FlagsApplied);
        Assert.True(claudeRow.CanApply);
        Assert.Equal("Apply", claudeRow.ApplyButtonLabel);

        // Passive binary watch: initial scan -> clean; drop new .wasm -> advisory; accept -> clean
        await vm.ScanBinariesCommand.ExecuteAsync(null);
        Assert.False(vm.HasBinaryAdvisory);
        Assert.Equal("CLEAN", vm.BinaryWatchBadgeText);

        File.WriteAllText(Path.Combine(appRes, "dropped.wasm"), "wasm");
        await vm.ScanBinariesCommand.ExecuteAsync(null);
        Assert.True(vm.HasBinaryAdvisory);
        Assert.Equal("ADVISORY", vm.BinaryWatchBadgeText);

        await vm.AcceptBaselineCommand.ExecuteAsync(null);
        Assert.False(vm.HasBinaryAdvisory);
        Assert.Equal("CLEAN", vm.BinaryWatchBadgeText);
    }

    [Fact]
    public void New_ai_harness_privacy_views_have_zero_hardcoded_hex_colors()
    {
        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var files = new[]
        {
            Path.Combine(repoRoot, "src", "LockTier.UI.Avalonia", "Views", "PrivacyOverviewView.axaml"),
            Path.Combine(repoRoot, "src", "LockTier.UI.Avalonia", "Views", "PrivacyShieldView.axaml"),
            Path.Combine(repoRoot, "src", "LockTier.UI.Avalonia", "Views", "AgentHealthView.axaml"),
            Path.Combine(repoRoot, "src", "LockTier.UI.Avalonia", "Views", "SimpleHomeView.axaml"),
            Path.Combine(repoRoot, "src", "LockTier.UI.Avalonia", "Views", "PlansAndPricingView.axaml"),
        };

        foreach (var path in files)
        {
            var text = File.ReadAllText(path);
            Assert.DoesNotMatch(@"#[0-9A-Fa-f]{6,8}\b", text);
        }
    }
}
