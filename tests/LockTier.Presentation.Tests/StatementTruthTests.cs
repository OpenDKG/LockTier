// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

/// <summary>
/// Presentation-level statement-truth guards ensuring in-app copy, setup profile catalog,
/// deployment kits, and repository documentation remain aligned with implemented behavior.
/// </summary>
public sealed class StatementTruthTests
{
    [Fact]
    public void AboutLockTierView_does_not_claim_privacy_shield_submits_domains_or_uses_pf()
    {
        var about = Read("src", "LockTier.UI.Avalonia", "Views", "AboutLockTierView.axaml");

        Assert.DoesNotContain("submits deduplicated flags", about, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("pf enforcement", about, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("LockTierFilter / NetworkExtension", about, StringComparison.Ordinal);
        Assert.Contains("328,900+", about, StringComparison.Ordinal);
    }

    [Fact]
    public void PlansAndPricing_links_and_activation_path_are_current()
    {
        var vm = Read("src", "LockTier.UI.Avalonia", "PlansAndPricingPageViewModel.cs");
        var view = Read("src", "LockTier.UI.Avalonia", "Views", "PlansAndPricingView.axaml");

        Assert.Contains("https://opendkg.org/locktier/enterprise.html#plans", vm, StringComparison.Ordinal);
        Assert.DoesNotContain("https://opendkg.org/locktier#pricing", vm, StringComparison.Ordinal);
        Assert.Contains("Enterprise → License &amp; Fleet", view, StringComparison.Ordinal);
        Assert.DoesNotContain("Enterprise → Overview", view, StringComparison.Ordinal);
    }

    [Fact]
    public void SupportView_and_ViewModel_reflect_4_modes_mini_default_12_harnesses_and_platform_os_name()
    {
        var view = Read("src", "LockTier.UI.Avalonia", "Views", "SupportView.axaml");
        var vm = Read("src", "LockTier.UI.Avalonia", "SupportPageViewModel.cs");

        Assert.DoesNotContain("Simple Mode (default)", view, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Mini Mode (default)", view, StringComparison.Ordinal);
        Assert.Contains("Nano Mode", view, StringComparison.Ordinal);
        Assert.Contains("328,900+", view, StringComparison.Ordinal);
        Assert.DoesNotContain("307,000+", view, StringComparison.Ordinal);
        Assert.Contains("T3 Code", view, StringComparison.Ordinal);
        Assert.Contains("Devin Desktop", view, StringComparison.Ordinal);
        Assert.Contains("Dual-Specialist", view, StringComparison.Ordinal);
        Assert.Contains("6 Surfaces", view, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Allow Script SHA-256", view, StringComparison.Ordinal);

        Assert.Contains("PlatformText.OsName", vm, StringComparison.Ordinal);
        Assert.DoesNotContain("\"Windows could not open the link.\"", vm, StringComparison.Ordinal);
        Assert.Contains("T3 Code", vm, StringComparison.Ordinal);
        Assert.Contains("Devin Desktop", vm, StringComparison.Ordinal);
    }

    [Fact]
    public void SetupProfileCatalog_uses_enterprise_flag_and_no_stale_brand_names()
    {
        var catalog = Read("src", "LockTier.Setup", "SetupProfileCatalog.cs");

        Assert.Contains("--enterprise", catalog, StringComparison.Ordinal);
        Assert.DoesNotContain("--profile enterprise", catalog, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Axiom", catalog, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("SetupInstallMode.AiOnly", catalog, StringComparison.Ordinal);
    }

    [Fact]
    public void ShieldsManifest_and_SettingsView_have_no_stale_copy()
    {
        var manifest = Read("src", "LockTier.Presentation", "Resources", "shields-manifest.json");
        var settings = Read("src", "LockTier.UI.Avalonia", "Views", "SettingsView.axaml");

        Assert.DoesNotContain("Axiom", manifest, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("DKG, Blackbox, Neural AI", settings, StringComparison.Ordinal);
    }

    [Fact]
    public void Repo_docs_and_EnterpriseDeploymentKit_use_real_flags_paths_and_labels()
    {
        var readme = Read("README.md");
        var entDoc = Read("docs", "ENTERPRISE_DEPLOYMENT.md");
        var capDoc = Read("docs", "LOCKTIER_CAPABILITIES_CATALOG.md");
        var cliDoc = Read("docs", "CLI_AND_GATEWAY.md");
        var aiPrivDoc = Read("docs", "AI_HARNESS_PRIVACY.md");
        var privDoc = Read("docs", "PRIVACY_SHIELD.md");
        var kitGen = Read("src", "LockTier.Presentation", "EnterpriseDeploymentKitGenerator.cs");

        Assert.DoesNotContain("--profile enterprise", readme, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("--profile enterprise", entDoc, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("--profile enterprise", capDoc, StringComparison.OrdinalIgnoreCase);

        Assert.DoesNotContain("locktier gateway --profile ai-only", readme, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("locktier gateway --profile ai-only", cliDoc, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("locktier gateway --profile ai-only", aiPrivDoc, StringComparison.OrdinalIgnoreCase);

        Assert.Contains("system/com.locktier.service", entDoc, StringComparison.Ordinal);
        Assert.DoesNotContain("system/org.opendkg.locktierd", entDoc, StringComparison.Ordinal);
        Assert.Contains(@"C:\Program Files\LockTier\Service\LockTier.Service.exe", entDoc, StringComparison.Ordinal);
        Assert.DoesNotContain("-26-osx-arm64-adhoc.zip", kitGen, StringComparison.Ordinal);

        Assert.Contains("LockTierFilter / NetworkExtension", readme, StringComparison.Ordinal);
        Assert.Contains("Save filter changes", privDoc, StringComparison.Ordinal);
        Assert.Contains("Block DoT/DoQ (port 853)", privDoc, StringComparison.Ordinal);
    }

    private static string Read(params string[] parts)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "PRIVACY.md")))
        {
            directory = directory.Parent;
        }

        Assert.NotNull(directory);
        return File.ReadAllText(Path.Combine([directory.FullName, .. parts]));
    }
}
