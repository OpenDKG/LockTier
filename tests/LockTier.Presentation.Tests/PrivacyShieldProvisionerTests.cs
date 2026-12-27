// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using LockTier.Contracts.Community;
using LockTier.Contracts.Privacy;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class PrivacyShieldProvisionerTests
{
    [Fact]
    public void Complete_profile_uses_balanced_default_with_hagezi_native_winoffice_opt_in()
    {
        var settings = PrivacyShieldProvisioner.CompleteProfileSettings();

        Assert.True(settings.Enabled);
        Assert.Equal(PrivacyShieldProfile.Balanced, settings.Profile);
        Assert.True(settings.Categories.HasFlag(PrivacyCategory.Ads));
        Assert.True(settings.Categories.HasFlag(PrivacyCategory.Tracking));
        Assert.True(settings.Categories.HasFlag(PrivacyCategory.Malware));
        Assert.True(settings.Categories.HasFlag(PrivacyCategory.Phishing));
        Assert.True(settings.Categories.HasFlag(PrivacyCategory.Custom));
        Assert.Equal(PrivacyShieldSourceCatalog.All.Count - 1, settings.EnabledSourceIds.Count);
        Assert.DoesNotContain("hagezi-native-winoffice", settings.EnabledSourceIds);
        Assert.Contains("urlhaus-domains", settings.EnabledSourceIds);
        Assert.Contains("cert-pl-domains", settings.EnabledSourceIds);
        Assert.Contains("phishing-database", settings.EnabledSourceIds);
        Assert.DoesNotContain("threatfox-domains", settings.EnabledSourceIds);
        Assert.Equal(53, settings.Port);
        Assert.Equal(PrivacyShieldPolicy.DefaultDohUpstream, settings.UpstreamDns);
        Assert.True(settings.EncryptDnsViaDoh);
        Assert.True(settings.AutoPointAdapterDns);
        Assert.True(settings.AutoUpdateSources);
        Assert.Equal(24, settings.AutoUpdateIntervalHours);
    }

    [Fact]
    public void WriteSettings_creates_files_the_service_reads()
    {
        var root = Path.Combine(Path.GetTempPath(), $"locktier-privacy-{Guid.NewGuid():N}");
        try
        {
            PrivacyShieldProvisioner.WriteSettings(root);

            var shield = File.ReadAllText(Path.Combine(root, "LockTier", "privacy-shield.json"));
            var feed = File.ReadAllText(Path.Combine(root, "LockTier", "community-feed.json"));

            Assert.True(PrivacyShieldProvisioner.IsCompleteProfile(shield));
            Assert.Contains("locktier://starter", feed, StringComparison.Ordinal);
            Assert.Contains(CommunityFeedCatalog.RecommendedBundleUrl, feed, StringComparison.Ordinal);
            Assert.Contains("\"enabled\": true", feed, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Theory]
    [InlineData("", false)]
    [InlineData("{}", false)]
    [InlineData("""{"enabled":true,"profile":0,"enabledSourceIds":["x"]}""", false)]
    [InlineData("""{"enabled":true,"profile":1,"enabledSourceIds":["x"]}""", true)]
    [InlineData("""{"enabled":true,"profile":2,"enabledSourceIds":["x"]}""", true)]
    [InlineData("""{"enabled":false,"profile":2,"enabledSourceIds":["x"]}""", false)]
    public void IsCompleteProfile_requires_balanced_or_strict_enabled_with_sources(string json, bool expected)
    {
        Assert.Equal(expected, PrivacyShieldProvisioner.IsCompleteProfile(json));
    }

    [Fact]
    public void ApplySeamlessDefaultsIfUnconfigured_upgrades_empty_enabled_request_and_preserves_custom_selection()
    {
        var unconfigured = new PrivacyShieldSettings { Enabled = true };
        var upgraded = PrivacyShieldProvisioner.ApplySeamlessDefaultsIfUnconfigured(unconfigured);

        Assert.True(upgraded.Enabled);
        Assert.Equal(PrivacyShieldProfile.Balanced, upgraded.Profile);
        Assert.True(upgraded.Categories.HasFlag(PrivacyCategory.Malware));
        Assert.True(upgraded.Categories.HasFlag(PrivacyCategory.Phishing));
        Assert.Equal(PrivacyShieldSourceCatalog.All.Count - 1, upgraded.EnabledSourceIds.Count);
        Assert.DoesNotContain("hagezi-native-winoffice", upgraded.EnabledSourceIds);
        Assert.True(upgraded.AutoPointAdapterDns);
        Assert.True(upgraded.AutoUpdateSources);
        Assert.True(upgraded.EncryptDnsViaDoh);
        Assert.Equal(PrivacyShieldPolicy.DefaultDohUpstream, upgraded.UpstreamDns);

        var custom = new PrivacyShieldSettings
        {
            Enabled = true,
            Profile = PrivacyShieldProfile.Balanced,
            EnabledSourceIds = ["hagezi-pro"],
            AutoPointAdapterDns = false,
        };
        var preserved = PrivacyShieldProvisioner.ApplySeamlessDefaultsIfUnconfigured(custom);
        Assert.Equal(PrivacyShieldProfile.Balanced, preserved.Profile);
        Assert.Equal(["hagezi-pro"], preserved.EnabledSourceIds);
        Assert.False(preserved.AutoPointAdapterDns);

        var disabled = new PrivacyShieldSettings { Enabled = false };
        Assert.Same(disabled, PrivacyShieldProvisioner.ApplySeamlessDefaultsIfUnconfigured(disabled));
    }
}
