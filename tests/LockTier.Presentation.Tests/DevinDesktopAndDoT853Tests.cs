// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using LockTier.Contracts.Privacy;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class DevinDesktopAndDoT853Tests : IDisposable
{
    private readonly string _root =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-devin-dot-{Guid.NewGuid():N}")).FullName;

    public void Dispose()
    {
        try { if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true); } catch { }
    }

    [Fact]
    public void Devin_desktop_is_detected_alongside_windsurf_and_api_devin_ai_stays_protected()
    {
        var userProfile = Directory.CreateDirectory(Path.Combine(_root, "user")).FullName;
        var localApp = Directory.CreateDirectory(Path.Combine(_root, "local")).FullName;
        Directory.CreateDirectory(Path.Combine(userProfile, ".devin"));

        var wp = new WindsurfProtection(userProfile, localApp);
        Assert.True(wp.IsDevinDesktopDetected);
        Assert.True(wp.IsWindsurfDetected);

        var catalog = new[]
        {
            new PrivacyShieldStoredRule("api.devin.ai", "hagezi-pro", PrivacyCategory.Tracking, DateTimeOffset.UtcNow),
            new PrivacyShieldStoredRule("devin.ai", "hagezi-pro", PrivacyCategory.Tracking, DateTimeOffset.UtcNow),
        };
        var policy = PrivacyShieldPolicy.Create(
            new PrivacyShieldSettings
            {
                Enabled = true,
                Profile = PrivacyShieldProfile.Strict,
                Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Strict),
                EnabledSourceIds = ["hagezi-pro"],
            },
            catalog);

        Assert.False(policy.Evaluate("api.devin.ai").Blocked);
        Assert.False(policy.Evaluate("devin.ai").Blocked);
    }

    [Fact]
    public void BlockEncryptedDnsBypass_defaults_true_for_Strict_and_false_for_Balanced()
    {
        Assert.True(PrivacyShieldCategories.DefaultBlockEncryptedDnsBypass(PrivacyShieldProfile.Strict));
        Assert.False(PrivacyShieldCategories.DefaultBlockEncryptedDnsBypass(PrivacyShieldProfile.Balanced));
        Assert.False(PrivacyShieldCategories.DefaultBlockEncryptedDnsBypass(PrivacyShieldProfile.Basic));
    }
}
