// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Privacy;
using Xunit;

namespace LockTier.Contracts.Tests;

public sealed class PrivacyShieldPolicyAiTelemetryTests
{
    [Theory]
    [InlineData("statsig.anthropic.com")]
    [InlineData("browser-intake-us5-datadoghq.com")]
    [InlineData("http-intake.logs.us5.datadoghq.com")]
    [InlineData("metrics.cursor.sh")]
    [InlineData("cursor-user-debugging-data.s3.us-east-1.amazonaws.com")]
    [InlineData("telemetry.individual.githubcopilot.com")]
    [InlineData("telemetry.business.githubcopilot.com")]
    [InlineData("telemetry.enterprise.githubcopilot.com")]
    [InlineData("copilot-telemetry.githubusercontent.com")]
    [InlineData("collector.github.com")]
    [InlineData("unleash.codeium.com")]
    [InlineData("default.exp-tas.com")]
    public void Balanced_and_Strict_block_curated_ai_telemetry_hosts_precisely(string domain)
    {
        var balanced = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            Enabled = true,
            Profile = PrivacyShieldProfile.Balanced,
            Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Balanced),
        });
        var strict = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            Enabled = true,
            Profile = PrivacyShieldProfile.Strict,
            Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Strict),
        });

        var d1 = balanced.Evaluate(domain);
        Assert.True(d1.Blocked, $"Balanced must block AI telemetry host '{domain}'.");
        Assert.Equal(PrivacyCategory.AiTelemetry, d1.Category);

        var d2 = strict.Evaluate(domain);
        Assert.True(d2.Blocked, $"Strict must block AI telemetry host '{domain}'.");
        Assert.Equal(PrivacyCategory.AiTelemetry, d2.Category);
    }

    [Theory]
    [InlineData("api.anthropic.com")]
    [InlineData("api.openai.com")]
    [InlineData("api.githubcopilot.com")]
    [InlineData("generativelanguage.googleapis.com")]
    [InlineData("models.dev")]
    [InlineData("opencode.ai")]
    [InlineData("server.codeium.com")]
    [InlineData("web-backend.codeium.com")]
    [InlineData("devin.ai")]
    [InlineData("api2.cursor.sh")]
    [InlineData("storage.googleapis.com")]
    [InlineData("play.googleapis.com")]
    public void Essential_ai_work_and_google_storage_domains_remain_allowed(string domain)
    {
        var catalog = new[]
        {
            new PrivacyShieldStoredRule(domain, "hagezi-pro", PrivacyCategory.Tracking, DateTimeOffset.UtcNow),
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

        var decision = policy.Evaluate(domain);
        if (domain is "storage.googleapis.com" or "play.googleapis.com")
        {
            // Zero-breakage invariant: LockTier starter rules must NEVER globally block these.
            var starterOnly = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
            {
                Enabled = true,
                Profile = PrivacyShieldProfile.Strict,
                Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Strict),
            });
            Assert.False(starterOnly.Evaluate(domain).Blocked, $"Starter rules must never block '{domain}'.");
            return;
        }

        Assert.False(decision.Blocked, $"Essential AI work domain '{domain}' must remain protected from 3P feeds.");
    }

    [Fact]
    public void User_allowlist_and_category_toggle_override_ai_telemetry()
    {
        var allowed = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            Enabled = true,
            Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Balanced),
            AllowedDomains = ["statsig.anthropic.com"],
        });
        Assert.False(allowed.Evaluate("statsig.anthropic.com").Blocked);
        Assert.True(allowed.Evaluate("metrics.cursor.sh").Blocked);

        var disabledCat = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            Enabled = true,
            Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Balanced) & ~PrivacyCategory.AiTelemetry,
        });
        Assert.False(disabledCat.Evaluate("statsig.anthropic.com").Blocked);
        Assert.False(disabledCat.Evaluate("metrics.cursor.sh").Blocked);
        Assert.Equal("AI Telemetry", PrivacyShieldCategories.Label(PrivacyCategory.AiTelemetry));
    }
}
