// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using LockTier.Core;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class Wave3CraAndPackagingTests
{
    [Fact]
    public void InstallProfileStore_supports_ai_only_profile_disabling_os_firewall_and_dns()
    {
        Assert.Equal(InstallProfileStore.AiOnlyProfile, InstallProfileStore.NormalizeProfileName("ai-only"));
        Assert.Equal(InstallProfileStore.AiOnlyProfile, InstallProfileStore.NormalizeProfileName("ai-devsecops"));

        var snap = new InstallProfileSnapshot(
            InstallProfileStore.AiOnlyProfile,
            AgentHooksInstalled: true,
            NeuralEnabled: true,
            IsEnterprise: false);

        Assert.True(snap.IsAiOnly);
        Assert.True(snap.IsOsFirewallAndDnsDisabled);
        Assert.Contains("AI-Only", snap.DisplayName, StringComparison.OrdinalIgnoreCase);

        var full = new InstallProfileSnapshot(
            InstallProfileStore.FullProfile,
            AgentHooksInstalled: true,
            NeuralEnabled: true,
            IsEnterprise: false);
        Assert.False(full.IsAiOnly);
        Assert.False(full.IsOsFirewallAndDnsDisabled);
    }

    [Fact]
    public void EnterpriseManagedPolicy_ai_only_deployment_profile_disables_os_firewall_and_dns_locks()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "locktier-cra-policy-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var policyPath = Path.Combine(tempDir, "managed-policy.json");
            File.WriteAllText(
                policyPath,
                """
                {
                  "deploymentProfile": "ai-only",
                  "lockProtectionOn": true,
                  "lockPrivacyShieldOn": true,
                  "forceNeuralGuardOn": true,
                  "forceOutboundPiiDlp": true
                }
                """,
                Encoding.UTF8);

            var license = new LockTierLicenseInfo(
                IsValid: true,
                Organization: "Acme EU",
                Tier: "enterprise",
                Seats: 100,
                ExpiresUtc: DateTimeOffset.UtcNow.AddYears(1),
                Features: ["managed-policy", "mdm-policy"],
                StatusMessage: "Active",
                LicenseId: "LIC-EU-1");

            var policy = EnterpriseManagedPolicy.Load(license, policyPath);
            Assert.True(policy.IsEnforced);
            Assert.True(policy.IsAiOnlyDeployment);
            Assert.False(policy.LockProtectionOn);
            Assert.False(policy.LockPrivacyShieldOn);
            Assert.True(policy.ForceNeuralGuardOn);
            Assert.True(policy.ForceOutboundPiiDlp);

            // Adversarial: invalid deploymentProfile fails closed
            var badPath = Path.Combine(tempDir, "bad-policy.json");
            File.WriteAllText(badPath, """{ "deploymentProfile": "bypass-all" }""", Encoding.UTF8);
            var badPolicy = EnterpriseManagedPolicy.Load(license, badPath);
            Assert.True(badPolicy.IsEnforced);
            Assert.False(badPolicy.IsAiOnlyDeployment);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Gateway_remote_auth_token_validator_requires_32_chars_and_high_entropy()
    {
        Assert.False(LockTier.Cli.CliOutputSanitizer.IsHighEntropyAuthToken(null));
        Assert.False(LockTier.Cli.CliOutputSanitizer.IsHighEntropyAuthToken("short-token"));
        Assert.False(LockTier.Cli.CliOutputSanitizer.IsHighEntropyAuthToken(new string('a', 40)));
        Assert.False(LockTier.Cli.CliOutputSanitizer.IsHighEntropyAuthToken("01234567890123456789012345678901"));
        Assert.True(LockTier.Cli.CliOutputSanitizer.IsHighEntropyAuthToken("Lt9kQ2xP7mN4vR8wZ1cF6bH3jD5sY0aE"));
    }
}
