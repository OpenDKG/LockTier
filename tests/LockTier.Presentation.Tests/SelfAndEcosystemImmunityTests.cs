// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Privacy;
using LockTier.Core.Protection;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class SelfAndEcosystemImmunityTests
{
    [Fact]
    public void IsOwnLockTierBinary_accepts_current_pid_and_base_dir_binaries_and_rejects_temp_or_userdata_spoofs()
    {
        Assert.True(ProtectedProcesses.IsOwnLockTierBinary(null, Environment.ProcessId));
        Assert.True(ProtectedProcesses.IsOwnLockTierBinary(Path.Combine(AppContext.BaseDirectory, "LockTier.Desktop.exe")));
        Assert.True(ProtectedProcesses.IsOwnLockTierBinary(Path.Combine(AppContext.BaseDirectory, "locktier-neurald.exe")));
        Assert.True(ProtectedProcesses.IsOwnLockTierBinary(Path.Combine(AppContext.BaseDirectory, "locktier.exe")));
        Assert.True(ProtectedProcesses.IsOwnLockTierBinary(Path.Combine(AppContext.BaseDirectory, "membridged.exe")));

        // Adversarial TP retention: bare filename or Temp/Downloads/user-data spoofs MUST return false.
        Assert.False(ProtectedProcesses.IsOwnLockTierBinary("LockTier.Desktop.exe"));
        Assert.False(ProtectedProcesses.IsOwnLockTierBinary(Path.Combine(Path.GetTempPath(), "LockTier.Desktop.exe")));
        Assert.False(ProtectedProcesses.IsOwnLockTierBinary(Path.Combine(AppContext.BaseDirectory, "evil-dropper.exe")));

        if (OperatingSystem.IsWindows())
        {
            Assert.False(ProtectedProcesses.IsOwnLockTierBinary(@"C:\Users\alice\AppData\Local\Temp\LockTier.Desktop.exe"));
            Assert.False(ProtectedProcesses.IsOwnLockTierBinary(@"C:\Users\alice\Downloads\locktier-neurald.exe"));
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                Assert.True(ProtectedProcesses.IsOwnLockTierBinary(Path.Combine(localAppData, "Programs", "LockTier", "LockTier.Desktop.exe")));
                Assert.False(ProtectedProcesses.IsOwnLockTierBinary(Path.Combine(localAppData, "LockTier", "evil.exe")));
            }
        }
    }

    [Theory]
    [InlineData("opendkg.org")]
    [InlineData("guard.opendkg.org")]
    [InlineData("relay.opendkg.org")]
    [InlineData("tracabot.com")]
    [InlineData("api.tracabot.com")]
    [InlineData("opendkg.github.io")]
    public void First_party_ecosystem_domains_are_protected_across_heuristics_and_privacy_policy(string domain)
    {
        Assert.True(PrivacyShieldPolicy.IsFirstPartyOpenDkgDomain(domain));
        Assert.True(LocalThreatHeuristics.IsFirstPartyOpenDkgDomain(domain));
        Assert.True(LocalThreatHeuristics.IsProtectedInfrastructureIndicator(domain));
        Assert.True(PrivacyShieldPolicy.IsProtectedDomain(domain));
    }

    [Theory]
    [InlineData("evil.github.io")]
    [InlineData("evil-opendkg.org")]
    [InlineData("tracabot.com.evil.xyz")]
    [InlineData("raw.githubusercontent.com")]
    [InlineData("phish.opendkg.org.attacker.com")]
    public void Lookalike_and_shared_hosting_subdomains_are_never_treated_as_first_party(string domain)
    {
        Assert.False(PrivacyShieldPolicy.IsFirstPartyOpenDkgDomain(domain));
        Assert.False(LocalThreatHeuristics.IsFirstPartyOpenDkgDomain(domain));
    }

    [Fact]
    public void LocalQuarantineStore_and_RansomwareContainment_protect_own_binaries()
    {
        var ownBaseBinary = Path.Combine(AppContext.BaseDirectory, "LockTier.Desktop.exe");
        Assert.True(LocalQuarantineStore.IsProtectedSystemPath(ownBaseBinary));
        Assert.True(RansomwareContainment.IsProtectedFromTermination(9999, "LockTier.Desktop", ownBaseBinary));

        if (OperatingSystem.IsWindows())
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                var installedDesktop = Path.Combine(localAppData, "Programs", "LockTier", "LockTier.Desktop.exe");
                Assert.True(LocalQuarantineStore.IsProtectedSystemPath(installedDesktop));
            }
        }
        else if (OperatingSystem.IsMacOS())
        {
            Assert.True(LocalQuarantineStore.IsProtectedSystemPath("/Applications/LockTier.app/Contents/MacOS/LockTier"));
        }
        else if (OperatingSystem.IsLinux())
        {
            Assert.True(LocalQuarantineStore.IsProtectedSystemPath("/usr/lib/locktier-firewall/LockTier"));
        }
    }
}
