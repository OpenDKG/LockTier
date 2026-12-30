// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Core;
using Xunit;

namespace LockTier.Core.Tests;

public sealed class Wave1MdmFailClosedTests
{
    [Fact]
    public void FailClosed_never_trusts_user_writable_localappdata_install_profile()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var lockTierDir = Path.Combine(localAppData, "LockTier");
        var userProfilePath = Path.Combine(lockTierDir, "install-profile.json");
        var hadExisting = File.Exists(userProfilePath);
        string? originalContent = hadExisting ? File.ReadAllText(userProfilePath) : null;

        var tempPolicy = Path.Combine(Path.GetTempPath(), $"lt-corrupt-policy-{Guid.NewGuid():N}.json");
        try
        {
            Directory.CreateDirectory(lockTierDir);
            File.WriteAllText(userProfilePath, """{"profile":"ai-only"}""");

            // Corrupt managed-policy.json forces FailClosed().
            File.WriteAllText(tempPolicy, "{ invalid json");
            var policy = EnterpriseManagedPolicy.Load(LockTierLicenseInfo.Community(), tempPolicy);

            Assert.True(policy.IsEnforced);
            Assert.True(policy.LockProtectionOn);
            Assert.True(policy.LockPrivacyShieldOn);
            Assert.False(policy.IsAiOnlyDeployment);
        }
        finally
        {
            try { File.Delete(tempPolicy); } catch { }
            try
            {
                if (hadExisting && originalContent is not null)
                {
                    File.WriteAllText(userProfilePath, originalContent);
                }
                else if (!hadExisting && File.Exists(userProfilePath))
                {
                    File.Delete(userProfilePath);
                }
            }
            catch { }
        }
    }

    [Fact]
    public void TryReadMachineDeploymentProfile_rejects_user_owned_temp_profile_file()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"lt-user-profile-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var profilePath = Path.Combine(dir, "install-profile.json");
        try
        {
            File.WriteAllText(profilePath, """{"profile":"ai-only"}""");
            // On Windows: non-elevated user-owned temp files MUST be rejected by owner SID check.
            // On elevated runners (e.g., GitHub Actions runneradmin, owner = Built-in Administrators S-1-5-32-544),
            // verify that admin-owned files are accepted while symlinks are strictly rejected.
            if (OperatingSystem.IsWindows())
            {
                if (!Environment.IsPrivilegedProcess)
                {
                    Assert.Null(EnterpriseManagedPolicy.TryReadMachineDeploymentProfile(profilePath));
                }
                else
                {
                    Assert.Equal("ai-only", EnterpriseManagedPolicy.TryReadMachineDeploymentProfile(profilePath));
                    var linkPath = Path.Combine(dir, "install-profile-link.json");
                    File.CreateSymbolicLink(linkPath, profilePath);
                    Assert.Null(EnterpriseManagedPolicy.TryReadMachineDeploymentProfile(linkPath));
                }
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }
}
