// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Core;
using Xunit;

namespace LockTier.Core.Tests;

public sealed class Wave1MdmFailClosedTests
{
    [Fact]
    public void FailClosed_never_trusts_user_writable_localappdata_install_profile()
    {
        // Use an isolated temp directory instead of mutating the real user %LOCALAPPDATA%\LockTier\install-profile.json.
        var tempDir = Path.Combine(Path.GetTempPath(), $"lt-mdm-failclosed-{Guid.NewGuid():N}");
        var fakeMissingMachineProfile = Path.Combine(tempDir, "machine", "install-profile.json");
        var tempPolicy = Path.Combine(tempDir, "managed-policy.json");
        try
        {
            Directory.CreateDirectory(tempDir);
            File.WriteAllText(Path.Combine(tempDir, "install-profile.json"), """{"profile":"ai-only"}""");

            // Corrupt managed-policy.json forces FailClosed(); with no trusted machine profile present,
            // it must lock all protections on and must never trust user-writable install-profile.json.
            File.WriteAllText(tempPolicy, "{ invalid json");
            var policy = EnterpriseManagedPolicy.Load(
                LockTierLicenseInfo.Community(),
                tempPolicy,
                fakeMissingMachineProfile);

            Assert.True(policy.IsEnforced);
            Assert.True(policy.LockProtectionOn);
            Assert.True(policy.LockPrivacyShieldOn);
            Assert.False(policy.IsAiOnlyDeployment);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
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
                    // Wave 5 DACL hardening rejects even admin-owned files if the file OR parent
                    // directory still inherits non-admin write ACEs from %TEMP%.
                    Assert.Null(EnterpriseManagedPolicy.TryReadMachineDeploymentProfile(profilePath));

                    var admins = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null);
                    var system = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
                    var users = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null);

                    var dirSec = new System.Security.AccessControl.DirectorySecurity();
                    dirSec.SetOwner(admins);
                    dirSec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                    dirSec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                        admins,
                        System.Security.AccessControl.FileSystemRights.FullControl,
                        System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                        System.Security.AccessControl.PropagationFlags.None,
                        System.Security.AccessControl.AccessControlType.Allow));
                    dirSec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                        system,
                        System.Security.AccessControl.FileSystemRights.FullControl,
                        System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                        System.Security.AccessControl.PropagationFlags.None,
                        System.Security.AccessControl.AccessControlType.Allow));
                    dirSec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                        users,
                        System.Security.AccessControl.FileSystemRights.ReadAndExecute,
                        System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
                        System.Security.AccessControl.PropagationFlags.None,
                        System.Security.AccessControl.AccessControlType.Allow));
                    new DirectoryInfo(dir).SetAccessControl(dirSec);

                    var sec = new System.Security.AccessControl.FileSecurity();
                    sec.SetOwner(admins);
                    sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                    sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(admins, System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
                    sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(system, System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
                    sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(users, System.Security.AccessControl.FileSystemRights.ReadAndExecute, System.Security.AccessControl.AccessControlType.Allow));
                    new FileInfo(profilePath).SetAccessControl(sec);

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
