// SPDX-License-Identifier: GPL-3.0-or-later
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class ProtectionServiceInstallArgumentsTests
{
    [Fact]
    public void Elevated_install_carries_the_non_elevated_caller_sid()
    {
        Assert.Equal(
            "--install-service --allowed-sid S-1-5-21-1111111111-2222222222-3333333333-1001",
            ProtectionServiceInstall.WindowsInstallArguments(" S-1-5-21-1111111111-2222222222-3333333333-1001 "));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("S-1-5-21-1001 --uninstall-service")]
    [InlineData("\"S-1-5-18\"")]
    public void Missing_or_malformed_sid_is_never_passed_through(string? sid)
    {
        Assert.Equal("--install-service", ProtectionServiceInstall.WindowsInstallArguments(sid));
    }

    [Fact]
    public void Current_user_sid_is_available_on_windows_only()
    {
        var sid = ProtectionServiceInstall.CurrentUserSid();
        if (OperatingSystem.IsWindows())
        {
            Assert.StartsWith("S-1-", sid, StringComparison.Ordinal);
        }
        else
        {
            Assert.Null(sid);
        }
    }

    [Fact]
    public void ResolveWindowsServiceExecutableForElevation_prefers_staged_program_files_service_for_per_user_installs()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "locktier-psi-resolve-" + Guid.NewGuid().ToString("N"));
        var perUserDir = Directory.CreateDirectory(Path.Combine(tempRoot, "LocalAppData", "Programs", "LockTier")).FullName;
        var programFilesRoot = Directory.CreateDirectory(Path.Combine(tempRoot, "ProgramFiles")).FullName;
        var stagedDir = Directory.CreateDirectory(Path.Combine(programFilesRoot, "LockTier", "Service")).FullName;
        try
        {
            var localExe = Path.Combine(perUserDir, "LockTier.Service.exe");
            File.WriteAllBytes(localExe, [0x4D, 0x5A]);

            // When no staged Program Files service exists yet, returns the local path (which VerifyWindowsServiceExecutableForElevation rejects).
            Assert.Equal(
                localExe,
                ProtectionServiceInstall.ResolveWindowsServiceExecutableForElevation(perUserDir, programFilesRoot));

            // Once staged under Program Files\LockTier\Service\, resolves to the protected staged service binary.
            var stagedExe = Path.Combine(stagedDir, "LockTier.Service.exe");
            File.WriteAllBytes(stagedExe, [0x4D, 0x5A]);
            Assert.Equal(
                stagedExe,
                ProtectionServiceInstall.ResolveWindowsServiceExecutableForElevation(perUserDir, programFilesRoot));
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }
}
