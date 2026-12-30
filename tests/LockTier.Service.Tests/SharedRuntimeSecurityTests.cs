// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Presentation;
using LockTier.Service;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class SharedRuntimeSecurityTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-wave2a-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        try
        {
            if (!_tempDir.Exists)
            {
                return;
            }

            var options = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                AttributesToSkip = FileAttributes.None,
                IgnoreInaccessible = true,
            };
            foreach (var dir in _tempDir.EnumerateDirectories("*", options))
            {
                try
                {
                    if ((dir.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        dir.Delete(recursive: false);
                    }
                }
                catch
                {
                }
            }

            _tempDir.Delete(recursive: true);
        }
        catch
        {
        }
    }

    [Fact]
    public void IsProtectedProgramFilesInstall_accepts_ProgramFiles_LockTier_and_rejects_LocalAppData()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        Assert.True(MachineStateSecurity.IsProtectedProgramFilesInstall(
            Path.Combine(programFiles, "LockTier"),
            programFiles));
        Assert.True(MachineStateSecurity.IsProtectedProgramFilesInstall(
            Path.Combine(programFiles, "LockTier", "Service"),
            programFiles));

        // Per-user %LOCALAPPDATA% MUST NEVER be treated as a protected Program Files install.
        Assert.False(MachineStateSecurity.IsProtectedProgramFilesInstall(
            Path.Combine(localAppData, "Programs", "LockTier"),
            programFiles));
        Assert.False(MachineStateSecurity.IsProtectedProgramFilesInstall(
            Path.Combine(localAppData, "LockTier"),
            programFiles));

        // Sibling prefix spoof, UNC paths, and null/empty must be rejected.
        Assert.False(MachineStateSecurity.IsProtectedProgramFilesInstall(
            Path.Combine(programFiles, "LockTier-Evil"),
            programFiles));
        Assert.False(MachineStateSecurity.IsProtectedProgramFilesInstall(
            @"\\attacker\share\LockTier",
            programFiles));
        Assert.False(MachineStateSecurity.IsProtectedProgramFilesInstall(null, programFiles));
        Assert.False(MachineStateSecurity.IsProtectedProgramFilesInstall(string.Empty, programFiles));
    }

    [Fact]
    public void StageVerifiedServiceRuntime_copies_verified_service_files_and_rejects_tampered_or_missing_manifest()
    {
        var sourceDir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "user-install")).FullName;
        var targetDir = Path.Combine(_tempDir.FullName, "protected-service");

        var files = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["LockTier.Service.exe"] = Encoding.UTF8.GetBytes("svc-exe"),
            ["LockTier.Service.dll"] = Encoding.UTF8.GetBytes("svc-dll"),
            ["LockTier.Service.deps.json"] = Encoding.UTF8.GetBytes("{}"),
            ["LockTier.Service.runtimeconfig.json"] = Encoding.UTF8.GetBytes("{}"),
            ["coreclr.dll"] = Encoding.UTF8.GetBytes("coreclr-bytes"),
            ["e_sqlite3.dll"] = Encoding.UTF8.GetBytes("sqlite-bytes"),
            // Desktop-only files should NOT be copied into the service directory.
            ["LockTier.Desktop.exe"] = Encoding.UTF8.GetBytes("desktop-exe"),
            ["Avalonia.Base.dll"] = Encoding.UTF8.GetBytes("avalonia-dll"),
            ["onnxruntime.dll"] = Encoding.UTF8.GetBytes("ort-dll"),
        };

        var manifest = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, content) in files)
        {
            File.WriteAllBytes(Path.Combine(sourceDir, name), content);
            manifest[name] = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
        }

        var manifestPath = Path.Combine(sourceDir, "payload-sha256.json");
        var manifestBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(manifest));
        File.WriteAllBytes(manifestPath, manifestBytes);
        var manifestSha256 = Convert.ToHexString(SHA256.HashData(manifestBytes)).ToLowerInvariant();

        var count = ServiceInstaller.StageVerifiedServiceRuntime(sourceDir, targetDir, manifestPath, manifestSha256);
        Assert.Equal(6, count);
        Assert.True(File.Exists(Path.Combine(targetDir, "LockTier.Service.exe")));
        Assert.True(File.Exists(Path.Combine(targetDir, "LockTier.Service.dll")));
        Assert.True(File.Exists(Path.Combine(targetDir, "coreclr.dll")));
        Assert.True(File.Exists(Path.Combine(targetDir, "e_sqlite3.dll")));
        Assert.False(File.Exists(Path.Combine(targetDir, "LockTier.Desktop.exe")));
        Assert.False(File.Exists(Path.Combine(targetDir, "Avalonia.Base.dll")));
        Assert.False(File.Exists(Path.Combine(targetDir, "onnxruntime.dll")));

        // Tampered DLL in user-writable sourceDir MUST fail closed.
        File.WriteAllBytes(Path.Combine(sourceDir, "coreclr.dll"), Encoding.UTF8.GetBytes("evil-hijack"));
        Assert.Throws<IOException>(() =>
            ServiceInstaller.StageVerifiedServiceRuntime(sourceDir, targetDir, manifestPath, manifestSha256));

        // Missing manifest MUST fail closed.
        Assert.Throws<IOException>(() =>
            ServiceInstaller.StageVerifiedServiceRuntime(sourceDir, targetDir, Path.Combine(sourceDir, "missing.json"), manifestSha256));
    }

    [Fact]
    public void StageVerifiedServiceRuntime_fails_closed_when_expectedManifestSha256_is_missing_or_mismatched()
    {
        var sourceDir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "user-no-digest")).FullName;
        var targetDir = Path.Combine(_tempDir.FullName, "protected-no-digest");

        var svcBytes = Encoding.UTF8.GetBytes("svc-exe");
        File.WriteAllBytes(Path.Combine(sourceDir, "LockTier.Service.exe"), svcBytes);

        var manifest = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["LockTier.Service.exe"] = Convert.ToHexString(SHA256.HashData(svcBytes)).ToLowerInvariant(),
        };
        var manifestPath = Path.Combine(sourceDir, "payload-sha256.json");
        var manifestBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(manifest));
        File.WriteAllBytes(manifestPath, manifestBytes);

        // P0-1: Null, empty, malformed, or mismatched expectedManifestSha256 MUST fail closed.
        Assert.Throws<IOException>(() =>
            ServiceInstaller.StageVerifiedServiceRuntime(sourceDir, targetDir, manifestPath, expectedManifestSha256: null));
        Assert.Throws<IOException>(() =>
            ServiceInstaller.StageVerifiedServiceRuntime(sourceDir, targetDir, manifestPath, expectedManifestSha256: ""));
        Assert.Throws<IOException>(() =>
            ServiceInstaller.StageVerifiedServiceRuntime(sourceDir, targetDir, manifestPath, expectedManifestSha256: "not-hex"));
        Assert.Throws<IOException>(() =>
            ServiceInstaller.StageVerifiedServiceRuntime(sourceDir, targetDir, manifestPath, expectedManifestSha256: new string('a', 64)));
    }

    [Fact]
    public void StageVerifiedServiceRuntime_rejects_intermediate_reparse_point_in_source_path()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var sourceDir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "user-junction-src")).FullName;
        var outsideDir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "outside-target")).FullName;
        var targetDir = Path.Combine(_tempDir.FullName, "protected-junction-dst");

        var svcBytes = Encoding.UTF8.GetBytes("svc-exe");
        var nestedDllBytes = Encoding.UTF8.GetBytes("nested-dll");
        File.WriteAllBytes(Path.Combine(sourceDir, "LockTier.Service.exe"), svcBytes);
        File.WriteAllBytes(Path.Combine(outsideDir, "nested.dll"), nestedDllBytes);

        var junctionPath = Path.Combine(sourceDir, "sub");
        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/c mklink /J \"{junctionPath}\" \"{outsideDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        proc.WaitForExit(10_000);
        Assert.Equal(0, proc.ExitCode);

        try
        {
            var manifest = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["LockTier.Service.exe"] = Convert.ToHexString(SHA256.HashData(svcBytes)).ToLowerInvariant(),
                ["sub/nested.dll"] = Convert.ToHexString(SHA256.HashData(nestedDllBytes)).ToLowerInvariant(),
            };
            var manifestPath = Path.Combine(sourceDir, "payload-sha256.json");
            var manifestBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(manifest));
            File.WriteAllBytes(manifestPath, manifestBytes);
            var manifestSha256 = Convert.ToHexString(SHA256.HashData(manifestBytes)).ToLowerInvariant();

            // Intermediate directory junction ("sub") MUST be rejected by IsReparsePointInPath(srcFile).
            Assert.Throws<IOException>(() =>
                ServiceInstaller.StageVerifiedServiceRuntime(sourceDir, targetDir, manifestPath, manifestSha256));
        }
        finally
        {
            if (Directory.Exists(junctionPath))
            {
                Directory.Delete(junctionPath, recursive: false);
            }
        }
    }

    [Fact]
    public void ProtectionServiceInstall_refuses_to_elevate_non_single_file_service_outside_ProgramFiles()
    {
        var userDir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "localappdata-locktier")).FullName;
        var serviceExe = Path.Combine(userDir, "LockTier.Service.exe");
        var exeBytes = Encoding.UTF8.GetBytes("thin-apphost-stub");
        File.WriteAllBytes(serviceExe, exeBytes);
        File.WriteAllBytes(Path.Combine(userDir, "LockTier.Service.dll"), Encoding.UTF8.GetBytes("managed-dll"));
        File.WriteAllText(Path.Combine(userDir, "LockTier.Service.runtimeconfig.json"), "{}");
        File.WriteAllBytes(Path.Combine(userDir, "hostfxr.dll"), Encoding.UTF8.GetBytes("hostfxr"));

        var sha256 = Convert.ToHexString(SHA256.HashData(exeBytes)).ToLowerInvariant();
        File.WriteAllText(
            Path.Combine(userDir, "install.json"),
            JsonSerializer.Serialize(new { serviceSha256 = sha256 }));

        // Even with a valid matching install.json serviceSha256, a non-single-file apphost outside
        // Admin-protected %ProgramFiles%\LockTier\ MUST be refused before UAC elevation.
        var refusal = ProtectionServiceInstall.VerifyWindowsServiceExecutableForElevation(serviceExe);
        Assert.NotNull(refusal);
        Assert.False(refusal!.Success);
        Assert.Contains("non-single-file", refusal.Message, StringComparison.OrdinalIgnoreCase);

        // Removing the shared-runtime apphost siblings simulates a self-contained single-file exe:
        // with a matching install.json hash it passes verification.
        File.Delete(Path.Combine(userDir, "LockTier.Service.dll"));
        File.Delete(Path.Combine(userDir, "LockTier.Service.runtimeconfig.json"));
        File.Delete(Path.Combine(userDir, "hostfxr.dll"));

        var singleFileResult = ProtectionServiceInstall.VerifyWindowsServiceExecutableForElevation(serviceExe);
        Assert.Null(singleFileResult);
    }
}
