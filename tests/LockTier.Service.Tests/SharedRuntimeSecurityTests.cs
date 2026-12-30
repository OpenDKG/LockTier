// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Service;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class SharedRuntimeSecurityTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-wave2a-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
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
            ServiceInstaller.StageVerifiedServiceRuntime(sourceDir, targetDir, Path.Combine(sourceDir, "missing.json")));
    }
}
