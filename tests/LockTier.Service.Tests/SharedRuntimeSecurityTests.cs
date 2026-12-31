// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using LockTier.Infrastructure.Windows.Ipc;
using LockTier.Presentation;
using LockTier.Service;
using LockTier.Setup;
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
    public void ProtectionServiceInstall_unconditionally_refuses_to_elevate_service_outside_ProgramFiles()
    {
        var userDir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "localappdata-locktier")).FullName;
        var serviceExe = Path.Combine(userDir, "LockTier.Service.exe");
        var exeBytes = BuildMinimalSingleFilePeBundle();
        File.WriteAllBytes(serviceExe, exeBytes);

        var sha256 = Convert.ToHexString(SHA256.HashData(exeBytes)).ToLowerInvariant();
        File.WriteAllText(
            Path.Combine(userDir, "install.json"),
            JsonSerializer.Serialize(new { serviceSha256 = sha256 }));

        // Wave 2 P0: Even with a valid single-file PE bundle, zero sibling files on disk, and a
        // matching install.json serviceSha256, ANY executable outside Admin-protected
        // %ProgramFiles%\LockTier\ MUST be unconditionally refused before UAC elevation.
        var refusalNoSiblings = ProtectionServiceInstall.VerifyWindowsServiceExecutableForElevation(serviceExe);
        Assert.NotNull(refusalNoSiblings);
        Assert.False(refusalNoSiblings!.Success);
        Assert.Contains("Program Files", refusalNoSiblings.Message, StringComparison.OrdinalIgnoreCase);

        // Adding shared-runtime siblings must still be refused identically.
        File.WriteAllBytes(Path.Combine(userDir, "LockTier.Service.dll"), Encoding.UTF8.GetBytes("managed-dll"));
        File.WriteAllText(Path.Combine(userDir, "LockTier.Service.runtimeconfig.json"), "{}");
        File.WriteAllBytes(Path.Combine(userDir, "hostfxr.dll"), Encoding.UTF8.GetBytes("hostfxr"));

        var refusalWithSiblings = ProtectionServiceInstall.VerifyWindowsServiceExecutableForElevation(serviceExe);
        Assert.NotNull(refusalWithSiblings);
        Assert.False(refusalWithSiblings!.Success);
        Assert.Contains("Program Files", refusalWithSiblings.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ProtectionServiceInstall_IsSingleFileDotNetBundle_inspects_PE_bundle_header()
    {
        var bundleExe = Path.Combine(_tempDir.FullName, "LockTier-Setup.exe");
        File.WriteAllBytes(bundleExe, BuildMinimalSingleFilePeBundle());
        Assert.True(ProtectionServiceInstall.IsSingleFileDotNetBundle(bundleExe));

        // Unbundled apphost (bundleHeaderOffset == 0) MUST return false.
        var thinExe = Path.Combine(_tempDir.FullName, "ThinHost.exe");
        File.WriteAllBytes(thinExe, BuildMinimalSingleFilePeBundle(bundleHeaderOffset: 0));
        Assert.False(ProtectionServiceInstall.IsSingleFileDotNetBundle(thinExe));

        // Plain non-PE file MUST return false.
        var nonPe = Path.Combine(_tempDir.FullName, "NotAPe.exe");
        File.WriteAllText(nonPe, "not-a-pe-executable");
        Assert.False(ProtectionServiceInstall.IsSingleFileDotNetBundle(nonPe));
    }

    [Fact]
    public void WriteUninstallScript_never_elevates_local_installDir_service_and_checks_reparse_points()
    {
        var scriptPath = Path.Combine(_tempDir.FullName, "uninstall-locktier.ps1");
        var userInstallDir = Path.Combine(_tempDir.FullName, "AppData", "Local", "Programs", "LockTier");

        SetupInstaller.WriteUninstallScript(scriptPath, userInstallDir);
        var content = File.ReadAllText(scriptPath);

        // Must NEVER fall back to $localSvcExe in $installDir for -Verb RunAs elevation.
        Assert.DoesNotContain("$localSvcExe", content, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Join-Path $env:ProgramFiles 'LockTier\\Service\\LockTier.Service.exe'", content, StringComparison.Ordinal);
        Assert.Contains("Join-Path $env:ProgramFiles 'LockTier\\LockTier.Service.exe'", content, StringComparison.Ordinal);

        // Must reject reparse points on $svcExe before Start-Process -Verb RunAs.
        var reparseCheckIndex = content.IndexOf("Refusing to elevate LockTier.Service.exe through a junction or symbolic link", StringComparison.Ordinal);
        var runAsIndex = content.IndexOf("Start-Process -FilePath $svcExe -ArgumentList '--uninstall-service' -Verb RunAs", StringComparison.Ordinal);
        Assert.True(reparseCheckIndex > 0, "Expected reparse-point rejection check in uninstall-locktier.ps1");
        Assert.True(runAsIndex > reparseCheckIndex, "Reparse-point check must occur before Start-Process -Verb RunAs");
    }

    [Fact]
    public void WriteTrustedClientHashes_pins_non_single_file_per_user_siblings_and_passes_WindowsPipeCaller()
    {
        var clientDir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "per-user-client")).FullName;
        var serviceDir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "protected-svc")).FullName;
        var trustedManifestPath = Path.Combine(_tempDir.FullName, "trusted-clients.json");

        var desktopExe = Path.Combine(clientDir, "LockTier.Desktop.exe");
        var desktopDll = Path.Combine(clientDir, "LockTier.Desktop.dll");
        var desktopRuntimeConfig = Path.Combine(clientDir, "LockTier.Desktop.runtimeconfig.json");
        var desktopDeps = Path.Combine(clientDir, "LockTier.Desktop.deps.json");
        var hostFxr = Path.Combine(clientDir, "hostfxr.dll");
        var serviceExe = Path.Combine(serviceDir, "LockTier.Service.exe");

        // Non-single-file apphost (bundleHeaderOffset == 0) + shared-runtime siblings.
        var files = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["LockTier.Desktop.exe"] = BuildMinimalSingleFilePeBundle(bundleHeaderOffset: 0),
            ["LockTier.Desktop.dll"] = Encoding.UTF8.GetBytes("managed-desktop-dll"),
            ["LockTier.Desktop.runtimeconfig.json"] = Encoding.UTF8.GetBytes("{\"runtimeOptions\":{}}"),
            ["LockTier.Desktop.deps.json"] = Encoding.UTF8.GetBytes("{\"targets\":{}}"),
            ["hostfxr.dll"] = Encoding.UTF8.GetBytes("hostfxr-native"),
            ["LockTier.Service.exe"] = BuildMinimalSingleFilePeBundle(bundleHeaderOffset: 0),
        };

        var payloadManifest = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, bytes) in files)
        {
            var dest = string.Equals(name, "LockTier.Service.exe", StringComparison.OrdinalIgnoreCase)
                ? serviceExe
                : Path.Combine(clientDir, name);
            File.WriteAllBytes(dest, bytes);
            payloadManifest[name] = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        }

        var payloadManifestPath = Path.Combine(clientDir, "payload-sha256.json");
        var payloadManifestBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payloadManifest));
        File.WriteAllBytes(payloadManifestPath, payloadManifestBytes);
        var payloadManifestSha256 = Convert.ToHexString(SHA256.HashData(payloadManifestBytes)).ToLowerInvariant();

        var verifiedPayload = ServiceInstaller.LoadVerifiedPayloadManifest(payloadManifestPath, payloadManifestSha256);
        ServiceInstaller.WriteTrustedClientHashes(clientDir, serviceExe, verifiedPayload, trustedManifestPath);

        Assert.True(File.Exists(trustedManifestPath));
        var pinned = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(trustedManifestPath));
        Assert.NotNull(pinned);
        Assert.True(pinned!.ContainsKey("LockTier.Desktop.exe"));
        Assert.True(pinned.ContainsKey("LockTier.Desktop.exe#pin"));
        Assert.True(pinned.ContainsKey("LockTier.Desktop.dll"));
        Assert.True(pinned.ContainsKey("LockTier.Desktop.dll#pin"));
        Assert.True(pinned.ContainsKey("LockTier.Desktop.runtimeconfig.json"));
        Assert.True(pinned.ContainsKey("LockTier.Desktop.runtimeconfig.json#pin"));
        Assert.True(pinned.ContainsKey("LockTier.Desktop.deps.json"));
        Assert.True(pinned.ContainsKey("LockTier.Desktop.deps.json#pin"));
        Assert.True(pinned.ContainsKey("hostfxr.dll"));
        Assert.True(pinned.ContainsKey("hostfxr.dll#pin"));

        // Integration check: output of ServiceInstaller.WriteTrustedClientHashes MUST pass
        // WindowsPipeCaller.IsAuthorizedWriteClient for a non-single-file per-user layout.
        Assert.True(WindowsPipeCaller.IsAuthorizedWriteClient(
            desktopExe,
            clientDir,
            trustedManifestPath,
            authenticodeVerifier: _ => true));

        // Tampering a sibling before WriteTrustedClientHashes must NOT be pinned when verified against payload-sha256.json.
        File.WriteAllText(desktopRuntimeConfig, "{\"runtimeOptions\":{\"additionalProbingPaths\":[\"C:\\\\evil\"]}}");
        var tamperedManifestPath = Path.Combine(_tempDir.FullName, "trusted-clients-tampered.json");
        ServiceInstaller.WriteTrustedClientHashes(clientDir, serviceExe, verifiedPayload, tamperedManifestPath);

        Assert.False(WindowsPipeCaller.IsAuthorizedWriteClient(
            desktopExe,
            clientDir,
            tamperedManifestPath,
            authenticodeVerifier: _ => true));
    }

    [Fact]
    public void ProtectionServiceInstall_IsProtectedProgramFilesLockTierPath_canonicalizes_and_rejects_traversal_and_unc()
    {
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        Assert.True(ProtectionServiceInstall.IsProtectedProgramFilesLockTierPath(
            Path.Combine(pf, "LockTier", "LockTier.Service.exe")));
        Assert.True(ProtectionServiceInstall.IsProtectedProgramFilesLockTierPath(
            Path.Combine(pf, "LockTier", "Service", "LockTier.Service.exe")));

        // Directory traversal out of Program Files\LockTier MUST be rejected.
        Assert.False(ProtectionServiceInstall.IsProtectedProgramFilesLockTierPath(
            Path.Combine(pf, "LockTier", "..", "..", "Users", "evil", "LockTier.Service.exe")));

        // UNC and device/NT object prefixes MUST be rejected.
        Assert.False(ProtectionServiceInstall.IsProtectedProgramFilesLockTierPath(
            @"\\?\C:\Program Files\LockTier\LockTier.Service.exe"));
        Assert.False(ProtectionServiceInstall.IsProtectedProgramFilesLockTierPath(
            @"\\server\share\LockTier\LockTier.Service.exe"));
        Assert.False(ProtectionServiceInstall.IsProtectedProgramFilesLockTierPath(
            @"\??\C:\Program Files\LockTier\LockTier.Service.exe"));
    }

    private static byte[] BuildMinimalSingleFilePeBundle(long? bundleHeaderOffset = null)
    {
        // Minimal MZ PE stub + bundle header at offset 64 + 8-byte offset + 32-byte .NET bundle signature.
        var signature = new byte[]
        {
            0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38,
            0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
            0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18,
            0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
        };

        const int headerOffset = 64;
        var bytes = new byte[128];
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';
        // Bundle header at offset 64: majorVersion=6, minorVersion=0, fileCount=1
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(headerOffset, 4), 6);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(headerOffset + 4, 4), 0);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(headerOffset + 8, 4), 1);
        // 8-byte bundle header offset immediately preceding the 32-byte signature
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(80, 8), bundleHeaderOffset ?? headerOffset);
        signature.CopyTo(bytes.AsSpan(88, 32));
        return bytes;
    }
}
