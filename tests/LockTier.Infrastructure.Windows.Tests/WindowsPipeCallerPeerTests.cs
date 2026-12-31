// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json;
using LockTier.Infrastructure.Windows.Ipc;
using Xunit;

namespace LockTier.Infrastructure.Windows.Tests;

public sealed class WindowsPipeCallerPeerTests
{
    private const string Sid = "S-1-5-21-1000-2000-3000-1001";
    private const string InstalledDir = @"C:\Program Files\LockTier";

    [Theory]
    [InlineData(@"C:\Program Files\LockTier\LockTier.Desktop.exe")]
    [InlineData(@"C:\Program Files\LockTier\LockTier.Setup.exe")]
    [InlineData(@"C:\Program Files\LockTier\LockTier.McpGuard.exe")]
    public void Installed_locktier_clients_in_program_files_receive_write_access(string clientPath)
    {
        var caller = WindowsPipeCaller.ForPeer(Sid, clientPath, @"C:\Program Files\LockTier\Service", isElevatedAdmin: false, trustedClientsManifestPath: null);

        Assert.True(caller.CanWrite);
        Assert.Null(caller.WriteDenialReason);
        Assert.True(caller.CanReadPrivate);
        Assert.Equal(Sid, caller.Actor);
    }

    [Theory]
    [InlineData(@"C:\Users\alice\AppData\Local\Programs\LockTier\LockTier.Desktop.exe")]
    [InlineData(@"C:\Users\alice\AppData\Local\Programs\LockTier\LockTier-Setup.exe")]
    [InlineData(@"C:\Users\alice\AppData\Local\Programs\LockTier\LockTier.McpGuard.exe")]
    public void Unverified_or_nonexistent_per_user_clients_fail_closed(string clientPath)
    {
        // Outside Program Files, a client binary that cannot be verified as a .NET single-file
        // bundle (and lacks publisher Authenticode + ProgramData runtime/config pins) MUST fail closed.
        var caller = WindowsPipeCaller.ForPeer(Sid, clientPath, @"C:\Program Files\LockTier\Service", isElevatedAdmin: false, trustedClientsManifestPath: null);

        Assert.False(caller.CanWrite);
        Assert.NotNull(caller.WriteDenialReason);
        Assert.False(caller.CanReadPrivate);
    }

    [Theory]
    [InlineData(@"C:\Users\alice\AppData\Local\Programs\Python\Python312\python.exe")]
    [InlineData(@"C:\Users\alice\AppData\Local\Programs\LockTier\evil.exe")]
    [InlineData(@"C:\Program Files\nodejs\node.exe")]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")]
    [InlineData(@"C:\Users\alice\Downloads\LockTier.Desktop.exe")]
    [InlineData(@"C:\Users\alice\Downloads\LockTier-Setup.exe")]
    [InlineData(@"C:\Users\Public\AppData\Local\Programs\LockTier\LockTier.Desktop.exe")]
    [InlineData(@"C:\Users\Default\AppData\Local\Programs\LockTier\LockTier.Desktop.exe")]
    [InlineData(@"C:\Program Files\LockTier\LockTier.Service.exe")]
    [InlineData(@"C:\Program Files\LockTier\..\Evil\LockTier.Desktop.exe")]
    [InlineData(null)]
    [InlineData("")]
    public void Non_locktier_or_untrusted_same_user_processes_are_read_only(string? clientPath)
    {
        var caller = WindowsPipeCaller.ForPeer(Sid, clientPath, InstalledDir, isElevatedAdmin: false, trustedClientsManifestPath: null);

        Assert.False(caller.CanWrite);
        Assert.NotNull(caller.WriteDenialReason);
        Assert.False(caller.CanReadPrivate);
        Assert.NotNull(caller.ReadDenialReason);
        Assert.Equal(Sid, caller.Actor);
    }

    [Fact]
    public void Pinned_client_hash_rejects_tampered_desktop_binary_and_accepts_matching_hash()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "locktier-pipe-h1-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var fakeClient = Path.Combine(tempRoot, "LockTier.Desktop.exe");
            File.WriteAllBytes(fakeClient, BuildMinimalSingleFilePeBundle());
            var expectedHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(fakeClient)));

            var manifestPath = Path.Combine(tempRoot, "trusted-clients.json");
            File.WriteAllText(manifestPath, JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["LockTier.Desktop.exe"] = expectedHash,
            }));

            var okCaller = WindowsPipeCaller.ForPeer(Sid, fakeClient, tempRoot, isElevatedAdmin: false, trustedClientsManifestPath: manifestPath);
            Assert.True(okCaller.CanWrite);

            File.WriteAllBytes(fakeClient, BuildMinimalSingleFilePeBundle(fileCount: 2));
            var tamperedCaller = WindowsPipeCaller.ForPeer(Sid, fakeClient, tempRoot, isElevatedAdmin: false, trustedClientsManifestPath: manifestPath);
            Assert.False(tamperedCaller.CanWrite);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Elevated_installer_from_downloads_receives_write_access()
    {
        var caller = WindowsPipeCaller.ForPeer(
            Sid,
            @"C:\Users\alice\Downloads\LockTier-Setup.exe",
            InstalledDir,
            isElevatedAdmin: true);

        Assert.True(caller.CanWrite);
        Assert.Null(caller.WriteDenialReason);
        Assert.Equal(Sid, caller.Actor);
    }

    [Fact]
    public void Missing_or_empty_manifest_fails_closed_for_per_user_install_but_allows_program_files()
    {
        var missingManifest = Path.Combine(Path.GetTempPath(), "locktier-missing-" + Guid.NewGuid().ToString("N") + ".json");
        var perUserClient = @"C:\Users\alice\AppData\Local\Programs\LockTier\LockTier.Desktop.exe";
        var programFilesClient = @"C:\Program Files\LockTier\LockTier.Desktop.exe";

        var perUserMissing = WindowsPipeCaller.ForPeer(Sid, perUserClient, @"C:\Program Files\LockTier\Service", isElevatedAdmin: false, trustedClientsManifestPath: missingManifest);
        Assert.False(perUserMissing.CanWrite);

        var programFilesMissing = WindowsPipeCaller.ForPeer(Sid, programFilesClient, @"C:\Program Files\LockTier\Service", isElevatedAdmin: false, trustedClientsManifestPath: missingManifest);
        Assert.True(programFilesMissing.CanWrite);

        var emptyManifest = Path.Combine(Path.GetTempPath(), "locktier-empty-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(emptyManifest, "{}");
        try
        {
            var perUserEmpty = WindowsPipeCaller.ForPeer(Sid, perUserClient, @"C:\Program Files\LockTier\Service", isElevatedAdmin: false, trustedClientsManifestPath: emptyManifest);
            Assert.False(perUserEmpty.CanWrite);
        }
        finally
        {
            try { File.Delete(emptyManifest); } catch { }
        }
    }

    [Fact]
    public void Non_single_file_apphost_in_user_writable_dir_requires_publisher_and_runtime_config_pins()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "locktier-pipe-apphost-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var fakeClient = Path.Combine(tempRoot, "LockTier.Desktop.exe");
            var managedDll = Path.Combine(tempRoot, "LockTier.Desktop.dll");
            var runtimeConfig = Path.Combine(tempRoot, "LockTier.Desktop.runtimeconfig.json");
            var depsJson = Path.Combine(tempRoot, "LockTier.Desktop.deps.json");
            var hostFxr = Path.Combine(tempRoot, "hostfxr.dll");

            // Unbundled PE apphost (bundleHeaderOffset == 0): detected via PE header, NOT sibling File.Exists.
            File.WriteAllBytes(fakeClient, BuildMinimalSingleFilePeBundle(bundleHeaderOffset: 0));
            var exeHash = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(fakeClient)));

            var manifestPath = Path.Combine(tempRoot, "trusted-clients.json");
            File.WriteAllText(manifestPath, JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["LockTier.Desktop.exe"] = exeHash,
            }));

            // 1. Even with ZERO sibling files on disk (TOCTOU / sibling-deletion bypass attempt),
            // an unbundled PE apphost in a user-writable directory MUST fail closed!
            Assert.True(WindowsPipeCaller.IsNonSingleFileAppHost(fakeClient));
            var noSiblingBypass = WindowsPipeCaller.ForPeer(
                Sid,
                fakeClient,
                tempRoot,
                isElevatedAdmin: false,
                trustedClientsManifestPath: manifestPath);
            Assert.False(noSiblingBypass.CanWrite);
            Assert.False(noSiblingBypass.CanReadPrivate);

            // Create runtime/config sibling files.
            File.WriteAllText(managedDll, "managed-dll");
            File.WriteAllText(runtimeConfig, "{\"runtimeOptions\":{}}");
            File.WriteAllText(depsJson, "{\"targets\":{}}");
            File.WriteAllText(hostFxr, "hostfxr-bytes");

            // 2. Unsigned non-single-file apphost MUST fail closed even when all hashes are pinned.
            var fullPins = new Dictionary<string, string>
            {
                ["LockTier.Desktop.exe"] = exeHash,
                ["LockTier.Desktop.dll"] = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(managedDll))),
                ["LockTier.Desktop.runtimeconfig.json"] = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(runtimeConfig))),
                ["LockTier.Desktop.deps.json"] = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(depsJson))),
                ["hostfxr.dll"] = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(hostFxr))),
            };
            File.WriteAllText(manifestPath, JsonSerializer.Serialize(fullPins));

            var unsignedCaller = WindowsPipeCaller.ForPeer(
                Sid,
                fakeClient,
                tempRoot,
                isElevatedAdmin: false,
                trustedClientsManifestPath: manifestPath);
            Assert.False(unsignedCaller.CanWrite);

            // 3. Publisher-verified Authenticode WITHOUT runtimeconfig/dll pins in manifest MUST fail closed.
            var exeOnlyManifest = Path.Combine(tempRoot, "trusted-clients-exe-only.json");
            File.WriteAllText(exeOnlyManifest, JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["LockTier.Desktop.exe"] = exeHash,
            }));
            var unpinnedRuntimeCaller = WindowsPipeCaller.ForPeer(
                Sid,
                fakeClient,
                tempRoot,
                isElevatedAdmin: false,
                trustedClientsManifestPath: exeOnlyManifest,
                authenticodeVerifier: _ => true);
            Assert.False(unpinnedRuntimeCaller.CanWrite);

            // 4. Publisher-verified Authenticode where managed DLL fails Authenticode MUST fail closed.
            var tamperedDllAuthCaller = WindowsPipeCaller.ForPeer(
                Sid,
                fakeClient,
                tempRoot,
                isElevatedAdmin: false,
                trustedClientsManifestPath: manifestPath,
                authenticodeVerifier: path => !path.EndsWith("LockTier.Desktop.dll", StringComparison.OrdinalIgnoreCase));
            Assert.False(tamperedDllAuthCaller.CanWrite);

            // 5. Publisher-verified Authenticode + full ProgramData runtime/config pins -> ALLOW write.
            var verifiedCaller = WindowsPipeCaller.ForPeer(
                Sid,
                fakeClient,
                tempRoot,
                isElevatedAdmin: false,
                trustedClientsManifestPath: manifestPath,
                authenticodeVerifier: _ => true);
            Assert.True(verifiedCaller.CanWrite);
            Assert.True(verifiedCaller.CanReadPrivate);

            // 6. Tampering with .runtimeconfig.json (cannot be Authenticode-signed) MUST fail closed
            // because of ProgramData runtime/config hash pinning!
            File.WriteAllText(runtimeConfig, "{\"runtimeOptions\":{\"additionalProbingPaths\":[\"C:\\\\evil\"]}}");
            var tamperedConfigCaller = WindowsPipeCaller.ForPeer(
                Sid,
                fakeClient,
                tempRoot,
                isElevatedAdmin: false,
                trustedClientsManifestPath: manifestPath,
                authenticodeVerifier: _ => true);
            Assert.False(tamperedConfigCaller.CanWrite);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Unsigned_protected_service_allows_pinned_non_single_file_client_with_signed_hostfxr_and_mandatory_ntfs_pins()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var tempRoot = Path.Combine(Path.GetTempPath(), "locktier-pipe-oss-" + Guid.NewGuid().ToString("N"));
        var clientDir = Directory.CreateDirectory(tempRoot).FullName;
        var serviceDir = clientDir;
        try
        {
            var serviceExe = Path.Combine(serviceDir, "LockTier.Service.exe");
            File.WriteAllBytes(serviceExe, BuildMinimalSingleFilePeBundle(bundleHeaderOffset: 0));

            var fakeClient = Path.Combine(clientDir, "LockTier.Desktop.exe");
            var managedDll = Path.Combine(clientDir, "LockTier.Desktop.dll");
            var runtimeConfig = Path.Combine(clientDir, "LockTier.Desktop.runtimeconfig.json");
            var depsJson = Path.Combine(clientDir, "LockTier.Desktop.deps.json");
            var hostFxr = Path.Combine(clientDir, "hostfxr.dll");

            File.WriteAllBytes(fakeClient, BuildMinimalSingleFilePeBundle(bundleHeaderOffset: 0));
            File.WriteAllText(managedDll, "managed-dll");
            File.WriteAllText(runtimeConfig, "{\"runtimeOptions\":{}}");
            File.WriteAllText(depsJson, "{\"targets\":{}}");
            File.WriteAllText(hostFxr, "hostfxr-bytes");

            static string Sha(string p) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(p)));
            static string Pin(string p) => WindowsPipeCaller.TryGetFilePinningFingerprint(p)
                ?? throw new InvalidOperationException($"Missing NTFS pin for {p}");

            // Simulate unsigned OSS release: only Microsoft hostfxr.dll is Authenticode-signed.
            bool OssVerifier(string path) => path.EndsWith("hostfxr.dll", StringComparison.OrdinalIgnoreCase);

            var hashOnlyManifest = Path.Combine(tempRoot, "trusted-clients-hash-only.json");
            File.WriteAllText(hashOnlyManifest, JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["LockTier.Desktop.exe"] = Sha(fakeClient),
                ["LockTier.Desktop.dll"] = Sha(managedDll),
                ["LockTier.Desktop.runtimeconfig.json"] = Sha(runtimeConfig),
                ["LockTier.Desktop.deps.json"] = Sha(depsJson),
                ["hostfxr.dll"] = Sha(hostFxr),
            }));

            // 1. Missing mandatory NTFS #pin entries MUST fail closed for unsigned OSS builds.
            Assert.False(WindowsPipeCaller.IsAuthorizedWriteClient(
                fakeClient,
                serviceDir,
                hashOnlyManifest,
                OssVerifier,
                isProtectedServiceDirOverride: true));

            var fullPinnedManifest = Path.Combine(tempRoot, "trusted-clients-full.json");
            File.WriteAllText(fullPinnedManifest, JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["LockTier.Desktop.exe"] = Sha(fakeClient),
                ["LockTier.Desktop.exe#pin"] = Pin(fakeClient),
                ["LockTier.Desktop.dll"] = Sha(managedDll),
                ["LockTier.Desktop.dll#pin"] = Pin(managedDll),
                ["LockTier.Desktop.runtimeconfig.json"] = Sha(runtimeConfig),
                ["LockTier.Desktop.runtimeconfig.json#pin"] = Pin(runtimeConfig),
                ["LockTier.Desktop.deps.json"] = Sha(depsJson),
                ["LockTier.Desktop.deps.json#pin"] = Pin(depsJson),
                ["hostfxr.dll"] = Sha(hostFxr),
                ["hostfxr.dll#pin"] = Pin(hostFxr),
            }));

            // 2. Full SHA-256 + NTFS #pin + signed Microsoft hostfxr.dll -> ALLOW for unsigned OSS release.
            Assert.True(WindowsPipeCaller.IsAuthorizedWriteClient(
                fakeClient,
                serviceDir,
                fullPinnedManifest,
                OssVerifier,
                isProtectedServiceDirOverride: true));

            // 3. Unsigned/tampered hostfxr.dll MUST still fail closed even when all pins match.
            Assert.False(WindowsPipeCaller.IsAuthorizedWriteClient(
                fakeClient,
                serviceDir,
                fullPinnedManifest,
                _ => false,
                isProtectedServiceDirOverride: true));

            // 4. Signed/Enterprise service build MUST still require Authenticode on Desktop exe/dll.
            Assert.False(WindowsPipeCaller.IsAuthorizedWriteClient(
                fakeClient,
                serviceDir,
                fullPinnedManifest,
                path => path.EndsWith("LockTier.Service.exe", StringComparison.OrdinalIgnoreCase) ||
                        path.EndsWith("hostfxr.dll", StringComparison.OrdinalIgnoreCase),
                isProtectedServiceDirOverride: true));
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void IsSingleFileDotNetBundle_and_IsTrustedPublisherSubject_validate_PE_and_publisher()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "locktier-pipe-pe-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var validBundle = Path.Combine(tempRoot, "valid.exe");
            File.WriteAllBytes(validBundle, BuildMinimalSingleFilePeBundle());
            Assert.Equal(
                "8B1202B96A612038727B930214D7A03213F5B9E6EFAE3318EE3B2DCE24B36AAE",
                Convert.ToHexString(WindowsPipeCaller.DotNetSingleFileBundleSignature));
            Assert.True(WindowsPipeCaller.IsSingleFileDotNetBundle(validBundle));
            Assert.False(WindowsPipeCaller.IsNonSingleFileAppHost(validBundle));

            var zeroOffset = Path.Combine(tempRoot, "thin.exe");
            File.WriteAllBytes(zeroOffset, BuildMinimalSingleFilePeBundle(bundleHeaderOffset: 0));
            Assert.False(WindowsPipeCaller.IsSingleFileDotNetBundle(zeroOffset));
            Assert.True(WindowsPipeCaller.IsNonSingleFileAppHost(zeroOffset));

            var outOfBounds = Path.Combine(tempRoot, "oob.exe");
            File.WriteAllBytes(outOfBounds, BuildMinimalSingleFilePeBundle(bundleHeaderOffset: 999_999));
            Assert.False(WindowsPipeCaller.IsSingleFileDotNetBundle(outOfBounds));

            var nonPe = Path.Combine(tempRoot, "text.exe");
            File.WriteAllText(nonPe, "plain-text");
            Assert.False(WindowsPipeCaller.IsSingleFileDotNetBundle(nonPe));
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }

        Assert.True(WindowsPipeCaller.IsTrustedPublisherSubject("CN=LockTier, O=OpenDKG"));
        Assert.True(WindowsPipeCaller.IsTrustedPublisherSubject("CN=Ironshroud Security"));
        Assert.True(WindowsPipeCaller.IsTrustedPublisherSubject("O=LockTier, CN=Code Signing"));
        Assert.False(WindowsPipeCaller.IsTrustedPublisherSubject("CN=Microsoft Corporation", allowMicrosoftRuntimePublisher: false));
        Assert.True(WindowsPipeCaller.IsTrustedPublisherSubject("CN=Microsoft Corporation", allowMicrosoftRuntimePublisher: true));
        Assert.False(WindowsPipeCaller.IsTrustedPublisherSubject("CN=Evil Corp, O=Attacker"));
        // Spoofed non-CN/O RDNs and substring-spoofed CN/O values MUST fail closed.
        Assert.False(WindowsPipeCaller.IsTrustedPublisherSubject("L=LockTier, CN=Evil Corp"));
        Assert.False(WindowsPipeCaller.IsTrustedPublisherSubject("OU=LockTier, O=Attacker"));
        Assert.False(WindowsPipeCaller.IsTrustedPublisherSubject("ST=OpenDKG, CN=Attacker"));
        Assert.False(WindowsPipeCaller.IsTrustedPublisherSubject("CN=Evil LockTier Corp"));
        Assert.False(WindowsPipeCaller.IsTrustedPublisherSubject("O=NotIronshroud"));
        Assert.False(WindowsPipeCaller.IsTrustedPublisherSubject("CN=Fake Microsoft Corporation", allowMicrosoftRuntimePublisher: true));
        Assert.False(WindowsPipeCaller.IsTrustedPublisherSubject("not a valid x500 dn"));
        Assert.False(WindowsPipeCaller.IsTrustedPublisherSubject(null));
    }

#if DEBUG
    [Fact]
    public void Debug_dev_unsigned_apphost_opt_in_succeeds_from_bin_Debug_without_trusted_clients_manifest()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "locktier-pipe-dev-" + Guid.NewGuid().ToString("N"));
        var debugDir = Directory.CreateDirectory(Path.Combine(tempRoot, "bin", "Debug", "net10.0-windows")).FullName;
        var otherDir = Directory.CreateDirectory(Path.Combine(tempRoot, "bin", "Release", "net10.0-windows")).FullName;
        var missingManifest = Path.Combine(tempRoot, "does-not-exist-trusted-clients.json");
        var previousEnv = Environment.GetEnvironmentVariable("LOCKTIER_DEV_ALLOW_UNSIGNED_APPHOST");
        try
        {
            var debugClient = Path.Combine(debugDir, "LockTier.Desktop.exe");
            File.WriteAllBytes(debugClient, BuildMinimalSingleFilePeBundle(bundleHeaderOffset: 0));
            var releaseClient = Path.Combine(otherDir, "LockTier.Desktop.exe");
            File.WriteAllBytes(releaseClient, BuildMinimalSingleFilePeBundle(bundleHeaderOffset: 0));

            Environment.SetEnvironmentVariable("LOCKTIER_DEV_ALLOW_UNSIGNED_APPHOST", "1");

            var debugCaller = WindowsPipeCaller.ForPeer(
                Sid,
                debugClient,
                debugDir,
                isElevatedAdmin: false,
                trustedClientsManifestPath: missingManifest);
            Assert.True(debugCaller.CanWrite);

            // Outside bin\Debug (e.g. bin\Release) must still fail closed when trusted-clients.json is missing.
            var releaseCaller = WindowsPipeCaller.ForPeer(
                Sid,
                releaseClient,
                otherDir,
                isElevatedAdmin: false,
                trustedClientsManifestPath: missingManifest);
            Assert.False(releaseCaller.CanWrite);

            // Unset env var must fail closed even in bin\Debug.
            Environment.SetEnvironmentVariable("LOCKTIER_DEV_ALLOW_UNSIGNED_APPHOST", null);
            var deniedDebugCaller = WindowsPipeCaller.ForPeer(
                Sid,
                debugClient,
                debugDir,
                isElevatedAdmin: false,
                trustedClientsManifestPath: missingManifest);
            Assert.False(deniedDebugCaller.CanWrite);
        }
        finally
        {
            Environment.SetEnvironmentVariable("LOCKTIER_DEV_ALLOW_UNSIGNED_APPHOST", previousEnv);
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }
#endif

    private static byte[] BuildMinimalSingleFilePeBundle(long? bundleHeaderOffset = null, int fileCount = 1)
    {
        const int headerOffset = 64;
        var bytes = new byte[128];
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';
        // Bundle header at offset 64: majorVersion=6, minorVersion=0, fileCount
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(headerOffset, 4), 6);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(headerOffset + 4, 4), 0);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(headerOffset + 8, 4), fileCount);
        // 8-byte bundle header offset immediately preceding the 32-byte .NET bundle signature
        BinaryPrimitives.WriteInt64LittleEndian(bytes.AsSpan(80, 8), bundleHeaderOffset ?? headerOffset);
        WindowsPipeCaller.DotNetSingleFileBundleSignature.CopyTo(bytes.AsSpan(88, 32));
        return bytes;
    }
}
