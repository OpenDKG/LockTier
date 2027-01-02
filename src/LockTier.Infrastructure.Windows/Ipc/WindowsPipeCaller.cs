// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using LockTier.Service.Hosting.Ipc;
using Microsoft.Win32.SafeHandles;

namespace LockTier.Infrastructure.Windows.Ipc;

/// <summary>
/// The caller identity of a client of the Windows named pipe. Write access is granted only to
/// verified LockTier client executables in the same installation directory (and matching the pinned
/// SHA-256 manifest in ProgramData when present), so arbitrary same-user processes — including
/// local AI agents or binaries planted in C:\Users\Public — receive read-only access on the pipe.
/// </summary>
public static class WindowsPipeCaller
{
    private const string ReadOnlyPeerReason =
        "Write commands on the LockTier service pipe require the installed, hash-verified LockTier client executable; same-user processes have restricted access.";

    private const string PrivateReadPeerReason =
        "Private telemetry and history queries on the LockTier service pipe require the installed, hash-verified LockTier client executable or an elevated Administrator.";

    private static readonly HashSet<string> AuthorizedClientFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "LockTier.Desktop.exe",
        "LockTier.Desktop.Avalonia.Windows.exe",
        "LockTier.Setup.exe",
        "LockTier-Setup.exe",
        "LockTier.McpGuard.exe",
    };

    private static readonly HashSet<string> DisallowedProfileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Public",
        "Default",
        "Default User",
        "All Users",
    };

    private static readonly string DefaultTrustedClientsManifestPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "LockTier",
        "trusted-clients.json");

    // Standard 32-byte .NET single-file bundle signature (dotnet/runtime corehost/bundle/header.cpp).
    // Immediately preceded by an 8-byte little-endian Int64 bundle header offset (> 0 when bundled).
    internal static ReadOnlySpan<byte> DotNetSingleFileBundleSignature =>
    [
        0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38,
        0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
        0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18,
        0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
    ];

    private static readonly HashSet<string> TrustedLockTierPublisherNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "LockTier",
        "LockTier Security",
        "Ironshroud",
        "Ironshroud Security",
        "OpenDKG",
    };

    private static readonly HashSet<string> TrustedMicrosoftRuntimePublisherNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft Corporation",
    };

    private static readonly HashSet<string> TrustedLockTierCertThumbprints = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Stable on-disk fingerprint of a pinned client executable: NTFS volume serial + file index +
    /// MFT change time. A rename/replacement of a running executable (which leaves the client
    /// process image path unchanged) changes both the file index and the change time, so a hash
    /// check on the path alone can be satisfied by restoring the legitimate file after launch.
    /// </summary>
    public static string? TryGetFilePinningFingerprint(string path)
    {
        try
        {
            using var handle = CreateFileW(
                path,
                0x80, // FILE_READ_ATTRIBUTES
                FileShare.ReadWrite | FileShare.Delete,
                IntPtr.Zero,
                FileMode.Open,
                FileOptions.None,
                IntPtr.Zero);
            if (handle.IsInvalid)
            {
                return null;
            }

            if (!GetFileInformationByHandle(handle, out var basic))
            {
                return null;
            }

            var info = new FILE_BASIC_INFO();
            if (!GetFileInformationByHandleEx(handle, 0, ref info, (uint)Marshal.SizeOf<FILE_BASIC_INFO>()))
            {
                return null;
            }

            return $"{basic.VolumeSerialNumber:X8}:{basic.FileIndexHigh:X8}{basic.FileIndexLow:X8}:{info.ChangeTime}";
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME
    {
        public uint Low;
        public uint High;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public FILETIME CreationTime;
        public FILETIME LastAccessTime;
        public FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_BASIC_INFO
    {
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public uint FileAttributes;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string fileName,
        uint desiredAccess,
        FileShare shareMode,
        IntPtr securityAttributes,
        FileMode creationDisposition,
        FileOptions flagsAndAttributes,
        IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle file,
        out BY_HANDLE_FILE_INFORMATION fileInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(
        SafeFileHandle file,
        int fileInformationClass,
        ref FILE_BASIC_INFO fileInformation,
        uint bufferSize);

    /// <summary>
    /// Full-access caller for the SID the pipe has already authenticated. <paramref name="sid"/>
    /// becomes the audit-trail actor unchanged.
    /// </summary>
    public static IpcCaller Authenticated(string sid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sid);
        return new IpcCaller(sid, CanWrite: true, WriteDenialReason: null, CanReadPrivate: true, ReadDenialReason: null);
    }

    /// <summary>
    /// Builds the caller capability from the peer's SID, executable image path, and elevation state.
    /// Verified LockTier executables in the service installation directory (matching the pinned SHA-256
    /// manifest in ProgramData when present) and elevated Administrator processes receive write access;
    /// non-elevated same-user processes (including AI agents) are restricted to read-only commands.
    /// </summary>
    public static IpcCaller ForPeer(
        string sid,
        string? clientImagePath,
        string? serviceDirectory,
        bool isElevatedAdmin = false) =>
        ForPeer(sid, clientImagePath, serviceDirectory, isElevatedAdmin, DefaultTrustedClientsManifestPath);

    internal static IpcCaller ForPeer(
        string sid,
        string? clientImagePath,
        string? serviceDirectory,
        bool isElevatedAdmin,
        string? trustedClientsManifestPath,
        Func<string, bool>? authenticodeVerifier = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sid);
        var canWrite = isElevatedAdmin ||
                       IsAuthorizedWriteClient(clientImagePath, serviceDirectory, trustedClientsManifestPath, authenticodeVerifier);
        return new IpcCaller(
            sid,
            CanWrite: canWrite,
            WriteDenialReason: canWrite ? null : ReadOnlyPeerReason,
            CanReadPrivate: canWrite,
            ReadDenialReason: canWrite ? null : PrivateReadPeerReason);
    }

    internal static bool IsAuthorizedWriteClient(
        string? clientImagePath,
        string? serviceDirectory,
        string? trustedClientsManifestPath = null,
        Func<string, bool>? authenticodeVerifier = null,
        bool? isProtectedServiceDirOverride = null)
    {
        if (string.IsNullOrWhiteSpace(clientImagePath) || string.IsNullOrWhiteSpace(serviceDirectory))
        {
            return false;
        }

        string fullClientPath;
        string fullServiceDir;
        try
        {
            fullClientPath = Path.GetFullPath(clientImagePath);
            fullServiceDir = Path.GetFullPath(serviceDirectory)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        var fileName = Path.GetFileName(fullClientPath);
        var clientDir = Path.GetDirectoryName(fullClientPath)?
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        if (AuthorizedClientFileNames.Contains(fileName) &&
            (string.Equals(clientDir, fullServiceDir, StringComparison.OrdinalIgnoreCase) ||
             IsStandardLockTierInstallDirectory(clientDir)))
        {
            var isProtectedClientDir = !string.IsNullOrWhiteSpace(clientDir) && IsProtectedInstallDirectory(clientDir);

            // P1-5 / Wave 2: Inspect the PE single-file bundle header directly (never mutable
            // sibling File.Exists checks) to classify whether the client binary is a true .NET
            // single-file bundle. For any non-single-file executable running outside Admin-protected
            // %ProgramFiles%\LockTier\, signed/Enterprise builds require BOTH publisher-verified
            // Authenticode AND SYSTEM-protected ProgramData runtime/config hash pinning.
            // Unsigned OSS releases (where LockTier.Service.exe itself in Admin-protected
            // %ProgramFiles%\LockTier\ is unsigned) require Microsoft Authenticode on hostfxr.dll
            // (when present) PLUS mandatory SHA-256 + NTFS #pin (inode/change-time) pinning in
            // SYSTEM-protected ProgramData\LockTier\trusted-clients.json for the exe, managed DLL,
            // .runtimeconfig.json, .deps.json, and hostfxr.dll.
            var isNonSingleFile = !isProtectedClientDir && IsNonSingleFileAppHost(fullClientPath);
            var requireFilePinningFingerprint = false;
            var verifier = authenticodeVerifier ?? VerifyWindowsAuthenticodeWithPublisher;
            var serviceExePath = Path.Combine(fullServiceDir, "LockTier.Service.exe");
            var isProtectedServiceDir = isProtectedServiceDirOverride ?? IsProtectedInstallDirectory(fullServiceDir);
            var serviceExeExists = isProtectedServiceDir && File.Exists(serviceExePath);
            var isUnsignedProtectedServiceBuild = serviceExeExists && !verifier(serviceExePath);

            if (isNonSingleFile)
            {
#if DEBUG
                // Explicit opt-in dev path for local unsigned dotnet-run/bin\Debug workflows only.
                // Never honored when the service runs from Program Files / ProgramData, and compiled
                // out completely in Release builds.
                if (!IsProtectedInstallDirectory(fullServiceDir) &&
                    string.Equals(
                        Environment.GetEnvironmentVariable("LOCKTIER_DEV_ALLOW_UNSIGNED_APPHOST"),
                        "1",
                        StringComparison.Ordinal))
                {
                    return VerifyPinnedClientHashIfPresent(
                        fullClientPath,
                        fileName,
                        trustedClientsManifestPath,
                        requireRuntimeConfigPins: false,
                        allowMissingManifest: IsDebugBuildDirectory(clientDir));
                }
#endif
                if (isUnsignedProtectedServiceBuild)
                {
                    var hostFxr = Path.Combine(clientDir!, "hostfxr.dll");
                    if (File.Exists(hostFxr) && !verifier(hostFxr))
                    {
                        return false;
                    }

                    requireFilePinningFingerprint = true;
                }
                else if (!VerifyNonSingleFileAppHostAuthenticode(
                             fullClientPath,
                             clientDir!,
                             verifier))
                {
                    return false;
                }
            }
            else if (!isProtectedClientDir)
            {
                // Outside Program Files / ProgramData, a single-file bundle signature alone must
                // never bypass Authenticode or NTFS #pin enforcement on protected service installs.
                if (serviceExeExists)
                {
                    if (isUnsignedProtectedServiceBuild)
                    {
                        requireFilePinningFingerprint = true;
                    }
                    else if (!verifier(fullClientPath))
                    {
                        return false;
                    }
                }
            }

            // When the SYSTEM-protected ProgramData hash manifest exists (and unconditionally for
            // all clients outside Program Files), require the peer image SHA-256 (and runtime/config
            // sibling hashes for non-single-file apphosts) to match the pinned manifest.
            if (!VerifyPinnedClientHashIfPresent(
                    fullClientPath,
                    fileName,
                    trustedClientsManifestPath,
                    requireRuntimeConfigPins: isNonSingleFile,
                    requireFilePinningFingerprint: requireFilePinningFingerprint))
            {
                return false;
            }

            return true;
        }

#if DEBUG
        // Allow in-process test hosts (testhost.exe / dotnet.exe) only in DEBUG builds when the
        // service itself is running outside protected Program Files / ProgramData directories.
        if (!IsProtectedInstallDirectory(fullServiceDir) &&
            (fileName.Equals("testhost.exe", StringComparison.OrdinalIgnoreCase) ||
             fileName.Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }
#endif

        return false;
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(string Path, long StampTicks, long Length), Dictionary<string, string>> ManifestCache = new();

    private static bool VerifyPinnedClientHashIfPresent(
        string fullClientPath,
        string fileName,
        string? manifestPath,
        bool requireRuntimeConfigPins = false,
        bool allowMissingManifest = false,
        bool requireFilePinningFingerprint = false)
    {
        var clientDir = Path.GetDirectoryName(fullClientPath);
        var isProtectedDir = !string.IsNullOrWhiteSpace(clientDir) && IsProtectedInstallDirectory(clientDir);

        if (string.IsNullOrWhiteSpace(manifestPath))
        {
            return isProtectedDir || allowMissingManifest;
        }

        var manifestInfo = new FileInfo(manifestPath);
        if (!manifestInfo.Exists)
        {
            // Fail closed for user-writable install paths when the ProgramData pin manifest is missing,
            // unless explicitly allowed by the DEBUG bin\Debug dev opt-in path.
            return isProtectedDir || allowMissingManifest;
        }

        try
        {
            if ((manifestInfo.Attributes & FileAttributes.ReparsePoint) != 0 ||
                manifestInfo.Length <= 0 || manifestInfo.Length > 512 * 1024)
            {
                return false;
            }

            var manifestKey = (manifestInfo.FullName, manifestInfo.LastWriteTimeUtc.Ticks ^ manifestInfo.CreationTimeUtc.Ticks, manifestInfo.Length);
            if (!ManifestCache.TryGetValue(manifestKey, out var hashes))
            {
                var json = File.ReadAllText(manifestPath);
                var parsed = JsonSerializer.Deserialize<Dictionary<string, string>>(json);
                if (parsed is null || parsed.Count == 0)
                {
                    return isProtectedDir;
                }

                if (ManifestCache.Count >= 16)
                {
                    ManifestCache.Clear();
                }

                hashes = parsed;
                ManifestCache[manifestKey] = hashes;
            }

            if (!TryGetManifestEntry(hashes, fileName, out var expectedHex))
            {
                // Executable is in the protected Program Files directory (admin-only ACL),
                // or no pin was recorded for this specific companion binary.
                return isProtectedDir;
            }

            if (!VerifyFileHashAndOptionalPin(fullClientPath, fileName, expectedHex, hashes, requireFilePinningFingerprint))
            {
                return false;
            }

            // Wave 2 P1: For non-single-file apphosts outside Program Files, also require
            // SYSTEM-protected ProgramData SHA-256 pins on the managed entry assembly,
            // .runtimeconfig.json, and (when present or pinned) .deps.json and hostfxr.dll.
            if (requireRuntimeConfigPins)
            {
                if (string.IsNullOrWhiteSpace(clientDir))
                {
                    return false;
                }

                var baseName = Path.GetFileNameWithoutExtension(fullClientPath);
                var requiredSiblings = new[]
                {
                    baseName + ".dll",
                    baseName + ".runtimeconfig.json",
                };
                foreach (var siblingName in requiredSiblings)
                {
                    if (!TryGetManifestEntry(hashes, siblingName, out var siblingHex))
                    {
                        return false;
                    }

                    var siblingPath = Path.Combine(clientDir, siblingName);
                    if (!VerifyFileHashAndOptionalPin(siblingPath, siblingName, siblingHex, hashes, requireFilePinningFingerprint))
                    {
                        return false;
                    }
                }

                var conditionalSiblings = new[]
                {
                    baseName + ".deps.json",
                    "hostfxr.dll",
                };
                foreach (var siblingName in conditionalSiblings)
                {
                    var siblingPath = Path.Combine(clientDir, siblingName);
                    var hasPin = TryGetManifestEntry(hashes, siblingName, out var siblingHex);
                    var existsOnDisk = File.Exists(siblingPath);
                    if (hasPin || existsOnDisk)
                    {
                        if (!hasPin || !VerifyFileHashAndOptionalPin(siblingPath, siblingName, siblingHex, hashes, requireFilePinningFingerprint))
                        {
                            return false;
                        }
                    }
                }
            }

            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException or FormatException)
        {
            return false;
        }
    }

    private static bool TryGetManifestEntry(
        Dictionary<string, string> hashes,
        string key,
        out string expectedValue)
    {
        foreach (var pair in hashes)
        {
            if (string.Equals(pair.Key, key, StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(pair.Value))
            {
                expectedValue = pair.Value.Trim();
                return true;
            }
        }

        expectedValue = string.Empty;
        return false;
    }

    private static bool VerifyFileHashAndOptionalPin(
        string fullPath,
        string manifestKey,
        string expectedHex,
        Dictionary<string, string> hashes,
        bool requirePin = false)
    {
        if (!File.Exists(fullPath))
        {
            return false;
        }

        byte[] actualBytes;
        using (var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            actualBytes = SHA256.HashData(stream);
        }

        var expectedBytes = Convert.FromHexString(expectedHex);
        if (actualBytes.Length != expectedBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes))
        {
            return false;
        }

        // H1 follow-up: when the installer pinned a file fingerprint (#pin) — or when mandatory
        // pinning is required for an unsigned OSS shared-runtime release — require the on-disk
        // inode/change-time to still match so rename-and-restore races fail closed.
        if (TryGetManifestEntry(hashes, manifestKey + "#pin", out var expectedPin))
        {
            var actualPin = TryGetFilePinningFingerprint(fullPath);
            if (string.IsNullOrWhiteSpace(actualPin) ||
                !string.Equals(actualPin, expectedPin, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        else if (requirePin)
        {
            return false;
        }

        return true;
    }

    private static bool IsStandardLockTierInstallDirectory(string? clientDir)
    {
        if (string.IsNullOrWhiteSpace(clientDir))
        {
            return false;
        }

        // Machine-wide Program Files\LockTier (and Service subfolder).
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            var pfLockTier = Path.Combine(programFiles, "LockTier");
            var pfLockTierService = Path.Combine(pfLockTier, "Service");
            if (string.Equals(clientDir, pfLockTier, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(clientDir, pfLockTierService, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        // Standard per-user install location: <Drive>:\Users\<single-user>\AppData\Local\Programs\LockTier
        // Reject shared/public profiles (e.g. C:\Users\Public) which are world-writable.
        var normalized = clientDir.Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar);
        var parts = normalized.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
        return parts.Length == 7 &&
               parts[0].Length == 2 &&
               parts[0][1] == ':' &&
               parts[1].Equals("Users", StringComparison.OrdinalIgnoreCase) &&
               !string.IsNullOrWhiteSpace(parts[2]) &&
               !DisallowedProfileNames.Contains(parts[2]) &&
               parts[3].Equals("AppData", StringComparison.OrdinalIgnoreCase) &&
               parts[4].Equals("Local", StringComparison.OrdinalIgnoreCase) &&
               parts[5].Equals("Programs", StringComparison.OrdinalIgnoreCase) &&
               parts[6].Equals("LockTier", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Returns <see langword="true"/> when <paramref name="fullClientPath"/> is NOT a genuine .NET
    /// single-file bundle as determined by inspecting its PE single-file bundle header (never by
    /// mutable sibling <c>File.Exists</c> checks).
    /// </summary>
    public static bool IsNonSingleFileAppHost(string fullClientPath) =>
        !IsSingleFileDotNetBundle(fullClientPath);

    /// <summary>
    /// Inspects the PE executable itself for the standard 32-byte .NET single-file bundle
    /// signature preceded by a non-zero in-bounds Int64 bundle header offset pointing to a valid
    /// bundle header (<c>majorVersion</c> in [1..10], <c>minorVersion == 0</c>, <c>fileCount &gt; 0</c>).
    /// </summary>
    public static bool IsSingleFileDotNetBundle(string fullClientPath)
    {
        if (string.IsNullOrWhiteSpace(fullClientPath) || !File.Exists(fullClientPath))
        {
            return false;
        }

        try
        {
            using var stream = new FileStream(
                fullClientPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            var fileLength = stream.Length;
            if (fileLength < 64)
            {
                return false;
            }

            Span<byte> dosHeader = stackalloc byte[64];
            if (stream.Read(dosHeader) < 64 || dosHeader[0] != (byte)'M' || dosHeader[1] != (byte)'Z')
            {
                return false;
            }

            // If e_lfanew is populated (all real Windows PE binaries), verify the PE\0\0 header signature.
            var eLfaNew = BinaryPrimitives.ReadInt32LittleEndian(dosHeader.Slice(0x3C, 4));
            if (eLfaNew != 0)
            {
                if (eLfaNew < 64 || eLfaNew > fileLength - 4)
                {
                    return false;
                }

                Span<byte> peSig = stackalloc byte[4];
                stream.Position = eLfaNew;
                if (stream.Read(peSig) < 4 ||
                    peSig[0] != (byte)'P' || peSig[1] != (byte)'E' || peSig[2] != 0 || peSig[3] != 0)
                {
                    return false;
                }
            }

            stream.Position = 0;
            var signature = DotNetSingleFileBundleSignature;
            const int chunkSize = 64 * 1024;
            const int overlap = 40; // 8-byte Int64 offset + 32-byte signature
            var buffer = new byte[chunkSize + overlap];
            Span<byte> offBuf = stackalloc byte[8];
            Span<byte> header = stackalloc byte[13];
            var carry = 0;
            long bufferStartOffset = 0;

            while (true)
            {
                var bytesRead = stream.Read(buffer, carry, chunkSize);
                if (bytesRead == 0)
                {
                    break;
                }

                var total = carry + bytesRead;
                var searchSpan = buffer.AsSpan(0, total);
                var searchFrom = 0;

                while (searchFrom <= total - signature.Length)
                {
                    var rel = searchSpan[searchFrom..].IndexOf(signature);
                    if (rel < 0)
                    {
                        break;
                    }

                    var matchIndex = searchFrom + rel;
                    var sigFileOffset = bufferStartOffset + matchIndex;
                    if (sigFileOffset >= 8)
                    {
                        long bundleHeaderOffset;
                        if (matchIndex >= 8)
                        {
                            bundleHeaderOffset = BinaryPrimitives.ReadInt64LittleEndian(searchSpan.Slice(matchIndex - 8, 8));
                        }
                        else
                        {
                            var savedPos = stream.Position;
                            stream.Position = sigFileOffset - 8;
                            bundleHeaderOffset = stream.Read(offBuf) == 8
                                ? BinaryPrimitives.ReadInt64LittleEndian(offBuf)
                                : 0;
                            stream.Position = savedPos;
                        }

                        var locatorStart = sigFileOffset - 8;
                        var locatorEnd = sigFileOffset + signature.Length;
                        var headerDisjointFromLocator =
                            bundleHeaderOffset + 12 <= locatorStart || bundleHeaderOffset >= locatorEnd;

                        if (bundleHeaderOffset >= 64 &&
                            bundleHeaderOffset <= fileLength - 13 &&
                            headerDisjointFromLocator)
                        {
                            var savedPos = stream.Position;
                            stream.Position = bundleHeaderOffset;
                            var readHeader = stream.Read(header);
                            stream.Position = savedPos;

                            if (readHeader == 13)
                            {
                                var majorVersion = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(0, 4));
                                var minorVersion = BinaryPrimitives.ReadUInt32LittleEndian(header.Slice(4, 4));
                                var fileCount = BinaryPrimitives.ReadInt32LittleEndian(header.Slice(8, 4));
                                var bundleIdLength = header[12];
                                if (majorVersion >= 1 && majorVersion <= 10 &&
                                    minorVersion == 0 &&
                                    fileCount > 0 && fileCount <= 100_000 &&
                                    bundleIdLength <= 128 &&
                                    bundleHeaderOffset + 13 + bundleIdLength <= fileLength)
                                {
                                    return true;
                                }
                            }
                        }
                    }

                    searchFrom = matchIndex + 1;
                }

                if (total >= overlap)
                {
                    Buffer.BlockCopy(buffer, total - overlap, buffer, 0, overlap);
                    bufferStartOffset += total - overlap;
                    carry = overlap;
                }
                else
                {
                    carry = total;
                }
            }

            return false;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool VerifyNonSingleFileAppHostAuthenticode(
        string fullClientPath,
        string clientDir,
        Func<string, bool> verifyAuthenticode)
    {
        if (!File.Exists(fullClientPath) || !verifyAuthenticode(fullClientPath))
        {
            return false;
        }

        var baseName = Path.GetFileNameWithoutExtension(fullClientPath);
        var managedDll = Path.Combine(clientDir, baseName + ".dll");
        if (!File.Exists(managedDll) || !verifyAuthenticode(managedDll))
        {
            return false;
        }

        var hostFxr = Path.Combine(clientDir, "hostfxr.dll");
        if (File.Exists(hostFxr) && !verifyAuthenticode(hostFxr))
        {
            return false;
        }

        return true;
    }

    private static bool VerifyWindowsAuthenticodeWithPublisher(string filePath)
    {
        if (!VerifyWindowsAuthenticode(filePath))
        {
            return false;
        }

        try
        {
#pragma warning disable SYSLIB0057 // Authenticode PE signer extraction requires CreateFromSignedFile.
            using var baseCert = X509Certificate.CreateFromSignedFile(filePath);
#pragma warning restore SYSLIB0057
            using var cert = new X509Certificate2(baseCert);
            var isMicrosoftRuntime = string.Equals(
                Path.GetFileName(filePath),
                "hostfxr.dll",
                StringComparison.OrdinalIgnoreCase);
            return IsTrustedPublisherSubject(
                cert.Subject,
                allowMicrosoftRuntimePublisher: isMicrosoftRuntime,
                thumbprint: cert.Thumbprint);
        }
        catch (Exception exception) when (exception is CryptographicException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal static bool IsTrustedPublisherSubject(
        string? subject,
        bool allowMicrosoftRuntimePublisher = false,
        string? thumbprint = null)
    {
        if (!string.IsNullOrWhiteSpace(thumbprint) &&
            TrustedLockTierCertThumbprints.Contains(thumbprint.Trim()))
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(subject))
        {
            return false;
        }

        X500DistinguishedName dn;
        try
        {
            dn = new X500DistinguishedName(subject);
        }
        catch (CryptographicException)
        {
            return false;
        }

        foreach (var rdn in dn.EnumerateRelativeDistinguishedNames())
        {
            if (rdn.HasMultipleElements)
            {
                continue;
            }

            var oid = rdn.GetSingleElementType().Value;
            // Only match parsed Common Name (CN = 2.5.4.3) or Organization (O = 2.5.4.10) RDNs.
            if (oid is not ("2.5.4.3" or "2.5.4.10"))
            {
                continue;
            }

            var value = rdn.GetSingleElementValue()?.Trim();
            if (string.IsNullOrWhiteSpace(value))
            {
                continue;
            }

            if (TrustedLockTierPublisherNames.Contains(value))
            {
                return true;
            }

            if (allowMicrosoftRuntimePublisher && TrustedMicrosoftRuntimePublisherNames.Contains(value))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsDebugBuildDirectory(string? directory)
    {
        if (string.IsNullOrWhiteSpace(directory))
        {
            return false;
        }

        var normalized = directory.Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar);
        var parts = normalized.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < parts.Length - 1; i++)
        {
            if (parts[i].Equals("bin", StringComparison.OrdinalIgnoreCase) &&
                parts[i + 1].Equals("Debug", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool VerifyWindowsAuthenticode(string filePath)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return false;
        }

        var fileInfo = new WinTrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            pcwszFilePath = Marshal.StringToCoTaskMemUni(filePath),
            hFile = nint.Zero,
            pgKnownSubject = nint.Zero,
        };
        var pFileInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFileInfo, false);
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2, // WTD_UI_NONE
                fdwRevocationChecks = 1, // WTD_REVOKE_WHOLECHAIN (cache-only via dwProvFlags)
                dwUnionChoice = 1, // WTD_CHOICE_FILE
                pFile = pFileInfo,
                dwStateAction = 0, // WTD_STATEACTION_IGNORE
                dwProvFlags = 0x00001000, // WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            return WinVerifyTrust(nint.Zero, ref action, ref data) == 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (fileInfo.pcwszFilePath != nint.Zero)
            {
                Marshal.FreeCoTaskMem(fileInfo.pcwszFilePath);
            }

            Marshal.FreeCoTaskMem(pFileInfo);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(nint hwnd, ref Guid pgActionID, ref WinTrustData pWVTData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public nint pcwszFilePath;
        public nint hFile;
        public nint pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public nint pPolicyCallbackData;
        public nint pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public nint pFile;
        public uint dwStateAction;
        public nint hWVTStateData;
        public nint pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public nint pSignatureSettings;
    }

    private static bool IsProtectedInstallDirectory(string directory)
    {
        foreach (var special in new[]
        {
            Environment.SpecialFolder.ProgramFiles,
            Environment.SpecialFolder.ProgramFilesX86,
            Environment.SpecialFolder.CommonApplicationData,
        })
        {
            var root = Environment.GetFolderPath(special);
            if (!string.IsNullOrWhiteSpace(root) &&
                directory.StartsWith(
                    root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar,
                    StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
