// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using LockTier.Contracts;

namespace LockTier.Core.RuntimeGuards;

/// <summary>
/// Cross-platform binary signature verification shared by <c>LockTier.Core</c> runtime guards
/// (service + desktop) and <c>LockTier.Presentation</c> heuristics.
/// Windows: embedded Authenticode + Windows catalog verification (offline cache-only).
/// macOS: <c>/usr/bin/codesign --verify --strict -R "anchor apple generic"</c> with 5s timeout.
/// </summary>
public static class BinarySignatureVerifier
{
    private static readonly ConcurrentDictionary<string, bool> SignatureCache =
        new(StringComparer.OrdinalIgnoreCase);

    internal static Func<string, bool>? MacOsCodesignVerifierForTests { get; set; }

    internal static Func<string, (bool Verified, bool TimedOut)>? MacOsCodesignVerifierWithTimeoutForTests { get; set; }

    internal static void ClearSignatureCacheForTests() => SignatureCache.Clear();

    public static bool HasTrustedAuthenticodeSignature(string processPath)
    {
        if (string.IsNullOrWhiteSpace(processPath))
        {
            return false;
        }

        var path = processPath.Trim().Trim('"', '\'');
        // Reject UNC paths (\\, //, \/, /\), Windows device prefixes (\\?\, \\.\), and NT object
        // prefixes (\??\) BEFORE any test hook, FileInfo, WinVerifyTrust, or codesign call so
        // Windows SYSTEM never initiates outbound SMB Net-NTLMv2 authentication.
        if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(path))
        {
            return false;
        }

        if (MacOsCodesignVerifierWithTimeoutForTests is not null)
        {
            var testCacheKey = $"test-codesign-to|{path}";
            if (SignatureCache.TryGetValue(testCacheKey, out var cachedTest))
            {
                return cachedTest;
            }

            var (verifiedTest, timedOutTest) = MacOsCodesignVerifierWithTimeoutForTests(path);
            if (!timedOutTest)
            {
                if (SignatureCache.Count >= 512)
                {
                    SignatureCache.Clear();
                }

                SignatureCache[testCacheKey] = verifiedTest;
            }

            return verifiedTest;
        }

        if (MacOsCodesignVerifierForTests is not null)
        {
            var testCacheKey = $"test-codesign|{path}";
            if (SignatureCache.TryGetValue(testCacheKey, out var cachedTest))
            {
                return cachedTest;
            }

            var verifiedTest = MacOsCodesignVerifierForTests(path);
            if (SignatureCache.Count >= 512)
            {
                SignatureCache.Clear();
            }

            SignatureCache[testCacheKey] = verifiedTest;
            return verifiedTest;
        }

        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS())
        {
            return false;
        }

        if (!Path.IsPathFullyQualified(path))
        {
            return false;
        }

        try
        {
            var fullPath = Path.GetFullPath(path);
            if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(fullPath))
            {
                return false;
            }

            string cacheKey;
            var isMacBundle = false;
            if (OperatingSystem.IsMacOS() &&
                fullPath.EndsWith(".app", StringComparison.OrdinalIgnoreCase) &&
                !PathSafety.IsReparsePointInPath(fullPath) &&
                Directory.Exists(fullPath))
            {
                isMacBundle = true;
                var dirInfo = new DirectoryInfo(fullPath);
                var infoPlist = new FileInfo(Path.Combine(fullPath, "Contents", "Info.plist"));
                var codeRes = new FileInfo(Path.Combine(fullPath, "Contents", "_CodeSignature", "CodeResources"));
                var macOsDir = new DirectoryInfo(Path.Combine(fullPath, "Contents", "MacOS"));
                var binStamp = new System.Text.StringBuilder();
                if (macOsDir.Exists)
                {
                    var count = 0;
                    foreach (var binFile in macOsDir.EnumerateFiles())
                    {
                        if (++count > 16)
                        {
                            break;
                        }

                        binStamp.Append('|').Append(binFile.Name).Append(':').Append(binFile.Length).Append(':').Append(binFile.LastWriteTimeUtc.Ticks);
                    }
                }

                // Short 60s time bucket so in-place dylib/framework edits cannot remain cached indefinitely.
                var ttlBucket = DateTime.UtcNow.Ticks / TimeSpan.FromSeconds(60).Ticks;
                cacheKey = string.Create(
                    System.Globalization.CultureInfo.InvariantCulture,
                    $"{fullPath}|dir|{ttlBucket}|{dirInfo.LastWriteTimeUtc.Ticks}|{(infoPlist.Exists ? infoPlist.LastWriteTimeUtc.Ticks : 0)}|{(infoPlist.Exists ? infoPlist.Length : 0)}|{(codeRes.Exists ? codeRes.LastWriteTimeUtc.Ticks : 0)}|{(codeRes.Exists ? codeRes.Length : 0)}|{(macOsDir.Exists ? macOsDir.LastWriteTimeUtc.Ticks : 0)}{binStamp}");
            }
            else
            {
                if (RuntimeGuardFileSafety.IsUnsafeOrCloudPlaceholderPath(fullPath))
                {
                    return false;
                }

                var fileInfo = new FileInfo(fullPath);
                if (!fileInfo.Exists)
                {
                    return false;
                }

                cacheKey = $"{fullPath}|{fileInfo.Length}|{fileInfo.LastWriteTimeUtc.Ticks}";
            }

            if (SignatureCache.TryGetValue(cacheKey, out var cached))
            {
                return cached;
            }

            bool verified;
            var timedOut = false;
            if (OperatingSystem.IsWindows())
            {
                verified = !isMacBundle && (VerifyEmbeddedAuthenticode(fullPath) || VerifyCatalogAuthenticode(fullPath));
            }
            else
            {
                verified = VerifyMacOsCodeSignature(fullPath, out timedOut);
            }

            // F10: Never cache a transient timeout as an unsigned binary.
            if (!timedOut)
            {
                if (SignatureCache.Count >= 512)
                {
                    SignatureCache.Clear();
                }

                SignatureCache[cacheKey] = verified;
            }

            return verified;
        }
        catch
        {
            return false;
        }
    }

    internal static IReadOnlyList<string> BuildMacOsCodesignArguments(string targetPath) =>
    [
        "--verify",
        "--strict",
        "-R",
        "anchor apple generic",
        "--",
        targetPath,
    ];

    private static bool VerifyMacOsCodeSignature(string targetPath, out bool timedOut)
    {
        timedOut = false;
        if (string.IsNullOrWhiteSpace(targetPath) || targetPath.StartsWith('-'))
        {
            return false;
        }

        try
        {
            var startInfo = new System.Diagnostics.ProcessStartInfo("/usr/bin/codesign")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            foreach (var arg in BuildMacOsCodesignArguments(targetPath))
            {
                startInfo.ArgumentList.Add(arg);
            }

            using var process = System.Diagnostics.Process.Start(startInfo);
            if (process is null)
            {
                return false;
            }

            process.BeginOutputReadLine();
            process.BeginErrorReadLine();

            if (!process.WaitForExit(5000))
            {
                timedOut = true;
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch
                {
                }

                return false;
            }

            return process.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static bool VerifyEmbeddedAuthenticode(string path)
    {
        if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(path))
        {
            return false;
        }

        using var stream = RuntimeGuardFileSafety.TryOpenSafeReadStream(path, maxBytes: long.MaxValue, allowEmpty: false);
        if (stream is null)
        {
            return false;
        }

        var handleAdded = false;
        var fileInfo = new WinTrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            pcwszFilePath = Marshal.StringToCoTaskMemUni(path),
            hFile = nint.Zero,
            pgKnownSubject = nint.Zero,
        };
        var pFileInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            stream.SafeFileHandle.DangerousAddRef(ref handleAdded);
            fileInfo.hFile = stream.SafeFileHandle.DangerousGetHandle();
            Marshal.StructureToPtr(fileInfo, pFileInfo, false);
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2, // WTD_UI_NONE
                fdwRevocationChecks = 1, // WTD_REVOKE_WHOLECHAIN
                dwUnionChoice = 1, // WTD_CHOICE_FILE
                pFile = pFileInfo,
                dwStateAction = 0, // WTD_STATEACTION_IGNORE
                dwProvFlags = 0x00001000, // WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
            return WinVerifyTrust(nint.Zero, ref action, ref data) == 0;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (handleAdded)
            {
                stream.SafeFileHandle.DangerousRelease();
            }

            if (fileInfo.pcwszFilePath != nint.Zero)
            {
                Marshal.FreeCoTaskMem(fileInfo.pcwszFilePath);
            }

            Marshal.FreeCoTaskMem(pFileInfo);
        }
    }

    private static bool VerifyCatalogAuthenticode(string path)
    {
        if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(path))
        {
            return false;
        }

        nint hCatAdmin = nint.Zero;
        nint hCatInfo = nint.Zero;
        nint pCatInfo = nint.Zero;
        nint pHash = nint.Zero;
        nint pCatalogFilePath = nint.Zero;
        nint pMemberTag = nint.Zero;
        nint pMemberFilePath = nint.Zero;
        try
        {
            if (!CryptCATAdminAcquireContext2(out hCatAdmin, nint.Zero, "SHA256", nint.Zero, 0) || hCatAdmin == nint.Zero)
            {
                return false;
            }

            using var stream = RuntimeGuardFileSafety.TryOpenSafeReadStream(path, maxBytes: long.MaxValue, allowEmpty: false);
            if (stream is null)
            {
                return false;
            }
            var handleAdded = false;
            try
            {
                stream.SafeFileHandle.DangerousAddRef(ref handleAdded);
                var hFile = stream.SafeFileHandle.DangerousGetHandle();

                uint hashLen = 0;
                CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, null, 0);
                if (hashLen == 0 || hashLen > 128)
                {
                    return false;
                }

                var hashBytes = new byte[hashLen];
                if (!CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, hashBytes, 0))
                {
                    return false;
                }

                hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hashBytes, hashLen, 0, nint.Zero);
                if (hCatInfo == nint.Zero)
                {
                    return false;
                }

                var catInfo = new CatalogInfo
                {
                    cbStruct = (uint)Marshal.SizeOf<CatalogInfo>(),
                };
                if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0) ||
                    string.IsNullOrWhiteSpace(catInfo.wszCatalogFile))
                {
                    return false;
                }

                pHash = Marshal.AllocCoTaskMem((int)hashLen);
                Marshal.Copy(hashBytes, 0, pHash, (int)hashLen);
                pCatalogFilePath = Marshal.StringToCoTaskMemUni(catInfo.wszCatalogFile);
                pMemberTag = Marshal.StringToCoTaskMemUni(Convert.ToHexString(hashBytes));
                pMemberFilePath = Marshal.StringToCoTaskMemUni(path);

                var winTrustCat = new WinTrustCatalogInfo
                {
                    cbStruct = (uint)Marshal.SizeOf<WinTrustCatalogInfo>(),
                    dwCatalogVersion = 0,
                    pcwszCatalogFilePath = pCatalogFilePath,
                    pcwszMemberTag = pMemberTag,
                    pcwszMemberFilePath = pMemberFilePath,
                    hMemberFile = hFile,
                    pbCalculatedFileHash = pHash,
                    cbCalculatedFileHash = hashLen,
                    pcCatalogContext = nint.Zero,
                    hCatAdmin = hCatAdmin,
                };
                pCatInfo = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustCatalogInfo>());
                Marshal.StructureToPtr(winTrustCat, pCatInfo, false);

                var data = new WinTrustData
                {
                    cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                    dwUIChoice = 2, // WTD_UI_NONE
                    fdwRevocationChecks = 1, // WTD_REVOKE_WHOLECHAIN
                    dwUnionChoice = 2, // WTD_CHOICE_CATALOG
                    pFile = pCatInfo,
                    dwStateAction = 0, // WTD_STATEACTION_IGNORE
                    dwProvFlags = 0x00001000, // WTD_CACHE_ONLY_URL_RETRIEVAL
                };
                var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
                return WinVerifyTrust(nint.Zero, ref action, ref data) == 0;
            }
            finally
            {
                if (handleAdded)
                {
                    stream.SafeFileHandle.DangerousRelease();
                }
            }
        }
        catch
        {
            return false;
        }
        finally
        {
            if (pCatInfo != nint.Zero) Marshal.FreeCoTaskMem(pCatInfo);
            if (pHash != nint.Zero) Marshal.FreeCoTaskMem(pHash);
            if (pCatalogFilePath != nint.Zero) Marshal.FreeCoTaskMem(pCatalogFilePath);
            if (pMemberTag != nint.Zero) Marshal.FreeCoTaskMem(pMemberTag);
            if (pMemberFilePath != nint.Zero) Marshal.FreeCoTaskMem(pMemberFilePath);
            if (hCatInfo != nint.Zero && hCatAdmin != nint.Zero)
            {
                CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
            }
            if (hCatAdmin != nint.Zero)
            {
                CryptCATAdminReleaseContext(hCatAdmin, 0);
            }
        }
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(nint hwnd, ref Guid pgActionID, ref WinTrustData pWVTData);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATAdminAcquireContext2(
        out nint phCatAdmin,
        nint pgSubsystem,
        string? pwszHashAlgorithm,
        nint pStrongHashPolicy,
        uint dwFlags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        nint hCatAdmin,
        nint hFile,
        ref uint pcbHash,
        byte[]? pbHash,
        uint dwFlags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern nint CryptCATAdminEnumCatalogFromHash(
        nint hCatAdmin,
        byte[] pbHash,
        uint cbHash,
        uint dwFlags,
        nint phPrevCatInfo);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATCatalogInfoFromContext(
        nint hCatInfo,
        ref CatalogInfo psCatInfo,
        uint dwFlags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(nint hCatAdmin, nint hCatInfo, uint dwFlags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(nint hCatAdmin, uint dwFlags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint cbStruct;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustCatalogInfo
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public nint pcwszCatalogFilePath;
        public nint pcwszMemberTag;
        public nint pcwszMemberFilePath;
        public nint hMemberFile;
        public nint pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public nint pcCatalogContext;
        public nint hCatAdmin;
    }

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
}
