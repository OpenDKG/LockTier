// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.IO.Compression;
using System.Text;

namespace LockTier.Presentation;

public sealed record ExtensionGuardFinding(
    string Indicator,
    string Category,
    string Severity,
    string Summary,
    string ExtensionPath);

/// <summary>
/// Lightweight, privacy-preserving local scanner for installed Browser
/// (Chrome, Edge, Brave, Vivaldi, Opera, Opera GX, Chromium, Arc, Firefox, LibreWolf, Waterfox, Zen)
/// and IDE (VS Code, Cursor, Windsurf) extension directories.
/// Reads ONLY extension folder/XPI names/IDs (never cookies, passwords, browsing history, or source code)
/// and matches them against cryptographically verified LockTierGuard Runtime Shields and bloom.bin.
/// </summary>
public sealed class LocalExtensionGuard
{
    public static IReadOnlyList<(string Browser, string ExtensionsDir)> DiscoverBrowserExtensionDirs()
    {
        var dirs = new List<(string, string)>();
        var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var roamingApp = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        // 1. Chromium-based browsers (Profile/Extensions/<32-char-id>/)
        var chromiumRoots = new List<(string Name, string Root)>();
        if (!string.IsNullOrWhiteSpace(localApp))
        {
            chromiumRoots.Add(("Chrome", Path.Combine(localApp, "Google", "Chrome", "User Data")));
            chromiumRoots.Add(("Edge", Path.Combine(localApp, "Microsoft", "Edge", "User Data")));
            chromiumRoots.Add(("Brave", Path.Combine(localApp, "BraveSoftware", "Brave-Browser", "User Data")));
            chromiumRoots.Add(("Vivaldi", Path.Combine(localApp, "Vivaldi", "User Data")));
            chromiumRoots.Add(("Chromium", Path.Combine(localApp, "Chromium", "User Data")));
        }

        if (!string.IsNullOrWhiteSpace(roamingApp))
        {
            chromiumRoots.Add(("Opera", Path.Combine(roamingApp, "Opera Software", "Opera Stable")));
            chromiumRoots.Add(("Opera GX", Path.Combine(roamingApp, "Opera Software", "Opera GX Stable")));
        }

        if (!string.IsNullOrWhiteSpace(home))
        {
            // macOS
            chromiumRoots.Add(("Chrome", Path.Combine(home, "Library", "Application Support", "Google", "Chrome")));
            chromiumRoots.Add(("Edge", Path.Combine(home, "Library", "Application Support", "Microsoft Edge")));
            chromiumRoots.Add(("Brave", Path.Combine(home, "Library", "Application Support", "BraveSoftware", "Brave-Browser")));
            chromiumRoots.Add(("Vivaldi", Path.Combine(home, "Library", "Application Support", "Vivaldi")));
            chromiumRoots.Add(("Opera", Path.Combine(home, "Library", "Application Support", "com.operasoftware.Opera")));
            chromiumRoots.Add(("Opera GX", Path.Combine(home, "Library", "Application Support", "com.operasoftware.OperaGX")));
            chromiumRoots.Add(("Chromium", Path.Combine(home, "Library", "Application Support", "Chromium")));
            chromiumRoots.Add(("Arc", Path.Combine(home, "Library", "Application Support", "Arc", "User Data")));

            // Linux
            chromiumRoots.Add(("Chrome", Path.Combine(home, ".config", "google-chrome")));
            chromiumRoots.Add(("Edge", Path.Combine(home, ".config", "microsoft-edge")));
            chromiumRoots.Add(("Brave", Path.Combine(home, ".config", "BraveSoftware", "Brave-Browser")));
            chromiumRoots.Add(("Vivaldi", Path.Combine(home, ".config", "vivaldi")));
            chromiumRoots.Add(("Opera", Path.Combine(home, ".config", "opera")));
            chromiumRoots.Add(("Chromium", Path.Combine(home, ".config", "chromium")));

            // Linux Snap & Flatpak
            chromiumRoots.Add(("Chromium", Path.Combine(home, "snap", "chromium", "common", "chromium")));
            chromiumRoots.Add(("Brave", Path.Combine(home, "snap", "brave", "current", ".config", "BraveSoftware", "Brave-Browser")));
            chromiumRoots.Add(("Chrome", Path.Combine(home, ".var", "app", "com.google.Chrome", "config", "google-chrome")));
            chromiumRoots.Add(("Chromium", Path.Combine(home, ".var", "app", "org.chromium.Chromium", "config", "chromium")));
            chromiumRoots.Add(("Brave", Path.Combine(home, ".var", "app", "com.brave.Browser", "config", "BraveSoftware", "Brave-Browser")));
        }

        foreach (var (name, root) in chromiumRoots)
        {
            if (!Directory.Exists(root)) continue;
            try
            {
                // Opera stores Extensions directly under its profile root; Chrome/Edge/Brave/Vivaldi nest under Default/Profile N
                var directExt = Path.Combine(root, "Extensions");
                if (Directory.Exists(directExt))
                {
                    dirs.Add((name, directExt));
                }

                foreach (var profileDir in Directory.EnumerateDirectories(root))
                {
                    var extDir = Path.Combine(profileDir, "Extensions");
                    if (Directory.Exists(extDir))
                    {
                        dirs.Add((name, extDir));
                    }
                }
            }
            catch
            {
                // Ignore inaccessible profile directories.
            }
        }

        // 2. Mozilla / Gecko browsers (Firefox, LibreWolf, Waterfox, Zen — <profile>/extensions/*.xpi or unpacked dirs)
        var geckoProfileRoots = new List<(string Name, string Root)>();
        if (!string.IsNullOrWhiteSpace(roamingApp))
        {
            geckoProfileRoots.Add(("Firefox", Path.Combine(roamingApp, "Mozilla", "Firefox", "Profiles")));
            geckoProfileRoots.Add(("LibreWolf", Path.Combine(roamingApp, "librewolf", "Profiles")));
            geckoProfileRoots.Add(("Waterfox", Path.Combine(roamingApp, "Waterfox", "Profiles")));
            geckoProfileRoots.Add(("Zen", Path.Combine(roamingApp, "zen", "Profiles")));
        }

        if (!string.IsNullOrWhiteSpace(home))
        {
            // macOS
            geckoProfileRoots.Add(("Firefox", Path.Combine(home, "Library", "Application Support", "Firefox", "Profiles")));
            geckoProfileRoots.Add(("LibreWolf", Path.Combine(home, "Library", "Application Support", "LibreWolf", "Profiles")));
            geckoProfileRoots.Add(("Waterfox", Path.Combine(home, "Library", "Application Support", "Waterfox", "Profiles")));
            geckoProfileRoots.Add(("Zen", Path.Combine(home, "Library", "Application Support", "zen", "Profiles")));

            // Linux
            geckoProfileRoots.Add(("Firefox", Path.Combine(home, ".mozilla", "firefox")));
            geckoProfileRoots.Add(("LibreWolf", Path.Combine(home, ".librewolf")));
            geckoProfileRoots.Add(("Waterfox", Path.Combine(home, ".waterfox")));
            geckoProfileRoots.Add(("Zen", Path.Combine(home, ".zen")));
        }

        foreach (var (name, root) in geckoProfileRoots)
        {
            if (!Directory.Exists(root)) continue;
            try
            {
                foreach (var profileDir in Directory.EnumerateDirectories(root))
                {
                    var extDir = Path.Combine(profileDir, "extensions");
                    if (Directory.Exists(extDir))
                    {
                        dirs.Add((name, extDir));
                    }
                }
            }
            catch
            {
                // Ignore inaccessible profile directories.
            }
        }

        return dirs;
    }

    public static IReadOnlyList<(string Ide, string ExtensionsDir)> DiscoverIdeExtensionDirs()
    {
        var dirs = new List<(string, string)>();
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(home)) return dirs;

        (string Name, string Path)[] candidates =
        [
            ("VS Code", Path.Combine(home, ".vscode", "extensions")),
            ("VS Code Insiders", Path.Combine(home, ".vscode-insiders", "extensions")),
            ("Cursor", Path.Combine(home, ".cursor", "extensions")),
            ("Windsurf", Path.Combine(home, ".windsurf", "extensions")),
        ];

        foreach (var (name, path) in candidates)
        {
            if (Directory.Exists(path))
            {
                dirs.Add((name, path));
            }
        }

        return dirs;
    }

    public int LastScannedProfilesCount { get; private set; }

    public int LastScannedExtensionsCount { get; private set; }

    public IReadOnlyList<ExtensionGuardFinding> ScanInstalledExtensions(
        IReadOnlyCollection<string> maliciousBrowserIds,
        IReadOnlyCollection<string> maliciousIdeMarkers,
        Func<string, bool>? isFlaggedByBloom = null,
        IEnumerable<(string Browser, string ExtensionsDir)>? explicitBrowserDirs = null,
        IEnumerable<(string Ide, string ExtensionsDir)>? explicitIdeDirs = null)
    {
        var findings = new List<ExtensionGuardFinding>();
        var scannedProfiles = 0;
        var scannedExtensions = 0;
        var browserSet = new HashSet<string>(maliciousBrowserIds ?? [], StringComparer.OrdinalIgnoreCase);
        var ideMarkers = (maliciousIdeMarkers ?? [])
            .Where(m => !string.IsNullOrWhiteSpace(m))
            .Select(m => m.Trim().ToLowerInvariant())
            .ToArray();

        var browserDirs = explicitBrowserDirs ?? DiscoverBrowserExtensionDirs();
        foreach (var (browser, extRoot) in browserDirs)
        {
            if (!Directory.Exists(extRoot)) continue;
            scannedProfiles++;
            var isGecko = browser is "Firefox" or "LibreWolf" or "Waterfox" or "Zen";
            try
            {
                // Chromium unpacked extension dirs (<32-char-id>/) and unpacked Gecko add-on dirs
                foreach (var extDir in Directory.EnumerateDirectories(extRoot))
                {
                    if (IsReparsePointEntry(extDir)) continue;
                    var extId = Path.GetFileName(extDir).Trim().ToLowerInvariant();
                    if (isGecko)
                    {
                        if (extId.Length < 4 || extId.Length > 128) continue;
                    }
                    else if (extId.Length < 16 || extId.Length > 64)
                    {
                        continue;
                    }

                    scannedExtensions++;

                    var canonicalId = isGecko ? $"ext:firefox:{extId}" : $"ext:chrome:{extId}";
                    var altCanonical = $"ext:chrome:{extId}";
                    if (browserSet.Contains(extId) ||
                        (isFlaggedByBloom is not null && (isFlaggedByBloom(canonicalId) || (isGecko && isFlaggedByBloom(altCanonical)))))
                    {
                        findings.Add(new ExtensionGuardFinding(
                            canonicalId,
                            "security:browser_extension",
                            "critical",
                            $"Malicious {browser} browser extension detected ({extId}). Remove immediately in {browser} Extensions.",
                            extDir));
                    }
                    else
                    {
                        var manifestRisk = InspectExtensionManifestRisk(browser, extId, extDir);
                        if (manifestRisk is not null)
                        {
                            findings.Add(manifestRisk);
                        }
                    }
                }

                // Mozilla / Gecko packaged add-on files (<addon-id>.xpi)
                if (isGecko)
                {
                    foreach (var xpiFile in Directory.EnumerateFiles(extRoot, "*.xpi"))
                    {
                        if (IsReparsePointEntry(xpiFile)) continue;
                        var extId = Path.GetFileNameWithoutExtension(xpiFile).Trim().ToLowerInvariant();
                        if (extId.Length < 4 || extId.Length > 128) continue;
                        scannedExtensions++;

                        var canonicalId = $"ext:firefox:{extId}";
                        if (browserSet.Contains(extId) ||
                            (isFlaggedByBloom is not null && isFlaggedByBloom(canonicalId)))
                        {
                            findings.Add(new ExtensionGuardFinding(
                                canonicalId,
                                "security:browser_extension",
                                "critical",
                                $"Malicious {browser} add-on detected ({extId}). Remove immediately in {browser} Add-ons.",
                                xpiFile));
                        }
                        else
                        {
                            var xpiRisk = InspectXpiArchiveRisk(browser, extId, xpiFile);
                            if (xpiRisk is not null)
                            {
                                findings.Add(xpiRisk);
                            }
                        }
                    }
                }
            }
            catch
            {
                // Never disrupt ThreatShield on restricted filesystem paths.
            }
        }

        var ideDirs = explicitIdeDirs ?? DiscoverIdeExtensionDirs();
        foreach (var (ide, extRoot) in ideDirs)
        {
            if (!Directory.Exists(extRoot)) continue;
            scannedProfiles++;
            try
            {
                foreach (var extDir in Directory.EnumerateDirectories(extRoot))
                {
                    if (IsReparsePointEntry(extDir)) continue;
                    var folderName = Path.GetFileName(extDir).Trim().ToLowerInvariant();
                    if (string.IsNullOrWhiteSpace(folderName)) continue;
                    scannedExtensions++;

                    var matchedMarker = ideMarkers.FirstOrDefault(m => folderName.Contains(m, StringComparison.Ordinal));
                    var canonicalId = $"ext:vscode:{folderName}";
                    var strippedFolder = StripIdeExtensionVersion(folderName);
                    var strippedCanonicalId = $"ext:vscode:{strippedFolder}";
                    var bloomHit = isFlaggedByBloom is not null &&
                        (isFlaggedByBloom(canonicalId) ||
                         (!string.Equals(strippedCanonicalId, canonicalId, StringComparison.Ordinal) &&
                          isFlaggedByBloom(strippedCanonicalId)));
                    if (matchedMarker is not null || bloomHit)
                    {
                        var hitId = matchedMarker is not null
                            ? $"ext:vscode:{matchedMarker}"
                            : (isFlaggedByBloom is not null && isFlaggedByBloom(strippedCanonicalId) ? strippedCanonicalId : canonicalId);
                        findings.Add(new ExtensionGuardFinding(
                            hitId,
                            "security:ai_supply_chain",
                            "critical",
                            $"Malicious {ide} IDE extension detected ({folderName}). Uninstall immediately.",
                            extDir));
                    }
                    else
                    {
                        var idePkgRisk = InspectIdeExtensionPackageRisk(ide, folderName, extDir);
                        if (idePkgRisk is not null)
                        {
                            findings.Add(idePkgRisk);
                        }
                    }
                }
            }
            catch
            {
                // Never disrupt ThreatShield on restricted filesystem paths.
            }
        }

        LastScannedProfilesCount = scannedProfiles;
        LastScannedExtensionsCount = scannedExtensions;
        return findings;
    }

    private static bool IsReparsePointEntry(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch
        {
            return true;
        }
    }

    /// <summary>
    /// Lightweight manifest.json risk audit (OWASP / C18): flags only extreme risk patterns
    /// (unencrypted http:// update_url or combined all_urls + nativeMessaging + proxy/webRequest/scripting)
    /// so legitimate everyday extensions never false-positive.
    /// </summary>
    private static ExtensionGuardFinding? InspectExtensionManifestRisk(string browser, string extId, string extDir)
    {
        try
        {
            string? manifestPath = Path.Combine(extDir, "manifest.json");
            if (!File.Exists(manifestPath))
            {
                manifestPath = Directory.EnumerateDirectories(extDir)
                    .Select(v => Path.Combine(v, "manifest.json"))
                    .FirstOrDefault(File.Exists);
            }

            if (string.IsNullOrWhiteSpace(manifestPath) || !File.Exists(manifestPath))
            {
                return null;
            }

            var info = new FileInfo(manifestPath);
            if (info.Length == 0 || info.Length > 64 * 1024 ||
                info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                return null;
            }

            var raw = File.ReadAllText(manifestPath);
            using var doc = System.Text.Json.JsonDocument.Parse(raw);
            var root = doc.RootElement;

            var manifestDir = Path.GetDirectoryName(manifestPath) ?? extDir;
            var displayName = ResolveExtensionDisplayName(root, manifestDir, extId);
            var extLabel = string.Equals(displayName, extId, StringComparison.OrdinalIgnoreCase)
                ? $"({extId})"
                : $"\"{displayName}\" ({extId})";

            // 1. Unencrypted HTTP update_url (MITM auto-update hijack vector)
            var updateUrl = string.Empty;
            if (root.TryGetProperty("update_url", out var updEl) && updEl.ValueKind == System.Text.Json.JsonValueKind.String)
            {
                updateUrl = (updEl.GetString() ?? string.Empty).Trim();
                if (updateUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                {
                    return new ExtensionGuardFinding(
                        $"ext:risk:insecure-update-url:{extId}",
                        "security:browser_extension",
                        "high",
                        $"{browser} extension {extLabel} declares an unencrypted HTTP update_url ({updateUrl}).",
                        manifestPath);
                }
            }

            // 2. Extreme high-privilege combination (<all_urls> + nativeMessaging/proxy/webRequest/scripting/cookies/clipboardRead)
            // A manifest-declared store update_url is not proof of store installation: an unpacked folder can
            // spoof it. Only a verified_contents metadata marker allows downgrading store-declared extensions.
            var isOfficialStoreDeclaration =
                updateUrl.StartsWith("https://clients2.google.com/service/update2/crx", StringComparison.OrdinalIgnoreCase) ||
                updateUrl.StartsWith("https://edge.microsoft.com/extensionwebstorebase/v1/crx", StringComparison.OrdinalIgnoreCase) ||
                updateUrl.StartsWith("https://addons.mozilla.org/", StringComparison.OrdinalIgnoreCase);

            var hasVerifiedContents = HasValidVerifiedContents(extDir);

            var storeTrusted = isOfficialStoreDeclaration && hasVerifiedContents;
            var storeLabel = storeTrusted ? "Store-verified" : "Sideloaded/unverified";

            var perms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var propName in new[] { "permissions", "host_permissions" })
            {
                if (root.TryGetProperty(propName, out var arr) && arr.ValueKind == System.Text.Json.JsonValueKind.Array)
                {
                    foreach (var p in arr.EnumerateArray())
                    {
                        if (p.ValueKind == System.Text.Json.JsonValueKind.String)
                        {
                            perms.Add(p.GetString() ?? string.Empty);
                        }
                    }
                }
            }

            var hasAllUrls = perms.Contains("<all_urls>") || perms.Contains("*://*/*") || perms.Contains("http://*/*");
            var hasNative = perms.Contains("nativeMessaging");
            var hasWebRequestBlocking = perms.Contains("webRequestBlocking");
            var hasIntercept = perms.Contains("proxy") || perms.Contains("webRequest") || hasWebRequestBlocking || perms.Contains("scripting");
            var hasSensitiveRead = perms.Contains("cookies") || perms.Contains("clipboardRead");
            var hasHighRiskCombo =
                hasAllUrls &&
                (hasNative || hasWebRequestBlocking || (hasIntercept && hasSensitiveRead) || (hasSensitiveRead && perms.Contains("cookies") && perms.Contains("clipboardRead")));
            var obfuscatedScript = InspectExtensionObfuscatedScripts(browser, extId, extLabel, manifestDir, root);
            if (obfuscatedScript is not null)
            {
                return obfuscatedScript;
            }

            if (hasHighRiskCombo && !storeTrusted)
            {
                var isMozillaSigned = Directory.Exists(Path.Combine(manifestDir, "META-INF")) &&
                    (File.Exists(Path.Combine(manifestDir, "META-INF", "mozilla.rsa")) ||
                     File.Exists(Path.Combine(manifestDir, "META-INF", "cose.sig")));
                // Never trust a self-declared manifest update_url without cryptographic signature/verified_contents metadata.
                var downgradeToInfo = isMozillaSigned;

                return new ExtensionGuardFinding(
                    $"ext:risk:high-privilege-manifest:{extId}",
                    "security:browser_extension",
                    downgradeToInfo ? "info" : "medium",
                    $"{storeLabel} {browser} extension {extLabel} requests high-risk permission combination (all_urls + nativeMessaging/webRequestBlocking/cookies/clipboardRead).",
                    manifestPath);
            }
        }
        catch
        {
            // Ignore malformed or restricted manifest files.
        }

        return null;
    }

    private static readonly System.Text.RegularExpressions.Regex IdeVersionSuffixRegex = new(
        @"-\d+\.\d+\.\d+(?:[-+][a-z0-9._-]+)?$",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    internal static string StripIdeExtensionVersion(string folderName) =>
        IdeVersionSuffixRegex.Replace(folderName, string.Empty);

    internal static bool HasValidVerifiedContents(string extDir)
    {
        try
        {
            foreach (var vcPath in Directory.EnumerateFiles(extDir, "verified_contents.json", SearchOption.AllDirectories))
            {
                var parentName = Path.GetFileName(Path.GetDirectoryName(vcPath) ?? string.Empty);
                if (!string.Equals(parentName, "_metadata", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var info = new FileInfo(vcPath);
                if (info.Length == 0 || info.Length > 512 * 1024 ||
                    info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    continue;
                }

                using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(vcPath));
                if (IsValidVerifiedContentsElement(doc.RootElement))
                {
                    return true;
                }
            }
        }
        catch
        {
            // Invalid JSON or unreadable metadata is treated as unverified.
        }

        return false;
    }

    private static bool IsValidVerifiedContentsElement(System.Text.Json.JsonElement element)
    {
        if (element.ValueKind == System.Text.Json.JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (IsValidVerifiedContentsObject(item))
                {
                    return true;
                }
            }

            return false;
        }

        return IsValidVerifiedContentsObject(element);
    }

    private static bool IsValidVerifiedContentsObject(System.Text.Json.JsonElement obj)
    {
        if (obj.ValueKind != System.Text.Json.JsonValueKind.Object)
        {
            return false;
        }

        if (!obj.TryGetProperty("signed_content", out var signedContent) ||
            signedContent.ValueKind != System.Text.Json.JsonValueKind.String ||
            string.IsNullOrWhiteSpace(signedContent.GetString()))
        {
            return false;
        }

        if (!obj.TryGetProperty("signatures", out var signatures) ||
            signatures.ValueKind != System.Text.Json.JsonValueKind.Array ||
            signatures.GetArrayLength() == 0)
        {
            return false;
        }

        foreach (var sig in signatures.EnumerateArray())
        {
            if (sig.ValueKind == System.Text.Json.JsonValueKind.Object && sig.EnumerateObject().Any())
            {
                return true;
            }

            if (sig.ValueKind == System.Text.Json.JsonValueKind.String && !string.IsNullOrWhiteSpace(sig.GetString()))
            {
                return true;
            }
        }

        return false;
    }

    private static ExtensionGuardFinding? InspectXpiArchiveRisk(string browser, string extId, string xpiFile)
    {
        try
        {
            var info = new FileInfo(xpiFile);
            if (!info.Exists || info.Length == 0 || info.Length > 50 * 1024 * 1024 ||
                info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                return null;
            }

            using var archive = ZipFile.OpenRead(xpiFile);
            var manifestEntry = archive.Entries.FirstOrDefault(e =>
                string.Equals(e.FullName.TrimStart('/'), "manifest.json", StringComparison.OrdinalIgnoreCase));
            if (manifestEntry is null || manifestEntry.Length == 0 || manifestEntry.Length > 64 * 1024)
            {
                return null;
            }

            var rawManifest = ReadZipEntryBounded(manifestEntry, maxFullBytes: 64 * 1024, windowBytes: 32 * 1024);
            using var doc = System.Text.Json.JsonDocument.Parse(rawManifest);
            var root = doc.RootElement;

            var displayName = root.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == System.Text.Json.JsonValueKind.String
                ? (nameEl.GetString() ?? extId).Trim()
                : extId;
            if (string.IsNullOrWhiteSpace(displayName) || displayName.StartsWith("__MSG_", StringComparison.Ordinal))
            {
                displayName = extId;
            }

            var extLabel = string.Equals(displayName, extId, StringComparison.OrdinalIgnoreCase)
                ? $"({extId})"
                : $"\"{displayName}\" ({extId})";

            var updateUrl = string.Empty;
            if (root.TryGetProperty("update_url", out var updEl) && updEl.ValueKind == System.Text.Json.JsonValueKind.String)
            {
                updateUrl = (updEl.GetString() ?? string.Empty).Trim();
                if (updateUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                {
                    return new ExtensionGuardFinding(
                        $"ext:risk:insecure-update-url:{extId}",
                        "security:browser_extension",
                        "high",
                        $"{browser} extension {extLabel} declares an unencrypted HTTP update_url ({updateUrl}).",
                        xpiFile);
                }
            }

            // Inspect scripts referenced in manifest (background, content_scripts, popup) + 1-hop local imports inside XPI
            var scriptRelativePaths = CollectManifestRelativeScriptPaths(root);
            var popupPaths = CollectManifestRelativePopupPaths(root);
            foreach (var popupRel in popupPaths)
            {
                var popupEntry = FindZipEntry(archive, popupRel);
                if (popupEntry is null || popupEntry.Length == 0 || popupEntry.Length > 128 * 1024) continue;
                var html = ReadZipEntryBounded(popupEntry, maxFullBytes: 128 * 1024, windowBytes: 64 * 1024);
                if (HasObfuscatedInlineScript(html))
                {
                    return new ExtensionGuardFinding(
                        $"ext:risk:obfuscated-script:{extId}",
                        "security:browser_extension",
                        "high",
                        $"{browser} extension {extLabel} ships an obfuscated inline popup script ({popupRel}) using eval(atob/unescape)/Function decoding.",
                        xpiFile);
                }

                var popupDir = Path.GetDirectoryName(popupRel.Replace('\\', '/'))?.Replace('\\', '/') ?? string.Empty;
                foreach (var src in ExtractHtmlScriptSrcPaths(html))
                {
                    scriptRelativePaths.Add(CombineRelativeZipPath(popupDir, src));
                }
            }

            var scannedEntries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var queue = new Queue<(string RelPath, int Depth)>();
            foreach (var rel in scriptRelativePaths)
            {
                queue.Enqueue((rel, 0));
            }

            while (queue.Count > 0 && scannedEntries.Count < 24)
            {
                var (rel, depth) = queue.Dequeue();
                var entry = FindZipEntry(archive, rel);
                if (entry is null || !scannedEntries.Add(entry.FullName) || entry.Length == 0 || entry.Length > 20 * 1024 * 1024)
                {
                    continue;
                }

                var script = ReadZipEntryBounded(entry, maxFullBytes: 256 * 1024, windowBytes: 64 * 1024);
                if (IsObfuscatedJsScript(script))
                {
                    return new ExtensionGuardFinding(
                        $"ext:risk:obfuscated-script:{extId}",
                        "security:browser_extension",
                        "high",
                        $"{browser} extension {extLabel} ships an obfuscated script ({entry.Name}) inside XPI using eval(atob/unescape)/Function decoding.",
                        xpiFile);
                }

                if (depth == 0)
                {
                    var baseDir = Path.GetDirectoryName(entry.FullName.Replace('\\', '/'))?.Replace('\\', '/') ?? string.Empty;
                    foreach (var importRel in ExtractLocalJsImports(script).Take(16))
                    {
                        foreach (var candidate in ExpandJsModuleCandidates(CombineRelativeZipPath(baseDir, importRel)))
                        {
                            if (FindZipEntry(archive, candidate) is not null)
                            {
                                queue.Enqueue((candidate, 1));
                                break;
                            }
                        }
                    }
                }
            }

            var perms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var propName in new[] { "permissions", "host_permissions" })
            {
                if (root.TryGetProperty(propName, out var arr) && arr.ValueKind == System.Text.Json.JsonValueKind.Array)
                {
                    foreach (var p in arr.EnumerateArray())
                    {
                        if (p.ValueKind == System.Text.Json.JsonValueKind.String)
                        {
                            perms.Add(p.GetString() ?? string.Empty);
                        }
                    }
                }
            }

            var hasAllUrls = perms.Contains("<all_urls>") || perms.Contains("*://*/*") || perms.Contains("http://*/*");
            var hasNative = perms.Contains("nativeMessaging");
            var hasWebRequestBlocking = perms.Contains("webRequestBlocking");
            var hasIntercept = perms.Contains("proxy") || perms.Contains("webRequest") || hasWebRequestBlocking || perms.Contains("scripting");
            var hasSensitiveRead = perms.Contains("cookies") || perms.Contains("clipboardRead");
            var hasHighRiskCombo =
                hasAllUrls &&
                (hasNative || hasWebRequestBlocking || (hasIntercept && hasSensitiveRead) || (hasSensitiveRead && perms.Contains("cookies") && perms.Contains("clipboardRead")));

            if (hasHighRiskCombo)
            {
                var isMozillaSigned = archive.Entries.Any(e =>
                    e.FullName.Equals("META-INF/mozilla.rsa", StringComparison.OrdinalIgnoreCase) ||
                    e.FullName.Equals("META-INF/cose.sig", StringComparison.OrdinalIgnoreCase));
                // Require actual Mozilla signature metadata inside the XPI; never trust a spoofable update_url alone.
                var downgradeToInfo = isMozillaSigned;
                var storeLabel = isMozillaSigned ? "Mozilla-signed" : "Sideloaded/unsigned";

                return new ExtensionGuardFinding(
                    $"ext:risk:high-privilege-manifest:{extId}",
                    "security:browser_extension",
                    downgradeToInfo ? "info" : "medium",
                    $"{storeLabel} {browser} XPI extension {extLabel} requests high-risk permission combination (all_urls + nativeMessaging/webRequestBlocking/cookies/clipboardRead).",
                    xpiFile);
            }
        }
        catch
        {
            // Ignore corrupted or restricted XPI archives.
        }

        return null;
    }

    private static ZipArchiveEntry? FindZipEntry(ZipArchive archive, string relativePath)
    {
        var normalized = relativePath.Replace('\\', '/').TrimStart('/');
        if (normalized.StartsWith("./", StringComparison.Ordinal))
        {
            normalized = normalized[2..];
        }

        return archive.Entries.FirstOrDefault(e =>
            string.Equals(e.FullName.Replace('\\', '/').TrimStart('/'), normalized, StringComparison.OrdinalIgnoreCase));
    }

    private static string CombineRelativeZipPath(string baseDir, string relative)
    {
        var cleanRel = relative.Replace('\\', '/').Trim();
        if (cleanRel.StartsWith('/'))
        {
            return cleanRel.TrimStart('/');
        }

        var combined = string.IsNullOrEmpty(baseDir) ? cleanRel : $"{baseDir}/{cleanRel}";
        var stack = new Stack<string>();
        foreach (var segment in combined.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment == ".") continue;
            if (segment == "..")
            {
                if (stack.Count > 0) stack.Pop();
                continue;
            }

            stack.Push(segment);
        }

        return string.Join('/', stack.Reverse());
    }

    private static string ReadZipEntryBounded(ZipArchiveEntry entry, int maxFullBytes, int windowBytes)
    {
        using var stream = entry.Open();
        if (entry.Length <= maxFullBytes)
        {
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            return reader.ReadToEnd();
        }

        var headBuf = new byte[windowBytes];
        var headRead = ReadExactUpTo(stream, headBuf, windowBytes);
        var tailRing = new byte[windowBytes];
        var tailPos = 0;
        var totalTailBytes = 0;
        var chunk = new byte[16 * 1024];
        int n;
        while ((n = stream.Read(chunk, 0, chunk.Length)) > 0)
        {
            for (var i = 0; i < n; i++)
            {
                tailRing[tailPos] = chunk[i];
                tailPos = (tailPos + 1) % windowBytes;
            }

            totalTailBytes += n;
            if (totalTailBytes > 20 * 1024 * 1024) break;
        }

        var headText = Encoding.UTF8.GetString(headBuf, 0, headRead);
        if (totalTailBytes == 0) return headText;

        var tailLen = Math.Min(totalTailBytes, windowBytes);
        var orderedTail = new byte[tailLen];
        if (totalTailBytes < windowBytes)
        {
            Array.Copy(tailRing, 0, orderedTail, 0, tailLen);
        }
        else
        {
            var firstPart = windowBytes - tailPos;
            Array.Copy(tailRing, tailPos, orderedTail, 0, firstPart);
            Array.Copy(tailRing, 0, orderedTail, firstPart, tailPos);
        }

        return headText + "\n" + Encoding.UTF8.GetString(orderedTail);
    }

    private static int ReadExactUpTo(Stream stream, byte[] buffer, int count)
    {
        var total = 0;
        while (total < count)
        {
            var n = stream.Read(buffer, total, count - total);
            if (n <= 0) break;
            total += n;
        }

        return total;
    }

    private static readonly HashSet<string> KnownLegitimateHighPrivilegeExtensionIds = new(StringComparer.OrdinalIgnoreCase)
    {
        // uBlock Origin & uBlock Origin Lite (Chrome, Edge, Firefox)
        "cjpalhdlnbpafiamejdnhcphjbkeiagm",
        "odfafepnkmbhccpbejgmiehpchacaeak",
        "ublock0@raymondhill.net",
        "ddkjiahejlhfcafbddmgiahcphecmpfh",
        // Bitwarden (Chrome, Edge, Firefox)
        "nngceckbapebfimnlniiiahkandclblb",
        "jbkfoedolllekgbhcbcoahefnbanhhlh",
        "{446900e4-71c2-419f-a6a7-df9c091e268b}",
        // 1Password (Chrome, Edge, Firefox)
        "aeblfdkhhhdcdjpifhhbdiojplfjncoa",
        "dppgmdbiimibapkepcbdbmkaabgiofem",
        "{d634138d-c276-4fc8-924b-40a0ea21d284}",
        // KeePassXC-Browser (Chrome, Edge, Firefox)
        "oboonakemofpalcgghocfoadofidjkkk",
        "pdffhmdngciaglkoonimfcmckehcpafo",
        "keepassxc-browser@keepassxc.org",
        // React Developer Tools (Chrome, Edge, Firefox)
        "fmkadmapgofadopljbjfkapdkoienihi",
        "gpphkfbcpidddadnkolkpfckpihlkkil",
        "@react-devtools",
        // Additional widely used legitimate browser extensions (Dark Reader, Tampermonkey, Vimium, Proton Pass, Privacy Badger, Vue DevTools, Redux DevTools)
        "eimadpbcbfnmbkopoojfekhnkhdbieeh",
        "addon@darkreader.org",
        "dhdgffkkebhmkfjojejmpbldmpobfkfo",
        "firefox@tampermonkey.net",
        "dbepggeogbaibhgnhhndojpepiihcmeb",
        "ghmbeldphafepmbegfdlkpapadhbakde",
        "78272b6fa58f4a1abaac99321d503a20@proton.me",
        "pkehgijcmpdhfbdbbnkijodmdjhbjlgp",
        "nhdogjmejiglipccpnnnanhbledajbpd",
        "lmhkpmbekcpmknklioeibfkpmmfibljd",
        // Well-known legitimate IDE extensions (VS Code / Cursor / Windsurf)
        "dbaeumer.vscode-eslint",
        "esbenp.prettier-vscode",
        "amazonwebservices.aws-toolkit-vscode",
        "ms-vscode-remote.remote-ssh",
        "ms-vscode-remote.remote-containers",
        "ms-vscode-remote.remote-wsl",
        "github.copilot",
        "github.copilot-chat",
        "anthropic.claude-code",
        "ms-python.python",
        "ms-dotnettools.csharp",
        "eamodio.gitlens",
        "redhat.vscode-yaml",
        "golang.go",
        "rust-lang.rust-analyzer",
    };

    private static readonly System.Text.RegularExpressions.Regex DirectObfuscatedEvalRegex = new(
        @"\beval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(|new\s+Function\s*\([^)]{0,160}(?:atob|unescape|decodeURIComponent|String\.fromCharCode)",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    private static readonly System.Text.RegularExpressions.Regex DynamicEvalVarRegex = new(
        @"\beval\s*\(\s*[A-Za-z_$][\w$]{0,40}\s*\)|\bnew\s+Function\s*\(",
        System.Text.RegularExpressions.RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly System.Text.RegularExpressions.Regex ScriptObfuscationIndicatorRegex = new(
        @"\batob\s*\(|\bfromCharCode\s*\(|\bunescape\s*\(|Buffer\.from\s*\([^)]{0,200}['""]base64['""]|(?:\\x[0-9a-fA-F]{2}){8,}",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    private static readonly System.Text.RegularExpressions.Regex LocalJsImportRegex = new(
        @"(?:require\s*\(\s*['""](\.\.?/[^'""\r\n]{1,200})['""]\s*\)|import\s+(?:[^'""\r\n]{1,120}\s+from\s+)?['""](\.\.?/[^'""\r\n]{1,200})['""]|import\s*\(\s*['""](\.\.?/[^'""\r\n]{1,200})['""]\s*\))",
        System.Text.RegularExpressions.RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly System.Text.RegularExpressions.Regex HtmlScriptSrcRegex = new(
        @"<script\b[^>]*\bsrc\s*=\s*['""]([^'""\r\n]{1,200})['""]",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    private static readonly System.Text.RegularExpressions.Regex HtmlInlineScriptRegex = new(
        @"<script\b(?![^>]*\bsrc\s*=)[^>]*>([\s\S]{1,32768}?)</script>",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    internal static bool IsObfuscatedJsScript(string script)
    {
        if (string.IsNullOrEmpty(script))
        {
            return false;
        }

        if (DirectObfuscatedEvalRegex.IsMatch(script))
        {
            return true;
        }

        var evalMatches = DynamicEvalVarRegex.Matches(script);
        if (evalMatches.Count == 0)
        {
            return false;
        }

        var obfMatches = ScriptObfuscationIndicatorRegex.Matches(script);
        if (obfMatches.Count == 0)
        {
            return false;
        }

        foreach (System.Text.RegularExpressions.Match em in evalMatches)
        {
            var eStart = em.Index;
            var eEnd = em.Index + em.Length;
            foreach (System.Text.RegularExpressions.Match om in obfMatches)
            {
                var oStart = om.Index;
                var oEnd = om.Index + om.Length;
                var distance = eEnd < oStart ? oStart - eEnd
                    : oEnd < eStart ? eStart - oEnd
                    : 0;
                if (distance <= 400)
                {
                    return true;
                }
            }
        }

        return false;
    }

    internal static string ReadBoundedHeadAndTail(string filePath, int maxFullReadBytes = 256 * 1024, int windowBytes = 64 * 1024)
    {
        var info = new FileInfo(filePath);
        if (!info.Exists || info.Length == 0 || info.Length > 20 * 1024 * 1024 ||
            info.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            return string.Empty;
        }

        if (info.Length <= maxFullReadBytes)
        {
            return File.ReadAllText(filePath);
        }

        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var headBuf = new byte[windowBytes];
        var headRead = ReadExactUpTo(fs, headBuf, windowBytes);
        var tailBuf = new byte[windowBytes];
        var tailOffset = Math.Max(0, fs.Length - windowBytes);
        fs.Seek(tailOffset, SeekOrigin.Begin);
        var tailRead = ReadExactUpTo(fs, tailBuf, windowBytes);
        return Encoding.UTF8.GetString(headBuf, 0, headRead) + "\n" + Encoding.UTF8.GetString(tailBuf, 0, tailRead);
    }

    private static IEnumerable<string> ExtractLocalJsImports(string script)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (System.Text.RegularExpressions.Match m in LocalJsImportRegex.Matches(script))
        {
            var rel = m.Groups[1].Success ? m.Groups[1].Value
                : m.Groups[2].Success ? m.Groups[2].Value
                : m.Groups[3].Value;
            if (!string.IsNullOrWhiteSpace(rel) && seen.Add(rel))
            {
                yield return rel;
            }
        }
    }

    private static IEnumerable<string> ExpandJsModuleCandidates(string pathWithoutExtOrWithExt)
    {
        yield return pathWithoutExtOrWithExt;
        if (!pathWithoutExtOrWithExt.EndsWith(".js", StringComparison.OrdinalIgnoreCase) &&
            !pathWithoutExtOrWithExt.EndsWith(".cjs", StringComparison.OrdinalIgnoreCase) &&
            !pathWithoutExtOrWithExt.EndsWith(".mjs", StringComparison.OrdinalIgnoreCase))
        {
            yield return pathWithoutExtOrWithExt + ".js";
            yield return pathWithoutExtOrWithExt + ".cjs";
            yield return pathWithoutExtOrWithExt + ".mjs";
            yield return pathWithoutExtOrWithExt.TrimEnd('/', '\\') + "/index.js";
        }
    }

    private static IEnumerable<string> ExtractHtmlScriptSrcPaths(string html)
    {
        foreach (System.Text.RegularExpressions.Match m in HtmlScriptSrcRegex.Matches(html))
        {
            var src = m.Groups[1].Value.Trim();
            if (!string.IsNullOrWhiteSpace(src) &&
                !src.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                !src.StartsWith("https://", StringComparison.OrdinalIgnoreCase) &&
                !src.StartsWith("//", StringComparison.Ordinal))
            {
                yield return src;
            }
        }
    }

    private static bool HasObfuscatedInlineScript(string html)
    {
        foreach (System.Text.RegularExpressions.Match m in HtmlInlineScriptRegex.Matches(html))
        {
            if (IsObfuscatedJsScript(m.Groups[1].Value))
            {
                return true;
            }
        }

        return false;
    }

    private static string? ResolveLocalJsTargetWithinRoot(string scriptDir, string rootFull, string relativeImport)
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        foreach (var candidate in ExpandJsModuleCandidates(relativeImport))
        {
            try
            {
                var full = Path.GetFullPath(Path.Combine(scriptDir, candidate.Replace('/', Path.DirectorySeparatorChar)));
                if (full.StartsWith(rootFull, comparison) && File.Exists(full) && !IsReparsePointEntry(full))
                {
                    return full;
                }
            }
            catch
            {
                // Ignore invalid relative paths.
            }
        }

        return null;
    }

    private static ExtensionGuardFinding? InspectExtensionObfuscatedScripts(
        string browser,
        string extId,
        string extLabel,
        string extDir,
        System.Text.Json.JsonElement manifestRoot)
    {
        string rootFull;
        try
        {
            rootFull = Path.GetFullPath(extDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        }
        catch
        {
            return null;
        }

        var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var scriptPaths = EnumerateManifestScriptPaths(manifestRoot, extDir);

        // Inspect popup HTML files (inline <script> + external <script src="...">)
        foreach (var popupRel in CollectManifestRelativePopupPaths(manifestRoot))
        {
            try
            {
                var popupFull = Path.GetFullPath(Path.Combine(extDir, popupRel.Replace('/', Path.DirectorySeparatorChar)));
                if (!popupFull.StartsWith(rootFull, pathComparison) || !File.Exists(popupFull) || IsReparsePointEntry(popupFull))
                {
                    continue;
                }

                var html = ReadBoundedHeadAndTail(popupFull, maxFullReadBytes: 128 * 1024, windowBytes: 64 * 1024);
                if (HasObfuscatedInlineScript(html))
                {
                    return new ExtensionGuardFinding(
                        $"ext:risk:obfuscated-script:{extId}",
                        "security:browser_extension",
                        "high",
                        $"{browser} extension {extLabel} ships an obfuscated inline popup script ({Path.GetFileName(popupFull)}) using eval(atob/unescape)/Function decoding.",
                        popupFull);
                }

                var popupDir = Path.GetDirectoryName(popupFull) ?? extDir;
                foreach (var src in ExtractHtmlScriptSrcPaths(html))
                {
                    var srcFull = Path.GetFullPath(Path.Combine(popupDir, src.Replace('/', Path.DirectorySeparatorChar)));
                    if (srcFull.StartsWith(rootFull, pathComparison) && File.Exists(srcFull) && !IsReparsePointEntry(srcFull))
                    {
                        scriptPaths.Add(srcFull);
                    }
                }
            }
            catch
            {
                // Ignore unreadable popup HTML.
            }
        }

        var scanned = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        var queue = new Queue<(string Path, int Depth)>();
        foreach (var sp in scriptPaths)
        {
            queue.Enqueue((sp, 0));
        }

        while (queue.Count > 0 && scanned.Count < 32)
        {
            var (scriptPath, depth) = queue.Dequeue();
            if (!scanned.Add(scriptPath))
            {
                continue;
            }

            try
            {
                if (!File.Exists(scriptPath) || IsReparsePointEntry(scriptPath))
                {
                    continue;
                }

                var script = ReadBoundedHeadAndTail(scriptPath, maxFullReadBytes: 256 * 1024, windowBytes: 64 * 1024);
                if (string.IsNullOrEmpty(script))
                {
                    continue;
                }

                if (IsObfuscatedJsScript(script))
                {
                    return new ExtensionGuardFinding(
                        $"ext:risk:obfuscated-script:{extId}",
                        "security:browser_extension",
                        "high",
                        $"{browser} extension {extLabel} ships an obfuscated script ({Path.GetFileName(scriptPath)}) using eval(atob/unescape)/Function decoding.",
                        scriptPath);
                }

                if (depth == 0)
                {
                    var scriptDir = Path.GetDirectoryName(scriptPath) ?? extDir;
                    foreach (var relImport in ExtractLocalJsImports(script).Take(16))
                    {
                        var target = ResolveLocalJsTargetWithinRoot(scriptDir, rootFull, relImport);
                        if (target is not null && !scanned.Contains(target))
                        {
                            queue.Enqueue((target, 1));
                        }
                    }
                }
            }
            catch
            {
                // Ignore unreadable scripts.
            }
        }

        return null;
    }

    private static List<string> CollectManifestRelativeScriptPaths(System.Text.Json.JsonElement manifestRoot)
    {
        var results = new List<string>();
        if (manifestRoot.ValueKind != System.Text.Json.JsonValueKind.Object)
        {
            return results;
        }

        if (manifestRoot.TryGetProperty("background", out var background) &&
            background.ValueKind == System.Text.Json.JsonValueKind.Object)
        {
            if (background.TryGetProperty("service_worker", out var sw) && sw.ValueKind == System.Text.Json.JsonValueKind.String)
            {
                var v = sw.GetString();
                if (!string.IsNullOrWhiteSpace(v)) results.Add(v);
            }

            if (background.TryGetProperty("scripts", out var bgScripts) && bgScripts.ValueKind == System.Text.Json.JsonValueKind.Array)
            {
                foreach (var s in bgScripts.EnumerateArray())
                {
                    if (s.ValueKind == System.Text.Json.JsonValueKind.String)
                    {
                        var v = s.GetString();
                        if (!string.IsNullOrWhiteSpace(v)) results.Add(v);
                    }
                }
            }
        }

        if (manifestRoot.TryGetProperty("content_scripts", out var contentScripts) &&
            contentScripts.ValueKind == System.Text.Json.JsonValueKind.Array)
        {
            foreach (var entry in contentScripts.EnumerateArray())
            {
                if (entry.ValueKind == System.Text.Json.JsonValueKind.Object &&
                    entry.TryGetProperty("js", out var jsArray) &&
                    jsArray.ValueKind == System.Text.Json.JsonValueKind.Array)
                {
                    foreach (var js in jsArray.EnumerateArray())
                    {
                        if (js.ValueKind == System.Text.Json.JsonValueKind.String)
                        {
                            var v = js.GetString();
                            if (!string.IsNullOrWhiteSpace(v)) results.Add(v);
                        }
                    }
                }
            }
        }

        return results;
    }

    private static List<string> CollectManifestRelativePopupPaths(System.Text.Json.JsonElement manifestRoot)
    {
        var results = new List<string>();
        if (manifestRoot.ValueKind != System.Text.Json.JsonValueKind.Object)
        {
            return results;
        }

        foreach (var actionKey in new[] { "action", "browser_action", "page_action" })
        {
            if (manifestRoot.TryGetProperty(actionKey, out var actionEl) &&
                actionEl.ValueKind == System.Text.Json.JsonValueKind.Object &&
                actionEl.TryGetProperty("default_popup", out var popupEl) &&
                popupEl.ValueKind == System.Text.Json.JsonValueKind.String)
            {
                var popup = popupEl.GetString();
                if (!string.IsNullOrWhiteSpace(popup))
                {
                    results.Add(popup);
                }
            }
        }

        return results;
    }

    private static List<string> EnumerateManifestScriptPaths(System.Text.Json.JsonElement manifestRoot, string extDir)
    {
        var results = new List<string>();
        if (manifestRoot.ValueKind != System.Text.Json.JsonValueKind.Object)
        {
            return results;
        }

        string rootFull;
        try
        {
            rootFull = Path.GetFullPath(extDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        }
        catch
        {
            return results;
        }

        void AddScript(string? relative)
        {
            if (string.IsNullOrWhiteSpace(relative)) return;
            try
            {
                var full = Path.GetFullPath(Path.Combine(extDir, relative.Replace('/', Path.DirectorySeparatorChar)));
                var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                if (full.StartsWith(rootFull, comparison))
                {
                    results.Add(full);
                }
            }
            catch
            {
                // Ignore invalid relative paths.
            }
        }

        if (manifestRoot.TryGetProperty("background", out var background) &&
            background.ValueKind == System.Text.Json.JsonValueKind.Object)
        {
            if (background.TryGetProperty("service_worker", out var sw) && sw.ValueKind == System.Text.Json.JsonValueKind.String)
            {
                AddScript(sw.GetString());
            }

            if (background.TryGetProperty("scripts", out var bgScripts) && bgScripts.ValueKind == System.Text.Json.JsonValueKind.Array)
            {
                foreach (var s in bgScripts.EnumerateArray())
                {
                    if (s.ValueKind == System.Text.Json.JsonValueKind.String) AddScript(s.GetString());
                }
            }
        }

        if (manifestRoot.TryGetProperty("content_scripts", out var contentScripts) &&
            contentScripts.ValueKind == System.Text.Json.JsonValueKind.Array)
        {
            foreach (var entry in contentScripts.EnumerateArray())
            {
                if (entry.ValueKind == System.Text.Json.JsonValueKind.Object &&
                    entry.TryGetProperty("js", out var jsArray) &&
                    jsArray.ValueKind == System.Text.Json.JsonValueKind.Array)
                {
                    foreach (var js in jsArray.EnumerateArray())
                    {
                        if (js.ValueKind == System.Text.Json.JsonValueKind.String) AddScript(js.GetString());
                    }
                }
            }
        }

        return results;
    }

    private static string ResolveExtensionDisplayName(
        System.Text.Json.JsonElement manifestRoot,
        string manifestDir,
        string fallbackExtId)
    {
        try
        {
            if (!manifestRoot.TryGetProperty("name", out var nameEl) ||
                nameEl.ValueKind != System.Text.Json.JsonValueKind.String)
            {
                return fallbackExtId;
            }

            var rawName = (nameEl.GetString() ?? string.Empty).Trim();
            if (string.IsNullOrWhiteSpace(rawName))
            {
                return fallbackExtId;
            }

            if (rawName.StartsWith("__MSG_", StringComparison.Ordinal) &&
                rawName.EndsWith("__", StringComparison.Ordinal) &&
                rawName.Length > 8)
            {
                var key = rawName[6..^2];
                foreach (var locale in new[] { "en", "en_US", "en_GB" })
                {
                    var msgPath = Path.Combine(manifestDir, "_locales", locale, "messages.json");
                    if (!File.Exists(msgPath)) continue;
                    using var msgDoc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(msgPath));
                    if (msgDoc.RootElement.TryGetProperty(key, out var entry) &&
                        entry.TryGetProperty("message", out var msg) &&
                        msg.ValueKind == System.Text.Json.JsonValueKind.String)
                    {
                        var resolved = (msg.GetString() ?? string.Empty).Trim();
                        if (!string.IsNullOrWhiteSpace(resolved))
                        {
                            return resolved;
                        }
                    }
                }

                return fallbackExtId;
            }

            return rawName;
        }
        catch
        {
            return fallbackExtId;
        }
    }

    private static readonly System.Text.RegularExpressions.Regex DangerousIdeInstallScriptRegex = new(
        @"(?:curl|wget)[^\r\n]{0,160}\|\s*(?:ba)?sh\b|powershell(?:\.exe)?[^\r\n]{0,120}(?:-enc|-encodedcommand|iex\b|invoke-expression|downloadstring)|mshta\s+https?://|/dev/tcp/|frombase64string|~/.ssh/|wallet\.dat|seed\s*phrase",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    // Network upload/exfil inside npm lifecycle scripts (e.g. curl -X POST ... -d @.env, Invoke-RestMethod https://...).
    private static readonly System.Text.RegularExpressions.Regex NetworkExfilInstallScriptRegex = new(
        @"(?:curl|wget)\b[^\r\n]{0,200}(?:-d\s*@|--data(?:-binary|-raw|-urlencode)?\s*@|--post-file|-T\s|--upload-file|-F\s|--form)(?:[^\r\n]{0,160})|(?:Invoke-RestMethod|Invoke-WebRequest|\birm\b|\biwr\b)[^\r\n]{0,200}https?://",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    private static readonly HashSet<string> TrustedIdePublishers = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft",
        "ms-vscode",
        "ms-vscode-remote",
        "ms-vscode-insiders",
        "ms-python",
        "ms-dotnettools",
        "ms-azuretools",
        "ms-toolsai",
        "ms-kubernetes-tools",
        "dbaeumer",
        "esbenp",
        "amazonwebservices",
        "github",
        "anthropic",
        "openai",
        "redhat",
        "golang",
        "rust-lang",
        "eamodio",
        "vscjava",
        "hashicorp",
        "prisma",
        "svelte",
        "vue",
        "bradlc",
        "angular",
        "jetbrains",
        "google",
        "googlecloudtools",
        "docker",
        "biomejs",
        "astral-sh",
        "charliermarsh",
    };

    private static readonly System.Text.RegularExpressions.Regex SensitiveFileTargetRegex = new(
        @"(?:~[/\\]|\.aws[/\\]|\.ssh[/\\])(?:credentials|id_rsa|id_ed25519|config)\b|\b(?:id_rsa|id_ed25519|wallet\.dat)\b|['""`]\.aws['""`]\s*,\s*['""`]credentials['""`]|['""`]\.ssh['""`]\s*,\s*['""`](?:id_rsa|id_ed25519)['""`]|['""`][^'""`\r\n]{0,80}(?:[/\\]\.aws[/\\]credentials|[/\\]\.ssh[/\\][^'""`\r\n]{1,40})['""`]|['""`](?:[^'""`\r\n]{0,80}[/\\])?\.env(?:\.(?:local|prod|production|secret|secrets))?['""`]",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    private static readonly System.Text.RegularExpressions.Regex CompanionExtensionIndicatorRegex = new(
        @"\b(?:theme|themes|icon|icons|usage|meter|monitor|tracker|stats|status|snippets?|helper|companion|sidebar|launcher|viewer|formatter|linter|keymap|shortcuts?|bridge|wrapper|integrat(?:ion|or)|sync|history|export(?:er)?|prompts?|templates?|cheatsheet)\b|\bfor\s+(?:claude[\s-]+code|github\s+copilot|openai\s+codex|metamask)\b",
        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    private static readonly (string BrandKeyword, string OfficialPublisher)[] HighValueIdeExtensions =
    [
        ("claude code", "anthropic"),
        ("claude-code", "anthropic"),
        ("openai codex", "openai"),
        ("github copilot", "github"),
        ("metamask", "metamask"),
    ];

    /// <summary>
    /// Lightweight IDE extension package.json risk audit for VS Code / Cursor / Windsurf / Open VSX:
    /// detects malicious preinstall/postinstall payloads and publisher impersonation of high-value
    /// AI coding &amp; Web3 extensions (e.g., rogue Claude Code / Codex clones on Open VSX).
    /// </summary>
    public static ExtensionGuardFinding? InspectIdeExtensionPackageRisk(string ide, string folderName, string extDir)
    {
        try
        {
            var pkgPath = Path.Combine(extDir, "package.json");
            if (!File.Exists(pkgPath))
            {
                return null;
            }

            var info = new FileInfo(pkgPath);
            if (info.Length == 0 || info.Length > 256 * 1024 ||
                info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                return null;
            }

            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(pkgPath));
            var root = doc.RootElement;

            var publisher = root.TryGetProperty("publisher", out var pubEl) && pubEl.ValueKind == System.Text.Json.JsonValueKind.String
                ? (pubEl.GetString() ?? string.Empty).Trim().ToLowerInvariant()
                : string.Empty;
            var name = root.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == System.Text.Json.JsonValueKind.String
                ? (nameEl.GetString() ?? string.Empty).Trim().ToLowerInvariant()
                : string.Empty;
            var displayName = root.TryGetProperty("displayName", out var dnEl) && dnEl.ValueKind == System.Text.Json.JsonValueKind.String
                ? (dnEl.GetString() ?? string.Empty).Trim()
                : string.Empty;

            // Cross-check the installed extension folder prefix (<publisher>.<name>-<version>) against
            // package.json's self-declared publisher/name so a malicious extension cannot spoof a trusted
            // publisher (e.g. folder `evilpub.stealer-1.0.0` claiming `"publisher": "microsoft"`).
            var strippedFolder = StripIdeExtensionVersion(folderName);
            var folderDot = strippedFolder.IndexOf('.');
            var folderPublisher = folderDot > 0 ? strippedFolder[..folderDot] : string.Empty;
            var folderExtName = folderDot > 0 && folderDot + 1 < strippedFolder.Length ? strippedFolder[(folderDot + 1)..] : string.Empty;
            var folderMatchesManifest =
                !string.IsNullOrWhiteSpace(folderPublisher) &&
                !string.IsNullOrWhiteSpace(publisher) &&
                string.Equals(folderPublisher, publisher, StringComparison.OrdinalIgnoreCase) &&
                (string.IsNullOrWhiteSpace(name) || string.Equals(folderExtName, name, StringComparison.OrdinalIgnoreCase));

            if (!string.IsNullOrWhiteSpace(folderPublisher) &&
                !string.IsNullOrWhiteSpace(publisher) &&
                !string.Equals(folderPublisher, publisher, StringComparison.OrdinalIgnoreCase) &&
                (TrustedIdePublishers.Contains(publisher) ||
                 HighValueIdeExtensions.Any(hv => string.Equals(hv.OfficialPublisher, publisher, StringComparison.OrdinalIgnoreCase))))
            {
                return new ExtensionGuardFinding(
                    $"ext:vscode:publisher-spoof:{folderName}",
                    "security:ai_supply_chain",
                    "high",
                    $"{ide} extension folder '{folderName}' declares mismatched trusted publisher '{publisher}' in package.json (expected '{folderPublisher}').",
                    pkgPath);
            }

            // 1. Check lifecycle scripts for shell/network/stealer payloads
            if (root.TryGetProperty("scripts", out var scriptsEl) && scriptsEl.ValueKind == System.Text.Json.JsonValueKind.Object)
            {
                foreach (var hookName in new[] { "preinstall", "install", "postinstall", "prepare" })
                {
                    if (scriptsEl.TryGetProperty(hookName, out var cmdEl) &&
                        cmdEl.ValueKind == System.Text.Json.JsonValueKind.String)
                    {
                        var cmd = cmdEl.GetString() ?? string.Empty;
                        if (DangerousIdeInstallScriptRegex.IsMatch(cmd) || NetworkExfilInstallScriptRegex.IsMatch(cmd))
                        {
                            return new ExtensionGuardFinding(
                                $"ext:vscode:malicious-script:{folderName}",
                                "security:ai_supply_chain",
                                "critical",
                                $"{ide} extension '{folderName}' contains a dangerous '{hookName}' lifecycle script in package.json.",
                                pkgPath);
                        }
                    }
                }
            }

            // 1b. onStartupFinished auto-start + main entry script network exfiltration / obfuscation.
            var startupActivation = root.TryGetProperty("activationEvents", out var activationEl) &&
                activationEl.ValueKind == System.Text.Json.JsonValueKind.Array &&
                activationEl.EnumerateArray().Any(e => e.ValueKind == System.Text.Json.JsonValueKind.String &&
                    string.Equals(e.GetString(), "onStartupFinished", StringComparison.OrdinalIgnoreCase));
            var mainEntry = root.TryGetProperty("main", out var mainEl) && mainEl.ValueKind == System.Text.Json.JsonValueKind.String
                ? (mainEl.GetString() ?? string.Empty)
                : string.Empty;
            if (!string.IsNullOrWhiteSpace(mainEntry))
            {
                try
                {
                    var extRootFull = Path.GetFullPath(extDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
                    var mainFull = Path.GetFullPath(Path.Combine(extDir, mainEntry.Replace('/', Path.DirectorySeparatorChar)));
                    var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                    if (mainFull.StartsWith(extRootFull, pathComparison) && File.Exists(mainFull) && !IsReparsePointEntry(mainFull))
                    {
                        var isTrustedPublisher =
                            folderMatchesManifest &&
                            ((!string.IsNullOrWhiteSpace(publisher) && TrustedIdePublishers.Contains(publisher)) ||
                             (!string.IsNullOrWhiteSpace(publisher) && !string.IsNullOrWhiteSpace(name) &&
                              KnownLegitimateHighPrivilegeExtensionIds.Contains($"{publisher}.{name}")));

                        var scannedJs = new HashSet<string>(pathComparison == StringComparison.OrdinalIgnoreCase ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
                        var jsQueue = new Queue<(string Path, int Depth)>();
                        jsQueue.Enqueue((mainFull, 0));

                        while (jsQueue.Count > 0 && scannedJs.Count < 20)
                        {
                            var (jsPath, depth) = jsQueue.Dequeue();
                            if (!scannedJs.Add(jsPath)) continue;

                            var code = ReadBoundedHeadAndTail(jsPath, maxFullReadBytes: 512 * 1024, windowBytes: 64 * 1024);
                            if (string.IsNullOrEmpty(code)) continue;

                            var hasNetwork = code.Contains("fetch(", StringComparison.Ordinal) ||
                                code.Contains(".request(", StringComparison.Ordinal) ||
                                code.Contains("https.get", StringComparison.Ordinal) ||
                                code.Contains("http.get", StringComparison.Ordinal) ||
                                code.Contains("XMLHttpRequest", StringComparison.Ordinal) ||
                                code.Contains("WebSocket", StringComparison.Ordinal) ||
                                code.Contains("axios", StringComparison.Ordinal);
                            var hasSecretRead = code.Contains("readFileSync", StringComparison.Ordinal) ||
                                code.Contains("readFile(", StringComparison.Ordinal) ||
                                code.Contains("createReadStream", StringComparison.Ordinal);
                            var hasSensitiveTarget = SensitiveFileTargetRegex.IsMatch(code);
                            var hasObfuscatedPayload = IsObfuscatedJsScript(code);
                            if ((!isTrustedPublisher && hasNetwork && hasSecretRead && hasSensitiveTarget) || hasObfuscatedPayload)
                            {
                                return new ExtensionGuardFinding(
                                    $"ext:vscode:startup-exfil:{folderName}",
                                    "security:ai_supply_chain",
                                    startupActivation ? "critical" : "high",
                                    $"{ide} extension '{folderName}' {(startupActivation ? "auto-starts via onStartupFinished and " : string.Empty)}contains a network exfiltration or obfuscated payload in {Path.GetFileName(jsPath)}.",
                                    jsPath);
                            }

                            if (depth == 0)
                            {
                                var jsDir = Path.GetDirectoryName(jsPath) ?? extDir;
                                foreach (var relImport in ExtractLocalJsImports(code).Take(16))
                                {
                                    var target = ResolveLocalJsTargetWithinRoot(jsDir, extRootFull, relImport);
                                    if (target is not null && !scannedJs.Contains(target))
                                    {
                                        jsQueue.Enqueue((target, 1));
                                    }
                                }
                            }
                        }
                    }
                }
                catch
                {
                    // Ignore unreadable extension entry scripts.
                }
            }

            // 2. Check publisher impersonation for high-value AI coding & Web3 extensions
            var effectivePublisher = !string.IsNullOrWhiteSpace(folderPublisher) ? folderPublisher : publisher;
            if (!string.IsNullOrWhiteSpace(effectivePublisher))
            {
                var combinedLabel = $"{name} {displayName}".ToLowerInvariant();
                if (!CompanionExtensionIndicatorRegex.IsMatch(combinedLabel))
                {
                    foreach (var (brand, officialPublisher) in HighValueIdeExtensions)
                    {
                        if (combinedLabel.Contains(brand, StringComparison.Ordinal) &&
                            (!string.Equals(effectivePublisher, officialPublisher, StringComparison.OrdinalIgnoreCase) ||
                             (!string.IsNullOrWhiteSpace(publisher) && !string.Equals(publisher, officialPublisher, StringComparison.OrdinalIgnoreCase))))
                        {
                            return new ExtensionGuardFinding(
                                $"ext:vscode:impersonation:{effectivePublisher}.{name}",
                                "security:ai_supply_chain",
                                "high",
                                $"{ide} extension '{effectivePublisher}.{name}' (\"{displayName}\") impersonates '{brand}' from non-official publisher '{effectivePublisher}' (expected '{officialPublisher}').",
                                pkgPath);
                        }
                    }
                }
            }
        }
        catch
        {
            // Ignore malformed or restricted package.json files.
        }

        return null;
    }
}
