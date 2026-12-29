// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.RegularExpressions;

namespace LockTier.Core.Protection;

/// <summary>
/// A stable identity for an executable across versioned install folders. Updates move
/// <c>GoogleUpdater\157.0.8089.0\updater.exe</c> to <c>158.x\updater.exe</c> and Codex uses a hash
/// folder, so a path-exact decision asked again after every update. The family key replaces version
/// and hash segments with <c>*</c> while preserving MSIX package/publisher identity, component
/// suffixes (e.g. <c>v1.0-backend</c> vs <c>v2.0-frontend</c>), the executable name, and the rest
/// of the path so blocking one app never blocks unrelated sibling apps.
/// </summary>
public static class ProtectionPathFamily
{
    private static readonly Regex SemverPrereleaseSuffixRegex = new(
        @"^(?:alpha|beta|rc|pre|preview|dev|nightly|canary|snapshot|insiders?|next|build|exp|experimental|[0-9]+)(?:[.\-_]?[0-9a-z]+)*$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex YearlyCreativeFolderRegex = new(
        @"^(?<prefix>(?:Adobe\s+[A-Za-z0-9 +\-]+|Premiere Pro|After Effects|Photoshop|Illustrator|InDesign|Lightroom(?:\s+Classic)?|Cinema 4D|FL Studio|Ableton Live|DaVinci Resolve|Clip Studio(?:\s+Paint)?|Affinity\s+[A-Za-z]+))\s+20\d{2}(?:\.\d+)?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex JetBrainsIdeFolderRegex = new(
        @"^(?<prefix>(?:IntelliJ IDEA(?:\s+(?:Community|Ultimate)(?:\s+Edition)?)?|PyCharm(?:\s+(?:Community|Professional)(?:\s+Edition)?)?|WebStorm|Rider|GoLand|CLion|DataGrip|PhpStorm|RubyMine|RustRover|AppCode|Fleet))\s+20\d{2}(?:\.\d+)*$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex JdkFolderRegex = new(
        @"^(?<prefix>(?:jdk|jre|temurin|zulu|corretto|openjdk|graalvm|semeru|liberica|sapmachine|microsoft-jdk|amazon-corretto)[\-_]?)(?:[0-9]+(?:[._+\-][0-9a-z]+)*)(?<suffix>\.jdk)?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex JavaOpenJdkFolderRegex = new(
        @"^java-[0-9]+(?:\.[0-9]+)*-(?<suffix>openjdk(?:-[a-z0-9_]+)?)$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private static readonly Regex NodeFolderRegex = new(
        @"^node-v?[0-9]+(?:\.[0-9]+)+(?<suffix>-[a-z0-9\-_]+)?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(100));

    private static readonly string[] MsixArchMarkers = ["_x64_", "_arm64_", "_x86_", "_neutral_"];

    public static string Key(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        var segments = path.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return path;
        }

        // Never wildcard-collapse paths inside untrusted/staging directories so an allow decision
        // for one downloaded/temp executable cannot auto-allow unrelated payloads in sibling
        // versioned or hashed folders.
        if (IsUntrustedStagingPath(segments))
        {
            return string.Join('\\', segments);
        }

        var inTrustedInstallRoot = IsTrustedInstallRoot(segments);

        for (var index = 0; index < segments.Length - 1; index++)
        {
            var segment = segments[index];
            if (index >= 1 &&
                string.Equals(segments[index - 1], "AppTranslocation", StringComparison.OrdinalIgnoreCase) &&
                IsUuidSegment(segment))
            {
                segments[index] = "*";
            }
            else if (index >= 2 &&
                string.Equals(segments[index - 2], "snap", StringComparison.OrdinalIgnoreCase) &&
                IsSnapRevisionSegment(segment))
            {
                segments[index] = "*";
            }
            else if (index >= 2 &&
                string.Equals(segments[index - 2], "Cellar", StringComparison.OrdinalIgnoreCase) &&
                TryNormalizeHomebrewCellarVersionSegment(segment, out var normalizedBrew))
            {
                segments[index] = normalizedBrew;
            }
            else if (TryNormalizePackageSegment(segment, out var normalizedPkg))
            {
                segments[index] = normalizedPkg;
            }
            else if (TryNormalizeYearlyCreativeSegment(segment, out var normalizedCreative))
            {
                segments[index] = normalizedCreative;
            }
            else if (inTrustedInstallRoot && TryNormalizeTrustedToolchainSegment(segment, out var normalizedToolchain))
            {
                segments[index] = normalizedToolchain;
            }
            else if (TryNormalizeVersionSegment(segment, out var normalizedVer))
            {
                segments[index] = normalizedVer;
            }
            else if (IsHashSegment(segment))
            {
                segments[index] = "*";
            }
        }

        return string.Join('\\', segments);
    }

    private static bool IsUntrustedStagingPath(string[] segments)
    {
        // Check directory segments (exclude the executable file name itself).
        var dirCount = segments.Length - 1;
        if (dirCount <= 0)
        {
            return false;
        }

        // Unix /tmp, /var/tmp, /private/tmp, /dev/shm
        if (string.Equals(segments[0], "tmp", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (dirCount >= 2 &&
            ((string.Equals(segments[0], "var", StringComparison.OrdinalIgnoreCase) &&
              string.Equals(segments[1], "tmp", StringComparison.OrdinalIgnoreCase)) ||
             (string.Equals(segments[0], "private", StringComparison.OrdinalIgnoreCase) &&
              string.Equals(segments[1], "tmp", StringComparison.OrdinalIgnoreCase)) ||
             (string.Equals(segments[0], "dev", StringComparison.OrdinalIgnoreCase) &&
              string.Equals(segments[1], "shm", StringComparison.OrdinalIgnoreCase))))
        {
            return true;
        }

        for (var i = 0; i < dirCount; i++)
        {
            var seg = segments[i];
            if (string.Equals(seg, "Downloads", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (string.Equals(seg, "Temp", StringComparison.OrdinalIgnoreCase))
            {
                // C:\Temp, C:\Windows\Temp, C:\Users\<u\>\AppData\Local\Temp
                if (i == 1 && segments[0].EndsWith(':'))
                {
                    return true;
                }

                if (i >= 1 &&
                    (string.Equals(segments[i - 1], "Windows", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(segments[i - 1], "Local", StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }

            if (i + 1 < dirCount &&
                string.Equals(seg, "Users", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(segments[i + 1], "Public", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsTrustedInstallRoot(string[] segments)
    {
        var dirCount = segments.Length - 1;
        if (dirCount <= 0)
        {
            return false;
        }

        // macOS / Linux well-known install roots
        if (string.Equals(segments[0], "Applications", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(segments[0], "opt", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (dirCount >= 2 &&
            ((string.Equals(segments[0], "usr", StringComparison.OrdinalIgnoreCase) &&
              (string.Equals(segments[1], "lib", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(segments[1], "local", StringComparison.OrdinalIgnoreCase))) ||
             (string.Equals(segments[0], "Library", StringComparison.OrdinalIgnoreCase) &&
              string.Equals(segments[1], "Java", StringComparison.OrdinalIgnoreCase))))
        {
            return true;
        }

        // Windows Program Files / ProgramData\chocolatey
        if (dirCount >= 2 && segments[0].EndsWith(':'))
        {
            if (string.Equals(segments[1], "Program Files", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(segments[1], "Program Files (x86)", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (dirCount >= 3 &&
                string.Equals(segments[1], "ProgramData", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(segments[2], "chocolatey", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        // Per-user trusted toolchain/IDE install roots (JetBrains, nvm, fnm, volta, sdkman, .jdks, scoop, Programs)
        for (var i = 0; i < dirCount; i++)
        {
            var seg = segments[i];
            if (string.Equals(seg, ".nvm", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(seg, ".fnm", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(seg, ".volta", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(seg, ".sdkman", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(seg, ".jdks", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(seg, "JetBrains", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (i + 1 < dirCount &&
                ((string.Equals(seg, "Local", StringComparison.OrdinalIgnoreCase) &&
                  string.Equals(segments[i + 1], "Programs", StringComparison.OrdinalIgnoreCase)) ||
                 (string.Equals(seg, "Roaming", StringComparison.OrdinalIgnoreCase) &&
                  string.Equals(segments[i + 1], "nvm", StringComparison.OrdinalIgnoreCase)) ||
                 (string.Equals(seg, "scoop", StringComparison.OrdinalIgnoreCase) &&
                  string.Equals(segments[i + 1], "apps", StringComparison.OrdinalIgnoreCase)) ||
                 (string.Equals(seg, "Library", StringComparison.OrdinalIgnoreCase) &&
                  string.Equals(segments[i + 1], "Java", StringComparison.OrdinalIgnoreCase))))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsUuidSegment(string segment) =>
        Guid.TryParseExact(segment, "D", out _) ||
        Guid.TryParseExact(segment, "N", out _);

    private static bool TryNormalizeTrustedToolchainSegment(string segment, out string normalized)
    {
        normalized = segment;
        if (string.IsNullOrWhiteSpace(segment))
        {
            return false;
        }

        try
        {
            var jb = JetBrainsIdeFolderRegex.Match(segment);
            if (jb.Success)
            {
                normalized = $"{jb.Groups["prefix"].Value} *";
                return true;
            }

            var javaOpenJdk = JavaOpenJdkFolderRegex.Match(segment);
            if (javaOpenJdk.Success)
            {
                normalized = $"java-*-{javaOpenJdk.Groups["suffix"].Value}";
                return true;
            }

            var jdk = JdkFolderRegex.Match(segment);
            if (jdk.Success)
            {
                normalized = $"{jdk.Groups["prefix"].Value}*{jdk.Groups["suffix"].Value}";
                return true;
            }

            var node = NodeFolderRegex.Match(segment);
            if (node.Success)
            {
                normalized = $"node-*{node.Groups["suffix"].Value}";
                return true;
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        return false;
    }

    private static bool IsSnapRevisionSegment(string segment) =>
        segment.Length > 0 && segment.All(char.IsAsciiDigit);

    private static bool TryNormalizeHomebrewCellarVersionSegment(string segment, out string normalized)
    {
        normalized = segment;
        if (string.IsNullOrWhiteSpace(segment))
        {
            return false;
        }

        var candidate = segment;
        var underscoreIdx = segment.LastIndexOf('_');
        if (underscoreIdx > 0 && underscoreIdx < segment.Length - 1)
        {
            var revSpan = segment.AsSpan(underscoreIdx + 1);
            var allDigits = true;
            foreach (var ch in revSpan)
            {
                if (!char.IsAsciiDigit(ch))
                {
                    allDigits = false;
                    break;
                }
            }

            if (allDigits)
            {
                candidate = segment[..underscoreIdx];
            }
        }

        return TryNormalizeVersionSegment(candidate, out normalized);
    }

    private static bool TryNormalizeYearlyCreativeSegment(string segment, out string normalized)
    {
        normalized = segment;
        if (string.IsNullOrWhiteSpace(segment) || !segment.Contains(' ', StringComparison.Ordinal))
        {
            return false;
        }

        try
        {
            var match = YearlyCreativeFolderRegex.Match(segment);
            if (match.Success)
            {
                normalized = $"{match.Groups["prefix"].Value} *";
                return true;
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        return false;
    }

    private static bool TryNormalizeVersionSegment(string segment, out string normalized)
    {
        normalized = segment;
        if (string.IsNullOrWhiteSpace(segment) || segment.Length < 3)
        {
            return false;
        }

        var span = segment.AsSpan();
        // Handle common versioned install folder prefixes: app-1.0.9163 (Squirrel/Discord/Slack),
        // v1.2.3 / v22.14.0, rel-1.2.3, ver-1.2.3, version-1.2.3
        if (span.StartsWith("app-", StringComparison.OrdinalIgnoreCase))
        {
            span = span[4..];
        }
        else if (span.StartsWith("version-", StringComparison.OrdinalIgnoreCase))
        {
            span = span[8..];
        }
        else if (span.StartsWith("ver-", StringComparison.OrdinalIgnoreCase) ||
                 span.StartsWith("rel-", StringComparison.OrdinalIgnoreCase))
        {
            span = span[4..];
        }
        else if ((span[0] == 'v' || span[0] == 'V') && span.Length >= 4 && char.IsAsciiDigit(span[1]))
        {
            span = span[1..];
        }

        // Preserve non-prerelease component/app suffixes (e.g. v1.0-backend vs v2.0-frontend)
        // so unrelated sibling apps never collapse into the same wildcard family.
        string? preservedSuffix = null;
        var suffixIdx = span.IndexOfAny('-', '+');
        if (suffixIdx > 0)
        {
            var sep = span[suffixIdx];
            var rest = span[(suffixIdx + 1)..];
            span = span[..suffixIdx];
            if (sep == '-')
            {
                var plusIdx = rest.IndexOf('+');
                var tag = plusIdx >= 0 ? rest[..plusIdx] : rest;
                var tagText = tag.ToString();
                if (tagText.Length > 0 && !SemverPrereleaseSuffixRegex.IsMatch(tagText))
                {
                    preservedSuffix = tagText;
                }
            }
        }

        if (!IsNumericVersion(span))
        {
            return false;
        }

        normalized = preservedSuffix is null ? "*" : $"*-{preservedSuffix}";
        return true;
    }

    private static bool IsNumericVersion(ReadOnlySpan<char> span)
    {
        if (span.Length < 3 || !char.IsAsciiDigit(span[0]) || !char.IsAsciiDigit(span[^1]))
        {
            return false;
        }

        var dots = 0;
        var prevDot = false;
        foreach (var character in span)
        {
            if (character == '.')
            {
                if (prevDot)
                {
                    return false;
                }

                dots++;
                prevDot = true;
            }
            else if (char.IsAsciiDigit(character))
            {
                prevDot = false;
            }
            else
            {
                return false;
            }
        }

        return dots >= 1;
    }

    private static bool IsHashSegment(string segment) =>
        segment.Length >= 16 && segment.All(char.IsAsciiHexDigit);

    /// <summary>
    /// Normalizes an MSIX package folder (<c>PackageName_Version_Arch_ResourceId_PublisherId</c>)
    /// to <c>PackageName_*__PublisherId</c> (preserving package and publisher identity across updates
    /// while preventing different WindowsApps packages from colliding on a bare <c>*</c>).
    /// </summary>
    private static bool TryNormalizePackageSegment(string segment, out string normalized)
    {
        normalized = segment;
        foreach (var marker in MsixArchMarkers)
        {
            var archIdx = segment.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (archIdx <= 0)
            {
                continue;
            }

            var beforeArch = segment[..archIdx];
            var verSepIdx = beforeArch.LastIndexOf('_');
            if (verSepIdx <= 0 || verSepIdx >= beforeArch.Length - 1)
            {
                continue;
            }

            var packageName = beforeArch[..verSepIdx];
            var versionPart = beforeArch.AsSpan(verSepIdx + 1);
            if (!IsNumericVersion(versionPart))
            {
                continue;
            }

            var afterArch = segment[(archIdx + marker.Length)..];
            var pubSepIdx = afterArch.LastIndexOf('_');
            if (pubSepIdx < 0 || pubSepIdx >= afterArch.Length - 1)
            {
                continue;
            }

            var publisherId = afterArch[(pubSepIdx + 1)..];
            normalized = $"{packageName}_*__{publisherId}";
            return true;
        }

        return false;
    }
}
