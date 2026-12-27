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

        for (var index = 0; index < segments.Length - 1; index++)
        {
            var segment = segments[index];
            if (index >= 2 &&
                string.Equals(segments[index - 2], "snap", StringComparison.OrdinalIgnoreCase) &&
                IsSnapRevisionSegment(segment))
            {
                segments[index] = "*";
            }
            else if (TryNormalizePackageSegment(segment, out var normalizedPkg))
            {
                segments[index] = normalizedPkg;
            }
            else if (TryNormalizeYearlyCreativeSegment(segment, out var normalizedCreative))
            {
                segments[index] = normalizedCreative;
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

    private static bool IsSnapRevisionSegment(string segment) =>
        segment.Length > 0 && segment.All(char.IsAsciiDigit);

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
