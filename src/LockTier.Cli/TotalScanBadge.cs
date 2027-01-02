// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text.RegularExpressions;

namespace LockTier.Cli;

/// <summary>
/// Builds the shareable, strictly zero-PII <c>locktier total-scan --badge</c> Markdown posture card.
/// Output includes ONLY: LockTier version, OS family (Windows/macOS/Linux), overall posture grade and
/// score, pass/warn/fail check counts, runtime shield status summary, and the public website link.
/// It never emits usernames, machine/host names, local file paths, IP addresses, or secret text.
/// </summary>
public static class TotalScanBadge
{
    public const string WebsiteUrl = "https://opendkg.org/locktier/";

    private const string SafeFallbackVersion = "unknown";
    private const string SafeFallbackShieldSummary = "runtime shields active";

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);

    private static readonly Regex SafeVersionRegex = new(
        @"^[A-Za-z0-9._-]{1,32}$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex SafeShieldSummaryRegex = new(
        @"^[0-9A-Za-z ()._\-·]{1,96}$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex Ipv4Regex = new(
        @"\b\d{1,3}(?:\.\d{1,3}){3}\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex SecretLikeRegex = new(
        @"(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_|sk-[A-Za-z0-9_-]{12,}|-----BEGIN|Bearer\s+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    public static string DetectOsFamily()
    {
        if (OperatingSystem.IsWindows())
        {
            return "Windows";
        }

        if (OperatingSystem.IsMacOS())
        {
            return "macOS";
        }

        if (OperatingSystem.IsLinux())
        {
            return "Linux";
        }

        return "Unknown";
    }

    public static string NormalizeOsFamily(string? osFamily)
    {
        var normalized = (osFamily ?? string.Empty).Trim();
        if (normalized.Equals("Windows", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("win", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("win32", StringComparison.OrdinalIgnoreCase))
        {
            return "Windows";
        }

        if (normalized.Equals("macOS", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("macos", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("darwin", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("osx", StringComparison.OrdinalIgnoreCase))
        {
            return "macOS";
        }

        if (normalized.Equals("Linux", StringComparison.OrdinalIgnoreCase) ||
            normalized.Equals("linux", StringComparison.OrdinalIgnoreCase))
        {
            return "Linux";
        }

        return "Unknown";
    }

    public static string ComputeGrade(int scorePercent)
    {
        var score = Math.Clamp(scorePercent, 0, 100);
        return score switch
        {
            >= 90 => "A",
            >= 80 => "B",
            >= 70 => "C",
            >= 60 => "D",
            _ => "F",
        };
    }

    public static string BuildMarkdown(
        string? version,
        string? osFamily,
        int scorePercent,
        int passCount,
        int warnCount,
        int failCount,
        string? shieldStatusSummary)
    {
        var safeVersion = SanitizeVersion(version);
        var safeOsFamily = NormalizeOsFamily(osFamily);
        var score = Math.Clamp(scorePercent, 0, 100);
        var pass = Math.Max(0, passCount);
        var warn = Math.Max(0, warnCount);
        var fail = Math.Max(0, failCount);
        var grade = ComputeGrade(score);
        var color = grade switch
        {
            "A" => "brightgreen",
            "B" => "green",
            "C" => "yellow",
            "D" => "orange",
            _ => "red",
        };
        var safeShields = SanitizeShieldSummary(shieldStatusSummary);

        var badgeUrl =
            $"https://img.shields.io/badge/LockTier%20Posture-{grade}%20%28{score.ToString(CultureInfo.InvariantCulture)}%25%29-{color}?style=flat-square";
        var scoreText = score.ToString(CultureInfo.InvariantCulture);
        var passText = pass.ToString(CultureInfo.InvariantCulture);
        var warnText = warn.ToString(CultureInfo.InvariantCulture);
        var failText = fail.ToString(CultureInfo.InvariantCulture);

        return string.Join('\n',
        [
            $"[![LockTier Posture Badge: {grade} ({scoreText}%)]({badgeUrl})]({WebsiteUrl})",
            string.Empty,
            $"> **LockTier Posture Card** — LockTier v{safeVersion} · {safeOsFamily}",
            $"> - **Posture:** {grade} ({scoreText}%)",
            $"> - **Checks:** {passText} pass · {warnText} warn · {failText} fail",
            $"> - **Runtime Shields:** {safeShields}",
            $"> - **Verify locally:** `locktier total-scan --badge` · {WebsiteUrl}",
        ]);
    }

    private static string SanitizeVersion(string? version)
    {
        var trimmed = (version ?? string.Empty).Trim();
        if (trimmed.Length == 0 ||
            !SafeVersionRegex.IsMatch(trimmed) ||
            ContainsPii(trimmed) ||
            Ipv4Regex.IsMatch(trimmed) ||
            SecretLikeRegex.IsMatch(trimmed))
        {
            return SafeFallbackVersion;
        }

        return trimmed;
    }

    private static string SanitizeShieldSummary(string? summary)
    {
        var trimmed = (summary ?? string.Empty).Trim();
        if (trimmed.Length == 0 ||
            !SafeShieldSummaryRegex.IsMatch(trimmed) ||
            ContainsPii(trimmed) ||
            Ipv4Regex.IsMatch(trimmed) ||
            SecretLikeRegex.IsMatch(trimmed))
        {
            return SafeFallbackShieldSummary;
        }

        return trimmed;
    }

    private static bool ContainsPii(string value)
    {
        foreach (var sensitive in new[] { Environment.UserName, Environment.MachineName })
        {
            if (!string.IsNullOrWhiteSpace(sensitive) &&
                sensitive.Length >= 3 &&
                value.Contains(sensitive, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
