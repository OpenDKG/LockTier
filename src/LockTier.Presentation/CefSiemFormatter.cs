// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text;

namespace LockTier.Presentation;

/// <summary>
/// Secret-free Common Event Format (CEF:0) serializer for enterprise SIEM ingestion
/// (Splunk, IBM QRadar, Microsoft Sentinel, Syslog). Escapes header pipes/backslashes,
/// extension equals/backslashes, strips control/BiDi/zero-width/line-separator characters,
/// bounds every field, and redacts secrets, credentials and user paths from ALL fields
/// (header and extension) to prevent log injection and credential disclosure.
/// </summary>
public static class CefSiemFormatter
{
    public const string DeviceVendor = "OpenDKG";
    public const string DeviceProduct = "LockTier";
    public const string DeviceVersion = "1.3";

    private const int MaxSignatureRunes = 128;
    private const int MaxTitleRunes = 256;
    private const int MaxActionRunes = 48;
    private const int MaxCategoryRunes = 96;
    private const int MaxAppNameRunes = 96;
    private const int MaxDetailRunes = 256;

    public static string FormatDetection(
        string signatureId,
        string name,
        int severity,
        string action,
        string? category = null,
        string? appName = null,
        string? detail = null,
        DateTimeOffset? timestampUtc = null)
    {
        var clampedSeverity = Math.Clamp(severity, 0, 10);
        var normalizedAction = string.IsNullOrWhiteSpace(action) ? "observed" : action.Trim().ToLowerInvariant();
        var sig = EscapeHeader(PrepareField(signatureId, "LT-EVENT", MaxSignatureRunes));
        var title = EscapeHeader(PrepareField(name, "LockTier Detection", MaxTitleRunes));
        var act = EscapeExtension(PrepareField(normalizedAction, "observed", MaxActionRunes));
        var ts = (timestampUtc ?? DateTimeOffset.UtcNow).ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);

        var sb = new StringBuilder(256);
        sb.Append("CEF:0|")
          .Append(DeviceVendor).Append('|')
          .Append(DeviceProduct).Append('|')
          .Append(DeviceVersion).Append('|')
          .Append(sig).Append('|')
          .Append(title).Append('|')
          .Append(clampedSeverity.ToString(CultureInfo.InvariantCulture)).Append('|')
          .Append("rt=").Append(ts)
          .Append(" act=").Append(act);

        var preparedCategory = PrepareField(category, string.Empty, MaxCategoryRunes);
        if (!string.IsNullOrWhiteSpace(preparedCategory))
        {
            sb.Append(" cat=").Append(EscapeExtension(preparedCategory));
        }

        var preparedAppName = PrepareField(appName, string.Empty, MaxAppNameRunes);
        if (!string.IsNullOrWhiteSpace(preparedAppName))
        {
            sb.Append(" sproc=").Append(EscapeExtension(preparedAppName));
        }

        var preparedDetail = PrepareField(detail, string.Empty, MaxDetailRunes);
        if (!string.IsNullOrWhiteSpace(preparedDetail))
        {
            sb.Append(" msg=").Append(EscapeExtension(preparedDetail));
        }

        return sb.ToString();
    }

    /// <summary>
    /// Strips CEF-hostile control/format characters first, then redacts secrets/paths and bounds
    /// the result so control characters cannot split a secret token before redaction and
    /// reassemble it in plaintext afterward.
    /// </summary>
    private static string PrepareField(string? value, string fallback, int maxRunes)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        var clean = SanitizeCefText(value);
        if (clean.Length == 0)
        {
            return fallback;
        }

        var redacted = SensitiveTextRedactor.Redact(clean, maxRunes);
        var final = SanitizeCefText(redacted);
        return final.Length == 0 ? fallback : final;
    }

    private static string SanitizeCefText(string value)
    {
        // Rune-safe: unpaired surrogates are replaced with U+FFFD by EnumerateRunes.
        var sb = new StringBuilder(value.Length);
        foreach (var rune in value.EnumerateRunes())
        {
            if (rune.Value is '\r' or '\n' or '\t')
            {
                sb.Append(' ');
                continue;
            }

            var category = Rune.GetUnicodeCategory(rune);
            if (category is System.Globalization.UnicodeCategory.Control
                or System.Globalization.UnicodeCategory.Format
                or System.Globalization.UnicodeCategory.LineSeparator
                or System.Globalization.UnicodeCategory.ParagraphSeparator
                or System.Globalization.UnicodeCategory.Surrogate)
            {
                continue;
            }

            sb.Append(rune.ToString());
        }

        return sb.ToString().Trim();
    }

    private static string EscapeHeader(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
             .Replace("|", "\\|", StringComparison.Ordinal);

    private static string EscapeExtension(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
             .Replace("=", "\\=", StringComparison.Ordinal);
}
