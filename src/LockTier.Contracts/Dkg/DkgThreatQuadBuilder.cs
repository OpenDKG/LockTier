// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace LockTier.Contracts.Dkg;

/// <summary>
/// Builds deterministic N-Triples-compatible PROV-O threat quads for DKG working memory and
/// builds SPARQL queries against that memory. Free-text values are redacted before they leave
/// this process, so home paths, bearer/API tokens and PEM blocks never reach the graph.
/// </summary>
public static partial class DkgThreatQuadBuilder
{
    private const string ThreatNamespace = "https://locktier.opendkg.org/ns/threat#";
    private const string RdfType = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
    private const string ProvGeneratedAtTime = "http://www.w3.org/ns/prov#generatedAtTime";
    private const string ProvWasAttributedTo = "http://www.w3.org/ns/prov#wasAttributedTo";
    private const string XsdDateTime = "http://www.w3.org/2001/XMLSchema#dateTime";
    private const int MaxCategoryLength = 64;
    private const int RegexTimeoutMs = 200;

    /// <summary>
    /// Redacts user home directories, bearer/API tokens and PEM blocks from the finding's
    /// indicator, category, summary and optional redacted context.
    /// </summary>
    /// <param name="finding">The finding to sanitize.</param>
    /// <returns>A copy of <paramref name="finding"/> with sensitive values redacted.</returns>
    public static DkgThreatFinding Sanitize(DkgThreatFinding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);

        var redactedContext = finding.RedactedContext is null
            ? null
            : Redact(finding.RedactedContext);

        return finding with
        {
            FindingId = Redact(finding.FindingId),
            Indicator = Redact(finding.Indicator),
            IndicatorType = Redact(finding.IndicatorType),
            Category = SanitizeCategory(finding.Category),
            Severity = Redact(finding.Severity),
            Summary = Redact(finding.Summary),
            SourceComponent = Redact(finding.SourceComponent),
            ActionTaken = Redact(finding.ActionTaken),
            RedactedContext = redactedContext,
        };
    }

    private static string SanitizeCategory(string? category)
    {
        if (string.IsNullOrWhiteSpace(category))
        {
            return "uncategorized";
        }

        var redacted = Redact(category.Trim());
        var builder = new StringBuilder(Math.Min(redacted.Length, MaxCategoryLength));
        foreach (var ch in redacted)
        {
            if (builder.Length >= MaxCategoryLength)
            {
                break;
            }

            if (ch is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '.' or '_' or ':' or '-')
            {
                builder.Append(ch);
            }
        }

        return builder.Length > 0 ? builder.ToString() : "uncategorized";
    }

    /// <summary>
    /// Produces deterministic N-Triples-compatible RDF quads for a finding after redaction.
    /// </summary>
    /// <param name="finding">The finding to convert into RDF quads.</param>
    /// <returns>The ordered quads that represent the finding.</returns>
    public static IReadOnlyList<DkgQuad> BuildQuads(DkgThreatFinding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);

        var sanitized = Sanitize(finding);
        var subject = ThreatNamespace + "finding/" + Uri.EscapeDataString(sanitized.FindingId);

        var quads = new List<DkgQuad>(12)
        {
            new(subject, RdfType, ThreatNamespace + "ThreatFinding"),
            new(subject, ThreatNamespace + "findingId", Literal(sanitized.FindingId)),
            new(subject, ThreatNamespace + "indicator", Literal(sanitized.Indicator)),
            new(subject, ThreatNamespace + "indicatorType", Literal(sanitized.IndicatorType)),
            new(subject, ThreatNamespace + "category", Literal(sanitized.Category)),
            new(subject, ThreatNamespace + "severity", Literal(sanitized.Severity)),
            new(subject, ThreatNamespace + "summary", Literal(sanitized.Summary)),
            new(subject, ThreatNamespace + "actionTaken", Literal(sanitized.ActionTaken)),
            new(subject, ProvGeneratedAtTime, TypedDateTimeLiteral(sanitized.ObservedUtc)),
            new(subject, ProvWasAttributedTo, ThreatNamespace + "component/" + Uri.EscapeDataString(sanitized.SourceComponent)),
            new(subject, ThreatNamespace + "sourceComponent", Literal(sanitized.SourceComponent)),
        };

        if (!string.IsNullOrEmpty(sanitized.RedactedContext))
        {
            quads.Add(new DkgQuad(subject, ThreatNamespace + "context", Literal(sanitized.RedactedContext)));
        }

        return quads;
    }

    /// <summary>
    /// Escapes a value for safe embedding inside a SPARQL quoted string literal.
    /// </summary>
    /// <param name="value">The raw value to escape; <see langword="null"/> becomes an empty string.</param>
    /// <returns>The escaped value without the surrounding quotes.</returns>
    public static string EscapeSparqlLiteral(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        return EscapeLiteral(value);
    }

    /// <summary>
    /// Builds a bounded SPARQL query over the threat predicates emitted by <see cref="BuildQuads"/>.
    /// </summary>
    /// <param name="indicatorFilter">Optional case-insensitive substring applied to the indicator.</param>
    /// <param name="limit">The maximum number of results; values outside 1..200 fall back to 50.</param>
    /// <returns>A complete SPARQL SELECT query.</returns>
    public static string BuildThreatQuerySparql(string? indicatorFilter, int limit)
    {
        var boundedLimit = limit is < 1 or > 200 ? 50 : limit;
        var builder = new StringBuilder(512);
        builder.Append("PREFIX rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#>\n");
        builder.Append("PREFIX prov: <http://www.w3.org/ns/prov#>\n");
        builder.Append("PREFIX threat: <").Append(ThreatNamespace).Append(">\n");
        builder.Append("SELECT ?subject ?indicator ?indicatorType ?category ?severity ?summary ?sourceComponent ?actionTaken ?observedUtc\n");
        builder.Append("WHERE {\n");
        builder.Append("  ?subject threat:indicator ?indicator ;\n");
        builder.Append("    threat:indicatorType ?indicatorType ;\n");
        builder.Append("    threat:category ?category ;\n");
        builder.Append("    threat:severity ?severity ;\n");
        builder.Append("    threat:summary ?summary ;\n");
        builder.Append("    threat:sourceComponent ?sourceComponent ;\n");
        builder.Append("    threat:actionTaken ?actionTaken ;\n");
        builder.Append("    prov:generatedAtTime ?observedUtc .\n");

        if (!string.IsNullOrWhiteSpace(indicatorFilter))
        {
            builder.Append("  FILTER (CONTAINS(LCASE(STR(?indicator)), LCASE(\"")
                .Append(EscapeSparqlLiteral(indicatorFilter))
                .Append("\")))\n");
        }

        builder.Append("}\nLIMIT ").Append(boundedLimit.ToString(CultureInfo.InvariantCulture));
        return builder.ToString();
    }

    public static string Redact(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return value ?? string.Empty;
        }

        try
        {
            var cleaned = StripHiddenFormatChars(value);
            var result = PemBlockRegex().Replace(cleaned, "<REDACTED_PEM>");
            result = AuthHeaderRegex().Replace(result, "$1: <REDACTED_TOKEN>");
            result = BearerTokenRegex().Replace(result, "<REDACTED_TOKEN>");
            result = BasicAuthRegex().Replace(result, "Basic <REDACTED_TOKEN>");
            result = UrlUserInfoRegex().Replace(result, "<REDACTED>@");
            result = CliSecretFlagRegex().Replace(result, "$1 <REDACTED_TOKEN>");
            result = KeyValueSecretRegex().Replace(result, "$1$2<REDACTED_TOKEN>");
            result = JwtTokenRegex().Replace(result, "<REDACTED_JWT>");
            result = ProviderTokenRegex().Replace(result, "<REDACTED_TOKEN>");
            result = EmailRegex().Replace(result, "<REDACTED_EMAIL>");
            result = PrivateIpv4Regex().Replace(result, "<REDACTED_IP>");
            result = PrivateIpv6Regex().Replace(result, "<REDACTED_IP>");
            result = WindowsHomeRegex().Replace(result, "${1}<USER_HOME>");
            result = WindowsAnyPathRegex().Replace(result, "<REDACTED_PATH>");
            result = UncPathRegex().Replace(result, "<REDACTED_PATH>");
            result = UnixHomeRegex().Replace(result, "/$1/<USER_HOME>");
            result = UnixSystemPathRegex().Replace(result, m =>
                IsInsideHttpUrl(result, m.Index) ? m.Value : "<REDACTED_PATH>");
            return result;
        }
        catch (RegexMatchTimeoutException)
        {
            return "<REDACTED>";
        }
    }

    private static string StripHiddenFormatChars(string input)
    {
        StringBuilder? sb = null;
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            var cat = char.GetUnicodeCategory(ch);
            var strip = cat is UnicodeCategory.Format ||
                        (char.IsControl(ch) && ch is not ('\r' or '\n' or '\t'));
            if (!strip)
            {
                sb?.Append(ch);
                continue;
            }

            sb ??= new StringBuilder(input.Length).Append(input, 0, i);
        }

        return sb?.ToString() ?? input;
    }

    private static readonly System.Buffers.SearchValues<char> UrlTokenSeparators =
        System.Buffers.SearchValues.Create(" \t\r\n\"'<>()[]{};,");

    private static bool IsInsideHttpUrl(string text, int matchIndex)
    {
        var lookbackStart = Math.Max(0, matchIndex - 256);
        var slice = text.AsSpan(lookbackStart, matchIndex - lookbackStart);
        var lastSpace = slice.LastIndexOfAny(UrlTokenSeparators);
        var token = lastSpace >= 0 ? slice[(lastSpace + 1)..] : slice;
        return token.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
               token.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
    }

    private static string Literal(string value) => "\"" + EscapeLiteral(value) + "\"";

    private static string TypedDateTimeLiteral(DateTimeOffset value) =>
        "\"" + value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture) +
        "\"^^<" + XsdDateTime + ">";

    private static string EscapeLiteral(string value)
    {
        StringBuilder? builder = null;
        for (var index = 0; index < value.Length; index++)
        {
            string? escape = value[index] switch
            {
                '\\' => "\\\\",
                '"' => "\\\"",
                '\r' => "\\r",
                '\n' => "\\n",
                '\t' => "\\t",
                _ => null,
            };

            if (escape is null)
            {
                builder?.Append(value[index]);
                continue;
            }

            builder ??= new StringBuilder(value.Length + 8).Append(value, 0, index);
            builder.Append(escape);
        }

        return builder?.ToString() ?? value;
    }

    [GeneratedRegex("""-----BEGIN [A-Z0-9 ]+-----[\s\S]{0,8192}?(?:-----END [A-Z0-9 ]+-----|$)""", RegexOptions.Singleline | RegexOptions.IgnoreCase, RegexTimeoutMs)]
    private static partial Regex PemBlockRegex();

    [GeneratedRegex("""(Authorization|Proxy-Authorization|X-API-Key|X-Auth-Token)\s*[:=]\s*(?:(?:Bearer|Basic|Token|ApiKey|Digest)\s+)?[^\s,;]+""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex AuthHeaderRegex();

    [GeneratedRegex("""Bearer\s+(?!<)[A-Za-z0-9._~+/=-]{8,}""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex BearerTokenRegex();

    [GeneratedRegex("""Basic\s+(?!<)[A-Za-z0-9+/]{8,}={0,2}""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex BasicAuthRegex();

    [GeneratedRegex("""(?<=://)[^/\s"'?#@]{1,128}@""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex UrlUserInfoRegex();

    [GeneratedRegex("""(--?(?:password|passwd|pwd|passphrase|token|api[-_]?key|secret|access[-_]?key|client[-_]?secret))\s+(?:"[^"]*"|'[^']*'|[^\s,;]+)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex CliSecretFlagRegex();

    [GeneratedRegex("""("?[A-Za-z0-9_.-]{0,48}(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key|credential)[A-Za-z0-9_.-]{0,16}"?\s*)([=:]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex("""eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex JwtTokenRegex();

    [GeneratedRegex("""(?:sk-[A-Za-z0-9_-]{8,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|glpat-[A-Za-z0-9_-]{12,}|npm_[A-Za-z0-9]{16,}|pypi-[A-Za-z0-9_-]{16,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{10,}|ya29\.[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|lt_vault_[A-Za-z0-9_-]{2,})""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex ProviderTokenRegex();

    [GeneratedRegex("""[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex EmailRegex();

    [GeneratedRegex("""(?<![0-9.])(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(?![0-9.])""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex PrivateIpv4Regex();

    [GeneratedRegex("""(?<![0-9a-f:])(?:(?:fe[89ab][0-9a-f]|f[cd][0-9a-f]{2}):[0-9a-f:]{1,35}(?:%[A-Za-z0-9._-]+)?|::1)(?![0-9a-f:])""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex PrivateIpv6Regex();

    [GeneratedRegex("""([A-Z]:[\\/]Users[\\/])[^\\/\s"']+""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex WindowsHomeRegex();

    [GeneratedRegex("""[A-Z]:[\\/]+(?!Users[\\/]<USER_HOME>)(?:[^\\/\r\n"'<>|:*?]+[\\/]+)*[^\\/\r\n"'<>|:*?\s]+""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex WindowsAnyPathRegex();

    [GeneratedRegex("""\\\\[A-Za-z0-9._-]+\\[^\s"'<>|]+""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex UncPathRegex();

    [GeneratedRegex("""/(Users|home)/[^/\s"']+""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex UnixHomeRegex();

    [GeneratedRegex("""/(?:root|etc|var|opt|tmp|mnt|Volumes|private|Library)/[^\s"'<>|;,)]*""", RegexOptions.CultureInvariant, RegexTimeoutMs)]
    private static partial Regex UnixSystemPathRegex();
}
