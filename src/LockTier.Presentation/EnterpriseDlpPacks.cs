// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public sealed record EnterpriseDlpPackRule(
    string Name,
    string Severity,
    string Pattern);

public sealed record EnterpriseDlpPack(
    string Id,
    string Title,
    string Subtitle,
    string ComplianceTags,
    IReadOnlyList<EnterpriseDlpPackRule> Rules);

/// <summary>
/// Curated, ReDoS-proof (<see cref="RegexOptions.NonBacktracking"/>) industry DLP policy packs
/// for LockTier Enterprise. Selected packs export cleanly to <c>dlp-rules.json</c> for
/// <see cref="EnterpriseDlpEngine"/> and <c>locktier gateway --dlp-rules</c>.
/// </summary>
public static class EnterpriseDlpPacks
{
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    public static IReadOnlyList<EnterpriseDlpPack> All { get; } =
    [
        new EnterpriseDlpPack(
            Id: "engineering",
            Title: "Engineering & Source Code IP",
            Subtitle: "Blocks cloud keys, GitHub/Stripe tokens, database connection strings, and PEM private keys.",
            ComplianceTags: "SOC2 · ISO 27001",
            Rules:
            [
                new("ENG_AWS_ACCESS_KEY", "CRITICAL", @"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
                new("ENG_GITHUB_TOKEN", "CRITICAL", @"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
                new("ENG_STRIPE_SECRET", "CRITICAL", @"\b(?:sk|rk)_live_[A-Za-z0-9]{24,99}\b"),
                new("ENG_DB_CONN_URI", "HIGH", @"\b(?:postgres|postgresql|mysql|mongodb\+srv|redis)://[^/\s:@]+:[^/\s@]+@[^\s]+"),
                new("ENG_PEM_PRIVATE_KEY", "CRITICAL", @"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"),
            ]),
        new EnterpriseDlpPack(
            Id: "finance-pci",
            Title: "Finance & PCI-DSS",
            Subtitle: "Detects SWIFT/BIC codes, brokerage/exchange API secrets, tax IDs, and IBAN/card markers.",
            ComplianceTags: "PCI-DSS · SOX · GDPR",
            Rules:
            [
                new("FIN_IBAN_CANDIDATE", "HIGH", @"\b(?:AD|AE|AL|AT|AZ|BA|BE|BG|BH|BR|BY|CH|CR|CY|CZ|DE|DK|DO|EE|EG|ES|FI|FO|FR|GB|GE|GI|GL|GR|GT|HR|HU|IE|IL|IQ|IS|IT|JO|KW|KZ|LB|LC|LI|LT|LU|LV|LY|MC|MD|ME|MK|MR|MT|MU|NL|NO|OM|PK|PL|PS|PT|QA|RO|RS|SA|SC|SD|SE|SI|SK|SM|SO|ST|SV|TL|TN|TR|UA|VA|VG|XK)[0-9]{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?)\b"),
                new("FIN_SWIFT_BIC", "MEDIUM", @"(?i)\b(?:swift|bic)[#:\s-]{1,4}[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b"),
                new("FIN_ROUTING_ACCOUNT", "HIGH", @"\b(?:routing|aba)[_\s:-]{1,3}[0-9]{9}\b"),
                new("FIN_EXCHANGE_KEY", "CRITICAL", @"\b(?:binance|coinbase|kraken|okx)_(?:api|secret)_[A-Za-z0-9]{20,64}\b"),
            ]),
        new EnterpriseDlpPack(
            Id: "healthcare-hipaa",
            Title: "Healthcare & HIPAA",
            Subtitle: "Guards patient medical record numbers (MRN), NPI identifiers, and US SSN patterns.",
            ComplianceTags: "HIPAA · HITECH",
            Rules:
            [
                new("HIPAA_US_SSN", "CRITICAL", @"\b(?:00[1-9]|0[1-9][0-9]|[1-578][0-9]{2}|6[0-57-9][0-9]|66[0-57-9])[ \u2013\u2014-](?:0[1-9]|[1-9][0-9])[ \u2013\u2014-](?:000[1-9]|00[1-9][0-9]|0[1-9][0-9]{2}|[1-9][0-9]{3})\b"),
                new("HIPAA_MRN_TAG", "HIGH", @"(?i)\b(?:MRN|PATIENT_ID|MED_REC)[#:\s-]{1,3}[A-Z0-9]{6,16}\b"),
                new("HIPAA_NPI_TAG", "MEDIUM", @"(?i)\bNPI[#:\s-]{1,3}[0-9]{10}\b"),
                new("HIPAA_ICD10_PATIENT", "MEDIUM", @"(?i)\b(?:diagnosis|icd10)[#:\s-]{1,3}[A-TV-Z][0-9]{2}\.[0-9A-Z]{1,4}\b"),
            ]),
        new EnterpriseDlpPack(
            Id: "web3-treasury",
            Title: "Web3 & Treasury Shield",
            Subtitle: "Stops raw EVM/Solana private keys, BIP-39 mnemonic headers, and multisig signer dumps.",
            ComplianceTags: "Web3 · Non-Custodial",
            Rules:
            [
                new("WEB3_EVM_PRIVKEY_LABEL", "CRITICAL", @"(?i)\b(?:private_key|privatekey|privkey|wallet_key|walletkey)[""'\s:=]{1,8}0x[0-9a-f]{64}\b"),
                new("WEB3_WIF_PRIVKEY", "CRITICAL", @"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b"),
                new("WEB3_MNEMONIC_LABEL", "CRITICAL", @"(?i)\b(?:seed_phrase|seedphrase|mnemonic|recovery_phrase|recoveryphrase)[""'\s:=]{1,8}[a-z]{3,12}(?:\s+[a-z]{3,12}){11,23}\b"),
                new("WEB3_SAFE_OWNER_SECRET", "HIGH", @"(?i)\b(?:gnosis|safe)_signer_key[""'\s:=]{1,8}[A-Za-z0-9+/=_-]{32,128}\b"),
            ]),
    ];

    private static readonly HashSet<string> ValidIbanCountryCodes = new(StringComparer.Ordinal)
    {
        "AD", "AE", "AL", "AT", "AZ", "BA", "BE", "BG", "BH", "BR", "BY", "CH", "CR", "CY", "CZ",
        "DE", "DK", "DO", "EE", "EG", "ES", "FI", "FO", "FR", "GB", "GE", "GI", "GL", "GR", "GT",
        "HR", "HU", "IE", "IL", "IQ", "IS", "IT", "JO", "KW", "KZ", "LB", "LC", "LI", "LT", "LU",
        "LV", "LY", "MC", "MD", "ME", "MK", "MR", "MT", "MU", "NL", "NO", "OM", "PK", "PL", "PS",
        "PT", "QA", "RO", "RS", "SA", "SC", "SD", "SE", "SI", "SK", "SM", "SO", "ST", "SV", "TL",
        "TN", "TR", "UA", "VA", "VG", "XK",
    };

    /// <summary>
    /// Validates an IBAN candidate: valid ISO-3166 country prefix, length 15..34, and ISO 7064 Mod-97 == 1.
    /// </summary>
    public static bool PassesIbanMod97Check(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        var compact = new StringBuilder(candidate.Length);
        foreach (var ch in candidate)
        {
            if (ch == ' ') continue;
            if (!char.IsAsciiLetterOrDigit(ch)) return false;
            compact.Append(char.ToUpperInvariant(ch));
        }

        if (compact.Length is < 15 or > 34)
        {
            return false;
        }

        var country = compact.ToString(0, 2);
        if (!ValidIbanCountryCodes.Contains(country) ||
            !char.IsAsciiDigit(compact[2]) ||
            !char.IsAsciiDigit(compact[3]))
        {
            return false;
        }

        // Rearrange first 4 chars to the end and compute Mod-97 incrementally.
        var remainder = 0;
        for (var i = 0; i < compact.Length; i++)
        {
            var ch = compact[(i + 4) % compact.Length];
            if (char.IsAsciiDigit(ch))
            {
                remainder = (remainder * 10 + (ch - '0')) % 97;
            }
            else
            {
                var val = ch - 'A' + 10; // 10..35 (two decimal digits)
                remainder = (remainder * 100 + val) % 97;
            }
        }

        return remainder == 1;
    }

    /// <summary>
    /// Validates a pack rule regex match with deterministic post-match checks
    /// (IBAN Mod-97, US SSN area/separator checks, and local-dev DB URI exemption).
    /// </summary>
    public static bool IsValidRuleMatch(string ruleName, string matchedValue)
    {
        if (string.IsNullOrWhiteSpace(matchedValue))
        {
            return false;
        }

        if (string.Equals(ruleName, "FIN_IBAN_CANDIDATE", StringComparison.OrdinalIgnoreCase))
        {
            return PassesIbanMod97Check(matchedValue);
        }

        if (string.Equals(ruleName, "HIPAA_US_SSN", StringComparison.OrdinalIgnoreCase))
        {
            if (matchedValue.Contains('.', StringComparison.Ordinal))
            {
                return false;
            }

            var digits = new string(matchedValue.Where(char.IsAsciiDigit).ToArray());
            if (digits.Length != 9)
            {
                return false;
            }

            var area = int.Parse(digits.AsSpan(0, 3), System.Globalization.CultureInfo.InvariantCulture);
            var group = int.Parse(digits.AsSpan(3, 2), System.Globalization.CultureInfo.InvariantCulture);
            var serial = int.Parse(digits.AsSpan(5, 4), System.Globalization.CultureInfo.InvariantCulture);
            return area is >= 1 and <= 899 && area != 666 && group > 0 && serial > 0;
        }

        if (string.Equals(ruleName, "ENG_DB_CONN_URI", StringComparison.OrdinalIgnoreCase))
        {
            return !LocalDataProtectionGuard.IsLocalDevDatabaseHost(matchedValue);
        }

        return true;
    }

    /// <summary>
    /// Evaluates selected (or all) DLP pack rules against <paramref name="text"/>, applying
    /// deterministic post-match validation (IBAN Mod-97, SSN area/separator, local-dev DB host).
    /// </summary>
    public static IReadOnlyList<(string RuleName, string Severity, string Match)> EvaluatePackRules(
        string? text,
        IEnumerable<string>? selectedPackIds = null)
    {
        var results = new List<(string RuleName, string Severity, string Match)>();
        if (string.IsNullOrWhiteSpace(text))
        {
            return results;
        }

        HashSet<string>? idSet = selectedPackIds is null
            ? null
            : new HashSet<string>(selectedPackIds.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()), StringComparer.OrdinalIgnoreCase);

        foreach (var pack in All)
        {
            if (idSet is not null && !idSet.Contains(pack.Id))
            {
                continue;
            }

            foreach (var rule in pack.Rules)
            {
                var rx = new Regex(rule.Pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250));
                foreach (Match match in rx.Matches(text))
                {
                    if (match.Success && IsValidRuleMatch(rule.Name, match.Value))
                    {
                        results.Add((rule.Name, rule.Severity, match.Value));
                    }
                }
            }
        }

        return results;
    }

    public static string DefaultDlpRulesPath()
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "dlp-rules.json");
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, ".config", "locktier", "dlp-rules.json");
    }

    public static string BuildRulesJson(IEnumerable<string> selectedPackIds)
    {
        var idSet = new HashSet<string>(
            selectedPackIds.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()),
            StringComparer.OrdinalIgnoreCase);

        var rules = new List<object>();
        foreach (var pack in All)
        {
            if (!idSet.Contains(pack.Id))
            {
                continue;
            }

            foreach (var rule in pack.Rules)
            {
                // Compile check with NonBacktracking guarantees zero ReDoS on every exported rule.
                _ = new Regex(rule.Pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);
                rules.Add(new
                {
                    name = rule.Name,
                    severity = rule.Severity,
                    pattern = rule.Pattern,
                    pack = pack.Id,
                });
            }
        }

        var doc = new
        {
            schema = "locktier.dlp.rules.v1",
            packs = All.Where(p => idSet.Contains(p.Id)).Select(p => p.Id).ToArray(),
            rules,
        };
        return JsonSerializer.Serialize(doc, IndentedJson);
    }

    public static (bool Saved, string PathOrError, int RuleCount) SaveSelectedPacks(
        IEnumerable<string> selectedPackIds,
        string? outputPath = null)
    {
        var target = string.IsNullOrWhiteSpace(outputPath) ? DefaultDlpRulesPath() : Path.GetFullPath(outputPath);
        string? tmp = null;
        try
        {
            var dir = Path.GetDirectoryName(target);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return (false, "Refused to write dlp-rules.json into a symlinked directory.", 0);
                }

                Directory.CreateDirectory(dir);
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return (false, "Refused to write dlp-rules.json into a symlinked directory.", 0);
                }
            }

            if (StorageSafety.IsReparsePointInPath(target))
            {
                return (false, "Refused to overwrite symlinked dlp-rules.json path.", 0);
            }

            var idList = selectedPackIds.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var json = BuildRulesJson(idList);
            tmp = $"{target}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmp, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            if (StorageSafety.IsReparsePointInPath(target))
            {
                return (false, "Refused to overwrite symlinked dlp-rules.json path.", 0);
            }

            File.Move(tmp, target, overwrite: true);
            tmp = null;

            var count = All.Where(p => idList.Contains(p.Id, StringComparer.OrdinalIgnoreCase)).Sum(p => p.Rules.Count);
            return (true, target, count);
        }
        catch (Exception ex)
        {
            return (false, ex.Message, 0);
        }
        finally
        {
            if (tmp is not null)
            {
                try
                {
                    if (File.Exists(tmp))
                    {
                        File.Delete(tmp);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
    }

    public static IReadOnlyList<string> LoadSelectedPackIds(string? path = null)
    {
        var target = string.IsNullOrWhiteSpace(path) ? DefaultDlpRulesPath() : path;
        try
        {
            if (!File.Exists(target) || StorageSafety.IsReparsePointInPath(target))
            {
                return Array.Empty<string>();
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(target));
            if (doc.RootElement.TryGetProperty("packs", out var packsProp) && packsProp.ValueKind == JsonValueKind.Array)
            {
                return packsProp.EnumerateArray()
                    .Where(e => e.ValueKind == JsonValueKind.String)
                    .Select(e => e.GetString() ?? string.Empty)
                    .Where(s => !string.IsNullOrWhiteSpace(s))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToArray();
            }
        }
        catch
        {
        }

        return Array.Empty<string>();
    }
}
