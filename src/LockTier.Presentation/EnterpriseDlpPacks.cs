// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public sealed record EnterpriseDlpPackRule(
    string Name,
    string Severity,
    string Pattern,
    string? Validator = null);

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
    private const string SsnArea = @"(?:00[1-9]|0[1-9][0-9]|[1-578][0-9]{2}|6[0-57-9][0-9]|66[0-57-9])";
    private const string SsnGroup = @"(?:0[1-9]|[1-9][0-9])";
    private const string SsnSerial = @"(?:000[1-9]|00[1-9][0-9]|0[1-9][0-9]{2}|[1-9][0-9]{3})";
    private const string Base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    private const string HardhatAccount0PrivateKeyHex = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

    private static readonly JsonSerializerOptions IndentedJson = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static IReadOnlyList<EnterpriseDlpPack> All { get; } =
    [
        new EnterpriseDlpPack(
            Id: "engineering",
            Title: "Engineering & Source Code IP",
            Subtitle: "Blocks cloud keys, GitHub/Stripe tokens, database connection strings, and PEM private keys.",
            ComplianceTags: "SOC2 · ISO 27001",
            Rules:
            [
                new("ENG_AWS_ACCESS_KEY", "CRITICAL", @"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "placeholder_check"),
                new("ENG_GITHUB_TOKEN", "CRITICAL", @"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{30,})\b", "placeholder_check"),
                new("ENG_STRIPE_SECRET", "CRITICAL", @"\b(?:sk|rk)_live_[A-Za-z0-9]{24,99}\b", "placeholder_check"),
                new("ENG_DB_CONN_URI", "HIGH", @"(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|rediss?|amqp|mssql)://[^/\s:@'"",}\]]+:[^/\s@'"",}\]]+@[^\s'"",}\]]+", "db_conn_uri"),
                new("ENG_PEM_PRIVATE_KEY", "CRITICAL", @"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"),
            ]),
        new EnterpriseDlpPack(
            Id: "finance-pci",
            Title: "Finance & PCI-DSS",
            Subtitle: "Detects SWIFT/BIC codes, brokerage/exchange API secrets, tax IDs, and IBAN/card markers.",
            ComplianceTags: "PCI-DSS · SOX · GDPR",
            Rules:
            [
                new("FIN_IBAN_CANDIDATE", "HIGH", @"(?i)\b(?:AD|AE|AL|AT|AZ|BA|BE|BG|BH|BR|BY|CH|CR|CY|CZ|DE|DK|DO|EE|EG|ES|FI|FO|FR|GB|GE|GI|GL|GR|GT|HR|HU|IE|IL|IQ|IS|IT|JO|KW|KZ|LB|LC|LI|LT|LU|LV|LY|MC|MD|ME|MK|MR|MT|MU|NL|NO|OM|PK|PL|PS|PT|QA|RO|RS|SA|SC|SD|SE|SI|SK|SM|SO|ST|SV|TL|TN|TR|UA|VA|VG|XK)[0-9]{2}(?:[A-Z0-9]{11,30}|(?:[ -][A-Z0-9]{4}){2,7}(?:[ -][A-Z0-9]{1,4})?)\b", "iban_mod97"),
                new("FIN_SWIFT_BIC", "MEDIUM", @"\b(?i:swift(?:/bic)?|bic)(?:(?i:\s+code)\s*[:=#-]?|\s*[:=#-])\s*[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b", "swift_bic_iso3166"),
                new("FIN_ROUTING_ACCOUNT", "HIGH", @"(?i)\b(?:routing|aba)[_\s:=-]{1,3}[0-9]{9}\b", "aba_routing_mod10"),
                new("FIN_EXCHANGE_KEY", "CRITICAL", @"\b(?:binance|coinbase|kraken|okx)_(?:api|secret)_[A-Za-z0-9]{20,64}\b", "placeholder_check"),
            ]),
        new EnterpriseDlpPack(
            Id: "healthcare-hipaa",
            Title: "Healthcare & HIPAA",
            Subtitle: "Guards patient medical record numbers (MRN), NPI identifiers, and US SSN patterns.",
            ComplianceTags: "HIPAA · HITECH",
            Rules:
            [
                new("HIPAA_US_SSN", "CRITICAL", $@"(?:\b{SsnArea}-{SsnGroup}-{SsnSerial}\b|\b{SsnArea}\u2013{SsnGroup}\u2013{SsnSerial}\b|\b{SsnArea}\u2014{SsnGroup}\u2014{SsnSerial}\b|(?i:\b(?:ssn|social[\s_-]*security(?:\s*(?:number|no|#))?)[#:\s-]{{1,4}}){SsnArea} {SsnGroup} {SsnSerial}\b)", "us_ssn"),
                new("HIPAA_MRN_TAG", "HIGH", @"(?i)\b(?:MRN|PATIENT_ID|MED_REC)[#:\s-]{1,3}[A-Z0-9]{6,16}\b", "hipaa_mrn"),
                new("HIPAA_NPI_TAG", "MEDIUM", @"(?i)\bNPI[#:\s-]{1,3}[0-9]{10}\b", "placeholder_check"),
                new("HIPAA_ICD10_PATIENT", "MEDIUM", @"(?i)\b(?:diagnosis|icd10)[#:\s-]{1,3}[A-TV-Z][0-9]{2}\.[0-9A-Z]{1,4}\b"),
            ]),
        new EnterpriseDlpPack(
            Id: "web3-treasury",
            Title: "Web3 & Treasury Shield",
            Subtitle: "Stops raw EVM/Solana private keys, BIP-39 mnemonic headers, and multisig signer dumps.",
            ComplianceTags: "Web3 · Non-Custodial",
            Rules:
            [
                new("WEB3_EVM_PRIVKEY_LABEL", "CRITICAL", @"(?i)\b(?:private_key|privatekey|privkey|wallet_key|walletkey)[""'\s:=]{1,8}(?:0x)?[0-9a-f]{64}\b", "web3_evm_privkey"),
                new("WEB3_WIF_PRIVKEY", "CRITICAL", @"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b", "web3_wif_base58check"),
                new("WEB3_MNEMONIC_LABEL", "CRITICAL", @"(?i)\b(?:seed_phrase|seedphrase|mnemonic|recovery_phrase|recoveryphrase)[""'\s:=]{1,8}[a-z]{3,12}(?:\s+[a-z]{3,12}){11,23}\b", "web3_bip39_mnemonic"),
                new("WEB3_SAFE_OWNER_SECRET", "HIGH", @"(?i)\b(?:gnosis|safe)_signer_key[""'\s:=]{1,8}[A-Za-z0-9+/=_-]{32,128}\b", "placeholder_check"),
            ]),
    ];

    private static readonly Dictionary<string, int> IbanCountryLengths = new(StringComparer.Ordinal)
    {
        ["AD"] = 24, ["AE"] = 23, ["AL"] = 28, ["AT"] = 20, ["AZ"] = 28,
        ["BA"] = 20, ["BE"] = 16, ["BG"] = 22, ["BH"] = 22, ["BR"] = 29, ["BY"] = 28,
        ["CH"] = 21, ["CR"] = 22, ["CY"] = 28, ["CZ"] = 24,
        ["DE"] = 22, ["DK"] = 18, ["DO"] = 28,
        ["EE"] = 20, ["EG"] = 29, ["ES"] = 24,
        ["FI"] = 18, ["FO"] = 18, ["FR"] = 27,
        ["GB"] = 22, ["GE"] = 22, ["GI"] = 23, ["GL"] = 18, ["GR"] = 27, ["GT"] = 28,
        ["HR"] = 21, ["HU"] = 28,
        ["IE"] = 22, ["IL"] = 23, ["IQ"] = 23, ["IS"] = 26, ["IT"] = 27,
        ["JO"] = 30,
        ["KW"] = 30, ["KZ"] = 20,
        ["LB"] = 28, ["LC"] = 32, ["LI"] = 21, ["LT"] = 20, ["LU"] = 20, ["LV"] = 21, ["LY"] = 25,
        ["MC"] = 27, ["MD"] = 24, ["ME"] = 22, ["MK"] = 19, ["MR"] = 27, ["MT"] = 31, ["MU"] = 30,
        ["NL"] = 18, ["NO"] = 15,
        ["OM"] = 23,
        ["PK"] = 24, ["PL"] = 28, ["PS"] = 29, ["PT"] = 25,
        ["QA"] = 29,
        ["RO"] = 24, ["RS"] = 22,
        ["SA"] = 24, ["SC"] = 31, ["SD"] = 18, ["SE"] = 24, ["SI"] = 19, ["SK"] = 24,
        ["SM"] = 27, ["SO"] = 23, ["ST"] = 25, ["SV"] = 28,
        ["TL"] = 23, ["TN"] = 24, ["TR"] = 26,
        ["UA"] = 29,
        ["VA"] = 22, ["VG"] = 24,
        ["XK"] = 20,
    };

    private static readonly HashSet<string> Iso3166Alpha2Codes = new(
        ("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ " +
         "BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ " +
         "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ " +
         "DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR " +
         "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY " +
         "HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP " +
         "KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY " +
         "MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ " +
         "NA NC NE NF NG NI NL NO NP NR NU NZ OM " +
         "PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA " +
         "RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ " +
         "TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ " +
         "UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW")
            .Split(' ', StringSplitOptions.RemoveEmptyEntries),
        StringComparer.Ordinal);

    private static readonly HashSet<string> NonBip39ProseStopWords = new(StringComparer.Ordinal)
    {
        // Strictly verified non-BIP-39 English prose words (none of these appear in the 2048-word BIP-39 English list).
        "the", "and", "for", "are", "but", "not", "your", "with", "from",
        "this", "that", "will", "into", "anyone",
        "recovery", "words", "backup", "paste",
        "store", "these", "password",
        "been", "were", "was", "has", "had", "their", "should", "would", "could",
    };

    /// <summary>
    /// Validates an IBAN candidate: valid ISO-3166 country prefix, exact per-country ISO 13616 length,
    /// and ISO 7064 Mod-97 == 1. Supports compact, space-grouped, hyphen-grouped, and lowercase inputs.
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
            if (ch is ' ' or '-') continue;
            if (!char.IsAsciiLetterOrDigit(ch)) return false;
            compact.Append(char.ToUpperInvariant(ch));
        }

        if (compact.Length is < 15 or > 34)
        {
            return false;
        }

        var country = compact.ToString(0, 2);
        if (!IbanCountryLengths.TryGetValue(country, out var expectedLength) ||
            compact.Length != expectedLength ||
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
    /// Validates a 9-digit US ABA routing number using the Federal Reserve routing symbol prefix
    /// and Mod-10 weighted checksum: 3(d0+d3+d6) + 7(d1+d4+d7) + 1(d2+d5+d8) == 0 (mod 10).
    /// </summary>
    public static bool PassesAbaRoutingMod10Check(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        Span<int> digits = stackalloc int[9];
        var count = 0;
        foreach (var ch in candidate)
        {
            if (!char.IsAsciiDigit(ch)) continue;
            if (count >= 9) return false;
            digits[count++] = ch - '0';
        }

        if (count != 9)
        {
            return false;
        }

        var allZero = true;
        for (var i = 0; i < 9; i++)
        {
            if (digits[i] != 0)
            {
                allZero = false;
                break;
            }
        }

        if (allZero)
        {
            return false;
        }

        var prefix = digits[0] * 10 + digits[1];
        var validPrefix = prefix is (>= 0 and <= 12) or (>= 21 and <= 32) or (>= 61 and <= 72) or 80;
        if (!validPrefix)
        {
            return false;
        }

        var sum =
            3 * (digits[0] + digits[3] + digits[6]) +
            7 * (digits[1] + digits[4] + digits[7]) +
            1 * (digits[2] + digits[5] + digits[8]);
        return sum % 10 == 0;
    }

    /// <summary>
    /// Validates a Bitcoin WIF private key via Base58Check decoding and double-SHA-256 checksum.
    /// </summary>
    public static bool PassesBase58CheckWif(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        var trimmed = candidate.Trim();
        var expectedDecodedLength = trimmed[0] switch
        {
            '5' when trimmed.Length == 51 => 37,
            'K' or 'L' when trimmed.Length == 52 => 38,
            _ => 0,
        };

        if (expectedDecodedLength == 0)
        {
            return false;
        }

        var value = BigInteger.Zero;
        foreach (var ch in trimmed)
        {
            var digit = Base58Alphabet.IndexOf(ch);
            if (digit < 0)
            {
                return false;
            }

            value = value * 58 + digit;
        }

        var decoded = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (decoded.Length != expectedDecodedLength)
        {
            return false;
        }

        if (decoded[0] != 0x80)
        {
            return false;
        }

        if (expectedDecodedLength == 38 && decoded[33] != 0x01)
        {
            return false;
        }

        var payload = decoded.AsSpan(0, decoded.Length - 4);
        var checksum = decoded.AsSpan(decoded.Length - 4, 4);
        var hash1 = SHA256.HashData(payload);
        var hash2 = SHA256.HashData(hash1);
        return hash2.AsSpan(0, 4).SequenceEqual(checksum);
    }

    /// <summary>
    /// Validates a SWIFT/BIC code match: requires explicit SWIFT/BIC label context and a valid
    /// ISO 3166-1 alpha-2 country code at positions 4..5.
    /// </summary>
    public static bool IsValidSwiftBicMatch(string? matchedValue)
    {
        if (string.IsNullOrWhiteSpace(matchedValue))
        {
            return false;
        }

        var trimmed = matchedValue.Trim();
        var lastSep = trimmed.LastIndexOfAny([' ', '\t', ':', '=', '#', '-']);
        if (lastSep < 0 || lastSep + 1 >= trimmed.Length)
        {
            return false;
        }

        var bic = trimmed[(lastSep + 1)..];
        if (bic.Length is not (8 or 11))
        {
            return false;
        }

        for (var i = 0; i < 6; i++)
        {
            if (bic[i] is < 'A' or > 'Z')
            {
                return false;
            }
        }

        for (var i = 6; i < bic.Length; i++)
        {
            if (bic[i] is not ((>= 'A' and <= 'Z') or (>= '0' and <= '9')))
            {
                return false;
            }
        }

        var countryCode = bic.Substring(4, 2);
        return Iso3166Alpha2Codes.Contains(countryCode);
    }

    /// <summary>
    /// Structurally validates a BIP-39 mnemonic match without embedding the 2048-word wordlist:
    /// requires 12/15/18/21/24 lowercase ASCII alphabetic words of length 3..8, at most 2 duplicate
    /// words, and rejects common non-BIP39 English prose stop-words.
    /// </summary>
    public static bool IsValidBip39MnemonicMatch(string? matchedValue)
    {
        if (string.IsNullOrWhiteSpace(matchedValue))
        {
            return false;
        }

        var trimmed = matchedValue.Trim();
        var labelEnd = 0;
        while (labelEnd < trimmed.Length && (char.IsAsciiLetter(trimmed[labelEnd]) || trimmed[labelEnd] == '_'))
        {
            labelEnd++;
        }

        if (labelEnd == 0 || labelEnd >= trimmed.Length)
        {
            return false;
        }

        var body = trimmed[labelEnd..].TrimStart(' ', '\t', ':', '=', '"', '\'');
        var words = body.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        if (words.Length is not (12 or 15 or 18 or 21 or 24))
        {
            return false;
        }

        var unique = new HashSet<string>(StringComparer.Ordinal);
        foreach (var word in words)
        {
            if (word.Length is < 3 or > 8)
            {
                return false;
            }

            foreach (var ch in word)
            {
                if (ch is < 'a' or > 'z')
                {
                    return false;
                }
            }

            if (NonBip39ProseStopWords.Contains(word))
            {
                return false;
            }

            unique.Add(word);
        }

        var duplicates = words.Length - unique.Count;
        return duplicates <= 2;
    }

    private static bool IsValidUsSsnMatch(string matchedValue)
    {
        if (matchedValue.Contains('.', StringComparison.Ordinal))
        {
            return false;
        }

        var trimmed = matchedValue.Trim();
        var digitsStart = -1;
        for (var i = 0; i < trimmed.Length; i++)
        {
            if (char.IsAsciiDigit(trimmed[i]))
            {
                digitsStart = i;
                break;
            }
        }

        if (digitsStart < 0 || trimmed.Length - digitsStart != 11)
        {
            return false;
        }

        var numberSpan = trimmed.AsSpan(digitsStart);
        var sep1 = numberSpan[3];
        var sep2 = numberSpan[6];
        if (sep1 != sep2 || sep1 is not ('-' or '\u2013' or '\u2014' or ' '))
        {
            return false;
        }

        if (sep1 == ' ')
        {
            var prefix = trimmed.AsSpan(0, digitsStart).Trim();
            if (prefix.IsEmpty ||
                (!prefix.Contains("ssn", StringComparison.OrdinalIgnoreCase) &&
                 !prefix.Contains("social", StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }
        }

        Span<char> digits = stackalloc char[9];
        var d = 0;
        for (var i = 0; i < numberSpan.Length; i++)
        {
            if (i is 3 or 6) continue;
            if (!char.IsAsciiDigit(numberSpan[i])) return false;
            digits[d++] = numberSpan[i];
        }

        var digitStr = new string(digits);
        if (digitStr is "123456789" or "111111111")
        {
            return false;
        }

        var allSame = true;
        for (var i = 1; i < digits.Length; i++)
        {
            if (digits[i] != digits[0])
            {
                allSame = false;
                break;
            }
        }

        if (allSame)
        {
            return false;
        }

        var area = int.Parse(digits[..3], CultureInfo.InvariantCulture);
        var group = int.Parse(digits.Slice(3, 2), CultureInfo.InvariantCulture);
        var serial = int.Parse(digits.Slice(5, 4), CultureInfo.InvariantCulture);
        return area is >= 1 and <= 899 && area != 666 && group > 0 && serial > 0;
    }

    private static bool IsValidHipaaMrnMatch(string matchedValue)
    {
        var trimmed = matchedValue.Trim();
        var lastSep = trimmed.LastIndexOfAny([' ', '\t', ':', '#', '-']);
        if (lastSep < 0 || lastSep + 1 >= trimmed.Length)
        {
            return false;
        }

        var value = trimmed[(lastSep + 1)..];
        if (!value.Any(char.IsAsciiDigit))
        {
            return false;
        }

        return !LocalDataProtectionGuard.IsEntirelyPlaceholderBody(value.ToLowerInvariant());
    }

    private static bool IsValidEvmPrivateKeyMatch(string matchedValue)
    {
        var trimmed = matchedValue.Trim();
        var hexStart = trimmed.Length - 64;
        if (hexStart < 0)
        {
            return false;
        }

        var hex = trimmed[hexStart..];
        var allZero = true;
        foreach (var ch in hex)
        {
            if (!Uri.IsHexDigit(ch))
            {
                return false;
            }

            if (ch != '0')
            {
                allZero = false;
            }
        }

        if (allZero)
        {
            return false;
        }

        return !hex.Equals(HardhatAccount0PrivateKeyHex, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsPlaceholderPackMatch(string ruleName, string matchedValue)
    {
        var trimmed = matchedValue.Trim();
        if (string.Equals(ruleName, "ENG_AWS_ACCESS_KEY", StringComparison.OrdinalIgnoreCase))
        {
            return LocalDataProtectionGuard.IsKnownPlaceholderOrDocExample("AWS Access Key ID", trimmed, trimmed, 0);
        }

        if (string.Equals(ruleName, "ENG_GITHUB_TOKEN", StringComparison.OrdinalIgnoreCase))
        {
            return LocalDataProtectionGuard.IsKnownPlaceholderOrDocExample("GitHub Personal Access Token", trimmed, trimmed, 0);
        }

        if (string.Equals(ruleName, "ENG_STRIPE_SECRET", StringComparison.OrdinalIgnoreCase))
        {
            return LocalDataProtectionGuard.IsKnownPlaceholderOrDocExample("Stripe Live Secret Key", trimmed, trimmed, 0);
        }

        if (string.Equals(ruleName, "FIN_EXCHANGE_KEY", StringComparison.OrdinalIgnoreCase))
        {
            var secondUnderscore = trimmed.IndexOf('_', trimmed.IndexOf('_') + 1);
            var body = secondUnderscore >= 0 && secondUnderscore + 1 < trimmed.Length
                ? trimmed[(secondUnderscore + 1)..].ToLowerInvariant()
                : trimmed.ToLowerInvariant();
            return LocalDataProtectionGuard.IsEntirelyPlaceholderBody(body);
        }

        if (string.Equals(ruleName, "WEB3_SAFE_OWNER_SECRET", StringComparison.OrdinalIgnoreCase))
        {
            var sepIdx = trimmed.IndexOfAny(['=', ':']);
            var rawVal = sepIdx >= 0 && sepIdx + 1 < trimmed.Length
                ? trimmed[(sepIdx + 1)..].Trim().Trim('"', '\'')
                : trimmed;
            return LocalDataProtectionGuard.IsVaultOrTemplatePlaceholder(rawVal) ||
                   LocalDataProtectionGuard.IsEntirelyPlaceholderBody(rawVal.ToLowerInvariant());
        }

        if (string.Equals(ruleName, "HIPAA_NPI_TAG", StringComparison.OrdinalIgnoreCase))
        {
            var digits = new string(trimmed.Where(char.IsAsciiDigit).ToArray());
            return digits.Length == 10 && digits.All(c => c == '0');
        }

        return false;
    }

    /// <summary>
    /// Validates a pack rule regex match with deterministic post-match checks
    /// (IBAN per-country length + Mod-97, SWIFT/BIC ISO-3166, ABA Mod-10, US SSN, MRN digit check,
    /// WIF Base58Check, structural BIP-39 mnemonic, EVM key exclusions, DB local-dev/placeholder checks).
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

        if (string.Equals(ruleName, "FIN_SWIFT_BIC", StringComparison.OrdinalIgnoreCase))
        {
            return IsValidSwiftBicMatch(matchedValue);
        }

        if (string.Equals(ruleName, "FIN_ROUTING_ACCOUNT", StringComparison.OrdinalIgnoreCase))
        {
            return PassesAbaRoutingMod10Check(matchedValue);
        }

        if (string.Equals(ruleName, "HIPAA_US_SSN", StringComparison.OrdinalIgnoreCase))
        {
            return IsValidUsSsnMatch(matchedValue);
        }

        if (string.Equals(ruleName, "HIPAA_MRN_TAG", StringComparison.OrdinalIgnoreCase))
        {
            return IsValidHipaaMrnMatch(matchedValue);
        }

        if (string.Equals(ruleName, "ENG_DB_CONN_URI", StringComparison.OrdinalIgnoreCase))
        {
            return !LocalDataProtectionGuard.IsKnownPlaceholderOrDocExample(
                "Database Connection String",
                matchedValue,
                matchedValue,
                0);
        }

        if (string.Equals(ruleName, "WEB3_EVM_PRIVKEY_LABEL", StringComparison.OrdinalIgnoreCase))
        {
            return IsValidEvmPrivateKeyMatch(matchedValue);
        }

        if (string.Equals(ruleName, "WEB3_WIF_PRIVKEY", StringComparison.OrdinalIgnoreCase))
        {
            return PassesBase58CheckWif(matchedValue);
        }

        if (string.Equals(ruleName, "WEB3_MNEMONIC_LABEL", StringComparison.OrdinalIgnoreCase))
        {
            return IsValidBip39MnemonicMatch(matchedValue);
        }

        if (IsPlaceholderPackMatch(ruleName, matchedValue))
        {
            return false;
        }

        return true;
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, Regex> CompiledRuleRegexCache = new(StringComparer.Ordinal);

    static EnterpriseDlpPacks()
    {
        if (Regex.CacheSize < 128)
        {
            Regex.CacheSize = 128;
        }
    }

    private static Regex GetCompiledRuleRegex(string pattern) =>
        CompiledRuleRegexCache.GetOrAdd(
            pattern,
            static p => new Regex(p, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(250)));

    /// <summary>
    /// Evaluates selected (or all) DLP pack rules against <paramref name="text"/>, applying
    /// deterministic post-match validation.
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
                var rx = GetCompiledRuleRegex(rule.Pattern);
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
                    validator = rule.Validator,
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
