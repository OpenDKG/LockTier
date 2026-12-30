// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public sealed record LocalHeuristicMatch(
    string Indicator,
    string PolicyCategory,
    string Reason,
    double Confidence);

/// <summary>
/// Lightweight, zero-AV-bloat local heuristic detector for LockTier.
/// Detects suspicious DGA/punycode domains, crypto/brand phishing lookalikes,
/// and suspicious temporary-directory outbound raw-IP activity so LockTier can surface
/// novel local FLAG signals and push them to LockTierGuard for community verification.
/// </summary>
public static class LocalThreatHeuristics
{
    private static readonly string[] SuspiciousTlds =
    [
        ".xyz", ".top", ".click", ".tk", ".ml", ".gq", ".cf", ".zip", ".mov", ".rest", ".buzz", ".work",
    ];

    private static readonly (string Brand, string[] OfficialRoots)[] ProtectedBrands =
    [
        ("metamask", ["metamask.io", "metamask.com", "metamask.github.io"]),
        ("phantom", ["phantom.app", "phantom.com", "phantomjs.org"]),
        ("ledger", ["ledger.com", "ledgerwallet.com", "ledger-cli.org", "ledgerlive.com"]),
        ("trezor", ["trezor.io"]),
        ("rabby", ["rabby.io", "rabby.com"]),
        ("binance", ["binance.com", "binance.us", "binance.vision", "binance.tr", "binance.jp", "binance.org", "binanceacademy.com"]),
        ("coinbase", ["coinbase.com", "coinbase.cloud", "coinbaseassets.com"]),
        ("kraken", ["kraken.com", "kraken.io", "gitkraken.com"]),
        ("exodus", ["exodus.com", "exodusmovement.com"]),
        ("trustwallet", ["trustwallet.com"]),
        ("uniswap", ["uniswap.org", "uniswap.io", "uniswapfoundation.org"]),
        ("opensea", ["opensea.io", "opensea.com", "openseauserdata.com"]),
        ("paypal", ["paypal.com", "paypal.me", "paypalobjects.com"]),
        ("microsoft", ["microsoft.com", "microsoft365.com", "microsoftonline.com", "microsoftonline.us", "partner.microsoftonline.cn", "microsoftonline.de", "microsoftonline-p.com", "microsoftonline-p.net", "live.com", "office.com", "azure.com", "sharepoint.com", "onedrive.com"]),
    ];

    // Generic/localized English or Czech words that also name crypto brands: require a phishing
    // keyword or suspicious TLD so unrelated legitimate domains (generalledger.io, gitkraken.com,
    // trezor.cz) do not false-positive.
    private static readonly HashSet<string> AmbiguousWordCryptoBrands = new(StringComparer.OrdinalIgnoreCase)
    {
        "phantom", "ledger", "kraken", "exodus", "trezor",
    };

    // Short or easily-embedded brand tokens that must match on a token/word boundary (or adjacent
    // to a phishing keyword) so unrelated words like crabby.com or openseamap.org do not FP.
    private static readonly HashSet<string> BoundaryMatchedBrands = new(StringComparer.OrdinalIgnoreCase)
    {
        "rabby", "opensea", "trezor", "phantom", "ledger", "kraken", "exodus",
    };

    private static readonly string[] PhishKeywords =
    [
        "verify", "login", "wallet", "wallet-connect", "airdrop", "claim", "recover", "seed", "sync", "unlock", "support", "secure", "update", "bonus",
    ];

    private static readonly string[] CryptoSpecificPhishKeywords =
    [
        "wallet", "wallet-connect", "airdrop", "claim", "recover", "seed", "mnemonic", "dapp", "crypto", "defi", "staking", "swap",
    ];

    private static readonly string[] BenignDevDocsMarkers =
    [
        "-docs", "docs.", "-demo", "demo.", "-integration", "-sdk", "-example", "-examples",
        "-tutorial", "-guide", "-sandbox", "-testnet", "-playground", "-starter", "-template",
    ];

    private static readonly string[] TempPathMarkers =
    [
        "\\temp\\", "\\tmp\\", "\\downloads\\", "\\appdata\\local\\temp\\",
        "\\users\\public\\", "\\dev\\shm\\",
    ];

    private static readonly ConcurrentDictionary<string, bool> SignatureCache = new(StringComparer.OrdinalIgnoreCase);

    internal static Func<string?>? MountInfoReaderForTests { get; set; }
    internal static Func<string, bool>? MacOsCodesignVerifierForTests { get; set; }
    internal static Func<string, (bool Verified, bool TimedOut)>? MacOsCodesignVerifierWithTimeoutForTests { get; set; }

    internal static void ClearSignatureCacheForTests() => SignatureCache.Clear();

    private const int MaxCooldownEntries = 4096;
    private static readonly ConcurrentDictionary<string, DateTimeOffset> Cooldown = new(StringComparer.OrdinalIgnoreCase);

    public static LocalHeuristicMatch? EvaluateIndicator(string? rawIndicator, string? processPath = null)
    {
        var raw = (rawIndicator ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var domain = ExtractDomain(raw);
        if (!string.IsNullOrWhiteSpace(domain))
        {
            var phish = CheckBrandPhishing(domain);
            if (phish is not null)
            {
                return phish;
            }

            var dga = CheckDgaOrPunycode(domain);
            if (dga is not null)
            {
                return dga;
            }
        }

        if (!string.IsNullOrWhiteSpace(processPath))
        {
            var staging = CheckSuspiciousTempOutbound(raw, processPath);
            if (staging is not null)
            {
                return staging;
            }
        }

        return null;
    }

    /// <summary>
    /// ClickFix / Script Guard &amp; Anti-Infostealer command-line heuristic.
    /// Flags encoded PowerShell, mshta/certutil remote payloads, curl|bash pipes,
    /// and unauthorized access to browser credential stores or crypto wallets.
    /// </summary>
    public static LocalHeuristicMatch? EvaluateCommandLine(string? commandLine, string? processName = null)
    {
        var cmd = (commandLine ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(cmd))
        {
            return null;
        }

        try
        {
            return EvaluateCommandLineCore(cmd, processName);
        }
        catch (RegexMatchTimeoutException)
        {
            return new LocalHeuristicMatch(
                "ioc:script:heuristic-regex-timeout",
                "security:malware",
                "Command-line heuristic evaluation timed out on pathological input (fail-closed)",
                0.90);
        }
    }

    private static LocalHeuristicMatch? EvaluateCommandLineCore(string cmd, string? processName)
    {

        var lower = CommandDeobfuscator.NormalizeAndDecode(cmd);
        var proc = (processName ?? string.Empty).Trim().ToLowerInvariant();

        // Phase 2: Cross-platform deobfuscated LOLBin, reverse-shell & PowerShell IEX detection
        var deobfMatch = CommandDeobfuscator.EvaluateNormalized(lower, proc, cmd);
        if (deobfMatch is not null)
        {
            return deobfMatch;
        }

        // ClickFix / encoded PowerShell / LOLBins
        var isPsProc = proc.Contains("powershell", StringComparison.Ordinal) || proc is "pwsh" or "pwsh.exe";
        if (lower.Contains("powershell", StringComparison.Ordinal) || isPsProc)
        {
            var hasFromBase64OrDownloadIex =
                (lower.Contains("frombase64string", StringComparison.Ordinal) &&
                 RuntimeShieldsCatalog.HasCorroboratingPayloadExecutionIndicator(lower)) ||
                (lower.Contains("downloadstring", StringComparison.Ordinal) && lower.Contains("iex", StringComparison.Ordinal));
            var hasEncodedFlag =
                CommandDeobfuscator.HasEncodedCommandOption(cmd, isPowerShellProcess: isPsProc) ||
                CommandDeobfuscator.HasEncodedCommandOption(lower, isPowerShellProcess: isPsProc);

            if (hasFromBase64OrDownloadIex ||
                (hasEncodedFlag && !CommandDeobfuscator.IsBenignDecodedEncodedCommand(cmd, isPowerShellProcess: isPsProc)))
            {
                return new LocalHeuristicMatch(
                    "ioc:script:clickfix-powershell-encoded",
                    "security:malware",
                    "Encoded or in-memory PowerShell download/execution (ClickFix pattern)",
                    0.86);
            }
        }

        if ((lower.Contains("mshta", StringComparison.Ordinal) && (lower.Contains("http://", StringComparison.Ordinal) || lower.Contains("https://", StringComparison.Ordinal))) ||
            (lower.Contains("certutil", StringComparison.Ordinal) && lower.Contains("-urlcache", StringComparison.Ordinal)))
        {
            return new LocalHeuristicMatch(
                "ioc:script:lolbin-remote-fetch",
                "security:malware",
                "Suspicious LOLBin remote payload execution (mshta/certutil)",
                0.84);
        }

        if ((lower.Contains("curl ", StringComparison.Ordinal) || lower.Contains("wget ", StringComparison.Ordinal)) &&
            CommandDeobfuscator.HasShellPipe(lower))
        {
            return new LocalHeuristicMatch(
                "ioc:script:remote-pipe-shell",
                "security:malware",
                "Remote script piped directly into shell (curl/wget | sh)",
                0.80);
        }

        // Anti-Ransomware: shadow-copy / backup / recovery destruction commands
        if ((lower.Contains("vssadmin", StringComparison.Ordinal) &&
             (lower.Contains("delete shadows", StringComparison.Ordinal) || lower.Contains("resize shadowstorage", StringComparison.Ordinal))) ||
            (lower.Contains("wmic", StringComparison.Ordinal) && lower.Contains("shadowcopy", StringComparison.Ordinal) && lower.Contains("delete", StringComparison.Ordinal)) ||
            (lower.Contains("wbadmin", StringComparison.Ordinal) && lower.Contains("delete", StringComparison.Ordinal) &&
             (lower.Contains("catalog", StringComparison.Ordinal) || lower.Contains("systemstatebackup", StringComparison.Ordinal))) ||
            (lower.Contains("bcdedit", StringComparison.Ordinal) &&
             (lower.Contains("recoveryenabled no", StringComparison.Ordinal) || lower.Contains("ignoreallfailures", StringComparison.Ordinal))))
        {
            return new LocalHeuristicMatch(
                "ioc:behavior:ransomware-shadow-deletion",
                "security:ransomware",
                "Ransomware backup/shadow-copy destruction command detected",
                0.96);
        }

        // Anti-Infostealer: non-browser process targeting credential stores or crypto wallets
        var procBase = proc.EndsWith(".exe", StringComparison.Ordinal) ? proc[..^4] : proc;
        var isBrowser = procBase is "chrome" or "msedge" or "brave" or "firefox"
            or "opera" or "vivaldi" or "arc" or "zen" or "librewolf" or "waterfox" or "tor" or "chromium";
        if (!isBrowser &&
            (TargetsBrowserLoginData(lower) ||
             lower.Contains("nkbihfbeogaeaoehlefnkodbefgpgknn", StringComparison.Ordinal) ||
             lower.Contains("bfnaelmomeimhlpmgjnjophhpkkoljpa", StringComparison.Ordinal) ||
             lower.Contains("exodus.wallet", StringComparison.Ordinal)))
        {
            return new LocalHeuristicMatch(
                "ioc:behavior:infostealer-wallet-or-browser-store",
                "security:spyware",
                "Non-browser process targeting browser credentials or crypto wallet store",
                0.85);
        }

        return null;
    }

    private static bool TargetsBrowserLoginData(string lower)
    {
        if (!lower.Contains("/login data", StringComparison.Ordinal) &&
            !lower.Contains("\\login data", StringComparison.Ordinal))
        {
            return false;
        }

        return lower.Contains("user data", StringComparison.Ordinal) ||
               lower.Contains("default", StringComparison.Ordinal) ||
               lower.Contains("profile", StringComparison.Ordinal) ||
               lower.Contains("chrome", StringComparison.Ordinal) ||
               lower.Contains("edge", StringComparison.Ordinal) ||
               lower.Contains("brave", StringComparison.Ordinal) ||
               lower.Contains("chromium", StringComparison.Ordinal) ||
               lower.Contains("opera", StringComparison.Ordinal) ||
               lower.Contains("vivaldi", StringComparison.Ordinal);
    }

    /// <summary>
    /// Ensures each novel heuristic indicator is pushed to LockTierGuard at most once per 6 hours.
    /// </summary>
    public static bool TryClaimPushSlot(string indicator)
    {
        var now = DateTimeOffset.UtcNow;
        if (Cooldown.TryGetValue(indicator, out var until) && until > now)
        {
            return false;
        }

        if (Cooldown.Count >= MaxCooldownEntries)
        {
            foreach (var kv in Cooldown)
            {
                if (kv.Value <= now)
                {
                    Cooldown.TryRemove(kv.Key, out _);
                }
            }

            if (Cooldown.Count >= MaxCooldownEntries)
            {
                Cooldown.Clear();
            }
        }

        Cooldown[indicator] = now.AddHours(6);
        return true;
    }

    private static string? ExtractDomain(string raw)
    {
        var val = raw;
        if (val.StartsWith("ioc:domain:", StringComparison.OrdinalIgnoreCase))
        {
            val = val["ioc:domain:".Length..];
        }
        else if (val.StartsWith("ioc:url:", StringComparison.OrdinalIgnoreCase))
        {
            val = val["ioc:url:".Length..];
        }
        else if (val.StartsWith("dep:", StringComparison.OrdinalIgnoreCase) ||
                 val.StartsWith("ioc:hash:", StringComparison.OrdinalIgnoreCase) ||
                 val.StartsWith("ioc:ip:", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        // Browsers treat '\' as '/' in http(s) URLs (WHATWG special-scheme parsing). Normalize it
        // before Uri parsing so https://attacker.tld\@api.github.com is attributed to attacker.tld
        // instead of the .NET Uri parser's api.github.com userinfo differential.
        val = val.Replace('\\', '/');

        // Parse absolute URLs, scheme-relative URLs and bare host[:port][/path][?query][#frag]
        // through Uri so userinfo, ports, paths and backslash normalization cannot disguise the
        // real host (e.g. https://slack.com@attacker.tld -> attacker.tld, api.github.com:443 -> api.github.com).
        var uriCandidate = val.StartsWith("//", StringComparison.Ordinal)
            ? "http:" + val
            : (val.Contains("://", StringComparison.Ordinal) ? val : "http://" + val);
        if (Uri.TryCreate(uriCandidate, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
        {
            var parsedHost = CanonicalizeDomain(uri.Host);
            if (parsedHost.Length > 0 &&
                parsedHost.Contains('.', StringComparison.Ordinal) &&
                !IPAddress.TryParse(parsedHost, out _))
            {
                return parsedHost;
            }

            return null;
        }

        // Fallback for malformed/Unicode forms that Uri rejects: strip scheme, path/query and
        // canonicalize (Unicode dots, fullwidth forms, trailing dot, Punycode).
        var fallback = val;
        var scheme = fallback.IndexOf("://", StringComparison.Ordinal);
        if (scheme >= 0)
        {
            fallback = fallback[(scheme + 3)..];
        }

        var cut = fallback.IndexOfAny(['/', '?', '#']);
        if (cut > 0)
        {
            fallback = fallback[..cut];
        }

        var canonical = CanonicalizeDomain(fallback);
        return canonical.Contains('.', StringComparison.Ordinal) && !IPAddress.TryParse(canonical, out _) ? canonical : null;
    }

    // Canonicalize raw/IDN domains (Unicode dots, fullwidth/compatibility forms, Punycode) so
    // brand lookalikes cannot hide behind display-only Unicode variants.
    private static string CanonicalizeDomain(string? raw)
    {
        var s = (raw ?? string.Empty).Trim();
        if (s.Length == 0) return string.Empty;

        s = s.Replace('\u3002', '.').Replace('\uFF0E', '.').Replace('\uFF61', '.');
        s = s.Trim().TrimEnd('.');
        if (s.Length == 0) return string.Empty;

        if (!System.Text.Ascii.IsValid(s))
        {
            try
            {
                s = new System.Globalization.IdnMapping().GetAscii(s);
            }
            catch (ArgumentException)
            {
                // Keep the dot-normalized raw value when IDN conversion rejects the label.
            }
        }

        return s.ToLowerInvariant();
    }

    // K146: High-value crypto/wallet brands where ANY non-official lookalike domain (even on .com
    // without a phishing keyword, e.g., metamask-labs.com) is high-risk phishing.
    private static readonly HashSet<string> HighValueCryptoBrands = new(StringComparer.OrdinalIgnoreCase)
    {
        "metamask", "phantom", "ledger", "trezor", "rabby", "coinbase",
        "binance", "uniswap", "trustwallet", "exodus", "kraken", "opensea",
    };

    private static LocalHeuristicMatch? CheckBrandPhishing(string domain)
    {
        if (IsProtectedInfrastructureIndicator(domain) || IsHeuristicExemptCdnHost(domain))
        {
            return null;
        }

        var labels = domain.Split('.');

        foreach (var (brand, officialRoots) in ProtectedBrands)
        {
            if (BoundaryMatchedBrands.Contains(brand))
            {
                if (!ContainsBrandToken(domain, brand))
                {
                    continue;
                }
            }
            else if (!domain.Contains(brand, StringComparison.Ordinal))
            {
                continue;
            }

            var isOfficial = officialRoots.Any(root =>
                string.Equals(domain, root, StringComparison.Ordinal) ||
                domain.EndsWith("." + root, StringComparison.Ordinal));
            if (isOfficial)
            {
                continue;
            }

            var isAmbiguous = AmbiguousWordCryptoBrands.Contains(brand);
            var hasSuspiciousTld = SuspiciousTlds.Any(tld => domain.EndsWith(tld, StringComparison.Ordinal));
            var hasKeyword = isAmbiguous
                ? HasAmbiguousBrandPhishKeyword(domain, labels, brand)
                : PhishKeywords.Any(k => ContainsPhishKeywordToken(domain, brand, k));
            var isBenignDevDocs = BenignDevDocsMarkers.Any(m => domain.Contains(m, StringComparison.Ordinal));
            var isStrictCryptoBrand = HighValueCryptoBrands.Contains(brand) &&
                                      !isAmbiguous &&
                                      !isBenignDevDocs;
            if (hasKeyword || hasSuspiciousTld || isStrictCryptoBrand)
            {
                return new LocalHeuristicMatch(
                    $"ioc:domain:{domain}",
                    "security:phishing",
                    $"Lookalike {brand} phishing domain detected by local heuristic",
                    hasKeyword && hasSuspiciousTld ? 0.88 : (hasKeyword || hasSuspiciousTld ? 0.74 : 0.70));
            }
        }

        return null;
    }

    private static bool HasAmbiguousBrandPhishKeyword(string domain, string[] labels, string brand)
    {
        // For ambiguous English/Czech words (trezor, ledger, kraken, exodus, phantom), a generic
        // subdomain like support.trezor.cz or login.general-ledger.com is legitimate. Require
        // either a phishing keyword in the SAME label as the brand (e.g. trezor-login.com)
        // or a crypto-specific phishing keyword (wallet/airdrop/seed/recover/claim/etc.) anywhere.
        foreach (var label in labels)
        {
            if (ContainsBrandToken(label, brand) &&
                PhishKeywords.Any(k => ContainsPhishKeywordToken(label, brand, k)))
            {
                return true;
            }
        }

        return CryptoSpecificPhishKeywords.Any(k => ContainsPhishKeywordToken(domain, brand, k));
    }

    private static bool ContainsBrandToken(string domain, string brand)
    {
        var index = 0;
        while ((index = domain.IndexOf(brand, index, StringComparison.Ordinal)) >= 0)
        {
            var end = index + brand.Length;
            var beforeOk = index == 0 || !char.IsAsciiLetterOrDigit(domain[index - 1]) ||
                           EndsWithPhishKeyword(domain.AsSpan(0, index));
            var afterOk = end >= domain.Length || !char.IsAsciiLetterOrDigit(domain[end]) ||
                          StartsWithPhishKeyword(domain.AsSpan(end));
            if (beforeOk && afterOk)
            {
                return true;
            }

            index = end;
        }

        return false;
    }

    private static bool EndsWithPhishKeyword(ReadOnlySpan<char> prefix)
    {
        foreach (var kw in PhishKeywords)
        {
            if (prefix.EndsWith(kw.AsSpan(), StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool StartsWithPhishKeyword(ReadOnlySpan<char> suffix)
    {
        foreach (var kw in PhishKeywords)
        {
            if (suffix.StartsWith(kw.AsSpan(), StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsPhishKeywordToken(string domain, string brand, string keyword)
    {
        var index = 0;
        while ((index = domain.IndexOf(keyword, index, StringComparison.Ordinal)) >= 0)
        {
            var end = index + keyword.Length;
            var beforeOk = index == 0 || !char.IsAsciiLetter(domain[index - 1]) ||
                           (index >= brand.Length && domain.AsSpan(index - brand.Length, brand.Length).Equals(brand.AsSpan(), StringComparison.Ordinal));
            var afterOk = end >= domain.Length || !char.IsAsciiLetter(domain[end]) ||
                          (end + brand.Length <= domain.Length && domain.AsSpan(end, brand.Length).Equals(brand.AsSpan(), StringComparison.Ordinal));
            if (beforeOk && afterOk)
            {
                return true;
            }

            index = end;
        }

        return false;
    }

    private static readonly Regex IpfsCidV1LabelRegex = new(
        @"^(?:baf[a-z2-7]{50,}|k[0-9a-z]{50,}|f01[0-9a-f]{50,})$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(500));

    private static bool IsIpfsCidV1Subdomain(string canonicalDomain)
    {
        var dot = canonicalDomain.IndexOf('.');
        if (dot <= 0 || dot >= canonicalDomain.Length - 1)
        {
            return false;
        }

        var firstLabel = canonicalDomain[..dot];
        var rest = canonicalDomain[dot..];
        var isIpfsGateway = rest.StartsWith(".ipfs.", StringComparison.Ordinal) ||
                            rest.StartsWith(".ipns.", StringComparison.Ordinal) ||
                            string.Equals(rest, ".dweb.link", StringComparison.Ordinal) ||
                            rest.EndsWith(".dweb.link", StringComparison.Ordinal);
        return isIpfsGateway && IpfsCidV1LabelRegex.IsMatch(firstLabel);
    }

    private static LocalHeuristicMatch? CheckDgaOrPunycode(string domain)
    {
        var canonical = domain;
        if (!System.Text.Ascii.IsValid(canonical))
        {
            try
            {
                canonical = new System.Globalization.IdnMapping().GetAscii(canonical).ToLowerInvariant();
            }
            catch (ArgumentException)
            {
                // Keep raw domain if IdnMapping rejects malformed Unicode.
            }
        }

        if (IsIpfsCidV1Subdomain(canonical))
        {
            return null;
        }

        var hasSuspiciousTld = SuspiciousTlds.Any(tld => canonical.EndsWith(tld, StringComparison.Ordinal));
        // K150/K151/v1.3.4: Flag Punycode (IDN homograph) domains only when they use mixed scripts
        // (e.g. Cyrillic/Greek mixed with Latin), fail Unicode decoding, or fold to a ProtectedBrand.
        // Normal single-script IDNs (e.g. xn--mnchen-3ya.de / xn--bcher-kva.example) are allowed.
        if (canonical.Contains("xn--", StringComparison.Ordinal) &&
            !IsProtectedInfrastructureIndicator(canonical) &&
            IsSuspiciousPunycodeDomain(canonical))
        {
            return new LocalHeuristicMatch(
                $"ioc:domain:{canonical}",
                "security:phishing",
                hasSuspiciousTld
                    ? "Punycode (IDN homograph) domain on high-risk TLD"
                    : "Punycode (IDN homograph) domain detected by local heuristic",
                hasSuspiciousTld ? 0.80 : 0.74);
        }

        var firstLabel = canonical.Split('.')[0];
        if (firstLabel.Length >= 16)
        {
            var entropy = ShannonEntropy(firstLabel);
            if (hasSuspiciousTld && entropy >= 3.85)
            {
                return new LocalHeuristicMatch(
                    $"ioc:domain:{canonical}",
                    "security:malware",
                    $"High-entropy DGA-like domain (entropy {entropy:F2}) on high-risk TLD",
                    0.74);
            }

            // K151: High-entropy non-hyphenated DGA label on general TLDs (.com/.org/.net/.io)
            // using a calibrated threshold (>= 4.05) + infrastructure allowlist to avoid FPs.
            if (!hasSuspiciousTld &&
                !firstLabel.Contains('-', StringComparison.Ordinal) &&
                entropy >= 4.05 &&
                !IsProtectedInfrastructureIndicator(canonical) &&
                !IsHeuristicExemptSharedHostingHost(canonical) &&
                !IsHeuristicExemptCdnHost(canonical))
            {
                return new LocalHeuristicMatch(
                    $"ioc:domain:{canonical}",
                    "security:malware",
                    $"High-entropy DGA-like domain (entropy {entropy:F2}) detected by local heuristic",
                    0.71);
            }
        }

        // R35: DNS tunneling / exfil detection. Hex-encoded labels (dnscat2/Iodine default)
        // cannot exceed 4.0 bits/char so the 4.05 DGA threshold above never fires, and URL-safe
        // base64 labels contain '-' which the DGA branch skips. Inspect every label left of the
        // TLD for long high-entropy hex or base64/base32-like tunnel chunks.
        if (!IsProtectedInfrastructureIndicator($"ioc:domain:{canonical}") &&
            !IsHeuristicExemptSharedHostingHost(canonical) &&
            !IsHeuristicExemptCdnHost(canonical))
        {
            var labels = canonical.Split('.');
            for (var index = 0; index < labels.Length - 1; index++)
            {
                var label = labels[index];
                if (label.Length < 24)
                {
                    continue;
                }

                var labelEntropy = ShannonEntropy(label);
                var hexOnly = label.All(Uri.IsHexDigit);
                if ((hexOnly && labelEntropy >= 3.0) ||
                    (label.Length >= 32 && labelEntropy >= 4.0 && !IsMultiWordHyphenatedEnglishLabel(label)))
                {
                    return new LocalHeuristicMatch(
                        $"ioc:domain:{canonical}",
                        "security:malware",
                        $"DNS tunneling/exfil subdomain pattern (label length {label.Length}, entropy {labelEntropy:F2})",
                        0.86);
                }
            }
        }

        return null;
    }

    private static bool IsMultiWordHyphenatedEnglishLabel(string label)
    {
        if (!label.Contains('-', StringComparison.Ordinal))
        {
            return false;
        }

        var parts = label.Split('-');
        if (parts.Length < 3)
        {
            return false;
        }

        var englishWordParts = 0;
        foreach (var part in parts)
        {
            if (part.Length == 0 || part.Length >= 16)
            {
                return false;
            }

            var letters = 0;
            var digits = 0;
            var hasVowel = false;
            foreach (var ch in part)
            {
                if (ch is >= 'a' and <= 'z')
                {
                    letters++;
                    if (ch is 'a' or 'e' or 'i' or 'o' or 'u' or 'y')
                    {
                        hasVowel = true;
                    }
                }
                else if (ch is >= '0' and <= '9')
                {
                    digits++;
                }
                else
                {
                    return false;
                }
            }

            if (digits >= 4 || (digits > 0 && part.Length > 6))
            {
                return false;
            }

            if (digits == 0)
            {
                if (part.Length >= 4 && !hasVowel)
                {
                    return false;
                }

                englishWordParts++;
            }
        }

        return englishWordParts * 4 >= parts.Length * 3;
    }

    private static LocalHeuristicMatch? CheckSuspiciousTempOutbound(string rawIndicator, string processPath)
    {
        // R36: Canonicalize the image path before classifying Temp/Downloads so separator
        // aliases ("/" vs "\"), "."/".." segments, trailing dots/spaces, extended-length
        // prefixes, NTFS streams and directory reparse points cannot hide a staging path.
        var normPath = NormalizeStagingPath(processPath);
        var lastSeparator = normPath.LastIndexOf('\\');
        var fileName = lastSeparator >= 0 ? normPath[(lastSeparator + 1)..] : normPath;
        var inTemp = TempPathMarkers.Any(m => normPath.Contains(m, StringComparison.Ordinal));
        if (!inTemp)
        {
            return null;
        }

        // R36/Wave3A: Never exempt unanchored folder names (like microsoft.visualstudio.setup.service)
        // or bare filenames. Only genuine Linux read-only FUSE AppImage mounts verified via
        // /proc/self/mountinfo are exempt by path; signed vendor setup binaries pass via Authenticode.
        if (IsVerifiedLinuxAppImageMount(processPath))
        {
            return null;
        }

        if (HasTrustedAuthenticodeSignature(processPath))
        {
            return null;
        }

        var candidate = rawIndicator.StartsWith("ioc:ip:", StringComparison.OrdinalIgnoreCase)
            ? rawIndicator["ioc:ip:".Length..]
            : rawIndicator;

        // Only flag IPv4 (including unmapped IPv4-mapped IPv6 ::ffff:a.b.c.d) raw-IP connections
        // from Temp/Downloads; modern installers/CDNs routinely use native IPv6.
        if (IPAddress.TryParse(candidate, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                !IPAddress.IsLoopback(ip) &&
                !IsPrivateIp(ip) &&
                !IsKnownLegitimateServiceIp(ip) &&
                !IsBroadCloudIaasRange(ip))
            {
                return new LocalHeuristicMatch(
                    $"ioc:ip:{ip}",
                    "security:malware",
                    $"Executable in temporary/downloads folder contacted external raw IP {ip}",
                    0.70);
            }
        }

        return null;
    }

    /// <summary>
    /// Verifies that <paramref name="rawPath"/> resides under a Linux <c>/tmp/.mount_*</c>
    /// mount point that <c>/proc/self/mountinfo</c> confirms is a read-only (<c>ro</c>) FUSE
    /// AppImage mount. Fails closed on non-Linux hosts (unless a test reader is supplied) and
    /// for writable or non-FUSE directories under <c>/tmp/.mount_*</c>.
    /// </summary>
    public static bool IsVerifiedLinuxAppImageMount(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return false;
        }

        var normalized = rawPath.Trim().Trim('"', '\'').Replace('\\', '/');
        if (!normalized.StartsWith("/tmp/.mount_", StringComparison.Ordinal))
        {
            return false;
        }

        // Reject path traversal out of the mount point.
        if (normalized.Contains("/../", StringComparison.Ordinal) ||
            normalized.EndsWith("/..", StringComparison.Ordinal))
        {
            return false;
        }

        var afterPrefix = normalized["/tmp/.mount_".Length..];
        var nextSlash = afterPrefix.IndexOf('/');
        var mountSegment = nextSlash >= 0 ? afterPrefix[..nextSlash] : afterPrefix;
        if (string.IsNullOrWhiteSpace(mountSegment) ||
            mountSegment.IndexOfAny([' ', '\t', '\r', '\n', '\0']) >= 0)
        {
            return false;
        }

        var mountDir = "/tmp/.mount_" + mountSegment;
        string? mountInfoContent;
        try
        {
            if (MountInfoReaderForTests is not null)
            {
                mountInfoContent = MountInfoReaderForTests();
            }
            else if (OperatingSystem.IsLinux() && File.Exists("/proc/self/mountinfo"))
            {
                mountInfoContent = File.ReadAllText("/proc/self/mountinfo");
            }
            else
            {
                return false;
            }
        }
        catch
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(mountInfoContent))
        {
            return false;
        }

        foreach (var rawLine in mountInfoContent.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            var tokens = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 9)
            {
                continue;
            }

            var mountPoint = tokens[4].Replace(@"\040", " ", StringComparison.Ordinal);
            if (!string.Equals(mountPoint, mountDir, StringComparison.Ordinal))
            {
                continue;
            }

            var mountOptions = tokens[5].Split(',', StringSplitOptions.RemoveEmptyEntries);
            var isReadOnly = false;
            foreach (var opt in mountOptions)
            {
                if (string.Equals(opt, "ro", StringComparison.Ordinal))
                {
                    isReadOnly = true;
                    break;
                }
            }

            if (!isReadOnly)
            {
                continue;
            }

            var sepIdx = Array.IndexOf(tokens, "-", 6);
            if (sepIdx < 6 || sepIdx + 1 >= tokens.Length)
            {
                continue;
            }

            var fsType = tokens[sepIdx + 1];
            if (string.Equals(fsType, "fuse", StringComparison.OrdinalIgnoreCase) ||
                fsType.StartsWith("fuse.", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// R36: Canonical lowercase staging-path form: strips extended-length prefixes, converts
    /// separators to '\', resolves reparse points on existing directory ancestors, collapses
    /// '.'/'..' segments, trims Win32 trailing dots/spaces and strips NTFS stream suffixes.
    /// </summary>
    private static string NormalizeStagingPath(string? processPath)
    {
        var raw = (processPath ?? string.Empty).Trim().Trim('"', '\'');
        if (raw.Length == 0)
        {
            return string.Empty;
        }

        if (raw.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            raw = @"\\" + raw[8..];
        }
        else if (raw.StartsWith(@"\\?\", StringComparison.Ordinal) || raw.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            raw = raw[4..];
        }

        raw = raw.Replace('/', '\\');
        if (Path.IsPathFullyQualified(raw))
        {
            try
            {
                raw = ResolveDirectoryLinks(Path.GetFullPath(raw));
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
            }
        }

        var isUnc = raw.StartsWith(@"\\", StringComparison.Ordinal);
        var rooted = !isUnc && raw.StartsWith('\\');
        var body = isUnc ? raw[2..] : (rooted ? raw[1..] : raw);
        var driveEnd = !isUnc && !rooted && body.Length >= 2 && char.IsAsciiLetter(body[0]) && body[1] == ':' ? 1 : 0;
        var parts = body.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var stack = new List<string>(parts.Length);
        for (var index = 0; index < parts.Length; index++)
        {
            var part = parts[index];
            if (!(driveEnd == 1 && index == 0))
            {
                if (part == ".")
                {
                    continue;
                }

                if (part == "..")
                {
                    if (stack.Count > driveEnd)
                    {
                        stack.RemoveAt(stack.Count - 1);
                    }

                    continue;
                }

                part = part.TrimEnd('.', ' ');
                var colon = part.IndexOf(':', StringComparison.Ordinal);
                if (colon >= 0)
                {
                    part = part[..colon];
                }
            }

            if (part.Length > 0)
            {
                stack.Add(part);
            }
        }

        var joined = string.Join('\\', stack);
        return (isUnc ? @"\\" + joined : rooted ? "\\" + joined : joined).ToLowerInvariant();
    }

    private static string ResolveDirectoryLinks(string fullPath)
    {
        try
        {
            var root = Path.GetPathRoot(fullPath);
            if (string.IsNullOrEmpty(root))
            {
                return fullPath;
            }

            var relative = fullPath[root.Length..];
            var parts = relative.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
            var current = root;
            foreach (var part in parts)
            {
                var next = Path.Combine(current, part);
                if (Directory.Exists(next))
                {
                    var info = new DirectoryInfo(next);
                    if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        var target = info.ResolveLinkTarget(returnFinalTarget: true);
                        if (target is not null)
                        {
                            current = target.FullName;
                            continue;
                        }
                    }
                }

                current = next;
            }

            return current;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return fullPath;
        }
    }

    private static readonly string[] ProtectedDomains =
    [
        "opendkg.org", "tracabot.com", "github.com", "githubusercontent.com", "ghcr.io",
        "microsoft.com", "microsoft365.com", "microsoftonline.com", "microsoftonline.us", "partner.microsoftonline.cn", "windowsupdate.com", "windows.com", "msftncsi.com", "msedge.net",
        "live.com", "office.com", "office365.com", "visualstudio.com", "nuget.org", "azure.com",
        "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
        "ubuntu.com", "canonical.com", "debian.org", "fedoraproject.org", "archlinux.org", "kernel.org",
        "google.com", "googleapis.com", "gstatic.com", "akamaiedge.net", "akamai.net", "akadns.net", "fastly.net",
        "telegram.org", "t.me", "cloudflare.com", "stripe.com",
        "mozilla.org", "mozilla.com", "firefox.com", "brave.com", "vivaldi.com",
        "discord.com", "discord.gg", "discordapp.com", "discordapp.net",
        "steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com", "steamserver.net", "steamgames.com", "valvesoftware.com",
        "epicgames.com", "unrealengine.com", "battle.net", "blizzard.com", "activision.com", "riotgames.com", "leagueoflegends.com", "playvalorant.com",
        "ea.com", "origin.com", "ubisoft.com", "ubi.com", "gog.com", "xbox.com", "xboxlive.com", "playstation.com", "playstation.net", "nintendo.net",
        "twitch.tv", "ttvnw.net", "roblox.com", "minecraft.net", "mojang.com", "rockstargames.com", "easy.ac", "battleye.com", "faceit.com",
        "viber.com", "whatsapp.net", "whatsapp.com", "zoom.us",
        "npmjs.org", "pypi.org", "crates.io", "rust-lang.org", "golang.org", "python.org", "nodejs.org", "brew.sh",
        "docker.com", "docker.io", "jetbrains.com", "proton.me", "protonvpn.com", "mullvad.net", "tailscale.com",
        "fastlylb.net", "edgekey.net",
        "openai.com", "anthropic.com", "claude.ai",
        "vercel.com", "netlify.com", "googlevideo.com", "ytimg.com",
        "fbcdn.net", "twimg.com", "gitlab.com", "bitbucket.org", "sentry.io", "datadoghq.com",
        "huggingface.co", "hf.co", "cursor.com", "cursor.sh", "windsurf.com", "deepseek.com",
        "x.ai", "mistral.ai", "groq.com", "openrouter.ai", "neon.tech",
        "gitkraken.com", "phantomjs.org", "ledger-cli.org", "exodusmovement.com",
        "phantom.com", "metamask.com", "openseauserdata.com", "uniswapfoundation.org",
        "coinbase.cloud", "binance.vision", "ledgerwallet.com", "kraken.io",
        // SME, Corporate & Regulated Enterprise productivity / identity / accounting / collaboration
        "slack.com", "slack-edge.com", "sharepoint.com", "onedrive.com", "1drv.com", "skype.com",
        "webex.com", "ringcentral.com", "atlassian.net", "atlassian.com", "jira.com", "trello.com",
        "notion.so", "notion.site", "linear.app", "figma.com", "canva.com", "miro.com",
        "adobe.com", "adobelogin.com", "dropbox.com", "box.com", "docusign.com", "docusign.net",
        "hubspot.com", "salesforce.com", "force.com", "zendesk.com", "intercom.io", "intercom.com",
        "intuit.com", "quickbooks.com", "xero.com", "sap.com", "oracle.com", "workday.com", "servicenow.com",
        "okta.com", "oktacdn.com", "auth0.com", "duo.com", "duosecurity.com",
        "1password.com", "bitwarden.com", "bitwarden.net", "dashlane.com",
        // Corporate & SME VPN / Zero-Trust / MDM / RMM / EDR / SIEM coexistence
        "nordlayer.com", "nordvpn.com", "zscaler.net", "zscaler.com", "zscalertwo.net", "zscalerthree.net",
        "cisco.com", "paloaltonetworks.com", "fortinet.com", "wireguard.com", "openvpn.net", "zerotier.com",
        "cloudflareclient.com", "warp.plus",
        "ninjaone.com", "ninjarmm.com", "datto.com", "connectwise.com", "jamfcloud.com", "jamf.com", "kandji.io",
        "crowdstrike.com", "sentinelone.net", "bitdefender.com", "eset.com", "malwarebytes.com",
        "splunk.com", "splunkcloud.com", "elastic.co", "ibm.com", "citrix.com", "teamviewer.com", "anydesk.com",
        // Everyday consumer & developer ecosystem
        "signal.org", "spotify.com", "scdn.co", "netflix.com", "youtube.com", "youtu.be",
        "wikipedia.org", "stackoverflow.com", "stackexchange.com", "reddit.com", "linkedin.com", "zoom.com",
        "npmjs.com", "maven.org", "gradle.org", "packagist.org", "rubygems.org",
        "terraform.io", "hashicorp.com", "pulumi.com", "postman.com", "mongodb.com", "mongodb.net", "redis.io", "supabase.com",
        // AV / threat-intel / cloud / gaming / dev DNS lookup roots (avoid DGA/tunnel FPs on hash labels)
        "e5.sk", "sophosxl.net", "kaspersky-labs.com", "nimbus.bitdefender.net", "spamhaus.org", "cymru.com",
        "svc.cluster.local", "plex.direct", "ts.net", "mwbsys.com",
        "cfx.re", "eac-cdn.com", "rgpub.io",
        // F7/F9: First-party developer, gaming, browser, and Apple CDN roots
        "vivaldi.net", "github.dev", "githubassets.com", "pythonhosted.org",
        "vscode-cdn.net", "vsassets.io", "steamusercontent.com", "discordcdn.com",
        "jtvnw.net", "rbxcdn.com", "riotcdn.net", "aaplimg.com", "icloud-content.com",
    ];

    /// <summary>
    /// Shared-hosting/CDN wildcard roots where arbitrary subdomains are user-registrable.
    /// Subdomains under these roots are NEVER trusted/protected infrastructure (an attacker can
    /// register malicious.workers.dev, evil.vercel.app, evil.s3.amazonaws.com, ...): only
    /// benign-looking deployment names are exempted from DGA / DNS-tunnel heuristics so an
    /// attacker cannot hide random exfil labels under them, while community flags, Bloom matches
    /// and auto-pruning still apply.
    /// </summary>
    private static readonly HashSet<string> SharedHostingDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "workers.dev", "pages.dev", "vercel.app", "netlify.app", "r2.dev",
        "azurewebsites.net", "fly.dev", "supabase.co", "railway.app", "render.com",
        "amazonaws.com", "cloudfront.net", "blob.core.windows.net", "a.run.app",
        "r2.cloudflarestorage.com", "digitaloceanspaces.com", "backblazeb2.com",
        "storage.googleapis.com", "azureedge.net", "googleusercontent.com",
        "on.aws", "github.io", "gitlab.io", "firebaseapp.com", "web.app",
        "ngrok-free.app", "herokuapp.com",
    };

    /// <summary>
    /// First-party / edge CDN roots exempted ONLY from DGA/DNS-tunnel heuristics (NEVER from
    /// Bloom or Community flags) so hashed asset/edge subdomains do not false-positive.
    /// </summary>
    private static readonly HashSet<string> HeuristicExemptCdnDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "azureedge.net",
        "edgesuite.net", "edgecastcdn.net", "llnwd.net", "lldns.net", "hwcdn.net",
        "stackpathdns.com", "kxcdn.com", "b-cdn.net", "bunnycdn.com",
        "jsdelivr.net", "unpkg.com", "shopifycdn.com", "cdninstagram.com", "fbsbx.com",
        "pinimg.com", "wp.com", "gravatar.com", "squarespace-cdn.com", "wixstatic.com",
        "akamaized.net", "akamaihd.net", "a2z.com", "ssl-images-amazon.com", "media-amazon.com",
        "ggpht.com", "gvt1.com", "gvt2.com", "nflxvideo.net", "nflxso.net",
        "ttlivecdn.com", "tiktokcdn.com",
        "cloudflarestream.com", "vercel-storage.com", "azurefd.net",
        "trafficmanager.net", "akamaitechnologies.com", "ui.nabu.casa",
    };

    // Exact first-party/vendor-owned hosts on shared-hosting roots that are safe to treat as
    // protected infrastructure. Arbitrary sibling subdomains remain untrusted.
    private static readonly HashSet<string> ProtectedSharedHostingHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "opendkg.github.io", "app.vercel.app", "render.com", "www.render.com", "pages.dev",
    };

    public static bool IsFirstPartyOpenDkgDomain(string? rawIndicator)
    {
        if (string.IsNullOrWhiteSpace(rawIndicator))
        {
            return false;
        }

        var s = rawIndicator.Trim().ToLowerInvariant();
        if (s.StartsWith("ioc:domain:", StringComparison.Ordinal))
        {
            s = s["ioc:domain:".Length..];
        }

        var host = ExtractDomain(s);
        return LockTier.Contracts.Privacy.PrivacyShieldPolicy.IsFirstPartyOpenDkgDomain(
            string.IsNullOrWhiteSpace(host) ? s : host);
    }

    private static readonly string[] ProtectedIpv6Prefixes =
    [
        "::1", "fe80:", "fc", "fd", "::ffff:127.", "::ffff:10.", "::ffff:192.168.",
        // Cloudflare
        "2606:4700:", "2803:f800:", "2400:cb00:", "2405:b500:", "2405:8100:", "2a06:98c0:", "2c0f:f248:",
        // Google
        "2001:4860:", "2a00:1450:", "2607:f8b0:", "2404:6800:", "2800:3f0:", "2c0f:fb50:",
        // Telegram
        "2001:b28:", "2001:67c:4e8:", "2a0a:f280:",
        // Akamai / Fastly / CloudFront / Microsoft 365
        "2a02:26f0:", "2600:140", "2600:141", "2a04:4e40:", "2a04:4e42:", "2600:9000:",
        "2603:10", "2620:1ec:", "2a01:111:", "2001:4c28:",
        // Quad9 / AdGuard / NextDNS
        "2620:fe::", "2a10:50c0::", "2a07:a8c0:", "2a07:a8c1:",
    ];

    public static bool IsProtectedInfrastructureIndicator(string? rawIndicator)
    {
        var s = (rawIndicator ?? string.Empty).Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(s)) return false;

        var candidate = s.StartsWith("ioc:ip:", StringComparison.Ordinal)
            ? s["ioc:ip:".Length..].Split('/')[0].Trim('[', ']')
            : s;

        if (IPAddress.TryParse(candidate, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            return IPAddress.IsLoopback(ip) || IsPrivateIp(ip) || IsKnownLegitimateServiceIp(ip);
        }

        var host = ExtractDomain(s);
        if (!string.IsNullOrWhiteSpace(host))
        {
            if (ProtectedSharedHostingHosts.Contains(host))
            {
                return true;
            }

            // Multi-tenant shared-hosting roots (e.g. storage.googleapis.com under googleapis.com)
            // must NEVER bypass Bloom/Community checks even if a broader parent root is protected.
            foreach (var sharedRoot in SharedHostingDomains)
            {
                if (string.Equals(host, sharedRoot, StringComparison.Ordinal) ||
                    host.EndsWith("." + sharedRoot, StringComparison.Ordinal))
                {
                    return false;
                }
            }

            foreach (var dom in ProtectedDomains)
            {
                if (string.Equals(host, dom, StringComparison.Ordinal) ||
                    host.EndsWith("." + dom, StringComparison.Ordinal))
                {
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// True only for benign-looking shared-hosting deployments (e.g. hyphenated preview names),
    /// used to avoid DGA/DNS-tunnel false positives. This is NOT a trust decision: it must never
    /// be used to suppress community flags, Bloom matches, or blocking.
    /// </summary>
    private static bool IsHeuristicExemptSharedHostingHost(string host)
    {
        foreach (var root in SharedHostingDomains)
        {
            if (string.Equals(host, root, StringComparison.Ordinal) ||
                host.EndsWith("." + root, StringComparison.Ordinal))
            {
                return IsBenignSharedHostingSubdomain(host, root);
            }
        }

        return false;
    }

    private static bool IsBenignSharedHostingSubdomain(string host, string root)
    {
        if (string.Equals(host, root, StringComparison.Ordinal))
        {
            return true;
        }

        var subdomain = host[..^(root.Length + 1)];
        if (subdomain.Length == 0 || subdomain.Contains("xn--", StringComparison.Ordinal))
        {
            return false;
        }

        // Descriptive deployment names (e.g. "my-site-<id>.pages.dev") stay zero-FP; random
        // high-entropy labels without a descriptive hyphen are treated as exfil/DGA candidates.
        var labels = subdomain.Split('.');
        for (var i = 0; i < labels.Length; i++)
        {
            var label = labels[i];
            if (label.Length == 0 || label.Length > 63)
            {
                return false;
            }

            // F9: Cloudflare R2 endpoints use a single 32-hex account ID directly under r2.cloudflarestorage.com.
            if (i == labels.Length - 1 &&
                string.Equals(root, "r2.cloudflarestorage.com", StringComparison.OrdinalIgnoreCase) &&
                label.Length == 32 &&
                label.All(Uri.IsHexDigit))
            {
                continue;
            }

            if (label.Contains('-', StringComparison.Ordinal))
            {
                continue;
            }

            if (label.Length >= 24)
            {
                var entropy = ShannonEntropy(label);
                var looksRandom = (label.All(Uri.IsHexDigit) && entropy >= 3.0) ||
                                  (label.Length >= 32 && entropy >= 4.0);
                if (looksRandom)
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static bool IsHeuristicExemptCdnHost(string host)
    {
        foreach (var root in HeuristicExemptCdnDomains)
        {
            if (string.Equals(host, root, StringComparison.Ordinal) ||
                host.EndsWith("." + root, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsKnownLegitimateServiceIp(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        var b = ip.GetAddressBytes();
        if (b.Length == 16)
        {
            var ipStr = ip.ToString().ToLowerInvariant();
            foreach (var pfx in ProtectedIpv6Prefixes)
            {
                if (ipStr == pfx || ipStr.StartsWith(pfx, StringComparison.Ordinal)) return true;
            }
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal;
        }

        if (b.Length != 4) return false;
        // Telegram Messenger DCs (AS62041 / AS59930)
        if (b[0] == 149 && b[1] == 154 && b[2] >= 160 && b[2] <= 175) return true;
        if (b[0] == 91 && b[1] == 108 && ((b[2] >= 4 && b[2] <= 23) || (b[2] >= 56 && b[2] <= 59))) return true;
        if (b[0] == 91 && b[1] == 105 && (b[2] == 192 || b[2] == 193)) return true;
        if (b[0] == 185 && b[1] == 76 && b[2] == 151) return true;
        if (b[0] == 95 && b[1] == 161 && b[2] >= 64 && b[2] <= 79) return true;
        // Cloudflare & public DNS (Cloudflare 1.1.1.1-3 / 1.0.0.1-3, Quad9, AdGuard, NextDNS)
        if (b[0] == 1 && ((b[1] == 1 && b[2] == 1 && b[3] >= 1 && b[3] <= 3) || (b[1] == 0 && b[2] == 0 && b[3] >= 1 && b[3] <= 3))) return true;
        if (b[0] == 9 && b[1] == 9 && b[2] == 9) return true;
        if (b[0] == 149 && b[1] == 112 && b[2] == 112) return true; // Quad9 secondary
        if (b[0] == 94 && b[1] == 140 && (b[2] == 14 || b[2] == 15)) return true; // AdGuard DNS
        if (b[0] == 45 && b[1] == 90 && (b[2] == 28 || b[2] == 30)) return true; // NextDNS
        if (b[0] == 104 && b[1] >= 16 && b[1] <= 31) return true;
        if (b[0] == 172 && b[1] >= 64 && b[1] <= 71) return true;
        if (b[0] == 162 && (b[1] == 158 || b[1] == 159)) return true;
        if (b[0] == 198 && b[1] == 41 && b[2] >= 128) return true;
        if (b[0] == 108 && b[1] == 162 && b[2] >= 192) return true;
        if (b[0] == 131 && b[1] == 0 && b[2] >= 72 && b[2] <= 75) return true;
        if (b[0] == 141 && b[1] == 101 && b[2] >= 64 && b[2] <= 127) return true;
        if (b[0] == 173 && b[1] == 245 && b[2] >= 48 && b[2] <= 63) return true;
        if (b[0] == 188 && b[1] == 114 && b[2] >= 96 && b[2] <= 111) return true;
        if (b[0] == 190 && b[1] == 93 && b[2] >= 240) return true;
        if (b[0] == 197 && b[1] == 234 && b[2] >= 240 && b[2] <= 243) return true;
        if (b[0] == 103 && ((b[1] == 21 && b[2] >= 244 && b[2] <= 247) || (b[1] == 22 && b[2] >= 200 && b[2] <= 203) || (b[1] == 31 && b[2] >= 4 && b[2] <= 7))) return true;
        // Apple Inc. (17.0.0.0/8)
        if (b[0] == 17) return true;
        // Microsoft / M365 / Teams / Windows Update core ranges (excluding broad rentable 20.0.0.0/8)
        if (b[0] == 13 && ((b[1] >= 64 && b[1] <= 95) || b[1] == 107)) return true;
        if (b[0] == 40 && b[1] >= 64 && b[1] <= 127) return true;
        if (b[0] == 52 && ((b[1] >= 96 && b[1] <= 115) || (b[1] >= 120 && b[1] <= 123))) return true;
        if (b[0] == 131 && b[1] == 107) return true;
        if (b[0] == 150 && b[1] == 171) return true;
        if (b[0] == 204 && b[1] == 79 && b[2] == 197) return true;
        // Akamai CDN (Microsoft / Apple / Linux mirrors) — tightened 23/8 to exclude non-Akamai 23.16-31 and 23.80-95
        if (b[0] == 2 && b[1] >= 16 && b[1] <= 23) return true;
        if (b[0] == 23 && (b[1] <= 15 || (b[1] >= 32 && b[1] <= 79) || (b[1] >= 192 && b[1] <= 223))) return true;
        if (b[0] == 92 && (b[1] == 122 || b[1] == 123)) return true;
        if (b[0] == 96 && (b[1] == 6 || b[1] == 7 || b[1] == 16 || b[1] == 17)) return true;
        if (b[0] == 104 && b[1] >= 64 && b[1] <= 127) return true;
        if (b[0] == 184 && ((b[1] >= 24 && b[1] <= 31) || b[1] == 50 || b[1] == 51 || (b[1] >= 84 && b[1] <= 87))) return true;
        // Fastly CDN (GitHub / PyPI / npm / RubyGems)
        if (b[0] == 151 && b[1] == 101) return true;
        if (b[0] == 199 && b[1] == 232) return true;
        if (b[0] == 146 && b[1] == 75) return true;
        if (b[0] == 167 && b[1] == 82) return true;
        // Google DNS & core services
        if (b[0] == 8 && b[1] == 8 && (b[2] == 8 || b[2] == 4)) return true;
        if (b[0] == 74 && b[1] == 125) return true;
        if (b[0] == 142 && (b[1] == 250 || b[1] == 251)) return true;
        if (b[0] == 172 && (b[1] == 217 || b[1] == 253)) return true;
        if (b[0] == 209 && b[1] == 85 && b[2] >= 128) return true;
        if (b[0] == 216 && b[1] == 58 && b[2] >= 192 && b[2] <= 223) return true;
        if (b[0] == 216 && b[1] == 239 && b[2] >= 32 && b[2] <= 63) return true;
        // GitHub
        if (b[0] == 140 && b[1] == 82 && b[2] >= 112 && b[2] <= 127) return true;
        if (b[0] == 185 && b[1] == 199 && b[2] >= 108 && b[2] <= 111) return true;
        // AWS CloudFront / S3 narrow CDN ranges (excluding broad rentable 3/8, 18/8, 54/8)
        if (b[0] == 13 && b[1] >= 224 && b[1] <= 239) return true;
        if (b[0] == 13 && (b[1] == 32 || b[1] == 33 || b[1] == 35)) return true;
        if (b[0] == 18 && ((b[1] >= 64 && b[1] <= 67) || b[1] == 154 || b[1] == 155 || b[1] == 160 || b[1] == 161 || b[1] == 164 || b[1] == 165 || b[1] == 172 || b[1] == 173)) return true;
        if (b[0] == 52 && (b[1] == 84 || b[1] == 85 || b[1] == 216 || b[1] == 217)) return true;
        if (b[0] == 54 && (b[1] == 182 || b[1] == 192 || b[1] == 230 || (b[1] == 239 && b[2] >= 128 && b[2] <= 191))) return true;
        if (b[0] == 65 && (b[1] == 8 || b[1] == 9)) return true;
        if (b[0] == 99 && (b[1] == 84 || b[1] == 86)) return true;
        if (b[0] == 108 && (b[1] == 138 || b[1] == 139 || (b[1] >= 156 && b[1] <= 159))) return true;
        if (b[0] == 143 && b[1] == 204) return true;
        if (b[0] == 205 && b[1] == 251 && b[2] >= 192) return true;
        // Valve / Steam
        if (b[0] == 155 && b[1] == 133 && b[2] >= 224) return true;
        if (b[0] == 162 && b[1] == 254 && b[2] >= 192 && b[2] <= 199) return true;
        if (b[0] == 205 && b[1] == 196 && b[2] == 6) return true;
        if (b[0] == 208 && b[1] == 64 && b[2] >= 200 && b[2] <= 203) return true;
        if (b[0] == 208 && b[1] == 78 && b[2] >= 164 && b[2] <= 167) return true;
        // Discord Voice
        if (b[0] == 66 && b[1] == 22 && b[2] >= 192) return true;
        // GCP narrow range (excluding broad rentable 34/8)
        if (b[0] == 35 && b[1] >= 184 && b[1] <= 191) return true;
        return false;
    }

    /// <summary>
    /// Broad rentable Cloud IaaS /8 ranges (AWS 3/8, 18/8, 54/8; Azure 20/8; GCP 34/8).
    /// Exempted ONLY from the generic Temp/Downloads raw-IP heuristic — NEVER from
    /// <see cref="IsProtectedInfrastructureIndicator"/> so signed Bloom/IOC checks still catch
    /// attacker-rented cloud C2 hosts.
    /// </summary>
    private static bool IsBroadCloudIaasRange(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return b.Length == 4 && (b[0] == 3 || b[0] == 18 || b[0] == 20 || b[0] == 34 || b[0] == 54);
    }

    private static bool IsSuspiciousPunycodeDomain(string canonicalAsciiDomain)
    {
        string decoded;
        try
        {
            decoded = new System.Globalization.IdnMapping().GetUnicode(canonicalAsciiDomain).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            // Malformed Punycode label -> treat as suspicious.
            return true;
        }

        var hasNonLatin = false;
        foreach (var label in decoded.Split('.'))
        {
            if (HasMixedScriptHomograph(label))
            {
                return true;
            }

            if (!hasNonLatin && ContainsNonLatinLetter(label))
            {
                hasNonLatin = true;
            }
        }

        // F8: Delegate folded-ASCII brand check to CheckBrandPhishing(folded) so pure-Latin IDNs
        // (e.g. crabby-café.fr, trezor-klíče.cz) obey boundary and ambiguous-word rules, while
        // non-Latin homographs (e.g. Cyrillic раypal.com / раураӏ.com) are always caught.
        var folded = FoldDomainConfusablesToAscii(decoded);
        if (CheckBrandPhishing(folded) is not null)
        {
            return true;
        }

        if (hasNonLatin)
        {
            foreach (var (brand, officialRoots) in ProtectedBrands)
            {
                var matchesBrand = BoundaryMatchedBrands.Contains(brand)
                    ? ContainsBrandToken(folded, brand)
                    : folded.Contains(brand, StringComparison.Ordinal);
                if (!matchesBrand)
                {
                    continue;
                }

                var isOfficial = officialRoots.Any(root =>
                    string.Equals(canonicalAsciiDomain, root, StringComparison.Ordinal) ||
                    canonicalAsciiDomain.EndsWith("." + root, StringComparison.Ordinal));
                if (!isOfficial)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool ContainsNonLatinLetter(string label)
    {
        foreach (var ch in label)
        {
            if (!char.IsLetter(ch))
            {
                continue;
            }

            var isLatin = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                          (ch >= '\u00C0' && ch <= '\u024F') || (ch >= '\u1E00' && ch <= '\u1EFF');
            if (!isLatin)
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasMixedScriptHomograph(string label)
    {
        var hasLatin = false;
        var hasCyrillic = false;
        var hasGreek = false;
        var hasOtherNonLatin = false;

        foreach (var ch in label)
        {
            if (!char.IsLetter(ch)) continue;
            if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                (ch >= '\u00C0' && ch <= '\u024F') || (ch >= '\u1E00' && ch <= '\u1EFF'))
            {
                hasLatin = true;
            }
            else if (ch >= '\u0400' && ch <= '\u052F')
            {
                hasCyrillic = true;
            }
            else if (ch >= '\u0370' && ch <= '\u03FF')
            {
                hasGreek = true;
            }
            else
            {
                hasOtherNonLatin = true;
            }
        }

        if (hasLatin && (hasCyrillic || hasGreek))
        {
            return true;
        }

        if (hasCyrillic && (hasGreek || hasOtherNonLatin))
        {
            return true;
        }

        if (hasGreek && hasOtherNonLatin)
        {
            return true;
        }

        return false;
    }

    private static string FoldDomainConfusablesToAscii(string unicodeDomain)
    {
        var decomposed = unicodeDomain.Normalize(System.Text.NormalizationForm.FormD);
        var sb = new System.Text.StringBuilder(decomposed.Length);
        foreach (var ch in decomposed)
        {
            if (System.Globalization.CharUnicodeInfo.GetUnicodeCategory(ch) == System.Globalization.UnicodeCategory.NonSpacingMark)
            {
                continue;
            }

            var mapped = ch switch
            {
                'а' => 'a', 'в' => 'b', 'е' => 'e', 'к' => 'k', 'м' => 'm', 'н' => 'h', 'о' => 'o',
                'р' => 'p', 'с' => 'c', 'т' => 't', 'у' => 'y', 'х' => 'x', 'і' => 'i', 'ї' => 'i',
                'ј' => 'j', 'ѕ' => 's', 'ԁ' => 'd', 'ԛ' => 'q', 'ԝ' => 'w', 'һ' => 'h', 'ӏ' => 'l',
                'α' => 'a', 'β' => 'b', 'ε' => 'e', 'η' => 'n', 'ι' => 'i', 'κ' => 'k', 'ν' => 'v',
                'ο' => 'o', 'ρ' => 'p', 'τ' => 't', 'υ' => 'u', 'χ' => 'x', 'ω' => 'w', 'ϲ' => 'c',
                'ı' => 'i',
                _ => ch,
            };
            sb.Append(mapped);
        }

        return sb.ToString().ToLowerInvariant();
    }

    public static bool HasTrustedAuthenticodeSignature(string processPath)
    {
        if (string.IsNullOrWhiteSpace(processPath))
        {
            return false;
        }

        var path = processPath.Trim().Trim('"', '\'');
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            path = path[4..];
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

        try
        {
            string cacheKey;
            var isMacBundle = false;
            var fileInfo = new FileInfo(path);
            if (fileInfo.Exists)
            {
                cacheKey = $"{path}|{fileInfo.Length}|{fileInfo.LastWriteTimeUtc.Ticks}";
            }
            else if (OperatingSystem.IsMacOS() &&
                     path.EndsWith(".app", StringComparison.OrdinalIgnoreCase) &&
                     Directory.Exists(path))
            {
                isMacBundle = true;
                var dirInfo = new DirectoryInfo(path);
                cacheKey = $"{path}|dir|{dirInfo.LastWriteTimeUtc.Ticks}";
            }
            else
            {
                return false;
            }

            if (SignatureCache.TryGetValue(cacheKey, out var cached))
            {
                return cached;
            }

            bool verified;
            var timedOut = false;
            if (OperatingSystem.IsWindows())
            {
                verified = !isMacBundle && (VerifyEmbeddedAuthenticode(path) || VerifyCatalogAuthenticode(path));
            }
            else
            {
                verified = VerifyMacOsCodeSignature(path, out timedOut);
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
            Marshal.StructureToPtr(fileInfo, pFileInfo, false);
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2, // WTD_UI_NONE
                fdwRevocationChecks = 0, // WTD_REVOKE_NONE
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
            if (fileInfo.pcwszFilePath != nint.Zero)
            {
                Marshal.FreeCoTaskMem(fileInfo.pcwszFilePath);
            }

            Marshal.FreeCoTaskMem(pFileInfo);
        }
    }

    private static bool VerifyCatalogAuthenticode(string path)
    {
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

            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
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
                    fdwRevocationChecks = 0, // WTD_REVOKE_NONE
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

    private static bool IsPrivateIp(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        var b = ip.GetAddressBytes();
        if (b.Length == 16)
        {
            // IPv6 ULA (fc00::/7)
            return (b[0] & 0xFE) == 0xFC;
        }

        if (b.Length != 4)
        {
            return false;
        }

        return b[0] == 10
            || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) // CGNAT / Tailscale 100.64.0.0/10
            || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            || (b[0] == 192 && b[1] == 168)
            || (b[0] == 169 && b[1] == 254)
            || (b[0] >= 224 && b[0] <= 239); // IPv4 multicast 224.0.0.0/4
    }

    private static double ShannonEntropy(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return 0;
        }

        var counts = new Dictionary<char, int>();
        foreach (var ch in input)
        {
            counts[ch] = counts.TryGetValue(ch, out var c) ? c + 1 : 1;
        }

        double entropy = 0;
        var len = (double)input.Length;
        foreach (var count in counts.Values)
        {
            var p = count / len;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }
}
