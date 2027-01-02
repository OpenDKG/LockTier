// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.RegularExpressions;
using LockTier.Contracts.Neural;

namespace LockTier.Presentation;

/// <summary>
/// Deterministic Privacy Redactor + behavioral feature extractor matching
/// the LockTier Neural v1 feature schema bit-for-bit so LockTier desktop/service events
/// score identically across C# and the Rust (<c>locktier-neurald</c>) runtime.
/// </summary>
public static class NeuralBehaviorFeatureExtractor
{
    public const int NumFeatures = 32;

    private static readonly TimeSpan RxTimeout = TimeSpan.FromMilliseconds(500);

    private static readonly Dictionary<string, int> SurfaceToId = new(StringComparer.OrdinalIgnoreCase)
    {
        ["process_spawn"] = 0,
        ["network_flow"] = 1,
        ["dns_query"] = 2,
        ["clipboard_event"] = 3,
        ["mcp_agent_tool"] = 4,
        ["gateway_dlp"] = 5,
    };

    private static readonly Dictionary<string, float> ParentClassValues = new(StringComparer.OrdinalIgnoreCase)
    {
        ["system"] = 0.0f,
        ["ide"] = 0.15f,
        ["browser"] = 0.30f,
        ["shell"] = 0.45f,
        ["ai_agent"] = 0.65f,
        ["web_server"] = 0.85f,
        ["unknown"] = 1.0f,
    };

    private static readonly (Regex Pattern, string Replacement)[] RedactRules =
    [
        (new Regex(@"-----BEGIN (?:[A-Z0-9 ]*?)PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,4096}?(?:-----END (?:[A-Z0-9 ]*?)PRIVATE KEY(?: BLOCK)?-----|$)", RegexOptions.Compiled, RxTimeout), "<PEM_KEY>"),
        (new Regex(@"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|hf_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})\b", RegexOptions.Compiled, RxTimeout), "<SECRET>"),
        (new Regex(@"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", RegexOptions.Compiled, RxTimeout), "<JWT>"),
        (new Regex(@"(?i)([A-Z]:\\Users\\)[^\\\s""']+", RegexOptions.Compiled, RxTimeout), "$1<USER>"),
        (new Regex(@"(/(?:Users|home)/)[^/\s""']+", RegexOptions.Compiled, RxTimeout), "$1<USER>"),
        (new Regex(@"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", RegexOptions.Compiled, RxTimeout), "<EMAIL>"),
        (new Regex(@"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", RegexOptions.Compiled, RxTimeout), "<UUID>"),
        (new Regex(@"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b", RegexOptions.Compiled, RxTimeout), "<PRIV_IP>"),
    ];

    private static readonly Regex MultiSpaceRx = new(@"\s{2,}", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex UrlRx = new(@"(?i)\b(?:https?|ftp|ssh)://[^\s""']+", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex IpLiteralRx = new(@"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex VersionPrefixRx = new(@"(?i)(?:\b(?:assembly|file|informational|product)?version\s*[=:(]\s*[""']?|\bv)$", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex NetworkContextRx = new(@"(?i)(?:://|@|\b(?:curl|wget|ssh|scp|sftp|nc|ncat|netcat|ping|telnet|ftp|http|https|tcp|udp|connect|socket|invoke-webrequest|iwr|irm|invoke-restmethod)\b)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex Base64CandidateRx = new(@"[A-Za-z0-9+/]{24,}={0,2}", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex PureHexRx = new(@"^[0-9a-fA-F]+$", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex HiddenDirectRx = new(@"(?i)(?:(?:\s|^)-[we]\s+hidden\b|(?:\s|^)-windowstyle\s+hidden\b|(?:\s|^)-ep\s+bypass\b|(?:\s|^)-executionpolicy\s+bypass\b|\bmshta(?:\.exe)?\b)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex HiddenCertutilRx = new(@"(?i)\bcertutil(?:\.exe)?\b.*[-/](?:urlcache|verifyctl|decode|exportpfx)\b", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex HiddenNopIexRx = new(@"(?i)(?:\s|^)-nop(?:rofile)?\b.*\b(?:iex|invoke-expression)\b", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex PowerShellBinaryRx = new(@"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex PowerShellCommandFlagRx = new(@"(?i)(?:\s)-(?:command|c)\b", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex PowerShellEncodedFlagRx = new(@"(?i)(?:\s|^)-(?:enc(?:odedcommand)?|ec)\b", RegexOptions.Compiled, RxTimeout);

    private static readonly Regex JsonCommandFieldRx = new(
        @"""command""\s*:\s*""([^""]*)""",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RxTimeout);
    private static readonly Regex NodeBinaryRx = new(
        @"(?<![A-Za-z0-9_.\-])(?:node|node\.exe)(?=\s|$)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RxTimeout);
    private static readonly Regex BenignLocalNodeCliRx = new(
        @"^(?:node|node\.exe)\s+(?:--[a-z0-9-]+(?:=\S+)?\s+)*(?:[A-Za-z]:)?[\\/]?(?:[A-Za-z0-9_.\-]+[\\/])*[A-Za-z0-9_.\-]+\.(?:[mc]?js|tsx?)(?:\s+[^\r\n]*)?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RxTimeout);
    private static readonly Regex ClickFixLureCueRx = new(
        @"(?i)\b(?:captcha|recaptcha|hcaptcha|turnstile|verify\s+(?:you|that\s+you)\s+are\s+human|human\s+verification|security\s+verification|are\s+you\s+a\s+robot|not\s+a\s+robot|clickfix|installfix|filefix|consentfix|press\s+(?:win(?:dows)?\+r|win\+r)|windows\+r|win\+r|run\s+dialog|paste\s+(?:this|the\s+following|the\s+command|the\s+code|the\s+script)|copy\s+and\s+paste|fake[\s_-]*(?:captcha|verification))\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RxTimeout);
    private static readonly Regex ClickFixDangerousInvocationRx = new(
        @"(?i)(?:\b(?:curl|wget|irm|iwr|invoke-webrequest|invoke-restmethod|invoke-expression|iex|downloadstring|downloadfile|webclient|start-bitstransfer|powershell|pwsh|mshta|rundll32|regsvr32|certutil|wscript|cscript|bitsadmin|schtasks|wmic|cmdkey|vssadmin|bash|sh|zsh|python\d*|perl|ruby|php|eval|exec|execsync|execfilesync|spawnsync|child_process|atob|frombase64string)\b|(?:^|\s)(?:-e|-p|-r|-c|--eval(?:=|\s|$)|--print(?:=|\s|$)|--input-type(?:=|\s|$)|--require(?:=|\s|$)|--import(?:=|\s|$)|--loader(?:=|\s|$)|--experimental-loader(?:=|\s|$))|&&|\|\||[;|`<>]|\$\()",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RxTimeout);

    private static readonly HashSet<string> BenignPowerShellTailPipes = new(StringComparer.OrdinalIgnoreCase)
    {
        "ConvertTo-Json",
        "Format-Table",
        "Out-String",
        "Out-Null",
    };

    private static bool IsZeroWidthOrBidi(int runeValue) =>
        runeValue is 0x200B or 0x200C or 0x200D or 0x200E or 0x200F
            or (>= 0x202A and <= 0x202E)
            or 0x2060
            or (>= 0x2066 and <= 0x2069)
            or 0xFEFF or 0x00AD;

    private static string SliceByRunes(string input, int maxRunes)
    {
        if (string.IsNullOrEmpty(input) || maxRunes <= 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder(Math.Min(input.Length, maxRunes * 2));
        var count = 0;
        foreach (var rune in input.EnumerateRunes())
        {
            if (count >= maxRunes)
            {
                break;
            }

            sb.Append(rune.ToString());
            count++;
        }

        return sb.ToString();
    }

    public static string RedactText(string? text, int maxLen = 384)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        // Strip invisible zero-width / BiDi / soft-hyphen evasion characters before redaction
        // using Unicode scalar values (Runes) to match Python code-point indexing bit-for-bit.
        var preSliced = SliceByRunes(text, maxLen * 2);
        var cleanSb = new StringBuilder(preSliced.Length);
        foreach (var rune in preSliced.EnumerateRunes())
        {
            if (!IsZeroWidthOrBidi(rune.Value))
            {
                cleanSb.Append(rune.ToString());
            }
        }

        var output = cleanSb.ToString();
        foreach (var (pattern, repl) in RedactRules)
        {
            try
            {
                output = pattern.Replace(output, repl);
            }
            catch (RegexMatchTimeoutException)
            {
            }
        }

        var sb = new StringBuilder(output.Length);
        foreach (var rune in output.EnumerateRunes())
        {
            if (rune.Value < 32 || rune.Value == 127)
            {
                sb.Append(' ');
            }
            else
            {
                sb.Append(rune.ToString());
            }
        }

        var collapsed = MultiSpaceRx.Replace(sb.ToString(), " ").Trim();
        return SliceByRunes(collapsed, maxLen);
    }

    /// <summary>
    /// Deterministic factual guard that recognizes a benign local Node.js CLI invocation such as
    /// <c>node marketing-cli.mjs record-publish --platform x --url https://...</c> or
    /// <c>node scripts/release.mjs publish</c>. Returns true ONLY when the text contains a single
    /// local-script <c>node</c> command with no remote download/pipe, encoded/hidden shell, inline
    /// eval, LOLBin, or fake-CAPTCHA / Win+R social-engineering lure. Never returns true for real
    /// ClickFix payloads (<c>powershell -enc</c>, <c>irm ... | iex</c>, <c>mshta</c>, <c>curl | bash</c>).
    /// </summary>
    public static bool IsBenignLocalNodeCliInvocation(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        try
        {
            var unescaped = text
                .Replace("\\\"", "\"", StringComparison.Ordinal);

            if (ClickFixLureCueRx.IsMatch(unescaped) || ClickFixDangerousInvocationRx.IsMatch(unescaped))
            {
                return false;
            }

            var command = unescaped;
            var commandField = JsonCommandFieldRx.Match(unescaped);
            if (commandField.Success)
            {
                command = commandField.Groups[1].Value;
            }

            var nodeMatch = NodeBinaryRx.Match(command);
            if (!nodeMatch.Success)
            {
                return false;
            }

            var nodeCommand = command[nodeMatch.Index..].Trim();
            if (ClickFixLureCueRx.IsMatch(nodeCommand) || ClickFixDangerousInvocationRx.IsMatch(nodeCommand))
            {
                return false;
            }

            return BenignLocalNodeCliRx.IsMatch(nodeCommand);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    public static (string CanonicalText, float[] Features, float DeltaTNorm) Extract(NormalizedBehaviorEvent ev)
    {
        ArgumentNullException.ThrowIfNull(ev);

        var redactedFull = RedactText(ev.Text, 4096);
        var redactedBody = SliceByRunes(redactedFull, 384);
        var redactedDom = RedactText(ev.Domain, 128);
        var surfClean = (ev.Surface ?? string.Empty).Trim();
        var appClean = SliceByRunes((ev.AppFamily ?? "unknown").Trim().ToLowerInvariant(), 32);
        var parentClean = SliceByRunes((ev.ParentClass ?? "unknown").Trim().ToLowerInvariant(), 24);

        var parts = new List<string>(5)
        {
            $"[SURF:{surfClean}]",
            $"[APP:{appClean}]",
            $"[PARENT:{parentClean}]",
        };
        if (redactedDom.Length > 0) parts.Add($"[DOM:{redactedDom}]");
        if (redactedBody.Length > 0) parts.Add(redactedBody);
        var canonical = string.Join(" ", parts);

        var deltaMs = double.IsFinite(ev.DeltaTMs) && ev.DeltaTMs >= 0.0 ? ev.DeltaTMs : 1000.0;
        var logDt = (float)Math.Min(1.0, Math.Log(1.0 + deltaMs) / 16.0);
        var ev10 = (float)Math.Min(1.0, Math.Log(1.0 + Math.Max(0, ev.EventsInLast10s)) / 5.0);
        var ev60 = (float)Math.Min(1.0, Math.Log(1.0 + Math.Max(0, ev.EventsInLast60s)) / 6.0);
        var burst = (float)Math.Min(1.0, ev.EventsInLast10s / Math.Max(1.0, ev.EventsInLast60s));

        var surfId = SurfaceToId.TryGetValue(surfClean, out var sid) ? sid / 5.0f : 0.0f;
        var parentVal = ParentClassValues.TryGetValue(parentClean, out var pv) ? pv : 1.0f;

        var runeCount = 0;
        var nonAsciiCount = 0;
        foreach (var rune in redactedBody.EnumerateRunes())
        {
            runeCount++;
            if (rune.Value > 127)
            {
                nonAsciiCount++;
            }
        }

        var pipes = ev.SuppressPipeChains ? 0 : CountQuoteAwarePipeChains(redactedFull);

        var textLenNorm = (float)Math.Min(1.0, Math.Log(1.0 + runeCount) / 7.0);
        var entNorm = (float)Math.Min(1.0, ShannonEntropy(redactedBody) / 6.0);
        var b64Ratio = LongestBase64Ratio(redactedBody, runeCount);
        var nonAsciiRatio = (float)Math.Min(1.0, nonAsciiCount / Math.Max(1.0, runeCount));
        var pipeChains = (float)Math.Min(1.0, pipes / 6.0);
        var urlCnt = (float)Math.Min(1.0, UrlRx.Count(redactedBody) / 4.0);
        var hasIp = HasPublicIpLiteral(redactedBody, surfClean) ? 1.0f : 0.0f;
        var hasHidden = HasHiddenFlags(redactedBody) ? 1.0f : 0.0f;
        var (dnsEnt, dnsDepth) = DnsStats(redactedDom);

        var feats = new float[NumFeatures]
        {
            surfId,
            logDt,
            ev10,
            ev60,
            burst,
            ev.IsSignedBinary ? 1.0f : 0.0f,
            ev.IsSystemDir ? 1.0f : 0.0f,
            ev.IsTempOrDownloads ? 1.0f : 0.0f,
            parentVal,
            ev.IsLolbin ? 1.0f : 0.0f,
            ev.ElevatedFlag ? 1.0f : 0.0f,
            textLenNorm,
            entNorm,
            b64Ratio,
            nonAsciiRatio,
            pipeChains,
            urlCnt,
            hasIp,
            hasHidden,
            ev.DestIsPublic ? 1.0f : 0.0f,
            ev.DestIsNewEndpoint ? 1.0f : 0.0f,
            PortBucket(ev.DestPort),
            dnsEnt,
            dnsDepth,
            ev.IsProtectedInfraDomain ? 1.0f : 0.0f,
            ev.DeterministicRuleHit ? 1.0f : 0.0f,
            (float)Math.Clamp(ev.DeterministicConfidence, 0.0, 1.0),
            ev.McpSchemaPinned ? 1.0f : 0.0f,
            ev.TouchesSensitivePath ? 1.0f : 0.0f,
            ev.PaymentIntentFlag ? 1.0f : 0.0f,
            (float)Math.Min(1.0, Math.Max(0, ev.DlpHitCount) / 5.0),
            ev.ClipboardClearedRecently ? 1.0f : (ev.UserTrustedApp ? 0.5f : 0.0f),
        };

        return (canonical, feats, logDt);
    }

    private static double ShannonEntropy(string s)
    {
        if (string.IsNullOrEmpty(s)) return 0.0;
        var freq = new Dictionary<int, int>();
        var total = 0;
        foreach (var rune in s.EnumerateRunes())
        {
            total++;
            freq[rune.Value] = freq.TryGetValue(rune.Value, out var c) ? c + 1 : 1;
        }

        if (total == 0) return 0.0;
        var n = (double)total;
        var ent = 0.0;
        foreach (var count in freq.Values)
        {
            var p = count / n;
            ent -= p * Math.Log2(p);
        }

        return ent;
    }

    private static int CountQuoteAwarePipeChains(string text)
    {
        if (string.IsNullOrEmpty(text)) return 0;

        var pipes = 0;
        var inSingle = false;
        var inDouble = false;

        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];
            if (inDouble)
            {
                if (ch == '\\' && i + 1 < text.Length)
                {
                    i++;
                }
                else if (ch == '"')
                {
                    inDouble = false;
                }
                continue;
            }

            if (inSingle)
            {
                if (ch == '\'')
                {
                    inSingle = false;
                }
                continue;
            }

            if (ch == '"')
            {
                inDouble = true;
                continue;
            }

            if (ch == '\'')
            {
                inSingle = true;
                continue;
            }

            if (ch == ';')
            {
                pipes++;
            }
            else if (ch == '&' && i + 1 < text.Length && text[i + 1] == '&')
            {
                pipes++;
                i++;
            }
            else if (ch == '|')
            {
                if (i + 1 < text.Length && text[i + 1] == '|')
                {
                    pipes++;
                    i++;
                }
                else if (!IsBenignPowerShellFormattingPipe(text, i + 1))
                {
                    pipes++;
                }
            }
        }

        return pipes;
    }

    private static bool IsBenignPowerShellFormattingPipe(string text, int startIndex)
    {
        var i = startIndex;
        while (i < text.Length && char.IsWhiteSpace(text[i]))
        {
            i++;
        }

        var tokenStart = i;
        while (i < text.Length && (char.IsLetterOrDigit(text[i]) || text[i] == '-'))
        {
            i++;
        }

        if (i <= tokenStart) return false;
        var cmdlet = text.Substring(tokenStart, i - tokenStart);
        return BenignPowerShellTailPipes.Contains(cmdlet);
    }

    private static bool HasHiddenFlags(string text)
    {
        if (string.IsNullOrEmpty(text)) return false;
        try
        {
            if (HiddenDirectRx.IsMatch(text) || HiddenCertutilRx.IsMatch(text) || HiddenNopIexRx.IsMatch(text))
            {
                return true;
            }

            foreach (Match psMatch in PowerShellBinaryRx.Matches(text))
            {
                var afterPs = text.Substring(psMatch.Index + psMatch.Length);
                var cmdMatch = PowerShellCommandFlagRx.Match(afterPs);
                var preCommand = cmdMatch.Success ? afterPs.Substring(0, cmdMatch.Index) : afterPs;
                if (PowerShellEncodedFlagRx.IsMatch(preCommand))
                {
                    return true;
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        return false;
    }

    private static bool HasPublicIpLiteral(string text, string surface)
    {
        if (string.IsNullOrEmpty(text)) return false;

        var isNetworkSurface = surface.Equals("network_flow", StringComparison.OrdinalIgnoreCase)
            || surface.Equals("dns_query", StringComparison.OrdinalIgnoreCase);

        try
        {
            var hasNetworkContext = isNetworkSurface || NetworkContextRx.IsMatch(text);
            foreach (Match m in IpLiteralRx.Matches(text))
            {
                if (!int.TryParse(m.Groups[1].Value, out var a) || a > 255
                    || !int.TryParse(m.Groups[2].Value, out var b) || b > 255
                    || !int.TryParse(m.Groups[3].Value, out var c) || c > 255
                    || !int.TryParse(m.Groups[4].Value, out var d) || d > 255)
                {
                    continue;
                }

                // Exclude 0.0.0.0/8, loopback 127.0.0.0/8, RFC1918, link-local 169.254.0.0/16,
                // Tailscale/CGNAT 100.64.0.0/10, and multicast 224.0.0.0/4.
                if (a == 0
                    || a == 127
                    || a == 10
                    || (a == 192 && b == 168)
                    || (a == 172 && b is >= 16 and <= 31)
                    || (a == 169 && b == 254)
                    || (a == 100 && b is >= 64 and <= 127)
                    || a is >= 224 and <= 239)
                {
                    continue;
                }

                // Ignore .NET / SemVer 4-octet version strings outside network contexts.
                var prefixStart = Math.Max(0, m.Index - 24);
                var prefix = text.Substring(prefixStart, m.Index - prefixStart);
                if (VersionPrefixRx.IsMatch(prefix))
                {
                    continue;
                }

                var afterIdx = m.Index + m.Length;
                var hasPortOrPath = afterIdx < text.Length && (text[afterIdx] == ':' || text[afterIdx] == '/');
                if (!hasNetworkContext && !hasPortOrPath && a <= 9)
                {
                    continue;
                }

                return true;
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        return false;
    }

    private static float LongestBase64Ratio(string s, int runeCount)
    {
        if (string.IsNullOrEmpty(s) || runeCount <= 0) return 0.0f;

        List<(int Start, int End)>? urlSpans = null;
        try
        {
            foreach (Match um in UrlRx.Matches(s))
            {
                urlSpans ??= [];
                urlSpans.Add((um.Index, um.Index + um.Length));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        var best = 0;
        try
        {
            foreach (Match m in Base64CandidateRx.Matches(s))
            {
                var token = m.Value;
                if (token.Length < 24) continue;

                var start = m.Index;
                var end = m.Index + m.Length;
                if (urlSpans is not null && OverlapsAnySpan(start, end, urlSpans))
                {
                    continue;
                }

                if (IsPureHex(token)) continue;
                if (IsLikelyPathSegment(s, start, end, token)) continue;

                var hasUpper = false;
                var hasLower = false;
                var hasDigit = false;
                var hasSymbol = false;
                var hasTrailingEquals = token.EndsWith('=');

                foreach (var ch in token)
                {
                    if (ch is >= 'A' and <= 'Z') hasUpper = true;
                    else if (ch is >= 'a' and <= 'z') hasLower = true;
                    else if (ch is >= '0' and <= '9') hasDigit = true;
                    else if (ch is '+' or '/') hasSymbol = true;
                }

                // Reject pure letters.
                if (!hasDigit && !hasSymbol && !hasTrailingEquals)
                {
                    continue;
                }

                var charClasses = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
                var classesOk = charClasses >= 3 || (hasTrailingEquals && hasUpper && hasLower && hasDigit);
                if (!classesOk)
                {
                    continue;
                }

                if (ShannonEntropy(token) < 3.8)
                {
                    continue;
                }

                if (token.Length > best)
                {
                    best = token.Length;
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        return best >= 24 ? (float)Math.Min(1.0, best / Math.Max(1.0, runeCount)) : 0.0f;
    }

    private static bool OverlapsAnySpan(int start, int end, List<(int Start, int End)> spans)
    {
        foreach (var (s, e) in spans)
        {
            if (start < e && end > s) return true;
        }

        return false;
    }

    private static bool IsPureHex(string token) =>
        !token.EndsWith('=') && PureHexRx.IsMatch(token);

    private static bool IsLikelyPathSegment(string fullText, int start, int end, string token)
    {
        if (!token.Contains('/')) return false;
        if (token.Contains('+') || token.EndsWith('=')) return false;

        // Preceded by path root/prefix or followed by a file extension (e.g. .cs, .json).
        if (start > 0 && (fullText[start - 1] == '/' || fullText[start - 1] == '\\'))
        {
            return true;
        }

        if (end + 1 < fullText.Length && fullText[end] == '.' && char.IsLetter(fullText[end + 1]))
        {
            return true;
        }

        var digitCount = 0;
        var slashCount = 0;
        foreach (var ch in token)
        {
            if (ch == '/') slashCount++;
            else if (ch is >= '0' and <= '9') digitCount++;
        }

        return slashCount >= 2 && digitCount <= 2;
    }

    private static (float Entropy, float Depth) DnsStats(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain) || !domain.Contains('.', StringComparison.Ordinal))
        {
            return (0.0f, 0.0f);
        }

        var labels = domain.Trim('.').Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (labels.Length == 0) return (0.0f, 0.0f);
        var longest = labels[0];
        for (var i = 1; i < labels.Length; i++)
        {
            if (labels[i].Length > longest.Length) longest = labels[i];
        }

        return (
            (float)Math.Min(1.0, ShannonEntropy(longest) / 5.0),
            (float)Math.Min(1.0, labels.Length / 8.0));
    }

    private static float PortBucket(int port)
    {
        if (port <= 0) return 0.0f;
        if (port is 53 or 80 or 443 or 853) return 0.2f;
        if (port is 22 or 3000 or 5000 or 5432 or 6379 or 8000 or 8080 or 8443 or 9200 or 9700) return 0.4f;
        if (port is 4444 or 1337 or 31337 or 6667 or 9001 or 9050 or 9222) return 0.9f;
        if (port < 1024) return 0.5f;
        return 0.65f;
    }
}
