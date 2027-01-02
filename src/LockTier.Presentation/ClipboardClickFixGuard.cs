// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public enum ClipboardVerdict
{
    Clean = 0,
    Warn = 1,
    Block = 2,
}

public sealed record ClipboardInspectionResult(
    ClipboardVerdict Verdict,
    string Category,
    string RuleId,
    string Summary,
    bool ShouldAutoClear,
    int RecommendedClearSeconds,
    string? DetectedAddressType = null);

/// <summary>
/// Layer 10: Cross-platform (Windows, Linux, macOS, CLI) Clipboard &amp; ClickFix Shield.
/// Detects:
/// 1. ClickFix / fake-CAPTCHA clipboard command injection (PowerShell -enc, hidden window IEX,
///    mshta, regsvr32/bitsadmin/rundll32 LOLBins, base64-to-shell pipes, whitespace-padded lures).
/// 2. Crypto-Clipper silent address swaps (EVM, BTC Bech32/Legacy, Tron, Solana) occurring within
///    a rapid window (&lt;= 5s) of copying another address on the same chain.
/// 3. Copied high-risk secrets (PEM private keys, cloud/AI API tokens) with auto-clear guidance.
/// </summary>
public static class ClipboardClickFixGuard
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(500);
    private const int MaxInspectLength = 16_384;
    private const int MaxDeepScanLength = 1_048_576; // 1 MiB streaming interior scan
    private const int DeepScanStride = 12_288;
    private const long DeepScanTimeBudgetMs = 15;
    private static readonly TimeSpan DefaultCryptoClipperWindow = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan HardBlockClipperWindow = TimeSpan.FromMilliseconds(1500);
    private static readonly object InternalUiCopyGate = new();
    private static string? _internalUiCopyText;
    private static DateTimeOffset _internalUiCopyExpiresUtc = DateTimeOffset.MinValue;

    /// <summary>
    /// Marks a clipboard payload written by LockTier's own UI (e.g. Copy rollback command) as
    /// single-use allowed for a short TTL so Layer 10 does not self-clear its own copy action.
    /// </summary>
    public static void AllowInternalUiCopyOnce(string? text, TimeSpan? ttl = null)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        var window = ttl is { TotalMilliseconds: > 0 } ? ttl.Value : TimeSpan.FromSeconds(15);
        lock (InternalUiCopyGate)
        {
            _internalUiCopyText = text;
            _internalUiCopyExpiresUtc = DateTimeOffset.UtcNow.Add(window);
        }
    }

    /// <summary>
    /// Returns true once when <paramref name="current"/> matches the unexpired payload registered
    /// via <see cref="AllowInternalUiCopyOnce"/>, consuming the single-use allow token.
    /// </summary>
    public static bool ConsumeInternalUiCopyOnce(string? current, DateTimeOffset? nowUtc = null)
    {
        if (string.IsNullOrWhiteSpace(current))
        {
            return false;
        }

        var now = nowUtc ?? DateTimeOffset.UtcNow;
        lock (InternalUiCopyGate)
        {
            if (string.IsNullOrEmpty(_internalUiCopyText))
            {
                return false;
            }

            if (now > _internalUiCopyExpiresUtc)
            {
                _internalUiCopyText = null;
                _internalUiCopyExpiresUtc = DateTimeOffset.MinValue;
                return false;
            }

            if (!string.Equals(_internalUiCopyText, current, StringComparison.Ordinal))
            {
                return false;
            }

            _internalUiCopyText = null;
            _internalUiCopyExpiresUtc = DateTimeOffset.MinValue;
            return true;
        }
    }

    private static readonly HashSet<string> ProtectedInfraDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "sh.rustup.rs",
        "astral.sh",
        "brew.sh",
        "bun.sh",
        "get.docker.com",
        "get.scoop.sh",
        "claude.ai",
        "deno.land",
        "get.pnpm.io",
        "starship.rs",
        "ohmyposh.dev",
        "ollama.com",
        "dot.net",
        "aka.ms",
        "mise.run",
        "nixos.org",
    };

    private static readonly Regex UrlExtractionRegex = new(
        @"https?://[^\s'""`<>()\[\]{}|;]+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly HashSet<string> TrustedOAuthConsentHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "claude.ai",
        "console.anthropic.com",
        "auth.openai.com",
        "chatgpt.com",
        "platform.openai.com",
        "github.com",
        "login.microsoftonline.com",
        "login.live.com",
        "accounts.google.com",
        "oauth2.googleapis.com",
    };

    private static readonly Regex FingerPipeExecRegex = new(
        @"\bfinger(?:\.exe)?\b[^\r\n|>]*@[^\s|>]+(?:\s*\|\s*[""']?(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?|sh|bash|mshta(?:\.exe)?)[""']?\b|\s*>{1,2}\s*[""']?[^\r\n""']*\.(?:bat|cmd|ps1|vbs|hta)\b)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex FileFixBrowserCacheSmugglingRegex = new(
        @"(?:Cache_Data|INetCache|Code Cache)[\\/][^\r\n]*(?:mshta|powershell|pwsh|cmd(?:\.exe)?|\.hta\b)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex FileFixWhitespacePaddingLureRegex = new(
        @"(?:^|[^\s])[ \t]{20,}(?:[^\r\n]*\.(?:hta|lnk|vbs)\b|(?:mshta|powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?|\\\\[a-z0-9._-]+\\|https?://)[^\r\n]*\.(?:hta|lnk|vbs|bat|cmd|ps1)\b|(?:mshta|powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?)\s+[^\r\n]{4,})",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex CodeOrStackTraceLineRegex = new(
        @"(?:^\s*at\s+[\w.$<>]+\s*\(|^\s*(?:import|export|const|let|var|function|class|interface|return)\s+|^\s*type\s+[A-Za-z_$][\w$]*(?:<[^>\r\n]+>)?\s*=|^\s*[-drwx]{10}\s+\d+\s+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex OAuthTokenParamRegex = new(
        @"(?:^|[?&#])(?:code|access_token|id_token)=([^&#\s]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex OAuthStateParamRegex = new(
        @"(?:^|[?&#])(?:state|session_state)=",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex OAuthClientIdParamRegex = new(
        @"(?:^|[?&#])client_id=",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static ClipboardInspectionResult? TryDetectFileFix20OrCrashFix(string trimmed)
    {
        var normalized = NormalizeShellInspectionText(trimmed);
        if (SafeIsMatch(FingerPipeExecRegex, trimmed) || SafeIsMatch(FingerPipeExecRegex, normalized))
        {
            return new ClipboardInspectionResult(
                ClipboardVerdict.Block,
                "security:filefix-crashfix",
                "clipboard.filefix20-finger-pipe",
                "Blocked FileFix 2.0 / CrashFix finger.exe remote-command pipe in clipboard.",
                ShouldAutoClear: true,
                RecommendedClearSeconds: 0);
        }

        if (SafeIsMatch(FileFixBrowserCacheSmugglingRegex, trimmed) ||
            SafeIsMatch(FileFixBrowserCacheSmugglingRegex, normalized))
        {
            return new ClipboardInspectionResult(
                ClipboardVerdict.Block,
                "security:filefix-crashfix",
                "clipboard.filefix20-hta-cache-smuggling",
                "Blocked FileFix 2.0 browser-cache smuggling lure in clipboard.",
                ShouldAutoClear: true,
                RecommendedClearSeconds: 0);
        }

        // Guard against developer code, JS/TS imports, ls -la listings, and Node.js stack traces:
        // whitespace-padded FileFix lures are single-line Explorer/Run-box padding payloads (>=20 spaces).
        // Strip trailing CR/LF so a trailing newline never bypasses single-line detection.
        var trimmedEnd = trimmed.TrimEnd('\r', '\n');
        var isSingleLine = !trimmedEnd.Contains('\n', StringComparison.Ordinal) &&
                           !trimmedEnd.Contains('\r', StringComparison.Ordinal);
        if (isSingleLine &&
            !SafeIsMatch(CodeOrStackTraceLineRegex, trimmedEnd) &&
            (SafeIsMatch(FileFixWhitespacePaddingLureRegex, trimmedEnd) ||
             SafeIsMatch(FileFixWhitespacePaddingLureRegex, normalized.TrimEnd('\r', '\n'))))
        {
            return new ClipboardInspectionResult(
                ClipboardVerdict.Block,
                "security:filefix-crashfix",
                "clipboard.filefix20-hta-cache-smuggling",
                "Blocked FileFix 2.0 whitespace-padded .hta or command smuggling lure in clipboard.",
                ShouldAutoClear: true,
                RecommendedClearSeconds: 0);
        }

        return null;
    }

    private static ClipboardInspectionResult? TryDetectConsentFix(string trimmed)
    {
        // Warn-only by default: never auto-clear legitimate OAuth callbacks or sign-in URLs.
        if (!trimmed.Contains("http://", StringComparison.OrdinalIgnoreCase) &&
            !trimmed.Contains("https://", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        try
        {
            foreach (Match m in UrlExtractionRegex.Matches(trimmed))
            {
                if (!m.Success) continue;
                var rawUrl = m.Value.TrimEnd('.', ',', ';', ')', ']', '}', '"', '\'', '`');
                if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri) || string.IsNullOrWhiteSpace(uri.Host))
                {
                    continue;
                }

                var host = uri.Host.ToLowerInvariant();
                var queryAndFragment = string.Concat(uri.Query, uri.Fragment);
                if (string.IsNullOrWhiteSpace(queryAndFragment))
                {
                    continue;
                }

                var hasCodeOrToken = false;
                foreach (Match tokenMatch in OAuthTokenParamRegex.Matches(queryAndFragment))
                {
                    if (tokenMatch.Success && tokenMatch.Groups[1].Value.Length >= 8)
                    {
                        hasCodeOrToken = true;
                        break;
                    }
                }
                var hasStateAndClient = OAuthStateParamRegex.IsMatch(queryAndFragment) &&
                                        OAuthClientIdParamRegex.IsMatch(queryAndFragment);
                if (!hasCodeOrToken && !hasStateAndClient)
                {
                    continue;
                }

                var isLoopbackHost = host is "localhost" or "127.0.0.1" or "::1" or "[::1]";

                // Check redirect_uri parameter if present
                var redirectMatch = Regex.Match(queryAndFragment, @"(?:^|[?&#])redirect_uri=([^&#]+)", RegexOptions.IgnoreCase, RegexTimeout);
                if (redirectMatch.Success)
                {
                    var decodedRedirect = Uri.UnescapeDataString(redirectMatch.Groups[1].Value);
                    if (Uri.TryCreate(decodedRedirect, UriKind.Absolute, out var redirUri) &&
                        !string.IsNullOrWhiteSpace(redirUri.Host))
                    {
                        var redirHost = redirUri.Host.ToLowerInvariant();
                        var redirIsLoopback = redirHost is "localhost" or "127.0.0.1" or "::1" or "[::1]";
                        if (!TrustedOAuthConsentHosts.Contains(redirHost) && (!redirIsLoopback || hasCodeOrToken))
                        {
                            return new ClipboardInspectionResult(
                                ClipboardVerdict.Warn,
                                "security:consentfix",
                                "clipboard.consentfix-oauth-lure",
                                $"Suspicious OAuth consent/code URL redirecting to '{redirHost}' (ConsentFix warning — verify before pasting).",
                                ShouldAutoClear: false,
                                RecommendedClearSeconds: 0);
                        }
                    }
                }

                // Loopback OAuth callback URLs carrying code=/access_token=/id_token= are the primary
                // Entra ID / Azure CLI ConsentFix phishing target (victim asked to copy localhost callback).
                if (hasCodeOrToken && (isLoopbackHost || !TrustedOAuthConsentHosts.Contains(host)))
                {
                    return new ClipboardInspectionResult(
                        ClipboardVerdict.Warn,
                        "security:consentfix",
                        "clipboard.consentfix-oauth-code",
                        isLoopbackHost
                            ? $"Loopback OAuth callback URL ({host}) containing authorization code/token in clipboard (ConsentFix warning — never paste localhost OAuth callbacks into untrusted websites)."
                            : $"OAuth authorization code URL targeting non-standard host '{host}' (ConsentFix warning — never paste OAuth callback URLs into untrusted sites).",
                        ShouldAutoClear: false,
                        RecommendedClearSeconds: 0);
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            return new ClipboardInspectionResult(
                ClipboardVerdict.Warn,
                "security:consentfix",
                "clipboard.inspection-timeout",
                "Clipboard ConsentFix inspection timed out on an unusually complex payload — review before pasting.",
                ShouldAutoClear: false,
                RecommendedClearSeconds: 0);
        }

        return null;
    }

    public static bool IsProtectedInfraHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (ProtectedInfraDomains.Contains(normalized))
        {
            return true;
        }

        foreach (var domain in ProtectedInfraDomains)
        {
            if (normalized.EndsWith("." + domain, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public static (string Domain, bool IsProtectedInfraDomain) ExtractPrimaryUrlDomain(string? clipboardText)
    {
        if (string.IsNullOrWhiteSpace(clipboardText))
        {
            return (string.Empty, false);
        }

        var sample = clipboardText.Length > MaxInspectLength
            ? clipboardText[..MaxInspectLength]
            : clipboardText;

        string primaryDomain = string.Empty;
        var urlCount = 0;
        var allProtectedHttps = true;

        try
        {
            foreach (Match match in UrlExtractionRegex.Matches(sample))
            {
                if (!match.Success)
                {
                    continue;
                }

                var rawUrl = match.Value.TrimEnd('.', ',', ';', ')', ']', '}', '"', '\'', '`');
                if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri) || string.IsNullOrWhiteSpace(uri.Host))
                {
                    continue;
                }

                urlCount++;
                var host = uri.Host.ToLowerInvariant();
                if (primaryDomain.Length == 0)
                {
                    primaryDomain = host;
                }

                if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
                    !IsProtectedInfraHost(host))
                {
                    allProtectedHttps = false;
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            return (primaryDomain, false);
        }

        return (primaryDomain, urlCount > 0 && allProtectedHttps);
    }

    private static readonly Regex EvmAddressRegex = new(
        @"^0x[0-9a-fA-F]{40}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex BtcBech32Regex = new(
        @"^bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,87}$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex BtcLegacyRegex = new(
        @"^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex TronAddressRegex = new(
        @"^T[a-km-zA-HJ-NP-Z1-9]{33}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex SolanaAddressRegex = new(
        @"^[1-9A-HJ-NP-Za-km-z]{32,44}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex HiddenWhitespaceLureRegex = new(
        @"[ \t]{30,}#\s*(?:verify|captcha|human|robot|fix|update|check|confirm)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly (string SecretType, Regex Pattern)[] SecretClipboardPatterns =
    [
        ("PEM Private Key", new Regex(@"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----", RegexOptions.Compiled, RegexTimeout)),
        ("OpenAI API Key", new Regex(@"sk-proj-[A-Za-z0-9_-]{20,}", RegexOptions.Compiled, RegexTimeout)),
        ("Anthropic API Key", new Regex(@"sk-ant-[A-Za-z0-9_-]{20,}", RegexOptions.Compiled, RegexTimeout)),
        ("GitHub Personal Access Token", new Regex(@"ghp_[A-Za-z0-9]{30,}", RegexOptions.Compiled, RegexTimeout)),
        ("GitHub Fine-Grained Token", new Regex(@"github_pat_[A-Za-z0-9_]{30,}", RegexOptions.Compiled, RegexTimeout)),
        ("AWS Access Key", new Regex(@"AKIA[0-9A-Z]{16}", RegexOptions.Compiled, RegexTimeout)),
        ("Stripe Secret Key", new Regex(@"sk_live_[A-Za-z0-9]{20,}", RegexOptions.Compiled, RegexTimeout)),
        ("Slack Token", new Regex(@"xox[baprs]-[A-Za-z0-9-]{20,}", RegexOptions.Compiled, RegexTimeout)),
    ];

    private static bool ContainsClipboardSecret(string value)
    {
        var stripped = LocalDataProtectionGuard.StripInvisibleCharacters(value);
        var normalized = stripped.Normalize(NormalizationForm.FormKC);
        var surfaces = string.Equals(normalized, value, StringComparison.Ordinal)
            ? new[] { value }
            : new[] { value, normalized };

        foreach (var surface in surfaces)
        {
            foreach (var (secretType, pattern) in SecretClipboardPatterns)
            {
                try
                {
                    foreach (Match match in pattern.Matches(surface))
                    {
                        if (!match.Success)
                        {
                            continue;
                        }

                        if (!LocalDataProtectionGuard.IsKnownPlaceholderOrDocExample(secretType, match.Value, surface, match.Index))
                        {
                            return true;
                        }
                    }
                }
                catch (RegexMatchTimeoutException)
                {
                    return true;
                }
            }
        }

        return false;
    }

    // Narrow grey-zone shape helpers. Shape alone is never enough: the extracted script body
    // must also carry an execution/obfuscation indicator, and prose is only considered when it
    // looks like a ClickFix/InstallFix lure (single-line command start or lure-cue wording).
    private static readonly Regex GreyCommandStartRegex = new(
        @"^(?:[""']?)(?:(?:[A-Za-z]:\\|/)(?:[^\s""']+[\\/])?)?(?:(?:(?:sudo|env|nohup|time|command|exec)\s+(?:-\S+\s+|[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*)|(?:timeout\s+(?:-\S+\s+(?:\S+\s+)?)*\S+\s+))*(?:(?:[A-Za-z]:\\|/)(?:[^\s""']+[\\/])?)?(?:\(\s*)?(?:echo|printf|eval|source|python[23]?|py|node|perl|ruby|php|lua|deno|bun|osascript|bash|sh|zsh|dash|ksh|fish|powershell|pwsh|cmd|wsl|docker|curl|wget|irm|iwr|iex|invoke-webrequest|invoke-restmethod|invoke-expression|mshta|rundll32|certutil|bitsadmin|regsvr32|wmic|schtasks|msiexec|forfiles|installutil|hh|explorer|pcalua|msdt|wscript|cscript|conhost)\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex ImperativeLureCueRegex = new(
        @"(?i)\b(?:verify\s+(?:you|that\s+you)\s+are\s+human|human\s+verification|security\s+verification|verification\s+(?:required|needed|failed|id)|are\s+you\s+a\s+robot|not\s+a\s+robot|(?:cloudflare|claude|cursor)\b[^\r\n]{0,40}?\b(?:verif(?:y|ication)|captcha|recaptcha|turnstile|human|robot|security\s+check|update\s+(?:required|available))|press\s+(?:win(?:dows)?\+r|win\+r)|windows\+r|paste\s+(?:this|the\s+following|the\s+command|the\s+code|the\s+script)|copy\s+and\s+paste\s+(?:this|the\s+following|the\s+command|the\s+code|the\s+script|into\s+(?:powershell|terminal|cmd|run))|(?:run|execute)\s+(?:this|the\s+following)\s+(?:command|script|fix)\s+(?:to\s+(?:verify|continue|fix|complete)|in\s+(?:powershell|terminal|cmd|run)))\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex GreyLureCueRegex = new(
        @"(?i)\b(?:verify\s+(?:you|that\s+you)\s+are\s+human|human\s+verification|security\s+verification|verification\s+(?:required|needed|failed|id)|captcha|recaptcha|turnstile|are\s+you\s+a\s+robot|not\s+a\s+robot|security\s+check|(?:cloudflare|claude|cursor)\b[^\r\n]{0,40}?\b(?:verif(?:y|ication)|captcha|recaptcha|turnstile|human|robot|security\s+check|update\s+(?:required|available)|fix|installfix|clickfix)|clickfix|installfix|press\s+(?:win(?:dows)?\+r|win\+r)|windows\+r|run\s+dialog|paste\s+(?:this|the\s+following|the\s+command|the\s+code|the\s+script)|copy\s+and\s+paste|update\s+(?:required|available)|open\s+(?:powershell|terminal)|to\s+continue)\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex ShellBuiltinOrCommentStartRegex = new(
        @"^(?:[:#]|(?:true|cd|cls|set|start|rem)(?:\s|[;&|]|$))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex CommentLineStartRegex = new(
        @"^(?:#|//|/\*|\*\s|<!--|rem(?:\s|$))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex ShellChainOrRedirectOpRegex = new(
        @"(?:&&|\|\||[;|]|>>|\$\(|<\s*[/\\A-Za-z0-9_.-]|(?:\s|^)(?:[0-9]+|&)>{1,2}\s*\S|(?<!^)>\s*(?:[/\\.~]|[A-Za-z]:[/\\]|[A-Za-z0-9_.-]+[/\\]|[A-Za-z0-9_.-]+\.[A-Za-z0-9]{1,8}\b|&\d+)|(?<!^)>[A-Za-z0-9_./\\~-])",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex ShellVarAssignStartRegex = new(
        @"^[A-Za-z_][A-Za-z0-9_]*=",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex ShellRedirectPathStartRegex = new(
        @"^(?:(?:[0-9]+|&)?>{1,2}\s*(?:[/\\.~]|[A-Za-z]:[/\\]|[A-Za-z0-9_.-]+[/\\]|[A-Za-z0-9_.-]+\.[A-Za-z0-9]{1,8}(?:\s|$)|&\d+)|>{1,2}[A-Za-z0-9_./\\~-])",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex ProseCitationStartRegex = new(
        @"^(?:>\s+|[-*+]\s+|\d+[.)]\s+|\|\s*)?[A-Z][a-z]",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex ProseCitationFramingRegex = new(
        @"(?i)\b(?:documented|observed|example|for\s+example|such\s+as|e\.g\.|executing|running|snippet|command|payload|adversary|attacker|incident|campaign|sandbox|lab|report|article|guide|readme|avoid|never|detects?|blocks?|flags?|warns?|demonstrates?|shows?|describes?|explains?|mentions?|patterns?|rules?|clickfix|installfix|malware|phishing|defenders?|analysts?|telemetry|sample|test(?:ed|ing)?|usage|syntax|instead\s+of|like)\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex ShellFlagTokenRegex = new(
        @"(?:^|\s)--?[A-Za-z][A-Za-z0-9_-]*\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex AlphaWordRegex = new(
        @"\b[A-Za-z]{2,}\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex NonMethodPhpExecutionSinkRegex = new(
        @"(?<!->)\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function)\s*\(",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex DeepScanKeywordRegex = new(
        @"(?i)(?:powershell|pwsh|mshta|certutil|bitsadmin|rundll32|regsvr32|wscript|cscript|osascript|curl|wget|\birm\b|\biwr\b|\biex\b|invoke-expression|invoke-webrequest|invoke-restmethod|frombase64|encodedcommand|https?://|downloadstring|child_process|subprocess|-----BEGIN |sk-proj-|sk-ant-|ghp_|github_pat_|AKIA|sk_live_|xox[baprs]-)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex GreyRemoteChainRegex = new(
        @"(?i)(?:\b(?:curl|wget)(?:\.exe)?\b[^\r\n]{0,260}?(?:\|\s*(?:(?:sudo|env)\s+)*(?:/[^\s|]*/)?(?:sh|bash|zsh|dash|ksh|fish|iex|invoke-expression|perl|ruby|php|python[23]?(?!\s+-m\s+json\.tool\b)|node|base64|lua|deno|bun)\b|&&[^\r\n]{0,100}?(?:sudo\s+)?\b(?:bash|sh|chmod)\b|;\s*(?:sudo\s+)?(?:bash|sh|chmod)\b)|\b(?:irm|iwr)\b[^\r\n]{0,220}?\|\s*(?:iex|invoke-expression|sh|bash|python[23]?(?!\s+-m\s+json\.tool\b)|node|perl|ruby|php)\b|\bbase64\s+(?:-d|--decode)\b[^\r\n]{0,120}?\|\s*(?:sh|bash|zsh|python[23]?|node|perl|ruby|php)\b)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex GreyLolbinSuspiciousRegex = new(
        @"(?i)(?:\bmshta(?:\.exe)?\s+(?:[^\r\n]{0,260}?\.hta\b|\\\\[^\r\n]{1,200}|https?://|javascript:|vbscript:)|\brundll32(?:\.exe)?\s+[^\r\n]{0,120}?(?:javascript:|url\.dll|advpack\.dll|shell32\.dll)|\bcertutil(?:\.exe)?\s+[^\r\n]{0,160}?(?:-urlcache|-decode|-verifyctl|-split|https?://)|\bbitsadmin(?:\.exe)?\s+[^\r\n]{0,160}?(?:/transfer|/addfile|https?://)|\bwmic(?:\.exe)?\s+[^\r\n]{0,80}?process\s+call\s+create\b|\bschtasks(?:\.exe)?\s+[^\r\n]{0,120}?/create\b[^\r\n]{0,200}?(?:powershell|mshta|cmd|wscript|cscript|curl|https?://)|\bmsiexec(?:\.exe)?\s+[^\r\n]{0,80}?(?:https?://|/i\s+https?)|\bregsvr32(?:\.exe)?\s+[^\r\n]{0,160}?(?:scrobj\.dll|/i:https?)|\bforfiles(?:\.exe)?\s+[^\r\n]{0,160}?/c\s+[""']?(?:cmd|powershell)|\binstallutil(?:\.exe)?\s+[^\r\n]{0,160}?(?:https?://|/u\s+https?)|\bhh(?:\.exe)?\s+https?://|\b(?:wscript|cscript)(?:\.exe)?\s+[^\r\n]{0,160}?https?://|\bexplorer(?:\.exe)?\s+ms-msdt:|\bpcalua(?:\.exe)?\s+-a\b|\bmsdt(?:\.exe)?\s+/id\b)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex BenignLocalPromptInitRegex = new(
        @"^(?:(?:eval\s+[""']\$\(|(?:iex|invoke-expression)\s+\(\s*&?\s*[""']?))?(?:oh-my-posh(?:\.exe)?\s+init|starship(?:\.exe)?\s+init|zoxide(?:\.exe)?\s+init|fnm(?:\.exe)?\s+env)\b[^#\r\n;&`]*$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex PromptInitDisqualifierRegex = new(
        @"(?i)(?:https?://|\b(?:exec|eval|execsync|spawn|subprocess|popen|child_process|downloadstring|downloadfile|frombase64|frombase64string|encodedcommand|mshta|certutil|rundll32|regsvr32|bitsadmin|start-bitstransfer|net\.webclient)\b|(?:-|–|—|―|‒)\s*(?:w\s+(?:hidden|1)|win(?:dow)?(?:style)?\s+(?:hidden|1)|ep\s+bypass|executionpolicy\s+bypass|enc|encoded|encodedcommand|ec|en|enco)\b)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex GreySuspiciousBodyRegex = new(
        @"(?i)(?:\b(?:iex|invoke-expression|downloadstring|downloadfile|webclient|frombase64|frombase64string|encodedcommand|scriptblock|exec|eval|execsync|execspawn|spawn|spawnsync|subprocess|popen|shell_exec|passthru|proc_open|pcntl_exec|child_process|activexobject|shellexecute|runhtmlapplication|loadstring|urlretrieve|nstask|objc\.import|socket|tcpsocket|net\.connect|bitsadmin|certutil|mshta|rundll32|regsvr32)\b|\b(?:os|subprocess)\.(?:system|popen|run|call|check_output)\s*\(|(?:-|–|—|―|‒)\s*(?:w\s+(?:hidden|1)|win(?:dow)?(?:style)?\s+(?:hidden|1)|ep\s+bypass|executionpolicy\s+bypass|enc|encoded|encodedcommand|ec|en|enco)\b|-outfile\b[^\r\n]{0,160}(?:&&|;|\|\s*(?:iex|invoke-expression)|start-process|\.\s*[/\\]|&\s)|\bchmod\s+\+x\b|/dev/tcp/|\bmkfifo\b|\bnet\.webclient\b|\bstart-bitstransfer\b|\[char(?:\[\])?\]|['""]\s*\+\s*['""]|![A-Za-z_][A-Za-z0-9_]*![^\r\n]{0,200}https?://|%[A-Za-z_][A-Za-z0-9_]*%[^\r\n]{0,200}https?://)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex[] GreyInterpreterBodyRegexes =
    [
        new(@"(?i)\b(?:python[23]?|py)\s+[^\r\n]{0,40}?-c\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\bnode(?:\.exe)?\s+[^\r\n]{0,40}?(?:--eval|-e)\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\b(?:perl|ruby)(?:\.exe)?\s+[^\r\n]{0,60}?-e\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\bphp\s+[^\r\n]{0,40}?-r\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\blua\s+[^\r\n]{0,40}?-e\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\b(?:deno|bun)\s+(?:eval\s+|-e\s+)['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\bosascript\s+[^\r\n]{0,70}?-e\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\b(?:bash|sh|zsh|dash|ksh|fish)\s+-[lc]+\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b(?<body>[^\r\n]{0,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\bcmd(?:\.exe)?(?<body>[^\r\n]{0,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\bwsl(?:\.exe)?(?<body>[^\r\n]{0,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
    ];

    private static bool IsSecretAutoClearResult(ClipboardInspectionResult result) =>
        string.Equals(result.RuleId, "clipboard.secret-auto-clear", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(result.RuleId, "clipboard.secret-clipboard", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(result.Category, "privacy:clipboard-secret", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(result.Category, "security:secret-clipboard", StringComparison.OrdinalIgnoreCase);

    private static bool SafeIsMatch(Regex regex, string input) =>
        regex.IsMatch(input);

    private static Match? SafeMatch(Regex regex, string input) =>
        regex.Match(input);

    private static bool HasSuspiciousShellCandidate(string line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return false;
        }

        if (SafeIsMatch(BenignLocalPromptInitRegex, line) && !SafeIsMatch(PromptInitDisqualifierRegex, line))
        {
            return false;
        }

        if (SafeIsMatch(GreyRemoteChainRegex, line) || SafeIsMatch(GreyLolbinSuspiciousRegex, line))
        {
            return true;
        }

        foreach (var regex in GreyInterpreterBodyRegexes)
        {
            var match = SafeMatch(regex, line);
            if (match is { Success: true } && SafeIsMatch(GreySuspiciousBodyRegex, match.Groups["body"].Value))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Builds an inspection-only shell view that removes invisible format/combining characters,
    /// folds compatibility/fullwidth/confusable lookalikes, and folds typographic dashes so
    /// zero-width, fullwidth, mathematical, and homoglyph obfuscation cannot hide commands.
    /// </summary>
    private static string NormalizeShellInspectionText(string input) =>
        NormalizeShellInspectionText(input, out _);

    private static string NormalizeShellInspectionText(string input, out bool strippedInvisibleFormatOrBidi)
    {
        strippedInvisibleFormatOrBidi = false;
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        var sb = new StringBuilder(input.Length);
        foreach (var rune in input.EnumerateRunes())
        {
            var category = Rune.GetUnicodeCategory(rune);
            if (category is UnicodeCategory.Format or UnicodeCategory.Control)
            {
                if (rune.Value is '\t' or '\n' or '\r')
                {
                    sb.Append((char)rune.Value);
                }
                else
                {
                    strippedInvisibleFormatOrBidi = true;
                }

                continue;
            }

            if (category is UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark)
            {
                continue;
            }

            sb.Append(rune.ToString());
        }

        var normalized = sb.ToString().Normalize(NormalizationForm.FormKC);
        StringBuilder? folded = null;
        for (var i = 0; i < normalized.Length; i++)
        {
            var ch = normalized[i];
            var mapped = FoldConfusableChar(ch);
            if (mapped != ch)
            {
                folded ??= new StringBuilder(normalized.Length).Append(normalized, 0, i);
                folded.Append(mapped);
            }
            else
            {
                folded?.Append(ch);
            }
        }

        return folded?.ToString() ?? normalized;
    }

    private static char FoldConfusableChar(char ch) => ch switch
    {
        'а' => 'a', 'А' => 'A',
        'е' => 'e', 'Е' => 'E',
        'о' => 'o', 'О' => 'O',
        'р' => 'p', 'Р' => 'P',
        'с' => 'c', 'С' => 'C',
        'у' => 'y', 'У' => 'Y',
        'х' => 'x', 'Х' => 'X',
        'і' => 'i', 'І' => 'I',
        'ј' => 'j', 'Ј' => 'J',
        'ѕ' => 's', 'Ѕ' => 'S',
        'ԁ' => 'd', 'Ԁ' => 'D',
        'һ' => 'h', 'Һ' => 'H',
        'м' => 'm', 'М' => 'M',
        'н' => 'h', 'Н' => 'H',
        'т' => 't', 'Т' => 'T',
        'в' => 'b', 'В' => 'B',
        'к' => 'k', 'К' => 'K',
        'г' => 'r', 'Г' => 'R',
        'α' => 'a', 'Α' => 'A',
        'ε' => 'e', 'Ε' => 'E',
        'ο' => 'o', 'Ο' => 'O',
        'ρ' => 'p', 'Ρ' => 'P',
        'τ' => 't', 'Τ' => 'T',
        'υ' => 'u', 'Υ' => 'U',
        'χ' => 'x', 'Χ' => 'X',
        'ι' => 'i', 'Ι' => 'I',
        'κ' => 'k', 'Κ' => 'K',
        'ν' => 'v', 'Ν' => 'V',
        'ı' => 'i',
        '\u2010' or '\u2011' or '\u2012' or '\u2013' or '\u2014' or '\u2015' or '\u2212' => '-',
        _ => ch,
    };

    /// <summary>
    /// Identifies narrow grey-zone clipboard shell/script candidates that were NOT hard-blocked
    /// deterministically (e.g. novel InstallFix / obfuscated python/node/perl/ruby one-liners,
    /// interpreter pipes, or flagged remote pipes) so Layer 13 Neural AI can verify them with zero
    /// false positives on ordinary prose, URLs, source code, crypto addresses, or API secrets.
    /// </summary>
    public static bool IsGreyZoneShellCandidate(string? clipboardText, ClipboardInspectionResult deterministicResult)
    {
        if (string.IsNullOrWhiteSpace(clipboardText) || deterministicResult is null)
        {
            return false;
        }

        // Never override deterministic Block, crypto-address clean detection, or secret auto-clear.
        if (deterministicResult.Verdict == ClipboardVerdict.Block ||
            deterministicResult.DetectedAddressType is not null ||
            IsSecretAutoClearResult(deterministicResult))
        {
            return false;
        }

        var raw = clipboardText.Trim();
        if (raw.Length == 0 || IsSinglePlainUrl(raw) || IsMultiParagraphProseDocument(raw) || IsShortProseDiscussingInlineCommand(raw))
        {
            return false;
        }

        if (raw.Length > MaxInspectLength)
        {
            raw = raw[^MaxInspectLength..];
        }

        var normalized = NormalizeShellInspectionText(raw).Trim();
        if (normalized.Length == 0)
        {
            return false;
        }

        var hasNewline = normalized.Contains('\n', StringComparison.Ordinal) || normalized.Contains('\r', StringComparison.Ordinal);
        if (deterministicResult.Verdict == ClipboardVerdict.Warn &&
            string.Equals(deterministicResult.Category, "security:clickfix-pipe", StringComparison.OrdinalIgnoreCase))
        {
            // Direct, single-line remote-pipe commands and lure text wrapping a remote pipe remain
            // eligible; ordinary prose that merely quotes an installer command is not escalated.
            var hasLureCue = SafeIsMatch(GreyLureCueRegex, normalized);
            if (!hasNewline)
            {
                if (normalized.Length is < 14 or > 2048)
                {
                    return false;
                }

                return HasCommandStartInAnyChainedSegment(normalized) ||
                       (hasLureCue && SafeIsMatch(GreyRemoteChainRegex, normalized));
            }

            if (!hasLureCue || normalized.Length > 4096)
            {
                return false;
            }

            foreach (var pipeLine in normalized.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var candidate = pipeLine.Trim('`', '"', '\'').Trim();
                if (candidate.Length is >= 14 and <= 2048 &&
                    SafeIsMatch(GreyCommandStartRegex, candidate) &&
                    SafeIsMatch(GreyRemoteChainRegex, candidate))
                {
                    return true;
                }
            }

            return false;
        }

        if (!hasNewline)
        {
            if (normalized.Length < 14 || normalized.Length > 2048)
            {
                return false;
            }

            if (!HasCommandStartInAnyChainedSegment(normalized) && !SafeIsMatch(GreyLureCueRegex, normalized))
            {
                return false;
            }

            return HasSuspiciousShellCandidate(normalized);
        }

        // Multi-line content is only considered when it reads like a lure (e.g. fake CAPTCHA /
        // fake Claude/Cursor/Cloudflare text) followed by a suspicious one-liner command; ordinary
        // multi-line code, scripts, JSON, YAML, and docs are never escalated.
        if (normalized.Length > 4096 || !SafeIsMatch(GreyLureCueRegex, normalized))
        {
            return false;
        }

        var lines = normalized.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length > 16)
        {
            return false;
        }

        foreach (var line in lines)
        {
            var candidate = line.Trim('`', '"', '\'').Trim();
            if (candidate.Length < 14 || candidate.Length > 2048)
            {
                continue;
            }

            if (HasSuspiciousShellCandidate(candidate))
            {
                return true;
            }
        }

        return false;
    }

    public static ClipboardInspectionResult Inspect(
        string? clipboardText,
        string? previousClipboardText = null,
        TimeSpan? timeSincePrevious = null,
        bool strictRemotePipeBlock = false,
        TimeSpan? cryptoClipperWindow = null)
    {
        if (string.IsNullOrWhiteSpace(clipboardText))
        {
            return new ClipboardInspectionResult(
                ClipboardVerdict.Clean,
                "clean",
                "clipboard.empty",
                "Clipboard is empty.",
                ShouldAutoClear: false,
                RecommendedClearSeconds: 0);
        }

        var effectiveClipperWindow = cryptoClipperWindow ?? DefaultCryptoClipperWindow;

        // Trim BEFORE bounding the inspection window. For oversized clipboards (> 16 KB, up to 256 KB),
        // scan head, tail, and overlapping keyword/line sliding windows across the middle so padding
        // before and after a ClickFix payload or secret cannot hide it from inspection.
        var fullTrimmed = clipboardText.Trim();
        if (fullTrimmed.Length <= MaxInspectLength)
        {
            return InspectSurface(fullTrimmed, previousClipboardText, timeSincePrevious, strictRemotePipeBlock, effectiveClipperWindow);
        }

        var headResult = InspectSurface(fullTrimmed[..MaxInspectLength], null, null, strictRemotePipeBlock, effectiveClipperWindow);
        if (headResult.Verdict != ClipboardVerdict.Clean)
        {
            return headResult;
        }

        var tailResult = InspectSurface(fullTrimmed[^MaxInspectLength..], null, null, strictRemotePipeBlock, effectiveClipperWindow);
        if (tailResult.Verdict != ClipboardVerdict.Clean)
        {
            return tailResult;
        }

        var scanLimit = Math.Min(fullTrimmed.Length, MaxDeepScanLength);
        var scanBudget = System.Diagnostics.Stopwatch.StartNew();
        var hitTimeBudget = false;
        for (var offset = DeepScanStride; offset < scanLimit; offset += DeepScanStride)
        {
            var length = Math.Min(MaxInspectLength, scanLimit - offset);
            if (length <= 0)
            {
                break;
            }

            var window = fullTrimmed.Substring(offset, length);

            // Fast pre-filter inside the 32 KiB - 1 MiB interior: when past the 15 ms full-surface
            // budget, only run full inspection on windows that match a high-signal ClickFix/secret keyword.
            var hasKeyword = SafeIsMatch(DeepScanKeywordRegex, window);
            if (scanBudget.ElapsedMilliseconds >= DeepScanTimeBudgetMs)
            {
                if (!hasKeyword)
                {
                    // Keyword pre-filter confirmed no ClickFix/secret indicators in this window.
                    continue;
                }
            }
            else
            {
                var windowResult = InspectSurface(window, null, null, strictRemotePipeBlock, effectiveClipperWindow);
                if (windowResult.Verdict != ClipboardVerdict.Clean)
                {
                    return windowResult;
                }
            }

            // Also inspect individual keyword-matching lines in the window so a single ClickFix line
            // embedded inside a 200 KB–1 MB document/log cannot be masked by surrounding prose.
            if (hasKeyword)
            {
                var lineInspections = 0;
                foreach (var rawLine in window.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    if (lineInspections >= 64 ||
                        (lineInspections > 0 && scanBudget.ElapsedMilliseconds >= Math.Max(DeepScanTimeBudgetMs * 4, 250)))
                    {
                        hitTimeBudget = true;
                        break;
                    }

                    var line = rawLine.Trim();
                    if (line.Length < 10 || !SafeIsMatch(DeepScanKeywordRegex, line))
                    {
                        continue;
                    }

                    lineInspections++;
                    var lineResult = InspectSurface(line, null, null, strictRemotePipeBlock, effectiveClipperWindow);
                    if (lineResult.Verdict != ClipboardVerdict.Clean)
                    {
                        return lineResult;
                    }
                }
            }
        }

        if (fullTrimmed.Length > MaxDeepScanLength)
        {
            return new ClipboardInspectionResult(
                ClipboardVerdict.Warn,
                "security:clickfix-clipboard",
                "clipboard.oversized-partial-scan",
                $"Clipboard content ({fullTrimmed.Length:N0} chars) exceeds the {MaxDeepScanLength:N0}-char (1 MiB) deep-scan window; head, tail, and streaming interior windows were clean, but an unscanned interior gap remains.",
                false,
                0,
                $"<oversized clipboard: {fullTrimmed.Length:N0} chars>");
        }

        if (hitTimeBudget)
        {
            return new ClipboardInspectionResult(
                ClipboardVerdict.Warn,
                "security:clickfix-clipboard",
                "clipboard.deep-scan-time-budget",
                $"Large clipboard payload ({fullTrimmed.Length:N0} chars) exceeded the deep-scan time budget before all interior windows were inspected; review before pasting.",
                false,
                0,
                $"<partial deep-scan: {fullTrimmed.Length:N0} chars>");
        }

        return headResult;
    }

    private static ClipboardInspectionResult InspectSurface(
        string trimmed,
        string? previousClipboardText,
        TimeSpan? timeSincePrevious,
        bool strictRemotePipeBlock,
        TimeSpan cryptoClipperWindow)
    {
        try
        {
            return InspectSurfaceCore(
                trimmed,
                previousClipboardText,
                timeSincePrevious,
                strictRemotePipeBlock,
                cryptoClipperWindow);
        }
        catch (RegexMatchTimeoutException)
        {
            return new ClipboardInspectionResult(
                strictRemotePipeBlock ? ClipboardVerdict.Block : ClipboardVerdict.Warn,
                "security:clickfix",
                "clipboard.inspection-timeout",
                "Clipboard inspection timed out on an unusually complex payload — review carefully before pasting into a terminal or Run dialog.",
                ShouldAutoClear: false,
                RecommendedClearSeconds: 0);
        }
    }

    private static ClipboardInspectionResult InspectSurfaceCore(
        string trimmed,
        string? previousClipboardText,
        TimeSpan? timeSincePrevious,
        bool strictRemotePipeBlock,
        TimeSpan cryptoClipperWindow)
    {
        // 1. Crypto-Clipper rapid address-swap detection (highest priority when previous address known)
        var currentChain = DetectStandaloneCryptoAddress(trimmed);
        if (currentChain is not null && !string.IsNullOrWhiteSpace(previousClipboardText))
        {
            var prevTrimmed = previousClipboardText.Trim();
            var prevChain = DetectStandaloneCryptoAddress(prevTrimmed);
            var sameChain = string.Equals(currentChain, prevChain, StringComparison.Ordinal);
            if (sameChain &&
                !string.Equals(StripInvisibleAddress(trimmed), StripInvisibleAddress(prevTrimmed), StringComparison.Ordinal) &&
                (timeSincePrevious is null || timeSincePrevious.Value <= cryptoClipperWindow))
            {
                // Apply <= 1.5s hard-block / 1.5s-5.0s warn-only split to all chains so manual
                // back-to-back address copies never wipe the clipboard while instant clipper swaps still block.
                if (timeSincePrevious.HasValue &&
                    timeSincePrevious.Value > HardBlockClipperWindow)
                {
                    return new ClipboardInspectionResult(
                        ClipboardVerdict.Warn,
                        "security:crypto-clipper",
                        "clipboard.crypto-clipper",
                        $"Possible {currentChain} address change observed in clipboard after {timeSincePrevious.Value.TotalSeconds:0.0}s. Verify destination address before sending.",
                        ShouldAutoClear: false,
                        RecommendedClearSeconds: 0,
                        DetectedAddressType: currentChain);
                }

                return new ClipboardInspectionResult(
                    ClipboardVerdict.Block,
                    "security:crypto-clipper",
                    "clipboard.crypto-clipper",
                    $"Possible Crypto-Clipper hijack: {currentChain} address changed unexpectedly in clipboard within {(timeSincePrevious?.TotalSeconds ?? 0):0.0}s.",
                    ShouldAutoClear: true,
                    RecommendedClearSeconds: 0,
                    DetectedAddressType: currentChain);
            }
        }

        // 2. ClickFix / Command-Injection detection via CommandDeobfuscator + lure heuristics.
        // Skip plain single-URL clipboards, multi-paragraph natural-language documents (chat
        // transcripts, audit reports, docs), and short chat/Slack messages that mention an inline
        // backticked command inside prose sentences.
        if (!IsSinglePlainUrl(trimmed) && !IsMultiParagraphProseDocument(trimmed) && !IsShortProseDiscussingInlineCommand(trimmed))
        {
            // Inspect an obfuscation-folded shell view so zero-width/format/combining characters,
            // fullwidth/mathematical compatibility forms, and Cyrillic/Greek homoglyphs cannot hide
            // a ClickFix payload from deterministic detection. The original text is still used for
            // crypto address and secret handling above/below.
            var shellText = NormalizeShellInspectionText(trimmed, out var strippedInvisibleFormatOrBidi);
            var normalized = CommandDeobfuscator.NormalizeAndDecode(shellText);
            var deobfMatch = CommandDeobfuscator.EvaluateNormalized(normalized, rawCommandLine: shellText);
            if (deobfMatch is not null &&
                string.Equals(deobfMatch.Indicator, "ioc:script:artex-webshell-aof", StringComparison.Ordinal) &&
                normalized.Contains("<?php", StringComparison.Ordinal) &&
                !SafeIsMatch(NonMethodPhpExecutionSinkRegex, normalized))
            {
                // Exclude PHP method calls like $pdo->exec(...) when no standalone execution sink is present.
                deobfMatch = null;
            }

            var isHardLure = IsHardClickFixLureCommand(shellText, normalized);
            var isRemotePipe = IsRemoteInstallPipeCommand(normalized, out var usesInsecureHttp);

            // Only treat Unicode differences as obfuscation when zero-width/BiDi format chars were
            // stripped OR confusable folding turned a non-matching raw command into a matching folded
            // command (never for ordinary \u00A0 NBSP or em-dash in comments).
            var hasUnicodeObfuscation = strippedInvisibleFormatOrBidi;
            if (!hasUnicodeObfuscation && !string.Equals(shellText, trimmed, StringComparison.Ordinal))
            {
                var rawNormalized = CommandDeobfuscator.NormalizeAndDecode(trimmed);
                var rawDeobfMatch = CommandDeobfuscator.EvaluateNormalized(rawNormalized, rawCommandLine: trimmed);
                if (rawDeobfMatch is not null &&
                    string.Equals(rawDeobfMatch.Indicator, "ioc:script:artex-webshell-aof", StringComparison.Ordinal) &&
                    rawNormalized.Contains("<?php", StringComparison.Ordinal) &&
                    !SafeIsMatch(NonMethodPhpExecutionSinkRegex, rawNormalized))
                {
                    rawDeobfMatch = null;
                }

                var rawHardLure = IsHardClickFixLureCommand(trimmed, rawNormalized);
                var rawRemotePipe = IsRemoteInstallPipeCommand(rawNormalized, out _);
                hasUnicodeObfuscation =
                    (deobfMatch is not null && rawDeobfMatch is null) ||
                    (isHardLure && !rawHardLure) ||
                    (isRemotePipe && !rawRemotePipe);
            }

            var hasObfuscation = hasUnicodeObfuscation ||
                                 CommandDeobfuscator.HasShellObfuscation(trimmed) ||
                                 CommandDeobfuscator.HasShellObfuscation(shellText);
            if (deobfMatch is not null)
            {
                // Non-privileged 2-command host diagnostics (e.g. `whoami && ipconfig`) should not wipe clipboard.
                if (string.Equals(deobfMatch.Indicator, "ioc:script:artex-recon-chain", StringComparison.Ordinal) &&
                    !hasObfuscation)
                {
                    deobfMatch = null;
                }
            }

            // A plain, unobfuscated HTTP PowerShell web-cmdlet pipe (`irm('http://...') | iex`) is a
            // remote install pipe, not an obfuscated payload: let the dedicated remote-pipe rule below
            // issue the block with the stable clipboard.clickfix.remote-pipe rule id.
            if (deobfMatch is not null &&
                string.Equals(deobfMatch.Indicator, "ioc:script:powershell-deobfuscated-iex", StringComparison.Ordinal) &&
                !hasObfuscation &&
                !IsHiddenOrEncodedPowerShell(normalized) &&
                isRemotePipe &&
                usesInsecureHttp)
            {
                deobfMatch = null;
            }

            if (deobfMatch is not null)
            {
                if (string.Equals(deobfMatch.Indicator, "ioc:script:powershell-remote-iex", StringComparison.Ordinal) &&
                    !hasObfuscation &&
                    !strictRemotePipeBlock)
                {
                    return new ClipboardInspectionResult(
                        ClipboardVerdict.Warn,
                        "security:clickfix-pipe",
                        "clipboard.clickfix.remote-pipe",
                        "Remote install pipe copied to clipboard (irm/iwr | iex). Verify the URL before pasting into PowerShell.",
                        ShouldAutoClear: false,
                        RecommendedClearSeconds: 0);
                }

                return new ClipboardInspectionResult(
                    ClipboardVerdict.Block,
                    "security:clickfix",
                    "clipboard.clickfix.deobfuscated",
                    $"ClickFix command payload detected in clipboard: {deobfMatch.Reason}",
                    ShouldAutoClear: true,
                    RecommendedClearSeconds: 0);
            }

            if (isHardLure)
            {
                return new ClipboardInspectionResult(
                    ClipboardVerdict.Block,
                    "security:clickfix",
                    "clipboard.clickfix.lure",
                    "ClickFix remote execution command detected in clipboard (hidden PowerShell, mshta, certutil, or disguised CAPTCHA lure).",
                    ShouldAutoClear: true,
                    RecommendedClearSeconds: 0);
            }

            if (isRemotePipe)
            {
                // Plain HTTP remote pipe, obfuscated pipe, or Strict mode -> hard BLOCK + auto-clear.
                if (strictRemotePipeBlock || hasObfuscation || usesInsecureHttp)
                {
                    return new ClipboardInspectionResult(
                        ClipboardVerdict.Block,
                        "security:clickfix",
                        "clipboard.clickfix.remote-pipe",
                        usesInsecureHttp
                            ? "Insecure HTTP remote install pipe detected in clipboard (curl/wget | sh or irm | iex over plain HTTP)."
                            : "Remote install pipe blocked by strict Clipboard Shield policy (curl/wget | sh or irm | iex).",
                        ShouldAutoClear: true,
                        RecommendedClearSeconds: 0);
                }

                // Default developer-friendly behavior: flag unobfuscated HTTPS installer pipes (e.g. Homebrew,
                // Rustup, Docker, Scoop, LockTier) as amber FLAGGED without silently wiping the clipboard.
                return new ClipboardInspectionResult(
                    ClipboardVerdict.Warn,
                    "security:clickfix-pipe",
                    "clipboard.clickfix.remote-pipe",
                    "Remote HTTPS install pipe copied to clipboard (curl/wget | bash or irm | iex). Verify the source URL before pasting.",
                    ShouldAutoClear: false,
                    RecommendedClearSeconds: 0);
            }
        }

        // 3. High-risk secret in clipboard -> warn & recommend short auto-clear
        if (ContainsClipboardSecret(trimmed))
        {
            return new ClipboardInspectionResult(
                ClipboardVerdict.Warn,
                "privacy:clipboard-secret",
                "clipboard.secret-auto-clear",
                "Sensitive API token or private key detected in clipboard. Recommend auto-clearing after 45 seconds.",
                ShouldAutoClear: true,
                RecommendedClearSeconds: 45);
        }

        var fileFixHit = TryDetectFileFix20OrCrashFix(trimmed);
        if (fileFixHit is not null)
        {
            return fileFixHit;
        }

        var consentFixHit = TryDetectConsentFix(trimmed);
        if (consentFixHit is not null)
        {
            return consentFixHit;
        }

        return new ClipboardInspectionResult(
            ClipboardVerdict.Clean,
            "clean",
            "clipboard.clean",
            currentChain is not null
                ? $"Clean ({currentChain} address observed; watching for silent clipper swaps)."
                : "Clipboard content appears clean.",
            ShouldAutoClear: false,
            RecommendedClearSeconds: 0,
            DetectedAddressType: currentChain);
    }

    private static readonly Regex InlineBacktickSpanRegex = new(
        @"`[^`\r\n]{2,}`",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex ShellChainSplitRegex = new(
        @"(?:&&|\|\||;)",
        RegexOptions.Compiled,
        RegexTimeout);

    private static bool HasCommandStartInAnyChainedSegment(string singleLine)
    {
        if (SafeIsMatch(GreyCommandStartRegex, singleLine))
        {
            return true;
        }

        if (!ShellChainSplitRegex.IsMatch(singleLine))
        {
            return false;
        }

        foreach (var rawSegment in ShellChainSplitRegex.Split(singleLine))
        {
            var seg = rawSegment.Trim().TrimStart('(', ' ');
            if (seg.Length > 0 && SafeIsMatch(GreyCommandStartRegex, seg))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsShortProseDiscussingInlineCommand(string trimmed)
    {
        if (string.IsNullOrWhiteSpace(trimmed) || trimmed.Length >= 600 || !trimmed.Contains('`', StringComparison.Ordinal))
        {
            return false;
        }

        if (SafeIsMatch(HiddenWhitespaceLureRegex, trimmed))
        {
            return false;
        }

        var normalized = NormalizeShellInspectionText(trimmed);
        if (SafeIsMatch(GreyLureCueRegex, normalized))
        {
            return false;
        }

        var lines = normalized.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        var hasInlineBacktickAfterProse = false;
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            // Never exempt if any line itself starts as a shell/LOLBin command or shell builtin/no-op
            // (:, true, cd, cls, set, start, #, rem) even when wrapped in backticks/quotes.
            var strippedStart = line.TrimStart('`', '"', '\'', '$', '>', ' ');
            if (SafeIsMatch(GreyCommandStartRegex, line) ||
                SafeIsMatch(GreyCommandStartRegex, strippedStart) ||
                SafeIsMatch(ShellBuiltinOrCommentStartRegex, line) ||
                SafeIsMatch(ShellBuiltinOrCommentStartRegex, strippedStart))
            {
                return false;
            }

            var firstMatch = SafeMatch(InlineBacktickSpanRegex, line);
            if (firstMatch is { Success: true } && firstMatch.Index > 0)
            {
                var before = line[..firstMatch.Index].Trim();
                if (before.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length >= 2)
                {
                    hasInlineBacktickAfterProse = true;
                }
            }
        }

        if (!hasInlineBacktickAfterProse)
        {
            return false;
        }

        // Remove inline backticked spans and verify the surrounding text is natural-language prose
        // and does not itself contain a suspicious shell command outside backticks or shell chaining
        // that turns the clipboard into an executable payload (e.g. `echo ok` && irm ... | iex).
        var withoutBackticks = InlineBacktickSpanRegex.Replace(normalized, " ");
        var proseWords = withoutBackticks.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries).Length;
        if (proseWords < 4)
        {
            return false;
        }

        if (HasSuspiciousShellCandidate(withoutBackticks))
        {
            return false;
        }

        // Reject if any backticked span itself contains a hard ClickFix lure (hidden PowerShell,
        // encoded command, mshta, certutil -urlcache) or remote execution payload, or if
        // outside-backtick text has shell chaining operators (&&, ||, ;) adjacent to commands.
        if (HasBacktickedHardLureOrRemoteExec(normalized))
        {
            return false;
        }

        if (ShellChainSplitRegex.IsMatch(withoutBackticks))
        {
            var loweredOutside = CommandDeobfuscator.NormalizeAndDecode(withoutBackticks);
            if (IsHardClickFixLureCommand(withoutBackticks, loweredOutside) ||
                IsRemoteInstallPipeCommand(loweredOutside, out _) ||
                HasCommandStartInAnyChainedSegment(withoutBackticks))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsMultiParagraphProseDocument(string trimmed)
    {
        if (string.IsNullOrWhiteSpace(trimmed) || trimmed.Length < 600)
        {
            return false;
        }

        if (SafeIsMatch(HiddenWhitespaceLureRegex, trimmed))
        {
            return false;
        }

        var hasDocumentImperativeLure = SafeIsMatch(ImperativeLureCueRegex, NormalizeShellInspectionText(trimmed));

        var lines = trimmed.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        var nonEmptyCount = 0;
        var proseLineCount = 0;
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            nonEmptyCount++;
            var normalizedLine = NormalizeShellInspectionText(line);
            var isCommentLine = SafeIsMatch(CommentLineStartRegex, normalizedLine);

            // Check every non-comment line (including '>' lines, which may be shell stdout redirections
            // rather than Markdown blockquotes) for hard ClickFix lures or suspicious shell candidates
            // without requiring GreyCommandStartRegex (prevents bypasses via `true && ...`, `foo=1; ...`, `> /tmp/x && ...`).
            // For clean natural-language prose/Markdown bullet lines in documents WITHOUT imperative
            // social-engineering lures that quote inline code examples in backticks, strip the inline
            // backticked spans before checking so security reports and developer READMEs are not wiped —
            // but NEVER exempt shell redirect lines (`> /path/...`, `> out.sh`, mid-line `> file`) or
            // POSIX lines lacking unmistakable prose citation framing when backticks hold a hard lure
            // or remote-fetch-exec payload.
            if (!isCommentLine)
            {
                var lineToInspect = normalizedLine;
                if (normalizedLine.Contains('`', StringComparison.Ordinal) &&
                    !hasDocumentImperativeLure &&
                    !SafeIsMatch(GreyCommandStartRegex, normalizedLine) &&
                    !SafeIsMatch(ShellBuiltinOrCommentStartRegex, normalizedLine) &&
                    !SafeIsMatch(ShellVarAssignStartRegex, normalizedLine) &&
                    !SafeIsMatch(ShellRedirectPathStartRegex, normalizedLine))
                {
                    var withoutBackticks = InlineBacktickSpanRegex.Replace(normalizedLine, " ");
                    var hasCleanProseShape = !SafeIsMatch(ShellChainOrRedirectOpRegex, withoutBackticks) &&
                                             AlphaWordRegex.Count(withoutBackticks) >= 3;
                    if (hasCleanProseShape &&
                        (!HasBacktickedHardLureOrRemoteExec(normalizedLine) ||
                         HasUnmistakableProseCitationFraming(normalizedLine, withoutBackticks)))
                    {
                        lineToInspect = withoutBackticks;
                    }
                }

                var lineLower = CommandDeobfuscator.NormalizeAndDecode(lineToInspect);
                if (IsHardClickFixLureCommand(lineToInspect, lineLower) ||
                    HasSuspiciousShellCandidate(lineToInspect))
                {
                    return false;
                }
            }

            // Natural-language prose/report/table line: multiple words with normal spacing,
            // never counting # or REM comment lines or shell/builtin lines as prose.
            var wordCount = line.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length;
            if (!isCommentLine &&
                wordCount >= 4 &&
                !SafeIsMatch(GreyCommandStartRegex, normalizedLine) &&
                !SafeIsMatch(ShellBuiltinOrCommentStartRegex, normalizedLine))
            {
                proseLineCount++;
            }
        }

        return nonEmptyCount >= 8 && proseLineCount * 10 >= nonEmptyCount * 6;
    }

    private static bool HasBacktickedHardLureOrRemoteExec(string normalizedLine)
    {
        try
        {
            foreach (Match match in InlineBacktickSpanRegex.Matches(normalizedLine))
            {
                if (!match.Success)
                {
                    continue;
                }

                var span = match.Value.Trim('`').Trim();
                if (span.Length == 0)
                {
                    continue;
                }

                var spanLower = CommandDeobfuscator.NormalizeAndDecode(span);
                if (IsHardClickFixLureCommand(span, spanLower))
                {
                    return true;
                }

                if (HasSuspiciousShellCandidate(span))
                {
                    // Allow discussing official protected-infra install one-liners (e.g. sh.rustup.rs)
                    // inside short human prose, while still rejecting untrusted/malicious remote pipes.
                    var (_, isProtectedInfra) = ExtractPrimaryUrlDomain(span);
                    if (!isProtectedInfra)
                    {
                        return true;
                    }
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
            return true;
        }

        return false;
    }

    private static bool HasUnmistakableProseCitationFraming(string normalizedLine, string withoutBackticks)
    {
        var firstMatch = SafeMatch(InlineBacktickSpanRegex, normalizedLine);
        if (firstMatch is not { Success: true } || firstMatch.Index <= 0)
        {
            return false;
        }

        var before = normalizedLine[..firstMatch.Index].Trim();
        if (SafeIsMatch(ShellFlagTokenRegex, before))
        {
            return false;
        }

        return SafeIsMatch(ProseCitationStartRegex, before) &&
               AlphaWordRegex.Count(before) >= 3 &&
               AlphaWordRegex.Count(withoutBackticks) >= 5 &&
               SafeIsMatch(ProseCitationFramingRegex, withoutBackticks);
    }

    private static string StripInvisibleAddress(string value)
    {
        var sb = new System.Text.StringBuilder(value.Length);
        foreach (var ch in value)
        {
            var category = char.GetUnicodeCategory(ch);
            if (category is System.Globalization.UnicodeCategory.Format or System.Globalization.UnicodeCategory.Control)
            {
                continue;
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    public static string? DetectStandaloneCryptoAddress(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return null;
        }

        var t = StripInvisibleAddress(candidate.Trim());
        if (t.Length < 26 || t.Length > 92 || t.Any(char.IsWhiteSpace))
        {
            return null;
        }

        if (EvmAddressRegex.IsMatch(t))
        {
            return "EVM";
        }

        if (BtcBech32Regex.IsMatch(t))
        {
            return "BTC-Bech32";
        }

        if (TronAddressRegex.IsMatch(t) && HasMixedBase58Entropy(t) && IsValidBase58Check(t, 0x41))
        {
            return "TRON";
        }

        if (BtcLegacyRegex.IsMatch(t) && HasMixedBase58Entropy(t) && IsValidBase58Check(t, 0x00, 0x05))
        {
            return "BTC-Legacy";
        }

        if (t.Length is >= 32 and <= 44 &&
            SolanaAddressRegex.IsMatch(t) &&
            HasMixedBase58Entropy(t) &&
            TryDecodeBase58(t, out var solanaBytes) &&
            solanaBytes.Length == 32)
        {
            return "SOL";
        }

        return null;
    }

    private const string Base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    private static bool TryDecodeBase58(string value, out byte[] decoded)
    {
        decoded = Array.Empty<byte>();
        if (string.IsNullOrEmpty(value) || value.Length > 64)
        {
            return false;
        }

        var leadingZeros = 0;
        while (leadingZeros < value.Length && value[leadingZeros] == '1')
        {
            leadingZeros++;
        }

        var size = (value.Length - leadingZeros) * 733 / 1000 + 1;
        Span<byte> buffer = stackalloc byte[size];
        buffer.Clear();

        var length = 0;
        for (var i = leadingZeros; i < value.Length; i++)
        {
            var digit = Base58Alphabet.IndexOf(value[i]);
            if (digit < 0)
            {
                return false;
            }

            var carry = digit;
            var j = 0;
            for (var k = size - 1; (carry != 0 || j < length) && k >= 0; k--, j++)
            {
                carry += 58 * buffer[k];
                buffer[k] = (byte)(carry % 256);
                carry /= 256;
            }

            length = j;
        }

        var firstNonZero = size - length;
        while (firstNonZero < size && buffer[firstNonZero] == 0)
        {
            firstNonZero++;
        }

        var result = new byte[leadingZeros + (size - firstNonZero)];
        buffer[firstNonZero..size].CopyTo(result.AsSpan(leadingZeros));
        decoded = result;
        return true;
    }

    private static bool IsValidBase58Check(string value, byte expectedVersion1, byte? expectedVersion2 = null)
    {
        if (!TryDecodeBase58(value, out var decoded) || decoded.Length != 25)
        {
            return false;
        }

        var version = decoded[0];
        if (version != expectedVersion1 && (!expectedVersion2.HasValue || version != expectedVersion2.Value))
        {
            return false;
        }

        Span<byte> hash1 = stackalloc byte[32];
        Span<byte> hash2 = stackalloc byte[32];
        SHA256.HashData(decoded.AsSpan(0, 21), hash1);
        SHA256.HashData(hash1, hash2);
        return hash2[..4].SequenceEqual(decoded.AsSpan(21, 4));
    }

    private static bool HasMixedBase58Entropy(string value)
    {
        bool hasDigit = false, hasUpper = false, hasLower = false;
        foreach (var ch in value)
        {
            if (char.IsDigit(ch)) hasDigit = true;
            else if (char.IsUpper(ch)) hasUpper = true;
            else if (char.IsLower(ch)) hasLower = true;
            if (hasDigit && hasUpper && hasLower) return true;
        }
        return false;
    }

    private static bool IsSinglePlainUrl(string trimmed)
    {
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            return false;
        }

        if (!trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        foreach (var ch in trimmed)
        {
            if (char.IsWhiteSpace(ch))
            {
                return false;
            }
        }

        return Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) &&
               (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) &&
               !string.IsNullOrWhiteSpace(uri.Host);
    }

    private static bool HasCommandToken(string spaced, string name)
    {
        foreach (var candidate in new[] { name + ".exe", name })
        {
            var search = 0;
            while ((search = spaced.IndexOf(candidate, search, StringComparison.Ordinal)) >= 0)
            {
                var beforeOk = search == 0 ||
                               !(char.IsLetterOrDigit(spaced[search - 1]) || spaced[search - 1] is '_' or '-');
                var end = search + candidate.Length;
                var afterOk = end == spaced.Length ||
                              char.IsWhiteSpace(spaced[end]) ||
                              spaced[end] is '"' or '\'' or ')' or ';' or '|' or '&';
                if (beforeOk && afterOk)
                {
                    return true;
                }

                search += candidate.Length;
            }
        }

        return false;
    }

    private static bool IsHardClickFixLureCommand(string raw, string normalizedLower)
    {
        var spaced = Regex.Replace(normalizedLower, @"\s+", " ", RegexOptions.None, RegexTimeout).Trim();
        var hasHttp = spaced.Contains("http://", StringComparison.Ordinal) || spaced.Contains("https://", StringComparison.Ordinal);
        var hasEncodedCommand = CommandDeobfuscator.HasEncodedCommandOption(spaced);
        var hasIexToken = Regex.IsMatch(spaced, @"(?:^|[;&|(\s'""])iex(?:\s|\(|\)|['"");|&]|$)", RegexOptions.None, RegexTimeout);
        var hasPowerShell = HasCommandToken(spaced, "powershell") || HasCommandToken(spaced, "pwsh");

        // Classic ClickFix whitespace-padded CAPTCHA comment hiding the payload in Win+R
        if (HiddenWhitespaceLureRegex.IsMatch(raw) &&
            (hasPowerShell ||
             HasCommandToken(spaced, "mshta") ||
             HasCommandToken(spaced, "cmd") ||
             HasCommandToken(spaced, "curl") ||
             HasCommandToken(spaced, "wget") ||
             hasHttp))
        {
            return true;
        }

        // Hidden PowerShell window + remote fetch, encoded command, or expression execution
        var isPowerShellHidden =
            hasPowerShell &&
            (spaced.Contains("-w hidden", StringComparison.Ordinal) ||
             spaced.Contains("-windowstyle hidden", StringComparison.Ordinal) ||
             spaced.Contains("-w 1", StringComparison.Ordinal) ||
             spaced.Contains("-window hidden", StringComparison.Ordinal));
        if (isPowerShellHidden &&
            (hasHttp ||
             hasEncodedCommand ||
             hasIexToken ||
             spaced.Contains("-enc", StringComparison.Ordinal) ||
             spaced.Contains("-ec ", StringComparison.Ordinal) ||
             spaced.Contains("/enc", StringComparison.Ordinal) ||
             spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
             spaced.Contains("irm ", StringComparison.Ordinal) ||
             spaced.Contains("iwr ", StringComparison.Ordinal) ||
             spaced.Contains("frombase64string", StringComparison.Ordinal) ||
             spaced.Contains("downloadstring", StringComparison.Ordinal)))
        {
            return true;
        }

        // Encoded PowerShell (any supported -e/-ec/-en/-enco/-EncodedCommand abbreviation)
        // whose decoded payload performs expression execution or downloads remote code.
        if (hasEncodedCommand &&
            hasPowerShell &&
            (hasIexToken ||
             spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
             spaced.Contains("downloadstring", StringComparison.Ordinal) ||
             spaced.Contains("frombase64", StringComparison.Ordinal) ||
             spaced.Contains("net.webclient", StringComparison.Ordinal) ||
             spaced.Contains("start-bitstransfer", StringComparison.Ordinal) ||
             spaced.Contains("invoke-webrequest", StringComparison.Ordinal) ||
             hasHttp))
        {
            return true;
        }

        // PowerShell -EncodedCommand (any -e/-ec/-en/-enco/-EncodedCommand abbreviation) copied
        // to the clipboard is a high-risk ClickFix carrier regardless of hidden-window flags.
        if (hasEncodedCommand && hasPowerShell)
        {
            return true;
        }

        // PowerShell -FromBase64String payloads that feed Invoke-Expression / scriptblock execution.
        if ((spaced.Contains("frombase64string", StringComparison.Ordinal) || spaced.Contains("frombase64", StringComparison.Ordinal)) &&
            (hasIexToken ||
             spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
             spaced.Contains("scriptblock", StringComparison.Ordinal) ||
             spaced.Contains("invokecommand", StringComparison.Ordinal)))
        {
            return true;
        }

        // Direct WebClient.DownloadString(...) | iex (rare in legitimate CLI installers, very common in malware)
        if (spaced.Contains("downloadstring(", StringComparison.Ordinal) &&
            (spaced.Contains("| iex", StringComparison.Ordinal) ||
             spaced.Contains("|iex", StringComparison.Ordinal) ||
             spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
             hasIexToken) &&
            hasHttp)
        {
            return true;
        }

        // Direct mshta remote / script URL / local .hta execution (very common ClickFix payload)
        if (HasCommandToken(spaced, "mshta") &&
            (hasHttp ||
             spaced.Contains("vbscript:", StringComparison.Ordinal) ||
             spaced.Contains("javascript:", StringComparison.Ordinal) ||
             spaced.Contains(".hta", StringComparison.Ordinal)))
        {
            return true;
        }

        // rundll32 high-risk script/URL/inf execution forms
        if (HasCommandToken(spaced, "rundll32") &&
            (spaced.Contains("javascript:", StringComparison.Ordinal) ||
             spaced.Contains("advpack.dll,launchinfsection", StringComparison.Ordinal) ||
             spaced.Contains("shell32.dll,shellexec_rundll", StringComparison.Ordinal) ||
             (spaced.Contains("url.dll,fileprotocolhandler", StringComparison.Ordinal) && hasHttp)))
        {
            return true;
        }

        // certutil -urlcache -f http... (LOLBin downloader)
        if (HasCommandToken(spaced, "certutil") &&
            spaced.Contains("urlcache", StringComparison.Ordinal) &&
            hasHttp)
        {
            return true;
        }

        return false;
    }

    private static bool IsHiddenOrEncodedPowerShell(string normalizedLower) =>
        normalizedLower.Contains("-w hidden", StringComparison.Ordinal) ||
        normalizedLower.Contains("-windowstyle hidden", StringComparison.Ordinal) ||
        normalizedLower.Contains("-w 1", StringComparison.Ordinal) ||
        normalizedLower.Contains("-window hidden", StringComparison.Ordinal) ||
        normalizedLower.Contains("frombase64string", StringComparison.Ordinal) ||
        CommandDeobfuscator.HasEncodedCommandOption(normalizedLower);

    private static bool IsRemoteInstallPipeCommand(string normalizedLower, out bool usesInsecureHttp)
    {
        usesInsecureHttp = false;
        var spaced = Regex.Replace(normalizedLower, @"\s+", " ", RegexOptions.None, RegexTimeout).Trim();
        var hasPlainHttp = spaced.Contains("http://", StringComparison.Ordinal);
        var hasHttps = spaced.Contains("https://", StringComparison.Ordinal);
        if (!hasPlainHttp && !hasHttps)
        {
            return false;
        }

        // PowerShell download-and-execute chain without an explicit hidden/encoded prefix.
        var isPsDownload = CommandDeobfuscator.HasPowerShellWebCmdlet(spaced);
        var isExpressionExec = spaced.Contains("| iex", StringComparison.Ordinal) ||
                               spaced.Contains("|iex", StringComparison.Ordinal) ||
                               spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
                               Regex.IsMatch(spaced, @"(?:^|[;&|(\s'""])iex(?:\s|\(|\)|['"");|&]|$)", RegexOptions.None, RegexTimeout);
        if (isPsDownload && isExpressionExec)
        {
            usesInsecureHttp = hasPlainHttp;
            return true;
        }

        // Remote script piped into a shell: curl/wget ... | sh/bash, curl ... | /bin/bash,
        // sudo/env/zsh variants, shell command substitution: bash -c "$(curl ...)",
        // or download-then-execute chains: curl ... -o f && sh f / wget ... && bash f.
        var isPosixDownload =
            ContainsCommandToken(spaced, "curl") ||
            ContainsCommandToken(spaced, "wget");
        var pipesToShell = HasShellPipelineTarget(spaced) ||
                           HasShellCommandSubstitution(spaced) ||
                           HasDownloadThenExecuteChain(spaced);
        if (isPosixDownload && pipesToShell)
        {
            usesInsecureHttp = hasPlainHttp;
            return true;
        }

        return false;
    }

    private static readonly Regex DownloadThenExecuteChainRegex = new(
        @"(?i)(?:&&|;)\s*(?:(?:sudo|env)\s+)*(?:/[^\s;&|]*/)?(?:sh|bash|zsh|dash|ksh|fish|python[23]?|node|perl|ruby|php|chmod\s+\+x)\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static bool HasDownloadThenExecuteChain(string spaced) =>
        SafeIsMatch(DownloadThenExecuteChainRegex, spaced);

    private static readonly string[] PipeTargetExecutableNames =
    [
        "sh", "bash", "zsh", "dash", "ksh", "fish", "ash",
        "python", "python2", "python3", "py", "perl", "ruby", "php", "node", "lua", "deno", "bun",
    ];
    private static readonly string[] ShellWrapperNames =
    [
        "sudo", "doas", "pkexec", "runuser", "env", "command", "exec", "nohup",
        "time", "timeout", "nice", "setsid", "ionice", "stdbuf", "chrt", "taskset", "busybox",
    ];

    // Options of shell wrappers that consume the following token as their argument
    // (e.g. `sudo -u root bash`, `env -u FOO bash`, `nice -n 10 bash`, `timeout -s KILL 10 bash`).
    // Note: segment is lowercased before scanning, so flags like `-e` (sudo -E) and `-i` (env -i)
    // must NOT be treated as value-taking options.
    private static readonly HashSet<string> ShellWrapperOptionsWithArguments = new(StringComparer.OrdinalIgnoreCase)
    {
        "-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt", "-c", "--close-from",
        "-d", "--chdir", "-r", "--role", "-t", "--type", "--other-user", "--command-timeout",
        "--chroot", "--unset", "-a", "-f", "--format", "-o", "--output",
        "-n", "--adjustment", "-k", "--kill-after", "-s", "--signal",
        "--class", "--classdata", "--cpu-list", "--input", "--error",
    };

    private static bool ContainsCommandToken(string spaced, string name)
    {
        foreach (var candidate in new[] { name, name + ".exe" })
        {
            var search = 0;
            while ((search = spaced.IndexOf(candidate, search, StringComparison.Ordinal)) >= 0)
            {
                var beforeOk = search == 0 ||
                               !(char.IsLetterOrDigit(spaced[search - 1]) || spaced[search - 1] is '_' or '-');
                var end = search + candidate.Length;
                var afterOk = end == spaced.Length || char.IsWhiteSpace(spaced[end]);
                if (beforeOk && afterOk)
                {
                    return true;
                }

                search += candidate.Length;
            }
        }

        return false;
    }

    private static bool HasShellPipelineTarget(string spaced)
    {
        var search = 0;
        while ((search = spaced.IndexOf('|', search)) >= 0)
        {
            var pos = search + 1;
            while (pos < spaced.Length && spaced[pos] is '|' or '&')
            {
                pos++;
            }

            if (pos < spaced.Length && SegmentStartsWithShell(spaced[pos..Math.Min(spaced.Length, pos + 180)]))
            {
                return true;
            }

            search++;
        }

        return false;
    }

    private static bool SegmentStartsWithShell(string segment)
    {
        var pos = 0;
        var skipNextOptionValue = false;
        var skipNextWrapperPositional = false;
        var inWrapper = false;
        for (var tokenIndex = 0; tokenIndex < 12 && pos < segment.Length; tokenIndex++)
        {
            while (pos < segment.Length && char.IsWhiteSpace(segment[pos]))
            {
                pos++;
            }

            if (pos >= segment.Length || segment[pos] is ';' or '|' or '&')
            {
                return false;
            }

            var start = pos;
            while (pos < segment.Length && !char.IsWhiteSpace(segment[pos]) && segment[pos] is not (';' or '|' or '&'))
            {
                pos++;
            }

            var token = segment[start..pos].Trim('"', '\'', '(', ')', '`');
            if (token.Length == 0 || IsEnvironmentAssignment(token))
            {
                continue;
            }

            if (skipNextOptionValue)
            {
                skipNextOptionValue = false;
                continue;
            }

            var baseName = token.Replace('\\', '/');
            var slash = baseName.LastIndexOf('/');
            if (slash >= 0)
            {
                baseName = baseName[(slash + 1)..];
            }

            if (baseName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                baseName = baseName[..^4];
            }

            if (token[0] == '-')
            {
                if (!inWrapper)
                {
                    return false;
                }

                if (ShellWrapperOptionsWithArguments.Contains(token))
                {
                    skipNextOptionValue = true;
                }

                continue;
            }

            if (skipNextWrapperPositional)
            {
                skipNextWrapperPositional = false;
                continue;
            }

            if (Array.Exists(ShellWrapperNames, wrapper => string.Equals(wrapper, baseName, StringComparison.OrdinalIgnoreCase)))
            {
                inWrapper = true;
                if (string.Equals(baseName, "timeout", StringComparison.OrdinalIgnoreCase))
                {
                    skipNextWrapperPositional = true;
                }

                continue;
            }

            if (!Array.Exists(PipeTargetExecutableNames, shell => string.Equals(shell, baseName, StringComparison.OrdinalIgnoreCase)))
            {
                return false;
            }

            // Exempt benign JSON pretty-printer pipes: `curl ... | python3 -m json.tool`
            if (baseName is "python" or "python2" or "python3" or "py")
            {
                var rest = segment[pos..].TrimStart();
                if (rest.StartsWith("-m ", StringComparison.OrdinalIgnoreCase) ||
                    rest.StartsWith("-m\t", StringComparison.OrdinalIgnoreCase))
                {
                    var modulePart = rest[2..].TrimStart();
                    if (modulePart.Equals("json.tool", StringComparison.OrdinalIgnoreCase) ||
                        (modulePart.StartsWith("json.tool", StringComparison.OrdinalIgnoreCase) &&
                         modulePart.Length > "json.tool".Length &&
                         (char.IsWhiteSpace(modulePart["json.tool".Length]) || modulePart["json.tool".Length] is ';' or '|' or '&')))
                    {
                        return false;
                    }
                }
            }

            return true;
        }

        return false;
    }

    private static bool IsEnvironmentAssignment(string token)
    {
        var equals = token.IndexOf('=', StringComparison.Ordinal);
        if (equals <= 0)
        {
            return false;
        }

        for (var i = 0; i < equals; i++)
        {
            var ch = token[i];
            if (!(char.IsLetterOrDigit(ch) || ch == '_') || (i == 0 && char.IsDigit(ch)))
            {
                return false;
            }
        }

        return true;
    }

    private static bool HasShellCommandSubstitution(string spaced)
    {
        foreach (var marker in new[] { "$(", "<(" })
        {
            var search = 0;
            while ((search = spaced.IndexOf(marker, search, StringComparison.Ordinal)) >= 0)
            {
                var prefixStart = Math.Max(0, search - 120);
                var prefix = spaced[prefixStart..search];
                if (ContainsShellInvocationToken(prefix))
                {
                    var innerEnd = Math.Min(spaced.Length, search + marker.Length + 180);
                    var inner = spaced[(search + marker.Length)..innerEnd];
                    if (ContainsCommandToken(inner, "curl") || ContainsCommandToken(inner, "wget"))
                    {
                        return true;
                    }
                }

                search += marker.Length;
            }
        }

        return false;
    }

    private static bool ContainsShellInvocationToken(string prefix)
    {
        foreach (var name in new[] { "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "eval", "source" })
        {
            var search = 0;
            while ((search = prefix.IndexOf(name, search, StringComparison.Ordinal)) >= 0)
            {
                var beforeOk = search == 0 ||
                               !(char.IsLetterOrDigit(prefix[search - 1]) || prefix[search - 1] is '_' or '-');
                var end = search + name.Length;
                var afterOk = end < prefix.Length &&
                              (char.IsWhiteSpace(prefix[end]) || prefix[end] is '(' or '"' or '\'');
                if (beforeOk && afterOk)
                {
                    return true;
                }

                search += name.Length;
            }
        }

        return false;
    }

    /// <summary>
    /// Reads the current OS clipboard text across Windows, macOS, and Linux without requiring UI threads.
    /// </summary>
    public static string? TryReadOsClipboardText()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                return TryReadWindowsClipboardText();
            }

            if (OperatingSystem.IsMacOS())
            {
                return TryRunClipboardTool("pbpaste", string.Empty);
            }

            if (OperatingSystem.IsLinux())
            {
                return TryRunClipboardTool("wl-paste", "--no-newline")
                    ?? TryRunClipboardTool("xclip", "-o -selection clipboard")
                    ?? TryRunClipboardTool("xsel", "-ob");
            }
        }
        catch
        {
            // Best-effort OS clipboard read
        }

        return null;
    }

    /// <summary>
    /// Clears the current OS clipboard across Windows, macOS, and Linux.
    /// </summary>
    public static bool TryClearOsClipboard()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                return TryClearWindowsClipboard();
            }

            if (OperatingSystem.IsMacOS())
            {
                return TryRunClipboardWriteTool("pbcopy", string.Empty, string.Empty);
            }

            if (OperatingSystem.IsLinux())
            {
                return TryRunClipboardWriteTool("wl-copy", "--clear", string.Empty)
                    || TryRunClipboardWriteTool("xclip", "-selection clipboard", string.Empty)
                    || TryRunClipboardWriteTool("xsel", "-bc", string.Empty);
            }
        }
        catch
        {
            // Best-effort clear
        }

        return false;
    }

    public static uint GetWindowsClipboardSequenceNumber()
    {
        return OperatingSystem.IsWindows() ? NativeMethods.GetClipboardSequenceNumber() : 0u;
    }

    /// <summary>
    /// Reads macOS <c>NSPasteboard.generalPasteboard.changeCount</c> via Objective-C runtime
    /// with zero subprocess spawns. Returns -1 on non-macOS platforms or on error.
    /// </summary>
    public static long GetMacOsClipboardChangeCount()
    {
        if (!OperatingSystem.IsMacOS())
        {
            return -1;
        }

        try
        {
            var nsPasteboardClass = MacNativeMethods.objc_getClass("NSPasteboard\0"u8.ToArray());
            if (nsPasteboardClass == IntPtr.Zero)
            {
                return -1;
            }

            var generalSel = MacNativeMethods.sel_registerName("generalPasteboard\0"u8.ToArray());
            var changeCountSel = MacNativeMethods.sel_registerName("changeCount\0"u8.ToArray());
            if (generalSel == IntPtr.Zero || changeCountSel == IntPtr.Zero)
            {
                return -1;
            }

            var pasteboard = MacNativeMethods.objc_msgSend_IntPtr(nsPasteboardClass, generalSel);
            if (pasteboard == IntPtr.Zero)
            {
                return -1;
            }

            return MacNativeMethods.objc_msgSend_nint(pasteboard, changeCountSel);
        }
        catch
        {
            return -1;
        }
    }

    [SupportedOSPlatform("windows")]
    private static string? TryReadWindowsClipboardText()
    {
        const uint cfUnicodeText = 13;
        if (!NativeMethods.IsClipboardFormatAvailable(cfUnicodeText))
        {
            return null;
        }

        if (!NativeMethods.OpenClipboard(IntPtr.Zero))
        {
            return null;
        }

        try
        {
            var handle = NativeMethods.GetClipboardData(cfUnicodeText);
            if (handle == IntPtr.Zero)
            {
                return null;
            }

            var ptr = NativeMethods.GlobalLock(handle);
            if (ptr == IntPtr.Zero)
            {
                return null;
            }

            try
            {
                var byteSize = NativeMethods.GlobalSize(handle);
                var maxBytes = (nuint)(MaxDeepScanLength + 2048) * 2;
                if (byteSize == 0)
                {
                    return null;
                }

                if (byteSize > maxBytes)
                {
                    var maxChars = (int)(maxBytes / 2);
                    var bounded = Marshal.PtrToStringUni(ptr, maxChars);
                    var nul = bounded.IndexOf('\0');
                    return nul >= 0 ? bounded[..nul] : bounded;
                }

                return Marshal.PtrToStringUni(ptr);
            }
            finally
            {
                NativeMethods.GlobalUnlock(handle);
            }
        }
        finally
        {
            NativeMethods.CloseClipboard();
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool TryClearWindowsClipboard()
    {
        if (!NativeMethods.OpenClipboard(IntPtr.Zero))
        {
            return false;
        }

        try
        {
            return NativeMethods.EmptyClipboard();
        }
        finally
        {
            NativeMethods.CloseClipboard();
        }
    }

    private static string? TryRunClipboardTool(string fileName, string arguments)
    {
        try
        {
            using var proc = new Process();
            proc.StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            if (!proc.Start()) return null;
            var stderrTask = ReadBoundedAsync(proc.StandardError, 8192);
            var stdoutTask = ReadBoundedAsync(proc.StandardOutput, MaxDeepScanLength);
            if (!proc.WaitForExit(1500))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch
                {
                }

                return null;
            }

            if (proc.ExitCode != 0)
            {
                return null;
            }

            _ = stderrTask.Wait(250);
            return stdoutTask.Wait(250) ? stdoutTask.Result : null;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<string> ReadBoundedAsync(StreamReader reader, int maxChars)
    {
        var sb = new StringBuilder(Math.Min(maxChars, 4096));
        var buffer = new char[4096];
        // Always drain remaining stdout past maxChars so clipboard tools (pbpaste/wl-paste/xclip)
        // never deadlock on a full pipe and trigger a false timeout / null return.
        while (true)
        {
            var read = await reader.ReadAsync(buffer.AsMemory()).ConfigureAwait(false);
            if (read <= 0)
            {
                break;
            }

            var remaining = maxChars - sb.Length;
            if (remaining > 0)
            {
                sb.Append(buffer, 0, Math.Min(read, remaining));
            }
        }

        return sb.ToString();
    }

    private static bool TryRunClipboardWriteTool(string fileName, string arguments, string stdinText)
    {
        try
        {
            using var proc = new Process();
            proc.StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            if (!proc.Start()) return false;
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            proc.StandardInput.Write(stdinText);
            proc.StandardInput.Close();
            if (!proc.WaitForExit(1500))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch
                {
                }

                return false;
            }

            _ = stdoutTask.Wait(250);
            _ = stderrTask.Wait(250);
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static class NativeMethods
    {
        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool OpenClipboard(IntPtr hWndNewOwner);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseClipboard();

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool EmptyClipboard();

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool IsClipboardFormatAvailable(uint format);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr GetClipboardData(uint uFormat);

        [DllImport("user32.dll")]
        public static extern uint GetClipboardSequenceNumber();

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr GlobalLock(IntPtr hMem);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern nuint GlobalSize(IntPtr hMem);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GlobalUnlock(IntPtr hMem);
    }

    private static class MacNativeMethods
    {
        [DllImport("/usr/lib/libobjc.A.dylib", EntryPoint = "objc_getClass")]
        public static extern IntPtr objc_getClass(byte[] name);

        [DllImport("/usr/lib/libobjc.A.dylib", EntryPoint = "sel_registerName")]
        public static extern IntPtr sel_registerName(byte[] name);

        [DllImport("/usr/lib/libobjc.A.dylib", EntryPoint = "objc_msgSend")]
        public static extern IntPtr objc_msgSend_IntPtr(IntPtr receiver, IntPtr selector);

        [DllImport("/usr/lib/libobjc.A.dylib", EntryPoint = "objc_msgSend")]
        public static extern nint objc_msgSend_nint(IntPtr receiver, IntPtr selector);
    }
}
