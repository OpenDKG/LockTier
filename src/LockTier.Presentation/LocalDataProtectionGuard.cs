// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public sealed record DataProtectionFinding(
    string SecretType,
    string Severity,
    string MaskedPreview,
    string Location,
    string Summary);

public sealed record BreachExposureResult(
    bool Checked,
    bool IsExposed,
    int BreachCount,
    string Message);

/// <summary>
/// Local-first Data Protection (DLP &amp; Secret Guard) for LockTier.
/// 1. Detects exposed API keys, private keys, tokens, and sensitive credential exfiltration locally.
///    Never stores or displays raw secrets (strict masked previews only).
/// 2. Scans local project/workspace folders for exposed secrets or unignored .env files before upload/AI sharing.
/// 3. Performs privacy-preserving k-anonymity password breach checks against HIBP (sends ONLY the first 5 SHA-1 hex chars).
/// </summary>
public static class LocalDataProtectionGuard
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(500);

    private static readonly (string Name, string Severity, Regex Pattern)[] SecretPatterns =
    [
        ("PEM Private Key", "critical", new Regex(@"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----", RegexOptions.Compiled, RegexTimeout)),
        ("PGP Private Key Block", "critical", new Regex(@"-----BEGIN PGP PRIVATE KEY BLOCK-----", RegexOptions.Compiled, RegexTimeout)),
        ("PuTTY Private Key", "critical", new Regex(@"PuTTY-User-Key-File-\d+:", RegexOptions.Compiled, RegexTimeout)),
        ("OpenAI / Anthropic API Key", "critical", new Regex(@"\bsk-(?:proj-|ant-api\d{2}-)?[A-Za-z0-9_-]{24,}\b", RegexOptions.NonBacktracking, RegexTimeout)),
        ("Stripe Live Secret Key", "critical", new Regex(@"(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{20,}(?![A-Za-z0-9])", RegexOptions.Compiled, RegexTimeout)),
        ("Stripe Webhook Secret", "critical", new Regex(@"\bwhsec_[A-Za-z0-9]{32,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("GitHub Personal Access Token", "critical", new Regex(@"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b", RegexOptions.Compiled, RegexTimeout)),
        ("npm Access Token", "critical", new Regex(@"\bnpm_[A-Za-z0-9]{36}\b", RegexOptions.Compiled, RegexTimeout)),
        ("PyPI API Token", "critical", new Regex(@"\bpypi-[A-Za-z0-9_-]{40,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("GitLab Personal Access Token", "critical", new Regex(@"\bglpat-[A-Za-z0-9_-]{20,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("Hugging Face Token", "critical", new Regex(@"\bhf_[A-Za-z0-9]{20,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("Azure Storage Account Key", "critical", new Regex(@"(?i)\bAccountKey\s*=\s*[A-Za-z0-9+/]{40,}={0,2}", RegexOptions.Compiled, RegexTimeout)),
        ("AWS Access Key ID", "high", new Regex(@"\bAKIA[0-9A-Z]{16}\b", RegexOptions.Compiled, RegexTimeout)),
        ("AWS Secret Access Key", "critical", new Regex(@"(?i)\baws_secret_access_key\s*[:=]\s*['""]?[A-Za-z0-9/+=]{40}['""]?", RegexOptions.Compiled, RegexTimeout)),
        ("Slack Token", "high", new Regex(@"\bxox[baprs]-[0-9A-Za-z-]{12,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("Google API Key", "high", new Regex(@"\bAIza[0-9A-Za-z_-]{35}\b", RegexOptions.Compiled, RegexTimeout)),
        ("OpenDKG Access Token", "high", new Regex(@"\bopd_[A-Za-z0-9_-]{16,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("Telegram Bot Token", "high", new Regex(@"\b\d{8,11}:AA[A-Za-z0-9_-]{33}\b", RegexOptions.NonBacktracking, RegexTimeout)),
        ("JWT Token", "high", new Regex(@"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("Database Connection String", "critical", new Regex(@"(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|rediss?|amqp|mssql)://[^:\s/'""`,}\]]+:[^@\s'""`,}\]]{4,}@[^\s'""`,}\]]+", RegexOptions.Compiled, RegexTimeout)),
        ("Authorization Bearer Token", "high", new Regex(@"(?i)\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._-]{20,}", RegexOptions.Compiled, RegexTimeout)),
        ("Hardcoded Password / Secret", "high", new Regex(@"(?i)\b(?:DB_PASSWORD|DATABASE_PASSWORD|API_SECRET|CLIENT_SECRET|JWT_SECRET|APP_SECRET)\s*[:=]\s*['""]?[^\s'""#]{8,}['""]?", RegexOptions.NonBacktracking, RegexTimeout)),
    ];

    private static readonly Regex HttpExfilToolRegex = new(
        @"(?:^|[\s;|&(])(?:[^\s;|&(]*[/\\])?(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm)(?:\.exe)?(?=\s|\(|$)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DirectExfilToolRegex = new(
        @"(?:^|[\s;|&(])(?:[^\s;|&(]*[/\\])?(?:scp|sftp|rsync|socat|nc|ncat|netcat)(?:\.exe)?(?=\s|$)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex ExfilPipeToolRegex = new(
        @"\|\s*(?:[^\s;|&(]*[/\\])?(?:nc|ncat|netcat|socat|curl)(?:\.exe)?\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly string[] ExfilUploadIndicators =
    [
        " -d ", " -d@", " --data", " --form", " --upload-file",
        "-body", "-infile", " -method post", " -method put", " -x post", " -x put",
        "post-file", "post-data", "upload",
    ];

    private static readonly string[] SensitiveTargetNeedles =
    [
        ".aws/credentials", @".aws\credentials",
        ".kube/config", @".kube\config",
        "login data", "exodus.wallet", "metamask",
        "/etc/kubernetes/admin.conf", "etc/kubernetes/admin.conf",
        "/etc/kubernetes/super-admin.conf", "etc/kubernetes/super-admin.conf",
        "/etc/kubernetes/controller-manager.conf", "etc/kubernetes/controller-manager.conf",
        "/etc/kubernetes/scheduler.conf", "etc/kubernetes/scheduler.conf",
    ];

    private static readonly Regex SensitivePrivateSshKeyRegex = new(
        @"(?:^|[\s/\\='""<:@])(?:id_rsa|id_ed25519|id_ecdsa|id_dsa)(?!\.pub\b)(?=$|[\s'""|;&)>,])",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex ShellChainOrRedirectDlpRegex = new(
        @"[;|&`<>]|\$\(|\r|\n",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex SshIdentityFlagArgRegex = new(
        @"(?<=\s)-i\s+(?:'[^']+'|""[^""]+""|[^\s;|&]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex AgentTranscriptPathRegex = new(
        @"(?:\.claude[/\\]projects(?:[/\\]|$|\s|['""|;&)>])|\.codex[/\\]sessions(?:[/\\]|$|\s|['""|;&)>])|\.gemini[/\\]antigravity[/\\]brain(?:[/\\]|$|\s|['""|;&)>])|(?:^|[\s/\\='""<:@])agent-evidence\.jsonl(?=$|[\s'""|;&)>]))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex TranscriptArchiveToolRegex = new(
        @"(?:^|[\s;|&(])(?:[^\s;|&(]*[/\\])?(?:zip(?:\.exe)?\b|7z(?:\.exe)?\s+a\b|compress-archive\b|tar(?:\.exe)?\s+(?:--create|-?[a-z]*c[a-z]*)\b)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly string[] ScriptHttpEgressNeedles =
    [
        "requests.post", "requests.put", "urllib.request", "http.client", "httpx.post", "fetch(", "axios.post",
    ];

    private static readonly Regex SensitiveEnvTokenRegex = new(
        @"(?:^|[\s/\\=@:'""<|;&(])\.env(?:\.(?:local|production|prod|dev|development|staging|secret|secrets|test))?(?=$|[\s'""|;&)>,])",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly HashSet<string> SkippedDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", "node_modules", "bin", "obj", "target", "dist", "build", ".venv", "venv", ".vs", ".idea", "packages",
    };

    private static readonly HashSet<string> SkippedBinaryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".pdb", ".so", ".dylib", ".a", ".lib", ".o", ".obj", ".wasm", ".bin", ".dat",
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svg", ".tiff",
        ".pdf", ".zip", ".gz", ".tar", ".tgz", ".7z", ".rar", ".xz", ".bz2", ".nupkg", ".snupkg", ".jar", ".class", ".pyc",
        ".woff", ".woff2", ".ttf", ".otf", ".eot",
        ".mp3", ".mp4", ".wav", ".avi", ".mov", ".mkv", ".webm", ".flac",
        ".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm", ".quar",
    };

    private static bool IsLikelyBinary(byte[] bytes)
    {
        var probe = Math.Min(bytes.Length, 512);
        for (var i = 0; i < probe; i++)
        {
            if (bytes[i] == 0)
            {
                return true;
            }
        }

        return false;
    }

    public static string MaskSecret(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length <= 8)
        {
            return "[REDACTED]";
        }

        if (raw.StartsWith("-----BEGIN", StringComparison.Ordinal))
        {
            return "-----BEGIN … PRIVATE KEY-----";
        }

        return $"{raw[..4]}…{raw[^2..]}";
    }

    public static string StripInvisibleCharacters(string content)
    {
        if (string.IsNullOrEmpty(content))
        {
            return content;
        }

        StringBuilder? sb = null;
        for (var i = 0; i < content.Length; i++)
        {
            var ch = content[i];
            // Strip Unicode Tag block surrogate pairs (U+E0000..U+E007F)
            if (char.IsHighSurrogate(ch) && i + 1 < content.Length && char.IsLowSurrogate(content[i + 1]))
            {
                var cp = char.ConvertToUtf32(ch, content[i + 1]);
                if (cp is >= 0xE0000 and <= 0xE007F)
                {
                    sb ??= new StringBuilder(content.Length).Append(content, 0, i);
                    i++;
                    continue;
                }
            }

            var invisible = ch is '\u034F' or '\u180E' or '\u00AD'
                || System.Globalization.CharUnicodeInfo.GetUnicodeCategory(ch) == System.Globalization.UnicodeCategory.Format;
            if (invisible)
            {
                sb ??= new StringBuilder(content.Length).Append(content, 0, i);
            }
            else
            {
                sb?.Append(ch);
            }
        }

        return sb is null ? content : sb.ToString();
    }

    private const int MaxScanTextLength = 1024 * 1024;

    public static IReadOnlyList<DataProtectionFinding> ScanText(string? content, string sourceLabel)
    {
        var findings = new List<DataProtectionFinding>();
        if (string.IsNullOrWhiteSpace(content))
        {
            return findings;
        }

        var bounded = content.Length > MaxScanTextLength ? content[..MaxScanTextLength] : content;
        var cleaned = StripInvisibleCharacters(bounded);
        var normalized = cleaned.Normalize(NormalizationForm.FormKC);
        var surfaces = string.Equals(normalized, bounded, StringComparison.Ordinal)
            ? new[] { bounded }
            : new[] { bounded, normalized };
        var seenTypes = new HashSet<string>(StringComparer.Ordinal);

        foreach (var surface in surfaces)
        {
            foreach (var (name, severity, regex) in SecretPatterns)
            {
                if (seenTypes.Contains(name))
                {
                    continue;
                }

                try
                {
                    foreach (Match match in regex.Matches(surface))
                    {
                        if (!match.Success) continue;
                        if (IsKnownPlaceholderOrDocExample(name, match.Value, surface, match.Index))
                        {
                            continue;
                        }

                        var masked = MaskSecret(match.Value);
                        findings.Add(new DataProtectionFinding(
                            name,
                            severity,
                            masked,
                            sourceLabel,
                            $"Exposed {name} ({masked}) detected in {sourceLabel}."));
                        seenTypes.Add(name);
                        break;
                    }
                }
                catch (RegexMatchTimeoutException)
                {
                    if (seenTypes.Add("RegexTimeout:" + name))
                    {
                        findings.Add(new DataProtectionFinding(
                            name,
                            "Warning",
                            "<scan-timeout>",
                            sourceLabel,
                            $"Secret pattern scan ({name}) timed out on {sourceLabel}; inspect manually."));
                    }
                }
            }
        }

        return findings;
    }

    /// <summary>
    /// Filters unambiguous documentation samples and placeholder values (K114/K117) so real
    /// developer READMEs, Docker Compose localhost files, and tutorial snippets do not trigger
    /// false-positive Critical alerts while keeping real secret detection intact.
    /// </summary>
    internal static bool IsKnownPlaceholderOrDocExample(string secretType, string rawMatch, string fullContent, int matchIndex)
    {
        if (string.IsNullOrWhiteSpace(rawMatch)) return true;

        // 1. Official public documentation examples (AWS docs, jwt.io sample)
        if (rawMatch.Equals("AKIAIOSFODNN7EXAMPLE", StringComparison.Ordinal) ||
            rawMatch.Contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", StringComparison.Ordinal) ||
            rawMatch.StartsWith("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkw", StringComparison.Ordinal))
        {
            return true;
        }

        // 2. Local-dev database connection strings (strictly host portion: localhost / 127.0.0.1 / example.com)
        if (string.Equals(secretType, "Database Connection String", StringComparison.Ordinal) &&
            IsLocalDevDatabaseHost(rawMatch))
        {
            return true;
        }

        // 2b. Exclude UUIDs and lowercase kebab-case slugs from bare `sk-` OpenAI/Anthropic matching
        //     (e.g. `sk-550e8400-e29b-41d4-a716-446655440000`, `sk-user-profile-settings-panel`).
        if (string.Equals(secretType, "OpenAI / Anthropic API Key", StringComparison.Ordinal) &&
            IsSkUuidOrKebabSlug(rawMatch))
        {
            return true;
        }

        // 3. Whole-body placeholder check: exempt vault aliases (lt_vault_<alias>), template
        //    variables (${VAR}, ${{VAR}}, {{VAR}}, <VAR>), and env-var references (process.env.VAR,
        //    os.getenv(...), os.environ[...], Environment.GetEnvironmentVariable(...), import.meta.env.*)
        //    ONLY when the ENTIRE raw secret value is the placeholder itself (preserving case and
        //    never allowing prefixed/concatenated real secrets like lt_vault_a_REAL_SECRET or
        //    ${a}REAL_SECRET${b}). Also exempt bodies consisting entirely of placeholder words,
        //    repeating filler characters ('x', '0', '*'), or trivial monotonic sequences.
        var rawSecretValue = ExtractRawSecretValue(secretType, rawMatch);
        var secretBody = ExtractSecretBody(secretType, rawMatch);
        if (IsVaultOrTemplatePlaceholder(rawSecretValue) || IsEntirelyPlaceholderBody(secretBody))
        {
            return true;
        }

        if (string.Equals(secretType, "Hardcoded Password / Secret", StringComparison.Ordinal))
        {
            if (IsTypeAnnotationOrEnvConfigCall(rawSecretValue))
            {
                return true;
            }

            var fullLineRhs = ExtractFullLineRhs(fullContent, matchIndex, rawMatch);
            if (fullLineRhs is not null &&
                (IsVaultOrTemplatePlaceholder(fullLineRhs) || IsTypeAnnotationOrEnvConfigCall(fullLineRhs)))
            {
                return true;
            }
        }

        // 4. PEM / PGP header mentioned inline in prose/docs (e.g. "files start with -----BEGIN PRIVATE KEY----- and end")
        //    A real key block always has the header alone on its own line. JSON API bodies encode that
        //    line break as a literal \n, so also require that no base64 key material follows a real or
        //    escaped line break; otherwise compact-JSON / prefixed PEM blocks are wrongly exempted.
        if (secretType is "PEM Private Key" or "PGP Private Key Block")
        {
            var lineStart = matchIndex == 0 ? 0 : fullContent.LastIndexOf('\n', matchIndex - 1) + 1;
            var before = fullContent.AsSpan(lineStart, matchIndex - lineStart).Trim();
            var afterStart = matchIndex + rawMatch.Length;
            if (StartsWithPemKeyMaterialAfterBreak(fullContent.AsSpan(afterStart)))
            {
                return false;
            }

            var lineEnd = fullContent.IndexOf('\n', afterStart);
            if (lineEnd < 0) lineEnd = fullContent.Length;
            var after = fullContent.AsSpan(afterStart, lineEnd - afterStart).Trim();
            var hasFollowingLine = lineEnd < fullContent.Length;

            if (before.Length > 0 || after.Length > 0 || !hasFollowingLine)
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsLocalDevDatabaseHost(string rawUri)
    {
        var schemeEnd = rawUri.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
        {
            return false;
        }

        var authorityStart = schemeEnd + 3;
        var authority = rawUri.AsSpan(authorityStart);
        var authorityEnd = authority.IndexOfAny(['/', '?', '#', '\\']);
        if (authorityEnd >= 0)
        {
            authority = authority[..authorityEnd];
        }

        var firstAt = authority.IndexOf('@');
        var lastAt = authority.LastIndexOf('@');
        // Fail closed when multiple '@' appear in the authority (e.g. appending "@localhost"
        // to a real DB URI without a path separator). RFC 3986 requires '@' in userinfo to be %40.
        if (firstAt < 0 || firstAt != lastAt || firstAt + 1 >= authority.Length)
        {
            return false;
        }

        var hostPart = authority[(firstAt + 1)..];
        if (hostPart.StartsWith("[", StringComparison.Ordinal))
        {
            var closeBracket = hostPart.IndexOf(']');
            if (closeBracket > 1)
            {
                hostPart = hostPart[1..closeBracket];
            }
        }
        else
        {
            var colonIdx = hostPart.IndexOf(':');
            if (colonIdx >= 0)
            {
                hostPart = hostPart[..colonIdx];
            }
        }

        var host = hostPart.ToString().Trim().ToLowerInvariant();
        if (host is "localhost" or "127.0.0.1" or "::1" or "example.com" ||
            host.EndsWith(".localhost", StringComparison.Ordinal) ||
            host.EndsWith(".example.com", StringComparison.Ordinal))
        {
            return true;
        }

        // Single-label local Docker Compose / Kubernetes service hostnames (strictly no dot).
        return !host.Contains('.', StringComparison.Ordinal) &&
               host is "db" or "postgres" or "redis" or "mysql" or "mongo" or "rabbitmq" or "cache";
    }

    private static string ExtractSecretBody(string secretType, string rawMatch)
    {
        var trimmed = rawMatch.Trim();

        if (string.Equals(secretType, "Database Connection String", StringComparison.Ordinal))
        {
            var schemeEnd = trimmed.IndexOf("://", StringComparison.Ordinal);
            if (schemeEnd >= 0)
            {
                var authority = trimmed.AsSpan(schemeEnd + 3);
                var authorityEnd = authority.IndexOfAny(['/', '?', '#', '\\']);
                if (authorityEnd >= 0)
                {
                    authority = authority[..authorityEnd];
                }

                var atIdx = authority.LastIndexOf('@');
                if (atIdx > 0)
                {
                    var userInfo = authority[..atIdx];
                    var colonIdx = userInfo.IndexOf(':');
                    if (colonIdx >= 0 && colonIdx + 1 < userInfo.Length)
                    {
                        return userInfo[(colonIdx + 1)..].ToString().Trim().ToLowerInvariant();
                    }
                }
            }
        }

        if (string.Equals(secretType, "Authorization Bearer Token", StringComparison.Ordinal))
        {
            var bearerIdx = trimmed.IndexOf("Bearer", StringComparison.OrdinalIgnoreCase);
            if (bearerIdx >= 0)
            {
                return trimmed[(bearerIdx + 6)..].Trim().ToLowerInvariant();
            }
        }

        if (secretType is "Hardcoded Password / Secret" or "AWS Secret Access Key" or "Azure Storage Account Key")
        {
            var sepIdx = trimmed.IndexOfAny(['=', ':']);
            if (sepIdx >= 0 && sepIdx + 1 < trimmed.Length)
            {
                return trimmed[(sepIdx + 1)..].Trim().Trim('"', '\'').ToLowerInvariant();
            }
        }

        var lower = trimmed.ToLowerInvariant();
        if (lower.StartsWith("sk-proj-", StringComparison.Ordinal)) return lower[8..];
        if (lower.StartsWith("sk-or-v", StringComparison.Ordinal))
        {
            var dash = lower.IndexOf('-', 7);
            if (dash >= 0 && dash + 1 < lower.Length) return lower[(dash + 1)..];
        }
        if (lower.StartsWith("sk-svcacct-", StringComparison.Ordinal)) return lower[11..];
        if (lower.StartsWith("sk-admin-", StringComparison.Ordinal)) return lower[9..];
        if (lower.StartsWith("sk-ant-api", StringComparison.Ordinal) || lower.StartsWith("sk-ant-admin", StringComparison.Ordinal))
        {
            var dash = lower.IndexOf('-', 10);
            if (dash >= 0 && dash + 1 < lower.Length) return lower[(dash + 1)..];
        }
        if (lower.StartsWith("sk_live_", StringComparison.Ordinal) || lower.StartsWith("rk_live_", StringComparison.Ordinal)) return lower[8..];
        if (lower.StartsWith("github_pat_", StringComparison.Ordinal)) return lower[11..];
        if (lower.StartsWith("whsec_", StringComparison.Ordinal)) return lower[6..];
        if (lower.StartsWith("glpat-", StringComparison.Ordinal)) return lower[6..];
        if (lower.StartsWith("pypi-", StringComparison.Ordinal)) return lower[5..];
        if (lower.StartsWith("akia", StringComparison.Ordinal)) return lower[4..];
        if (lower.StartsWith("aiza", StringComparison.Ordinal)) return lower[4..];
        if (lower.StartsWith("npm_", StringComparison.Ordinal) || lower.StartsWith("opd_", StringComparison.Ordinal)) return lower[4..];
        if (lower.StartsWith("hf_", StringComparison.Ordinal) || lower.StartsWith("sk-", StringComparison.Ordinal)) return lower[3..];
        if (lower.Length > 4 && lower.StartsWith("gh", StringComparison.Ordinal) && lower[3] == '_') return lower[4..];
        if (lower.Length > 5 && lower.StartsWith("xox", StringComparison.Ordinal) && lower[4] == '-') return lower[5..];
        if (string.Equals(secretType, "Telegram Bot Token", StringComparison.Ordinal))
        {
            var colonIdx = lower.IndexOf(":aa", StringComparison.Ordinal);
            if (colonIdx >= 0 && colonIdx + 3 < lower.Length) return lower[(colonIdx + 3)..];
        }

        return lower;
    }

    private static readonly string[] PlaceholderWords =
    [
        "exampleplaceholder", "placeholder", "development", "password", "changeme", "changeit",
        "redacted", "postgres", "database", "notareal", "example", "replace", "notreal", "fixture", "testing",
        "openai", "github", "stripe", "sample", "secret", "access", "client", "passwd", "insert",
        "qwerty", "bearer", "token", "value", "dummy", "yours", "enter", "local", "change", "slack",
        "test", "mock", "fake", "your", "here", "goes", "with", "pass", "user", "todo", "unit",
        "key", "api", "bot", "app", "jwt", "pwd", "not", "real", "dev", "put", "v1", "v2",
    ];

    private static readonly HashSet<string> StandaloneShortPlaceholderWords = new(StringComparer.Ordinal)
    {
        "me", "my", "db", "to", "of", "in",
    };

    private static readonly Regex UuidExactRegex = new(
        @"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex SkKebabSlugExactRegex = new(
        @"^[a-z0-9]+(?:-[a-z0-9]+)+$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex SkAntPrefixRegex = new(
        @"^sk-ant-(?:api|admin)\d{2}-",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex SkOrPrefixRegex = new(
        @"^sk-or-v\d+-",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex VaultAliasExactRegex = new(
        @"^lt_vault_[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex ProcessEnvExactRegex = new(
        @"^process\.env\.[A-Za-z_][A-Za-z0-9_]*$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex ImportMetaEnvExactRegex = new(
        @"^import\.meta\.env\.[A-Za-z_][A-Za-z0-9_]*$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex DollarBraceTemplateExactRegex = new(
        @"^\$\{[A-Za-z_][A-Za-z0-9_.:-]*\}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex GitHubActionsTemplateExactRegex = new(
        @"^\$\{\{\s*[A-Za-z_][A-Za-z0-9_.:-]*\s*\}\}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex MustacheTemplateExactRegex = new(
        @"^\{\{\s*[A-Za-z_][A-Za-z0-9_.:-]*\s*\}\}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex AngleTemplateExactRegex = new(
        @"^<[A-Za-z_][A-Za-z0-9_.: -]{1,48}>$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex PythonOsGetenvExactRegex = new(
        @"^os\.getenv\(\s*(?:'[A-Za-z_][A-Za-z0-9_]*'|""[A-Za-z_][A-Za-z0-9_]*"")(?:\s*,\s*(?:None|''|""""))?\s*\)$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex PythonOsEnvironExactRegex = new(
        @"^os\.environ(?:\[\s*(?:'[A-Za-z_][A-Za-z0-9_]*'|""[A-Za-z_][A-Za-z0-9_]*"")\s*\]|\.get\(\s*(?:'[A-Za-z_][A-Za-z0-9_]*'|""[A-Za-z_][A-Za-z0-9_]*"")(?:\s*,\s*(?:None|''|""""))?\s*\))$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex DotNetGetEnvExactRegex = new(
        @"^(?:System\.)?Environment\.GetEnvironmentVariable\(\s*""[A-Za-z_][A-Za-z0-9_]*""(?:\s*,\s*EnvironmentVariableTarget\.[A-Za-z]+)?\s*\)$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex TypeAnnotationExactRegex = new(
        @"^(?:string(?:\s*\|\s*(?:undefined|null))?\??|str(?:\s*\|\s*None)?|Optional\[\s*str\s*\]|SecretStr|z\.string\(\)(?:\.[A-Za-z_][A-Za-z0-9_]*\([^)]*\))*)$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex EnvOrConfigLookupCallExactRegex = new(
        @"^(?:os\.getenv|os\.Getenv|config\.get|cfg\.get|settings\.get|env\.get|viper\.GetString|System\.getenv|std::env::var|env::var)\(\s*(?:'[A-Za-z0-9_.:-]+'|""[A-Za-z0-9_.:-]+"")(?:\s*,\s*(?:None|null|undefined|''|""""))?\s*\)$|^process\.env\.[A-Za-z_][A-Za-z0-9_]*(?:\s*(?:\?\?|\|\|)\s*(?:''|""""|undefined|null))?$",
        RegexOptions.Compiled,
        RegexTimeout);

    internal static bool IsTypeAnnotationOrEnvConfigCall(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var trimmed = value.Trim().TrimEnd(',', ';').Trim();
        return TypeAnnotationExactRegex.IsMatch(trimmed) ||
               EnvOrConfigLookupCallExactRegex.IsMatch(trimmed);
    }

    internal static bool IsSkUuidOrKebabSlug(string rawMatch)
    {
        if (string.IsNullOrWhiteSpace(rawMatch) || !rawMatch.StartsWith("sk-", StringComparison.Ordinal))
        {
            return false;
        }

        var afterSk = rawMatch[3..];
        if (UuidExactRegex.IsMatch(afterSk))
        {
            return true;
        }

        // Known API key prefixes (OpenAI project/service-account/admin, Anthropic API/admin, OpenRouter)
        // must NEVER be exempted as lowercase kebab-case slugs even when their token body is all-lowercase hex/alphanumeric.
        if (rawMatch.StartsWith("sk-proj-", StringComparison.Ordinal))
        {
            return UuidExactRegex.IsMatch(rawMatch[8..]);
        }

        if (rawMatch.StartsWith("sk-svcacct-", StringComparison.Ordinal))
        {
            return UuidExactRegex.IsMatch(rawMatch[11..]);
        }

        if (rawMatch.StartsWith("sk-admin-", StringComparison.Ordinal))
        {
            return UuidExactRegex.IsMatch(rawMatch[9..]);
        }

        var orMatch = SkOrPrefixRegex.Match(rawMatch);
        if (orMatch.Success)
        {
            return UuidExactRegex.IsMatch(rawMatch[orMatch.Length..]);
        }

        var antMatch = SkAntPrefixRegex.Match(rawMatch);
        if (antMatch.Success)
        {
            return UuidExactRegex.IsMatch(rawMatch[antMatch.Length..]);
        }

        if (!SkKebabSlugExactRegex.IsMatch(afterSk) || !afterSk.Any(char.IsAsciiLetterLower))
        {
            return false;
        }

        // Real kebab-case slugs consist of short word segments; reject any candidate containing a
        // long mixed alphanumeric/hex token segment (>= 20 chars with digits).
        foreach (var segment in afterSk.Split('-'))
        {
            if (segment.Length >= 20 && segment.Any(char.IsAsciiDigit))
            {
                return false;
            }
        }

        return true;
    }

    private static string? ExtractFullLineRhs(string fullContent, int matchIndex, string rawMatch)
    {
        var sepOffset = rawMatch.IndexOfAny(['=', ':']);
        if (sepOffset < 0)
        {
            return null;
        }

        var rhsStart = matchIndex + sepOffset + 1;
        if (rhsStart >= fullContent.Length)
        {
            return null;
        }

        var lineEnd = fullContent.IndexOfAny(['\r', '\n'], rhsStart);
        if (lineEnd < 0)
        {
            lineEnd = fullContent.Length;
        }

        var rhs = fullContent.AsSpan(rhsStart, lineEnd - rhsStart).Trim().TrimEnd([';', ',']).Trim();
        if (rhs.Length >= 2 &&
            ((rhs[0] == '"' && rhs[^1] == '"') || (rhs[0] == '\'' && rhs[^1] == '\'')))
        {
            rhs = rhs[1..^1].Trim();
        }

        return rhs.Length == 0 ? null : rhs.ToString();
    }

    private static string ExtractRawSecretValue(string secretType, string rawMatch)
    {
        var trimmed = rawMatch.Trim();

        if (string.Equals(secretType, "Database Connection String", StringComparison.Ordinal))
        {
            var schemeEnd = trimmed.IndexOf("://", StringComparison.Ordinal);
            if (schemeEnd >= 0)
            {
                var authority = trimmed.AsSpan(schemeEnd + 3);
                var authorityEnd = authority.IndexOfAny(['/', '?', '#', '\\']);
                if (authorityEnd >= 0)
                {
                    authority = authority[..authorityEnd];
                }

                var atIdx = authority.LastIndexOf('@');
                if (atIdx > 0)
                {
                    var userInfo = authority[..atIdx];
                    var colonIdx = userInfo.IndexOf(':');
                    if (colonIdx >= 0 && colonIdx + 1 < userInfo.Length)
                    {
                        return userInfo[(colonIdx + 1)..].ToString().Trim();
                    }
                }
            }
        }

        if (string.Equals(secretType, "Authorization Bearer Token", StringComparison.Ordinal))
        {
            var bearerIdx = trimmed.IndexOf("Bearer", StringComparison.OrdinalIgnoreCase);
            if (bearerIdx >= 0)
            {
                return trimmed[(bearerIdx + 6)..].Trim();
            }
        }

        if (secretType is "Hardcoded Password / Secret" or "AWS Secret Access Key" or "Azure Storage Account Key")
        {
            var sepIdx = trimmed.IndexOfAny(['=', ':']);
            if (sepIdx >= 0 && sepIdx + 1 < trimmed.Length)
            {
                return trimmed[(sepIdx + 1)..].Trim().Trim('"', '\'');
            }
        }

        return trimmed;
    }

    internal static bool IsVaultOrTemplatePlaceholder(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var trimmed = value.Trim();
        return VaultAliasExactRegex.IsMatch(trimmed) ||
               ProcessEnvExactRegex.IsMatch(trimmed) ||
               ImportMetaEnvExactRegex.IsMatch(trimmed) ||
               DollarBraceTemplateExactRegex.IsMatch(trimmed) ||
               GitHubActionsTemplateExactRegex.IsMatch(trimmed) ||
               MustacheTemplateExactRegex.IsMatch(trimmed) ||
               AngleTemplateExactRegex.IsMatch(trimmed) ||
               PythonOsGetenvExactRegex.IsMatch(trimmed) ||
               PythonOsEnvironExactRegex.IsMatch(trimmed) ||
               DotNetGetEnvExactRegex.IsMatch(trimmed);
    }

    internal static bool IsEntirelyPlaceholderBody(string body)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return true;
        }

        var segments = body.Split(['_', '-', '.', '/', ':', ' ', '+', '='], StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return true;
        }

        var sawExplicitPlaceholderOrFiller = false;
        foreach (var seg in segments)
        {
            if (StandaloneShortPlaceholderWords.Contains(seg))
            {
                sawExplicitPlaceholderOrFiller = true;
                continue;
            }

            if (!IsPlaceholderSegment(seg, ref sawExplicitPlaceholderOrFiller))
            {
                return false;
            }
        }

        return sawExplicitPlaceholderOrFiller;
    }

    private static bool IsPlaceholderSegment(string seg, ref bool sawExplicitPlaceholderOrFiller)
    {
        var i = 0;
        while (i < seg.Length)
        {
            // 1. Repeated placeholder filler characters ('x', '0', '*') of length >= 3
            if (seg[i] is 'x' or '0' or '*')
            {
                var start = i;
                var ch = seg[i];
                while (i < seg.Length && seg[i] == ch) i++;
                if (i - start >= 3)
                {
                    sawExplicitPlaceholderOrFiller = true;
                    continue;
                }

                i = start;
            }

            // 2. Known placeholder word prefix (longest match first)
            var matchedWord = false;
            foreach (var word in PlaceholderWords)
            {
                if (seg.AsSpan(i).StartsWith(word, StringComparison.Ordinal))
                {
                    i += word.Length;
                    matchedWord = true;
                    sawExplicitPlaceholderOrFiller = true;
                    break;
                }
            }

            if (matchedWord)
            {
                continue;
            }

            // 3. Monotonic sequential digits (e.g., 123, 1234567890, 123456789012) of length >= 3
            if (seg[i] is >= '0' and <= '9')
            {
                var start = i;
                i++;
                while (i < seg.Length && seg[i] is >= '0' and <= '9' &&
                       ((seg[i] - '0') == ((seg[i - 1] - '0' + 1) % 10)))
                {
                    i++;
                }

                if (i - start >= 3)
                {
                    continue;
                }

                i = start;
            }

            // 4. Monotonic sequential lowercase letters (e.g., abc, abcd, abcdefghijklmnop) of length >= 3
            //    Does NOT set sawExplicitPlaceholderOrFiller on its own, so pure A-Z/0-9 synthetic
            //    tokens still trigger DLP while "abc123examplekeynotreal00000000" is exempted.
            if (seg[i] is >= 'a' and <= 'z')
            {
                var start = i;
                i++;
                while (i < seg.Length && seg[i] is >= 'a' and <= 'z' &&
                       seg[i] == seg[i - 1] + 1)
                {
                    i++;
                }

                if (i - start >= 3)
                {
                    continue;
                }

                i = start;
            }

            return false;
        }

        return true;
    }

    private static bool StartsWithPemKeyMaterialAfterBreak(ReadOnlySpan<char> tail)
    {
        if (tail.Length > 2048)
        {
            tail = tail[..2048];
        }

        var pos = 0;
        while (pos < tail.Length && (tail[pos] == ' ' || tail[pos] == '\t'))
        {
            pos++;
        }

        var hadBreak = false;
        while (pos < tail.Length)
        {
            if (tail[pos] is '\r' or '\n')
            {
                pos++;
                hadBreak = true;
                continue;
            }

            if (tail[pos] == '\\' && pos + 1 < tail.Length && tail[pos + 1] is 'n' or 'r')
            {
                pos += 2;
                hadBreak = true;
                continue;
            }

            break;
        }

        if (!hadBreak)
        {
            return false;
        }

        // Inspect up to the first few logical lines after the header (real or JSON-escaped newlines).
        for (var line = 0; line < 10 && pos < tail.Length; line++)
        {
            var start = pos;
            while (pos < tail.Length)
            {
                if (tail[pos] is '\r' or '\n')
                {
                    break;
                }

                if (tail[pos] == '\\' && pos + 1 < tail.Length && tail[pos + 1] is 'n' or 'r')
                {
                    break;
                }

                pos++;
            }

            var seg = tail[start..pos].Trim();
            while (pos < tail.Length)
            {
                if (tail[pos] is '\r' or '\n')
                {
                    pos++;
                    continue;
                }

                if (tail[pos] == '\\' && pos + 1 < tail.Length && tail[pos + 1] is 'n' or 'r')
                {
                    pos += 2;
                    continue;
                }

                break;
            }

            if (seg.Length == 0)
            {
                continue;
            }

            if (seg.StartsWith("-----END", StringComparison.Ordinal))
            {
                return false;
            }

            // PGP armor header lines (e.g. "Version: GnuPG v2") precede the blank line + base64 body.
            if (seg.Contains(':'))
            {
                continue;
            }

            if (seg.Length >= 16)
            {
                var b64 = 0;
                foreach (var ch in seg)
                {
                    if (char.IsAsciiLetterOrDigit(ch) || ch is '+' or '/' or '=')
                    {
                        b64++;
                    }
                }

                if (b64 * 10 >= seg.Length * 9)
                {
                    return true;
                }
            }

            if (line >= 2)
            {
                break;
            }
        }

        return false;
    }

    public static LocalHeuristicMatch? EvaluateCommandLineForDataLeak(string? commandLine, string processName)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return null;
        var lower = commandLine.ToLowerInvariant();

        // Agent conversation transcript (.jsonl) exfiltration guard: block only when paired with
        // network egress/upload so local read-only inspection (cat, rg, jq) remains allowed.
        if (ContainsAgentTranscriptTarget(lower) && HasTranscriptNetworkEgress(lower, commandLine))
        {
            return new LocalHeuristicMatch(
                Indicator: "dlp:exfil:agent-transcript",
                PolicyCategory: "security:spyware",
                Reason: $"Data Protection (DLP) flagged {processName} attempting to exfiltrate AI agent conversation transcript (.jsonl) over the network.",
                Confidence: 0.92);
        }

        // Strip ONLY unchained SSH/SCP/SFTP `-i <identity-key>` argument (or `rsync -e "ssh -i <identity-key>"`)
        // from the copy used for sensitive-target matching so legitimate key auth is allowed while
        // `rsync -i ~/.aws/credentials evil:/loot` (where `-i` is `--itemize-changes`, NOT an identity file),
        // `scp -i ~/.aws/credentials ...`, and chained commands are still scanned in full.
        var scanLower = lower;
        if (!ShellChainOrRedirectDlpRegex.IsMatch(lower))
        {
            if (Regex.IsMatch(lower, @"^\s*(?:[^\s]*[/\\])?(?:ssh|scp|sftp)(?:\.exe)?\s+", RegexOptions.None, RegexTimeout))
            {
                scanLower = SshIdentityFlagArgRegex.Replace(lower, match =>
                {
                    var arg = match.Value;
                    if (SensitiveTargetNeedles.Any(t => arg.Contains(t, StringComparison.Ordinal)) ||
                        ContainsSensitiveEnvTarget(arg))
                    {
                        return arg;
                    }

                    return string.Empty;
                });
            }
            else if (Regex.IsMatch(lower, @"^\s*(?:[^\s]*[/\\])?rsync(?:\.exe)?\s+", RegexOptions.None, RegexTimeout))
            {
                scanLower = Regex.Replace(
                    lower,
                    @"(?:(?:-e|--rsh)(?:\s+|=)[""']?\s*(?:[^\s""']*[/\\])?ssh(?:\.exe)?\b[^""']*?)\s+-i\s+(?:""[^""]+""|'[^']+'|\S+)",
                    match =>
                    {
                        var arg = match.Value;
                        if (SensitiveTargetNeedles.Any(t => arg.Contains(t, StringComparison.Ordinal)) ||
                            ContainsSensitiveEnvTarget(arg))
                        {
                            return arg;
                        }

                        return SshIdentityFlagArgRegex.Replace(arg, string.Empty);
                    },
                    RegexOptions.None,
                    RegexTimeout);
            }
        }

        var hasDirectTransferTool = DirectExfilToolRegex.IsMatch(lower);
        var hasHttpExfilTool = HttpExfilToolRegex.IsMatch(lower);
        if (!hasDirectTransferTool && !hasHttpExfilTool) return null;

        // For HTTP CLI tools (curl/wget/iwr/irm), require an explicit upload/POST/pipe indicator so
        // harmless GET/download commands mentioning key names never false-positive.
        // Check -F (curl --form) and -T (curl --upload-file) case-sensitively so curl -f (--fail) and wget -t (--tries) are never flagged.
        if (!hasDirectTransferTool)
        {
            var hasUploadIntent = ExfilUploadIndicators.Any(u => lower.Contains(u, StringComparison.Ordinal)) ||
                                  ExfilPipeToolRegex.IsMatch(lower) ||
                                  commandLine.Contains(" -F ", StringComparison.Ordinal) ||
                                  commandLine.Contains(" -T ", StringComparison.Ordinal);
            if (!hasUploadIntent) return null;
        }

        var matchedTarget = SensitiveTargetNeedles.FirstOrDefault(t => scanLower.Contains(t, StringComparison.Ordinal));
        if (matchedTarget is null)
        {
            var sshKeyMatch = SensitivePrivateSshKeyRegex.Match(scanLower);
            if (sshKeyMatch.Success)
            {
                matchedTarget = sshKeyMatch.Value.TrimStart(' ', '\t', '/', '\\', '=', '\'', '"', '<', ':', '@');
            }
        }
        if (matchedTarget is null && ContainsSensitiveEnvTarget(scanLower))
        {
            matchedTarget = ".env";
        }
        if (matchedTarget is null) return null;

        return new LocalHeuristicMatch(
            Indicator: $"dlp:exfil:{processName.ToLowerInvariant()}",
            PolicyCategory: "security:spyware",
            Reason: $"Data Protection (DLP) flagged {processName} attempting to upload sensitive file/store ('{matchedTarget}') over network.",
            Confidence: 0.85);
    }

    private static bool ContainsAgentTranscriptTarget(string lower)
    {
        try
        {
            return AgentTranscriptPathRegex.IsMatch(lower);
        }
        catch (RegexMatchTimeoutException)
        {
            return true;
        }
    }

    private static bool HasTranscriptNetworkEgress(string lower, string rawCommandLine)
    {
        // Block packaging/archiving of agent transcripts (tar -c/cf/czf, zip, 7z a, Compress-Archive)
        // as well as network egress/upload, while leaving read-only cat/rg/grep/jq/ls/gzip/unzip untouched.
        if (TranscriptArchiveToolRegex.IsMatch(lower))
        {
            return true;
        }

        if (ScriptHttpEgressNeedles.Any(n => lower.Contains(n, StringComparison.Ordinal)) ||
            DirectExfilToolRegex.IsMatch(lower))
        {
            return true;
        }

        if (!HttpExfilToolRegex.IsMatch(lower))
        {
            return false;
        }

        return ExfilUploadIndicators.Any(u => lower.Contains(u, StringComparison.Ordinal)) ||
               ExfilPipeToolRegex.IsMatch(lower) ||
               rawCommandLine.Contains(" -F ", StringComparison.Ordinal) ||
               rawCommandLine.Contains(" -T ", StringComparison.Ordinal);
    }

    private static bool ContainsSensitiveEnvTarget(string lower)
    {
        if (!lower.Contains(".env", StringComparison.Ordinal))
        {
            return false;
        }

        try
        {
            return SensitiveEnvTokenRegex.IsMatch(lower);
        }
        catch (RegexMatchTimeoutException)
        {
            return true;
        }
    }

    private const long MaxFullReadBytes = 2L * 1024 * 1024;   // Read full text up to 2 MiB
    private const long MaxWindowedFileBytes = 20L * 1024 * 1024; // Scan head+tail windows up to 20 MiB
    private const int WindowChunkBytes = 512 * 1024;

    public static int LastSkippedLargeFiles { get; private set; }

    private static bool HasUtf16Bom(byte[] raw) =>
        raw.Length >= 2 &&
        ((raw[0] == 0xFF && raw[1] == 0xFE) ||
         (raw[0] == 0xFE && raw[1] == 0xFF));

    private static string? TryReadScannableText(string filePath, long fileLength)
    {
        if (fileLength <= 0)
        {
            // Zero-length regular files carry no secrets; FIFOs/special files report length 0
            // and opening one for read blocks indefinitely (DoS on explicit scan-secrets paths).
            return null;
        }

        if (fileLength <= MaxFullReadBytes)
        {
            var raw = File.ReadAllBytes(filePath);
            if (!HasUtf16Bom(raw) && IsLikelyBinary(raw)) return null;
            return DecodeUtfText(raw);
        }

        // For large text/log files (2 MiB .. 20 MiB), scan both head 512 KiB and tail 512 KiB
        // so secrets at either end of a large log/dump are never silently missed.
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var head = new byte[Math.Min(WindowChunkBytes, (int)fileLength)];
        var headRead = fs.Read(head, 0, head.Length);
        if (headRead <= 0) return null;
        if (headRead < head.Length) Array.Resize(ref head, headRead);
        var isUtf16 = HasUtf16Bom(head);
        if (!isUtf16 && IsLikelyBinary(head)) return null;

        var tailOffset = Math.Max(0L, fileLength - WindowChunkBytes);
        if (isUtf16 && (tailOffset & 1) != 0)
        {
            tailOffset++;
        }
        var tailLength = (int)Math.Min(WindowChunkBytes, Math.Max(0L, fileLength - tailOffset));
        var tail = new byte[tailLength];
        fs.Seek(tailOffset, SeekOrigin.Begin);
        var tailRead = tailLength > 0 ? fs.Read(tail, 0, tail.Length) : 0;
        if (tailRead < tail.Length) Array.Resize(ref tail, Math.Max(0, tailRead));

        string tailText = string.Empty;
        if (tailRead > 0)
        {
            if (isUtf16)
            {
                var encoding = head[0] == 0xFF && head[1] == 0xFE ? Encoding.Unicode : Encoding.BigEndianUnicode;
                tailText = encoding.GetString(tail, 0, tail.Length - (tail.Length & 1));
            }
            else
            {
                tailText = DecodeUtfText(tail);
            }
        }

        return DecodeUtfText(head) + "\n" + tailText;
    }

    private static string DecodeUtfText(byte[] raw)
    {
        if (raw.Length >= 2 && raw[0] == 0xFF && raw[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(raw, 2, raw.Length - 2);
        }
        if (raw.Length >= 2 && raw[0] == 0xFE && raw[1] == 0xFF)
        {
            return Encoding.BigEndianUnicode.GetString(raw, 2, raw.Length - 2);
        }
        if (raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF)
        {
            return Encoding.UTF8.GetString(raw, 3, raw.Length - 3);
        }
        return Encoding.UTF8.GetString(raw);
    }

    public static IReadOnlyList<DataProtectionFinding> ScanDirectoryForSecrets(string rootPath, int maxFiles = 1500)
    {
        LastSkippedLargeFiles = 0;
        var findings = new List<DataProtectionFinding>();
        if (string.IsNullOrWhiteSpace(rootPath))
        {
            return findings;
        }

        // Support scanning a single file directly (e.g. `locktier scan-secrets .env`)
        if (File.Exists(rootPath))
        {
            try
            {
                if (StorageSafety.IsReparsePointInPath(rootPath))
                {
                    return findings;
                }

                var info = new FileInfo(rootPath);
                if (info.LinkTarget is not null)
                {
                    return findings;
                }

                if (info.Length > MaxWindowedFileBytes)
                {
                    LastSkippedLargeFiles = 1;
                    return findings;
                }

                var text = TryReadScannableText(rootPath, info.Length);
                if (!string.IsNullOrEmpty(text))
                {
                    findings.AddRange(ScanText(AiAgentConfigAuditScanner.StripInlineLockTierIgnoreLines(text), Path.GetFileName(rootPath)));
                }
            }
            catch
            {
                // Ignore unreadable single file.
            }

            return findings;
        }

        if (!Directory.Exists(rootPath) || StorageSafety.IsReparsePointInPath(rootPath))
        {
            return findings;
        }

        var ignorePatterns = AiAgentConfigAuditScanner.LoadLockTierIgnorePatterns(rootPath);
        var scanned = 0;
        var stack = new Stack<string>();
        stack.Push(rootPath);

        while (stack.Count > 0 && scanned < maxFiles && findings.Count < 100)
        {
            var dir = stack.Pop();
            IEnumerable<string> subDirs;
            try
            {
                subDirs = Directory.EnumerateDirectories(dir);
            }
            catch
            {
                continue;
            }

            foreach (var sub in subDirs)
            {
                var name = Path.GetFileName(sub);
                if (string.IsNullOrWhiteSpace(name) || SkippedDirectories.Contains(name))
                {
                    continue;
                }

                if (ignorePatterns.Count > 0 && AiAgentConfigAuditScanner.IsIgnoredByLockTierIgnore(rootPath, sub, ignorePatterns))
                {
                    continue;
                }

                // K72: Never follow directory symlinks or NTFS junctions to prevent infinite loops and duplicate reports.
                try
                {
                    if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }
                }
                catch
                {
                    continue;
                }

                stack.Push(sub);
            }

            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(dir);
            }
            catch
            {
                continue;
            }

            foreach (var file in files)
            {
                if (scanned >= maxFiles || findings.Count >= 100) break;

                var fileName = Path.GetFileName(file);
                var ext = Path.GetExtension(file);
                if (fileName.StartsWith(".env", StringComparison.OrdinalIgnoreCase) &&
                    (fileName.EndsWith(".example", StringComparison.OrdinalIgnoreCase) ||
                     fileName.EndsWith(".sample", StringComparison.OrdinalIgnoreCase) ||
                     fileName.EndsWith(".template", StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                if (ignorePatterns.Count > 0 && AiAgentConfigAuditScanner.IsIgnoredByLockTierIgnore(rootPath, file, ignorePatterns))
                {
                    continue;
                }

                if (!string.IsNullOrEmpty(ext) && SkippedBinaryExtensions.Contains(ext))
                {
                    continue;
                }

                try
                {
                    if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }

                    var info = new FileInfo(file);
                    if (!info.Exists || info.Length == 0)
                    {
                        continue;
                    }

                    if (info.Length > MaxWindowedFileBytes)
                    {
                        LastSkippedLargeFiles++;
                        continue;
                    }

                    var text = TryReadScannableText(file, info.Length);
                    if (string.IsNullOrEmpty(text))
                    {
                        continue;
                    }

                    scanned++;
                    var rel = Path.GetRelativePath(rootPath, file);
                    var hits = ScanText(AiAgentConfigAuditScanner.StripInlineLockTierIgnoreLines(text), rel);
                    findings.AddRange(hits);
                }
                catch
                {
                    // Skip unreadable files cleanly.
                }
            }
        }

        return findings;
    }

    /// <summary>
    /// Privacy-preserving Have I Been Pwned k-anonymity check.
    /// Computes SHA-1 locally and sends ONLY the 5-character hex prefix (+ Add-Padding: true).
    /// The password/secret never leaves the device and is never logged.
    /// </summary>
    public static async Task<BreachExposureResult> CheckPasswordExposureAsync(
        HttpClient http,
        string secretOrPassword,
        CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(secretOrPassword))
        {
            return new BreachExposureResult(false, false, 0, "Enter a password or token to check anonymously.");
        }

        if (LockTierGuardModeStore.IsStrictOfflineActive())
        {
            return new BreachExposureResult(
                false,
                false,
                0,
                "Strict Offline Mode is active — the breach check requires an outbound request and was not sent.");
        }

#pragma warning disable CA5350 // HIBP k-anonymity range API protocol mandates 5-char SHA-1 prefix
        var hashHex = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(secretOrPassword)));
#pragma warning restore CA5350
        var prefix = hashHex[..5];
        var suffix = hashHex[5..];

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://api.pwnedpasswords.com/range/{prefix}");
            req.Headers.TryAddWithoutValidation("Add-Padding", "true");
            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return new BreachExposureResult(false, false, 0, $"Breach check service unavailable (HTTP {(int)resp.StatusCode}).");
            }

            const int maxHibpBytes = 1024 * 1024;
            if (resp.Content.Headers.ContentLength is > maxHibpBytes)
            {
                return new BreachExposureResult(false, false, 0, "Breach check response exceeded size limit.");
            }

            await using var bodyStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var ms = new MemoryStream();
            var buf = new byte[16384];
            int nRead;
            while ((nRead = await bodyStream.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
            {
                if (ms.Length + nRead > maxHibpBytes)
                {
                    return new BreachExposureResult(false, false, 0, "Breach check response exceeded size limit.");
                }

                ms.Write(buf, 0, nRead);
            }

            var body = Encoding.UTF8.GetString(ms.ToArray());
            foreach (var rawLine in body.Split('\n'))
            {
                var line = rawLine.Trim();
                var sep = line.IndexOf(':');
                if (sep <= 0) continue;
                var candidateSuffix = line[..sep].Trim();
                if (string.Equals(candidateSuffix, suffix, StringComparison.OrdinalIgnoreCase) &&
                    int.TryParse(line[(sep + 1)..].Trim(), out var count) &&
                    count > 0)
                {
                    return new BreachExposureResult(
                        true,
                        true,
                        count,
                        $"EXPOSED in {count:N0} known public data breach(es). Rotate this password/key immediately!");
                }
            }

            return new BreachExposureResult(
                true,
                false,
                0,
                "Clean — not found in any known public breach corpus (checked anonymously via 5-char k-anonymity prefix).");
        }
        catch
        {
            return new BreachExposureResult(false, false, 0, "Unable to reach HIBP k-anonymity API (offline or blocked).");
        }
    }
}
