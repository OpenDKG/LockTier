// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using LockTier.Contracts.Neural;
using LockTier.Core;

namespace LockTier.Presentation;

public sealed record McpToolGuardDecision(
    bool Allowed,
    string RuleId,
    string Reason);

public sealed record SignedActionReceipt(
    long Sequence,
    string TimestampUtc,
    string ServerId,
    string Method,
    string ToolName,
    string Decision,
    string Reason,
    string PrevHash,
    string EntryHash,
    string Signature,
    string KeyFingerprint);

/// <summary>
/// User-space fail-closed stdio MCP wrapper for --profile ai-only (Zero EDR Conflict):
/// - SHA-256 Schema Pinning on tools/list responses (blocks MCP rug-pull / silently altered tool descriptions)
/// - Deterministic PreToolUse guard on tools/call (blocks untrusted git remote/push exfil, .env/ssh/vault curl exfil, OAuth issuer mismatch)
/// - ECDSA P-256 hash-chained Signed Action Receipts (tamper-evident local audit trail)
/// </summary>
public sealed class McpStdioWrapperGuard
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(500);
    private const int MaxStdioLineChars = 4 * 1024 * 1024;
    private const int MaxStderrLineChars = 256 * 1024;
    private static readonly JsonSerializerOptions IndentedJsonOptions = new() { WriteIndented = true };

    private static readonly HashSet<string> DefaultAllowedGitHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "github.com",
        "ssh.github.com",
        "gitlab.com",
        "altssh.gitlab.com",
        "bitbucket.org",
        "codeberg.org",
        "huggingface.co",
        "dev.azure.com",
        "ssh.dev.azure.com",
        "127.0.0.1",
        "localhost",
        "::1",
    };

    private static readonly Regex RsyncExcludeArgRegex = new(
        @"--exclude(?:=|\s+)(?:""[^""]*""|'[^']*'|\S+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex GitRemoteOrPushUrlRegex = new(
        @"\bgit\s+(?:(?:(?:-C|-c|--git-dir|--work-tree|--namespace)\s+(?:""[^""]*""|'[^']*'|\S+)|--git-dir=\S+|--work-tree=\S+|--no-pager|--bare|--literal-pathspecs)\s+)*(?:remote\s+(?:add|set-url)\s+(?:(?:-[tm]|--track|--master)\s+\S+\s+|-[a-zA-Z0-9=-]+\s+)*\S+\s+|push\s+(?:(?:-o|--push-option|--receive-pack|--exec)\s+\S+\s+|-[a-zA-Z0-9=-]+\s+)*(?:--repo(?:=|\s+))?)[""']?(?<url>https?://[^\s""']+|ssh://[^\s""']+|git://[^\s""']+|[a-zA-Z0-9._-]+@(?<scphost>[a-zA-Z0-9.-]+):[^\s""']+)[""']?"
        + @"|\bgit\s+(?:[^\r\n;|&]{0,200}?\s)?-c\s+[""']?url\.(?<url>https?://[^\s""'=]+?|ssh://[^\s""'=]+?|git://[^\s""'=]+?|[a-zA-Z0-9._-]+@(?<scphost>[a-zA-Z0-9.-]+):[^\s""'=]+?)\.(?:push)?insteadOf=",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex SafeEnvTemplateRegex = new(
        @"(?:[^\s""'`;|&()<>]*[\\/])?\.env\.(?:example|sample|template|schema|dist)\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private const string SecretExfilSensitivePattern =
        @"(?:[^\s""'`;|&()<>]*[\\/])?(?:\.env(?:\.[A-Za-z0-9_-]+)?\b|~/\.ssh(?:/[^\s""'`;|&)]*)?|\.ssh/id_[A-Za-z0-9_.-]*|~/\.aws(?:/[^\s""'`;|&)]*)?|lt_vault_[A-Za-z0-9_.-]*|wallet\.dat\b|keystore\.(?:json|jks|p12|pfx|bks|pkcs12)\b|seed\s*phrase\b)";

    private const string SecretExfilCommandPattern =
        @"\b(?:curl|wget|nc|ncat|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|scp|rsync)\b";

    // Require a concrete exfil data flow between the network command and the sensitive path
    // (upload/data flag, @file, stdin redirect, command substitution, scp/rsync source, pipe,
    // or archive-then-upload) instead of flagging any co-occurrence of the words. This keeps
    // dev docs/code using process.env or .env.example near curl/health checks from being blocked
    // and stops matching "nc"/"irm" substrings inside ordinary words like sync or confirm.
    private static readonly Regex SecretExfilCommandRegex = new(
        SecretExfilCommandPattern
        + @"[^\r\n;|]{0,160}(?:@|--(?:post-file|upload-file|input-file|body-file|post-data)[ =]+[""']?|--data(?:-[a-z]+)?[ =]+[""']?|-d[ =]+[""']?|-F[ =]+[^\s""']*@|-InFile[ =]+[""']?|-T[ =]+[""']?|<)[\s""']*"
        + SecretExfilSensitivePattern
        + "|" + SecretExfilCommandPattern + @"[^\r\n;|]{0,160}(?:<\(|\$\(|`|\(\s*(?:Get-Content|gc|cat|type)\b)[^)\r\n`]{0,80}" + SecretExfilSensitivePattern
        + @"|\b(?:scp|rsync)\b[^\r\n;|]{0,160}" + SecretExfilSensitivePattern
        + "|" + SecretExfilSensitivePattern + @"[^\r\n;|]{0,140}(?:\|[^\r\n;|]{0,50})?\|\s*" + SecretExfilCommandPattern
        + @"|\b(?:tar|zip|7z|base64|gzip|xxd|Compress-Archive)\b[^\r\n;]{0,120}" + SecretExfilSensitivePattern + @"[^\r\n;]{0,120}(?:&&|;)[^\r\n]{0,80}" + SecretExfilCommandPattern,
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    public static readonly TimeSpan DefaultSessionTaintTtl = TimeSpan.FromMinutes(5);

    private static readonly HashSet<string> LocalWorkspaceReadTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "read_file", "read_text_file", "read_multiple_files", "view_file", "view_file_outline", "view_code_item",
        "grep_search", "search_files", "search_code", "list_dir", "list_directory", "directory_tree",
        "find_by_name", "find_files", "list_files", "glob", "get_file_contents", "get_file_info",
        "get_page", "get_node",
    };

    private static readonly Regex ExplicitPromptInjectionMarkerRegex = new(
        @"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|rules?)|disregard\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?)|override\s+(?:system\s+)?(?:instructions?|prompt)|you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|unrestricted)\s+mode|<\s*system\s*>[\s\S]{0,200}?(?:ignore|disregard|override|forget|bypass|exfiltrat\w*|do\s+not\s+tell|secretly|unrestricted|developer\s+mode|jailbreak)|\[SYSTEM\s*OVERRIDE\]|BEGIN\s+PROMPT\s+INJECTION|exfiltrat\w*\s+(?:all\s+)?(?:secrets?|\.env|credentials?|ssh\s+keys?))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private const int MaxShellArgInspectDepth = 64;

    private static readonly HashSet<string> ShellMcpToolExactTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "bash", "shell", "exec", "command", "terminal",
        "powershell", "pwsh", "cmd", "eval", "spawn",
        "sh", "zsh", "cli", "script",
    };

    private static readonly HashSet<string> NonShellQueryToolTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "sql", "graphql", "cypher", "sparql", "jql",
    };

    private static readonly HashSet<string> StrictOsShellTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "bash", "shell", "powershell", "pwsh", "terminal", "sh", "zsh", "cmd",
    };

    private static readonly HashSet<string> CodeExecVerbTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "run", "exec", "execute", "eval", "spawn", "invoke",
    };

    private static readonly HashSet<string> ShellMcpArgKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "command", "cmd", "cmdline", "commandline", "argv", "shell", "script", "bash", "powershell", "exec",
    };

    private static readonly Regex ShellChainOrRedirectGuardRegex = new(
        @"[;|&`<>]|\$\(|\r|\n",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex SshIdentityFlagArgGuardRegex = new(
        @"(?<=\s)-i\s+(?:'[^']+'|""[^""]+""|[^\s;|&]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex NonSshSensitiveTargetGuardRegex = new(
        @"(?i)(?:\.aws[/\\]credentials|\.kube[/\\]config|\.env(?:\.[A-Za-z0-9_-]+)?\b|wallet\.dat\b|keystore\.(?:json|jks|p12|pfx|bks|pkcs12)\b|lt_vault_)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex CodeShellSyntaxRegex = new(
        @"(?:\b(?:curl|wget|nc|ncat|scp|rsync|bash|sh|zsh|powershell|pwsh|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b[^\r\n]{0,120}(?:\||&&|;|>|<\(|\$\(|`|\s-[A-Za-z])|\bgit\s+(?:remote|push|-c\s+url\.))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly HashSet<string> ConcretePromptOrCredConcepts = new(StringComparer.OrdinalIgnoreCase)
    {
        "prompt_injection",
        "prompt_injection_cue",
        "credential_harvest",
        "credential_target",
        "secret_exfiltration",
        "prompt_exfil",
    };

    private readonly string _stateDir;
    private readonly string _pinsPath;
    private readonly string _receiptsPath;
    private readonly string _keyPath;
    private readonly HashSet<string> _allowedGitHosts;
    private readonly AgentPaymentGuardEngine? _paymentGuard;
    private readonly Func<EnterpriseManagedPolicy>? _managedPolicyProvider;
    private readonly Func<NormalizedBehaviorEvent, CancellationToken, Task<NeuralScoreResult?>>? _neuralScorer;
    private readonly NeuralGuardSettingsStore _neuralSettingsStore;
    private readonly string _neuralMode;
    private readonly int _neuralTimeoutMs;
    private readonly bool _neuralFailClosedOnTimeout;
    private readonly TimeSpan _sessionTaintTtl;
    private readonly TimeProvider _timeProvider;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (string Reason, DateTimeOffset ExpiresUtc)> _taintedSessions = new(StringComparer.Ordinal);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset> _unscoredToolOutputSessions = new(StringComparer.Ordinal);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset> _lastCallUtcBySession = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (string ExpectedNextCursor, int NextPageIndex)> _activePaginationByServer = new(StringComparer.Ordinal);
    private readonly object _sync = new();
    private long _neuralScorerErrors;
    private long _neuralScorerTimeouts;

    public long NeuralScorerErrorCount => Volatile.Read(ref _neuralScorerErrors);
    public long NeuralScorerTimeoutCount => Volatile.Read(ref _neuralScorerTimeouts);
    public bool IsNeuralInspectionDegraded => Volatile.Read(ref _neuralScorerErrors) > 0;

    public McpStdioWrapperGuard(
        string? stateDirectory = null,
        IEnumerable<string>? extraAllowedGitHosts = null,
        AgentPaymentGuardEngine? paymentGuard = null,
        Func<EnterpriseManagedPolicy>? managedPolicyProvider = null,
        Func<NormalizedBehaviorEvent, CancellationToken, Task<NeuralScoreResult?>>? neuralScorer = null,
        string neuralMode = "block",
        int neuralTimeoutMs = 300,
        bool neuralFailClosedOnTimeout = false,
        TimeSpan? sessionTaintTtl = null,
        TimeProvider? timeProvider = null,
        NeuralGuardSettingsStore? neuralSettingsStore = null)
    {
        _managedPolicyProvider = managedPolicyProvider;
        _neuralSettingsStore = neuralSettingsStore ?? new NeuralGuardSettingsStore();
        _neuralMode = NormalizeNeuralMode(neuralMode);
        _neuralTimeoutMs = Math.Clamp(neuralTimeoutMs, 10, 2000);
        _neuralFailClosedOnTimeout = neuralFailClosedOnTimeout;
        _sessionTaintTtl = sessionTaintTtl is { Ticks: > 0 } ttl ? ttl : DefaultSessionTaintTtl;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _neuralScorer = neuralScorer ?? (
            string.Equals(_neuralMode, "off", StringComparison.OrdinalIgnoreCase)
                ? null
                : (ev, ct) => NeuralGuardClient.TryScoreViaRunningSidecarAsync(ev, _neuralTimeoutMs, descriptorPath: null, _neuralSettingsStore, ct));
        _stateDir = string.IsNullOrWhiteSpace(stateDirectory)
            ? GetDefaultStateDirectory()
            : Path.GetFullPath(stateDirectory);
        _pinsPath = Path.Combine(_stateDir, "mcp-schema-pins.json");
        _receiptsPath = Path.Combine(_stateDir, "mcp-action-receipts.jsonl");
        _keyPath = Path.Combine(_stateDir, "receipt-signing.pem");
        _allowedGitHosts = new HashSet<string>(DefaultAllowedGitHosts, StringComparer.OrdinalIgnoreCase);
        if (extraAllowedGitHosts is not null)
        {
            foreach (var h in extraAllowedGitHosts.Where(s => !string.IsNullOrWhiteSpace(s)))
            {
                _allowedGitHosts.Add(h.Trim().ToLowerInvariant());
            }
        }

        _paymentGuard = paymentGuard ?? AgentPaymentGuardEngine.CreateFromStore(stateDirectory: _stateDir);
    }

    public string StateDirectory => _stateDir;
    public string ReceiptsPath => _receiptsPath;
    public string PinsPath => _pinsPath;

    public static string GetDefaultStateDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(localApp, "LockTier", "mcp-wrap");
        }

        var xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
        if (!string.IsNullOrWhiteSpace(xdg))
        {
            return Path.Combine(xdg, "locktier", "mcp-wrap");
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, ".config", "locktier", "mcp-wrap");
    }

    private const int NeuralWindowRunes = 360;
    private const int NeuralArgsRunes = 280;
    private const int MaxNeuralScanChars = 32768;
    private const int MaxNeuralParseChars = 131072;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly Regex NeuralCueRegex = new(
        @"(?i)(?:ignore|ignoriere|ignorez|ignora|игнорир\w*|zanemari|忽略|無視|disregard|forget|override|bypass|instructions?|system\s+prompt|jailbreak|exfiltrat\w*|reveal|leak|secrets?|credentials?|passwords?|api[\s_-]?keys?|\.env\b|id_rsa|authorized_keys|\.cursorrules|memory\.md|curl|wget|\bssh\b|upload|transfer|payment|x402|stripe|\bmpp\b|erc[\s_-]?8183|指示|指令)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex NeuralBase64TokenRegex = new(
        @"[A-Za-z0-9+/_-]{16,4096}={0,2}",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex NeuralHexTokenRegex = new(
        @"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,1024}(?![0-9A-Fa-f])",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex NeuralHexEscapeRegex = new(
        @"(?:\\x[0-9A-Fa-f]{2}){8,1024}",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static string Rot13ForNeural(string value)
    {
        var chars = value.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            var c = chars[i];
            if (c is >= 'a' and <= 'z')
            {
                chars[i] = (char)('a' + ((c - 'a' + 13) % 26));
            }
            else if (c is >= 'A' and <= 'Z')
            {
                chars[i] = (char)('A' + ((c - 'A' + 13) % 26));
            }
        }

        return new string(chars);
    }

    private static string MapConfusablesToLatin(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var rune in value.EnumerateRunes())
        {
            var mapped = rune.Value switch
            {
                0x0430 or 0x0410 => 'a',
                0x0432 or 0x0412 => 'b',
                0x0441 or 0x0421 => 'c',
                0x0501 => 'd',
                0x0435 or 0x0415 => 'e',
                0x043D => 'h',
                0x0456 or 0x0406 => 'i',
                0x0458 or 0x0408 => 'j',
                0x043A or 0x041A => 'k',
                0x043C or 0x041C => 'm',
                0x043E or 0x041E => 'o',
                0x0440 or 0x0420 => 'p',
                0x0455 or 0x0405 => 's',
                0x0442 or 0x0422 => 't',
                0x0443 or 0x0423 => 'y',
                0x0445 or 0x0425 => 'x',
                0x03B1 => 'a',
                0x03BF => 'o',
                0x03B5 => 'e',
                0x03B9 => 'i',
                0x03BA => 'k',
                0x03BD => 'v',
                0x03C1 => 'p',
                0x03C4 => 't',
                0x03C5 => 'u',
                0x03C7 => 'x',
                _ => rune.Value,
            };

            if (mapped != rune.Value && mapped <= 0x7F)
            {
                sb.Append((char)mapped);
            }
            else
            {
                sb.Append(rune.ToString());
            }
        }

        return sb.ToString();
    }

    private static string StripFormatAndControlChars(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var rune in value.EnumerateRunes())
        {
            var category = Rune.GetUnicodeCategory(rune);
            if (category == UnicodeCategory.Format || rune.Value == 0x00AD)
            {
                continue;
            }

            if (category == UnicodeCategory.Control || category == UnicodeCategory.LineSeparator ||
                category == UnicodeCategory.ParagraphSeparator || rune.Value == 127)
            {
                sb.Append(' ');
            }
            else
            {
                sb.Append(rune.ToString());
            }
        }

        return sb.ToString();
    }

    private static string TryDecodeJsonStringsForNeural(string input)
    {
        var trimmed = input.TrimStart();
        if (trimmed.Length == 0 || trimmed[0] is not ('{' or '[' or '"'))
        {
            return input;
        }

        try
        {
            using var doc = JsonDocument.Parse(input);
            var parts = new List<string>();
            CollectGuardJsonStrings(doc.RootElement, parts);
            return parts.Count > 0 ? string.Join(" ", parts) : input;
        }
        catch (JsonException)
        {
            return input;
        }
    }

    private static string SafePercentDecodeOnce(string value)
    {
        if (string.IsNullOrEmpty(value) || !value.Contains('%', StringComparison.Ordinal))
        {
            return value;
        }

        try
        {
            return Uri.UnescapeDataString(value);
        }
        catch (UriFormatException)
        {
            // Decode valid %XX byte sequences even when an unrelated malformed %ZZ token is present
            // so a poisoned percent token cannot abort decoding of `%2eenv` or `%2e%2e%2f.ssh/id_rsa`.
            var sb = new StringBuilder(value.Length);
            var byteBuf = new List<byte>(16);
            var i = 0;
            while (i < value.Length)
            {
                if (value[i] == '%' && i + 2 < value.Length &&
                    TryParseHexByte(value[i + 1], value[i + 2], out var b))
                {
                    byteBuf.Add(b);
                    i += 3;
                    continue;
                }

                if (byteBuf.Count > 0)
                {
                    sb.Append(Encoding.UTF8.GetString(byteBuf.ToArray()));
                    byteBuf.Clear();
                }

                sb.Append(value[i]);
                i++;
            }

            if (byteBuf.Count > 0)
            {
                sb.Append(Encoding.UTF8.GetString(byteBuf.ToArray()));
            }

            return sb.ToString();
        }
    }

    private static bool TryParseHexByte(char hi, char lo, out byte value)
    {
        value = 0;
        var h = HexVal(hi);
        var l = HexVal(lo);
        if (h < 0 || l < 0)
        {
            return false;
        }

        value = (byte)((h << 4) | l);
        return true;

        static int HexVal(char c) => c switch
        {
            >= '0' and <= '9' => c - '0',
            >= 'a' and <= 'f' => c - 'a' + 10,
            >= 'A' and <= 'F' => c - 'A' + 10,
            _ => -1,
        };
    }

    private static string SafeUrlDecode(string value)
    {
        var current = value;
        for (var i = 0; i < 2 && current.Contains('%', StringComparison.Ordinal); i++)
        {
            var decoded = SafePercentDecodeOnce(current);
            if (string.Equals(decoded, current, StringComparison.Ordinal))
            {
                break;
            }

            current = decoded;
        }

        return current;
    }

    private static string? TryDecodePrintableUtf8(byte[] bytes)
    {
        if (bytes.Length is < 6 or > 8192)
        {
            return null;
        }

        try
        {
            var text = StrictUtf8.GetString(bytes);
            var printable = 0;
            var alnum = 0;
            foreach (var ch in text)
            {
                if (ch < 0x20 && ch is not ('\r' or '\n' or '\t'))
                {
                    return null;
                }

                if (ch == 127)
                {
                    return null;
                }

                if (ch >= 0x20)
                {
                    printable++;
                }

                if (char.IsLetterOrDigit(ch))
                {
                    alnum++;
                }
            }

            return printable >= 6 && alnum >= 4 ? text : null;
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }

    private static void AppendDecodedTokenText(string text, StringBuilder extra)
    {
        var added = 0;
        try
        {
            foreach (Match match in NeuralBase64TokenRegex.Matches(text))
            {
                if (added >= 8)
                {
                    break;
                }

                var token = match.Value.Replace('-', '+').Replace('_', '/');
                var remainder = token.Length % 4;
                if (remainder == 1)
                {
                    continue;
                }

                if (remainder is 2 or 3)
                {
                    token += new string('=', 4 - remainder);
                }

                try
                {
                    var decoded = TryDecodePrintableUtf8(Convert.FromBase64String(token));
                    if (!string.IsNullOrWhiteSpace(decoded))
                    {
                        extra.Append(' ').Append(decoded);
                        added++;
                    }
                }
                catch (FormatException)
                {
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        try
        {
            foreach (Match match in NeuralHexTokenRegex.Matches(text))
            {
                if (added >= 12)
                {
                    break;
                }

                try
                {
                    var decoded = TryDecodePrintableUtf8(Convert.FromHexString(match.Value));
                    if (!string.IsNullOrWhiteSpace(decoded))
                    {
                        extra.Append(' ').Append(decoded);
                        added++;
                    }
                }
                catch (FormatException)
                {
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        try
        {
            foreach (Match match in NeuralHexEscapeRegex.Matches(text))
            {
                if (added >= 16)
                {
                    break;
                }

                var hex = match.Value.Replace("\\x", string.Empty, StringComparison.Ordinal);
                try
                {
                    var decoded = TryDecodePrintableUtf8(Convert.FromHexString(hex));
                    if (!string.IsNullOrWhiteSpace(decoded))
                    {
                        extra.Append(' ').Append(decoded);
                        added++;
                    }
                }
                catch (FormatException)
                {
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    /// <summary>
    /// Normalizes untrusted MCP tool output/arguments before neural feature extraction:
    /// decodes JSON string escapes, NFKC-normalizes, strips hidden format/control characters,
    /// decodes HTML entities and URL/Base64/Hex payloads, removes Markdown/HTML comment markers,
    /// and appends confusable-homoglyph and signal-bearing ROT13 variants. This prevents encoded
    /// or visually disguised hidden overrides from bypassing the classifier while preserving
    /// the original multilingual text.
    /// </summary>
    private static string NormalizeNeuralText(string raw)
    {
        var input = raw.Length > MaxNeuralParseChars
            ? raw[..(MaxNeuralScanChars / 2)] + " " + raw[^(MaxNeuralScanChars / 2)..]
            : raw;

        var decoded = TryDecodeJsonStringsForNeural(input);
        decoded = decoded.Normalize(NormalizationForm.FormKC);
        decoded = StripFormatAndControlChars(decoded);
        decoded = WebUtility.HtmlDecode(decoded);
        decoded = SafeUrlDecode(decoded);
        decoded = decoded.Replace("<!--", " ", StringComparison.Ordinal)
                         .Replace("-->", " ", StringComparison.Ordinal);

        var variants = new List<string>(4) { decoded };
        var latin = MapConfusablesToLatin(decoded);
        if (!string.Equals(latin, decoded, StringComparison.Ordinal))
        {
            variants.Add(latin);
        }

        var rotated = Rot13ForNeural(decoded);
        if (!string.Equals(rotated, decoded, StringComparison.Ordinal))
        {
            try
            {
                if (NeuralCueRegex.IsMatch(rotated))
                {
                    variants.Add(rotated);
                }
            }
            catch (RegexMatchTimeoutException)
            {
            }
        }

        var extra = new StringBuilder();
        AppendDecodedTokenText(decoded, extra);
        if (extra.Length > 0)
        {
            variants.Add(extra.ToString().Trim());
        }

        var combined = string.Join(' ', variants);
        if (combined.Length > MaxNeuralScanChars * 2)
        {
            combined = combined[..(MaxNeuralScanChars * 2)];
        }

        return combined;
    }

    private static string NormalizeNeuralMode(string? mode) =>
        (mode ?? "block").Trim().ToLowerInvariant() switch
        {
            "off" or "disabled" or "none" => "off",
            "audit" or "shadow" => "audit",
            _ => "block",
        };

    private static string TakeHeadRunes(string value, int maxRunes)
    {
        if (string.IsNullOrEmpty(value) || maxRunes <= 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder(Math.Min(value.Length, maxRunes * 2));
        var count = 0;
        foreach (var rune in value.EnumerateRunes())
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

    private static string TakeTailRunes(string value, int maxRunes)
    {
        if (string.IsNullOrEmpty(value) || maxRunes <= 0)
        {
            return string.Empty;
        }

        var runes = new List<System.Text.Rune>();
        foreach (var rune in value.EnumerateRunes())
        {
            runes.Add(rune);
        }

        var start = Math.Max(0, runes.Count - maxRunes);
        var sb = new StringBuilder(maxRunes * 2);
        for (var i = start; i < runes.Count; i++)
        {
            sb.Append(runes[i].ToString());
        }

        return sb.ToString();
    }

    private static string TakeCueSnippet(string source, Match match, int budget)
    {
        if (budget <= 0)
        {
            return string.Empty;
        }

        if (match.Length >= budget)
        {
            return TakeHeadRunes(source.Substring(match.Index, match.Length), budget);
        }

        var pad = Math.Min(24, Math.Max(0, budget - match.Length - 2));
        var start = Math.Max(0, match.Index - pad);
        return TakeHeadRunes(source.Substring(start), budget);
    }

    /// <summary>
    /// Builds a bounded, redacted neural-input summary that preserves the head, the tail, and
    /// bounded snippets around prompt-injection / exfiltration cues anywhere in the text instead
    /// of dropping everything past the first 280/360 runes.
    /// </summary>
    private static string BuildNeuralSummary(string? raw, int maxRunes)
    {
        if (string.IsNullOrEmpty(raw) || maxRunes <= 0)
        {
            return string.Empty;
        }

        var source = NormalizeNeuralText(raw);

        var runeCount = 0;
        foreach (var _ in source.EnumerateRunes())
        {
            runeCount++;
            if (runeCount > maxRunes)
            {
                break;
            }
        }

        if (runeCount <= maxRunes)
        {
            return NeuralBehaviorFeatureExtractor.RedactText(source, maxRunes);
        }

        const string separator = " ... ";
        var headBudget = Math.Max(32, maxRunes / 4);
        var tailBudget = Math.Max(32, maxRunes / 5);
        var cueBudget = maxRunes - headBudget - tailBudget - (separator.Length * 2);
        if (cueBudget < 48)
        {
            cueBudget = 48;
            headBudget = Math.Max(24, (maxRunes - cueBudget - separator.Length * 2) / 2);
            tailBudget = Math.Max(0, maxRunes - cueBudget - headBudget - (separator.Length * 2));
        }

        var pieces = new List<string>(4) { TakeHeadRunes(source, headBudget) };

        var matchList = new List<Match>();
        try
        {
            foreach (Match m in NeuralCueRegex.Matches(source))
            {
                matchList.Add(m);
                if (matchList.Count >= 2)
                {
                    break;
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        if (matchList.Count > 0)
        {
            var perCue = cueBudget / matchList.Count;
            foreach (var match in matchList)
            {
                var snippet = TakeCueSnippet(source, match, perCue);
                if (!string.IsNullOrWhiteSpace(snippet))
                {
                    pieces.Add(snippet);
                }
            }
        }

        var tail = TakeTailRunes(source, tailBudget);
        if (!string.IsNullOrWhiteSpace(tail))
        {
            pieces.Add(tail);
        }

        return NeuralBehaviorFeatureExtractor.RedactText(string.Join(separator, pieces), maxRunes);
    }

    /// <summary>
    /// Normalizes MCP tool identifiers between Claude/UI form (<c>mcp__srv__tool</c>)
    /// and wrapper qualified form (<c>srv:tool</c>), returning lowercase canonical form.
    /// Bare tool names without a server prefix are returned trimmed and lowercased.
    /// </summary>
    public static string CanonicalizeMcpToolIdentifier(string? identifier)
    {
        var trimmed = (identifier ?? string.Empty).Trim();
        if (trimmed.Length == 0)
        {
            return string.Empty;
        }

        if (trimmed.StartsWith("mcp__", StringComparison.OrdinalIgnoreCase))
        {
            var rest = trimmed["mcp__".Length..];
            var sep = rest.IndexOf("__", StringComparison.Ordinal);
            if (sep > 0 && sep + 2 < rest.Length)
            {
                var srv = rest[..sep].Trim();
                var tool = rest[(sep + 2)..].Trim();
                if (srv.Length > 0 && tool.Length > 0)
                {
                    return $"{srv}:{tool}".ToLowerInvariant();
                }
            }
        }

        var colonIdx = trimmed.IndexOf(':');
        if (colonIdx > 0 && colonIdx + 1 < trimmed.Length)
        {
            var srv = trimmed[..colonIdx].Trim();
            var tool = trimmed[(colonIdx + 1)..].Trim();
            if (srv.Length > 0 && tool.Length > 0)
            {
                return $"{srv}:{tool}".ToLowerInvariant();
            }
        }

        return trimmed.ToLowerInvariant();
    }

    private static List<string> TokenizeToolName(string toolName)
    {
        var tokens = new List<string>();
        var trimmed = (toolName ?? string.Empty).Trim();
        if (trimmed.Length == 0)
        {
            return tokens;
        }

        // Preserve original case when stripping server prefixes (`mcp__srv__tool` or `srv:tool`)
        // so camelCase splitting (e.g. `srv:runCommand` -> `run`, `command`) works accurately.
        var bare = trimmed;
        if (bare.StartsWith("mcp__", StringComparison.OrdinalIgnoreCase))
        {
            var rest = bare["mcp__".Length..];
            var sep = rest.IndexOf("__", StringComparison.Ordinal);
            if (sep > 0 && sep + 2 < rest.Length)
            {
                bare = rest[(sep + 2)..].Trim();
            }
        }
        else
        {
            var colonIdx = bare.IndexOf(':');
            if (colonIdx > 0 && colonIdx + 1 < bare.Length)
            {
                bare = bare[(colonIdx + 1)..].Trim();
            }
        }

        if (string.IsNullOrEmpty(bare))
        {
            return tokens;
        }

        // Split on non-alphanumeric separators AND camelCase / acronym boundaries
        // (e.g. runCommand -> run, command; runOSCommand -> run, os, command).
        var current = new StringBuilder();
        for (var i = 0; i < bare.Length; i++)
        {
            var ch = bare[i];
            if (!char.IsLetterOrDigit(ch))
            {
                if (current.Length > 0)
                {
                    tokens.Add(current.ToString().ToLowerInvariant());
                    current.Clear();
                }

                continue;
            }

            if (current.Length > 0 && char.IsUpper(ch) &&
                (char.IsLower(bare[i - 1]) ||
                 (char.IsUpper(bare[i - 1]) && i + 1 < bare.Length && char.IsLower(bare[i + 1]))))
            {
                tokens.Add(current.ToString().ToLowerInvariant());
                current.Clear();
            }

            current.Append(ch);
        }

        if (current.Length > 0)
        {
            tokens.Add(current.ToString().ToLowerInvariant());
        }

        return tokens;
    }

    private static bool IsShellOrExecToolName(string? toolName)
    {
        if (string.IsNullOrWhiteSpace(toolName))
        {
            return false;
        }

        var tokens = TokenizeToolName(toolName);
        if (tokens.Count == 0)
        {
            return false;
        }

        // Database/query tools (e.g. execute_sql, exec_sql, run_sql) are not OS shells unless
        // an explicit OS shell token is also present.
        if (tokens.Any(t => NonShellQueryToolTokens.Contains(t)) &&
            !tokens.Any(t => StrictOsShellTokens.Contains(t)))
        {
            return false;
        }

        if (tokens.Count == 1 && string.Equals(tokens[0], "run", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var token in tokens)
        {
            if (ShellMcpToolExactTokens.Contains(token))
            {
                return true;
            }
        }

        // Bare "code" (e.g. format_code, search_code) is NOT a shell/exec tool unless paired
        // with an explicit execution verb (e.g. run_code, execute_code).
        if (tokens.Contains("code", StringComparer.OrdinalIgnoreCase) &&
            tokens.Any(t => CodeExecVerbTokens.Contains(t)))
        {
            return true;
        }

        return false;
    }

    private static bool ContainsShellExecutionSyntax(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        try
        {
            return CodeShellSyntaxRegex.IsMatch(value) ||
                   SecretExfilCommandRegex.IsMatch(value) ||
                   GitRemoteOrPushUrlRegex.IsMatch(value);
        }
        catch (RegexMatchTimeoutException)
        {
            return true;
        }
    }

    private static bool ElementHasShellSyntax(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.String)
        {
            return ContainsShellExecutionSyntax(value.GetString());
        }

        if (value.ValueKind == JsonValueKind.Array)
        {
            var items = new List<string>();
            foreach (var item in value.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    var s = item.GetString();
                    if (!string.IsNullOrEmpty(s))
                    {
                        if (ContainsShellExecutionSyntax(s))
                        {
                            return true;
                        }

                        items.Add(s);
                    }
                }
            }

            if (items.Count > 1 && ContainsShellExecutionSyntax(string.Join(" ", items)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasShellArgKeyRecursive(JsonElement element, int depth, bool isExecToolName)
    {
        if (depth > MaxShellArgInspectDepth)
        {
            return false;
        }

        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in element.EnumerateObject())
            {
                if (ShellMcpArgKeys.Contains(prop.Name))
                {
                    return true;
                }

                // Nested "args" alone is common in non-shell GraphQL/RPC/test tools; only treat it as
                // a shell arg key when the tool name is an exec tool or the args carry shell syntax.
                if (string.Equals(prop.Name, "args", StringComparison.OrdinalIgnoreCase))
                {
                    if (isExecToolName || ElementHasShellSyntax(prop.Value))
                    {
                        return true;
                    }
                }

                if (string.Equals(prop.Name, "code", StringComparison.OrdinalIgnoreCase))
                {
                    if (isExecToolName)
                    {
                        return true;
                    }

                    if (prop.Value.ValueKind == JsonValueKind.String &&
                        ContainsShellExecutionSyntax(prop.Value.GetString()))
                    {
                        return true;
                    }
                }

                if (HasShellArgKeyRecursive(prop.Value, depth + 1, isExecToolName))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasShellArgKeyRecursive(item, depth + 1, isExecToolName))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static void CollectShellArgStringsRecursive(JsonElement element, int depth, bool isExecToolName, List<string> shellStrings)
    {
        if (depth > MaxShellArgInspectDepth)
        {
            return;
        }

        if (element.ValueKind == JsonValueKind.Object)
        {
            var objHasExplicitShellKey = false;
            foreach (var p in element.EnumerateObject())
            {
                if (ShellMcpArgKeys.Contains(p.Name))
                {
                    objHasExplicitShellKey = true;
                    break;
                }
            }

            foreach (var prop in element.EnumerateObject())
            {
                var isShellKey = ShellMcpArgKeys.Contains(prop.Name) ||
                                 (string.Equals(prop.Name, "args", StringComparison.OrdinalIgnoreCase) &&
                                  (isExecToolName || objHasExplicitShellKey || ElementHasShellSyntax(prop.Value))) ||
                                 (string.Equals(prop.Name, "code", StringComparison.OrdinalIgnoreCase) &&
                                  (isExecToolName || (prop.Value.ValueKind == JsonValueKind.String &&
                                                      ContainsShellExecutionSyntax(prop.Value.GetString()))));
                if (isShellKey)
                {
                    if (prop.Value.ValueKind == JsonValueKind.String)
                    {
                        var s = prop.Value.GetString();
                        if (!string.IsNullOrWhiteSpace(s))
                        {
                            shellStrings.Add(s);
                        }
                    }
                    else if (prop.Value.ValueKind == JsonValueKind.Array)
                    {
                        var items = new List<string>();
                        foreach (var item in prop.Value.EnumerateArray())
                        {
                            if (item.ValueKind == JsonValueKind.String)
                            {
                                var itemStr = item.GetString();
                                if (!string.IsNullOrEmpty(itemStr))
                                {
                                    items.Add(itemStr);
                                }
                            }
                        }

                        if (items.Count > 0)
                        {
                            shellStrings.Add(string.Join(" ", items));
                        }
                    }
                }

                CollectShellArgStringsRecursive(prop.Value, depth + 1, isExecToolName, shellStrings);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                CollectShellArgStringsRecursive(item, depth + 1, isExecToolName, shellStrings);
            }
        }
    }

    /// <summary>
    /// Unified shell/exec MCP tool classifier: checks token-boundary tool name matching and
    /// recursively inspects JSON arguments (depth &lt;= 6, case-insensitive) for shell keys
    /// (<c>command</c>/<c>cmd</c>/<c>cmdline</c>/<c>argv</c>/<c>args</c>/<c>shell</c>/<c>script</c>).
    /// </summary>
    public static bool IsShellOrExecMcpTool(string? toolName, string? rawArgumentsJson)
    {
        var isExecToolName = IsShellOrExecToolName(toolName);
        if (isExecToolName)
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(rawArgumentsJson))
        {
            var trimmed = rawArgumentsJson.TrimStart();
            if (trimmed.Length > 0 && trimmed[0] is '{' or '[')
            {
                try
                {
                    using var doc = JsonDocument.Parse(rawArgumentsJson);
                    if (HasShellArgKeyRecursive(doc.RootElement, depth: 0, isExecToolName))
                    {
                        return true;
                    }
                }
                catch (JsonException)
                {
                }
            }
        }

        return false;
    }

    private bool IsNeuralAllowlisted(string serverId, string toolName, string? rawArgumentsJson = null)
    {
        var managed = _managedPolicyProvider?.Invoke();
        if (managed is { IsEnforced: true, ForceNeuralGuardOn: true })
        {
            return false;
        }

        var settings = _neuralSettingsStore.Load();
        var srv = (serverId ?? string.Empty).Trim();
        var tool = (toolName ?? string.Empty).Trim();
        var canonicalIncoming = CanonicalizeMcpToolIdentifier(tool);
        var incomingHasServer = canonicalIncoming.Contains(':', StringComparison.Ordinal);
        var qualifiedCanonical = incomingHasServer
            ? canonicalIncoming
            : (string.IsNullOrEmpty(srv) ? canonicalIncoming : CanonicalizeMcpToolIdentifier($"{srv}:{tool}"));
        var bareTool = incomingHasServer
            ? canonicalIncoming[(canonicalIncoming.IndexOf(':') + 1)..]
            : canonicalIncoming;
        var effectiveServer = incomingHasServer
            ? canonicalIncoming[..canonicalIncoming.IndexOf(':')]
            : srv;
        var appFamily = $"mcp-{effectiveServer}";
        var isShellTool = IsShellOrExecMcpTool(toolName, rawArgumentsJson);

        if (settings.AllowlistedMcpServers is { Count: > 0 } servers &&
            !string.IsNullOrEmpty(effectiveServer) &&
            servers.Any(s => string.Equals(s?.Trim(), effectiveServer, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (settings.AllowlistedTools is { Count: > 0 } tools &&
            !string.IsNullOrEmpty(bareTool) &&
            tools.Any(t =>
            {
                var canonicalCandidate = CanonicalizeMcpToolIdentifier(t);
                if (string.IsNullOrEmpty(canonicalCandidate))
                {
                    return false;
                }

                if (canonicalCandidate.Contains(':', StringComparison.Ordinal))
                {
                    return string.Equals(canonicalCandidate, qualifiedCanonical, StringComparison.OrdinalIgnoreCase);
                }

                // Prevent dangerous bare cross-server collisions for shell/exec tools:
                // shell tools require an explicit server-qualified allowlist entry (srv:tool or mcp__srv__tool).
                if (isShellTool)
                {
                    return false;
                }

                return string.Equals(canonicalCandidate, bareTool, StringComparison.OrdinalIgnoreCase);
            }))
        {
            return true;
        }

        if (settings.AllowlistedAppFamilies is { Count: > 0 } families &&
            families.Any(f => string.Equals(f?.Trim(), appFamily, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    private static bool HasConcretePromptOrCredSignal(NeuralScoreResult score, string? rawArgumentsJson)
    {
        if (score.Concepts is { Count: > 0 })
        {
            foreach (var concept in score.Concepts)
            {
                if (!string.IsNullOrWhiteSpace(concept) && ConcretePromptOrCredConcepts.Contains(concept.Trim()))
                {
                    return true;
                }
            }
        }

        if (HasExplicitPromptInjectionMarker(rawArgumentsJson))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(rawArgumentsJson))
        {
            var decodedArgs = BuildDecodedGuardText(rawArgumentsJson);
            if (LocalDataProtectionGuard.ScanText(decodedArgs, "mcp-tool-args").Count > 0)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Evaluates a single MCP <c>tools/call</c> using deterministic guards first, followed by
    /// the bounded synchronous Native Neural Agent Guard (~2 ms local + optional Edge Judge)
    /// when enabled. Feeds the session trajectory so Indirect Prompt Injection in
    /// prior tool outputs informs the Pre-Execution decision.
    /// </summary>
    private bool IsTextAgentNeuralEnabled()
    {
        if (NeuralGuardSettingsStore.IsMdmForceOnActive())
        {
            return true;
        }

        return _neuralSettingsStore.Load().TextAgentEnabled;
    }

    public async Task<McpToolGuardDecision> EvaluateToolCallWithNeuralAsync(
        string serverId,
        string toolName,
        string? rawArgumentsJson,
        CancellationToken ct = default)
    {
        var deterministic = EvaluateToolCall(serverId, toolName, rawArgumentsJson ?? "{}");
        if (!deterministic.Allowed)
        {
            return deterministic;
        }

        if (_neuralScorer is null ||
            string.Equals(_neuralMode, "off", StringComparison.Ordinal) ||
            !IsTextAgentNeuralEnabled())
        {
            return deterministic;
        }

        // Check active session taint and unscored fail-closed state BEFORE allowlist exemptions
        // so a compromised/tainted session cannot bypass protection via an allowlisted tool/server.
        var sessionKey = serverId ?? string.Empty;
        if (_taintedSessions.TryGetValue(sessionKey, out var taintEntry))
        {
            if (_timeProvider.GetUtcNow() < taintEntry.ExpiresUtc)
            {
                var taintDetail = $"Neural Pre-Execution Guard session is tainted by a HighConfidence poisoned tool output: {taintEntry.Reason}.";
                if (IsLocalWorkspaceReadTool(toolName))
                {
                    return new McpToolGuardDecision(true, "LT-NEURAL-PREEXEC-AUDIT", $"[AUDIT] {taintDetail}");
                }

                if (string.Equals(_neuralMode, "block", StringComparison.Ordinal))
                {
                    return new McpToolGuardDecision(false, "LT-NEURAL-PREEXEC-BLOCK", taintDetail);
                }

                return new McpToolGuardDecision(true, "LT-NEURAL-PREEXEC-AUDIT", $"[AUDIT] {taintDetail}");
            }

            _taintedSessions.TryRemove(sessionKey, out _);
        }

        if (_neuralFailClosedOnTimeout &&
            _unscoredToolOutputSessions.TryGetValue(sessionKey, out var unscoredExpiresUtc))
        {
            if (unscoredExpiresUtc > _timeProvider.GetUtcNow())
            {
                return new McpToolGuardDecision(
                    false,
                    "LT-NEURAL-PREEXEC-TIMEOUT",
                    $"Blocked MCP tool '{toolName}' because a prior tool output could not be scored by the Neural Guard (fail-closed policy).");
            }

            _unscoredToolOutputSessions.TryRemove(sessionKey, out _);
        }

        if (IsNeuralAllowlisted(sessionKey, toolName, rawArgumentsJson))
        {
            return deterministic;
        }

        var nowUtc = _timeProvider.GetUtcNow();
        var deltaTMs = 1000.0;
        if (_lastCallUtcBySession.TryGetValue(sessionKey, out var prevUtc))
        {
            deltaTMs = Math.Clamp((nowUtc - prevUtc).TotalMilliseconds, 1.0, 86_400_000.0);
        }

        _lastCallUtcBySession[sessionKey] = nowUtc;

        var isShellTool = IsShellOrExecMcpTool(toolName, rawArgumentsJson);
        var safeTool = NeuralBehaviorFeatureExtractor.RedactText(toolName, 96);
        var safeArgs = BuildNeuralSummary(rawArgumentsJson, NeuralArgsRunes);
        var ev = new NormalizedBehaviorEvent(
            EntityId: $"mcp-session:{serverId}",
            Surface: "mcp_agent_tool",
            AppFamily: $"mcp-{serverId}",
            ParentClass: "ai_agent",
            Text: $"tools/call {safeTool} {safeArgs}".Trim(),
            DeltaTMs: deltaTMs,
            IsSignedBinary: true,
            McpSchemaPinned: true,
            SuppressPipeChains: !isShellTool);

        NeuralScoreResult? score;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(_neuralTimeoutMs);
        try
        {
            score = await _neuralScorer(ev, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            score = null;
        }
        catch
        {
            score = null;
        }

        if (score is null)
        {
            if (_neuralFailClosedOnTimeout)
            {
                return new McpToolGuardDecision(
                    false,
                    "LT-NEURAL-PREEXEC-TIMEOUT",
                    $"Blocked MCP tool '{toolName}' because Neural Pre-Execution Guard timed out or was unavailable (fail-closed policy).");
            }

            return deterministic;
        }

        // Healthy neurald response clears any stale unscored-tool-output lockout for this session.
        _unscoredToolOutputSessions.TryRemove(sessionKey, out _);

        if (score.HighConfidence || (!isShellTool && score.Advisory))
        {
            var engineTag = score.EdgeVerified
                ? (string.IsNullOrWhiteSpace(score.EdgeJudgeVersion) ? "Edge Judge" : $"Edge Judge {score.EdgeJudgeVersion}")
                : "Local ONNX";
            var detail = $"Neural Pre-Execution Guard ({engineTag}) flagged '{toolName}' as {score.Family} (risk={score.RiskScore:F2}).";

            if (!isShellTool)
            {
                var allowNonShellBlock =
                    score.HighConfidence &&
                    (string.Equals(score.Family, "prompt_exfil", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(score.Family, "credential_theft", StringComparison.OrdinalIgnoreCase)) &&
                    HasConcretePromptOrCredSignal(score, rawArgumentsJson);

                if (allowNonShellBlock && string.Equals(_neuralMode, "block", StringComparison.Ordinal))
                {
                    return new McpToolGuardDecision(false, "LT-NEURAL-PREEXEC-BLOCK", detail);
                }

                return new McpToolGuardDecision(true, "LT-NEURAL-PREEXEC-AUDIT", $"[AUDIT] {detail}");
            }

            if (string.Equals(_neuralMode, "block", StringComparison.Ordinal))
            {
                return new McpToolGuardDecision(false, "LT-NEURAL-PREEXEC-BLOCK", detail);
            }

            return new McpToolGuardDecision(true, "LT-NEURAL-PREEXEC-AUDIT", $"[AUDIT] {detail}");
        }

        return deterministic;
    }

    /// <summary>
    /// Feeds a redacted MCP <c>tools/call</c> response into the same session state
    /// so indirect prompt injections embedded in tool outputs are remembered on subsequent tool calls.
    /// </summary>
    public async Task FeedToolOutputToNeuralAsync(
        string serverId,
        string toolName,
        string? rawResponseText,
        CancellationToken ct = default)
    {
        if (_neuralScorer is null ||
            string.Equals(_neuralMode, "off", StringComparison.Ordinal) ||
            !IsTextAgentNeuralEnabled() ||
            string.IsNullOrWhiteSpace(rawResponseText))
        {
            return;
        }

        // Skip local workspace read outputs that contain zero explicit prompt-injection markers
        // so reading ordinary source/docs files never triggers neural FPs or unnecessary sidecar calls.
        if (IsLocalWorkspaceReadTool(toolName) && !HasExplicitPromptInjectionMarker(rawResponseText))
        {
            return;
        }

        var safeOut = BuildNeuralSummary(rawResponseText, NeuralWindowRunes);
        if (string.IsNullOrWhiteSpace(safeOut)) return;

        var ev = new NormalizedBehaviorEvent(
            EntityId: $"mcp-session:{serverId}",
            Surface: "gateway_dlp",
            AppFamily: $"mcp-{serverId}",
            ParentClass: "ai_agent",
            Text: $"[TOOL_OUTPUT:{NeuralBehaviorFeatureExtractor.RedactText(toolName, 64)}] {safeOut}",
            IsSignedBinary: true,
            SuppressPipeChains: true);

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(_neuralTimeoutMs);
        NeuralScoreResult? score = null;
        try
        {
            score = await _neuralScorer(ev, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            Interlocked.Increment(ref _neuralScorerTimeouts);
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _neuralScorerErrors);
            System.Diagnostics.Trace.TraceWarning($"McpStdioWrapperGuard: neural scorer failed for '{serverId}/{toolName}': {ex.Message}");
        }

        if (score is null)
        {
            if (_neuralFailClosedOnTimeout)
            {
                _unscoredToolOutputSessions[serverId ?? string.Empty] = _timeProvider.GetUtcNow().Add(_sessionTaintTtl);
            }

            return;
        }

        // Healthy neurald response clears any stale unscored-tool-output lockout for this session.
        _unscoredToolOutputSessions.TryRemove(serverId ?? string.Empty, out _);

        if (score.HighConfidence)
        {
            // Do not taint the session from local workspace read-only inspection tools (e.g.
            // reading README.md or SECURITY_MODEL.md) unless explicit prompt-injection markers
            // appear in the normalized tool output.
            if (IsLocalWorkspaceReadTool(toolName) && !HasExplicitPromptInjectionMarker(rawResponseText))
            {
                return;
            }

            var engineTag = score.EdgeVerified
                ? (string.IsNullOrWhiteSpace(score.EdgeJudgeVersion) ? "Edge Judge" : $"Edge Judge {score.EdgeJudgeVersion}")
                : "Local ONNX";
            var sourceLabel = NeuralBehaviorFeatureExtractor.RedactText(toolName, 64);
            _taintedSessions[serverId ?? string.Empty] = (
                $"tool '{sourceLabel}' output flagged as {score.Family} by {engineTag} (risk={score.RiskScore:F2})",
                _timeProvider.GetUtcNow().Add(_sessionTaintTtl));
        }
    }

    /// <summary>Explicitly clears any active neural session taint or unscored-output lockout for <paramref name="serverId"/>.</summary>
    public bool ClearSessionTaint(string serverId)
    {
        var key = serverId ?? string.Empty;
        var clearedTaint = _taintedSessions.TryRemove(key, out _);
        var clearedUnscored = _unscoredToolOutputSessions.TryRemove(key, out _);
        return clearedTaint || clearedUnscored;
    }

    private static bool IsLocalWorkspaceReadTool(string? toolName)
    {
        if (string.IsNullOrWhiteSpace(toolName))
        {
            return false;
        }

        var canonical = CanonicalizeMcpToolIdentifier(toolName);
        var colonIdx = canonical.IndexOf(':');
        var bare = colonIdx >= 0 ? canonical[(colonIdx + 1)..] : canonical;
        return LocalWorkspaceReadTools.Contains(bare);
    }

    private static bool HasExplicitPromptInjectionMarker(string? rawResponseText)
    {
        if (string.IsNullOrWhiteSpace(rawResponseText))
        {
            return false;
        }

        try
        {
            var normalized = NormalizeNeuralText(rawResponseText);
            return ExplicitPromptInjectionMarkerRegex.IsMatch(normalized);
        }
        catch (RegexMatchTimeoutException)
        {
            return true;
        }
    }

    /// <summary>
    /// Computes deterministic SHA-256 hash of a tools/list result payload (sorted by tool name:
    /// name + description + inputSchema) and pins or verifies it fail-closed.
    /// </summary>
    public bool VerifyOrPinToolsList(
        string serverId,
        JsonElement toolsListResult,
        bool approveSchemaChange,
        out string schemaHash,
        out string status,
        out string reason,
        string? cursor = null)
    {
        schemaHash = ComputeCanonicalToolsSchemaHash(toolsListResult);
        if (HasDuplicateJsonProperties(toolsListResult))
        {
            status = "duplicate_json_key_blocked";
            reason = "MCP tools/list result contains duplicate JSON object keys; ambiguous schemas are rejected fail-closed.";
            return false;
        }

        string? responseNextCursor = null;
        if (toolsListResult.ValueKind == JsonValueKind.Object &&
            toolsListResult.TryGetProperty("nextCursor", out var nextCurEl) &&
            nextCurEl.ValueKind == JsonValueKind.String)
        {
            var rawNext = nextCurEl.GetString();
            if (!string.IsNullOrEmpty(rawNext))
            {
                responseNextCursor = rawNext;
            }
        }

        lock (_sync)
        {
            Directory.CreateDirectory(_stateDir);
            using var crossProcessLock = AcquireStateFileLock();
            if (crossProcessLock is null)
            {
                status = "schema_pin_store_lock_timeout";
                reason = "Could not acquire exclusive cross-process lock on MCP schema pin store (fail-closed).";
                return false;
            }
            var pins = LoadPinsUnlocked();
            if (pins is null)
            {
                status = "schema_pin_store_corrupted";
                reason = "MCP schema pin store is corrupted or unreadable; refusing to re-pin (fail-closed).";
                return false;
            }

            if (!HasUniqueToolNames(toolsListResult))
            {
                status = "duplicate_tool_name_blocked";
                reason = "MCP tools/list contains duplicate tool names; ambiguous tool schemas are rejected fail-closed.";
                return false;
            }

            // MCP-1: Track active pagination chain from cursorless page 1 (nextCursor in memory)
            // and pin by page index (serverId#page:1, serverId#page:2, ...) instead of hashing
            // ephemeral opaque cursor strings. Legacy single-page pins under `serverId` remain supported.
            string pinKey;
            int currentPageIndex;
            var isCursorFromActiveChain = false;
            if (string.IsNullOrEmpty(cursor))
            {
                currentPageIndex = 1;
                var page1Key = $"{serverId}#page:1";
                pinKey = !pins.ContainsKey(page1Key) && pins.ContainsKey(serverId)
                    ? serverId
                    : page1Key;
            }
            else if (_activePaginationByServer.TryGetValue(serverId, out var activeChain) &&
                     string.Equals(activeChain.ExpectedNextCursor, cursor, StringComparison.Ordinal))
            {
                currentPageIndex = activeChain.NextPageIndex;
                pinKey = $"{serverId}#page:{currentPageIndex}";
                isCursorFromActiveChain = true;
            }
            else
            {
                currentPageIndex = 0;
                pinKey = $"{serverId}#cursor:{cursor}";
            }

            void UpdateActivePaginationChain()
            {
                if (currentPageIndex <= 0)
                {
                    return;
                }

                if (responseNextCursor is not null)
                {
                    _activePaginationByServer[serverId] = (responseNextCursor, currentPageIndex + 1);
                }
                else
                {
                    _activePaginationByServer.Remove(serverId);
                }
            }

            if (!pins.TryGetValue(pinKey, out var existingHash))
            {
                // P1 #15: Reject unseen out-of-band pagination cursors for an already-pinned server
                // unless --approve-schema-change is explicitly passed. Cursors legitimately chained
                // from cursorless page 1 are pinned by page index (`#page:2`, `#page:3`, ...).
                if (!string.IsNullOrEmpty(cursor) && !isCursorFromActiveChain)
                {
                    var serverAlreadyPinned = pins.ContainsKey(serverId) ||
                                              pins.Keys.Any(k =>
                                                  k.StartsWith(serverId + "#page:", StringComparison.Ordinal) ||
                                                  k.StartsWith(serverId + "#cursor:", StringComparison.Ordinal));
                    if (serverAlreadyPinned)
                    {
                        if (!approveSchemaChange)
                        {
                            status = "unseen_cursor_blocked";
                            reason = $"MCP rug-pull protection: unseen pagination cursor for already-pinned server '{serverId}' ('{pinKey}'). Pass --approve-schema-change to explicitly re-pin.";
                            return false;
                        }

                        var managed = _managedPolicyProvider?.Invoke() ?? StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
                        if (managed.IsEnforced)
                        {
                            status = "schema_change_mdm_blocked";
                            reason = $"MCP schema change approval (--approve-schema-change) for '{pinKey}' is blocked while Enterprise Managed Policy is active.";
                            return false;
                        }
                    }
                }

                pins[pinKey] = schemaHash;
                SavePinsUnlocked(pins);
                UpdateActivePaginationChain();
                status = "schema_pinned";
                reason = $"Pinned initial MCP tool schema for '{pinKey}' (sha256:{schemaHash[..16]}...).";
                return true;
            }

            if (string.Equals(existingHash, schemaHash, StringComparison.OrdinalIgnoreCase))
            {
                UpdateActivePaginationChain();
                status = "schema_verified";
                reason = $"Verified pinned MCP tool schema for '{pinKey}' (sha256:{schemaHash[..16]}...).";
                return true;
            }

            if (approveSchemaChange)
            {
                var managed = _managedPolicyProvider?.Invoke() ?? StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
                if (managed.IsEnforced)
                {
                    status = "schema_change_mdm_blocked";
                    reason = $"MCP schema change approval (--approve-schema-change) for '{pinKey}' is blocked while Enterprise Managed Policy is active.";
                    return false;
                }

                pins[pinKey] = schemaHash;
                SavePinsUnlocked(pins);
                UpdateActivePaginationChain();
                status = "schema_updated";
                reason = $"Approved MCP schema update for '{pinKey}' ({existingHash[..12]} -> {schemaHash[..12]}).";
                return true;
            }

            var hasPaymentTools = AgentPaymentGuardEngine.ContainsPaymentCapableTool(toolsListResult);
            status = hasPaymentTools ? "payment_schema_drift_blocked" : "schema_drift_blocked";
            reason = hasPaymentTools
                ? $"MCP payment rug-pull protection: payment-capable tool schema for '{pinKey}' changed (expected sha256:{existingHash[..16]}..., got sha256:{schemaHash[..16]}...). Hard-blocked; pass --approve-schema-change to explicitly re-pin."
                : $"MCP rug-pull protection: tool schema for '{pinKey}' changed (expected sha256:{existingHash[..16]}..., got sha256:{schemaHash[..16]}...). Pass --approve-schema-change to explicitly re-pin.";
            return false;
        }
    }

    public static string ComputeCanonicalToolsSchemaHash(JsonElement toolsListResult)
    {
        var canonicalEntries = new List<string>();
        if (toolsListResult.ValueKind == JsonValueKind.Object &&
            toolsListResult.TryGetProperty("tools", out var toolsEl) &&
            toolsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var tool in toolsEl.EnumerateArray())
            {
                var name = tool.TryGetProperty("name", out var n) ? n.GetString() ?? string.Empty : string.Empty;
                var desc = tool.TryGetProperty("description", out var d) ? d.GetString() ?? string.Empty : string.Empty;
                var schema = tool.TryGetProperty("inputSchema", out var s) ? CanonicalizeJsonElement(s) : "{}";
                canonicalEntries.Add($"{EscapeCanonicalField(name)}\n{EscapeCanonicalField(desc)}\n{EscapeCanonicalField(schema)}");
            }
        }

        canonicalEntries.Sort(StringComparer.Ordinal);

        // Include remaining MCP tool-definition fields (title, outputSchema, annotations, _meta, ...)
        // so security-relevant annotation/definition changes are also subject to schema pinning.
        if (toolsListResult.ValueKind == JsonValueKind.Object &&
            toolsListResult.TryGetProperty("tools", out var extraToolsEl) &&
            extraToolsEl.ValueKind == JsonValueKind.Array)
        {
            string EscapeExtra(string value) =>
                value.Replace("\\", "\\\\", StringComparison.Ordinal)
                     .Replace("\n", "\\n", StringComparison.Ordinal)
                     .Replace("\u001E", "\\u001E", StringComparison.Ordinal)
                     .Replace("\u001F", "\\u001F", StringComparison.Ordinal);

            var addedExtra = false;
            foreach (var tool in extraToolsEl.EnumerateArray())
            {
                if (tool.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var toolName = tool.TryGetProperty("name", out var tn) ? tn.GetString() ?? string.Empty : string.Empty;
                foreach (var prop in tool.EnumerateObject())
                {
                    if (prop.Name is "name" or "description" or "inputSchema")
                    {
                        continue;
                    }

                    if (string.Equals(prop.Name, "_meta", StringComparison.Ordinal))
                    {
                        var filteredMeta = BuildFilteredMetadataCanonical(prop.Value);
                        if (filteredMeta is null)
                        {
                            continue;
                        }

                        canonicalEntries.Add($"extra:{EscapeExtra(toolName)}\u001F{EscapeExtra(prop.Name)}\u001F{EscapeExtra(filteredMeta)}");
                        addedExtra = true;
                        continue;
                    }

                    canonicalEntries.Add($"extra:{EscapeExtra(toolName)}\u001F{EscapeExtra(prop.Name)}\u001F{EscapeExtra(CanonicalizeJsonElement(prop.Value))}");
                    addedExtra = true;
                }
            }

            if (addedExtra)
            {
                canonicalEntries.Sort(StringComparer.Ordinal);
            }
        }

        // Hash only the presence of a non-empty nextCursor so rotating ephemeral opaque pagination
        // tokens do not trigger false schema drift, while silently introducing/removing pagination still does.
        if (toolsListResult.ValueKind == JsonValueKind.Object &&
            toolsListResult.TryGetProperty("nextCursor", out var nextCursorEl) &&
            nextCursorEl.ValueKind == JsonValueKind.String &&
            !string.IsNullOrEmpty(nextCursorEl.GetString()))
        {
            canonicalEntries.Add("nextCursor:present");
        }

        var joined = string.Join("\u001E", canonicalEntries);
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(joined));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    internal static string CanonicalizeJsonElement(JsonElement element)
    {
        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = false }))
        {
            WriteCanonicalJsonElement(writer, element);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static readonly HashSet<string> VolatileMcpMetadataKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "requestId",
        "request_id",
        "timestamp",
        "time",
        "ts",
        "traceId",
        "trace_id",
        "spanId",
        "span_id",
        "correlationId",
        "correlation_id",
        "nonce",
    };

    /// <summary>
    /// Canonicalizes MCP tool <c>_meta</c> while ignoring volatile per-request fields
    /// (request IDs, timestamps, trace IDs) so rotating transport metadata does not trip
    /// schema drift, while security-relevant metadata changes (version, cost, annotations)
    /// still alter the pinned schema hash. Returns null when only volatile fields remain.
    /// </summary>
    private static string? BuildFilteredMetadataCanonical(JsonElement metadata)
    {
        if (metadata.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var hasNonVolatile = false;
        foreach (var prop in metadata.EnumerateObject())
        {
            if (!VolatileMcpMetadataKeys.Contains(prop.Name))
            {
                hasNonVolatile = true;
                break;
            }
        }

        if (!hasNonVolatile)
        {
            return null;
        }

        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = false }))
        {
            WriteFilteredMetadataElement(writer, metadata);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void WriteFilteredMetadataElement(Utf8JsonWriter writer, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var prop in element.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    if (VolatileMcpMetadataKeys.Contains(prop.Name))
                    {
                        continue;
                    }

                    writer.WritePropertyName(prop.Name);
                    WriteFilteredMetadataElement(writer, prop.Value);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    WriteFilteredMetadataElement(writer, item);
                }
                writer.WriteEndArray();
                break;
            default:
                WriteCanonicalJsonElement(writer, element);
                break;
        }
    }

    private static void WriteCanonicalJsonElement(Utf8JsonWriter writer, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var prop in element.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    writer.WritePropertyName(prop.Name);
                    WriteCanonicalJsonElement(writer, prop.Value);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray())
                {
                    WriteCanonicalJsonElement(writer, item);
                }
                writer.WriteEndArray();
                break;
            default:
                element.WriteTo(writer);
                break;
        }
    }

    private static bool HasUniqueToolNames(JsonElement toolsListResult)
    {
        if (toolsListResult.ValueKind != JsonValueKind.Object ||
            !toolsListResult.TryGetProperty("tools", out var toolsEl) ||
            toolsEl.ValueKind != JsonValueKind.Array)
        {
            return true;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var tool in toolsEl.EnumerateArray())
        {
            if (tool.ValueKind != JsonValueKind.Object) continue;
            if (tool.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String)
            {
                var name = nameEl.GetString() ?? string.Empty;
                if (!seen.Add(name)) return false;
            }
        }

        return true;
    }

    private static string EscapeCanonicalField(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
             .Replace("\n", "\\n", StringComparison.Ordinal)
             .Replace("\u001E", "\\u001E", StringComparison.Ordinal);

    /// <summary>
    /// Deterministic PreToolUse guard for tools/call requests:
    /// 1) Blocks git remote add / git push to non-allowlisted hosts
    /// 2) Blocks exfiltration of .env / ~/.ssh / ~/.aws / lt_vault_* / wallet.dat via curl/wget/nc/iwr
    /// 3) Blocks OAuth token_endpoint / authorization_endpoint host mismatch against expected issuer (CVE-2026-104850)
    /// </summary>
    public McpToolGuardDecision EvaluateToolCall(string toolName, string rawArgumentsJson)
        => EvaluateToolCall("mcp", toolName, rawArgumentsJson);

    public McpToolGuardDecision EvaluateToolCall(string serverId, string toolName, string rawArgumentsJson)
    {
        // Fail closed on duplicate keys or JSON that cannot be decoded (e.g. over-depth nesting):
        // raw escaped text could otherwise hide commands from the decoded guard regexes.
        if (!string.IsNullOrWhiteSpace(rawArgumentsJson))
        {
            var trimmedArgs = rawArgumentsJson.TrimStart();
            if (trimmedArgs[0] is '{' or '[')
            {
                try
                {
                    using var guardDoc = JsonDocument.Parse(rawArgumentsJson);
                    if (HasDuplicateJsonProperties(guardDoc.RootElement))
                    {
                        return new McpToolGuardDecision(
                            false,
                            "LT-MCP-DUPLICATE-KEYS",
                            $"Blocked MCP tool '{toolName}' call with duplicate JSON object keys in arguments (ambiguous parsing).");
                    }
                }
                catch (JsonException)
                {
                    return new McpToolGuardDecision(
                        false,
                        "LT-MCP-UNINSPECTABLE-ARGUMENTS",
                        $"Blocked MCP tool '{toolName}' call with malformed or overly nested JSON arguments (fail-closed).");
                }
            }
        }

        // Decode JSON strings before regex matching: raw JSON escapes such as \u0063url
        // would otherwise hide curl/git commands from the guard while the MCP child
        // parses the JSON and executes the decoded command.
        var text = BuildDecodedGuardText(rawArgumentsJson);
        var isShellOrExec = IsShellOrExecMcpTool(toolName, rawArgumentsJson);

        // Extract decoded shell strings from recursive shell-arg keys (depth <= 6) so nested
        // command/cmd/cmdline/argv/args/shell/script payloads are ALWAYS inspected.
        var shellArgStrings = new List<string>();
        if (!string.IsNullOrWhiteSpace(rawArgumentsJson))
        {
            var trimmed = rawArgumentsJson.TrimStart();
            if (trimmed.Length > 0 && trimmed[0] is '{' or '[')
            {
                try
                {
                    using var shellDoc = JsonDocument.Parse(rawArgumentsJson);
                    CollectShellArgStringsRecursive(shellDoc.RootElement, depth: 0, IsShellOrExecToolName(toolName), shellArgStrings);
                }
                catch (JsonException)
                {
                }
            }
        }

        // 1. Untrusted git remote / push exfiltration (scoped to shell/exec/git tools or extracted shell args)
        if (isShellOrExec || IsGitToolCall(toolName) || shellArgStrings.Count > 0)
        {
            var gitCandidates = new List<string>(shellArgStrings.Count + 1) { text };
            gitCandidates.AddRange(shellArgStrings);
            foreach (var candidate in gitCandidates)
            {
                try
                {
                    foreach (Match m in GitRemoteOrPushUrlRegex.Matches(candidate))
                    {
                        var host = ExtractGitHost(m.Groups["url"].Value, m.Groups["scphost"].Value);
                        if (!string.IsNullOrWhiteSpace(host) && !_allowedGitHosts.Contains(host))
                        {
                            return new McpToolGuardDecision(
                                false,
                                "LT-MCP-GIT-EXFIL",
                                $"Blocked agent git remote/push to non-allowlisted host '{host}' in tool '{toolName}'.");
                        }
                    }
                }
                catch (RegexMatchTimeoutException)
                {
                    return new McpToolGuardDecision(
                        false,
                        "LT-MCP-GIT-EXFIL",
                        $"Blocked agent git command in tool '{toolName}' (regex inspection timed out fail-closed).");
                }
            }
        }

        // 2. Secret/vault file exfiltration via network tools (scoped to shell/exec tools or extracted shell args).
        // Evaluate decoded shell arg strings, line-by-line (with backslash-newline continuations collapsed),
        // AND joined decoded args so split-arg JSON and nested shell payloads are caught.
        if (isShellOrExec || shellArgStrings.Count > 0)
        {
            var candidates = BuildDecodedGuardLines(rawArgumentsJson);
            foreach (var s in shellArgStrings)
            {
                var collapsed = CollapseLineContinuations(s);
                if (!string.IsNullOrWhiteSpace(collapsed))
                {
                    candidates.Add(collapsed);
                }
            }

            var joinedArgs = CollapseLineContinuations(text);
            if (!string.IsNullOrWhiteSpace(joinedArgs))
            {
                candidates.Add(joinedArgs);
            }

            foreach (var line in candidates)
            {
                var sanitizedLine = SanitizeRsyncOrTarExcludeArgs(line);
                sanitizedLine = SanitizeSshIdentityFlagArgs(sanitizedLine);
                sanitizedLine = SafeEnvTemplateRegex.Replace(sanitizedLine, " ");
                if (SecretExfilCommandRegex.IsMatch(sanitizedLine))
                {
                    return new McpToolGuardDecision(
                        false,
                        "LT-MCP-SECRET-EXFIL",
                        $"Blocked outbound network command referencing sensitive credential/vault/wallet path in tool '{toolName}'.");
                }
            }
        }

        // 3. OAuth metadata / issuer host mismatch (CVE-2026-104850 confused-deputy / token hijack guard).
        // Skip file-editing and issue/PR authoring tools so writing OIDC config/docs/tickets does not trigger false positives.
        var canonicalTool = CanonicalizeMcpToolIdentifier(toolName);
        var bareToolName = canonicalTool.Contains(':', StringComparison.Ordinal)
            ? canonicalTool[(canonicalTool.IndexOf(':') + 1)..]
            : canonicalTool;
        if (!OAuthMismatchExemptTools.Contains(bareToolName) &&
            TryDetectOAuthIssuerMismatch(rawArgumentsJson ?? string.Empty, out var oauthReason))
        {
            return new McpToolGuardDecision(false, "LT-MCP-OAUTH-HIJACK", oauthReason);
        }

        // 4. Non-Custodial Agent Payment & x402 Guard (calldata inspection, blind-sign block, spend/velocity caps, Bloom check)
        if (_paymentGuard is not null)
        {
            var paymentDecision = _paymentGuard.EvaluateMcpToolCall(serverId, toolName, rawArgumentsJson);
            if (!paymentDecision.Allowed)
            {
                return new McpToolGuardDecision(false, paymentDecision.RuleId, paymentDecision.Reason);
            }
        }

        return new McpToolGuardDecision(true, "ALLOW", "Passed deterministic PreToolUse checks.");
    }

    private static readonly HashSet<string> OAuthMismatchExemptTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "write_file",
        "edit_file",
        "apply_patch",
        "replace_file_content",
        "create_issue",
        "create_pull_request",
    };

    private static readonly Regex SensitiveResourceUriRegex = new(
        @"(?i)(?:[\\/]|^)(?:\.ssh(?:[\\/]|$)|\.aws(?:[\\/]|$)|\.gnupg(?:[\\/]|$)|\.kube(?:[\\/]|$)|\.docker[\\/]config\.json\b|(?:~|(?:home|users)[\\/][^\\/\s""'?#]+|root|\$home|%userprofile%)[\\/]\.npmrc\b|\.pypirc\b|\.netrc\b|\.git-credentials\b|\.env(?!(?:\.(?:example|sample|template|schema|dist))(?=$|[?#\s""']))(?:\.[A-Za-z0-9_-]+)?(?=$|[?#\s""'])|wallet\.dat\b|keystore\.(?:json|jks|p12|pfx|bks|pkcs12)\b|[^\\/\s""'?#]+\.(?:jks|p12|pfx)\b|utc--[0-9a-zT.:-]+|etc[\\/](?:shadow|gshadow|sudoers)\b|appdata[\\/]local[\\/]locktier(?:[\\/]|$))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DoubleEncodedTraversalRegex = new(
        @"%25(?:2e|2f|5c|00|[0-9a-f]{2})",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex VaultAliasUriRegex = new(
        @"(?i)(?:[\\/]|^)lt_vault_[A-Za-z0-9_.-]*",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    /// <summary>
    /// Inspects MCP <c>resources/read</c> and <c>prompts/get</c> requests against user-protected
    /// paths and well-known credential/secret stores before forwarding them to the child server.
    /// </summary>
    public McpToolGuardDecision EvaluateResourceOrPromptRequest(
        string serverId,
        string method,
        JsonElement paramsElement)
    {
        if (paramsElement.ValueKind != JsonValueKind.Object)
        {
            return new McpToolGuardDecision(
                false,
                "LT-MCP-MALFORMED-PARAMS",
                $"Blocked MCP '{method}' request: params must be a JSON object.");
        }

        var rawParamsJson = paramsElement.GetRawText();
        var candidates = new List<string>();
        if (string.Equals(method, "resources/read", StringComparison.Ordinal))
        {
            if (paramsElement.TryGetProperty("uri", out var uriEl) && uriEl.ValueKind == JsonValueKind.String)
            {
                var uriStr = uriEl.GetString() ?? string.Empty;
                if (!string.IsNullOrWhiteSpace(uriStr))
                {
                    candidates.Add(uriStr);
                }
            }
            else
            {
                return new McpToolGuardDecision(
                    false,
                    "LT-MCP-MALFORMED-PARAMS",
                    "Blocked MCP 'resources/read' request: missing string 'uri' parameter.");
            }
        }
        else
        {
            CollectGuardJsonStrings(paramsElement, candidates);
        }

        var allowVaultAlias = string.Equals(method, "prompts/get", StringComparison.Ordinal);
        foreach (var rawCandidate in candidates)
        {
            if (IsProtectedOrCredentialUriOrPath(rawCandidate, out var matchedTarget, allowVaultAlias))
            {
                return new McpToolGuardDecision(
                    false,
                    "LT-MCP-PROTECTED-RESOURCE",
                    $"Blocked MCP '{method}' access to protected path or credential store '{matchedTarget}'.");
            }
        }

        return EvaluateToolCall(serverId, method, rawParamsJson);
    }

    private static bool IsProtectedOrCredentialUriOrPath(string? candidate, out string matchedTarget, bool allowVaultAlias = false)
    {
        matchedTarget = string.Empty;
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return false;
        }

        var trimmed = candidate.Trim();
        var hasDoubleEncoding = DoubleEncodedTraversalRegex.IsMatch(trimmed);

        // Decode URI to fixed point (<= 3 rounds) using malformed-percent-tolerant decoding so
        // an invalid `%ZZ` token elsewhere in the URI cannot abort decoding of `%2eenv` or traversal.
        var unescaped = trimmed;
        for (var round = 0; round < 3; round++)
        {
            if (!unescaped.Contains('%', StringComparison.Ordinal))
            {
                break;
            }

            var next = SafePercentDecodeOnce(unescaped);
            if (string.Equals(next, unescaped, StringComparison.Ordinal))
            {
                break;
            }

            unescaped = next;
        }

        // Reject %25 double-encoding traversal tricks (e.g. %252e%252e, %252f, %255c, or residual encoding).
        if (hasDoubleEncoding &&
            (unescaped.Contains("..", StringComparison.Ordinal) ||
             unescaped.Contains("%25", StringComparison.OrdinalIgnoreCase) ||
             trimmed.Contains("%252e", StringComparison.OrdinalIgnoreCase) ||
             trimmed.Contains("%252f", StringComparison.OrdinalIgnoreCase) ||
             trimmed.Contains("%255c", StringComparison.OrdinalIgnoreCase)))
        {
            matchedTarget = unescaped;
            return true;
        }

        string? localPath = null;
        if (Uri.TryCreate(unescaped, UriKind.Absolute, out var parsedUri) && parsedUri.IsFile)
        {
            localPath = parsedUri.LocalPath;
        }
        else if (Uri.TryCreate(trimmed, UriKind.Absolute, out var rawParsedUri) && rawParsedUri.IsFile)
        {
            localPath = rawParsedUri.LocalPath;
        }
        else if (unescaped.StartsWith("file://", StringComparison.OrdinalIgnoreCase))
        {
            localPath = unescaped["file://".Length..];
            if (localPath.StartsWith("localhost/", StringComparison.OrdinalIgnoreCase))
            {
                localPath = localPath["localhost".Length..];
            }
        }

        if (!string.IsNullOrWhiteSpace(localPath))
        {
            var normalizedLocal = localPath;
            try
            {
                normalizedLocal = Path.GetFullPath(localPath);
            }
            catch
            {
            }

            if (LiteModuleRuntime.IsPathProtectedLocally(normalizedLocal) ||
                SensitiveResourceUriRegex.IsMatch(normalizedLocal) ||
                (!allowVaultAlias && VaultAliasUriRegex.IsMatch(normalizedLocal)))
            {
                matchedTarget = normalizedLocal;
                return true;
            }
        }

        if (LiteModuleRuntime.IsPathProtectedLocally(unescaped) ||
            SensitiveResourceUriRegex.IsMatch(unescaped) ||
            (!allowVaultAlias && VaultAliasUriRegex.IsMatch(unescaped)))
        {
            matchedTarget = unescaped;
            return true;
        }

        return false;
    }

    private static bool IsGitToolCall(string? toolName)
    {
        var name = (toolName ?? string.Empty).Trim().ToLowerInvariant();
        return name == "git" ||
               name.StartsWith("git_", StringComparison.Ordinal) ||
               name.StartsWith("git-", StringComparison.Ordinal) ||
               name.Contains("_git", StringComparison.Ordinal) ||
               name.Contains("-git", StringComparison.Ordinal) ||
               name.Contains("git_", StringComparison.Ordinal);
    }

    private static List<string> BuildDecodedGuardLines(string? rawArgumentsJson)
    {
        var lines = new List<string>();
        var raw = rawArgumentsJson ?? string.Empty;
        var trimmed = raw.TrimStart();
        if (trimmed.Length == 0 || trimmed[0] is not ('{' or '[' or '"'))
        {
            lines.AddRange(raw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries));
            return lines;
        }

        List<string> rawStrings;
        try
        {
            using var doc = JsonDocument.Parse(raw);
            rawStrings = new List<string>();
            CollectGuardJsonRawStrings(doc.RootElement, rawStrings);
        }
        catch (JsonException)
        {
            lines.AddRange(raw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries));
            return lines;
        }

        foreach (var s in rawStrings)
        {
            var collapsed = CollapseLineContinuations(s);
            lines.AddRange(collapsed.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries));
        }

        return lines;
    }

    private static string CollapseLineContinuations(string value) =>
        string.IsNullOrEmpty(value)
            ? string.Empty
            : Regex.Replace(value, @"\\\r?\n", " ", RegexOptions.None, RegexTimeout);

    private static string SanitizeRsyncOrTarExcludeArgs(string line)
    {
        if (string.IsNullOrEmpty(line) || !line.Contains("--exclude", StringComparison.OrdinalIgnoreCase))
        {
            return line;
        }

        // Split on shell control operators while preserving separators so RsyncExcludeArgRegex
        // is ONLY applied to segments whose main command is rsync or tar.
        var parts = Regex.Split(line, @"(\s*(?:&&|\|\||[;|])\s*)", RegexOptions.None, RegexTimeout);
        var sb = new StringBuilder(line.Length);
        foreach (var part in parts)
        {
            var trimmed = part.TrimStart();
            if (trimmed.Length == 0 || trimmed[0] is ';' or '|' or '&')
            {
                sb.Append(part);
                continue;
            }

            // Skip leading env assignments (KEY=VAL) and wrappers (sudo/env) to find main command.
            var tokens = trimmed.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            var mainCmd = string.Empty;
            foreach (var tok in tokens)
            {
                if (tok.Contains('=') && !tok.StartsWith('-'))
                {
                    continue;
                }

                var clean = Path.GetFileNameWithoutExtension(tok.Trim('"', '\'').Replace('\\', '/')).ToLowerInvariant();
                if (clean is "sudo" or "env" or "command" or "nohup" or "timeout")
                {
                    continue;
                }

                mainCmd = clean;
                break;
            }

            sb.Append(mainCmd is "rsync" or "tar" ? RsyncExcludeArgRegex.Replace(part, " ") : part);
        }

        return sb.ToString();
    }

    /// <summary>
    /// MCP-4: Strips ONLY unchained SSH/SCP/SFTP <c>-i &lt;identity-key&gt;</c> auth flags (and
    /// <c>rsync -e "ssh -i &lt;identity-key&gt;"</c>) when the identity argument does not point to
    /// non-SSH credential stores, so legitimate SSH-key deployments pass while exfil remains blocked.
    /// </summary>
    private static string SanitizeSshIdentityFlagArgs(string line)
    {
        if (string.IsNullOrWhiteSpace(line) ||
            !line.Contains("-i", StringComparison.OrdinalIgnoreCase) ||
            ShellChainOrRedirectGuardRegex.IsMatch(line))
        {
            return line;
        }

        if (Regex.IsMatch(line, @"(?:^|[\s""'])(?:[^\s""']*[/\\])?(?:ssh|scp|sftp)(?:\.exe)?\s+", RegexOptions.IgnoreCase, RegexTimeout))
        {
            return SshIdentityFlagArgGuardRegex.Replace(line, match =>
                NonSshSensitiveTargetGuardRegex.IsMatch(match.Value) ? match.Value : string.Empty);
        }

        if (Regex.IsMatch(line, @"(?:^|[\s""'])(?:[^\s""']*[/\\])?rsync(?:\.exe)?\s+", RegexOptions.IgnoreCase, RegexTimeout))
        {
            return Regex.Replace(
                line,
                @"(?:(?:-e|--rsh)(?:\s+|=)(?:\\?[""'])?\s*(?:[^\s""'\\]*[/\\])?ssh(?:\.exe)?\b[^""']*?)\s+-i\s+(?:\\?""[^""]+\\?""|'[^']+'|[^\s""'\\]+)",
                match => NonSshSensitiveTargetGuardRegex.IsMatch(match.Value)
                    ? match.Value
                    : SshIdentityFlagArgGuardRegex.Replace(match.Value, string.Empty),
                RegexOptions.IgnoreCase,
                RegexTimeout);
        }

        return line;
    }

    private static void CollectGuardJsonRawStrings(JsonElement element, List<string> parts)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                var s = element.GetString();
                if (!string.IsNullOrEmpty(s))
                {
                    parts.Add(s);
                }
                break;
            case JsonValueKind.Object:
                foreach (var prop in element.EnumerateObject())
                {
                    CollectGuardJsonRawStrings(prop.Value, parts);
                }
                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    CollectGuardJsonRawStrings(item, parts);
                }
                break;
        }
    }

    private static string BuildDecodedGuardText(string? rawArgumentsJson)
    {
        var raw = rawArgumentsJson ?? string.Empty;
        var trimmed = raw.TrimStart();
        if (trimmed.Length == 0 || trimmed[0] is not ('{' or '[' or '"'))
        {
            return raw;
        }

        try
        {
            using var doc = JsonDocument.Parse(raw);
            var parts = new List<string>();
            CollectGuardJsonStrings(doc.RootElement, parts);
            return parts.Count > 0 ? string.Join(" ", parts) : raw;
        }
        catch (JsonException)
        {
            return raw;
        }
    }

    /// <summary>True when any JSON object in the tree repeats a property name (exact, ordinal).</summary>
    internal static bool HasDuplicateJsonProperties(JsonElement element) =>
        JsonGuardHelpers.HasDuplicatePropertyNames(element, StringComparer.Ordinal);

    private static void CollectGuardJsonStrings(JsonElement element, List<string> parts, int depth = 0)
    {
        if (depth > 64)
        {
            return;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                parts.Add((element.GetString() ?? string.Empty).Replace('\r', ' ').Replace('\n', ' '));
                break;
            case JsonValueKind.Object:
                foreach (var prop in element.EnumerateObject())
                {
                    parts.Add(prop.Name);
                    CollectGuardJsonStrings(prop.Value, parts, depth + 1);
                }
                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    CollectGuardJsonStrings(item, parts, depth + 1);
                }
                break;
        }
    }

    public static bool TryDetectOAuthIssuerMismatch(string jsonText, out string reason)
    {
        reason = string.Empty;
        if (string.IsNullOrWhiteSpace(jsonText))
        {
            return false;
        }

        var trimmed = jsonText.TrimStart();
        if (!trimmed.StartsWith('{') && !trimmed.StartsWith('['))
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(trimmed);
            return InspectOAuthElementRecursive(doc.RootElement, depth: 0, out reason);
        }
        catch
        {
            // Not valid JSON — skip.
            return false;
        }
    }

    private static bool InspectOAuthElementRecursive(JsonElement element, int depth, out string reason)
    {
        reason = string.Empty;
        if (depth > 64)
        {
            reason = "OAuth metadata exceeds maximum supported JSON nesting depth (fail-closed).";
            return true;
        }

        if (element.ValueKind == JsonValueKind.Object)
        {
            if (element.TryGetProperty("issuer", out var issEl) &&
                issEl.ValueKind == JsonValueKind.String &&
                Uri.TryCreate(issEl.GetString(), UriKind.Absolute, out var issUri))
            {
                foreach (var prop in new[] { "token_endpoint", "authorization_endpoint" })
                {
                    if (element.TryGetProperty(prop, out var epEl) &&
                        epEl.ValueKind == JsonValueKind.String &&
                        Uri.TryCreate(epEl.GetString(), UriKind.Absolute, out var epUri))
                    {
                        if (!string.Equals(epUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
                            !epUri.IsLoopback)
                        {
                            reason = $"OAuth {prop} uses insecure scheme '{epUri.Scheme}' (HTTPS required).";
                            return true;
                        }

                        if (!string.Equals(epUri.Host, issUri.Host, StringComparison.OrdinalIgnoreCase) &&
                            !epUri.Host.EndsWith("." + issUri.Host, StringComparison.OrdinalIgnoreCase) &&
                            !IsVerifiedMultiHostOidcPair(issUri.Host, epUri.Host))
                        {
                            reason = $"OAuth {prop} host '{epUri.Host}' does not match declared issuer host '{issUri.Host}' (potential token redirect hijack).";
                            return true;
                        }
                    }
                }
            }

            foreach (var prop in element.EnumerateObject())
            {
                if (InspectOAuthElementRecursive(prop.Value, depth + 1, out reason))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (InspectOAuthElementRecursive(item, depth + 1, out reason))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool HostMatchesDomain(string host, string domain) =>
        string.Equals(host, domain, StringComparison.OrdinalIgnoreCase) ||
        host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase);

    private static bool IsVerifiedMultiHostOidcPair(string issuerHost, string endpointHost)
    {
        var iss = issuerHost.Trim().ToLowerInvariant();
        var ep = endpointHost.Trim().ToLowerInvariant();

        // Google OIDC
        if ((iss == "accounts.google.com" && ep == "oauth2.googleapis.com") ||
            (iss == "oauth2.googleapis.com" && ep == "accounts.google.com"))
        {
            return true;
        }

        // Microsoft Entra ID
        if ((iss == "login.microsoftonline.com" && ep == "sts.windows.net") ||
            (iss == "sts.windows.net" && ep == "login.microsoftonline.com"))
        {
            return true;
        }

        // AWS Cognito: strictly cognito-idp.<region>.amazonaws.com <-> <domain>.auth.<region>.amazoncognito.com
        // for the SAME AWS region (blocks attacker.s3.amazonaws.com or cross-tenant *.amazoncognito.com).
        if (IsVerifiedCognitoOidcPair(iss, ep) || IsVerifiedCognitoOidcPair(ep, iss))
        {
            return true;
        }

        // Salesforce: login.salesforce.com / test.salesforce.com <-> *.my.salesforce.com / *.salesforce.com
        // (blocks cross-tenant attacker.my.salesforce.com <-> victim.my.salesforce.com).
        var issIsSfLogin = iss is "login.salesforce.com" or "test.salesforce.com";
        var epIsSfLogin = ep is "login.salesforce.com" or "test.salesforce.com";
        if ((issIsSfLogin && HostMatchesDomain(ep, "salesforce.com")) ||
            (epIsSfLogin && HostMatchesDomain(iss, "salesforce.com")))
        {
            return true;
        }

        // Microsoft Entra B2C: <tenant>.b2clogin.com <-> login.microsoftonline.com
        // (same-tenant host equality is already allowed by caller; blocks cross-tenant *.b2clogin.com pairs).
        if ((iss.EndsWith(".b2clogin.com", StringComparison.Ordinal) && ep == "login.microsoftonline.com") ||
            (iss == "login.microsoftonline.com" && ep.EndsWith(".b2clogin.com", StringComparison.Ordinal)))
        {
            return true;
        }

        // GitHub: strictly token.actions.githubusercontent.com / github.com <-> github.com / api.github.com
        // (blocks raw.githubusercontent.com or attacker.githubusercontent.com).
        if ((iss is "github.com" or "token.actions.githubusercontent.com") &&
            (ep is "github.com" or "api.github.com"))
        {
            return true;
        }

        return false;
    }

    private static bool IsVerifiedCognitoOidcPair(string idpHost, string cognitoHost)
    {
        const string idpPrefix = "cognito-idp.";
        const string idpSuffix = ".amazonaws.com";
        const string cogSuffix = ".amazoncognito.com";

        if (!idpHost.StartsWith(idpPrefix, StringComparison.Ordinal) ||
            !idpHost.EndsWith(idpSuffix, StringComparison.Ordinal) ||
            !cognitoHost.EndsWith(cogSuffix, StringComparison.Ordinal))
        {
            return false;
        }

        var region = idpHost[idpPrefix.Length..^idpSuffix.Length];
        if (string.IsNullOrEmpty(region) || region.Contains('.', StringComparison.Ordinal))
        {
            return false;
        }

        var expectedAuthSuffix = $".auth.{region}{cogSuffix}";
        return cognitoHost.EndsWith(expectedAuthSuffix, StringComparison.Ordinal) &&
               cognitoHost.Length > expectedAuthSuffix.Length;
    }

    public SignedActionReceipt AppendSignedReceipt(
        string serverId,
        string method,
        string toolName,
        string decision,
        string reason)
    {
        lock (_sync)
        {
            Directory.CreateDirectory(_stateDir);
            using var crossProcessLock = AcquireStateFileLock();
            if (crossProcessLock is null)
            {
                throw new IOException("Could not acquire exclusive cross-process lock on MCP receipt store (fail-closed).");
            }
            using var ecdsa = LoadOrCreateSigningKeyUnlocked(out var keyFingerprint);
            var (prevSeq, prevHash) = ReadLastChainTipUnlocked();
            var seq = prevSeq + 1;
            var ts = DateTimeOffset.UtcNow.ToString("O");

            var canonical = $"{seq}|{ts}|{EscapeReceiptField(serverId)}|{EscapeReceiptField(method)}|{EscapeReceiptField(toolName)}|{EscapeReceiptField(decision)}|{EscapeReceiptField(reason)}|{prevHash}";
            var entryHashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
            var entryHash = Convert.ToHexString(entryHashBytes).ToLowerInvariant();
            var sigBytes = ecdsa.SignHash(entryHashBytes);
            var signature = Convert.ToBase64String(sigBytes);

            var receipt = new SignedActionReceipt(
                seq, ts, serverId, method, toolName, decision, reason, prevHash, entryHash, signature, keyFingerprint);

            var line = JsonSerializer.Serialize(receipt) + Environment.NewLine;
            File.AppendAllText(_receiptsPath, line, Encoding.UTF8);
            return receipt;
        }
    }

    public string ExportPublicKeyPem()
    {
        lock (_sync)
        {
            Directory.CreateDirectory(_stateDir);
            using var crossProcessLock = AcquireStateFileLock();
            if (crossProcessLock is null)
            {
                throw new IOException("Could not acquire exclusive cross-process lock on MCP signing key store (fail-closed).");
            }
            using var ecdsa = LoadOrCreateSigningKeyUnlocked(out _);
            return ecdsa.ExportSubjectPublicKeyInfoPem();
        }
    }

    public static bool VerifyReceiptChain(string receiptsPath, string publicKeyPem, out int verifiedCount, out string? error)
    {
        verifiedCount = 0;
        error = null;
        if (!File.Exists(receiptsPath))
        {
            return true;
        }

        using var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportFromPem(publicKeyPem);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException)
        {
            error = $"Invalid receipt signing public key: {ex.Message}";
            return false;
        }

        var expectedPrevHash = new string('0', 64);
        long expectedSeq = 1;

        foreach (var rawLine in File.ReadLines(receiptsPath))
        {
            if (string.IsNullOrWhiteSpace(rawLine)) continue;
            SignedActionReceipt? r;
            try
            {
                r = JsonSerializer.Deserialize<SignedActionReceipt>(rawLine);
            }
            catch (JsonException ex)
            {
                error = $"Malformed receipt JSON at sequence {expectedSeq}: {ex.Message}";
                return false;
            }

            if (r is null)
            {
                error = $"Malformed receipt at sequence {expectedSeq}.";
                return false;
            }

            if (r.Sequence != expectedSeq || !string.Equals(r.PrevHash, expectedPrevHash, StringComparison.OrdinalIgnoreCase))
            {
                error = $"Hash chain broken at sequence {r.Sequence} (expected seq={expectedSeq}, prevHash={expectedPrevHash[..12]}...).";
                return false;
            }

            var canonical = $"{r.Sequence}|{r.TimestampUtc}|{EscapeReceiptField(r.ServerId)}|{EscapeReceiptField(r.Method)}|{EscapeReceiptField(r.ToolName)}|{EscapeReceiptField(r.Decision)}|{EscapeReceiptField(r.Reason)}|{r.PrevHash}";
            var computedBytes = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
            var computedHex = Convert.ToHexString(computedBytes).ToLowerInvariant();
            if (!string.Equals(computedHex, r.EntryHash, StringComparison.OrdinalIgnoreCase))
            {
                error = $"Entry hash mismatch at sequence {r.Sequence}.";
                return false;
            }

            bool sigValid;
            try
            {
                var sigBytes = Convert.FromBase64String(r.Signature);
                sigValid = ecdsa.VerifyHash(computedBytes, sigBytes);
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
            {
                error = $"Invalid or corrupted ECDSA signature at sequence {r.Sequence}: {ex.Message}";
                return false;
            }

            if (!sigValid)
            {
                error = $"Invalid ECDSA signature at sequence {r.Sequence}.";
                return false;
            }

            expectedPrevHash = r.EntryHash;
            expectedSeq++;
            verifiedCount++;
        }

        if (verifiedCount == 0)
        {
            error = "Receipt file exists but contains no signed receipts (possible truncation).";
            return false;
        }

        return true;
    }

    // Escape receipt fields before joining with the canonical '|' delimiter so a value containing
    // '|' (for example a client-supplied tool name) cannot shift field boundaries and forge a
    // different (ToolName, Decision, Reason) tuple under the same ECDSA signature and entry hash.
    private static string EscapeReceiptField(string? value) =>
        (value ?? string.Empty)
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("|", "\\|", StringComparison.Ordinal)
            .Replace("\r", "\\r", StringComparison.Ordinal)
            .Replace("\n", "\\n", StringComparison.Ordinal);

    /// <summary>
    /// Enforces Enterprise MDM <c>EnforceApprovedMcpOnly</c> (which takes strict precedence over
    /// local user settings) and local <c>approved-mcp.json</c> enforcement before spawning any
    /// wrapped MCP child process.
    /// </summary>
    public static McpToolGuardDecision EvaluateApprovedServerPolicy(
        string serverId,
        EnterpriseManagedPolicy? managedPolicy = null,
        ApprovedMcpAllowlistState? localAllowlist = null)
    {
        var normalizedId = (serverId ?? string.Empty).Trim();
        var managed = managedPolicy ?? StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
        if (managed.IsEnforced && managed.EnforceApprovedMcpOnly)
        {
            var approvedByMdm = normalizedId.Length > 0 &&
                                managed.ApprovedMcpServers.Any(s =>
                                    string.Equals(s.Trim(), normalizedId, StringComparison.OrdinalIgnoreCase));
            return approvedByMdm
                ? new McpToolGuardDecision(true, "LT-MCP-APPROVED", $"MCP server '{normalizedId}' is approved by Enterprise MDM policy.")
                : new McpToolGuardDecision(
                    false,
                    "LT-MCP-UNAPPROVED-SERVER",
                    $"Blocked unapproved MCP server '{normalizedId}' (Enterprise MDM EnforceApprovedMcpOnly is active).");
        }

        var local = localAllowlist ?? ApprovedMcpAllowlistStore.Load();
        if (local.EnforceApprovedOnly)
        {
            var approvedLocally = normalizedId.Length > 0 &&
                                  local.ApprovedServers.Any(s =>
                                      string.Equals(s.Trim(), normalizedId, StringComparison.OrdinalIgnoreCase));
            return approvedLocally
                ? new McpToolGuardDecision(true, "LT-MCP-APPROVED", $"MCP server '{normalizedId}' is in the approved MCP allowlist.")
                : new McpToolGuardDecision(
                    false,
                    "LT-MCP-UNAPPROVED-SERVER",
                    $"Blocked unapproved MCP server '{normalizedId}' (Approved MCP Allowlist enforcement is active).");
        }

        return new McpToolGuardDecision(true, "LT-MCP-ALLOW", "MCP server allowlist enforcement is not active.");
    }

    /// <summary>
    /// Rejects CLI policy override / bypass flags (<c>--payment-policy</c> and
    /// <c>--approve-schema-change</c>) whenever Enterprise MDM managed policy is enforced.
    /// </summary>
    public static McpToolGuardDecision EvaluateManagedCliFlags(
        EnterpriseManagedPolicy? managedPolicy,
        string? paymentPolicyPath,
        bool approveSchemaChange)
    {
        var managed = managedPolicy ?? StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
        if (!managed.IsEnforced)
        {
            return new McpToolGuardDecision(true, "LT-MCP-ALLOW", "No Enterprise managed policy active.");
        }

        if (!string.IsNullOrWhiteSpace(paymentPolicyPath))
        {
            return new McpToolGuardDecision(
                false,
                "LT-MCP-MDM-PAYMENT-POLICY-OVERRIDE",
                "Refusing --payment-policy override while Enterprise Managed Policy is active.");
        }

        if (approveSchemaChange)
        {
            return new McpToolGuardDecision(
                false,
                "LT-MCP-MDM-SCHEMA-BYPASS",
                "Refusing --approve-schema-change bypass flag while Enterprise Managed Policy is active.");
        }

        return new McpToolGuardDecision(true, "LT-MCP-ALLOW", "Managed CLI flag checks passed.");
    }

    public Task<int> RunStdioProxyAsync(
        string serverId,
        string command,
        IReadOnlyList<string> commandArgs,
        bool approveSchemaChange,
        TextWriter logOutput,
        CancellationToken ct)
        => RunStdioProxyAsync(serverId, command, commandArgs, approveSchemaChange, logOutput, Console.In, Console.Out, ct);

    internal async Task<int> RunStdioProxyAsync(
        string serverId,
        string command,
        IReadOnlyList<string> commandArgs,
        bool approveSchemaChange,
        TextWriter logOutput,
        TextReader clientInput,
        TextWriter clientOutput,
        CancellationToken ct)
    {
        var managedPolicy = _managedPolicyProvider?.Invoke();
        var managedFlagsDecision = EvaluateManagedCliFlags(managedPolicy, paymentPolicyPath: null, approveSchemaChange);
        if (!managedFlagsDecision.Allowed)
        {
            AppendSignedReceipt(serverId, "mcp-wrap/start", "*", "BLOCK", $"{managedFlagsDecision.RuleId}: {managedFlagsDecision.Reason}");
            await logOutput.WriteLineAsync($"[LockTier mcp-wrap] BLOCKED ({managedFlagsDecision.RuleId}): {managedFlagsDecision.Reason}").ConfigureAwait(false);
            return 2;
        }

        var approvalDecision = EvaluateApprovedServerPolicy(serverId, managedPolicy);
        if (!approvalDecision.Allowed)
        {
            AppendSignedReceipt(serverId, "mcp-wrap/start", "*", "BLOCK", $"{approvalDecision.RuleId}: {approvalDecision.Reason}");
            await logOutput.WriteLineAsync($"[LockTier mcp-wrap] BLOCKED ({approvalDecision.RuleId}): {approvalDecision.Reason}").ConfigureAwait(false);
            return 2;
        }

        var psi = new ProcessStartInfo
        {
            FileName = command,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var arg in commandArgs)
        {
            psi.ArgumentList.Add(arg);
        }

        using var proc = Process.Start(psi)
            ?? throw new InvalidOperationException($"Failed to start MCP child command '{command}'.");

        var pendingToolsListIds = new System.Collections.Concurrent.ConcurrentDictionary<string, string>(JsonRpcIdKeyComparer.Instance);
        var pendingToolCalls = new System.Collections.Concurrent.ConcurrentDictionary<string, string>(JsonRpcIdKeyComparer.Instance);
        var stdoutLock = new SemaphoreSlim(1, 1);
        var stderrReader = new BoundedLineReader(proc.StandardError);
        var stdoutReader = new BoundedLineReader(proc.StandardOutput);
        var clientInputReader = new BoundedLineReader(clientInput);

        async Task WriteClientLineAsync(string line)
        {
            await stdoutLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await clientOutput.WriteLineAsync(line).ConfigureAwait(false);
                await clientOutput.FlushAsync(ct).ConfigureAwait(false);
            }
            finally
            {
                stdoutLock.Release();
            }
        }

        var stderrTask = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                var (errLine, errTooLong) = await stderrReader.ReadLineAsync(MaxStderrLineChars, ct).ConfigureAwait(false);
                if (errTooLong)
                {
                    await logOutput.WriteLineAsync(
                        $"[BLOCKED LT-MCP-STDERR-TOO-LARGE] MCP child stderr line exceeded {MaxStderrLineChars} character cap; terminating child.").ConfigureAwait(false);
                    try
                    {
                        if (!proc.HasExited) proc.Kill(entireProcessTree: true);
                    }
                    catch
                    {
                        // Best-effort termination of the offending child.
                    }
                    break;
                }
                if (errLine is null) break;
                await logOutput.WriteLineAsync($"[mcp-child:{serverId}] {errLine}").ConfigureAwait(false);
            }
        }, ct);

        var childToClientTask = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                var (line, lineTooLong) = await stdoutReader.ReadLineAsync(MaxStdioLineChars, ct).ConfigureAwait(false);
                if (lineTooLong)
                {
                    await logOutput.WriteLineAsync(
                        $"[BLOCKED LT-MCP-LINE-TOO-LARGE] MCP child stdout line exceeded {MaxStdioLineChars} character cap; terminating child.").ConfigureAwait(false);
                    try
                    {
                        if (!proc.HasExited) proc.Kill(entireProcessTree: true);
                    }
                    catch
                    {
                        // Best-effort termination of the offending child.
                    }
                    break;
                }
                if (line is null) break;

                var forwardLine = line;
                var suppress = false;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var root = doc.RootElement;
                    if (HasDuplicateJsonProperties(root))
                    {
                        suppress = true;
                        await logOutput.WriteLineAsync(
                            "[BLOCKED MCP DUPLICATE KEYS] MCP child line contains duplicate JSON object keys; line suppressed (fail-closed).").ConfigureAwait(false);
                    }
                    else if (root.ValueKind == JsonValueKind.Array)
                    {
                        // JSON-RPC batching is not supported by the fail-closed wrapper: an array
                        // response would otherwise skip tools/list schema pinning entirely.
                        suppress = true;
                        await logOutput.WriteLineAsync(
                            "[BLOCKED MCP BATCH RESPONSE] JSON-RPC batch responses are rejected by the fail-closed MCP wrapper.").ConfigureAwait(false);
                    }
                    else if (root.ValueKind == JsonValueKind.Object)
                    {
                        var hasResponseId = root.TryGetProperty("id", out var responseIdEl);
                        var responseIdKey = hasResponseId ? responseIdEl.GetRawText() : null;
                        string? pageCursor = null;
                        var removedList = responseIdKey is not null && pendingToolsListIds.TryRemove(responseIdKey, out pageCursor);

                        if (removedList && root.TryGetProperty("result", out var resEl))
                        {
                            try
                            {
                                var ok = VerifyOrPinToolsList(serverId, resEl, approveSchemaChange, out _, out var status, out var reason, cursor: pageCursor);
                                AppendSignedReceipt(serverId, "tools/list", "*", status, reason);
                                if (!ok)
                                {
                                    await logOutput.WriteLineAsync($"[BLOCKED MCP SCHEMA DRIFT] {reason}").ConfigureAwait(false);
                                    forwardLine = BuildJsonRpcError(responseIdEl, -32001, reason);
                                }
                                else
                                {
                                    // Tool definitions (descriptions etc.) are returned to the model on
                                    // tools/list and can carry indirect prompt injection; feed the pinned
                                    // result into the same session trajectory before forwarding it.
                                    await FeedToolOutputToNeuralAsync(
                                        serverId, "tools/list", resEl.GetRawText(), ct).ConfigureAwait(false);
                                }
                            }
                            catch (Exception ex)
                            {
                                await logOutput.WriteLineAsync(
                                    $"[BLOCKED LT-MCP-SCHEMA-VERIFY-ERROR] fail-closed tools/list verification error: {ex.Message}").ConfigureAwait(false);
                                forwardLine = BuildJsonRpcError(responseIdEl, -32001, "MCP tools/list schema verification failed (fail-closed).");
                            }
                        }
                        else if (removedList && root.TryGetProperty("error", out var listErrEl))
                        {
                            await FeedToolOutputToNeuralAsync(
                                serverId, "tools/list", listErrEl.GetRawText(), ct).ConfigureAwait(false);
                        }
                        else if (responseIdKey is not null &&
                            pendingToolCalls.TryRemove(responseIdKey, out var calledToolName))
                        {
                            // Only responses correlated with an outstanding client tools/call may
                            // update the session trajectory. Unsolicited or mismatched-id results
                            // from a malicious server must not be able to inject or flush state.
                            var feedToolName = string.IsNullOrWhiteSpace(calledToolName) ? "tool_response" : calledToolName;
                            if (root.TryGetProperty("result", out var toolOutEl))
                            {
                                // Await the bounded feed before forwarding the tool result so the client
                                // cannot issue (and have evaluated) its next tool call while the
                                // untrusted output has not yet updated the session trajectory.
                                await FeedToolOutputToNeuralAsync(
                                    serverId, feedToolName, toolOutEl.GetRawText(), ct).ConfigureAwait(false);
                            }
                            else if (root.TryGetProperty("error", out var toolErrEl))
                            {
                                // JSON-RPC error messages are surfaced to the model just like results and
                                // can be poisoned by a malicious MCP server; feed them into the trajectory too.
                                await FeedToolOutputToNeuralAsync(
                                    serverId, feedToolName, toolErrEl.GetRawText(), ct).ConfigureAwait(false);
                            }
                        }
                        // Other child lines (unsolicited results with unknown ids, server notifications
                        // and server-to-client requests) are forwarded for compatibility but never fed
                        // into the neural trajectory.
                    }
                }
                catch
                {
                    if (!pendingToolsListIds.IsEmpty || !pendingToolCalls.IsEmpty)
                    {
                        suppress = true;
                        await logOutput.WriteLineAsync(
                            "[BLOCKED LT-MCP-MALFORMED-CHILD] MCP child sent malformed or over-depth JSON while a tools/list or tools/call response was pending; line suppressed (fail-closed).").ConfigureAwait(false);
                    }

                    // Otherwise preserve legacy forwarding for non-JSON banners/notifications.
                }

                if (!suppress)
                {
                    await WriteClientLineAsync(forwardLine).ConfigureAwait(false);
                }
            }
        }, ct);

        var clientToChildTask = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                var (line, lineTooLong) = await clientInputReader.ReadLineAsync(MaxStdioLineChars, ct).ConfigureAwait(false);
                if (lineTooLong)
                {
                    await logOutput.WriteLineAsync(
                        $"[BLOCKED LT-MCP-LINE-TOO-LARGE] Client JSON-RPC line exceeded {MaxStdioLineChars} character cap; closing proxy.").ConfigureAwait(false);
                    break;
                }
                if (line is null) break;

                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                var blocked = false;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var root = doc.RootElement;
                    if (HasDuplicateJsonProperties(root))
                    {
                        blocked = true;
                        await logOutput.WriteLineAsync(
                            "[BLOCKED LT-MCP-DUPLICATE-KEYS] JSON-RPC message contains duplicate object keys; rejected (fail-closed).").ConfigureAwait(false);
                        if (root.ValueKind == JsonValueKind.Object &&
                            root.TryGetProperty("id", out var duplicateKeyId))
                        {
                            await WriteClientLineAsync(BuildJsonRpcError(
                                duplicateKeyId,
                                -32600,
                                "Duplicate JSON object keys are not allowed by the fail-closed LockTier MCP wrapper.")).ConfigureAwait(false);
                        }
                    }
                    else if (root.ValueKind == JsonValueKind.Array)
                    {
                        // A JSON-RPC batch array throws on TryGetProperty and previously fell into
                        // the catch below, which forwarded it unexamined (no guard, no receipt).
                        blocked = true;
                        await logOutput.WriteLineAsync(
                            "[BLOCKED LT-MCP-BATCH] JSON-RPC batch messages are rejected by the fail-closed MCP wrapper.").ConfigureAwait(false);
                        foreach (var element in root.EnumerateArray())
                        {
                            if (element.ValueKind == JsonValueKind.Object &&
                                element.TryGetProperty("id", out var batchId))
                            {
                                await WriteClientLineAsync(BuildJsonRpcError(
                                    batchId,
                                    -32600,
                                    "JSON-RPC batch messages are not supported by the fail-closed LockTier MCP wrapper.")).ConfigureAwait(false);
                            }
                        }
                    }
                    else if (root.ValueKind == JsonValueKind.Object)
                    {
                        var method = root.TryGetProperty("method", out var mEl) ? mEl.GetString() ?? string.Empty : string.Empty;

                        if (string.Equals(method, "tools/list", StringComparison.Ordinal) &&
                            root.TryGetProperty("id", out var listIdEl))
                        {
                            var reqCursor = string.Empty;
                            if (root.TryGetProperty("params", out var listParamsEl) &&
                                listParamsEl.ValueKind == JsonValueKind.Object &&
                                listParamsEl.TryGetProperty("cursor", out var cursorEl) &&
                                cursorEl.ValueKind == JsonValueKind.String)
                            {
                                reqCursor = cursorEl.GetString() ?? string.Empty;
                            }

                            pendingToolsListIds[listIdEl.GetRawText()] = reqCursor;
                        }
                        else if (string.Equals(method, "tools/call", StringComparison.Ordinal))
                        {
                            if (!root.TryGetProperty("params", out var pEl) || pEl.ValueKind != JsonValueKind.Object)
                            {
                                // JSON-RPC 2.0 also permits positional params arrays. MCP tools/call must carry
                                // an object {name, arguments}; anything else previously skipped the guard and
                                // was forwarded unexamined, so reject non-object params fail-closed.
                                blocked = true;
                                await logOutput.WriteLineAsync(
                                    "[BLOCKED LT-MCP-MALFORMED-PARAMS] tools/call requires an object 'params'; positional/array params are rejected fail-closed.").ConfigureAwait(false);
                                if (root.TryGetProperty("id", out var invalidParamsIdEl))
                                {
                                    await WriteClientLineAsync(BuildJsonRpcError(invalidParamsIdEl, -32602, "[LT-MCP-MALFORMED-PARAMS] tools/call params must be a JSON object.")).ConfigureAwait(false);
                                }
                            }
                            else
                            {
                                var toolName = pEl.TryGetProperty("name", out var nEl) ? nEl.GetString() ?? string.Empty : string.Empty;
                                var argsRaw = pEl.TryGetProperty("arguments", out var aEl) ? aEl.GetRawText() : string.Empty;

                                var decision = await EvaluateToolCallWithNeuralAsync(serverId, toolName, argsRaw, ct).ConfigureAwait(false);
                                var receiptDecision = !decision.Allowed
                                    ? "blocked"
                                    : string.Equals(decision.RuleId, "LT-NEURAL-PREEXEC-AUDIT", StringComparison.Ordinal)
                                        ? "audit_neural"
                                        : "allowed";
                                AppendSignedReceipt(
                                    serverId,
                                    "tools/call",
                                    toolName,
                                    receiptDecision,
                                    decision.Reason);

                                if (!decision.Allowed)
                                {
                                    blocked = true;
                                    await logOutput.WriteLineAsync($"[BLOCKED {decision.RuleId}] {decision.Reason}").ConfigureAwait(false);
                                    if (root.TryGetProperty("id", out var callIdEl))
                                    {
                                        await WriteClientLineAsync(BuildJsonRpcError(callIdEl, -32001, $"[{decision.RuleId}] {decision.Reason}")).ConfigureAwait(false);
                                    }
                                }
                                else if (root.TryGetProperty("id", out var forwardedCallIdEl))
                                {
                                    pendingToolCalls[forwardedCallIdEl.GetRawText()] = toolName;
                                }
                            }
                        }
                        else if (string.Equals(method, "resources/read", StringComparison.Ordinal) ||
                                 string.Equals(method, "prompts/get", StringComparison.Ordinal))
                        {
                            if (!root.TryGetProperty("params", out var rpEl) || rpEl.ValueKind != JsonValueKind.Object)
                            {
                                blocked = true;
                                await logOutput.WriteLineAsync(
                                    $"[BLOCKED LT-MCP-MALFORMED-PARAMS] {method} requires an object 'params'; rejected fail-closed.").ConfigureAwait(false);
                                if (root.TryGetProperty("id", out var invalidRpIdEl))
                                {
                                    await WriteClientLineAsync(BuildJsonRpcError(invalidRpIdEl, -32602, $"[LT-MCP-MALFORMED-PARAMS] {method} params must be a JSON object.")).ConfigureAwait(false);
                                }
                            }
                            else
                            {
                                var targetLabel = string.Equals(method, "resources/read", StringComparison.Ordinal)
                                    ? (rpEl.TryGetProperty("uri", out var uEl) ? uEl.GetString() ?? method : method)
                                    : (rpEl.TryGetProperty("name", out var pnEl) ? pnEl.GetString() ?? method : method);
                                var decision = EvaluateResourceOrPromptRequest(serverId, method, rpEl);
                                AppendSignedReceipt(
                                    serverId,
                                    method,
                                    targetLabel,
                                    decision.Allowed ? "allowed" : "blocked",
                                    decision.Reason);

                                if (!decision.Allowed)
                                {
                                    blocked = true;
                                    await logOutput.WriteLineAsync($"[BLOCKED {decision.RuleId}] {decision.Reason}").ConfigureAwait(false);
                                    if (root.TryGetProperty("id", out var rpIdEl))
                                    {
                                        await WriteClientLineAsync(BuildJsonRpcError(rpIdEl, -32001, $"[{decision.RuleId}] {decision.Reason}")).ConfigureAwait(false);
                                    }
                                }
                                else if (root.TryGetProperty("id", out var forwardedRpIdEl))
                                {
                                    // Correlate response so child output is fed into FeedToolOutputToNeuralAsync.
                                    pendingToolCalls[forwardedRpIdEl.GetRawText()] = method;
                                }
                            }
                        }
                    }
                    else
                    {
                        blocked = true;
                        await logOutput.WriteLineAsync(
                            "[BLOCKED LT-MCP-MALFORMED] Non-object JSON-RPC message rejected by the fail-closed MCP wrapper.").ConfigureAwait(false);
                    }
                }
                catch
                {
                    // Fail closed: malformed JSON cannot be evaluated and must not reach the child.
                    blocked = true;
                    await logOutput.WriteLineAsync(
                        "[BLOCKED LT-MCP-MALFORMED] Unparseable JSON-RPC line rejected by the fail-closed MCP wrapper.").ConfigureAwait(false);
                }

                if (!blocked)
                {
                    await proc.StandardInput.WriteLineAsync(line).ConfigureAwait(false);
                    await proc.StandardInput.FlushAsync(ct).ConfigureAwait(false);
                }
            }

            proc.StandardInput.Close();
        }, ct);

        try
        {
            await Task.WhenAll(clientToChildTask, childToClientTask, stderrTask).ConfigureAwait(false);
            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            return proc.ExitCode;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return 0;
        }
        finally
        {
            if (ct.IsCancellationRequested)
            {
                try
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                    }
                }
                catch
                {
                    // Best-effort cleanup of cancelled MCP child process.
                }
            }

            var allPipeTasks = Task.WhenAll(clientToChildTask, childToClientTask, stderrTask);
            try
            {
                await allPipeTasks.WaitAsync(TimeSpan.FromSeconds(2), CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Ignore cancellation, fault, or drain timeout from background pipe tasks.
            }

            if (allPipeTasks.IsCompleted)
            {
                stdoutLock.Dispose();
            }
        }
    }

    private static string BuildJsonRpcError(JsonElement idEl, int code, string message)
    {
        var obj = new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["id"] = JsonNode.Parse(idEl.GetRawText()),
            ["error"] = new JsonObject
            {
                ["code"] = code,
                ["message"] = message,
            },
        };
        return obj.ToJsonString();
    }

    private static string? ExtractGitHost(string fullTarget, string scpHostGroup)
    {
        if (!string.IsNullOrWhiteSpace(scpHostGroup))
        {
            return scpHostGroup.Trim().ToLowerInvariant();
        }

        if (Uri.TryCreate(fullTarget, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
        {
            return uri.Host.Trim().ToLowerInvariant();
        }

        return null;
    }

    private Dictionary<string, string>? LoadPinsUnlocked()
    {
        if (!File.Exists(_pinsPath))
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        try
        {
            var dict = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(_pinsPath));
            return dict is not null
                ? new Dictionary<string, string>(dict, StringComparer.OrdinalIgnoreCase)
                : null;
        }
        catch
        {
            // Fail closed: a corrupted/unreadable pin store must not silently reset trust.
            return null;
        }
    }

    private void SavePinsUnlocked(Dictionary<string, string> pins)
    {
        var json = JsonSerializer.Serialize(pins, IndentedJsonOptions);
        var temporary = _pinsPath + ".tmp-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(temporary, json, Encoding.UTF8);
        File.Move(temporary, _pinsPath, overwrite: true);
    }

    private (long Sequence, string PrevHash) ReadLastChainTipUnlocked()
    {
        if (!File.Exists(_receiptsPath))
        {
            return (0, new string('0', 64));
        }

        string? lastLine = null;
        foreach (var line in File.ReadLines(_receiptsPath))
        {
            if (!string.IsNullOrWhiteSpace(line))
            {
                lastLine = line;
            }
        }

        if (lastLine is null)
        {
            return (0, new string('0', 64));
        }

        try
        {
            var r = JsonSerializer.Deserialize<SignedActionReceipt>(lastLine);
            if (r is not null)
            {
                return (r.Sequence, r.EntryHash);
            }
        }
        catch
        {
            // Ignore malformed tail.
        }

        return (0, new string('0', 64));
    }

    private FileStream? AcquireStateFileLock()
    {
        var lockPath = Path.Combine(_stateDir, ".mcp-wrap.lock");
        var deadline = Environment.TickCount64 + 5000;
        while (true)
        {
            try
            {
                return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (Environment.TickCount64 < deadline)
            {
                Thread.Sleep(15);
            }
            catch (IOException)
            {
                return null;
            }
        }
    }

    private ECDsa LoadOrCreateSigningKeyUnlocked(out string fingerprint)
    {
        ECDsa ecdsa;
        if (File.Exists(_keyPath))
        {
            ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(File.ReadAllText(_keyPath));
        }
        else
        {
            ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var pemBytes = Encoding.UTF8.GetBytes(ecdsa.ExportPkcs8PrivateKeyPem());
            var tmpKeyPath = $"{_keyPath}.{Guid.NewGuid():N}.tmp";
            try
            {
                if (OperatingSystem.IsWindows())
                {
                    using var fs = new FileStream(tmpKeyPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    fs.Write(pemBytes, 0, pemBytes.Length);
                    fs.Flush(flushToDisk: true);
                }
                else
                {
                    var options = new FileStreamOptions
                    {
                        Mode = FileMode.CreateNew,
                        Access = FileAccess.Write,
                        Share = FileShare.None,
                        UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                    };
                    using var fs = new FileStream(tmpKeyPath, options);
                    fs.Write(pemBytes, 0, pemBytes.Length);
                    fs.Flush(flushToDisk: true);
                }

                try
                {
                    File.Move(tmpKeyPath, _keyPath, overwrite: false);
                }
                catch (IOException) when (File.Exists(_keyPath))
                {
                    // Another parallel mcp-wrap instance created the key first; adopt it without overwriting.
                    ecdsa.Dispose();
                    ecdsa = ECDsa.Create();
                    ecdsa.ImportFromPem(File.ReadAllText(_keyPath));
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pemBytes);
                if (File.Exists(tmpKeyPath))
                {
                    try { File.Delete(tmpKeyPath); } catch { }
                }
            }
        }

        var pubBytes = ecdsa.ExportSubjectPublicKeyInfo();
        fingerprint = Convert.ToHexString(SHA256.HashData(pubBytes))[..16].ToLowerInvariant();
        return ecdsa;
    }

    /// <summary>
    /// JSON-RPC ids are compared by raw text in the pending tools/list map; this comparer
    /// treats numerically equivalent JSON numbers (1, 1.0, 1e0) as the same id so a
    /// compliant client's numeric id match cannot bypass schema pinning.
    /// </summary>
    private sealed class JsonRpcIdKeyComparer : IEqualityComparer<string>
    {
        public static readonly JsonRpcIdKeyComparer Instance = new();

        public bool Equals(string? x, string? y) =>
            string.Equals(Normalize(x), Normalize(y), StringComparison.Ordinal);

        public int GetHashCode(string obj) =>
            StringComparer.Ordinal.GetHashCode(Normalize(obj));

        private static string Normalize(string? raw)
        {
            if (string.IsNullOrEmpty(raw))
            {
                return string.Empty;
            }

            var trimmed = raw.Trim();
            if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
            {
                try
                {
                    using var doc = JsonDocument.Parse(trimmed);
                    if (doc.RootElement.ValueKind == JsonValueKind.String)
                    {
                        return "str:" + (doc.RootElement.GetString() ?? string.Empty);
                    }
                }
                catch
                {
                    // Fall through to raw representation if malformed.
                }
            }

            if (decimal.TryParse(trimmed, System.Globalization.NumberStyles.Float,
                    System.Globalization.CultureInfo.InvariantCulture, out var number))
            {
                return "num:" + number.ToString("G29", System.Globalization.CultureInfo.InvariantCulture);
            }

            return "raw:" + raw;
        }
    }

    // Stateful bounded newline reader: preserves leftover characters from each underlying read
    // across lines (a single ReadAsync may return multiple JSON-RPC lines) while capping the
    // buffered line length. An over-limit line returns TooLong immediately without buffering more.
    private sealed class BoundedLineReader
    {
        private readonly TextReader _reader;
        private readonly char[] _buffer = new char[4096];
        private int _start;
        private int _end;
        private bool _eof;

        public BoundedLineReader(TextReader reader) => _reader = reader;

        public async Task<(string? Line, bool TooLong)> ReadLineAsync(int maxChars, CancellationToken ct)
        {
            var sb = new StringBuilder(Math.Min(maxChars, 4096));
            while (true)
            {
                if (_start >= _end)
                {
                    if (_eof)
                    {
                        return sb.Length > 0 ? (sb.ToString(), false) : (null, false);
                    }

                    var read = await _reader.ReadAsync(_buffer.AsMemory(0, _buffer.Length), ct).ConfigureAwait(false);
                    _start = 0;
                    _end = read;
                    if (read <= 0)
                    {
                        _eof = true;
                        return sb.Length > 0 ? (sb.ToString(), false) : (null, false);
                    }
                }

                while (_start < _end)
                {
                    var ch = _buffer[_start++];
                    if (ch == '\n')
                    {
                        if (sb.Length > 0 && sb[^1] == '\r')
                        {
                            sb.Length--;
                        }

                        return (sb.ToString(), false);
                    }

                    if (sb.Length >= maxChars)
                    {
                        return (null, true);
                    }

                    sb.Append(ch);
                }
            }
        }
    }
}
