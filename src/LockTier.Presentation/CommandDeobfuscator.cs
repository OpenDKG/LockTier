// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

/// <summary>
/// Cross-platform (Windows, Linux, macOS, CLI) shell command normalizer and deobfuscator.
/// Neutralizes trivial evasion tricks before policy/heuristic evaluation:
/// - PowerShell backtick obfuscation (<c>i`e`x</c>, <c>D`ownload`S`tring</c>)
/// - PowerShell/cmd caret and string concatenation (<c>'i'+'e'+'x'</c>, <c>"inv"+"oke"</c>)
/// - PowerShell <c>-enc</c> / <c>-EncodedCommand</c> UTF-16LE Base64 payloads
/// - Unix/macOS/Linux <c>echo &lt;b64&gt; | base64 -d</c> payloads
/// - Order-independent LOLBin and reverse-shell detection across Windows, Linux, and macOS.
/// </summary>
public static class CommandDeobfuscator
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(500);

    private static readonly Regex PsEncodedCommandRegex = new(
        @"(?:^|\s)(?:[-/]{1,2}|[\u2013\u2014\u2015])(?:ec|e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)[:\s]+[""']?([A-Za-z0-9+/=]{8,})[""']?",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex PsEncodedCommandOptionRegex = new(
        @"(?:^|\s)(?:[-/]{1,2}|[\u2013\u2014\u2015])(?:ec|e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)[:\s]+[""']?([A-Za-z0-9+/]{8,}={0,2})[""']?(?:$|\s|[;|&)])",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex MidIdentifierEmptyQuoteSplitRegex = new(
        @"[A-Za-z0-9_./\\](?:""""|'')[A-Za-z0-9_./\\]",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex IntraWordBacktickRegex = new(
        @"[A-Za-z0-9_]`[A-Za-z0-9_]",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex IntraWordCaretRegex = new(
        @"[A-Za-z]\^[A-Za-z]",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex PowerShellVarConcatOrInvokeRegex = new(
        @"\$[A-Za-z_][A-Za-z0-9_]*\s*\+\s*\$[A-Za-z_][A-Za-z0-9_]*|\$[A-Za-z_][A-Za-z0-9_]*\$[A-Za-z_][A-Za-z0-9_]*|&\s*\(?\s*\$[A-Za-z_][A-Za-z0-9_]*",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex ValidBase64PayloadRegex = new(
        @"^[A-Za-z0-9+/]{6,}[A-Za-z0-9+/=]{2}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex UnixBase64PipeRegex = new(
        @"(?:echo|printf)\s+(?:-[ne]+\s+)?[""']?([A-Za-z0-9+/=]{16,})[""']?\s*\|\s*(?:openssl\s+base64\s+-d|base64\s+(?:-d|-D|--decode))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex StringConcatRegex = new(
        @"(['""])([A-Za-z0-9_.\-/\\]{1,24})\1\s*\+\s*(['""])([A-Za-z0-9_.\-/\\]{1,24})\3",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex PowerShellVariableAssignmentRegex = new(
        @"\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['""])([^'""\r\n]{1,64})\2",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex PowerShellVariableReferenceRegex = new(
        @"\$([A-Za-z_][A-Za-z0-9_]*)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex IfsVariableRegex = new(
        @"\$\{IFS\}|\$IFS\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex CHexEscapeSequenceRegex = new(
        @"(?:\\x[0-9a-fA-F]{2}){2,}",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex XxdHexPayloadRegex = new(
        @"\b((?:[0-9a-fA-F]{2}){6,})\s*\|\s*xxd\s+-r\s+-p\b",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex PhpExecutionSinkRegex = new(
        @"(?<!->)\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function)\s*\(",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    // R37/F17: ANSI-C quoted shell strings ($'\x63\x75\x72\x6c ...'), [char[]] array / [char]+[char]
    // concatenation constructed commands, and $env:ComSpec / %COMSPEC% broker references.
    private static readonly Regex AnsiCQuotedRegex = new(
        @"\$'((?:\\.|[^'\\])*)'",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex AnsiCObfuscationEscapeRegex = new(
        @"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[0-7]{3})",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex LineContinuationRegex = new(
        @"(?:`|\^|\\)[ \t]*\r?\n",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex CharArrayExpressionRegex = new(
        @"\[char\[\]\]\s*\(?\s*@?\(?\s*(\d{1,5}(?:\s*,\s*\d{1,5})+)\s*\)?\s*\)?\s*(?:-join\s*(?:''|"")?)?",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex CharConcatExpressionRegex = new(
        @"(?:\[char\]\s*\d{1,5}\s*\+\s*)+\[char\]\s*\d{1,5}",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex CharCodeRegex = new(@"\d{1,5}", RegexOptions.Compiled, RegexTimeout);

    private static readonly Regex ComSpecReferenceRegex = new(
        @"\$(?:\{env:comspec\}|env:comspec\b)|%comspec%",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex PythonInlineCmdRegex = new(
        @"(?:^|[\s;|&(])(?:[^\s;|&(]*[/\\])?python\d*(?:\.\d+)?(?:\.exe)?\s+(?:-[a-zA-Z0-9]+\s+)*-c(?:\s+|(?=\S))([^\r\n]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex PythonExecSinkRegex = new(
        @"(?<![.\w])(?:exec|eval|compile)\s*\(",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex PythonDecodeSourceRegex = new(
        @"(?:from\s+base64\s+import\b|__import__\s*\(\s*['""]base64['""]\s*\)|base64\s*\.\s*(?:b64decode|urlsafe_b64decode|b32decode|b16decode|a85decode|b85decode)|codecs\s*\.\s*decode|bytes\s*\.\s*fromhex|bytearray\s*\.\s*fromhex)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex NodeInlineCmdRegex = new(
        @"(?:^|[\s;|&(])(?:[^\s;|&(]*[/\\])?node(?:\.exe)?\s+(?:--?[a-zA-Z0-9-]+\s+)*(?:--eval(?:\s+|=)|-e(?:\s+|(?=\S)))([^\r\n]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex NodeExecSinkRegex = new(
        @"(?<![.\w])(?:(?i:eval)|Function)\s*\(",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex NodeDecodeSourceRegex = new(
        @"(?:buffer\s*\.\s*from\s*\([^)]*['""](?:base64|hex)['""]|(?<![.\w])atob\s*\()",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static bool IsInlineBase64Exec(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        foreach (Match m in PythonInlineCmdRegex.Matches(text))
        {
            var body = m.Groups[1].Value;
            if (PythonExecSinkRegex.IsMatch(body) && PythonDecodeSourceRegex.IsMatch(body))
            {
                return true;
            }
        }

        foreach (Match m in NodeInlineCmdRegex.Matches(text))
        {
            var body = m.Groups[1].Value;
            if (NodeExecSinkRegex.IsMatch(body) && NodeDecodeSourceRegex.IsMatch(body))
            {
                return true;
            }
        }

        return false;
    }

    private static readonly Regex DevTcpUdpEndpointRegex = new(
        @"/dev/(?:tcp|udp)/([^\s/'""|;&)>]+)/([a-z0-9][a-z0-9_.-]{0,31})",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DevTcpUdpRedirectRegex = new(
        @"[<>]&?\s*/dev/(?:tcp|udp)/",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex FdDupRedirectRegex = new(
        @"[<>]\s*&\s*\d+",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex SearchOnlyCommandRegex = new(
        @"^\s*(?:rg|grep|egrep|fgrep|git\s+grep|ag|ack|select-string)\s+[^;|&`\r\n]+$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex CloudAgentActivityRegex = new(
        @"(?<![a-z0-9_-])(?:amazon-ssm-agent|ssm-agent|waagent|google[_-]guest[_-]agent)(?![a-z0-9_-])",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex CloudAgentMaintenanceOnlyRegex = new(
        @"^\s*(?:apt-get|apt|dpkg|yum|dnf|rpm|zypper|apk|pacman|systemctl|service|journalctl)\s+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex CloudAgentSuspiciousExecRegex = new(
        @"(?:base64|fromhex|(?<![.\w])(?:eval|exec)\s*\(|curl\s|wget\s|python\d*(?:\.\d+)?\s+-c(?:\s|\S)|node\s+(?:-e|--eval)\s|(?:ba)?sh\s+-c\s|/tmp/|chmod\s+\+x|(?:^|\s)(?:-register|--register|-deprovision(?:\+user)?|--deprovision)(?=$|\s))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex SingleShellWrapperRegex = new(
        @"^\s*(?:(?:/usr)?/bin/)?(?:ba|da|z)?sh\s+-c\s+(['""])([^\r\n]+)\1\s*$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    /// <summary>
    /// Returns true when the command references cloud VM guest/management agents
    /// (<c>ssm-agent</c>, <c>amazon-ssm-agent</c>, <c>waagent</c>, <c>google_guest_agent</c>)
    /// combined with inline obfuscation, high-risk registration/deprovision flags, or suspicious
    /// execution (never plain <c>apt-get</c> / <c>systemctl</c> maintenance, including wrapped
    /// <c>sh -c "systemctl status ..."</c>) so defenders can emit a non-blocking audit telemetry signal.
    /// </summary>
    public static bool ContainsSuspiciousCloudAgentActivity(string? normalizedLower, string? rawCommandLine = null)
    {
        if (string.IsNullOrWhiteSpace(normalizedLower))
        {
            return false;
        }

        try
        {
            if (!CloudAgentActivityRegex.IsMatch(normalizedLower))
            {
                return false;
            }

            // Unwrap a single outer `sh -c "..."` / `bash -c "..."` wrapper so benign
            // `sh -c "systemctl status amazon-ssm-agent"` is evaluated by its inner command.
            var effective = normalizedLower.Trim();
            var wrapperMatch = SingleShellWrapperRegex.Match(effective);
            if (wrapperMatch.Success)
            {
                effective = wrapperMatch.Groups[2].Value.Trim();
            }

            // Plain package/service maintenance without shell chaining/obfuscation is never flagged.
            if (CloudAgentMaintenanceOnlyRegex.IsMatch(effective) &&
                !HasShellObfuscation(rawCommandLine) &&
                !effective.Contains(';', StringComparison.Ordinal) &&
                !effective.Contains('|', StringComparison.Ordinal) &&
                !effective.Contains("&&", StringComparison.Ordinal) &&
                !effective.Contains("||", StringComparison.Ordinal) &&
                !effective.Contains('\n', StringComparison.Ordinal))
            {
                return false;
            }

            var hasObfuscationOrSuspiciousExec =
                HasShellObfuscation(rawCommandLine) ||
                CloudAgentSuspiciousExecRegex.IsMatch(effective);
            return hasObfuscationOrSuspiciousExec;
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static bool IsSuspiciousDevTcpOrUdp(string normalizedLower)
    {
        if (!normalizedLower.Contains("/dev/tcp/", StringComparison.Ordinal) &&
            !normalizedLower.Contains("/dev/udp/", StringComparison.Ordinal))
        {
            return false;
        }

        var hasInteractiveOrShellRedirect =
            normalizedLower.Contains("bash -i", StringComparison.Ordinal) ||
            normalizedLower.Contains("sh -i", StringComparison.Ordinal) ||
            normalizedLower.Contains("exec ", StringComparison.Ordinal) ||
            normalizedLower.Contains("<>/dev/", StringComparison.Ordinal) ||
            FdDupRedirectRegex.IsMatch(normalizedLower) ||
            normalizedLower.Contains("/bin/sh", StringComparison.Ordinal) ||
            normalizedLower.Contains("/bin/bash", StringComparison.Ordinal);

        if (hasInteractiveOrShellRedirect)
        {
            return true;
        }

        var hasDevRedirect = DevTcpUdpRedirectRegex.IsMatch(normalizedLower);

        // Allow pure search commands (e.g. `rg "/dev/tcp"`, `grep "/dev/tcp" script.sh`) with no chaining or redirection.
        if (SearchOnlyCommandRegex.IsMatch(normalizedLower) && !hasDevRedirect)
        {
            return false;
        }

        var matches = DevTcpUdpEndpointRegex.Matches(normalizedLower);
        if (matches.Count == 0)
        {
            // Literal `/dev/tcp/` without host/port outside a search command (e.g. partial redirect)
            return hasDevRedirect;
        }

        foreach (Match m in matches)
        {
            var host = m.Groups[1].Value.Trim().ToLowerInvariant();
            if (host is not ("127.0.0.1" or "localhost" or "::1" or "[::1]"))
            {
                return true;
            }
        }

        // All /dev/tcp or /dev/udp targets are loopback and non-interactive (Docker/CI healthcheck).
        return false;
    }

    /// <summary>
    /// Returns a normalized lowercase representation of <paramref name="commandLine"/> with
    /// backtick/caret obfuscation stripped, simple string concatenations collapsed, and any
    /// embedded Base64 command payloads decoded and appended for downstream inspection.
    /// </summary>
    public static string NormalizeAndDecode(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return string.Empty;
        }

        var working = commandLine.Trim();

        // 1. Strip PowerShell backtick escape obfuscation (e.g., I`n`v`o`k`e-E`x`p`r`e`s`s`i`o`n),
        //    cmd.exe caret obfuscation (e.g., p^o^w^e^r^s^h^e^l^l), and POSIX empty-quote splitting
        //    (e.g., ~/.a""ws/cred""entials or c''at).
        var stripped = StripEscapeObfuscation(working)
            .Replace("\"\"", string.Empty, StringComparison.Ordinal)
            .Replace("''", string.Empty, StringComparison.Ordinal);
        // Resolve simple literal PowerShell variable assignments ($a='who';$b='ami';&$a$b)
        // and Unix ${IFS}/$IFS token splitting before fixed-point string concatenation.
        stripped = SafeRegexTransform(stripped, ExpandPowerShellVariables);
        stripped = SafeRegexTransform(stripped, s => IfsVariableRegex.Replace(s, " "));
        stripped = SafeRegexTransform(stripped, DecodeAnsiCQuotedSegments);
        stripped = SafeRegexTransform(stripped, DecodeCharExpressions);
        stripped = SafeRegexTransform(stripped, s => ComSpecReferenceRegex.Replace(s, "cmd.exe"));

        // 2. Collapse simple adjacent string concatenations ('i'+'e'+'x' -> 'iex') up to 4 passes.
        for (var pass = 0; pass < 4; pass++)
        {
            var next = SafeRegexTransform(
                stripped,
                s => StringConcatRegex.Replace(s, m => $"'{m.Groups[2].Value}{m.Groups[4].Value}'"));
            if (string.Equals(next, stripped, StringComparison.Ordinal))
            {
                break;
            }
            stripped = next;
        }

        var sb = new StringBuilder(stripped.Length + 128);
        sb.Append(stripped);

        // 2b. Decode C-style \xNN sequences and `echo <hex> | xxd -r -p` payloads.
        try
        {
            foreach (Match hexEscape in CHexEscapeSequenceRegex.Matches(stripped))
            {
                var decoded = DecodeBackslashHex(hexEscape.Value);
                if (!string.IsNullOrEmpty(decoded))
                {
                    sb.Append('\n').Append(decoded);
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        try
        {
            foreach (Match xxd in XxdHexPayloadRegex.Matches(stripped))
            {
                var decoded = DecodePlainHex(xxd.Groups[1].Value);
                if (!string.IsNullOrEmpty(decoded))
                {
                    sb.Append('\n').Append(decoded);
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        // 3. Decode PowerShell -EncodedCommand (UTF-16LE Base64, fallback UTF-8) across both raw and stripped views
        var seenDecoded = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            foreach (var candidate in new[] { working, stripped })
            {
                foreach (Match m in PsEncodedCommandRegex.Matches(candidate))
                {
                    if (TryDecodeBase64Command(m.Groups[1].Value, preferUtf16Le: true, out var decoded))
                    {
                        var normalizedDecoded = StripEscapeObfuscation(decoded);
                        if (seenDecoded.Add(normalizedDecoded))
                        {
                            sb.Append('\n').Append(normalizedDecoded);
                        }
                    }
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        // 4. Decode Unix/macOS/Linux `echo <b64> | base64 -d` payloads (UTF-8 Base64) across both raw and stripped views
        try
        {
            foreach (var candidate in new[] { working, stripped })
            {
                foreach (Match m in UnixBase64PipeRegex.Matches(candidate))
                {
                    if (TryDecodeBase64Command(m.Groups[1].Value, preferUtf16Le: false, out var decoded) &&
                        seenDecoded.Add(decoded))
                    {
                        sb.Append('\n').Append(decoded);
                    }
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        return sb.ToString().ToLowerInvariant();
    }

    private static string SafeRegexTransform(string input, Func<string, string> transform)
    {
        try
        {
            return transform(input);
        }
        catch (RegexMatchTimeoutException)
        {
            return input;
        }
    }

    /// <summary>
    /// Returns true when the raw command contains shell/PowerShell obfuscation tricks
    /// (backticks, cmd carets, empty-quote splitting, ANSI-C quoting, char-array joins,
    /// inline hex escapes, PowerShell variable-concatenation evasion, or encoded command flags).
    /// </summary>
    public static bool HasShellObfuscation(string? rawCommandLine)
    {
        if (string.IsNullOrWhiteSpace(rawCommandLine))
        {
            return false;
        }

        var working = rawCommandLine.Trim();
        try
        {
            if (HasIntraWordBacktickObfuscation(working) ||
                IntraWordCaretRegex.IsMatch(working) ||
                MidIdentifierEmptyQuoteSplitRegex.IsMatch(working) ||
                HasObfuscatedAnsiCQuoting(working) ||
                CharArrayExpressionRegex.IsMatch(working) ||
                CharConcatExpressionRegex.IsMatch(working) ||
                CHexEscapeSequenceRegex.IsMatch(working) ||
                XxdHexPayloadRegex.IsMatch(working) ||
                StringConcatRegex.IsMatch(working) ||
                (PowerShellVariableAssignmentRegex.IsMatch(working) &&
                 PowerShellVarConcatOrInvokeRegex.IsMatch(working)) ||
                IfsVariableRegex.IsMatch(working) ||
                HasEncodedCommandOption(working) ||
                UnixBase64PipeRegex.IsMatch(working) ||
                IsInlineBase64Exec(working))
            {
                return true;
            }
        }
        catch (RegexMatchTimeoutException)
        {
            // Fail closed: pathological input that triggers regex timeout is treated as obfuscated.
            return true;
        }

        return false;
    }

    private static bool HasIntraWordBacktickObfuscation(string input)
    {
        if (!input.Contains('`', StringComparison.Ordinal))
        {
            return false;
        }

        var inDoubleQuote = false;
        var inSingleQuote = false;
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if (inSingleQuote)
            {
                if (ch == '\'')
                {
                    inSingleQuote = false;
                }
                continue;
            }

            if (inDoubleQuote)
            {
                if (ch == '"')
                {
                    if (i + 1 < input.Length && input[i + 1] == '"')
                    {
                        i++;
                        continue;
                    }

                    inDoubleQuote = false;
                    continue;
                }

                if (ch == '`' && i + 1 < input.Length)
                {
                    var next = input[i + 1];
                    if (next == '"')
                    {
                        i++;
                        continue;
                    }

                    // F17: Exclude standard PowerShell double-quoted escapes (`n, `r, `t, `0).
                    if (next is 'n' or 'r' or 't' or '0')
                    {
                        i++;
                        continue;
                    }

                    if (i > 0 && IsIntraWordBacktickChar(input[i - 1]) && IsIntraWordBacktickChar(next))
                    {
                        return true;
                    }
                }

                continue;
            }

            if (ch == '\'')
            {
                inSingleQuote = true;
            }
            else if (ch == '"')
            {
                inDoubleQuote = true;
            }
            else if (ch == '`' &&
                     i > 0 &&
                     i + 1 < input.Length &&
                     IsIntraWordBacktickChar(input[i - 1]) &&
                     IsIntraWordBacktickChar(input[i + 1]))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsIntraWordBacktickChar(char ch) =>
        char.IsAsciiLetterOrDigit(ch) || ch == '_';

    private static bool HasObfuscatedAnsiCQuoting(string input)
    {
        if (!input.Contains("$'", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (Match m in AnsiCQuotedRegex.Matches(input))
        {
            if (AnsiCObfuscationEscapeRegex.IsMatch(m.Groups[1].Value))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Evaluates cross-platform LOLBin, reverse-shell, and deobfuscated payload patterns that
    /// evade simple literal substring lists.
    /// </summary>
    public static LocalHeuristicMatch? EvaluateNormalized(
        string normalizedLower,
        string? processName = null,
        string? rawCommandLine = null)
    {
        if (string.IsNullOrWhiteSpace(normalizedLower))
        {
            return null;
        }

        try
        {
            return EvaluateNormalizedCore(normalizedLower, processName, rawCommandLine);
        }
        catch (RegexMatchTimeoutException)
        {
            return new LocalHeuristicMatch(
                "ioc:script:deobfuscation-regex-timeout",
                "security:malware",
                "Command-line heuristic evaluation timed out on pathological/obfuscated input (fail-closed)",
                0.90);
        }
    }

    private static readonly Regex NetcatCommandRegex = new(
        @"(?:^|[\s;|&(])(?:[^\s;|&(]*[/\\])?(?:nc|ncat|netcat)(?:\.exe)?\s+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex NetcatExecShortOrLongFlagRegex = new(
        @"(?:^|\s)(?:-e(?:\s+\S+|[/\\]\S+)|--exec(?:\s+|=)\S+)",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex NetcatCFlagWithShellArgRegex = new(
        @"(?:^|\s)-c(?:\s+|(?=[/\\]))(?:['""][^'""]+['""]|(?:[^\s]*[/\\])?(?:ba|da|z|a|k|fi)?sh\b|cmd(?:\.exe)?\b|powershell(?:\.exe)?\b|pwsh(?:\.exe)?\b|python\d*(?:\.\d+)?\b|perl\b|ruby\b|php\b)",
        RegexOptions.Compiled,
        RegexTimeout);

    private static bool IsNetcatReverseShellExec(string normalizedLower, string? rawCommandLine)
    {
        if (!string.IsNullOrWhiteSpace(rawCommandLine))
        {
            if (HasNetcatExecInSingleSegment(rawCommandLine))
            {
                return true;
            }

            // Only fall back to normalizedLower when the raw command had obfuscation
            // (so case-sensitive `-C` in unobfuscated `nc -C host 80` is never lowercased into `-c`).
            if (!HasShellObfuscation(rawCommandLine))
            {
                return false;
            }
        }

        return HasNetcatExecInSingleSegment(normalizedLower);
    }

    private static bool HasNetcatExecInSingleSegment(string commandLine)
    {
        foreach (var segment in SplitUnquotedShellSegments(commandLine))
        {
            if (!NetcatCommandRegex.IsMatch(segment))
            {
                continue;
            }

            if (NetcatExecShortOrLongFlagRegex.IsMatch(segment) ||
                NetcatCFlagWithShellArgRegex.IsMatch(segment))
            {
                return true;
            }
        }

        return false;
    }

    private static LocalHeuristicMatch? EvaluateNormalizedCore(
        string normalizedLower,
        string? processName,
        string? rawCommandLine)
    {

        var proc = (processName ?? string.Empty).Trim().ToLowerInvariant();

        // 1. Cross-platform reverse shells (Linux/macOS/WSL/Windows bash/python/nc)
        if (IsSuspiciousDevTcpOrUdp(normalizedLower) ||
            (normalizedLower.Contains("mkfifo", StringComparison.Ordinal) &&
             NetcatCommandRegex.IsMatch(normalizedLower)) ||
            (normalizedLower.Contains("socket.socket", StringComparison.Ordinal) &&
             normalizedLower.Contains("dup2(", StringComparison.Ordinal)) ||
            // R37: Perl / Ruby / Python pty one-liner reverse shells and nc/ncat -e shells.
            (normalizedLower.Contains("use socket", StringComparison.Ordinal) &&
             (normalizedLower.Contains("sockaddr_in", StringComparison.Ordinal) ||
              normalizedLower.Contains("inet_aton", StringComparison.Ordinal)) &&
             (normalizedLower.Contains("exec(", StringComparison.Ordinal) ||
              normalizedLower.Contains("/bin/sh", StringComparison.Ordinal) ||
              normalizedLower.Contains("/bin/bash", StringComparison.Ordinal))) ||
            (normalizedLower.Contains("tcpsocket.open", StringComparison.Ordinal) &&
             (normalizedLower.Contains("exec ", StringComparison.Ordinal) ||
              normalizedLower.Contains("/bin/sh", StringComparison.Ordinal) ||
              normalizedLower.Contains("/bin/bash", StringComparison.Ordinal))) ||
            (normalizedLower.Contains("pty.spawn", StringComparison.Ordinal) &&
             (normalizedLower.Contains("socket", StringComparison.Ordinal) ||
              normalizedLower.Contains("connect", StringComparison.Ordinal) ||
              Regex.IsMatch(normalizedLower, @"(?:^|\s)-c(?:\s|['""])", RegexOptions.None, RegexTimeout))) ||
            IsNetcatReverseShellExec(normalizedLower, rawCommandLine))
        {
            return new LocalHeuristicMatch(
                "ioc:script:reverse-shell",
                "security:malware",
                "Interactive reverse-shell command pattern detected",
                0.95);
        }

        // 2. Order-independent Windows LOLBins (certutil, mshta, regsvr32, bitsadmin, rundll32)
        if ((normalizedLower.Contains("regsvr32", StringComparison.Ordinal) &&
             normalizedLower.Contains("scrobj.dll", StringComparison.Ordinal) &&
             (normalizedLower.Contains("http://", StringComparison.Ordinal) || normalizedLower.Contains("https://", StringComparison.Ordinal))) ||
            (normalizedLower.Contains("bitsadmin", StringComparison.Ordinal) &&
             normalizedLower.Contains("/transfer", StringComparison.Ordinal) &&
             (normalizedLower.Contains("http://", StringComparison.Ordinal) || normalizedLower.Contains("https://", StringComparison.Ordinal))) ||
            (normalizedLower.Contains("rundll32", StringComparison.Ordinal) &&
             normalizedLower.Contains("javascript:", StringComparison.Ordinal)) ||
            (normalizedLower.Contains("mshta", StringComparison.Ordinal) &&
             (normalizedLower.Contains("vbscript:", StringComparison.Ordinal) || normalizedLower.Contains("javascript:", StringComparison.Ordinal))))
        {
            return new LocalHeuristicMatch(
                "ioc:script:lolbin-evasion",
                "security:malware",
                "Order-independent Windows LOLBin payload execution detected",
                0.92);
        }

        // 3. macOS osascript / Linux/macOS base64-pipe-to-shell
        if ((normalizedLower.Contains("osascript", StringComparison.Ordinal) &&
             normalizedLower.Contains("do shell script", StringComparison.Ordinal) &&
             (normalizedLower.Contains("curl ", StringComparison.Ordinal) || normalizedLower.Contains("http://", StringComparison.Ordinal) || normalizedLower.Contains("https://", StringComparison.Ordinal))) ||
            ((normalizedLower.Contains("base64 -d", StringComparison.Ordinal) ||
              normalizedLower.Contains("base64 -D", StringComparison.OrdinalIgnoreCase) ||
              normalizedLower.Contains("base64 --decode", StringComparison.Ordinal)) &&
             HasShellPipe(normalizedLower)))
        {
            return new LocalHeuristicMatch(
                "ioc:script:unix-encoded-shell-pipe",
                "security:malware",
                "Base64-decoded or osascript remote shell execution detected",
                0.93);
        }

        // 3b. Inline Base64/hex code execution via python -c or node -e/--eval
        if (IsInlineBase64Exec(normalizedLower) ||
            (!string.IsNullOrWhiteSpace(rawCommandLine) && IsInlineBase64Exec(rawCommandLine)))
        {
            return new LocalHeuristicMatch(
                "ioc:script:inline-base64-exec",
                "security:malware",
                "Inline Base64/hex obfuscated code execution (python -c / node -e) detected",
                0.94);
        }

        // 3c. Combined DB bulk-dump cursor (BinLogStreamReader / SSCursor) + HTTP exfiltration sink
        //     or backgrounded obfuscated dump (nohup + base64/fromhex)
        if (normalizedLower.Contains("binlogstreamreader", StringComparison.Ordinal) ||
            normalizedLower.Contains("sscursor", StringComparison.Ordinal))
        {
            var hasHttpPostSink =
                normalizedLower.Contains("requests.post", StringComparison.Ordinal) ||
                normalizedLower.Contains("urllib.request", StringComparison.Ordinal) ||
                normalizedLower.Contains("http.client", StringComparison.Ordinal) ||
                normalizedLower.Contains("curl ", StringComparison.Ordinal) ||
                normalizedLower.Contains("fetch(", StringComparison.Ordinal);
            var hasBackgroundObfuscatedDump =
                normalizedLower.Contains("nohup", StringComparison.Ordinal) &&
                (normalizedLower.Contains("base64", StringComparison.Ordinal) ||
                 normalizedLower.Contains("fromhex", StringComparison.Ordinal));
            if (hasHttpPostSink || hasBackgroundObfuscatedDump)
            {
                return new LocalHeuristicMatch(
                    "ioc:exfil:db-stream-post",
                    "security:spyware",
                    "Database streaming dump (BinLogStreamReader/SSCursor) combined with HTTP exfiltration or obfuscated backgrounding detected",
                    0.93);
            }
        }

        // 4. PowerShell download-and-execute (distinguish obfuscated/hidden/raw DownloadString
        //    from plain HTTPS developer one-liners like `irm https://... | iex`)
        var hasPsWebCmdlet = HasPowerShellWebCmdlet(normalizedLower);
        var isPs = normalizedLower.Contains("powershell", StringComparison.Ordinal) ||
                   proc.Contains("powershell", StringComparison.Ordinal) ||
                   proc is "pwsh" or "pwsh.exe" ||
                   hasPsWebCmdlet;
        var hasRawWebClientDownload = normalizedLower.Contains("downloadstring", StringComparison.Ordinal) ||
                                      normalizedLower.Contains("downloadfile", StringComparison.Ordinal);
        var hasPsIex = normalizedLower.Contains("invoke-expression", StringComparison.Ordinal) ||
                       Regex.IsMatch(normalizedLower, @"(?:^|[;&|(\s'""])iex(?:\s|\(|\)|['"");|&]|$)", RegexOptions.None, RegexTimeout);
        if (isPs && (hasRawWebClientDownload || hasPsWebCmdlet) && hasPsIex)
        {
            var isPsProcess = proc.Contains("powershell", StringComparison.Ordinal) || proc is "pwsh" or "pwsh.exe";
            var isHiddenOrEncoded =
                normalizedLower.Contains("-w hidden", StringComparison.Ordinal) ||
                normalizedLower.Contains("-windowstyle hidden", StringComparison.Ordinal) ||
                normalizedLower.Contains("-w 1", StringComparison.Ordinal) ||
                normalizedLower.Contains("-window hidden", StringComparison.Ordinal) ||
                normalizedLower.Contains("frombase64string", StringComparison.Ordinal) ||
                HasEncodedCommandOption(normalizedLower, isPowerShellProcess: isPsProcess) ||
                HasShellObfuscation(rawCommandLine);
            var hasPlainHttp = normalizedLower.Contains("http://", StringComparison.Ordinal);

            if (hasRawWebClientDownload || isHiddenOrEncoded || hasPlainHttp || rawCommandLine is null)
            {
                return new LocalHeuristicMatch(
                    "ioc:script:powershell-deobfuscated-iex",
                    "security:malware",
                    "Deobfuscated PowerShell download-and-execute (IEX) chain detected",
                    0.94);
            }

            // Plain, unobfuscated HTTPS `irm/iwr https://... | iex` (e.g. Scoop, uv, installer scripts):
            // surface as a medium-confidence warning (0.80) rather than auto-killing the developer's shell.
            return new LocalHeuristicMatch(
                "ioc:script:powershell-remote-iex",
                "security:malware",
                "Remote HTTPS script piped to PowerShell Invoke-Expression (verify URL before running)",
                0.80);
        }

        // 5. ARTEX / AOF (Agentic Offensive Framework) webshell drop & automated multi-recon chain
        var hasWebshellPayload =
            (normalizedLower.Contains("<?php", StringComparison.Ordinal) &&
             PhpExecutionSinkRegex.IsMatch(normalizedLower)) ||
            (normalizedLower.Contains("<%", StringComparison.Ordinal) &&
             (normalizedLower.Contains("process.start", StringComparison.Ordinal) ||
              normalizedLower.Contains("cmd.exe", StringComparison.Ordinal) ||
              normalizedLower.Contains("getruntime().exec", StringComparison.Ordinal))) ||
            ((normalizedLower.Contains("/var/www/", StringComparison.Ordinal) ||
              normalizedLower.Contains("\\inetpub\\wwwroot\\", StringComparison.Ordinal) ||
              normalizedLower.Contains("/inetpub/wwwroot/", StringComparison.Ordinal) ||
              normalizedLower.Contains("/wp-content/", StringComparison.Ordinal) ||
              normalizedLower.Contains("\\wp-content\\", StringComparison.Ordinal) ||
              normalizedLower.Contains("/htdocs/", StringComparison.Ordinal)) &&
             (normalizedLower.Contains(".php", StringComparison.Ordinal) ||
              normalizedLower.Contains(".aspx", StringComparison.Ordinal) ||
              normalizedLower.Contains(".jsp", StringComparison.Ordinal)) &&
             (normalizedLower.Contains("curl ", StringComparison.Ordinal) ||
              normalizedLower.Contains("wget ", StringComparison.Ordinal) ||
              normalizedLower.Contains("echo ", StringComparison.Ordinal) ||
              normalizedLower.Contains("printf ", StringComparison.Ordinal) ||
              normalizedLower.Contains("tee ", StringComparison.Ordinal) ||
              normalizedLower.Contains("set-content", StringComparison.Ordinal)));

        var hasChainOperator = normalizedLower.Contains('&', StringComparison.Ordinal) ||
                               normalizedLower.Contains(';', StringComparison.Ordinal) ||
                               normalizedLower.Contains('|', StringComparison.Ordinal) ||
                               normalizedLower.Contains('\n', StringComparison.Ordinal) ||
                               normalizedLower.Contains('\r', StringComparison.Ordinal);
        var reconSignals = 0;
        var hasHighRiskRecon = false;
        if (normalizedLower.Contains("whoami", StringComparison.Ordinal)) reconSignals++;
        if (normalizedLower.Contains("systeminfo", StringComparison.Ordinal) ||
            normalizedLower.Contains("uname -a", StringComparison.Ordinal)) reconSignals++;
        if (normalizedLower.Contains("net user", StringComparison.Ordinal) ||
            normalizedLower.Contains("net localgroup", StringComparison.Ordinal) ||
            normalizedLower.Contains("/etc/passwd", StringComparison.Ordinal))
        {
            reconSignals++;
            hasHighRiskRecon = true;
        }
        if (normalizedLower.Contains("ipconfig", StringComparison.Ordinal) ||
            normalizedLower.Contains("ifconfig", StringComparison.Ordinal) ||
            normalizedLower.Contains("ip addr", StringComparison.Ordinal)) reconSignals++;
        if (normalizedLower.Contains("nltest", StringComparison.Ordinal) ||
            normalizedLower.Contains("/etc/shadow", StringComparison.Ordinal))
        {
            reconSignals++;
            hasHighRiskRecon = true;
        }

        var isWebServerContext = proc is "nginx" or "apache2" or "httpd" or "w3wp" or "w3wp.exe" or "php-fpm" or "caddy" or "tomcat";
        var isAutomatedReconChain = hasChainOperator &&
            reconSignals >= 2 &&
            (hasHighRiskRecon || isWebServerContext || HasShellObfuscation(rawCommandLine));

        if (hasWebshellPayload || isAutomatedReconChain)
        {
            return new LocalHeuristicMatch(
                "ioc:script:artex-webshell-aof",
                "security:malware",
                "ARTEX/AOF webshell drop or automated recon chain detected",
                0.94);
        }

        // F18: Require 3+ distinct non-privileged recon signals (e.g. `whoami && ipconfig /all && systeminfo`)
        // to emit advisory artex-recon-chain (0.78), eliminating FPs on benign 2-command diagnostics.
        if (hasChainOperator && reconSignals >= 3)
        {
            return new LocalHeuristicMatch(
                "ioc:script:artex-recon-chain",
                "security:malware",
                "Chained host-discovery commands detected (advisory — review if unexpected)",
                0.78);
        }

        return null;
    }

    /// <summary>
    /// True when the command line uses any top-level PowerShell.exe/pwsh spelling of -EncodedCommand
    /// (e.g. -e, -ec, -enc, /enc, or typographic-dash prefixes) before -Command/-c/-File, outside
    /// quotes, with a Base64 payload of at least 16 valid Base64 characters.
    /// </summary>
    public static bool HasEncodedCommandOption(string? commandLine, bool isPowerShellProcess = false) =>
        TryExtractTopLevelEncodedCommandPayload(commandLine, out _, isPowerShellProcess);

    /// <summary>
    /// Extracts the Base64 payload of a top-level PowerShell <c>-EncodedCommand</c> option
    /// (appearing before <c>-Command</c>/<c>-c</c>/<c>-File</c> and outside quotes) when the payload
    /// is at least 8 valid Base64 characters. Inspects all unquoted <c>;</c>, <c>&amp;&amp;</c>,
    /// <c>||</c>, and <c>|</c> segments so chained commands cannot hide a second <c>-enc</c> payload.
    /// </summary>
    public static bool TryExtractTopLevelEncodedCommandPayload(
        string? commandLine,
        out string payload,
        bool isPowerShellProcess = false)
    {
        payload = string.Empty;
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return false;
        }

        try
        {
            var payloads = ExtractAllTopLevelEncodedCommandPayloads(commandLine.Trim(), isPowerShellProcess);
            if (payloads.Count > 0)
            {
                payload = payloads[0];
                return true;
            }

            return false;
        }
        catch (RegexMatchTimeoutException)
        {
            return true;
        }
    }

    private static List<string> ExtractAllTopLevelEncodedCommandPayloads(string text, bool isPowerShellProcess = false)
    {
        // CB-3: Collapse shell line continuations (`\n, ^\n, \\n) before segment splitting.
        var unfolded = text.Contains('\n')
            ? LineContinuationRegex.Replace(text, " ")
            : text;
        var results = new List<string>();
        CollectTopLevelEncodedCommandPayloadsCore(unfolded, results, depth: 0, isPowerShellProcess);
        return results;
    }

    private static void CollectTopLevelEncodedCommandPayloadsCore(
        string text,
        List<string> results,
        int depth,
        bool isPowerShellProcess)
    {
        if (depth > 2 || string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        var segments = SplitUnquotedShellSegments(text);
        if (segments.Count > 1)
        {
            foreach (var segment in segments)
            {
                CollectTopLevelEncodedCommandPayloadsCore(segment, results, depth, isPowerShellProcess);
            }

            return;
        }

        var tokens = TokenizeTopLevelArgs(text);
        if (tokens.Count == 0)
        {
            return;
        }

        var startIdx = -1;
        if (IsPowerShellExecutableToken(tokens[0].Unquoted))
        {
            startIdx = 1;
        }
        else if (isPowerShellProcess && !tokens[0].WasQuoted && StartsWithOptionPrefix(tokens[0].Unquoted))
        {
            startIdx = 0;
        }
        else
        {
            for (var i = 0; i < tokens.Count; i++)
            {
                if (!tokens[i].WasQuoted && IsPowerShellExecutableToken(tokens[i].Unquoted))
                {
                    startIdx = i + 1;
                    break;
                }

                if (tokens[i].WasQuoted &&
                    (tokens[i].Unquoted.Contains("powershell", StringComparison.OrdinalIgnoreCase) ||
                     tokens[i].Unquoted.Contains("pwsh", StringComparison.OrdinalIgnoreCase)))
                {
                    CollectTopLevelEncodedCommandPayloadsCore(tokens[i].Unquoted, results, depth + 1, isPowerShellProcess: false);
                }
            }
        }

        if (startIdx < 0)
        {
            return;
        }

        for (var i = startIdx; i < tokens.Count; i++)
        {
            var tok = tokens[i];
            if (tok.WasQuoted)
            {
                continue;
            }

            var colonIdx = tok.Unquoted.IndexOf(':');
            if (colonIdx > 0)
            {
                var flagPart = tok.Unquoted[..colonIdx];
                if (IsPowerShellCommandOrFileOption(flagPart))
                {
                    break;
                }

                if (IsPowerShellEncodedCommandFlag(flagPart))
                {
                    var inlineCandidate = tok.Unquoted[(colonIdx + 1)..].Trim().Trim('"', '\'');
                    if (inlineCandidate.Length > 0)
                    {
                        if (IsValidEncodedCommandBase64(inlineCandidate))
                        {
                            results.Add(inlineCandidate);
                        }
                        continue;
                    }

                    if (i + 1 < tokens.Count)
                    {
                        var nextCandidate = tokens[i + 1].Unquoted.Trim().Trim('"', '\'');
                        if (IsValidEncodedCommandBase64(nextCandidate))
                        {
                            results.Add(nextCandidate);
                            i++;
                        }
                    }
                    continue;
                }
            }

            if (IsPowerShellCommandOrFileOption(tok.Unquoted))
            {
                // Everything after -Command/-c/-File belongs to the script/command body, not top-level PS flags.
                break;
            }

            if (IsPowerShellEncodedCommandFlag(tok.Unquoted))
            {
                if (i + 1 < tokens.Count)
                {
                    var candidate = tokens[i + 1].Unquoted.Trim().Trim('"', '\'');
                    if (IsValidEncodedCommandBase64(candidate))
                    {
                        results.Add(candidate);
                        i++;
                    }
                }
            }
        }
    }

    private static List<string> SplitUnquotedShellSegments(string input)
    {
        var segments = new List<string>();
        var start = 0;
        var quote = '\0';
        var n = input.Length;
        for (var i = 0; i < n; i++)
        {
            var ch = input[i];
            if (quote != '\0')
            {
                if (ch == quote)
                {
                    quote = '\0';
                }

                continue;
            }

            if (ch is '"' or '\'')
            {
                quote = ch;
                continue;
            }

            if (ch is ';' or '|' or '\r' or '\n' ||
                (ch == '&' && i + 1 < n && input[i + 1] == '&'))
            {
                var seg = input[start..i].Trim();
                if (seg.Length > 0)
                {
                    segments.Add(seg);
                }

                if ((ch == '&' && i + 1 < n && input[i + 1] == '&') ||
                    (ch == '|' && i + 1 < n && input[i + 1] == '|'))
                {
                    i++;
                }

                start = i + 1;
            }
        }

        var tail = input[start..].Trim();
        if (tail.Length > 0)
        {
            segments.Add(tail);
        }

        return segments;
    }

    private readonly record struct ShellToken(string Unquoted, bool WasQuoted);

    private static List<ShellToken> TokenizeTopLevelArgs(string input)
    {
        var result = new List<ShellToken>();
        var i = 0;
        var n = input.Length;
        while (i < n)
        {
            while (i < n && char.IsWhiteSpace(input[i])) i++;
            if (i >= n) break;

            if (input[i] is '"' or '\'')
            {
                var quote = input[i++];
                var start = i;
                while (i < n && input[i] != quote) i++;
                var content = input[start..i];
                if (i < n && input[i] == quote) i++;
                result.Add(new ShellToken(content, WasQuoted: true));
            }
            else
            {
                var start = i;
                while (i < n && !char.IsWhiteSpace(input[i]))
                {
                    if (input[i] is '"' or '\'')
                    {
                        var q = input[i++];
                        while (i < n && input[i] != q) i++;
                        if (i < n) i++;
                    }
                    else
                    {
                        i++;
                    }
                }

                var raw = input[start..i];
                result.Add(new ShellToken(raw.Trim('"', '\''), WasQuoted: false));
            }
        }

        return result;
    }

    private static bool IsPowerShellExecutableToken(string token)
    {
        if (string.IsNullOrEmpty(token)) return false;
        var clean = token.Trim('"', '\'').Replace('\\', '/');
        var slash = clean.LastIndexOf('/');
        var name = (slash >= 0 ? clean[(slash + 1)..] : clean).ToLowerInvariant();
        return name is "powershell" or "powershell.exe" or "pwsh" or "pwsh.exe";
    }

    private static bool StartsWithOptionPrefix(string token) =>
        token.Length >= 2 && token[0] is '-' or '/' or '\u2013' or '\u2014' or '\u2015';

    private static string StripOptionPrefix(string token)
    {
        var idx = 0;
        while (idx < token.Length && idx < 2 && token[idx] is '-' or '/' or '\u2013' or '\u2014' or '\u2015')
        {
            idx++;
        }

        return idx == 0 ? string.Empty : token[idx..].ToLowerInvariant();
    }

    private static bool IsPowerShellCommandOrFileOption(string token)
    {
        var opt = StripOptionPrefix(token);
        return opt is "c" or "co" or "com" or "comm" or "comma" or "comman" or "command"
            or "f" or "fi" or "fil" or "file";
    }

    private static bool IsPowerShellEncodedCommandFlag(string token)
    {
        var opt = StripOptionPrefix(token);
        return opt is "e" or "ec" or "en" or "enc" or "enco" or "encod" or "encode"
            or "encoded" or "encodedc" or "encodedco" or "encodedcom" or "encodedcomm"
            or "encodedcomma" or "encodedcomman" or "encodedcommand";
    }

    private static bool IsValidEncodedCommandBase64(string candidate)
    {
        if (candidate.Length < 8)
        {
            return false;
        }

        if (!ValidBase64PayloadRegex.IsMatch(candidate))
        {
            return false;
        }

        var eq = candidate.IndexOf('=');
        return eq < 0 || eq >= candidate.Length - 2;
    }

    /// <summary>
    /// True when <paramref name="commandLine"/> contains a top-level PowerShell <c>-EncodedCommand</c>
    /// that cleanly decodes to a benign one-liner with no hidden window, no URL, no IEX/Download,
    /// no LOLBin, and no credential/registry/shadow-copy/tamper access.
    /// </summary>
    public static bool IsBenignDecodedEncodedCommand(string? commandLine, bool isPowerShellProcess = false)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return false;
        }

        var rawLower = commandLine.ToLowerInvariant();
        if (rawLower.Contains("-w hidden", StringComparison.Ordinal) ||
            rawLower.Contains("-windowstyle hidden", StringComparison.Ordinal) ||
            rawLower.Contains("-w 1", StringComparison.Ordinal) ||
            rawLower.Contains("-window hidden", StringComparison.Ordinal) ||
            rawLower.Contains("-windowstyle 1", StringComparison.Ordinal) ||
            rawLower.Contains("frombase64string", StringComparison.Ordinal))
        {
            return false;
        }

        List<string> payloads;
        try
        {
            payloads = ExtractAllTopLevelEncodedCommandPayloads(commandLine.Trim(), isPowerShellProcess);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }

        if (payloads.Count == 0)
        {
            return false;
        }

        foreach (var b64 in payloads)
        {
            if (!IsSingleDecodedPayloadBenign(b64))
            {
                return false;
            }
        }

        return true;
    }

    private static readonly HashSet<string> BenignDecodedPsCommandAllowlist = new(StringComparer.OrdinalIgnoreCase)
    {
        "get-date",
        "get-location",
        "pwd",
        "get-host",
        "get-culture",
        "get-uiculture",
        "get-timezone",
        "get-uptime",
        "get-childitem",
        "get-item",
        "get-itemproperty",
        "get-process",
        "get-service",
        "get-module",
        "get-command",
        "get-help",
        "get-alias",
        "get-history",
        "get-psdrive",
        "get-executionpolicy",
        "get-computerinfo",
        "get-netipaddress",
        "get-netadapter",
        "test-path",
        "resolve-path",
        "write-output",
        "write-host",
        "echo",
        "hostname",
    };

    private static readonly Regex DisallowedBenignPsSyntaxRegex = new(
        @"[;|&><`\[\]{}]|\$\(|@\(|::|(?<![a-z0-9_-])=",
        RegexOptions.Compiled,
        RegexTimeout);

    private static bool IsSingleDecodedPayloadBenign(string b64)
    {
        if (!TryDecodeBase64Command(b64, preferUtf16Le: true, out var decoded))
        {
            return false;
        }

        if (decoded.Contains('\n', StringComparison.Ordinal) ||
            decoded.Contains('\r', StringComparison.Ordinal) ||
            HasShellObfuscation(decoded))
        {
            return false;
        }

        if (DisallowedBenignPsSyntaxRegex.IsMatch(decoded))
        {
            return false;
        }

        var normDecoded = NormalizeAndDecode(decoded);
        if (EvaluateNormalized(normDecoded, rawCommandLine: decoded) is not null)
        {
            return false;
        }

        string[] disallowedArgNeedles =
        [
            "http://", "https://", "ftp://", "\\\\",
            "tcpclient", "udpclient", "net.sockets", "webclient",
            "downloadstring", "downloadfile", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer",
            "frombase64string", "invoke-expression", "scriptblock", "start-process", "saps",
            "mshta", "certutil", "rundll32", "regsvr32", "bitsadmin",
            "vssadmin", "wbadmin", "bcdedit", "shadowcopy",
            "set-mppreference", "add-mppreference",
            "hklm", "hkcu", "lsass", "credential", "password", "secret",
            "env:", "cert:", ".kube", ".gnupg", ".docker",
            ".ssh", ".aws", ".env", "login data", "wallet", "disable" + "allhooks",
        ];

        foreach (var needle in disallowedArgNeedles)
        {
            if (normDecoded.Contains(needle, StringComparison.Ordinal))
            {
                return false;
            }
        }

        var trimmed = decoded.Trim();
        var sepIdx = trimmed.IndexOfAny([' ', '\t']);
        var headToken = sepIdx < 0 ? trimmed : trimmed[..sepIdx];
        return BenignDecodedPsCommandAllowlist.Contains(headToken);
    }

    /// <summary>
    /// True when a normalized command invokes PowerShell's web download cmdlets by full name or
    /// IWR/IRM alias, including parenthesized forms such as <c>irm('https://...')</c>.
    /// </summary>
    public static bool HasPowerShellWebCmdlet(string? normalizedLower)
    {
        if (string.IsNullOrEmpty(normalizedLower))
        {
            return false;
        }

        if (normalizedLower.Contains("invoke-webrequest", StringComparison.Ordinal) ||
            normalizedLower.Contains("invoke-restmethod", StringComparison.Ordinal))
        {
            return true;
        }

        foreach (var alias in new[] { "iwr", "irm" })
        {
            var search = 0;
            while ((search = normalizedLower.IndexOf(alias, search, StringComparison.Ordinal)) >= 0)
            {
                var beforeOk = search == 0 || !IsCommandWordChar(normalizedLower[search - 1]);
                var afterPos = search + alias.Length;
                var afterOk = afterPos < normalizedLower.Length &&
                              (char.IsWhiteSpace(normalizedLower[afterPos]) ||
                               normalizedLower[afterPos] is '(' or ')' or '\'' or '"');
                if (beforeOk && afterOk)
                {
                    return true;
                }

                search += alias.Length;
            }
        }

        return false;
    }

    private static bool IsCommandWordChar(char ch) =>
        char.IsLetterOrDigit(ch) || ch is '_' or '-';

    private static string ExpandPowerShellVariables(string input)
    {
        if (!input.Contains('$', StringComparison.Ordinal))
        {
            return input;
        }

        // Scan left-to-right so later reassignments do not overwrite earlier references (M-20).
        var assignments = PowerShellVariableAssignmentRegex.Matches(input);
        if (assignments.Count == 0)
        {
            return input;
        }

        var variables = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder(input.Length);
        var cursor = 0;

        foreach (Match assignment in assignments)
        {
            if (assignment.Index > cursor)
            {
                var segment = input[cursor..assignment.Index];
                sb.Append(PowerShellVariableReferenceRegex.Replace(segment, match =>
                    variables.TryGetValue(match.Groups[1].Value, out var val) ? val : match.Value));
            }

            // PowerShell only expands $var references inside double quotes ("..."); single quotes ('...') are literal.
            var expandedRhs = assignment.Groups[2].Value == "\""
                ? PowerShellVariableReferenceRegex.Replace(assignment.Groups[3].Value, match =>
                    variables.TryGetValue(match.Groups[1].Value, out var val) ? val : match.Value)
                : assignment.Groups[3].Value;
            variables[assignment.Groups[1].Value] = expandedRhs;
            sb.Append(assignment.Value);
            cursor = assignment.Index + assignment.Length;
        }

        if (cursor < input.Length)
        {
            var tail = input[cursor..];
            sb.Append(PowerShellVariableReferenceRegex.Replace(tail, match =>
                variables.TryGetValue(match.Groups[1].Value, out var val) ? val : match.Value));
        }

        return sb.ToString();
    }

    private static string DecodeAnsiCQuotedSegments(string input)
    {
        if (!input.Contains("$'", StringComparison.Ordinal))
        {
            return input;
        }

        return AnsiCQuotedRegex.Replace(input, match => DecodeAnsiCEscapes(match.Groups[1].Value));
    }

    private static string DecodeAnsiCEscapes(string value)
    {
        var sb = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            var ch = value[i];
            if (ch != '\\' || i + 1 >= value.Length)
            {
                sb.Append(ch);
                continue;
            }

            var next = value[i + 1];
            if (next is 'x' or 'X')
            {
                if (i + 3 < value.Length &&
                    byte.TryParse(
                        value.AsSpan(i + 2, 2),
                        System.Globalization.NumberStyles.HexNumber,
                        System.Globalization.CultureInfo.InvariantCulture,
                        out var hex) &&
                    hex is >= 0x20 and <= 0x7E)
                {
                    sb.Append((char)hex);
                    i += 3;
                    continue;
                }
            }
            else if (next is 'u' or 'U')
            {
                var hexLen = next == 'u' ? 4 : 8;
                if (i + 1 + hexLen < value.Length &&
                    int.TryParse(
                        value.AsSpan(i + 2, hexLen),
                        System.Globalization.NumberStyles.HexNumber,
                        System.Globalization.CultureInfo.InvariantCulture,
                        out var codePoint) &&
                    codePoint is >= 0x20 and <= 0x10FFFF and not (>= 0xD800 and <= 0xDFFF))
                {
                    sb.Append(char.ConvertFromUtf32(codePoint));
                    i += 1 + hexLen;
                    continue;
                }
            }
            else if (next is >= '0' and <= '7')
            {
                var octEnd = i + 2;
                while (octEnd < value.Length && octEnd < i + 4 && value[octEnd] is >= '0' and <= '7')
                {
                    octEnd++;
                }

                var octVal = Convert.ToInt32(value.Substring(i + 1, octEnd - (i + 1)), 8);
                if (octVal is >= 0x20 and <= 0x7E)
                {
                    sb.Append((char)octVal);
                    i = octEnd - 1;
                    continue;
                }
            }
            else if (next is 'n' or 'r' or 't')
            {
                sb.Append(next == 'n' ? '\n' : next == 'r' ? '\r' : '\t');
                i++;
                continue;
            }
            else if (next is '\\' or '\'' or '"')
            {
                sb.Append(next);
                i++;
                continue;
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    private static string DecodeCharExpressions(string input)
    {
        if (!input.Contains("[char", StringComparison.OrdinalIgnoreCase))
        {
            return input;
        }

        var result = CharArrayExpressionRegex.Replace(input, match => DecodeCharCodes(match.Groups[1].Value));
        return CharConcatExpressionRegex.Replace(result, match => DecodeCharCodes(match.Value));
    }

    private static string DecodeCharCodes(string value)
    {
        var sb = new StringBuilder();
        foreach (Match match in CharCodeRegex.Matches(value))
        {
            if (int.TryParse(
                    match.Value,
                    System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out var code) &&
                code is >= 0x20 and <= 0x7E)
            {
                sb.Append((char)code);
            }
        }

        return sb.Length > 0 ? sb.ToString() : value;
    }

    private static string DecodeBackslashHex(string escaped)
    {
        var sb = new StringBuilder(escaped.Length / 4);
        for (var i = 0; i + 3 < escaped.Length; i += 4)
        {
            if (escaped[i] != '\\' || (escaped[i + 1] != 'x' && escaped[i + 1] != 'X'))
            {
                continue;
            }

            if (byte.TryParse(escaped.AsSpan(i + 2, 2), System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out var value) &&
                value is >= 0x20 and <= 0x7E)
            {
                sb.Append((char)value);
            }
        }

        return sb.ToString();
    }

    private static string DecodePlainHex(string hex)
    {
        if (hex.Length < 6 || hex.Length % 2 != 0)
        {
            return string.Empty;
        }

        try
        {
            var bytes = Convert.FromHexString(hex);
            foreach (var b in bytes)
            {
                if (b is < 0x20 or > 0x7E)
                {
                    return string.Empty;
                }
            }

            return Encoding.ASCII.GetString(bytes);
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string StripEscapeObfuscation(string input)
    {
        if (!input.Contains('`', StringComparison.Ordinal) && !input.Contains('^', StringComparison.Ordinal))
        {
            return input;
        }

        var sb = new StringBuilder(input.Length);
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if ((ch == '`' || ch == '^') &&
                i + 1 < input.Length &&
                char.IsLetterOrDigit(input[i + 1]))
            {
                // Keep real PowerShell escape sequences (`n, `r, `t) only when preceded by whitespace/quote?
                // For command-token obfuscation, stripping inline ` and ^ before alphanumerics reveals I`E`X -> IEX.
                continue;
            }
            sb.Append(ch);
        }
        return sb.ToString();
    }

    private static bool TryDecodeBase64Command(string b64, bool preferUtf16Le, out string decoded)
    {
        decoded = string.Empty;
        try
        {
            var trimmed = b64.Trim();
            if (trimmed.Length < 8 || trimmed.Length > 16384)
            {
                return false;
            }

            var padded = trimmed.PadRight((trimmed.Length + 3) / 4 * 4, '=');
            var bytes = Convert.FromBase64String(padded);
            if (bytes.Length < 4)
            {
                return false;
            }

            var candidate = preferUtf16Le && bytes.Length % 2 == 0
                ? Encoding.Unicode.GetString(bytes)
                : Encoding.UTF8.GetString(bytes);

            if (preferUtf16Le && !LooksLikePrintableCommand(candidate))
            {
                candidate = Encoding.UTF8.GetString(bytes);
            }

            if (!LooksLikePrintableCommand(candidate))
            {
                return false;
            }

            decoded = candidate.Trim();
            return decoded.Length >= 4;
        }
        catch
        {
            return false;
        }
    }

    private static bool LooksLikePrintableCommand(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        var printable = 0;
        foreach (var ch in text)
        {
            if (ch is '\r' or '\n' or '\t' || (ch >= 0x20 && ch <= 0x7E))
            {
                printable++;
            }
        }
        return (double)printable / text.Length >= 0.80;
    }

    private static readonly Regex PipeToShellRegex = new(
        @"\|\s*(?:(?:/\S*/)?(?:sudo|env)\s+)*(?:busybox\s+)?(?:/\S*/)?(?:ba|z|da|k|fi|a)?sh\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    public static bool HasShellPipe(string? normalizedLower)
    {
        if (string.IsNullOrWhiteSpace(normalizedLower))
        {
            return false;
        }

        try
        {
            return PipeToShellRegex.IsMatch(normalizedLower);
        }
        catch (RegexMatchTimeoutException)
        {
            return true;
        }
    }
}
