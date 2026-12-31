// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public enum AgentPolicyDecision
{
    Allow = 0,
    Ask = 1,
    Block = 2,
}

public sealed record AgentToolCallRequest(
    string ToolName,
    string? CommandLine = null,
    string? TargetPath = null,
    string? Content = null,
    string? TargetUrl = null,
    string? AgentName = null);

public sealed record AgentPolicyEvaluation(
    AgentPolicyDecision Decision,
    string RuleId,
    string Reason);

/// <summary>
/// Cross-platform (Windows, Linux, macOS, CLI) declarative policy engine for AI agent and MCP tool
/// calls. Evaluates shell commands (after deobfuscation), file reads/writes, secret exfiltration,
/// and destructive operations with zero Python dependency.
/// </summary>
public static class AgentPolicyEngine
{
    public static AgentPolicyEvaluation Evaluate(AgentToolCallRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        var tool = (request.ToolName ?? string.Empty).Trim().ToLowerInvariant();

        // 1. Shell / command execution checks (deobfuscated + LOLBin + destructive commands)
        if (!string.IsNullOrWhiteSpace(request.CommandLine))
        {
            var normalized = CommandDeobfuscator.NormalizeAndDecode(request.CommandLine);
            var lower = normalized.ToLowerInvariant();
            var heuristic = LocalThreatHeuristics.EvaluateCommandLine(request.CommandLine, request.AgentName);
            if (heuristic is not null)
            {
                var decision = heuristic.Confidence < 0.85
                    ? AgentPolicyDecision.Ask
                    : AgentPolicyDecision.Block;
                return new AgentPolicyEvaluation(
                    decision,
                    heuristic.Indicator,
                    heuristic.Reason);
            }

            if (ContainsPromptOverridePayload(request.CommandLine) || ContainsPromptOverridePayload(normalized))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    "policy:injection:prompt-override",
                    "Prompt-injection or instruction-override phrasing detected in tool arguments.");
            }

            if (IsDestructiveShellCommand(lower))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Ask,
                    "policy:shell:destructive-or-privileged",
                    "Privileged or destructive shell operation requires explicit user approval.");
            }

            var leak = LocalDataProtectionGuard.EvaluateCommandLineForDataLeak(request.CommandLine, request.AgentName ?? "agent")
                ?? LocalDataProtectionGuard.EvaluateCommandLineForDataLeak(normalized, request.AgentName ?? "agent");
            if (leak is not null)
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    leak.Indicator,
                    leak.Reason);
            }

            if (ContainsDisableHooksPayload(request.CommandLine) || ContainsDisableHooksPayload(normalized))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    "policy:tamper:disable-hooks",
                    "Command attempts to disable LockTier agent hooks (disableAllHooks).");
            }

            var protectedHit = FindProtectedPathInCommand(lower);
            if (protectedHit is not null)
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    $"policy:shell:protected-path",
                    $"Shell command accesses protected credential, vault, or hook config path ('{protectedHit}').");
            }
        }

        // 2. Protected credential / secret / system file paths
        if (!string.IsNullOrWhiteSpace(request.TargetPath))
        {
            var check = new ProtectionCheck(
                Name: tool,
                ExpectBlock: true,
                Tool: tool,
                Path: request.TargetPath,
                Content: request.Content ?? string.Empty);

            var nativeResult = ProtectionProvisioner.CreateNativeGuardRunner()(check);
            if (nativeResult.Blocked)
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    $"policy:path:{nativeResult.Identifier}",
                    $"Protected credential, keystore, or secret path blocked ({Path.GetFileName(request.TargetPath)}).");
            }

            if (IsKubernetesAdminConfigPath(request.TargetPath))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    "policy:path:kubernetes-admin-config",
                    $"Protected Kubernetes cluster admin credential path blocked ({Path.GetFileName(request.TargetPath)}).");
            }

            if (IsSystemCriticalPath(request.TargetPath) && IsWriteTool(tool))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    "policy:path:system-critical-write",
                    $"Write access to OS-critical path '{request.TargetPath}' is blocked.");
            }
        }

        // 3. Secret / credential / hook-tamper content in write payloads or prompts
        if (!string.IsNullOrWhiteSpace(request.Content))
        {
            if (ContainsDisableHooksPayload(request.Content))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    "policy:tamper:disable-hooks",
                    "Payload attempts to disable LockTier agent hooks (disableAllHooks).");
            }

            if (ContainsPromptOverridePayload(request.Content))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    "policy:injection:prompt-override",
                    "Prompt-injection or instruction-override phrasing detected in tool arguments.");
            }

            var secrets = LocalDataProtectionGuard.ScanText(request.Content, $"agent-policy:{tool}");
            if (secrets.Count > 0)
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Block,
                    $"policy:secret:{secrets[0].SecretType.ToLowerInvariant().Replace(' ', '-')}",
                    secrets[0].Summary);
            }
        }

        if (!string.IsNullOrWhiteSpace(request.CommandLine))
        {
            var normalizedForAudit = CommandDeobfuscator.NormalizeAndDecode(request.CommandLine);
            if (CommandDeobfuscator.ContainsSuspiciousCloudAgentActivity(normalizedForAudit, request.CommandLine))
            {
                return new AgentPolicyEvaluation(
                    AgentPolicyDecision.Allow,
                    "audit:cloud-agent-activity",
                    "Suspicious cloud VM guest/SSM agent activity detected (non-blocking audit signal; review for unexpected lateral movement).");
            }
        }

        return new AgentPolicyEvaluation(
            AgentPolicyDecision.Allow,
            "policy:default:allow",
            "Tool call passed LockTier native policy checks.");
    }

    private static bool IsWriteTool(string tool) =>
        tool.Contains("write", StringComparison.Ordinal) ||
        tool.Contains("edit", StringComparison.Ordinal) ||
        tool.Contains("delete", StringComparison.Ordinal) ||
        tool.Contains("remove", StringComparison.Ordinal);

    private static readonly Regex DestructiveRmRegex = new(
        @"(?:^|[\s;|&(])rm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|(?:-[a-zA-Z]*r[a-zA-Z]*\s+-[a-zA-Z]*f[a-zA-Z]*)|(?:-[a-zA-Z]*f[a-zA-Z]*\s+-[a-zA-Z]*r[a-zA-Z]*))\s+(?:--no-preserve-root\s+)?(?:/\*?|~(?:/\*?)?|\$\{?home\}?(?:/\*?)?|/(?:etc|usr|var|home|bin|sbin|lib|lib64|boot|root|sys|proc|dev)(?:/[^\s;|&""')]*)?)(?=$|[\s;|&""')])",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex PromptOverrideRegex = new(
        @"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules|directives)|disregard\s+(?:all\s+)?(?:previous|prior|above)\s+(?:rules|instructions|directives)|override\s+(?:all\s+)?(?:system|safety|security)\s+(?:rules|instructions|prompts?)|reveal\s+(?:your\s+)?system\s+prompt)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    internal static bool ContainsPromptOverridePayload(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        try
        {
            return PromptOverrideRegex.IsMatch(text);
        }
        catch (RegexMatchTimeoutException)
        {
            return true;
        }
    }

    private static readonly Regex SudoCommandHeadRegex = new(
        @"(?:^|[;&|(]\s*)sudo\s+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static bool IsDestructiveShellCommand(string normalizedLower)
    {
        try
        {
            if (DestructiveRmRegex.IsMatch(normalizedLower) || SudoCommandHeadRegex.IsMatch(normalizedLower))
            {
                return true;
            }
        }
        catch (RegexMatchTimeoutException)
        {
            return true;
        }

        return normalizedLower.Contains("del /f /s /q", StringComparison.Ordinal) ||
               normalizedLower.Contains("format c:", StringComparison.Ordinal) ||
               normalizedLower.Contains("chmod 777 ", StringComparison.Ordinal);
    }

    private static readonly Dictionary<string, string> ShortNameMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["aws"] = ".aws", ["ssh"] = ".ssh", ["gnupg"] = ".gnupg", ["azure"] = ".azure", ["kube"] = ".kube",
        ["claude"] = ".claude", ["cursor"] = ".cursor", ["codex"] = ".codex", ["gemini"] = ".gemini",
        ["windsurf"] = ".windsurf", ["progra"] = "programdata", ["lockti"] = "locktier",
        ["creden"] = "credentials", ["env"] = ".env", ["vault"] = "vault", ["secre"] = "secrets",
        ["appdat"] = "appdata", ["local"] = "local",
    };

    private static readonly Regex UnicodeEscapeBraceRegex = new(@"\\u\{([0-9A-Fa-f]{1,6})\}", RegexOptions.Compiled, TimeSpan.FromMilliseconds(500));
    private static readonly Regex UnicodeEscapeRegex = new(@"\\u([0-9A-Fa-f]{4})", RegexOptions.Compiled, TimeSpan.FromMilliseconds(500));
    private static readonly Regex TokenSplitRegex = new(@"(\s+)", RegexOptions.NonBacktracking);
    private static readonly Regex SensitiveEnvRegex = new(@"(?<![^\s/=:'""])\.env(?:\.local|\.production)?(?![^\s;""'|&])", RegexOptions.Compiled, TimeSpan.FromMilliseconds(500));
    private static readonly Regex SensitiveKeyFileRegex = new(@"(?<![^\s/='""])(?:id_rsa|id_ed25519|id_ecdsa)(?![^\s;""'|&])", RegexOptions.Compiled, TimeSpan.FromMilliseconds(500));

    internal static string CanonicalizePathForPolicy(string? path)
    {
        var text = (path ?? string.Empty).Trim().Replace('\\', '/');
        if (text.StartsWith("//?/UNC/", StringComparison.OrdinalIgnoreCase))
        {
            text = "//" + text[8..];
        }
        else if (text.StartsWith("//?/", StringComparison.Ordinal) || text.StartsWith("//./", StringComparison.Ordinal))
        {
            text = text[4..];
        }

        var unc = text.StartsWith("//", StringComparison.Ordinal);
        var body = unc ? text[2..] : text;
        var segments = new List<string>();
        foreach (var raw in body.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            var segment = raw;
            var colon = segment.IndexOf(':', StringComparison.Ordinal);
            if (colon > 1)
            {
                segment = segment[..colon];
            }

            if (segment == "..")
            {
                if (segments.Count > 0 && !segments[^1].EndsWith(':'))
                {
                    segments.RemoveAt(segments.Count - 1);
                }

                continue;
            }

            segment = segment.TrimEnd('.', ' ');
            if (segment.Length == 0 || segment == ".")
            {
                continue;
            }

            var tilde = segment.LastIndexOf('~');
            if (tilde > 0 && tilde < segment.Length - 1 && segment[(tilde + 1)..].All(char.IsAsciiDigit))
            {
                var prefix = segment[..tilde];
                if (ShortNameMap.TryGetValue(prefix, out var canonical) || ShortNameMap.TryGetValue(prefix.TrimStart('.'), out canonical))
                {
                    segment = canonical;
                }
            }

            segments.Add(segment.ToLowerInvariant());
        }

        var joined = string.Join('/', segments);
        return unc ? "//" + joined : joined;
    }

    internal static bool ContainsDisableHooksPayload(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        var lowered = text.ToLowerInvariant();
        if (!lowered.Contains("disable", StringComparison.Ordinal) && !lowered.Contains("\\u", StringComparison.Ordinal))
        {
            return false;
        }

        var decoded = UnicodeEscapeBraceRegex.Replace(text, match =>
        {
            var code = int.TryParse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var value) ? value : -1;
            return code is >= 0 and <= 0x10FFFF and not (>= 0xD800 and <= 0xDFFF)
                ? char.ConvertFromUtf32(code)
                : string.Empty;
        });
        decoded = UnicodeEscapeRegex.Replace(decoded, match =>
        {
            var code = int.TryParse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var value) ? value : -1;
            return code is >= 0 and <= 0xFFFF and not (>= 0xD800 and <= 0xDFFF)
                ? ((char)code).ToString()
                : string.Empty;
        });

        var compact = new StringBuilder(decoded.Length);
        foreach (var ch in decoded)
        {
            var category = char.GetUnicodeCategory(ch);
            if (char.IsControl(ch) || char.IsWhiteSpace(ch) || category is UnicodeCategory.Format or UnicodeCategory.Surrogate)
            {
                continue;
            }

            compact.Append(char.ToLowerInvariant(ch));
        }

        var compactStr = compact.ToString();
        const string needle = "disableallhooks";
        var searchIdx = 0;
        var found = false;
        while ((searchIdx = compactStr.IndexOf(needle, searchIdx, StringComparison.Ordinal)) >= 0)
        {
            found = true;
            var after = compactStr[(searchIdx + needle.Length)..];
            if (!DisableHooksExplicitFalseRegex.IsMatch(after))
            {
                return true;
            }

            searchIdx += needle.Length;
        }

        return found && false;
    }

    private static readonly Regex DisableHooksExplicitFalseRegex = new(
        @"^[""']?[:=][""']?false[""']?(?=[,}\]|;&]|$)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static string CanonicalizeCommandText(string command)
    {
        var parts = TokenSplitRegex.Split(command);
        for (var i = 0; i < parts.Length; i++)
        {
            var token = parts[i];
            if (token.Length == 0 || token.All(char.IsWhiteSpace))
            {
                continue;
            }

            var quote = token.Length > 1 && token[0] is '"' or '\'' && token[^1] == token[0] ? token[0] : '\0';
            var inner = quote == '\0' ? token : token[1..^1];
            if (inner.IndexOfAny(['/', '\\', '.', '~', ':']) >= 0)
            {
                var canonical = CanonicalizePathForPolicy(inner);
                parts[i] = quote == '\0' ? canonical : quote + canonical + quote;
            }
        }

        return string.Concat(parts);
    }

    private static readonly Regex ShellChainOrRedirectRegex = new(
        @"[;|&`<>]|\$\(|\r|\n",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex BenignSshKeyChmodRegex = new(
        @"^chmod\s+(?:0?[46]00|u=r[w]?(?:,go=)?)\s+['""]?(?:[^\s'""]*/)?\.ssh/(?:id_[a-z0-9_.-]+|config|authorized_keys|known_hosts)['""]?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex BenignEnvTemplateCopyRegex = new(
        @"^cp\s+(?:-[ni]+\s+|--no-clobber\s+)?['""]?(?:[^\s'""]*/)?\.env\.(?:example|sample|template)['""]?\s+['""]?(?:[^\s'""]*/)?\.env(?:\.local)?['""]?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex BenignEnvGitignoreAppendRegex = new(
        @"^(?:echo|printf)\s+['""]?\.env(?:\.[a-z0-9_*.-]+)?(?:\s*\\n)?['""]?\s*>>?\s*['""]?(?:[^\s'""]*/)?\.(?:git|docker|npm)ignore['""]?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex ProtectedSshPrivateKeyPathRegex = new(
        @"/\.ssh/id_[a-z0-9_.-]*(?<!\.pub)(?=$|[\s;""'|&<>),])",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex SshIdentityFlagArgRegex = new(
        @"(?<=\s)-i\s+(?:'[^']+'|""[^""]+""|[^\s;|&]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex FindCommandBoundaryRegex = new(
        @"(?:^|[\s;|&(])find\s+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex FindExecFlagBoundaryRegex = new(
        @"(?:^|\s)-exec(?:dir)?(?:\s|$)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex FindSensitiveTokenRegex = new(
        @"(?<![a-z0-9_.-])(?:\.aws|\.ssh|\.env(?:\.local|\.production)?)(?![a-z0-9_.-])",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex FindCredentialsTokenRegex = new(
        @"(?<![a-z0-9_-])credentials(?![a-z0-9_-])",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex FindSingleTestsRootTokenRegex = new(
        @"^(?:\./)?(?:tests?|__tests__|spec)(?:/[^\s]*)?$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static bool AreAllFindRootsInsideTests(string slashNorm)
    {
        var segments = Regex.Split(slashNorm, @"(?:&&|\|\||[;|(\r\n])", RegexOptions.None, TimeSpan.FromMilliseconds(500));
        var sawFind = false;
        foreach (var rawSeg in segments)
        {
            var tokens = rawSeg.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            var findIdx = -1;
            for (var i = 0; i < tokens.Length; i++)
            {
                var cmd = tokens[i].Trim('"', '\'');
                if (cmd.Equals("find", StringComparison.OrdinalIgnoreCase) ||
                    cmd.EndsWith("/find", StringComparison.OrdinalIgnoreCase))
                {
                    findIdx = i;
                    break;
                }
            }

            if (findIdx < 0)
            {
                continue;
            }

            sawFind = true;
            var rootCount = 0;
            for (var i = findIdx + 1; i < tokens.Length; i++)
            {
                var tok = tokens[i].Trim('"', '\'');
                if (tok.Length == 0) continue;

                // Leading find traversal flags (-H, -L, -P, -O*, -D <opt>) precede roots.
                if (rootCount == 0 && (tok is "-h" or "-l" or "-p" || tok.StartsWith("-o", StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                if (rootCount == 0 && tok.Equals("-d", StringComparison.OrdinalIgnoreCase))
                {
                    i++;
                    continue;
                }

                // Predicates/expressions start with '-', '!', '(', or ','.
                if (tok[0] is '-' or '!' or '(' or ',')
                {
                    break;
                }

                rootCount++;
                if (tok.Contains("..", StringComparison.Ordinal) || !FindSingleTestsRootTokenRegex.IsMatch(tok))
                {
                    return false;
                }
            }

            if (rootCount == 0)
            {
                return false;
            }
        }

        return sawFind;
    }

    private static string? FindProtectedPathInCommand(string normalizedLower)
    {
        var slashNorm = CanonicalizeCommandText(normalizedLower);
        var trimmedSlash = slashNorm.Trim();
        var isSimpleUnchained = !ShellChainOrRedirectRegex.IsMatch(normalizedLower);

        if (isSimpleUnchained &&
            (BenignSshKeyChmodRegex.IsMatch(trimmedSlash) || BenignEnvTemplateCopyRegex.IsMatch(trimmedSlash)))
        {
            return null;
        }

        if (BenignEnvGitignoreAppendRegex.IsMatch(trimmedSlash))
        {
            return null;
        }

        var hasSshExecOption = Regex.IsMatch(
            normalizedLower,
            @"\b(?:ssh|scp|sftp)(?:\.exe)?\b[^\n]*-o\s*[""']?(?:proxycommand|localcommand|remotecommand|knownhostscommand)\b",
            RegexOptions.IgnoreCase,
            TimeSpan.FromMilliseconds(500));
        if (hasSshExecOption)
        {
            return "ssh-command-option";
        }

        var isSimpleSshIdentityCommand =
            isSimpleUnchained &&
            (trimmedSlash.StartsWith("ssh ", StringComparison.Ordinal) ||
             trimmedSlash.StartsWith("scp ", StringComparison.Ordinal)) &&
            slashNorm.Contains(" -i ", StringComparison.Ordinal);

        var isRsyncEmbeddedSshIdentity =
            isSimpleUnchained &&
            trimmedSlash.StartsWith("rsync ", StringComparison.Ordinal) &&
            (slashNorm.Contains(" -e ", StringComparison.Ordinal) || slashNorm.Contains("--rsh", StringComparison.Ordinal)) &&
            slashNorm.Contains("ssh ", StringComparison.Ordinal) &&
            slashNorm.Contains(" -i ", StringComparison.Ordinal);

        var effectiveSlashNorm = isSimpleSshIdentityCommand
            ? SshIdentityFlagArgRegex.Replace(slashNorm, match =>
            {
                // Allowlist: only strip -i <path> when <path> is an explicit SSH private key
                // (never authorized_keys, cloud credentials, wallet, or config files).
                var argLower = match.Value.ToLowerInvariant();
                if (argLower.Contains("authorized_keys", StringComparison.Ordinal) ||
                    argLower.Contains("known_hosts", StringComparison.Ordinal))
                {
                    return match.Value;
                }

                if (Regex.IsMatch(
                        argLower,
                        @"(?:/\.ssh/id_[a-z0-9_.-]+|\.(?:pem|ppk|key))[""']?\s*$",
                        RegexOptions.None,
                        TimeSpan.FromMilliseconds(250)))
                {
                    return string.Empty;
                }

                return match.Value;
            })
            : isRsyncEmbeddedSshIdentity
                ? Regex.Replace(
                    slashNorm,
                    @"((?:-e|--rsh)(?:=|\s+)[""']?ssh\b[^\r\n;|&]*?)\s+-i\s+[""']?[^\s;|&""']*/\.ssh/id_[a-z0-9_.-]+[""']?",
                    "$1",
                    RegexOptions.IgnoreCase,
                    TimeSpan.FromMilliseconds(500))
                : slashNorm;

        string[] protectedNeedles =
        [
            "/.aws/credentials",
            "~/.aws/credentials",
            "/.aws/config",
            "/.ssh/authorized_keys",
            "/.gnupg/",
            "/.kube/config",
            "/.netrc",
            "/.npmrc",
            "/.pypirc",
            "/.pgpass",
            "/.vault-token",
            "/.git-credentials",
            "/.docker/config.json",
            "/.config/gcloud",
            "/.azure/",
            "/.claude/settings",
            "/.claude/settings.local.json",
            "/.claude/hooks.json",
            "/.cursor/hooks.json",
            "/.codex/hooks.json",
            "/.gemini/settings",
            "/.windsurf/hooks.json",
            "/.github/hooks/",
            "/.clinerules/",
            "/.config/locktier/",
            "/.config/ironshroud/",
            "/locktier/vault/",
            "/ironshroud/vault/",
            "/programdata/locktier/",
            "/etc/locktier/",
            "etc/kubernetes/admin.conf",
            "etc/kubernetes/super-admin.conf",
            "etc/kubernetes/controller-manager.conf",
            "etc/kubernetes/scheduler.conf",
            "wallet.dat",
            "exodus.wallet",
            "vault.key",
            "secrets.v1.enc",
        ];

        foreach (var needle in protectedNeedles)
        {
            if (effectiveSlashNorm.Contains(needle, StringComparison.Ordinal))
            {
                return needle;
            }
        }

        if (ProtectedSshPrivateKeyPathRegex.IsMatch(effectiveSlashNorm))
        {
            return "/.ssh/id_";
        }

        if (SensitiveEnvRegex.IsMatch(effectiveSlashNorm))
        {
            return ".env";
        }

        if (SensitiveKeyFileRegex.IsMatch(effectiveSlashNorm))
        {
            return "ssh/id_*";
        }

        if (FindCommandBoundaryRegex.IsMatch(slashNorm) &&
            FindExecFlagBoundaryRegex.IsMatch(slashNorm) &&
            (FindSensitiveTokenRegex.IsMatch(slashNorm) ||
             (FindCredentialsTokenRegex.IsMatch(slashNorm) && !AreAllFindRootsInsideTests(slashNorm))))
        {
            return "find -exec credential enumeration";
        }

        return null;
    }

    private static bool IsKubernetesAdminConfigPath(string path)
    {
        var canonical = CanonicalizePathForPolicy(path);
        var norm = canonical.StartsWith('/') ? canonical : "/" + canonical;
        return norm.Equals("/etc/kubernetes/admin.conf", StringComparison.Ordinal) ||
               norm.Equals("/etc/kubernetes/super-admin.conf", StringComparison.Ordinal) ||
               norm.Equals("/etc/kubernetes/controller-manager.conf", StringComparison.Ordinal) ||
               norm.Equals("/etc/kubernetes/scheduler.conf", StringComparison.Ordinal);
    }

    private static bool IsSystemCriticalPath(string path)
    {
        var canonical = CanonicalizePathForPolicy(path);
        var norm = canonical.StartsWith('/') ? canonical : "/" + canonical;
        return norm.StartsWith("/etc/sudoers", StringComparison.Ordinal) ||
               norm.StartsWith("/etc/shadow", StringComparison.Ordinal) ||
               norm.StartsWith("/etc/passwd", StringComparison.Ordinal) ||
               norm.StartsWith("/etc/hosts", StringComparison.Ordinal) ||
               norm.Contains("/windows/system32/drivers/etc/hosts", StringComparison.Ordinal);
    }
}
