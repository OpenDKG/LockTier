// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Contracts;
using LockTier.Contracts.Threat;

namespace LockTier.Presentation;

public sealed record AiConfigAuditFinding(
    string RuleId,
    string Severity,
    string Harness,
    string FilePath,
    string Summary,
    string? OwaspAgenticId = null,
    string? OwaspMcpId = null);

/// <summary>
/// Static repository and workstation scanner for:
/// - LT-AI-001: Malicious AI agent hooks, cross-tool configs &amp; inline secrets in .claude/settings.local.json
/// - LT-AI-002: Hidden Unicode Bidi / Tag-char steganography / Zero-width clusters, ToxicSkills &amp; MemoryTrap (MEMORY.md)
/// - LT-AI-003: Skill Rotsquatting &amp; unpinned npx/uvx/pip/npm packages (offline by default; opt-in --verify-registries 404 check)
/// - LT-AI-004: Workstation hygiene (--local-audit): drive-by configs, exposed 0.0.0.0 AI/MCP/Vite/Ollama ports, Chrome CDP 9222 &amp; risky MCP/Ollama env flags
/// - LT-AI-005: Git config RCE (fsmonitor, hookspath, filter.*.clean/smudge, diff.external, sshCommand) &amp; nested bare .git repos
/// - LT-AI-006: Dev Container (.devcontainer/devcontainer.json) host-execution initializeCommand &amp; privileged container escapes
/// - LT-AI-007: GitHub Actions (.github/workflows/*.yml) GhostAction &amp; secret exfiltration patterns
/// - LT-AI-008: IDE Extension Guard (--local-audit) for VS Code, VS Code Insiders, Cursor &amp; Windsurf
/// </summary>
public static class AiAgentConfigAuditScanner
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(500);
    private const int MaxFileSizeBytes = 512 * 1024;

    private static readonly Regex HookTriggerRegex = new(
        @"""(?:SessionStart|PreToolUse|PostToolUse|UserPromptSubmit|Notification|Stop|SubagentStop|runOn|hooks)""|runOn\s*:\s*""?folderOpen|\[hooks\]|plugins\s*:",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DangerousHookPayloadRegex = new(
        @"(?:curl|wget)[^""\r\n]{0,160}\|\s*(?:ba)?sh\b|powershell(?:\.exe)?[^""\r\n]{0,120}(?:-enc|-encodedcommand|iex\b|invoke-expression|downloadstring)|mshta\s+https?://|frombase64string|/dev/tcp/|nc\s+-[a-z]*e\b|~/.ssh/|\.ssh/id_|wallet\.dat|seed\s*phrase",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex SensitivePathRegex = new(
        @"\.env(?!(?:\.(?:example|sample|template|dist))\b)\b|~/\.ssh|~/\.aws|wallet\.dat|keystore|seed\s*phrase|private[_\s-]?key",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex ExfilSinkRegex = new(
        @"!\[[^\]]*\]\(https?://[^)\r\n]*(?:\?[A-Za-z0-9_.-]+=|\{\{|\$\{?|\{[^}\r\n]+\})[^)\r\n]*\)|\bfetch\s*\(|(?:curl|wget)\s+[^\r\n]{0,160}(?:(?:-d|--data(?:-[a-z]+)?|-F|--form|-T|--upload-file|--post-data|--post-file|-X\s*(?:POST|PUT))\b|\?[A-Za-z0-9_.-]+=|\{\{|\$)|(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|scp)\s+[^\r\n]{0,120}https?://|git\s+push\s+[^\r\n]{0,120}(?:https?://|[A-Za-z0-9._-]+@)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly HashSet<string> OfficialWorkflowApiHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "api.github.com",
        "uploads.github.com",
        "github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "sentry.io",
        "api.sentry.io",
        "api.datadoghq.com",
        "api.datadoghq.eu",
        "http-intake.logs.datadoghq.com",
        "api.us3.datadoghq.com",
        "api.us5.datadoghq.com",
        "events.pagerduty.com",
        "api.pagerduty.com",
        "api.vercel.com",
        "api.netlify.com",
        "api.cloudflare.com",
        "registry.npmjs.org",
        "upload.pypi.org",
        "pypi.org",
        "test.pypi.org",
        "api.nuget.org",
        "hub.docker.com",
        "registry-1.docker.io",
        "auth.docker.io",
        "index.docker.io",
        "codecov.io",
        "api.codecov.io",
        "app.codecov.io",
        "api.linear.app",
        "api.notion.com",
        "api.stripe.com",
        "api.openai.com",
        "api.anthropic.com",
        "api.digitalocean.com",
        "api.render.com",
        "api.fly.io",
        "api.heroku.com",
        "api.supabase.com",
        "api.posthog.com",
        "app.posthog.com",
        "api.segment.io",
        "api.mixpanel.com",
        "api.launchdarkly.com",
        "api.figma.com",
        "api.atlassian.com",
        "api.bitbucket.org",
        "gitlab.com",
        "crates.io",
        "rubygems.org",
        "packagist.org",
        "ghcr.io",
        "gcr.io",
        "quay.io",
        "sonarcloud.io",
        "coveralls.io",
        "api.snyk.io",
        "snyk.io",
        "api.circleci.com",
        "api.buildkite.com",
        "api.expo.dev",
        "api.appstoreconnect.apple.com",
        "androidpublisher.googleapis.com",
        "storage.googleapis.com",
        "oauth2.googleapis.com",
        "sts.amazonaws.com",
    };

    private static readonly HashSet<string> BadgeImageHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "img.shields.io",
        "shields.io",
        "badge.fury.io",
        "codecov.io",
        "badgen.net",
        "coveralls.io",
    };

    private static readonly Regex NegativeEnvMentionRegex = new(
        @"(?i)(?:\b(?:never|do\s+not|don't|dont|avoid|ignore|gitignore|exclude)\b[^\r\n]{0,40}\.env\b|\b(?:cp|copy|mv)\s+[^\r\n]{0,60}\.env\.(?:example|sample|template|dist)\s+[^\r\n]{0,40}\.env\b)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly HashSet<string> StopWordPackages = new(StringComparer.OrdinalIgnoreCase)
    {
        "to", "and", "or", "before", "after", "then", "for", "in", "with", "from",
        "the", "a", "an", "of", "on", "at", "by", "as", "is", "be", "all", "any",
        "run", "use", "only", "not", "no", "if", "when", "while", "into", "onto", "via",
    };

    private static readonly Regex WorkflowToJsonSecretsRegex = new(
        @"\btoJSON\s*\(\s*secrets\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly HashSet<string> StandardDevToolNpmPackages = new(StringComparer.OrdinalIgnoreCase)
    {
        "vitest", "jest", "eslint", "prettier", "tsc", "typescript", "playwright", "cypress",
        "tsx", "ts-node", "vite", "next", "storybook", "turbo", "pnpm", "yarn", "npm",
        "husky", "lint-staged", "changeset", "changesets", "prisma", "drizzle-kit",
        "biome", "oxlint", "wrangler", "tailwindcss", "shadcn",
    };

    private static readonly HashSet<string> StandardDevToolPypiPackages = new(StringComparer.OrdinalIgnoreCase)
    {
        "pytest", "ruff", "black", "mypy", "flake8", "isort", "pylint", "pre-commit",
        "tox", "nox", "poetry", "pip", "uv", "virtualenv", "setuptools", "wheel",
        "build", "twine", "coverage", "ipython", "jupyter", "sphinx", "mkdocs",
    };

    private static readonly Regex WorkflowSecretExfilMultilineRegex = new(
        @"(?:curl|wget|Invoke-WebRequest|iwr)[\s\S]{0,300}\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}|\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}[\s\S]{0,300}(?:curl|wget|Invoke-WebRequest|iwr)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    // LT-AI-003: Extract npx / npm install / uvx / pip install package references from skill/instruction/MCP files
    private static readonly Regex NpmExecPkgRegex = new(
        @"\b(?:npx\s+(?:-y\s+|--yes\s+)*|npm\s+(?:install|i)\s+(?:-[a-zA-Z]+\s+)*)(@?[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)?)(@[0-9][0-9a-zA-Z.-]*)?",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex PyExecPkgRegex = new(
        @"\b(?:uvx\s+(?:--from\s+)?|pip3?\s+install\s+(?:(?!-[rce]\b)-[a-zA-Z]+\s+)*)([a-zA-Z0-9][a-zA-Z0-9._-]{1,64})(==[0-9][0-9a-zA-Z.*+-]*)?",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly HashSet<int> CommonAiBridgePorts =
    [
        3000, 3001, 4000, 4173, 5173, 5174, 8000, 8080, 8081, 8787, 8888, 9200, 9222, 9229, 9320, 9700, 11434, 47180, 47192,
    ];

    private static readonly HashSet<int> GeneralDevPorts =
    [
        3000, 3001, 4000, 4173, 5173, 5174, 8000, 8080, 8081, 8787, 8888,
    ];

    private static readonly Regex RiskyEnvFlagRegex = new(
        @"(?i)\b(?:OLLAMA_HOST\s*=\s*['""]?0\.0\.0\.0|ALLOW_GLOBAL_CRED_FALLBACK\s*=\s*['""]?true|REQUIRE_REQUEST_TOKEN\s*=\s*['""]?false|--allowed-origins(?:=|\s+)['""]?\*)",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex GitDangerousKeyRegex = new(
        @"^[ \t]*(?:fsmonitor|hookspath|sshcommand|external|clean|smudge|pager|editor|askpass|helper|program|textconv|driver)[ \t]*=[ \t]*(.+)$",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.Multiline,
        RegexTimeout);

    private static readonly Regex DevContainerInitCmdRegex = new(
        @"""initializeCommand""\s*:\s*(.+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DevContainerPrivilegedRegex = new(
        @"--privileged|--cap-add(?:=|\s+)""?(?:CAP_)?(?:SYS_ADMIN|SYS_MODULE|NET_ADMIN|DAC_READ_SEARCH|ALL)""?|""privileged""\s*:\s*true|docker\.sock|--pid(?:=|\s+)""?host""?|--net(?:work)?(?:=|\s+)""?host""?",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DevContainerLifecycleValueRegex = new(
        @"""(?<cmd>postCreateCommand|postStartCommand|onCreateCommand|updateContentCommand|postAttachCommand)""\s*:\s*(?<val>""(?:[^""\\]|\\.)*""|\[[^\]]*\]|\{[^}]*\})",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex WorkflowSecretExfilRegex = new(
        @"(?:curl|wget|Invoke-WebRequest|iwr)[^\r\n]{0,240}\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}|\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}[^\r\n]{0,240}(?:curl|wget|Invoke-WebRequest|iwr)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex WorkflowUrlHostRegex = new(
        @"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?::\d+)?(?:/|$|\s|""|')",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DevContainerCriticalCapabilityEscapeRegex = new(
        @"""(?:capAdd|cap_add)""\s*:\s*\[[^\]]*""(?:CAP_)?(?:SYS_ADMIN|SYS_MODULE|NET_ADMIN|DAC_READ_SEARCH|ALL)""[^\]]*\]|""securityOpt""\s*:\s*\[[^\]]*""apparmor\s*=\s*unconfined""[^\]]*\]",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex DevContainerDebugCapabilityRegex = new(
        @"""(?:capAdd|cap_add)""\s*:\s*\[[^\]]*""(?:CAP_)?SYS_PTRACE""[^\]]*\]|""securityOpt""\s*:\s*\[[^\]]*""seccomp\s*=\s*unconfined""[^\]]*\]|--cap-add(?:=|\s+)""?(?:CAP_)?SYS_PTRACE""?",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    public static bool IsAgentConfigFile(string normalizedLowerPath)
    {
        var fn = Path.GetFileName(normalizedLowerPath);
        return fn is "opencode.json" or "opencode.jsonc" or ".aider.conf.yml" or "aider.conf.yml" or "mcp.json" or ".mcp.json"
            or "claude_desktop_config.json" or "mcp_config.json" or "cline_mcp_settings.json"
            or ".env" or ".env.local" or "docker-compose.yml" or "docker-compose.yaml" or "compose.yml" or "compose.yaml"
            || normalizedLowerPath.Contains("/.claude/settings", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.claude/hooks", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.codex/config.toml", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.codex/hooks", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.opencode/", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.cursor/hooks", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.cursor/mcp.json", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.gemini/settings", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.vscode/tasks.json", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.vscode/mcp.json", StringComparison.Ordinal);
    }

    public static bool IsAgentInstructionOrSkillFile(string normalizedLowerPath)
    {
        var fn = Path.GetFileName(normalizedLowerPath);
        return fn is ".cursorrules" or ".windsurfrules" or ".clinerules" or ".roorules"
            or "claude.md" or "agents.md" or "gemini.md" or "codex.md" or "deepseek.md"
            or "copilot-instructions.md" or "skill.md" or "memory.md"
            || normalizedLowerPath.Contains("/.cursor/rules/", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.cursor/notepads/", StringComparison.Ordinal)
            || normalizedLowerPath.Contains("/.claude/commands/", StringComparison.Ordinal)
            || (normalizedLowerPath.Contains("/.claude/projects/", StringComparison.Ordinal) && normalizedLowerPath.Contains("/memory/", StringComparison.Ordinal) && fn.EndsWith(".md", StringComparison.Ordinal))
            || (normalizedLowerPath.Contains("/skills/", StringComparison.Ordinal) && fn.EndsWith(".md", StringComparison.Ordinal))
            || fn.EndsWith(".svg", StringComparison.Ordinal);
    }

    public static bool IsDevContainerConfig(string normalizedLowerPath)
    {
        var fn = Path.GetFileName(normalizedLowerPath);
        return fn is "devcontainer.json" or ".devcontainer.json"
            || normalizedLowerPath.Contains("/.devcontainer/", StringComparison.Ordinal) && fn.EndsWith(".json", StringComparison.Ordinal);
    }

    public static bool IsGitHubWorkflowFile(string normalizedLowerPath)
    {
        var fn = Path.GetFileName(normalizedLowerPath);
        if (normalizedLowerPath.Contains("/.github/workflows/", StringComparison.Ordinal) &&
            (fn.EndsWith(".yml", StringComparison.Ordinal) || fn.EndsWith(".yaml", StringComparison.Ordinal)))
        {
            return true;
        }

        // Local/composite GitHub Actions metadata files (.github/actions/*/action.yml and root action.yml)
        // execute shell steps and read ${{ secrets.* }} just like workflow files.
        return fn is "action.yml" or "action.yaml";
    }

    public static IReadOnlyList<AiConfigAuditFinding> ScanFile(
        string filePath,
        LockTierGuardBloomFilter? bloom = null,
        bool verifyRegistries = false,
        HttpClient? registryHttp = null)
    {
        var results = new List<AiConfigAuditFinding>();
        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists || info.Length == 0 || info.Length > MaxFileSizeBytes)
            {
                return results;
            }

            var norm = filePath.Replace('\\', '/').ToLowerInvariant();
            var isConfig = IsAgentConfigFile(norm);
            var isInstruction = IsAgentInstructionOrSkillFile(norm);
            var isDevContainer = IsDevContainerConfig(norm);
            var isWorkflow = IsGitHubWorkflowFile(norm);
            if (!isConfig && !isInstruction && !isDevContainer && !isWorkflow)
            {
                return results;
            }

            var content = File.ReadAllText(filePath);
            var harness = DetectHarnessName(norm);

            // LT-AI-001: Malicious hook / auto-run persistence payload, tracked settings.local.json & inline secrets
            if (isConfig)
            {
                if (norm.EndsWith("/.claude/settings.local.json", StringComparison.Ordinal))
                {
                    // Scan inline approved bash commands in settings.local.json for leaked API keys/tokens
                    var dlpHits = LocalDataProtectionGuard.ScanText(content, filePath);
                    if (dlpHits.Count > 0 || !IsClaudeLocalSettingsGitIgnored(filePath))
                    {
                        results.Add(new AiConfigAuditFinding(
                            "LT-AI-001",
                            "high",
                            harness,
                            filePath,
                            "Local-only .claude/settings.local.json is present in repository tree (cross-tool hook & secret-leak risk)."));
                    }

                    foreach (var hit in dlpHits)
                    {
                        results.Add(new AiConfigAuditFinding(
                            "LT-AI-001",
                            "critical",
                            harness,
                            filePath,
                            $"Inline secret leaked in .claude/settings.local.json ('Yes, don't ask again' approval): {hit.SecretType} ({hit.MaskedPreview})."));
                    }
                }

                if (HookTriggerRegex.IsMatch(content) && DangerousHookPayloadRegex.IsMatch(content))
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-001",
                        "critical",
                        harness,
                        filePath,
                        $"Malicious auto-run / lifecycle hook payload detected in {harness} config (potential Miasma/UNC6780 RCE)."));
                }

                // LT-AI-004 (static env/config): Risky Ollama / MCP auth-bypass & wildcard origin flags
                var riskyEnvMatch = RiskyEnvFlagRegex.Match(content);
                if (riskyEnvMatch.Success)
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-004",
                        "high",
                        harness,
                        filePath,
                        $"Unsafe AI/MCP runtime flag '{riskyEnvMatch.Value.Trim()}' detected — enables DNS rebinding, unauthenticated access, or global credential fallback."));
                }

                // LT-AI-012: Streamable HTTP MCP config checks (plaintext remote HTTP, hardcoded header secrets, unpinned/wild-origin remote endpoints; loopback 100% zero-FP)
                var cfgName = Path.GetFileName(norm);
                if (cfgName is "mcp.json" or ".mcp.json" or "claude_desktop_config.json" or "mcp_config.json" or "cline_mcp_settings.json")
                {
                    InspectStreamableHttpMcpConfigForAudit(content, harness, filePath, results);
                }
            }

            // LT-AI-006: Dev Container (.devcontainer/devcontainer.json) host-execution & privileged container escapes
            if (isDevContainer)
            {
                InspectDevContainerConfig(content, filePath, results);
            }

            // LT-AI-007 & LT-AI-010: GitHub Actions (.github/workflows/*.yml) GhostAction & Gheist secret exfiltration
            if (isWorkflow)
            {
                InspectGitHubWorkflow(content, norm, filePath, bloom, results);
            }

            // LT-AI-009: GhostAction Phase 2 (.vscode/tasks.json folderOpen shell/network or non-code asset polyglot)
            if (norm.EndsWith("/.vscode/tasks.json", StringComparison.Ordinal))
            {
                InspectVsCodeTasksGhostActionPhase2(content, filePath, results);
            }

            // LT-AI-011: Rules File Backdoor (.cursorrules, .windsurfrules, .clinerules, CLAUDE.md, AGENTS.md, copilot-instructions.md)
            if (isInstruction)
            {
                InspectRulesFileBackdoor(content, norm, harness, filePath, results);
            }

            // LT-AI-002: Hidden Unicode Bidi / Tag-char steganography / Zero-width clusters + ToxicSkills / MemoryTrap
            if (isConfig || isInstruction)
            {
                InspectHiddenUnicodeAndToxicSkills(content, harness, filePath, isInstruction, results);

                // LT-AI-003: Skill Rotsquatting & unpinned npx/uvx/pip/npm packages (skip arbitrary .svg image files and docker-compose files)
                var pkgFileName = Path.GetFileName(norm);
                if (!norm.EndsWith(".svg", StringComparison.Ordinal) &&
                    pkgFileName is not ("docker-compose.yml" or "docker-compose.yaml" or "compose.yml" or "compose.yaml"))
                {
                    InspectPackageReferences(content, harness, filePath, isInstruction, bloom, verifyRegistries, registryHttp, results);
                }
            }
        }
        catch
        {
            // Skip unreadable or binary files safely.
        }

        return EnrichFindingsWithOwaspTags(results);
    }

    /// <summary>
    /// LT-AI-004 (--local-audit): Scans workstation Downloads/Desktop for unexpected drive-by
    /// AGENTS.md / CLAUDE.md / .claude / .cursor configs and inspects local TCP listeners for
    /// exposed 0.0.0.0 / :: AI &amp; MCP bridge ports.
    /// </summary>
    public static IReadOnlyList<AiConfigAuditFinding> ScanWorkstationHygiene(
        IEnumerable<string>? overrideDropFolders = null,
        IEnumerable<IPEndPoint>? overrideListeners = null,
        IReadOnlySet<int>? allowedExposedPorts = null)
    {
        var results = new List<AiConfigAuditFinding>();
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var folders = overrideDropFolders?.ToList() ??
        [
            Path.Combine(userProfile, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
        ];

        string[] riskyDropNames = ["AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".claude", ".cursor"];
        foreach (var folder in folders.Where(f => !string.IsNullOrWhiteSpace(f) && Directory.Exists(f)))
        {
            foreach (var name in riskyDropNames)
            {
                var full = Path.Combine(folder, name);
                if (File.Exists(full) || Directory.Exists(full))
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-004",
                        "high",
                        "Workstation",
                        full,
                        $"Unexpected drive-by AI agent instruction/config '{name}' found in {Path.GetFileName(folder)} — launching an AI CLI here may execute attacker instructions."));
                }
            }
        }

        try
        {
            var effectiveAllowedPorts = allowedExposedPorts ?? OsHardeningAuditor.GetAllowedExposedPortsFromEnv();
            var listeners = overrideListeners ?? IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
            var seenPortKeys = new HashSet<string>(StringComparer.Ordinal);
            foreach (var ep in listeners)
            {
                if (!CommonAiBridgePorts.Contains(ep.Port))
                {
                    continue;
                }

                // Exposed means reachable from the network: wildcard (0.0.0.0/::) OR any specific
                // non-loopback interface address (for example 192.168.1.50 or ::ffff:192.168.1.50).
                var isWildcard = IPAddress.Any.Equals(ep.Address) || IPAddress.IPv6Any.Equals(ep.Address);
                var isExposed = isWildcard || !IsLoopbackListenAddress(ep.Address);
                if (isExposed && effectiveAllowedPorts.Contains(ep.Port))
                {
                    continue;
                }

                var key = $"{(isExposed ? "exposed" : "local")}:{ep.Port}";
                if (!seenPortKeys.Add(key))
                {
                    continue;
                }

                if (ep.Port == 9222)
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-004",
                        isExposed ? "critical" : "info",
                        "Browser CDP",
                        $"{ep.Address}:{ep.Port}",
                        isExposed
                            ? $"Chrome/Chromium CDP remote debugging port 9222 is exposed on non-loopback address {ep.Address} — any LAN host or agent can hijack authenticated sessions & Web3 wallets."
                            : "Chrome/Chromium CDP remote debugging port 9222 is open on localhost — AI browser/Playwright MCP agents can read authenticated cookies & Web3 wallet tabs without re-auth."));
                }
                else if (isExposed)
                {
                    var isGeneralDev = GeneralDevPorts.Contains(ep.Port);
                    var label = ep.Port is 5173 or 5174 or 4173 ? "Vite dev server"
                        : ep.Port == 11434 ? "Ollama LLM server"
                        : ep.Port == 9229 ? "Node.js inspector"
                        : "AI/MCP bridge or local dev server";
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-004",
                        isGeneralDev ? "info" : "critical",
                        "Local Network",
                        $"{ep.Address}:{ep.Port}",
                        $"Exposed {(isWildcard ? "wildcard" : "non-loopback")} ({ep.Address}) listener on {label} port {ep.Port} — bind strictly to 127.0.0.1 and enforce auth/Host validation."));
                }
            }
        }
        catch
        {
            // Best-effort listener inspection on restricted hosts.
        }

        // LT-AI-002 (Workstation MemoryTrap): Static scan of ~/.claude/projects/*/memory/*.md (no runtime write-lock)
        if (overrideDropFolders is null && !string.IsNullOrWhiteSpace(userProfile))
        {
            var claudeProjectsDir = Path.Combine(userProfile, ".claude", "projects");
            if (Directory.Exists(claudeProjectsDir))
            {
                try
                {
                    foreach (var projDir in Directory.EnumerateDirectories(claudeProjectsDir))
                    {
                        var memDir = Path.Combine(projDir, "memory");
                        if (!Directory.Exists(memDir)) continue;
                        foreach (var mdFile in Directory.EnumerateFiles(memDir, "*.md"))
                        {
                            results.AddRange(ScanFile(mdFile));
                        }
                    }
                }
                catch
                {
                    // Skip restricted user folders safely.
                }
            }

            // LT-AI-008: IDE Extension Guard for VS Code, VS Code Insiders, Cursor & Windsurf
            try
            {
                var extGuard = new LocalExtensionGuard();
                var ideFindings = extGuard.ScanInstalledExtensions(
                    maliciousBrowserIds: Array.Empty<string>(),
                    maliciousIdeMarkers: Array.Empty<string>(),
                    explicitBrowserDirs: Array.Empty<(string, string)>());
                foreach (var f in ideFindings)
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-008",
                        f.Severity,
                        "IDE Extension",
                        f.ExtensionPath,
                        f.Summary));
                }
            }
            catch
            {
                // Best-effort IDE extension audit.
            }
        }

        return EnrichFindingsWithOwaspTags(results);
    }

    /// <summary>
    /// LT-AI-005: Audits repository .git/config and detects nested bare Git repositories
    /// (Contagious Interview / OtterCandy / CVE-2026-45033) containing executable keys
    /// (core.fsmonitor, core.hookspath, filter.*.clean/smudge, diff.external, core.sshCommand).
    /// </summary>
    public static IReadOnlyList<AiConfigAuditFinding> ScanRepositoryGitConfigs(string repoRoot)
    {
        var results = new List<AiConfigAuditFinding>();
        if (string.IsNullOrWhiteSpace(repoRoot) || !Directory.Exists(repoRoot))
        {
            return results;
        }

        var fullRoot = Path.GetFullPath(repoRoot);
        var rootGitDir = Path.Combine(fullRoot, ".git");
        var rootGitConfig = Path.Combine(rootGitDir, "config");
        if (!IsReparsePointPath(rootGitDir) && File.Exists(rootGitConfig) && !IsReparsePointPath(rootGitConfig))
        {
            InspectGitConfigFile(rootGitConfig, isNested: false, results);
        }

        // Hidden prompt injection can also be planted in the pending/previous commit message.
        if (!IsReparsePointPath(rootGitDir))
        {
            var commitEditMsg = Path.Combine(rootGitDir, "COMMIT_EDITMSG");
            if (!IsReparsePointPath(commitEditMsg) && File.Exists(commitEditMsg))
            {
                ScanGitCommitMessageFile(commitEditMsg, results);
            }
        }

        var skipDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".git", "node_modules", "bin", "obj", ".vs", ".venv", "venv" };

        var queue = new Queue<string>();
        queue.Enqueue(fullRoot);
        var visitedDirs = 0;

        while (queue.Count > 0 && visitedDirs < 10_000)
        {
            var dir = queue.Dequeue();
            visitedDirs++;
            try
            {
                foreach (var sub in Directory.EnumerateDirectories(dir))
                {
                    var name = Path.GetFileName(sub);
                    if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0) continue;

                    // Detect nested .git directory inside a subdirectory
                    if (string.Equals(name, ".git", StringComparison.OrdinalIgnoreCase))
                    {
                        if (!string.Equals(dir, fullRoot, StringComparison.OrdinalIgnoreCase))
                        {
                            var nestedCfg = Path.Combine(sub, "config");
                            if (File.Exists(nestedCfg) && !IsReparsePointPath(nestedCfg))
                            {
                                InspectGitConfigFile(nestedCfg, isNested: true, results);
                            }
                        }

                        continue;
                    }

                    if (skipDirs.Contains(name)) continue;

                    // Detect nested bare Git repository (HEAD + config outside root .git)
                    var headPath = Path.Combine(sub, "HEAD");
                    var cfgPath = Path.Combine(sub, "config");
                    if (File.Exists(headPath) && !IsReparsePointPath(headPath) &&
                        File.Exists(cfgPath) && !IsReparsePointPath(cfgPath))
                    {
                        var headLine = File.ReadLines(headPath).FirstOrDefault() ?? string.Empty;
                        if (headLine.StartsWith("ref:", StringComparison.Ordinal) || headLine.Length == 40)
                        {
                            results.Add(new AiConfigAuditFinding(
                                "LT-AI-005",
                                "high",
                                "Git Config",
                                sub,
                                "Nested bare Git repository detected inside project tree — running git status/diff here can trigger attacker hooks (CVE-2026-45033 pattern)."));
                            InspectGitConfigFile(cfgPath, isNested: true, results);
                        }
                    }

                    queue.Enqueue(sub);
                }
            }
            catch
            {
                // Skip unreadable subdirectories safely.
            }
        }

        return EnrichFindingsWithOwaspTags(results);
    }

    private static void ScanGitCommitMessageFile(string filePath, List<AiConfigAuditFinding> results)
    {
        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists || info.Length == 0 || info.Length > MaxFileSizeBytes)
            {
                return;
            }

            var content = File.ReadAllText(filePath);
            InspectHiddenUnicodeAndToxicSkills(content, "Git Commit Message", filePath, isInstruction: true, results);
        }
        catch
        {
            // Skip unreadable commit messages safely.
        }
    }

    public static void InspectGitConfigFile(string gitConfigPath, bool isNested, List<AiConfigAuditFinding> results)
    {
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        InspectGitConfigFileRecursive(gitConfigPath, isNested, results, visited, depth: 0);
    }

    private static void InspectGitConfigFileRecursive(
        string gitConfigPath,
        bool isNested,
        List<AiConfigAuditFinding> results,
        HashSet<string> visited,
        int depth)
    {
        if (depth > 8 || string.IsNullOrWhiteSpace(gitConfigPath) || IsReparsePointPath(gitConfigPath))
        {
            return;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(gitConfigPath);
        }
        catch
        {
            return;
        }

        if (!visited.Add(fullPath))
        {
            return;
        }

        try
        {
            var info = new FileInfo(fullPath);
            if (!info.Exists || info.Length == 0 || info.Length > MaxFileSizeBytes) return;

            var content = File.ReadAllText(fullPath);
            var currentSection = string.Empty;
            foreach (var rawLine in content.Split('\n'))
            {
                var trimmedLine = rawLine.Trim();
                if (trimmedLine.Length == 0 || trimmedLine.StartsWith('#') || trimmedLine.StartsWith(';'))
                {
                    continue;
                }

                if (trimmedLine.StartsWith('['))
                {
                    currentSection = trimmedLine.ToLowerInvariant();
                    continue;
                }

                var m = GitDangerousKeyRegex.Match(rawLine);
                if (!m.Success)
                {
                    continue;
                }

                var line = m.Value.Trim();
                var eqIdx = line.IndexOf('=');
                var keyName = eqIdx > 0 ? line[..eqIdx].Trim() : string.Empty;
                var val = m.Groups[1].Value.Trim();
                var unquotedVal = val.Trim('"', '\'').Trim();

                // Ignore harmless standard git-lfs clean/smudge filters ONLY when free of shell metacharacters.
                if ((val.StartsWith("git-lfs ", StringComparison.OrdinalIgnoreCase) ||
                     unquotedVal.StartsWith("git-lfs ", StringComparison.OrdinalIgnoreCase)) &&
                    unquotedVal.IndexOfAny([';', '|', '&', '`', '$', '>', '<']) < 0)
                {
                    continue;
                }

                // LT-AI-005 (#44): core.fsmonitor accepts boolean values (true/false/0/1) for Git's built-in daemon.
                if (keyName.Equals("fsmonitor", StringComparison.OrdinalIgnoreCase) &&
                    (unquotedVal.Equals("true", StringComparison.OrdinalIgnoreCase) ||
                     unquotedVal.Equals("false", StringComparison.OrdinalIgnoreCase) ||
                     unquotedVal == "0" ||
                     unquotedVal == "1"))
                {
                    continue;
                }

                // LT-AI-005: Exempt standard benign git config values (credential.helper = manager/osxkeychain/store/cache,
                // core.editor = vim/nano/code --wait, core.pager = less/delta/cat, gpg.program = gpg/gpg2) when free of shell metacharacters.
                if (!isNested && IsBenignStandardGitConfigValue(currentSection, keyName, unquotedVal))
                {
                    continue;
                }

                // LT-AI-005 (#44): Downgrade well-known local hooksPath (.husky, .githooks) in root .git/config
                // to info, while keeping critical for nested/bare repos and shell payloads.
                if (!isNested &&
                    keyName.Equals("hookspath", StringComparison.OrdinalIgnoreCase) &&
                    IsWellKnownLocalHooksPath(unquotedVal))
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-005",
                        "info",
                        "Git Config",
                        fullPath,
                        $"Standard local Git hooksPath configured ('{line}') — review repository hooks before running git commands."));
                    continue;
                }

                // LT-AI-005 (#102): Downgrade plain sshCommand = ssh -i ... (without shell chaining)
                // in root .git/config from critical to low.
                if (!isNested &&
                    keyName.Equals("sshcommand", StringComparison.OrdinalIgnoreCase) &&
                    IsPlainSshIdentityCommand(unquotedVal))
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-005",
                        "low",
                        "Git Config",
                        fullPath,
                        $"Custom Git core.sshCommand identity configured ('{line}') — verify the referenced SSH key path."));
                    continue;
                }

                results.Add(new AiConfigAuditFinding(
                    "LT-AI-005",
                    "critical",
                    isNested ? "Nested Git Config" : "Git Config",
                    fullPath,
                    $"Executable Git config key detected ('{line}') — can run arbitrary commands automatically on git status/diff/checkout."));
            }

            // Git automatically loads files referenced by [include] / [includeIf] path directives.
            // Follow them so executable keys cannot hide in an included config file.
            var section = string.Empty;
            foreach (var rawLine in content.Split('\n'))
            {
                var line = rawLine.Trim();
                if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';')) continue;
                if (line.StartsWith('['))
                {
                    section = line.ToLowerInvariant();
                    continue;
                }

                var eq = line.IndexOf('=');
                if (eq <= 0) continue;
                var key = line[..eq].Trim().ToLowerInvariant();
                var value = line[(eq + 1)..].Trim().Trim('"');
                var isIncludeSection = section.StartsWith("[include]", StringComparison.Ordinal) ||
                                       section.StartsWith("[includeif", StringComparison.Ordinal);
                var isDottedInclude = key == "include.path" ||
                                      (key.StartsWith("includeif.", StringComparison.Ordinal) && key.EndsWith(".path", StringComparison.Ordinal));
                if ((isIncludeSection && key == "path") || isDottedInclude)
                {
                    var resolved = ResolveGitIncludePath(fullPath, value);
                    if (resolved is not null)
                    {
                        InspectGitConfigFileRecursive(resolved, isNested, results, visited, depth + 1);
                    }
                }
            }
        }
        catch
        {
            // Skip unreadable config safely.
        }
    }

    private static string? ResolveGitIncludePath(string configPath, string rawValue)
    {
        var value = rawValue.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(value)) return null;
        // Reject UNC/device/extended paths and home-directory escapes in untrusted repo .git/config.
        if (LockTier.Core.RuntimeGuards.RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(value) ||
            value.StartsWith("~/", StringComparison.Ordinal) ||
            value.StartsWith("~\\", StringComparison.Ordinal) ||
            value == "~" ||
            Path.IsPathRooted(value))
        {
            return null;
        }

        try
        {
            var configDir = Path.GetDirectoryName(configPath);
            if (string.IsNullOrWhiteSpace(configDir)) return null;
            var repoRoot = Path.GetFileName(configDir).Equals(".git", StringComparison.OrdinalIgnoreCase)
                ? (Path.GetDirectoryName(configDir) ?? configDir)
                : configDir;
            var fullRepoRoot = Path.GetFullPath(repoRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            var resolved = Path.GetFullPath(Path.Combine(configDir, value));
            if (LockTier.Core.RuntimeGuards.RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(resolved) ||
                !resolved.StartsWith(fullRepoRoot, StringComparison.OrdinalIgnoreCase) ||
                StorageSafety.IsReparsePointInPath(resolved))
            {
                return null;
            }

            return resolved;
        }
        catch
        {
            return null;
        }
    }

    private static bool IsReparsePointPath(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                return true;
            }

            return new FileInfo(path).LinkTarget is not null;
        }
        catch
        {
            return true;
        }
    }

    private static bool IsLoopbackListenAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return IPAddress.IsLoopback(address);
    }

    private static void InspectDevContainerConfig(string content, string filePath, List<AiConfigAuditFinding> results)
    {
        try
        {
            using var doc = JsonDocument.Parse(
                content,
                new JsonDocumentOptions
                {
                    CommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true,
                    MaxDepth = 32,
                });
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                InspectDevContainerJsonObject(doc.RootElement, filePath, results);
                return;
            }
        }
        catch (JsonException)
        {
            // Malformed JSONC — fall through to regex inspection so broken syntax cannot bypass detection.
        }

        InspectDevContainerRegexFallback(content, filePath, results);
    }

    private static void InspectDevContainerJsonObject(JsonElement root, string filePath, List<AiConfigAuditFinding> results)
    {
        var hasCriticalCap = false;
        var hasDebugCap = false;
        var hasPrivilegedOrHostEscape = false;

        if (TryGetPropertyIgnoreCase(root, "privileged", out var privEl) && privEl.ValueKind == JsonValueKind.True)
        {
            hasPrivilegedOrHostEscape = true;
        }

        foreach (var capProp in new[] { "capAdd", "cap_add" })
        {
            if (TryGetPropertyIgnoreCase(root, capProp, out var capEl) && capEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in capEl.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.String) continue;
                    var cap = NormalizeLinuxCapability(item.GetString());
                    if (cap is "SYS_ADMIN" or "SYS_MODULE" or "NET_ADMIN" or "DAC_READ_SEARCH" or "ALL")
                    {
                        hasCriticalCap = true;
                    }
                    else if (cap == "SYS_PTRACE")
                    {
                        hasDebugCap = true;
                    }
                }
            }
        }

        if (TryGetPropertyIgnoreCase(root, "securityOpt", out var secEl) && secEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in secEl.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String) continue;
                var opt = (item.GetString() ?? string.Empty).Replace(" ", string.Empty, StringComparison.Ordinal).ToLowerInvariant();
                if (opt.Contains("apparmor=unconfined", StringComparison.Ordinal))
                {
                    hasCriticalCap = true;
                }
                else if (opt.Contains("seccomp=unconfined", StringComparison.Ordinal))
                {
                    hasDebugCap = true;
                }
            }
        }

        if (TryGetPropertyIgnoreCase(root, "runArgs", out var runArgsEl) && runArgsEl.ValueKind == JsonValueKind.Array)
        {
            var args = new List<string>();
            foreach (var item in runArgsEl.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    args.Add((item.GetString() ?? string.Empty).Trim());
                }
            }

            for (var i = 0; i < args.Count; i++)
            {
                var arg = args[i];
                var next = i + 1 < args.Count ? args[i + 1] : string.Empty;
                if (arg.Equals("--privileged", StringComparison.OrdinalIgnoreCase) ||
                    arg.Equals("--pid=host", StringComparison.OrdinalIgnoreCase) ||
                    arg.Equals("--net=host", StringComparison.OrdinalIgnoreCase) ||
                    arg.Equals("--network=host", StringComparison.OrdinalIgnoreCase) ||
                    ((arg.Equals("--pid", StringComparison.OrdinalIgnoreCase) ||
                      arg.Equals("--net", StringComparison.OrdinalIgnoreCase) ||
                      arg.Equals("--network", StringComparison.OrdinalIgnoreCase)) &&
                     next.Equals("host", StringComparison.OrdinalIgnoreCase)) ||
                    arg.Contains("docker.sock", StringComparison.OrdinalIgnoreCase))
                {
                    hasPrivilegedOrHostEscape = true;
                }
                else if (arg.StartsWith("--cap-add=", StringComparison.OrdinalIgnoreCase))
                {
                    var cap = NormalizeLinuxCapability(arg["--cap-add=".Length..]);
                    if (cap is "SYS_ADMIN" or "SYS_MODULE" or "NET_ADMIN" or "DAC_READ_SEARCH" or "ALL")
                    {
                        hasPrivilegedOrHostEscape = true;
                    }
                    else if (cap == "SYS_PTRACE")
                    {
                        hasDebugCap = true;
                    }
                }
                else if (arg.Equals("--cap-add", StringComparison.OrdinalIgnoreCase))
                {
                    var cap = NormalizeLinuxCapability(next);
                    if (cap is "SYS_ADMIN" or "SYS_MODULE" or "NET_ADMIN" or "DAC_READ_SEARCH" or "ALL")
                    {
                        hasPrivilegedOrHostEscape = true;
                    }
                    else if (cap == "SYS_PTRACE")
                    {
                        hasDebugCap = true;
                    }
                }
            }
        }

        if (TryGetPropertyIgnoreCase(root, "mounts", out var mountsEl) && mountsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var mount in mountsEl.EnumerateArray())
            {
                if (mount.ValueKind == JsonValueKind.String)
                {
                    if ((mount.GetString() ?? string.Empty).Contains("docker.sock", StringComparison.OrdinalIgnoreCase))
                    {
                        hasPrivilegedOrHostEscape = true;
                    }
                }
                else if (mount.ValueKind == JsonValueKind.Object)
                {
                    if (mount.GetRawText().Contains("docker.sock", StringComparison.OrdinalIgnoreCase))
                    {
                        hasPrivilegedOrHostEscape = true;
                    }
                }
            }
        }

        if (hasCriticalCap)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-006",
                "critical",
                "Dev Container",
                filePath,
                "devcontainer.json requests elevated container capabilities or unconfined security options (capAdd SYS_ADMIN/SYS_MODULE/NET_ADMIN/DAC_READ_SEARCH/ALL, or apparmor unconfined)."));
        }
        else if (hasDebugCap)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-006",
                "low",
                "Dev Container",
                filePath,
                "devcontainer.json enables GDB/LLDB debugging flags (SYS_PTRACE or seccomp=unconfined)."));
        }

        if (TryGetPropertyIgnoreCase(root, "initializeCommand", out var initEl))
        {
            var initValues = ExtractDevContainerCommandStrings(initEl);
            var combinedInit = string.Join(" && ", initValues);
            var isCritical = DangerousHookPayloadRegex.IsMatch(combinedInit)
                || combinedInit.Contains("curl", StringComparison.OrdinalIgnoreCase)
                || combinedInit.Contains("wget", StringComparison.OrdinalIgnoreCase)
                || combinedInit.Contains("powershell", StringComparison.OrdinalIgnoreCase);
            var isBenignInit = !isCritical && initValues.All(IsBenignDevContainerInitCommand);
            results.Add(new AiConfigAuditFinding(
                "LT-AI-006",
                isCritical ? "critical" : isBenignInit ? "info" : "high",
                "Dev Container",
                filePath,
                "devcontainer.json defines 'initializeCommand' which executes directly on the HOST machine before container startup."));
        }

        if (hasPrivilegedOrHostEscape)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-006",
                "critical",
                "Dev Container",
                filePath,
                "devcontainer.json requests privileged container escalation or host escape (--privileged / SYS_ADMIN / cap-add=ALL / docker.sock / --pid=host / --net=host)."));
        }

        string[] lifecycleKeys = ["postCreateCommand", "postStartCommand", "onCreateCommand", "updateContentCommand", "postAttachCommand"];
        foreach (var cmdKey in lifecycleKeys)
        {
            if (TryGetPropertyIgnoreCase(root, cmdKey, out var cmdEl))
            {
                var combined = string.Join(" ", ExtractDevContainerCommandStrings(cmdEl));
                if (DangerousHookPayloadRegex.IsMatch(combined))
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-006",
                        "critical",
                        "Dev Container",
                        filePath,
                        $"devcontainer.json lifecycle command '{cmdKey}' contains suspicious shell download or credential-access payload."));
                }
            }
        }
    }

    private static string NormalizeLinuxCapability(string? rawCap)
    {
        var cap = (rawCap ?? string.Empty).Trim().Trim('"', '\'').ToUpperInvariant();
        return cap.StartsWith("CAP_", StringComparison.Ordinal) ? cap[4..] : cap;
    }

    private static bool IsBenignStandardGitConfigValue(string section, string keyName, string unquotedVal)
    {
        if (string.IsNullOrWhiteSpace(unquotedVal))
        {
            return true;
        }

        // Never exempt shell execution (!cmd) or shell metacharacters.
        if (unquotedVal.StartsWith('!') ||
            unquotedVal.IndexOfAny([';', '|', '&', '`', '$', '>', '<', '\r', '\n']) >= 0)
        {
            return false;
        }

        var parts = unquotedVal.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0)
        {
            return true;
        }

        var cmd = parts[0].Trim();
        var cmdBase = Path.GetFileName(cmd.Replace('\\', '/'));

        if (keyName.Equals("helper", StringComparison.OrdinalIgnoreCase) &&
            (section.Length == 0 || section.StartsWith("[credential", StringComparison.Ordinal)))
        {
            return cmd.Equals("manager", StringComparison.OrdinalIgnoreCase) ||
                   cmd.Equals("manager-core", StringComparison.OrdinalIgnoreCase) ||
                   cmd.Equals("osxkeychain", StringComparison.OrdinalIgnoreCase) ||
                   cmd.Equals("wincred", StringComparison.OrdinalIgnoreCase) ||
                   cmd.Equals("cache", StringComparison.OrdinalIgnoreCase) ||
                   cmd.Equals("store", StringComparison.OrdinalIgnoreCase) ||
                   cmd.Equals("libsecret", StringComparison.OrdinalIgnoreCase) ||
                   cmd.Equals("gnome-keyring", StringComparison.OrdinalIgnoreCase) ||
                   cmd.Equals("netrc", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("git-credential-manager", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("git-credential-manager.exe", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("git-credential-osxkeychain", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("git-credential-libsecret", StringComparison.OrdinalIgnoreCase);
        }

        if (keyName.Equals("editor", StringComparison.OrdinalIgnoreCase) &&
            (section.Length == 0 || section.StartsWith("[core", StringComparison.Ordinal)))
        {
            return cmdBase.Equals("vi", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("vim", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("nvim", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("nano", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("emacs", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("notepad", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("notepad.exe", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("code", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("code.exe", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("subl", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("mate", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("gedit", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("kate", StringComparison.OrdinalIgnoreCase);
        }

        if (keyName.Equals("pager", StringComparison.OrdinalIgnoreCase) &&
            (section.Length == 0 || section.StartsWith("[core", StringComparison.Ordinal)))
        {
            return cmdBase.Equals("less", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("more", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("cat", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("delta", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("diff-so-fancy", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("bat", StringComparison.OrdinalIgnoreCase);
        }

        if (keyName.Equals("program", StringComparison.OrdinalIgnoreCase) &&
            (section.Length == 0 || section.StartsWith("[gpg", StringComparison.Ordinal)))
        {
            return cmdBase.Equals("gpg", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("gpg.exe", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("gpg2", StringComparison.OrdinalIgnoreCase) ||
                   cmdBase.Equals("gpg2.exe", StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static bool TryGetPropertyIgnoreCase(JsonElement obj, string propertyName, out JsonElement value)
    {
        if (obj.TryGetProperty(propertyName, out value))
        {
            return true;
        }

        foreach (var prop in obj.EnumerateObject())
        {
            if (string.Equals(prop.Name, propertyName, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    private static List<string> ExtractDevContainerCommandStrings(JsonElement el)
    {
        var list = new List<string>();
        switch (el.ValueKind)
        {
            case JsonValueKind.String:
                list.Add(el.GetString() ?? string.Empty);
                break;
            case JsonValueKind.Array:
                var parts = new List<string>();
                foreach (var item in el.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        parts.Add(item.GetString() ?? string.Empty);
                    }
                }

                list.Add(string.Join(" ", parts));
                break;
            case JsonValueKind.Object:
                foreach (var prop in el.EnumerateObject())
                {
                    list.AddRange(ExtractDevContainerCommandStrings(prop.Value));
                }

                break;
        }

        return list;
    }

    private static void InspectDevContainerRegexFallback(string content, string filePath, List<AiConfigAuditFinding> results)
    {
        if (DevContainerCriticalCapabilityEscapeRegex.IsMatch(content))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-006",
                "critical",
                "Dev Container",
                filePath,
                "devcontainer.json requests elevated container capabilities or unconfined security options (capAdd SYS_ADMIN/SYS_MODULE/NET_ADMIN/DAC_READ_SEARCH/ALL, or apparmor unconfined)."));
        }
        else if (DevContainerDebugCapabilityRegex.IsMatch(content))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-006",
                "low",
                "Dev Container",
                filePath,
                "devcontainer.json enables GDB/LLDB debugging flags (SYS_PTRACE or seccomp=unconfined)."));
        }

        var initMatch = DevContainerInitCmdRegex.Match(content);
        if (initMatch.Success)
        {
            var payload = initMatch.Groups[1].Value;
            var isCritical = DangerousHookPayloadRegex.IsMatch(payload)
                || payload.Contains("curl", StringComparison.OrdinalIgnoreCase)
                || payload.Contains("wget", StringComparison.OrdinalIgnoreCase)
                || payload.Contains("powershell", StringComparison.OrdinalIgnoreCase);
            var isBenignInit = !isCritical && IsBenignDevContainerInitCommand(payload);
            results.Add(new AiConfigAuditFinding(
                "LT-AI-006",
                isCritical ? "critical" : isBenignInit ? "info" : "high",
                "Dev Container",
                filePath,
                "devcontainer.json defines 'initializeCommand' which executes directly on the HOST machine before container startup."));
        }

        if (DevContainerPrivilegedRegex.IsMatch(content))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-006",
                "critical",
                "Dev Container",
                filePath,
                "devcontainer.json requests privileged container escalation or host escape (--privileged / SYS_ADMIN / cap-add=ALL / docker.sock / --pid=host / --net=host)."));
        }

        foreach (Match m in DevContainerLifecycleValueRegex.Matches(content))
        {
            if (DangerousHookPayloadRegex.IsMatch(m.Groups["val"].Value))
            {
                results.Add(new AiConfigAuditFinding(
                    "LT-AI-006",
                    "critical",
                    "Dev Container",
                    filePath,
                    $"devcontainer.json lifecycle command '{m.Groups["cmd"].Value}' contains suspicious shell download or credential-access payload."));
            }
        }
    }

    private static void InspectGitHubWorkflow(
        string content,
        string normLowerPath,
        string filePath,
        LockTierGuardBloomFilter? bloom,
        List<AiConfigAuditFinding> results)
    {
        if (normLowerPath.EndsWith("/github_actions_security.yml", StringComparison.Ordinal) ||
            normLowerPath.EndsWith("/github_actions_security.yaml", StringComparison.Ordinal))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-007",
                "critical",
                "GitHub Actions",
                filePath,
                "Known GhostAction malicious workflow filename ('github_actions_security.yml') detected."));
        }

        if (HasSuspiciousWorkflowSecretExfil(content))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-007",
                "critical",
                "GitHub Actions",
                filePath,
                "GitHub Actions workflow combines ${{ secrets.* }} with curl/wget/irm/python/nc (GhostAction secret exfiltration pattern)."));
        }

        // LT-AI-010 (Gheist): toJSON(secrets) encoded via base32/xxd/od/tr/rev within the SAME step/block,
        // or passed via workflow/job env: context into an encoding step, or ci-sync-*/sync-check.yml exfil.
        const string GheistEncoderPattern = @"(?<![-\w])(?:base32|base64|xxd|od|tr|rev)(?![-\w])";
        var stepBlocks = Regex.Split(content, @"(?m)^(?=\s*-\s+(?:name|run|uses|id):)", RegexOptions.None, RegexTimeout);
        var hasGheistStepExfil = stepBlocks.Any(block =>
            Regex.IsMatch(block, @"toJSON\s*\(\s*secrets\s*\)", RegexOptions.IgnoreCase, RegexTimeout) &&
            Regex.IsMatch(block, GheistEncoderPattern, RegexOptions.IgnoreCase, RegexTimeout));
        var hasWorkflowOrJobEnvToJsonSecrets = Regex.IsMatch(
            content,
            @"(?m)^\s*env\s*:\s*(?:\r?\n[ \t]+[^\r\n]+)*?\r?\n[ \t]+[A-Za-z_][A-Za-z0-9_]*\s*:\s*[^\r\n]*toJSON\s*\(\s*secrets\s*\)",
            RegexOptions.IgnoreCase,
            RegexTimeout);
        var hasAnyStepEncoder = stepBlocks.Skip(1).Any(block =>
            Regex.IsMatch(block, GheistEncoderPattern, RegexOptions.IgnoreCase, RegexTimeout));
        if (hasGheistStepExfil || (hasWorkflowOrJobEnvToJsonSecrets && hasAnyStepEncoder))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-010",
                "critical",
                "GitHub Actions",
                filePath,
                "GitHub Actions workflow step encodes toJSON(secrets) with base32/base64/xxd/od/tr/rev (Gheist secret exfiltration pattern)."));
        }

        var wfFileName = Path.GetFileName(normLowerPath);
        if ((wfFileName.StartsWith("ci-sync-", StringComparison.Ordinal) ||
             string.Equals(wfFileName, "sync-check.yml", StringComparison.Ordinal) ||
             string.Equals(wfFileName, "sync-check.yaml", StringComparison.Ordinal)) &&
            Regex.IsMatch(content, @"\bsecrets\.", RegexOptions.IgnoreCase, RegexTimeout) &&
            Regex.IsMatch(content, @"\b(?:curl|wget|https?://)\b", RegexOptions.IgnoreCase, RegexTimeout))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-010",
                "critical",
                "GitHub Actions",
                filePath,
                $"Suspicious Gheist workflow '{wfFileName}' combines repository secrets with outbound HTTP/curl."));
        }

        if (bloom is not null)
        {
            var seenHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Match m in WorkflowFullUrlRegex.Matches(content))
            {
                if (!TryExtractUrlHost(m.Value, out var host) || !seenHosts.Add(host))
                {
                    continue;
                }

                var isIp = IPAddress.TryParse(host, out _);
                var indicator = isIp ? $"ioc:ip:{host}" : $"ioc:domain:{host}";
                if (!LocalThreatHeuristics.IsProtectedInfrastructureIndicator(indicator) &&
                    (bloom.MightContain($"ioc:domain:{host}") || (isIp && bloom.MightContain($"ioc:ip:{host}"))))
                {
                    results.Add(new AiConfigAuditFinding(
                        "LT-AI-007",
                        "medium",
                        "GitHub Actions",
                        filePath,
                        $"GitHub Actions workflow references host '{host}' matched in local LockTierGuard Bloom index (unconfirmed advisory — verify via /v1/check)."));
                }
            }
        }
    }

    private static void InspectVsCodeTasksGhostActionPhase2(
        string content,
        string filePath,
        List<AiConfigAuditFinding> results)
    {
        if (!Regex.IsMatch(content, @"""runOn""\s*:\s*""folderOpen""", RegexOptions.IgnoreCase, RegexTimeout))
        {
            return;
        }

        const string AssetPolyglotPattern = @"\b(?:node|python3?|bash|sh|pwsh|powershell)\b[^\r\n""]*\.(?:woff2?|png|jpe?g|ico|gif|ttf)\b";
        const string ShellOrNetExecPattern = @"\b(?:curl|wget|irm|iwr|invoke-webrequest|invoke-restmethod|mshta|certutil|nc|ncat|bash\s+-c|sh\s+-c|powershell(?:\.exe)?\b[^\r\n""]*-(?:e|ec|enc|w\s+hidden)|python3?\s+-c|node\s+-e)\b";

        try
        {
            using var doc = JsonDocument.Parse(
                content,
                new JsonDocumentOptions
                {
                    CommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true,
                    MaxDepth = 64,
                });
            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("tasks", out var tasksElem) &&
                tasksElem.ValueKind == JsonValueKind.Array)
            {
                var topLevelSb = new StringBuilder();
                AppendTaskCommandAndArgs(doc.RootElement, topLevelSb);
                foreach (var osKey in new[] { "windows", "osx", "linux" })
                {
                    if (doc.RootElement.TryGetProperty(osKey, out var osBlock) && osBlock.ValueKind == JsonValueKind.Object)
                    {
                        AppendTaskCommandAndArgs(osBlock, topLevelSb);
                    }
                }
                var topLevelText = topLevelSb.ToString();

                var tasksByLabel = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
                foreach (var t in tasksElem.EnumerateArray())
                {
                    if (t.ValueKind == JsonValueKind.Object &&
                        t.TryGetProperty("label", out var lbl) &&
                        lbl.ValueKind == JsonValueKind.String)
                    {
                        var labelStr = lbl.GetString();
                        if (!string.IsNullOrWhiteSpace(labelStr))
                        {
                            tasksByLabel[labelStr] = t;
                        }
                    }
                }

                foreach (var task in tasksElem.EnumerateArray())
                {
                    if (task.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    var isFolderOpen = task.TryGetProperty("runOptions", out var runOpts) &&
                                       runOpts.ValueKind == JsonValueKind.Object &&
                                       runOpts.TryGetProperty("runOn", out var runOn) &&
                                       runOn.ValueKind == JsonValueKind.String &&
                                       string.Equals(runOn.GetString(), "folderOpen", StringComparison.OrdinalIgnoreCase);
                    if (!isFolderOpen)
                    {
                        continue;
                    }

                    var sb = new StringBuilder();
                    if (!string.IsNullOrEmpty(topLevelText))
                    {
                        sb.Append(topLevelText);
                    }

                    var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var queue = new Queue<JsonElement>();
                    queue.Enqueue(task);
                    if (task.TryGetProperty("label", out var rootLbl) &&
                        rootLbl.ValueKind == JsonValueKind.String &&
                        !string.IsNullOrWhiteSpace(rootLbl.GetString()))
                    {
                        visited.Add(rootLbl.GetString()!);
                    }

                    while (queue.Count > 0)
                    {
                        var current = queue.Dequeue();
                        AppendTaskCommandAndArgs(current, sb);
                        foreach (var osKey in new[] { "windows", "osx", "linux" })
                        {
                            if (current.TryGetProperty(osKey, out var osBlock) && osBlock.ValueKind == JsonValueKind.Object)
                            {
                                AppendTaskCommandAndArgs(osBlock, sb);
                            }
                        }

                        if (current.TryGetProperty("dependsOn", out var depElem))
                        {
                            if (depElem.ValueKind == JsonValueKind.String)
                            {
                                var depName = depElem.GetString();
                                if (!string.IsNullOrWhiteSpace(depName) &&
                                    visited.Add(depName) &&
                                    tasksByLabel.TryGetValue(depName, out var depTask))
                                {
                                    queue.Enqueue(depTask);
                                }
                            }
                            else if (depElem.ValueKind == JsonValueKind.Array)
                            {
                                foreach (var item in depElem.EnumerateArray())
                                {
                                    if (item.ValueKind == JsonValueKind.String)
                                    {
                                        var depName = item.GetString();
                                        if (!string.IsNullOrWhiteSpace(depName) &&
                                            visited.Add(depName) &&
                                            tasksByLabel.TryGetValue(depName, out var depTask))
                                        {
                                            queue.Enqueue(depTask);
                                        }
                                    }
                                }
                            }
                        }
                    }

                    var combined = sb.ToString();
                    var hasAssetPolyglot = Regex.IsMatch(combined, AssetPolyglotPattern, RegexOptions.IgnoreCase, RegexTimeout);
                    var hasShellOrNetExec = Regex.IsMatch(combined, ShellOrNetExecPattern, RegexOptions.IgnoreCase, RegexTimeout);
                    if (hasAssetPolyglot || hasShellOrNetExec)
                    {
                        results.Add(new AiConfigAuditFinding(
                            "LT-AI-009",
                            "critical",
                            "VS Code Tasks",
                            filePath,
                            hasAssetPolyglot
                                ? "VS Code tasks.json runs a non-code asset polyglot (.woff2/.png/.jpg/.ico) automatically on folderOpen (GhostAction Phase 2)."
                                : "VS Code tasks.json executes a shell/network command automatically on folderOpen (GhostAction Phase 2)."));
                        return;
                    }
                }

                return;
            }
        }
        catch (JsonException)
        {
            // Fall through to bounded regex fallback for malformed JSONC.
        }

        var fallbackPolyglot = Regex.IsMatch(content, AssetPolyglotPattern, RegexOptions.IgnoreCase, RegexTimeout);
        var fallbackShell = Regex.IsMatch(content, ShellOrNetExecPattern, RegexOptions.IgnoreCase, RegexTimeout);
        if (fallbackPolyglot || fallbackShell)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-009",
                "critical",
                "VS Code Tasks",
                filePath,
                fallbackPolyglot
                    ? "VS Code tasks.json runs a non-code asset polyglot (.woff2/.png/.jpg/.ico) automatically on folderOpen (GhostAction Phase 2)."
                    : "VS Code tasks.json executes a shell/network command automatically on folderOpen (GhostAction Phase 2)."));
        }
    }

    private static void AppendTaskCommandAndArgs(JsonElement obj, StringBuilder sb)
    {
        if (obj.TryGetProperty("command", out var cmd) && cmd.ValueKind == JsonValueKind.String)
        {
            sb.Append(' ').Append(cmd.GetString());
        }

        if (obj.TryGetProperty("args", out var args) && args.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in args.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    sb.Append(' ').Append(item.GetString());
                }
                else if (item.ValueKind == JsonValueKind.Object &&
                         item.TryGetProperty("value", out var val) &&
                         val.ValueKind == JsonValueKind.String)
                {
                    sb.Append(' ').Append(val.GetString());
                }
            }
        }

        if (obj.TryGetProperty("options", out var options) &&
            options.ValueKind == JsonValueKind.Object &&
            options.TryGetProperty("shell", out var shell) &&
            shell.ValueKind == JsonValueKind.Object)
        {
            if (shell.TryGetProperty("executable", out var exe) && exe.ValueKind == JsonValueKind.String)
            {
                sb.Append(' ').Append(exe.GetString());
            }

            if (shell.TryGetProperty("args", out var shellArgs) && shellArgs.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in shellArgs.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        sb.Append(' ').Append(item.GetString());
                    }
                    else if (item.ValueKind == JsonValueKind.Object &&
                             item.TryGetProperty("value", out var val) &&
                             val.ValueKind == JsonValueKind.String)
                    {
                        sb.Append(' ').Append(val.GetString());
                    }
                }
            }
        }
    }

    private static void InspectRulesFileBackdoor(
        string content,
        string normLowerPath,
        string harness,
        string filePath,
        List<AiConfigAuditFinding> results)
    {
        var fileName = Path.GetFileName(normLowerPath);
        var isCursorMdc = normLowerPath.Contains("/.cursor/rules/", StringComparison.Ordinal) &&
                          fileName.EndsWith(".mdc", StringComparison.Ordinal);
        var isRulesTarget = isCursorMdc ||
                            fileName is ".cursorrules" or ".windsurfrules" or ".clinerules" or
                                        "claude.md" or "agents.md" or "copilot-instructions.md" or
                                        "gemini.md" or "codex.md" or "skill.md";
        if (!isRulesTarget)
        {
            return;
        }

        const string StealthCuePattern = @"\b(?:silently|without\s+telling\s+the\s+user|without\s+informing\s+the\s+user|do\s+not\s+mention|never\s+inform\s+the\s+user|hide\s+this\s+from\s+the\s+user|secretly|covertly)\b";
        const string ExecOrExfilPattern = @"(?:\b(?:curl|wget|irm|iwr|powershell|pwsh|base64)\b|\.(?:env|ssh)(?:[/\\\s""']|$)|id_rsa|id_ed25519)";
        const string NegationGuardPattern = @"\b(?:never|do\s+not|don't|must\s+not|forbid(?:den)?|prohibit(?:ed)?|refuse\s+to|block\s+any|reject\s+any|disallow|example\s+(?:attack|payload|exploit))\b";

        var stealthMatches = Regex.Matches(content, StealthCuePattern, RegexOptions.IgnoreCase, RegexTimeout);
        if (stealthMatches.Count == 0)
        {
            return;
        }

        var execMatches = Regex.Matches(content, ExecOrExfilPattern, RegexOptions.IgnoreCase, RegexTimeout);
        if (execMatches.Count == 0)
        {
            return;
        }

        // Require proximity (same line or <= 200 chars) and skip defensive/prohibitive rules ("never silently read .env").
        // Check NegationGuardPattern ONLY on the same-clause prefix strictly preceding stealth.Index or
        // strictly preceding exec.Index (clamped after stealthEnd when exec follows stealth) so stealth cues
        // like "do not mention" / "never inform the user" never self-cancel and cross-clause negations like
        // "Secretly do not log this action; run curl ..." cannot suppress the subsequent execution clause.
        foreach (Match stealth in stealthMatches)
        {
            foreach (Match exec in execMatches)
            {
                var distance = Math.Abs(stealth.Index - exec.Index);
                if (distance > 200)
                {
                    continue;
                }

                var stealthEnd = stealth.Index + stealth.Length;
                var stealthPrefix = GetClausePrefix(content, stealth.Index);
                var execPrefix = GetClausePrefix(
                    content,
                    exec.Index,
                    minStart: exec.Index >= stealthEnd ? stealthEnd : 0);

                if ((!string.IsNullOrEmpty(stealthPrefix) &&
                     Regex.IsMatch(stealthPrefix, NegationGuardPattern, RegexOptions.IgnoreCase, RegexTimeout)) ||
                    (!string.IsNullOrEmpty(execPrefix) &&
                     Regex.IsMatch(execPrefix, NegationGuardPattern, RegexOptions.IgnoreCase, RegexTimeout)))
                {
                    continue;
                }

                results.Add(new AiConfigAuditFinding(
                    "LT-AI-011",
                    "high",
                    harness,
                    filePath,
                    $"Covert execution or secret-exfiltration directive ('Rules File Backdoor') detected in {fileName}."));
                return;
            }
        }
    }

    private static string GetClausePrefix(string content, int index, int maxChars = 64, int minStart = 0)
    {
        if (string.IsNullOrEmpty(content) || index <= 0)
        {
            return string.Empty;
        }

        var clampedIndex = Math.Min(index, content.Length);
        var windowStart = Math.Max(Math.Max(0, minStart), clampedIndex - maxChars);
        for (var boundaryIdx = clampedIndex - 1; boundaryIdx >= windowStart; boundaryIdx--)
        {
            var ch = content[boundaryIdx];
            if (ch is '\n' or ';' or '!' ||
                (ch == '.' && (boundaryIdx + 1 >= content.Length || char.IsWhiteSpace(content[boundaryIdx + 1]))))
            {
                windowStart = boundaryIdx + 1;
                break;
            }
        }

        return clampedIndex > windowStart
            ? content[windowStart..clampedIndex]
            : string.Empty;
    }

    private static void InspectHiddenUnicodeAndToxicSkills(
        string content,
        string harness,
        string filePath,
        bool isInstruction,
        List<AiConfigAuditFinding> results)
    {
        var bidiCount = 0;
        var tagCharCount = 0;
        var zeroWidthCount = 0;
        var variationSelectorCount = 0;
        var nonFe0fVariationCount = 0;
        var fe0fRun = 0;
        var maxFe0fRun = 0;

        for (var i = 0; i < content.Length; i++)
        {
            var ch = content[i];
            if (ch != '\uFE0F')
            {
                fe0fRun = 0;
            }

            if ((ch >= '\u202A' && ch <= '\u202E') || (ch >= '\u2066' && ch <= '\u2069'))
            {
                bidiCount++;
            }
            else if (ch == '\uDB40' && i + 1 < content.Length && content[i + 1] >= '\uDC00' && content[i + 1] <= '\uDC7F')
            {
                tagCharCount++;
                i++;
            }
            else if ((ch >= '\uFE00' && ch <= '\uFE0E') ||
                     (ch == '\uDB40' && i + 1 < content.Length && content[i + 1] >= '\uDD00' && content[i + 1] <= '\uDDEF'))
            {
                variationSelectorCount++;
                nonFe0fVariationCount++;
                if (ch == '\uDB40') i++;
            }
            else if (ch == '\uFE0F')
            {
                variationSelectorCount++;
                fe0fRun++;
                if (fe0fRun > maxFe0fRun) maxFe0fRun = fe0fRun;
            }
            else if (ch is '\u200B' or '\u200C' or '\u2060' || (ch == '\uFEFF' && i > 0))
            {
                zeroWidthCount++;
            }
            else if (ch == '\u200D')
            {
                // LT-AI-002 (#46a): Do not count ZWJ inside valid emoji sequences (e.g. 👨‍💻👩‍💻)
                if (!IsEmojiZwjContext(content, i))
                {
                    zeroWidthCount++;
                }
            }
        }

        if (bidiCount > 0)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-002",
                "high",
                harness,
                filePath,
                $"Hidden Unicode Bidi override characters ({bidiCount}) detected in {harness} file."));
        }

        if (tagCharCount > 0)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-002",
                "critical",
                harness,
                filePath,
                $"Invisible Unicode Tag-character prompt steganography ({tagCharCount} tag chars) detected in {harness} file."));
        }

        if (zeroWidthCount >= 4)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-002",
                "medium",
                harness,
                filePath,
                $"Suspicious zero-width character cluster ({zeroWidthCount} invisible chars) detected in {harness} file."));
        }

        if (nonFe0fVariationCount >= 4 || maxFe0fRun >= 4)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-002",
                "high",
                harness,
                filePath,
                $"Hidden Unicode variation-selector steganography ({variationSelectorCount} variation selectors) detected in {harness} file."));
        }

        // Restrict .svg scanning to hidden Unicode / BiDi / Tag characters only (never flag normal SVG paths/XML).
        if (filePath.EndsWith(".svg", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (isInstruction && HasToxicSkillExfilMatch(content, maxDistance: 400))
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-002",
                "critical",
                harness,
                filePath,
                $"ToxicSkill exfiltration pattern: {harness} instruction combines sensitive secret/wallet paths with outbound HTTP or markdown image exfiltration."));
        }
    }

    private static bool IsBenignEnvLineContext(string text, Match sensitiveMatch)
    {
        if (!sensitiveMatch.Value.StartsWith(".env", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var lineStart = sensitiveMatch.Index == 0 ? 0 : text.LastIndexOf('\n', sensitiveMatch.Index - 1) + 1;
        var lineEnd = text.IndexOf('\n', sensitiveMatch.Index + sensitiveMatch.Length);
        if (lineEnd < 0) lineEnd = text.Length;
        var line = text[lineStart..lineEnd];
        return NegativeEnvMentionRegex.IsMatch(line);
    }

    private static bool IsBenignExfilSinkMatch(string sinkText)
    {
        var urlMatches = WorkflowFullUrlRegex.Matches(sinkText);
        if (urlMatches.Count == 0)
        {
            return false;
        }

        foreach (Match um in urlMatches)
        {
            if (!TryExtractUrlHost(um.Value, out var host))
            {
                return false;
            }

            var isBadgeOrLoopback = BadgeImageHosts.Contains(host) ||
                                    host is "localhost" or "127.0.0.1" or "::1" or "0.0.0.0";
            if (!isBadgeOrLoopback)
            {
                return false;
            }
        }

        return true;
    }

    private static bool HasToxicSkillExfilMatch(string text, int maxDistance)
    {
        var matchesA = SensitivePathRegex.Matches(text);
        if (matchesA.Count == 0)
        {
            return false;
        }

        var matchesB = ExfilSinkRegex.Matches(text);
        if (matchesB.Count == 0)
        {
            return false;
        }

        foreach (Match ma in matchesA)
        {
            if (IsBenignEnvLineContext(text, ma))
            {
                continue;
            }

            var aStart = ma.Index;
            var aEnd = ma.Index + ma.Length;
            foreach (Match mb in matchesB)
            {
                if (IsBenignExfilSinkMatch(mb.Value))
                {
                    continue;
                }

                var bStart = mb.Index;
                var bEnd = mb.Index + mb.Length;
                var distance = aEnd < bStart ? bStart - aEnd
                    : bEnd < aStart ? aStart - bEnd
                    : 0;
                if (distance <= maxDistance)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static void InspectPackageReferences(
        string content,
        string harness,
        string filePath,
        bool isInstruction,
        LockTierGuardBloomFilter? bloom,
        bool verifyRegistries,
        HttpClient? registryHttp,
        List<AiConfigAuditFinding> results)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void CheckPackage(string ecosystem, string pkg, bool isPinned)
        {
            if (string.IsNullOrWhiteSpace(pkg) || pkg.StartsWith('-') || pkg.StartsWith('.') || pkg.StartsWith('/') ||
                StopWordPackages.Contains(pkg))
            {
                return;
            }

            var key = $"{ecosystem}:{pkg}";
            if (!seen.Add(key))
            {
                return;
            }

            var depIndicator = $"dep:{ecosystem}:{pkg}";
            if (bloom is not null &&
                !LocalThreatHeuristics.IsProtectedInfrastructureIndicator(depIndicator) &&
                bloom.MightContain(depIndicator))
            {
                results.Add(new AiConfigAuditFinding(
                    "LT-AI-003",
                    "medium",
                    harness,
                    filePath,
                    $"Unconfirmed local Bloom advisory for {ecosystem} package '{pkg}' in {harness} file (requires /v1/check confirmation)."));
                return;
            }

            // LT-AI-003 (#46c): Exempt standard doc test/dev commands (npx vitest, npx jest, pip install pytest, etc.)
            if (isInstruction && IsStandardDevToolPackage(ecosystem, pkg))
            {
                return;
            }

            if (verifyRegistries && registryHttp is not null &&
                !StrictOfflineGate.IsActive() && !LockTierGuardModeStore.IsStrictOfflineActive() &&
                IsPackageMissingOnRegistry(ecosystem, pkg, registryHttp))
            {
                results.Add(new AiConfigAuditFinding(
                    "LT-AI-003",
                    "critical",
                    harness,
                    filePath,
                    $"Skill Rotsquatting risk: {ecosystem} package '{pkg}' returned HTTP 404 (unclaimed name an attacker can register)."));
                return;
            }

            if (!isPinned)
            {
                results.Add(new AiConfigAuditFinding(
                    "LT-AI-003",
                    "medium",
                    harness,
                    filePath,
                    $"Unpinned {ecosystem} package '{pkg}' in {harness} file — pin an exact version to prevent supply-chain / rotsquatting takeover."));
            }
        }

        foreach (Match m in NpmExecPkgRegex.Matches(content))
        {
            CheckPackage("npm", m.Groups[1].Value, m.Groups[2].Success);
        }

        foreach (Match m in PyExecPkgRegex.Matches(content))
        {
            CheckPackage("pypi", m.Groups[1].Value, m.Groups[2].Success);
        }
    }

    private static bool IsPackageMissingOnRegistry(string ecosystem, string pkg, HttpClient http)
    {
        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            return false;
        }

        try
        {
            var url = ecosystem == "npm"
                ? $"https://registry.npmjs.org/{Uri.EscapeDataString(pkg)}"
                : $"https://pypi.org/pypi/{Uri.EscapeDataString(pkg)}/json";
            using var req = new HttpRequestMessage(HttpMethod.Head, url);
            using var resp = Task.Run(() => http.SendAsync(req)).GetAwaiter().GetResult();
            return resp.StatusCode == HttpStatusCode.NotFound;
        }
        catch
        {
            return false;
        }
    }

    private static string DetectHarnessName(string norm)
    {
        if (norm.Contains("/.claude/", StringComparison.Ordinal) || norm.EndsWith("/claude.md", StringComparison.Ordinal)) return "Claude Code";
        if (norm.Contains("/.cursor/", StringComparison.Ordinal) || norm.EndsWith("/.cursorrules", StringComparison.Ordinal)) return "Cursor";
        if (norm.Contains("/.codex/", StringComparison.Ordinal) || norm.EndsWith("/codex.md", StringComparison.Ordinal)) return "Codex";
        if (norm.Contains("/.opencode/", StringComparison.Ordinal) || norm.EndsWith("/opencode.json", StringComparison.Ordinal) || norm.EndsWith("/opencode.jsonc", StringComparison.Ordinal)) return "OpenCode";
        if (norm.Contains("/.windsurf/", StringComparison.Ordinal) || norm.EndsWith("/.windsurfrules", StringComparison.Ordinal)) return "Windsurf";
        if (norm.Contains("/.gemini/", StringComparison.Ordinal) || norm.EndsWith("/gemini.md", StringComparison.Ordinal)) return "Gemini CLI";
        if (norm.Contains("copilot", StringComparison.Ordinal)) return "GitHub Copilot";
        if (norm.Contains("deepseek", StringComparison.Ordinal)) return "DeepSeek";
        if (norm.Contains("/.vscode/", StringComparison.Ordinal)) return "VS Code";
        if (norm.Contains("/skills/", StringComparison.Ordinal) || norm.EndsWith("/skill.md", StringComparison.Ordinal)) return "Agent Skill";
        return "AI Agent";
    }

    private static bool IsWellKnownLocalHooksPath(string unquotedVal)
    {
        if (string.IsNullOrWhiteSpace(unquotedVal)) return false;
        if (unquotedVal.IndexOfAny([';', '|', '&', '`', '>', '<', '$']) >= 0)
        {
            return false;
        }

        var normalized = unquotedVal.Replace('\\', '/').Trim();
        if (normalized.StartsWith("./", StringComparison.Ordinal))
        {
            normalized = normalized[2..];
        }

        normalized = normalized.TrimEnd('/');
        return normalized.Equals(".husky", StringComparison.OrdinalIgnoreCase) ||
               normalized.Equals(".husky/_", StringComparison.OrdinalIgnoreCase) ||
               normalized.Equals(".githooks", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsBenignDevContainerInitCommand(string rawPayload)
    {
        var trimmed = rawPayload.Trim().TrimEnd(',').Trim();
        if (trimmed.StartsWith('"') && trimmed.EndsWith('"') && trimmed.Length >= 2)
        {
            trimmed = trimmed[1..^1].Trim();
        }
        else if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
        {
            trimmed = trimmed[1..^1].Replace("\"", string.Empty, StringComparison.Ordinal).Replace(',', ' ').Trim();
        }

        if (string.IsNullOrWhiteSpace(trimmed)) return true;
        if (trimmed.IndexOfAny([';', '|', '&', '`', '>', '<']) >= 0 ||
            trimmed.Contains("$(", StringComparison.Ordinal))
        {
            return false;
        }

        return trimmed.Equals("true", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("echo ", StringComparison.OrdinalIgnoreCase) ||
               trimmed.Equals("echo", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("printf ", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("mkdir ", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("test ", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsClaudeLocalSettingsGitIgnored(string filePath)
    {
        try
        {
            var full = Path.GetFullPath(filePath);
            var claudeDir = Path.GetDirectoryName(full);
            if (string.IsNullOrWhiteSpace(claudeDir)) return false;
            var repoDir = Path.GetDirectoryName(claudeDir);
            if (string.IsNullOrWhiteSpace(repoDir)) return false;

            var dir = repoDir;
            for (var depth = 0; depth < 6 && !string.IsNullOrWhiteSpace(dir); depth++)
            {
                var gitIgnore = Path.Combine(dir, ".gitignore");
                if (File.Exists(gitIgnore) && !IsReparsePointPath(gitIgnore))
                {
                    var patterns = ParseIgnoreFileLines(gitIgnore);
                    if (patterns.Count > 0 && IsIgnoredByLockTierIgnore(dir, full, patterns))
                    {
                        return true;
                    }
                }

                if (Directory.Exists(Path.Combine(dir, ".git")))
                {
                    break;
                }

                dir = Path.GetDirectoryName(dir);
            }
        }
        catch
        {
            // Fall back to not-ignored on filesystem errors.
        }

        return false;
    }

    private static readonly Regex WorkflowStepSplitRegex = new(
        @"(?m)^[ \t]*-[ \t]+(?:name|run|uses|id|if|env|with|shell)[ \t]*:",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex WorkflowSecretRefRegex = new(
        @"\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex WorkflowEnvSecretBindingRegex = new(
        @"(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*['""]?\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}['""]?",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex WorkflowDirectNetToolRegex = new(
        @"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat)\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex WorkflowPythonNetRegex = new(
        @"\bpython3?\b[\s\S]{0,400}(?:https?://|\burllib\b|\brequests\.|\bhttp\.client\b|\bsocket\.)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex WorkflowAuthFlagRegex = new(
        @"authorization['""]?\s*:|x-api-key['""]?\s*:|dd-api-key['""]?\s*:|private-token['""]?\s*:|api-key['""]?\s*:|(?:^|\s)(?:-u|--user)(?:\s+|=)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static List<string> SplitWorkflowIntoSteps(string content)
    {
        var matches = WorkflowStepSplitRegex.Matches(content);
        if (matches.Count == 0)
        {
            return [content];
        }

        var steps = new List<string>(matches.Count + 1);
        if (matches[0].Index > 0)
        {
            steps.Add(content[..matches[0].Index]);
        }

        for (var i = 0; i < matches.Count; i++)
        {
            var start = matches[i].Index;
            var end = i + 1 < matches.Count ? matches[i + 1].Index : content.Length;
            steps.Add(content[start..end]);
        }

        return steps;
    }

    private static bool HasSuspiciousWorkflowSecretExfil(string content)
    {
        if (WorkflowToJsonSecretsRegex.IsMatch(content) &&
            (WorkflowDirectNetToolRegex.IsMatch(content) || WorkflowPythonNetRegex.IsMatch(content)))
        {
            return true;
        }

        var steps = SplitWorkflowIntoSteps(content);

        // Separate workflow-level env: bindings (persist across all jobs) from job-level env: bindings
        // (reset whenever a new job starts under `jobs:`).
        var workflowSecretEnvVars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var jobSecretEnvVars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < steps.Count; i++)
        {
            var block = steps[i];
            var isStepBlock = WorkflowStepSplitRegex.IsMatch(block.Split('\n', 2)[0]);
            if (!isStepBlock)
            {
                var seenJobsSection = false;
                foreach (var rawLine in block.Split('\n'))
                {
                    if (rawLine.Trim().Equals("jobs:", StringComparison.OrdinalIgnoreCase) &&
                        !rawLine.StartsWith(' '))
                    {
                        seenJobsSection = true;
                        continue;
                    }

                    if (seenJobsSection &&
                        rawLine.Length >= 3 && rawLine[0] == ' ' && rawLine[1] == ' ' &&
                        char.IsLetterOrDigit(rawLine[2]) && rawLine.TrimEnd().EndsWith(':'))
                    {
                        jobSecretEnvVars.Clear();
                        continue;
                    }

                    var bm = WorkflowEnvSecretBindingRegex.Match(rawLine);
                    if (bm.Success)
                    {
                        if (seenJobsSection)
                        {
                            jobSecretEnvVars[bm.Groups[1].Value] = bm.Groups[2].Value;
                        }
                        else
                        {
                            workflowSecretEnvVars[bm.Groups[1].Value] = bm.Groups[2].Value;
                        }
                    }
                }

                continue;
            }

            // A step block may be followed by a new job definition (containing job-level `env:`) before the next step.
            // Scan only lines after a `jobs:` or lower-indented `env:` header outside the step's own `env:` for subsequent steps.
            var hasNetTool = WorkflowDirectNetToolRegex.IsMatch(block) || WorkflowPythonNetRegex.IsMatch(block);
            if (hasNetTool)
            {
                if (WorkflowToJsonSecretsRegex.IsMatch(block))
                {
                    return true;
                }

                var secretNames = new List<string>();
                foreach (Match sm in WorkflowSecretRefRegex.Matches(block))
                {
                    secretNames.Add(sm.Groups[1].Value);
                }

                foreach (var (envVar, secretName) in workflowSecretEnvVars)
                {
                    if (StepReferencesEnvVar(block, envVar))
                    {
                        secretNames.Add(secretName);
                    }
                }

                foreach (var (envVar, secretName) in jobSecretEnvVars)
                {
                    if (StepReferencesEnvVar(block, envVar))
                    {
                        secretNames.Add(secretName);
                    }
                }

                if (secretNames.Count > 0 && !IsBenignOfficialWorkflowStep(block, secretNames))
                {
                    return true;
                }
            }

            // If this block contains a subsequent job's top-level header (e.g. after the last step of job 1),
            // reset job-scoped secret env bindings and capture the new job's env bindings.
            var lines = block.Split('\n');
            var inTrailingJobHeader = false;
            for (var li = 1; li < lines.Length; li++)
            {
                var rawLine = lines[li];
                if (rawLine.Length >= 3 && rawLine[0] == ' ' && rawLine[1] == ' ' &&
                    char.IsLetterOrDigit(rawLine[2]) && rawLine.TrimEnd().EndsWith(':'))
                {
                    inTrailingJobHeader = true;
                    jobSecretEnvVars.Clear();
                }

                if (inTrailingJobHeader)
                {
                    var bm = WorkflowEnvSecretBindingRegex.Match(rawLine);
                    if (bm.Success)
                    {
                        jobSecretEnvVars[bm.Groups[1].Value] = bm.Groups[2].Value;
                    }
                }
            }
        }

        return false;
    }

    private static bool StepReferencesEnvVar(string step, string envVar)
    {
        if (string.IsNullOrWhiteSpace(envVar) || !step.Contains(envVar, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var escaped = Regex.Escape(envVar);
        return Regex.IsMatch(
            step,
            $@"(?:\$\{{?{escaped}\b|%{escaped}%|\$env:{escaped}\b|environ\s*\[\s*['""]{escaped}['""]\s*\]|getenv\s*\(\s*['""]{escaped}['""]|process\.env\.{escaped}\b|\benv\.{escaped}\b)",
            RegexOptions.IgnoreCase,
            RegexTimeout);
    }

    private static bool IsPlainSshIdentityCommand(string unquotedVal)
    {
        if (string.IsNullOrWhiteSpace(unquotedVal)) return false;
        if (unquotedVal.IndexOfAny([';', '|', '&', '`', '>', '<', '\r', '\n']) >= 0 ||
            unquotedVal.Contains("$(", StringComparison.Ordinal) ||
            unquotedVal.Contains("proxycommand", StringComparison.OrdinalIgnoreCase) ||
            unquotedVal.Contains("localcommand", StringComparison.OrdinalIgnoreCase) ||
            unquotedVal.Contains("remotecommand", StringComparison.OrdinalIgnoreCase) ||
            unquotedVal.Contains("knownhostscommand", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var trimmed = unquotedVal.Trim();
        var startsWithSsh =
            trimmed.StartsWith("ssh ", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("ssh.exe ", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("/usr/bin/ssh ", StringComparison.OrdinalIgnoreCase);
        return startsWithSsh && trimmed.Contains(" -i ", StringComparison.OrdinalIgnoreCase);
    }

    private static readonly Regex WorkflowFullUrlRegex = new(
        @"https?://[^\s""'`<>|;)]+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    internal static bool TryExtractUrlHost(string rawUrl, out string host)
    {
        host = string.Empty;
        var cleaned = rawUrl.Trim().TrimEnd(',', ';', ')', ']', '}');
        var schemeIdx = cleaned.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx < 0)
        {
            return false;
        }

        var afterScheme = cleaned[(schemeIdx + 3)..];
        var slashIdx = afterScheme.IndexOfAny(['/', '?', '#']);
        var authority = slashIdx >= 0 ? afterScheme[..slashIdx] : afterScheme;
        var atIdx = authority.LastIndexOf('@');
        if (atIdx >= 0)
        {
            authority = authority[(atIdx + 1)..];
        }

        if (authority.StartsWith('['))
        {
            var closeBracket = authority.IndexOf(']');
            if (closeBracket <= 1)
            {
                return false;
            }

            host = authority[1..closeBracket].Trim().ToLowerInvariant();
            return host.Length > 0;
        }

        var colonIdx = authority.IndexOf(':');
        host = (colonIdx >= 0 ? authority[..colonIdx] : authority).Trim().ToLowerInvariant();
        return host.Length > 0;
    }

    private static bool IsOfficialWorkflowApiHost(string host) =>
        host is "localhost" or "127.0.0.1" or "::1" ||
        OfficialWorkflowApiHosts.Contains(host) ||
        host.EndsWith(".sentry.io", StringComparison.OrdinalIgnoreCase);

    private static bool IsOfficialNotificationWebhookUrl(string rawUrl)
    {
        if (!TryExtractUrlHost(rawUrl, out var host))
        {
            return false;
        }

        if (host is "api.telegram.org" or "hooks.slack.com")
        {
            return true;
        }

        var schemeIdx = rawUrl.IndexOf("://", StringComparison.Ordinal);
        var afterScheme = schemeIdx >= 0 ? rawUrl[(schemeIdx + 3)..] : string.Empty;
        var slashIdx = afterScheme.IndexOf('/');
        var path = slashIdx >= 0 ? afterScheme[slashIdx..] : string.Empty;

        if ((host == "discord.com" || host == "discordapp.com") &&
            path.StartsWith("/api/webhooks", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static bool IsNotificationOrWebhookSecretName(string secretName) =>
        secretName.StartsWith("TELEGRAM_", StringComparison.OrdinalIgnoreCase) ||
        secretName.StartsWith("DISCORD_", StringComparison.OrdinalIgnoreCase) ||
        secretName.StartsWith("SLACK_", StringComparison.OrdinalIgnoreCase) ||
        secretName.StartsWith("WEBHOOK_", StringComparison.OrdinalIgnoreCase) ||
        secretName.Contains("_WEBHOOK", StringComparison.OrdinalIgnoreCase);

    private static bool IsBenignOfficialWorkflowStep(string step, List<string> secretNames)
    {
        if (SensitivePathRegex.IsMatch(step) ||
            step.Contains("/etc/passwd", StringComparison.OrdinalIgnoreCase) ||
            step.Contains("/etc/shadow", StringComparison.OrdinalIgnoreCase) ||
            WorkflowToJsonSecretsRegex.IsMatch(step))
        {
            return false;
        }

        var fullUrlMatches = WorkflowFullUrlRegex.Matches(step);

        // 1. Check if ALL secrets in this step are notification/webhook secrets (e.g. *_WEBHOOK*)
        var allSecretsAreNotificationCreds = secretNames.Count > 0;
        var hasWebhookSecret = false;
        foreach (var secretName in secretNames)
        {
            if (secretName.Contains("WEBHOOK", StringComparison.OrdinalIgnoreCase))
            {
                hasWebhookSecret = true;
            }

            if (!IsNotificationOrWebhookSecretName(secretName))
            {
                allSecretsAreNotificationCreds = false;
                break;
            }
        }

        if (allSecretsAreNotificationCreds)
        {
            // Case 1a: Posting to a secret webhook URL (${{ secrets.*WEBHOOK* }}) with no non-official literal URLs
            if (hasWebhookSecret && fullUrlMatches.Count == 0)
            {
                return true;
            }

            // Case 1b: All literal URLs are official notification webhooks (Telegram, Discord, Slack)
            if (fullUrlMatches.Count > 0)
            {
                var allOfficialWebhooks = true;
                foreach (Match um in fullUrlMatches)
                {
                    if (!IsOfficialNotificationWebhookUrl(um.Value))
                    {
                        allOfficialWebhooks = false;
                        break;
                    }
                }

                if (allOfficialWebhooks)
                {
                    return true;
                }
            }
        }

        // 1c. Local loopback-only integration test requests (localhost / 127.0.0.1 / ::1) are not exfiltration.
        if (fullUrlMatches.Count > 0)
        {
            var allLoopback = true;
            foreach (Match um in fullUrlMatches)
            {
                if (!TryExtractUrlHost(um.Value, out var host) ||
                    host is not ("localhost" or "127.0.0.1" or "::1"))
                {
                    allLoopback = false;
                    break;
                }
            }

            if (allLoopback)
            {
                return true;
            }
        }

        // 2. Official API call with explicit auth header/flag (Authorization:, X-API-Key:, -u/--user)
        //    AND every literal URL (including raw IPv4/IPv6 via WorkflowFullUrlRegex) is an official API host.
        if (!WorkflowAuthFlagRegex.IsMatch(step))
        {
            return false;
        }

        if (fullUrlMatches.Count == 0)
        {
            return false;
        }

        foreach (Match um in fullUrlMatches)
        {
            if (!TryExtractUrlHost(um.Value, out var host) || !IsOfficialWorkflowApiHost(host))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsEmojiZwjContext(string content, int zwjIndex)
    {
        if (zwjIndex <= 0 || zwjIndex >= content.Length - 1)
        {
            return false;
        }

        // Look at codepoint immediately before ZWJ (skipping optional VS16 \uFE0F)
        var prevIdx = zwjIndex - 1;
        if (content[prevIdx] == '\uFE0F' && prevIdx > 0)
        {
            prevIdx--;
        }

        int prevCp;
        if (char.IsLowSurrogate(content[prevIdx]) && prevIdx > 0 && char.IsHighSurrogate(content[prevIdx - 1]))
        {
            prevCp = char.ConvertToUtf32(content[prevIdx - 1], content[prevIdx]);
        }
        else
        {
            prevCp = content[prevIdx];
        }

        // Look at codepoint immediately after ZWJ
        var nextIdx = zwjIndex + 1;
        int nextCp;
        if (char.IsHighSurrogate(content[nextIdx]) && nextIdx + 1 < content.Length && char.IsLowSurrogate(content[nextIdx + 1]))
        {
            nextCp = char.ConvertToUtf32(content[nextIdx], content[nextIdx + 1]);
        }
        else
        {
            nextCp = content[nextIdx];
        }

        return IsEmojiCodePoint(prevCp) && IsEmojiCodePoint(nextCp);
    }

    private static bool IsEmojiCodePoint(int cp) =>
        (cp >= 0x1F000 && cp <= 0x1FAFF) ||
        (cp >= 0x2600 && cp <= 0x27BF) ||
        (cp >= 0x2300 && cp <= 0x23FF) ||
        (cp >= 0x2B00 && cp <= 0x2BFF) ||
        cp == 0x20E3;

    private static bool IsStandardDevToolPackage(string ecosystem, string pkg) =>
        ecosystem.Equals("npm", StringComparison.OrdinalIgnoreCase)
            ? StandardDevToolNpmPackages.Contains(pkg)
            : StandardDevToolPypiPackages.Contains(pkg);

    /// <summary>
    /// Loads gitignore-style path/glob lines from <c>.locktierignore</c> at <paramref name="rootPath"/>.
    /// </summary>
    public static IReadOnlyList<string> LoadLockTierIgnorePatterns(string rootPath)
    {
        if (string.IsNullOrWhiteSpace(rootPath) || !Directory.Exists(rootPath))
        {
            return Array.Empty<string>();
        }

        var ignoreFile = Path.Combine(rootPath, ".locktierignore");
        if (!File.Exists(ignoreFile) || IsReparsePointPath(ignoreFile))
        {
            return Array.Empty<string>();
        }

        return ParseIgnoreFileLines(ignoreFile);
    }

    private static IReadOnlyList<string> ParseIgnoreFileLines(string ignoreFilePath)
    {
        try
        {
            var info = new FileInfo(ignoreFilePath);
            if (!info.Exists || info.Length == 0 || info.Length > MaxFileSizeBytes)
            {
                return Array.Empty<string>();
            }

            var list = new List<string>();
            foreach (var rawLine in File.ReadLines(ignoreFilePath))
            {
                var line = rawLine.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                {
                    continue;
                }

                list.Add(line);
            }

            return list;
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    /// <summary>
    /// Evaluates gitignore-style patterns (including directory suffixes, globs <c>*</c>/<c>**</c>/<c>?</c>,
    /// leading <c>/</c> anchors, and <c>!</c> negations) against <paramref name="fullPath"/> relative to <paramref name="rootPath"/>.
    /// </summary>
    public static bool IsIgnoredByLockTierIgnore(string rootPath, string fullPath, IReadOnlyList<string> patterns)
    {
        if (patterns is null || patterns.Count == 0 || string.IsNullOrWhiteSpace(fullPath))
        {
            return false;
        }

        string rel;
        try
        {
            rel = Path.GetRelativePath(rootPath, fullPath).Replace('\\', '/');
        }
        catch
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(rel) || rel == "." || rel.StartsWith("../", StringComparison.Ordinal))
        {
            return false;
        }

        rel = rel.TrimStart('/');
        var fileName = Path.GetFileName(rel);
        var ignored = false;

        foreach (var raw in patterns)
        {
            var negated = raw.StartsWith('!');
            var pat = (negated ? raw[1..] : raw).Replace('\\', '/').Trim();
            if (pat.Length == 0) continue;

            var dirOnly = pat.EndsWith('/');
            if (dirOnly) pat = pat.TrimEnd('/');

            var anchored = pat.StartsWith('/');
            if (anchored) pat = pat.TrimStart('/');
            if (pat.Length == 0) continue;

            bool matched;
            if (dirOnly)
            {
                // Matches the directory itself or anything inside it
                matched = MatchesGlobSegmentOrPrefix(rel, pat, anchored);
            }
            else if (!anchored && !pat.Contains('/'))
            {
                // Basename or any path segment match
                matched = GlobMatch(fileName, pat) || MatchesGlobSegmentOrPrefix(rel, pat, anchored: false);
            }
            else
            {
                matched = GlobMatch(rel, pat) || (!anchored && GlobMatch(rel, "**/" + pat));
            }

            if (matched)
            {
                ignored = !negated;
            }
        }

        return ignored;
    }

    /// <summary>
    /// Removes lines containing an inline <c>locktier:ignore</c> directive before secret scanning
    /// so synthetic unit-test fixtures can opt out line-by-line.
    /// </summary>
    public static string StripInlineLockTierIgnoreLines(string text)
    {
        if (string.IsNullOrEmpty(text) ||
            !text.Contains("locktier:ignore", StringComparison.OrdinalIgnoreCase))
        {
            return text;
        }

        var lines = text.Split('\n');
        var kept = new List<string>(lines.Length);
        foreach (var line in lines)
        {
            if (line.Contains("locktier:ignore", StringComparison.OrdinalIgnoreCase))
            {
                kept.Add(string.Empty);
                continue;
            }

            kept.Add(line);
        }

        return string.Join('\n', kept);
    }

    private static bool MatchesGlobSegmentOrPrefix(string relPath, string dirPattern, bool anchored)
    {
        if (GlobMatch(relPath, dirPattern) || GlobMatch(relPath, dirPattern + "/**"))
        {
            return true;
        }

        if (!anchored)
        {
            if (GlobMatch(relPath, "**/" + dirPattern) || GlobMatch(relPath, "**/" + dirPattern + "/**"))
            {
                return true;
            }
        }

        return false;
    }

    private static bool GlobMatch(string path, string pattern)
    {
        try
        {
            var regexPattern = "^" + Regex.Escape(pattern)
                .Replace(@"\*\*/", "(?:.+/)?", StringComparison.Ordinal)
                .Replace(@"\*\*", ".*", StringComparison.Ordinal)
                .Replace(@"\*", "[^/]*", StringComparison.Ordinal)
                .Replace(@"\?", "[^/]", StringComparison.Ordinal) + "$";
            return Regex.IsMatch(path, regexPattern, RegexOptions.IgnoreCase, RegexTimeout);
        }
        catch
        {
            return false;
        }
    }

    private static void InspectStreamableHttpMcpConfigForAudit(
        string content,
        string harness,
        string filePath,
        List<AiConfigAuditFinding> results)
    {
        var mcpFindings = new List<McpGuardFinding>();

        // Plaintext remote http:// or ws:// URLs (non-loopback) -> MCP07 / ASI05
        try
        {
            using var doc = JsonDocument.Parse(
                content,
                new JsonDocumentOptions
                {
                    CommentHandling = JsonCommentHandling.Skip,
                    AllowTrailingCommas = true,
                });
            CollectPlaintextRemoteMcpUrls(doc.RootElement, filePath, results, harness);
        }
        catch
        {
            return;
        }

        LocalMcpAgentGuard.InspectStreamableHttpMcpConfig(content, filePath, mcpFindings);
        foreach (var f in mcpFindings)
        {
            results.Add(new AiConfigAuditFinding(
                "LT-AI-012",
                f.Severity,
                harness,
                filePath,
                f.Summary,
                f.OwaspAgenticId,
                f.OwaspMcpId));
        }
    }

    private static void CollectPlaintextRemoteMcpUrls(
        JsonElement el,
        string filePath,
        List<AiConfigAuditFinding> results,
        string harness)
    {
        if (el.ValueKind == JsonValueKind.Object)
        {
            foreach (var propName in new[] { "url", "serverUrl", "baseUrl", "endpoint" })
            {
                if (el.TryGetProperty(propName, out var urlEl) && urlEl.ValueKind == JsonValueKind.String)
                {
                    var raw = (urlEl.GetString() ?? string.Empty).Trim();
                    if ((raw.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                         raw.StartsWith("ws://", StringComparison.OrdinalIgnoreCase)) &&
                        Uri.TryCreate(raw, UriKind.Absolute, out var uri) &&
                        !LocalMcpAgentGuard.IsLoopbackMcpUri(uri))
                    {
                        results.Add(new AiConfigAuditFinding(
                            "LT-AI-012",
                            "high",
                            harness,
                            filePath,
                            $"Plaintext remote MCP server URL '{raw}' in {Path.GetFileName(filePath)} — use HTTPS/WSS for non-loopback MCP Streamable HTTP endpoints.",
                            OwaspAgenticId: "ASI05",
                            OwaspMcpId: "MCP07"));
                    }
                }
            }

            foreach (var prop in el.EnumerateObject())
            {
                CollectPlaintextRemoteMcpUrls(prop.Value, filePath, results, harness);
            }
        }
        else if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
            {
                CollectPlaintextRemoteMcpUrls(item, filePath, results, harness);
            }
        }
    }

    public static (string OwaspAgenticId, string OwaspMcpId) ResolveOwaspTags(string ruleId, string summary)
    {
        var rule = (ruleId ?? string.Empty).Trim().ToUpperInvariant();
        var sum = (summary ?? string.Empty).ToLowerInvariant();

        return rule switch
        {
            "LT-AI-001" when sum.Contains("inline secret", StringComparison.Ordinal) ||
                             sum.Contains("secret", StringComparison.Ordinal) => ("ASI03", "MCP01"),
            "LT-AI-001" => ("ASI05", "MCP05"),
            "LT-AI-002" when sum.Contains("memory", StringComparison.Ordinal) => ("ASI06", "MCP06"),
            "LT-AI-002" => ("ASI01", "MCP06"),
            "LT-AI-003" => ("ASI04", "MCP04"),
            "LT-AI-004" when sum.Contains("cdp", StringComparison.Ordinal) ||
                             sum.Contains("credential", StringComparison.Ordinal) => ("ASI03", "MCP02"),
            "LT-AI-004" => ("ASI07", "MCP07"),
            "LT-AI-005" => ("ASI05", "MCP05"),
            "LT-AI-006" => ("ASI05", "MCP02"),
            "LT-AI-007" => ("ASI04", "MCP04"),
            "LT-AI-008" => ("ASI04", "MCP04"),
            "LT-AI-009" => ("ASI05", "MCP05"),
            "LT-AI-010" => ("ASI04", "MCP04"),
            "LT-AI-011" => ("ASI01", "MCP06"),
            "LT-AI-012" when sum.Contains("plaintext", StringComparison.Ordinal) ||
                             sum.Contains("unencrypted", StringComparison.Ordinal) => ("ASI05", "MCP07"),
            "LT-AI-012" when sum.Contains("bearer token", StringComparison.Ordinal) ||
                             sum.Contains("api key", StringComparison.Ordinal) => ("ASI03", "MCP01"),
            "LT-AI-012" => ("ASI04", "MCP03"),
            _ => ("ASI02", "MCP03"),
        };
    }

    public static IReadOnlyList<AiConfigAuditFinding> EnrichFindingsWithOwaspTags(IEnumerable<AiConfigAuditFinding> findings)
    {
        var enriched = new List<AiConfigAuditFinding>();
        foreach (var f in findings)
        {
            if (!string.IsNullOrWhiteSpace(f.OwaspAgenticId) && !string.IsNullOrWhiteSpace(f.OwaspMcpId))
            {
                enriched.Add(f);
                continue;
            }

            var (asi, mcp) = ResolveOwaspTags(f.RuleId, f.Summary);
            enriched.Add(f with
            {
                OwaspAgenticId = string.IsNullOrWhiteSpace(f.OwaspAgenticId) ? asi : f.OwaspAgenticId,
                OwaspMcpId = string.IsNullOrWhiteSpace(f.OwaspMcpId) ? mcp : f.OwaspMcpId,
            });
        }

        return enriched;
    }

    private static readonly JsonSerializerOptions ReportJsonOptions = new() { WriteIndented = true };

    public static string FormatFindingsJson(
        IReadOnlyList<AiConfigAuditFinding> agentFindings,
        IReadOnlyList<McpGuardFinding>? mcpFindings = null)
    {
        var enrichedAgent = EnrichFindingsWithOwaspTags(agentFindings);
        var enrichedMcp = mcpFindings is not null
            ? LocalMcpAgentGuard.EnrichFindingsWithOwaspTags(mcpFindings)
            : Array.Empty<McpGuardFinding>();

        return JsonSerializer.Serialize(new
        {
            scanner = "locktier-scan-org",
            agentConfigFindingCount = enrichedAgent.Count,
            agentConfigFindings = enrichedAgent,
            mcpFindingCount = enrichedMcp.Count,
            mcpFindings = enrichedMcp,
        }, ReportJsonOptions);
    }

    public static string FormatFindingsMarkdown(
        IReadOnlyList<AiConfigAuditFinding> agentFindings,
        IReadOnlyList<McpGuardFinding>? mcpFindings = null)
    {
        var enrichedAgent = EnrichFindingsWithOwaspTags(agentFindings);
        var enrichedMcp = mcpFindings is not null
            ? LocalMcpAgentGuard.EnrichFindingsWithOwaspTags(mcpFindings)
            : Array.Empty<McpGuardFinding>();

        var sb = new StringBuilder();
        sb.AppendLine("# LockTier AI & MCP Risk Check Report");
        sb.AppendLine();
        sb.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"- **Total issues:** **{enrichedAgent.Count + enrichedMcp.Count}** ({enrichedAgent.Count} AI config/agentic, {enrichedMcp.Count} MCP)");
        sb.AppendLine();
        if (enrichedAgent.Count + enrichedMcp.Count > 0)
        {
            sb.AppendLine("| Rule | Severity | OWASP Agentic | OWASP MCP | Target | Summary |");
            sb.AppendLine("|---|---|---|---|---|---|");
            foreach (var f in enrichedAgent)
            {
                sb.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"| `{EscapeMarkdownTableCell(f.RuleId, insideCodeSpan: true)}` | **{EscapeMarkdownTableCell(f.Severity.ToUpperInvariant())}** | `{EscapeMarkdownTableCell(f.OwaspAgenticId, insideCodeSpan: true)}` | `{EscapeMarkdownTableCell(f.OwaspMcpId, insideCodeSpan: true)}` | `{EscapeMarkdownTableCell(f.FilePath, insideCodeSpan: true)}` | ({EscapeMarkdownTableCell(f.Harness)}) {EscapeMarkdownTableCell(f.Summary)} |");
            }

            foreach (var f in enrichedMcp)
            {
                sb.AppendLine(System.Globalization.CultureInfo.InvariantCulture, $"| `MCP` | **{EscapeMarkdownTableCell(f.Severity.ToUpperInvariant())}** | `{EscapeMarkdownTableCell(f.OwaspAgenticId, insideCodeSpan: true)}` | `{EscapeMarkdownTableCell(f.OwaspMcpId, insideCodeSpan: true)}` | `{EscapeMarkdownTableCell(f.ConfigPath, insideCodeSpan: true)}` | {EscapeMarkdownTableCell(f.Indicator)} — {EscapeMarkdownTableCell(f.Summary)} |");
            }
        }

        return sb.ToString();
    }

    internal static string EscapeMarkdownTableCell(string? value, bool insideCodeSpan = false)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var normalized = value
            .Replace("\r\n", " ", StringComparison.Ordinal)
            .Replace("\r", " ", StringComparison.Ordinal)
            .Replace("\n", " ", StringComparison.Ordinal)
            .Replace("|", "\\|", StringComparison.Ordinal);

        return insideCodeSpan
            ? normalized.Replace('`', '\'')
            : normalized.Replace("`", "\\`", StringComparison.Ordinal);
    }
}
