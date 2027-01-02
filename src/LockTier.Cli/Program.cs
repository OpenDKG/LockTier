// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using LockTier.Contracts.Neural;
using LockTier.Contracts.Threat;
using LockTier.Core;
using LockTier.Presentation;
using LockTier.Presentation.Sandbox;
using LockTier.Presentation.Verification;

namespace LockTier.Cli;

internal static class Program
{
    private static readonly JsonSerializerOptions PrettyJson = new() { WriteIndented = true };

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 ||
            args[0] is "-h" or "--help" or "help")
        {
            PrintUsage();
            return 0;
        }

        var cmd = args[0].Trim().ToLowerInvariant();
        var rest = args.Skip(1).ToArray();

        return cmd switch
        {
            "version" or "--version" or "-v" => PrintVersion(),
            "scan-secrets" => RunScanSecrets(rest),
            "breach-check" => await RunBreachCheckAsync(rest),
            "check" => await RunCheckIndicatorAsync(rest),
            "scan-mcp" => await RunScanMcpAsync(rest),
            "scan-org" => RunScanOrg(rest),
            "scan-extensions" => await RunScanExtensionsAsync(rest),
            "scan-file" => await RunScanFileAsync(rest),
            "scan-deps" => await RunScanDepsAsync(rest),
            "policy-check" => RunPolicyCheck(rest),
            "clipboard-check" => RunClipboardCheck(rest),
            "vault" => RunVaultCommand(rest),
            "harden" => RunHardenAudit(rest),
            "neural" => await RunNeuralCommandAsync(rest),
            "total-scan" => RunTotalScanCommand(rest),
            "inspect" => await RunInspectCommandAsync(rest),
            "gateway" => await RunGatewayAsync(rest),
            "mcp-wrap" => await RunMcpWrapAsync(rest),
            "run" => await RunSandboxCommandAsync(rest),
            "verify" => await RunVerifyCommandAsync(rest),
            "attest" => RunAttestCommand(rest),
            "license-info" => RunLicenseInfo(rest),
            "diagnostics" => RunDiagnosticsCommand(rest),
            "remove-hooks" => RunRemoveHooks(rest),
            _ => UnknownCommand(args[0]),
        };
    }

    private static string ResolveVersion() =>
        typeof(Program).Assembly.GetName().Version?.ToString(3) ?? "1.5.0";

    private static int PrintVersion()
    {
        var ver = ResolveVersion();
        Console.WriteLine($"locktier {ver} (cross-platform CLI & AI Security Gateway)");
        return 0;
    }

    internal static readonly JsonSerializerOptions DeepScanJsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    internal static bool TryParseScanTargetArgs(
        string[] args,
        bool targetRequired,
        out string? target,
        out bool jsonMode,
        out string? error)
    {
        target = null;
        jsonMode = false;
        error = null;
        var afterDoubleDash = false;

        foreach (var raw in args)
        {
            if (!afterDoubleDash)
            {
                if (raw == "--")
                {
                    afterDoubleDash = true;
                    continue;
                }

                if (raw is "--json" or "-j")
                {
                    jsonMode = true;
                    continue;
                }

                if (raw.StartsWith('-'))
                {
                    error = $"Unknown option '{raw}'.";
                    return false;
                }
            }

            if (target is null)
            {
                target = raw;
            }
            else
            {
                error = $"Unexpected extra argument '{raw}'.";
                return false;
            }
        }

        if (targetRequired && string.IsNullOrWhiteSpace(target))
        {
            error = "Missing target path.";
            return false;
        }

        return true;
    }

    internal static async Task<int> RunScanFileAsync(string[] args)
    {
        if (!TryParseScanTargetArgs(args, targetRequired: true, out var target, out var jsonMode, out var parseError))
        {
            Console.Error.WriteLine($"[ERROR] {parseError} Usage: locktier scan-file [--json] [--] <path>");
            return 64;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(target!);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            Console.Error.WriteLine($"[ERROR] Invalid path '{target}': {ex.Message}");
            return 64;
        }

        using var neuralClient = new NeuralGuardClient();
        using var engine = new LockTier.Presentation.Scanning.DeepFileScannerEngine(
            neuralScanOverride: async (path, entityId, ct) =>
            {
                var warm = await NeuralGuardClient
                    .TryScanFileViaRunningSidecarAsync(path, entityId, ct: ct)
                    .ConfigureAwait(false);
                if (warm is not null)
                {
                    return warm;
                }

                if (!neuralClient.IsRunning)
                {
                    var (started, _) = await neuralClient.StartAsync(ct).ConfigureAwait(false);
                    if (!started)
                    {
                        return null;
                    }
                }

                return await neuralClient.ScanFileAsync(path, entityId, ct).ConfigureAwait(false);
            });
        var result = await engine.ScanFileAsync(fullPath).ConfigureAwait(false);
        if (jsonMode)
        {
            Console.WriteLine(JsonSerializer.Serialize(result, DeepScanJsonOptions));
        }
        else
        {
            Console.WriteLine($"Verdict:     {result.Verdict}");
            Console.WriteLine($"File:        {result.TargetPath}");
            if (!string.IsNullOrWhiteSpace(result.Sha256))
            {
                Console.WriteLine($"SHA-256:     {result.Sha256}");
            }
            Console.WriteLine($"Signature:   {result.SignatureSummary}");
            Console.WriteLine($"Engines:     {result.EngineChipsSummary}");
            Console.WriteLine($"Explanation: {result.Explanation}");
        }

        return result.Verdict switch
        {
            LockTier.Presentation.Scanning.DeepScanVerdict.Malicious => 2,
            LockTier.Presentation.Scanning.DeepScanVerdict.Suspicious => 1,
            LockTier.Presentation.Scanning.DeepScanVerdict.Error => 3,
            _ => 0,
        };
    }

    internal static async Task<int> RunScanDepsAsync(string[] args)
    {
        if (!TryParseScanTargetArgs(args, targetRequired: false, out var target, out var jsonMode, out var parseError))
        {
            Console.Error.WriteLine($"[ERROR] {parseError} Usage: locktier scan-deps [--json] [--] [<path>]");
            return 64;
        }

        target ??= Directory.GetCurrentDirectory();
        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(target);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            Console.Error.WriteLine($"[ERROR] Invalid path '{target}': {ex.Message}");
            return 64;
        }

        using var engine = new LockTier.Presentation.Scanning.DeepFileScannerEngine();
        var results = await engine.ScanDependenciesAsync(fullPath).ConfigureAwait(false);
        var vulnCount = results.Count(r => r.Verdict == LockTier.Presentation.Scanning.DeepScanVerdict.Vulnerable);
        var hasError = results.Any(r => r.Verdict == LockTier.Presentation.Scanning.DeepScanVerdict.Error);

        if (jsonMode)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { target = fullPath, vulnerabilities = vulnCount, results }, DeepScanJsonOptions));
        }
        else
        {
            Console.WriteLine($"Dependency scan: {fullPath} ({vulnCount} vulnerability match(es))");
            foreach (var r in results)
            {
                Console.WriteLine($"  [{r.Verdict}] {r.DisplayName} — {r.Explanation}");
            }
        }

        if (vulnCount > 0)
        {
            return 2;
        }

        return hasError ? 3 : 0;
    }

    private static int RunRemoveHooks(string[] args)
    {
        var license = LockTierLicenseVerifier.LoadFromMachineOrEnvironment();
        var managedPolicy = EnterpriseManagedPolicy.Load(license);
        if (managedPolicy.IsEnforced && managedPolicy.LockProtectionOn)
        {
            Console.Error.WriteLine("[ERROR] Refusing to remove LockTier AI agent hooks while Enterprise Managed Policy (lockProtectionOn) is active.");
            return 2;
        }

        var tamperLock = new LockTier.Core.HumanTamperLockStore();
        if (tamperLock.IsEnabled())
        {
            string? humanCode = null;
            for (var i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], "--human-code", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    humanCode = args[i + 1];
                    break;
                }
            }

            if (!tamperLock.AuthorizeSensitiveAction(humanCode))
            {
                Console.Error.WriteLine("[LOCKED] Cannot remove LockTier AI agent hooks: Human Tamper Lock is enabled. Issue a 60s override code in the LockTier GUI and pass --human-code <code>.");
                return 2;
            }
        }

        try
        {
            new CodexProtection().Remove();
            new ClaudeProtection().Remove();
            new AntigravityProtection().Remove();
            new CursorProtection().Remove();
            new CopilotProtection().Remove();
            new GeminiProtection().Remove();
            new WindsurfProtection().Remove();
            new ClineProtection().Remove();
            new ZCodeProtection().Remove();
            new DeepSeekProtection().Remove();
            new T3CodeProtection().Remove();
            _ = new OptionalModuleUninstaller().RemoveManagedOpenCodePlugin();
            AgentHookMaintenance.SetHooksOptOut(true);
            Console.WriteLine("Removed LockTier-managed AI agent guard hooks (existing user hooks preserved).");
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Could not remove some LockTier agent hooks: {ex.Message}");
            return 1;
        }
    }

    private static void PrintUsage()
    {
        var ver = ResolveVersion();
        Console.WriteLine($$"""
            LockTier CLI v{{ver}} — Cross-Platform Security CLI, Local DLP & AI Security Gateway
            https://opendkg.org/locktier/ | https://github.com/OpenDKG/LockTier

            Usage:
              locktier <command> [options]

            Commands:
              scan-secrets <dir> [--json]       Audit a local repo/folder for exposed API keys, private keys, and tokens
              breach-check [--secret <val>]     Anonymous HIBP k-anonymity check (sends ONLY 5-char SHA-1 prefix; reads stdin if omitted)
              check <indicator> [--relay <url>] Check a domain, IP, SHA-256 hash, or package against LockTierGuard + heuristics
              scan-mcp [<dir|file>] [--json]    Audit local AI/MCP configs or a specific workspace folder/file (Claude, Cursor, Windsurf, VS Code)
              scan-org <dir> [--json|--format md] Shadow AI, MCP, Git/DevContainer/Workflow & Workstation Scanner (LT-AI-001..011; --local-audit, --verify-registries)
              scan-extensions [--json]          Audit installed browser (12 browsers) & IDE (VS Code, VS Code Insiders, Cursor, Windsurf) extensions
              scan-file <path> [--json]         Deep zero-key file scan (SHA-256, signature, CIRCL NSRL, YARA-X, EMBER2024 & OS AV)
              scan-deps <path> [--json]         Scan project lockfiles (npm, Cargo, NuGet, PyPI, Go) against OSV.dev for known CVEs
              policy-check [opts] [--json]      Evaluate an AI agent tool call (--tool, --cmd, --path, --content) via native Policy Engine
              clipboard-check [--text <v>]      Layer 10: Inspect clipboard (or --text) for ClickFix lures, crypto-clippers & exposed secrets
              vault <set|list|delete> [opts]    Layer 11: Manage encrypted Agent Secret Vault placeholders (lt_vault_<alias>) for Zero-Knowledge Gateway
              harden [--apply <id>] [--json]    Layer 12: Cross-platform OS security posture score & safe 1-click hardening with rollback
              neural <status|verify|sync|enable|disable> [--json]
                                                Layer 13: Manage local CPU ONNX LockTier Neural AI, verify ECDSA P-256 bundle & sync models
              total-scan [--json]               Unified local audit: OS hardening, browser/IDE extensions, MCP configs, Neural AI & profile
              inspect <harness> [opts]          Layers 04/09: Passive canary & telemetry audit (claude|opencode|codex|gemini|cursor|custom; exit 2 on leak)
              gateway --upstream <url> [opts]   Run LockTier AI Security Gateway (HTTP reverse proxy for Azure AI / OpenAI / Anthropic)
              mcp-wrap --server <id> -- <cmd>   Fail-closed stdio MCP wrapper with SHA-256 schema pinning, PreToolUse guard & signed action receipts
              run [opts] -- <cmd> [args...]     Tier 1 OS-native fail-closed sandbox (Linux bwrap, macOS sandbox-exec, Windows AppContainer + Job Object)
              run --check [--json]              Report available OS-native sandbox primitives & isolation capabilities on this host
              verify --local [--sign] [opts]    100% local, zero-harm purple-team self-verification suite (--out <report.json>, --json|--format md)
              attest <--import-sarif|--import-garak|--verify> <file> [opts]
                                                Sign & offline-verify external SARIF v2.1.0 / NVIDIA garak red-team reports (ECDSA P-256, zero-secret default)
              license-info [--license <key>]    Verify an offline ECDSA-signed LockTier Enterprise license key (or LOCKTIER_LICENSE_KEY env)
              diagnostics [--redact] [--last N] Print a paste-ready, strictly redacted JSON diagnostics report (default: --last 20)
              version                           Print CLI version

            Gateway options:
              --upstream <url>                  Upstream AI API base URL (e.g. https://<resource>.openai.azure.com)
              --mcp-http                        Enable MCP Streamable HTTP guard (Origin/session/version/tools-list pin/OAuth SSRF)
              --trusted-origin <url>            Repeatable: allowlisted Origin URL for --mcp-http mode
              --mcp-pin-store <path>            Path to SHA-256 MCP tool schema pin store JSON for --mcp-http mode
              --approve-mcp-schema              Approve & re-pin intentional MCP tool schema changes (alias: --approve-schema-change)
              --listen <url>                    Local listen prefix (default: http://127.0.0.1:8787/)
              --allow-remote                    Explicitly allow binding --listen to a non-loopback interface (requires --auth-token)
              --allow-upstream-auth             Allow forwarding Authorization/X-Api-Key/api-key headers to a custom --upstream proxy (e.g. LiteLLM)
              --auth-token <token>              Bearer/header token required on gateway requests (or set LOCKTIER_GATEWAY_TOKEN env var)
              --mode <block|audit>              Enforcement mode (default: block)
              --redact                          Automatically mask/redact leaked secrets in outbound prompts instead of blocking
              --max-requests-min <N>            Opt-in sliding 60s request velocity cap (0 = unlimited; HTTP 429 when exceeded)
              --max-tokens-hour <N>             Opt-in sliding 1h token budget cap (0 = unlimited; HTTP 429 when exceeded)
              --no-telemetry-sinkhole           Disable local HTTP 204 sinkhole for same-origin AI telemetry paths
              --no-device-check-block           Disable HTTP 403 blocking of remote device-check/debug-upload paths
              --pseudonymize-ids                Opt-in: pseudonymize non-auth telemetry client/device/session ID headers
              --relay <url>                     LockTierGuard relay URL (default: https://guard.opendkg.org)
              --license <key>                   Enterprise offline ECDSA license key (or set LOCKTIER_LICENSE_KEY env var)
              --pii-dlp                         [Enterprise] Enable PII/GDPR/HIPAA DLP (Luhn payment cards, IBAN, SSN, emails)
              --dlp-rules <path.json>           [Enterprise] Load custom organization DLP regex rules from JSON policy file
              --siem-webhook <url>              [Enterprise] Stream secret-free JSON security events to Microsoft Sentinel / Splunk / Datadog

            Sandbox (locktier run) options:
              --check                           Probe & report OS sandbox primitives on this host without executing a command
              --workspace <dir>                 Workspace directory to bind read/write (default: current directory; roots/HOME/symlinks rejected)
              --net <none|gateway>              Network isolation mode (default: none)
              --gateway-url <url>               Loopback LockTier gateway URL required for --net gateway (e.g. http://127.0.0.1:8787)
              --allow-env <NAME>                Repeatable: whitelist a sensitive env var to pass into the sandbox
              --timeout <sec>                   Maximum execution time in seconds before terminating the process tree
              --allow-job-only                  Windows only: explicitly opt into degraded JobObjectOnly mode if AppContainer isolation fails
              --json                            Emit structured JSON output

            Exit codes:
              0 = Clean / OK
              1 = Usage or runtime error
              2 = Security finding / threat detected / sandbox fail-closed (CI/CD gate)
              64 = CLI argument / usage error
            """);
    }

    private static int UnknownCommand(string raw)
    {
        Console.Error.WriteLine($"Unknown command: '{raw}'. Run 'locktier --help' for usage.");
        return 1;
    }

    internal sealed record RunCommandOptions(
        bool CheckOnly,
        bool ShowHelp,
        bool JsonOutput,
        string? Workspace,
        SandboxNetworkMode NetworkMode,
        string? GatewayUrl,
        IReadOnlyList<string> AllowEnv,
        int? TimeoutSeconds,
        bool AllowJobOnly,
        string? Command,
        IReadOnlyList<string> CommandArgs);

    internal static bool TryParseRunArgs(
        string[] args,
        out RunCommandOptions options,
        out string? error)
    {
        var checkOnly = false;
        var showHelp = false;
        var jsonOut = false;
        string? workspace = null;
        var netMode = SandboxNetworkMode.None;
        string? gatewayUrl = null;
        var allowEnv = new List<string>();
        int? timeoutSeconds = null;
        var allowJobOnly = false;
        string? command = null;
        var commandArgs = new List<string>();
        error = null;

        var idx = 0;
        var sawDoubleDash = false;
        while (idx < args.Length)
        {
            var token = args[idx];
            if (token == "--")
            {
                sawDoubleDash = true;
                idx++;
                break;
            }

            if (token is "-h" or "--help")
            {
                showHelp = true;
                idx++;
                continue;
            }

            if (token == "--check")
            {
                checkOnly = true;
                idx++;
                continue;
            }

            if (token is "--json" or "-j")
            {
                jsonOut = true;
                idx++;
                continue;
            }

            if (token == "--allow-job-only")
            {
                allowJobOnly = true;
                idx++;
                continue;
            }

            if (token == "--workspace")
            {
                if (idx + 1 >= args.Length)
                {
                    error = "Missing value for --workspace.";
                    options = default!;
                    return false;
                }

                workspace = args[++idx];
                idx++;
                continue;
            }

            if (token == "--net")
            {
                if (idx + 1 >= args.Length)
                {
                    error = "Missing value for --net (expected 'none' or 'gateway').";
                    options = default!;
                    return false;
                }

                var rawNet = args[++idx].Trim().ToLowerInvariant();
                if (rawNet == "none")
                {
                    netMode = SandboxNetworkMode.None;
                }
                else if (rawNet == "gateway")
                {
                    netMode = SandboxNetworkMode.Gateway;
                }
                else
                {
                    error = $"Invalid --net value '{rawNet}'. Expected 'none' or 'gateway'.";
                    options = default!;
                    return false;
                }

                idx++;
                continue;
            }

            if (token == "--gateway-url")
            {
                if (idx + 1 >= args.Length)
                {
                    error = "Missing value for --gateway-url.";
                    options = default!;
                    return false;
                }

                gatewayUrl = args[++idx];
                idx++;
                continue;
            }

            if (token == "--allow-env")
            {
                if (idx + 1 >= args.Length)
                {
                    error = "Missing variable name for --allow-env.";
                    options = default!;
                    return false;
                }

                var envName = args[++idx].Trim();
                if (string.IsNullOrWhiteSpace(envName))
                {
                    error = "Empty variable name for --allow-env.";
                    options = default!;
                    return false;
                }

                allowEnv.Add(envName);
                idx++;
                continue;
            }

            if (token == "--timeout")
            {
                if (idx + 1 >= args.Length ||
                    !int.TryParse(args[++idx], NumberStyles.Integer, CultureInfo.InvariantCulture, out var secs) ||
                    secs < 1 ||
                    secs > 86400)
                {
                    error = "Invalid --timeout value. Expected an integer between 1 and 86400 seconds.";
                    options = default!;
                    return false;
                }

                timeoutSeconds = secs;
                idx++;
                continue;
            }

            error = $"Unknown option or unexpected argument before '--': '{token}'.";
            options = default!;
            return false;
        }

        if (sawDoubleDash && idx < args.Length)
        {
            command = args[idx++];
            while (idx < args.Length)
            {
                commandArgs.Add(args[idx++]);
            }
        }

        if (!showHelp && !checkOnly)
        {
            if (string.IsNullOrWhiteSpace(command))
            {
                error = "Missing command. Pass '-- <command> [args...]' or '--check'.";
                options = default!;
                return false;
            }

            if (netMode == SandboxNetworkMode.Gateway && string.IsNullOrWhiteSpace(gatewayUrl))
            {
                error = "--gateway-url <url> is required when --net gateway is active.";
                options = default!;
                return false;
            }
        }

        options = new RunCommandOptions(
            CheckOnly: checkOnly,
            ShowHelp: showHelp,
            JsonOutput: jsonOut,
            Workspace: workspace,
            NetworkMode: netMode,
            GatewayUrl: gatewayUrl,
            AllowEnv: allowEnv,
            TimeoutSeconds: timeoutSeconds,
            AllowJobOnly: allowJobOnly,
            Command: command,
            CommandArgs: commandArgs);
        return true;
    }

    internal static async Task<int> RunSandboxCommandAsync(
        string[] args,
        OsNativeSandboxRunner? runnerOverride = null)
    {
        if (!TryParseRunArgs(args, out var opts, out var parseError))
        {
            Console.Error.WriteLine($"[ERROR] {parseError}");
            Console.Error.WriteLine("Usage: locktier run [--workspace <dir>] [--net none|gateway] [--gateway-url <url>] [--allow-env <NAME>] [--timeout <sec>] [--allow-job-only] [--json] -- <command> [args...]");
            Console.Error.WriteLine("       locktier run --check [--json]");
            return SandboxPolicyValidator.UsageErrorExitCode;
        }

        if (opts.ShowHelp)
        {
            Console.WriteLine("""
                Usage:
                  locktier run [--workspace <dir>] [--net none|gateway] [--gateway-url <url>] [--allow-env <NAME>] [--timeout <sec>] [--allow-job-only] [--json] -- <command> [args...]
                  locktier run --check [--json]

                Fail-closed OS-native sandbox for AI coding agents & untrusted tool invocations:
                  - Linux:   bubblewrap (bwrap) with PID/IPC/UTS/NET namespaces, tmpfs $HOME, workspace-only bind
                  - macOS:   sandbox-exec (SBPL) with (deny default), credential store denies, network pinning
                  - Windows: Win32 AppContainer + Job Object (KILL_ON_JOB_CLOSE, process & memory cap)

                Exit codes:
                  0   = Child exited 0 (or --check reports sandbox available)
                  2   = Fail-closed: OS sandbox unavailable or policy violation (NEVER runs unsandboxed)
                  64  = Usage / argument error
                  124 = Child exceeded --timeout
                """);
            return 0;
        }

        var runner = runnerOverride ?? new OsNativeSandboxRunner();

        if (opts.CheckOnly)
        {
            var report = runner.ProbeCapabilities();
            if (opts.JsonOutput)
            {
                Console.WriteLine(JsonSerializer.Serialize(report, DeepScanJsonOptions));
            }
            else
            {
                Console.WriteLine($"LockTier OS-Native Sandbox Capability Check ({report.Platform}):");
                Console.WriteLine($"  Available:       {(report.SandboxAvailable ? "YES" : "NO (fail-closed)")}");
                Console.WriteLine($"  Primitive:       {report.PrimaryPrimitive}");
                Console.WriteLine($"  Isolation Tier:  {report.IsolationTier}");
                Console.WriteLine($"  Net None:        {(report.SupportsNetworkNone ? "supported" : "unsupported")}");
                Console.WriteLine($"  Net Gateway:     {(report.SupportsNetworkGateway ? "supported" : "unsupported")}");
                foreach (var detail in report.Details)
                {
                    Console.WriteLine($"  - {detail}");
                }

                if (!string.IsNullOrWhiteSpace(report.Remediation))
                {
                    Console.WriteLine($"  Remediation:     {report.Remediation}");
                }
            }

            return report.SandboxAvailable ? 0 : SandboxPolicyValidator.FailClosedExitCode;
        }

        var workspace = opts.Workspace ?? Directory.GetCurrentDirectory();
        Uri? gatewayUri = null;
        if (opts.NetworkMode == SandboxNetworkMode.Gateway)
        {
            if (!SandboxPolicyValidator.TryValidateGatewayUrl(opts.GatewayUrl, out gatewayUri, out var gwError))
            {
                var failed = new SandboxExecutionResult(
                    ExitCode: SandboxPolicyValidator.FailClosedExitCode,
                    Sandboxed: false,
                    FailedClosed: true,
                    TimedOut: false,
                    Platform: OsNativeSandboxRunner.CurrentPlatformId(),
                    IsolationTier: "Unavailable",
                    WorkspaceDirectory: workspace,
                    NetworkMode: "gateway",
                    ErrorMessage: gwError,
                    Remediation: "Provide a loopback --gateway-url such as http://127.0.0.1:8787.",
                    ChildProcessId: null,
                    DurationMs: 0);

                if (opts.JsonOutput)
                {
                    Console.WriteLine(JsonSerializer.Serialize(failed, DeepScanJsonOptions));
                }
                else
                {
                    Console.Error.WriteLine($"[SANDBOX BLOCKED] {gwError}");
                }

                return SandboxPolicyValidator.FailClosedExitCode;
            }
        }

        var policy = new SandboxPolicy(
            WorkspaceDirectory: workspace,
            Command: opts.Command!,
            Arguments: opts.CommandArgs,
            NetworkMode: opts.NetworkMode,
            GatewayUri: gatewayUri,
            AllowedEnvironmentVariables: opts.AllowEnv,
            Timeout: opts.TimeoutSeconds.HasValue ? TimeSpan.FromSeconds(opts.TimeoutSeconds.Value) : null,
            AllowWindowsJobOnly: opts.AllowJobOnly,
            CaptureOutput: opts.JsonOutput);

        var result = await runner.RunAsync(policy).ConfigureAwait(false);

        if (opts.JsonOutput)
        {
            Console.WriteLine(JsonSerializer.Serialize(result, DeepScanJsonOptions));
        }
        else if (result.FailedClosed)
        {
            Console.Error.WriteLine($"[SANDBOX BLOCKED] {result.ErrorMessage}");
            if (!string.IsNullOrWhiteSpace(result.Remediation))
            {
                Console.Error.WriteLine($"  Remediation: {result.Remediation}");
            }
        }
        else if (string.Equals(result.IsolationTier, WindowsJobSandboxBackend.TierJobObjectOnly, StringComparison.Ordinal))
        {
            Console.Error.WriteLine("[SANDBOX WARN] Executed in degraded Windows JobObjectOnly mode (--allow-job-only).");
        }

        return result.ExitCode;
    }

    private static int RunPolicyCheck(string[] args)
    {
        var jsonOut = args.Any(a => a is "--json" or "-j");
        string tool = "shell";
        string? cmdLine = null;
        string? targetPath = null;
        string? content = null;

        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--tool" && i + 1 < args.Length) tool = args[++i];
            else if (args[i] == "--cmd" && i + 1 < args.Length) cmdLine = args[++i];
            else if (args[i] == "--path" && i + 1 < args.Length) targetPath = args[++i];
            else if (args[i] == "--content" && i + 1 < args.Length) content = args[++i];
        }

        if (string.IsNullOrWhiteSpace(cmdLine) &&
            string.IsNullOrWhiteSpace(targetPath) &&
            string.IsNullOrWhiteSpace(content))
        {
            Console.Error.WriteLine("Usage: locktier policy-check --tool <shell|read|write> [--cmd <cmd>] [--path <path>] [--content <text>] [--json]");
            return 1;
        }

        var result = AgentPolicyEngine.Evaluate(new AgentToolCallRequest(
            ToolName: tool,
            CommandLine: cmdLine,
            TargetPath: targetPath,
            Content: content));

        if (jsonOut)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                decision = result.Decision.ToString().ToLowerInvariant(),
                ruleId = result.RuleId,
                reason = result.Reason,
            }, PrettyJson));
        }
        else
        {
            Console.WriteLine($"[{result.Decision.ToString().ToUpperInvariant()}] {result.RuleId} — {result.Reason}");
        }

        return result.Decision == AgentPolicyDecision.Block ? 2 : 0;
    }

    private static int RunClipboardCheck(string[] args)
    {
        var jsonOut = args.Any(a => a is "--json" or "-j");
        var clearOnBlock = args.Any(a => string.Equals(a, "--clear", StringComparison.OrdinalIgnoreCase));
        string? text = null;
        string? prevText = null;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--text" && i + 1 < args.Length) text = args[++i];
            else if (args[i] == "--prev" && i + 1 < args.Length) prevText = args[++i];
        }

        var fromOsClipboard = text is null;
        if (text is null)
        {
            text = Console.IsInputRedirected
                ? Console.In.ReadToEnd()
                : ClipboardClickFixGuard.TryReadOsClipboardText();
        }

        var result = ClipboardClickFixGuard.Inspect(text, prevText, prevText is not null ? TimeSpan.FromSeconds(1) : null);
        var cleared = false;
        if (clearOnBlock && fromOsClipboard && result.Verdict == ClipboardVerdict.Block)
        {
            cleared = ClipboardClickFixGuard.TryClearOsClipboard();
        }

        if (jsonOut)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                verdict = result.Verdict.ToString().ToLowerInvariant(),
                category = result.Category,
                rule_id = result.RuleId,
                summary = result.Summary,
                should_auto_clear = result.ShouldAutoClear,
                recommended_clear_seconds = result.RecommendedClearSeconds,
                detected_address_type = result.DetectedAddressType,
                cleared,
            }, PrettyJson));
        }
        else
        {
            Console.WriteLine($"[{result.Verdict.ToString().ToUpperInvariant()}] ({result.RuleId}) {result.Summary}");
            if (result.ShouldAutoClear)
            {
                Console.WriteLine(cleared
                    ? "  Action: OS clipboard cleared."
                    : result.RecommendedClearSeconds > 0
                        ? $"  Advice: Auto-clear clipboard within {result.RecommendedClearSeconds}s."
                        : "  Advice: Clear clipboard immediately (or pass --clear).");
            }
        }

        return result.Verdict == ClipboardVerdict.Block ? 2 : 0;
    }

    private static int RunVaultCommand(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.WriteLine("""
                Usage:
                  locktier vault set <alias> [--value <secret>] [--host <allowed-host>] [--allow-body] [--vault-dir <dir>]
                  locktier vault list [--json] [--vault-dir <dir>]
                  locktier vault delete <alias> [--vault-dir <dir>]

                Tip: Omit --value to pipe the secret safely via stdin (keeps secrets out of shell history).
                Use placeholder `lt_vault_<alias>` in your AI agent headers/prompts; `locktier gateway` swaps it at the HTTPS boundary.
                Pass --allow-body to explicitly permit body rehydration for unpinned secrets (headers-only by default when --host is omitted).
                """);
            return 0;
        }

        var sub = args[0].Trim().ToLowerInvariant();
        var rest = args.Skip(1).ToArray();
        var jsonOut = rest.Any(a => a is "--json" or "-j");
        var allowBody = rest.Any(a => string.Equals(a, "--allow-body", StringComparison.OrdinalIgnoreCase));
        string? vaultDir = null;
        string? secretValue = null;
        string? allowedHost = null;
        string? alias = null;

        for (var i = 0; i < rest.Length; i++)
        {
            if (rest[i] == "--vault-dir" && i + 1 < rest.Length) vaultDir = rest[++i];
            else if (rest[i] == "--value" && i + 1 < rest.Length) secretValue = rest[++i];
            else if (rest[i] == "--host" && i + 1 < rest.Length) allowedHost = rest[++i];
            else if (string.Equals(rest[i], "--allow-body", StringComparison.OrdinalIgnoreCase)) continue;
            else if (!rest[i].StartsWith('-') && alias is null) alias = rest[i];
        }

        if (!string.IsNullOrWhiteSpace(vaultDir) && LockTier.Presentation.StorageSafety.IsReparsePointInPath(vaultDir))
        {
            Console.Error.WriteLine("[ERROR] Refusing --vault-dir containing a symlink or junction.");
            return 2;
        }

        var vault = new AgentSecretVault(vaultDir);
        try
        {
            switch (sub)
            {
                case "set":
                    if (string.IsNullOrWhiteSpace(alias))
                    {
                        Console.Error.WriteLine("Usage: locktier vault set <alias> [--value <secret>] [--host <allowed-host>] [--allow-body]");
                        return 1;
                    }
                    if (string.IsNullOrWhiteSpace(secretValue) && Console.IsInputRedirected)
                    {
                        secretValue = Console.In.ReadToEnd().TrimEnd('\r', '\n');
                    }
                    if (string.IsNullOrWhiteSpace(secretValue))
                    {
                        Console.Error.WriteLine("Provide --value <secret> or pipe the secret via stdin.");
                        return 1;
                    }
                    var meta = vault.SetSecret(alias, secretValue, allowedHost, allowBodyRehydration: allowBody);
                    if (jsonOut)
                    {
                        Console.WriteLine(JsonSerializer.Serialize(meta, PrettyJson));
                    }
                    else
                    {
                        var hostNote = string.IsNullOrWhiteSpace(meta.AllowedHost) ? "any upstream host" : $"host={meta.AllowedHost}";
                        Console.WriteLine($"[VAULT SAVED] alias={meta.Alias} placeholder={meta.Placeholder} preview={meta.MaskedPreview} ({hostNote})");
                    }
                    return 0;

                case "list":
                    var items = vault.ListSecrets();
                    if (jsonOut)
                    {
                        Console.WriteLine(JsonSerializer.Serialize(new { count = items.Count, secrets = items }, PrettyJson));
                    }
                    else if (items.Count == 0)
                    {
                        Console.WriteLine("Agent Secret Vault is empty. Add a secret with: locktier vault set <alias>");
                    }
                    else
                    {
                        Console.WriteLine($"Agent Secret Vault ({items.Count} secret(s)):");
                        foreach (var item in items)
                        {
                            var hostNote = string.IsNullOrWhiteSpace(item.AllowedHost) ? "*" : item.AllowedHost;
                            Console.WriteLine($"  - {item.Placeholder,-26} {item.MaskedPreview,-10} host={hostNote}");
                        }
                    }
                    return 0;

                case "delete" or "rm" or "remove":
                    if (string.IsNullOrWhiteSpace(alias))
                    {
                        Console.Error.WriteLine("Usage: locktier vault delete <alias>");
                        return 1;
                    }
                    var deleted = vault.DeleteSecret(alias);
                    if (jsonOut)
                    {
                        Console.WriteLine(JsonSerializer.Serialize(new { alias, deleted }, PrettyJson));
                    }
                    else
                    {
                        Console.WriteLine(deleted ? $"[VAULT DELETED] {alias}" : $"[VAULT NOT FOUND] {alias}");
                    }
                    return deleted ? 0 : 1;

                default:
                    Console.Error.WriteLine($"Unknown vault subcommand: '{sub}'. Use set, list, or delete.");
                    return 1;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[VAULT ERROR] {ex.Message}");
            return 1;
        }
    }

    private static int RunHardenAudit(string[] args)
    {
        var jsonOut = args.Any(a => a is "--json" or "-j");
        string? applyId = null;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--apply" && i + 1 < args.Length)
            {
                applyId = args[++i];
            }
        }

        if (!string.IsNullOrWhiteSpace(applyId))
        {
            var rem = OsHardeningAuditor.ApplySafeRemediation(applyId);
            if (jsonOut)
            {
                Console.WriteLine(JsonSerializer.Serialize(rem, PrettyJson));
            }
            else
            {
                Console.WriteLine($"[{(rem.Applied ? "APPLIED" : "FAILED")}] {rem.CheckId}: {rem.Message}");
                if (!string.IsNullOrWhiteSpace(rem.RollbackCommand))
                {
                    Console.WriteLine($"  Rollback: {rem.RollbackCommand}");
                }
            }
            return rem.Applied ? 0 : 1;
        }

        var summary = OsHardeningAuditor.RunAuditWithScore();
        if (jsonOut)
        {
            Console.WriteLine(JsonSerializer.Serialize(summary, PrettyJson));
        }
        else
        {
            Console.WriteLine($"LockTier OS Security Posture Audit (Score: {summary.ScorePercent}% · {summary.PassedCount}/{summary.TotalCount} passed):");
            foreach (var item in summary.Checks)
            {
                Console.WriteLine($"  [{item.Status,-7}] {item.Title} ({item.Id}): {item.Detail}");
                if (!string.Equals(item.Status, "PASS", StringComparison.OrdinalIgnoreCase))
                {
                    Console.WriteLine($"            Fix: {item.Remediation}");
                }
            }
        }

        return summary.WarningCount > 0 ? 2 : 0;
    }

    private static int RunScanSecrets(string[] args)
    {
        var jsonMode = args.Contains("--json", StringComparer.OrdinalIgnoreCase);
        var folder = args.FirstOrDefault(a => !a.StartsWith('-'));
        if (string.IsNullOrWhiteSpace(folder))
        {
            folder = Directory.GetCurrentDirectory();
        }

        if (!Directory.Exists(folder) && !File.Exists(folder))
        {
            Console.Error.WriteLine($"Path not found: {folder}");
            return 1;
        }

        var findings = LocalDataProtectionGuard.ScanDirectoryForSecrets(folder);
        var skippedLarge = LocalDataProtectionGuard.LastSkippedLargeFiles;
        if (jsonMode)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                folder = Path.GetFullPath(folder),
                findings_count = findings.Count,
                skipped_large_files = skippedLarge,
                findings,
            }, PrettyJson));
            return findings.Count > 0 ? 2 : 0;
        }

        if (findings.Count == 0)
        {
            var skipNote = skippedLarge > 0 ? $" (warning: {skippedLarge} file(s) > 20 MiB skipped)" : string.Empty;
            Console.WriteLine($"[CLEAN] No exposed API keys, private keys, or credential tokens found in '{folder}'{skipNote}.");
            return 0;
        }

        Console.WriteLine($"[FOUND {findings.Count}] Exposed secret(s) detected in '{folder}':");
        if (skippedLarge > 0)
        {
            Console.WriteLine($"  [WARN] {skippedLarge} file(s) > 20 MiB exceeded scan limit and were skipped.");
        }
        foreach (var f in findings)
        {
            Console.WriteLine($"  - [{f.Severity.ToUpperInvariant()}] {f.SecretType} ({f.MaskedPreview}) in {f.Location}");
        }

        return 2;
    }

    private static async Task<int> RunBreachCheckAsync(string[] args)
    {
        var secret = GetOptionValue(args, "--secret");
        if (string.IsNullOrEmpty(secret))
        {
            if (!Console.IsInputRedirected)
            {
                Console.Error.Write("Enter password/token (input will not be saved): ");
            }
            secret = await Console.In.ReadLineAsync() ?? string.Empty;
        }

        using var http = CreateHttpClient();
        var result = await LocalDataProtectionGuard.CheckPasswordExposureAsync(http, secret.Trim());
        var prefix = result.IsExposed ? "[EXPOSED]" : (result.Checked ? "[OK]" : "[ERROR]");
        Console.WriteLine($"{prefix} {result.Message}");
        return result.IsExposed ? 2 : (result.Checked ? 0 : 1);
    }

    private static async Task<int> RunCheckIndicatorAsync(string[] args)
    {
        var relay = GetOptionValue(args, "--relay") ?? LockTierGuardModeStore.DefaultRelayBaseUrl;
        if (!IsAllowedRelayUrl(relay))
        {
            Console.Error.WriteLine($"[ERROR] Invalid --relay URL '{relay}'. Only https:// or loopback http:// endpoints are permitted.");
            return 1;
        }
        var indicator = GetFirstPositionalArg(args, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "--relay" });
        if (string.IsNullOrWhiteSpace(indicator))
        {
            Console.Error.WriteLine("Usage: locktier check <domain|ip|sha256|dep:...>");
            return 1;
        }

        var trimmed = indicator.Trim();
        if (string.IsNullOrWhiteSpace(trimmed) ||
            trimmed.Length > 512 ||
            trimmed.Any(char.IsWhiteSpace) ||
            trimmed == "." ||
            trimmed.Any(c => c is '!' or '?' or '<' or '>' or '"' or '\'' or ';' or '|' or '`'))
        {
            Console.Error.WriteLine($"[ERROR] Invalid indicator format: '{trimmed}'. Expected a domain, IP, 64-char SHA-256, package name, or canonical prefix (ioc:/dep:/skill:/ext:).");
            return 1;
        }

        string canonical;
        if (trimmed.Contains(':', StringComparison.Ordinal))
        {
            canonical = trimmed;
        }
        else if (trimmed.Length == 64 && trimmed.All(Uri.IsHexDigit))
        {
            // Check 64-char hex SHA-256 BEFORE IPAddress.TryParse (so all-zero/hex strings are never misclassified as IP)
            canonical = $"ioc:hash:{trimmed.ToLowerInvariant()}";
        }
        else if (System.Net.IPAddress.TryParse(trimmed, out _))
        {
            canonical = $"ioc:ip:{trimmed}";
        }
        else if (trimmed.Contains('.', StringComparison.Ordinal) && !trimmed.StartsWith('.') && !trimmed.EndsWith('.'))
        {
            canonical = $"ioc:domain:{trimmed.ToLowerInvariant()}";
        }
        else if (System.Text.RegularExpressions.Regex.IsMatch(trimmed, @"^@?[A-Za-z0-9][A-Za-z0-9._/@-]{0,127}$"))
        {
            canonical = $"dep:npm:{trimmed.ToLowerInvariant()}";
        }
        else
        {
            Console.Error.WriteLine($"[ERROR] Invalid indicator format: '{trimmed}'.");
            return 1;
        }

        // Normalize ioc:sha256:<hex> to LockTierGuard canonical ioc:hash:<hex>
        if (canonical.StartsWith("ioc:sha256:", StringComparison.OrdinalIgnoreCase))
        {
            canonical = "ioc:hash:" + canonical["ioc:sha256:".Length..].ToLowerInvariant();
        }

        // Built-in deterministic EICAR starter-feed test signature check (works 100% offline)
        if (canonical.Equals($"ioc:hash:{DownloadsThreatWatcher.EicarTestSha256}", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine($"[BLOCK] {canonical} matched built-in EICAR anti-malware test signature (security:malware, tier=starter-feed)");
            return 2;
        }

        var heuristic = LocalThreatHeuristics.EvaluateIndicator(trimmed);
        if (heuristic is not null)
        {
            Console.WriteLine($"[FLAGGED] Local Heuristic: {heuristic.Reason} ({heuristic.PolicyCategory})");
            return 2;
        }

        if (LockTierGuardModeStore.IsStrictOfflineActive())
        {
            Console.WriteLine($"[OFFLINE] Strict Offline Mode is active — LockTierGuard relay lookup for {canonical} was not sent.");
            return 1;
        }

        using var http = CreateHttpClient();
        try
        {
            var url = $"{relay.TrimEnd('/')}/v1/check?indicator={Uri.EscapeDataString(canonical)}";
            using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead);
            if (!resp.IsSuccessStatusCode)
            {
                Console.Error.WriteLine($"LockTierGuard relay returned HTTP {(int)resp.StatusCode}.");
                return 1;
            }

            var body = await ReadBoundedStringAsync(resp.Content, 2 * 1024 * 1024);
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("verdict", out var v) || v.ValueKind != JsonValueKind.String)
            {
                Console.Error.WriteLine("[ERROR] Invalid LockTierGuard relay response (missing 'verdict' field).");
                return 1;
            }
            var verdict = v.GetString() ?? "unknown";
            if (!string.Equals(verdict, "unknown", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(verdict, "clean", StringComparison.OrdinalIgnoreCase))
            {
                var cat = root.TryGetProperty("policy_category", out var c) ? c.GetString() : "unknown";
                var tier = root.TryGetProperty("tier", out var t) ? t.GetString() : "relay";
                Console.WriteLine($"[{verdict.ToUpperInvariant()}] {canonical} matched LockTierGuard ({cat}, tier={tier})");
                return 2;
            }

            Console.WriteLine($"[CLEAN] {canonical} — no active LockTierGuard or local heuristic match.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"LockTierGuard check failed: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunScanMcpAsync(string[] args)
    {
        var jsonMode = args.Contains("--json", StringComparer.OrdinalIgnoreCase);
        var approvePins = args.Contains("--approve-pins", StringComparer.OrdinalIgnoreCase);
        var relay = GetOptionValue(args, "--relay") ?? LockTierGuardModeStore.DefaultRelayBaseUrl;
        if (!IsAllowedRelayUrl(relay))
        {
            Console.Error.WriteLine($"[ERROR] Invalid --relay URL '{relay}'. Only https:// or loopback http:// endpoints are permitted.");
            return 1;
        }

        // K26: Honor optional positional <dir|file> argument so `locktier scan-mcp <workspace>` actually scans
        // that workspace's .mcp.json / .cursor/mcp.json / .vscode/mcp.json instead of silently returning CLEAN.
        string? targetPath = null;
        for (var i = 0; i < args.Length; i++)
        {
            var a = args[i];
            if (string.Equals(a, "--relay", StringComparison.OrdinalIgnoreCase))
            {
                i++; // skip option value
                continue;
            }

            if (!a.StartsWith('-'))
            {
                targetPath = a;
                break;
            }
        }

        List<string>? explicitPaths = null;
        if (!string.IsNullOrWhiteSpace(targetPath))
        {
            if (File.Exists(targetPath))
            {
                explicitPaths = [Path.GetFullPath(targetPath)];
            }
            else if (Directory.Exists(targetPath))
            {
                var fullDir = Path.GetFullPath(targetPath);
                explicitPaths = new List<string>();
                foreach (var rel in new[]
                {
                    ".mcp.json",
                    "mcp.json",
                    "claude_desktop_config.json",
                    Path.Combine(".cursor", "mcp.json"),
                    Path.Combine(".vscode", "mcp.json"),
                })
                {
                    var candidate = Path.Combine(fullDir, rel);
                    if (File.Exists(candidate))
                    {
                        explicitPaths.Add(candidate);
                    }
                }
            }
            else
            {
                Console.Error.WriteLine($"[ERROR] Path not found: {targetPath}");
                return 1;
            }
        }

        var strictOffline = LockTierGuardModeStore.IsStrictOfflineActive();
        using var http = CreateHttpClient();
        var shields = strictOffline
            ? new RuntimeShieldsCatalog()
            : await LoadSignedShieldsAsync(http, relay);
        var guard = new LocalMcpAgentGuard();
        var findings = guard.ScanConfigs(explicitPaths: explicitPaths, extraContentEvaluator: (content, configPath) =>
        {
            var fileName = Path.GetFileName(configPath);
            var m = shields.EvaluateMcpContent(content, fileName);
            if (m is not null)
            {
                return new McpGuardFinding(m.Indicator, m.PolicyCategory, m.Confidence >= 0.95 ? "critical" : "high", m.Reason, configPath);
            }

            var dlp = LocalDataProtectionGuard.ScanText(content, fileName);
            if (dlp.Count > 0)
            {
                return new McpGuardFinding(
                    $"dlp:mcp-secret:{dlp[0].SecretType.ToLowerInvariant().Replace(' ', '-')}",
                    "security:spyware",
                    dlp[0].Severity,
                    $"Data Protection (DLP): {dlp[0].Summary}",
                    configPath);
            }

            return null;
        }, approvePins: approvePins);

        var enrichedFindings = LocalMcpAgentGuard.EnrichFindingsWithOwaspTags(findings);

        if (jsonMode)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                active_shields = shields.ActiveCount,
                findings_count = enrichedFindings.Count,
                findings = enrichedFindings,
            }, PrettyJson));
            return enrichedFindings.Count > 0 ? 2 : 0;
        }

        if (enrichedFindings.Count == 0)
        {
            Console.WriteLine($"[CLEAN] Local MCP configs clean (verified with {shields.ActiveCount} signed Runtime Shields + DLP).");
            return 0;
        }

        Console.WriteLine($"[FOUND {enrichedFindings.Count}] Local MCP / AI config issue(s):");
        foreach (var f in enrichedFindings)
        {
            Console.WriteLine($"  - [{f.Severity.ToUpperInvariant()}] [{f.OwaspAgenticId}/{f.OwaspMcpId}] {f.Indicator} :: {f.Summary} ({f.ConfigPath})");
        }

        return 2;
    }

    private static async Task<int> RunScanExtensionsAsync(string[] args)
    {
        var jsonMode = args.Contains("--json", StringComparer.OrdinalIgnoreCase);
        var relay = GetOptionValue(args, "--relay") ?? LockTierGuardModeStore.DefaultRelayBaseUrl;
        if (!IsAllowedRelayUrl(relay))
        {
            Console.Error.WriteLine($"[ERROR] Invalid --relay URL '{relay}'. Only https:// or loopback http:// endpoints are permitted.");
            return 1;
        }

        var strictOffline = LockTierGuardModeStore.IsStrictOfflineActive();
        using var http = CreateHttpClient();
        var shields = strictOffline
            ? new RuntimeShieldsCatalog()
            : await LoadSignedShieldsAsync(http, relay);
        LockTierGuardBloomFilter? bloom = strictOffline
            ? null
            : await LoadVerifiedBloomAsync(http, relay);
        var guard = new LocalExtensionGuard();
        // Match strictly against cryptographically signed Runtime Shields (0% Bloom false-positive rate)
        var findings = guard.ScanInstalledExtensions(
            shields.GetMaliciousBrowserExtensionIds(),
            shields.GetMaliciousIdeExtensionMarkers(),
            isFlaggedByBloom: null);

        var actionableFindingsCount = findings.Count(f => !string.Equals(f.Severity, "info", StringComparison.OrdinalIgnoreCase));

        if (jsonMode)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                active_shields = shields.ActiveCount,
                bloom_indicators = bloom?.Count ?? 0UL,
                scanned_profiles = guard.LastScannedProfilesCount,
                scanned_extensions = guard.LastScannedExtensionsCount,
                findings_count = findings.Count,
                actionable_findings_count = actionableFindingsCount,
                findings,
            }, PrettyJson));
            return actionableFindingsCount > 0 ? 2 : 0;
        }

        if (actionableFindingsCount == 0)
        {
            Console.WriteLine($"[CLEAN] Scanned {guard.LastScannedExtensionsCount} extension(s) across {guard.LastScannedProfilesCount} browser/IDE profile(s) — 0 threats ({shields.ActiveCount} signed shields).");
            foreach (var f in findings)
            {
                Console.WriteLine($"  - [{f.Severity.ToUpperInvariant()}] {f.Indicator} :: {f.Summary} ({f.ExtensionPath})");
            }

            return 0;
        }

        Console.WriteLine($"[FOUND {actionableFindingsCount}] Malicious/risky browser/IDE extension(s) detected:");
        foreach (var f in findings)
        {
            Console.WriteLine($"  - [{f.Severity.ToUpperInvariant()}] {f.Indicator} :: {f.Summary} ({f.ExtensionPath})");
        }

        return 2;
    }

    private static int RunLicenseInfo(string[] args)
    {
        string? explicitKey = null;
        var hasExplicitFlag = false;
        for (var i = 0; i < args.Length; i++)
        {
            if (string.Equals(args[i], "--license", StringComparison.OrdinalIgnoreCase))
            {
                hasExplicitFlag = true;
                if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                {
                    Console.Error.WriteLine("[ERROR] --license requires a non-empty license key value.");
                    return 1;
                }
                explicitKey = args[++i];
            }
            else
            {
                Console.Error.WriteLine($"[ERROR] Unknown option for license-info: '{args[i]}'. Usage: locktier license-info [--license <key>]");
                return 1;
            }
        }

        var envKey = Environment.GetEnvironmentVariable("LOCKTIER_LICENSE_KEY");
        var machinePath = LockTierLicenseVerifier.DefaultMachineLicensePath();
        var userPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "LockTier",
            "license.key");
        var keySuppliedFromAnySource =
            hasExplicitFlag ||
            !string.IsNullOrWhiteSpace(envKey) ||
            File.Exists(machinePath) ||
            File.Exists(userPath);

        var info = LockTierLicenseVerifier.LoadFromMachineOrEnvironment(explicitKey);
        Console.WriteLine(info.IsValid ? $"[VALID] {info.StatusMessage}" : $"[COMMUNITY] {info.StatusMessage}");
        if (info.IsValid)
        {
            if (!string.IsNullOrWhiteSpace(info.LicenseId))
            {
                Console.WriteLine($"  License ID: {info.LicenseId}");
            }
            Console.WriteLine($"  Features:   {string.Join(", ", info.Features)}");
            var managedPolicy = EnterpriseManagedPolicy.Load(info);
            Console.WriteLine($"  MDM Policy: policy_loaded={managedPolicy.IsEnforced.ToString().ToLowerInvariant()} — {managedPolicy.StatusMessage}");
        }

        // K123: Consistent exit codes across all sources: no key -> Community exit 0;
        // any supplied key (CLI, env, or machine/user file) that fails verification -> exit 1.
        if (!info.IsValid && keySuppliedFromAnySource)
        {
            return 1;
        }

        return 0;
    }

    private static async Task<int> RunGatewayAsync(string[] args)
    {
        var upstreamRaw = GetOptionValue(args, "--upstream");
        if (string.IsNullOrWhiteSpace(upstreamRaw) || !Uri.TryCreate(upstreamRaw, UriKind.Absolute, out var upstreamUri))
        {
            Console.Error.WriteLine("Usage: locktier gateway --upstream https://<your-ai-endpoint> [--listen http://127.0.0.1:8787/] [--mode block|audit] [--redact]");
            return 1;
        }

        var allowInsecureUpstream = args.Any(a => string.Equals(a, "--allow-insecure-upstream", StringComparison.OrdinalIgnoreCase));
        if (!string.Equals(upstreamUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            if (string.Equals(upstreamUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && upstreamUri.IsLoopback)
            {
                Console.Error.WriteLine($"[LockTier Gateway] Using local loopback HTTP upstream '{upstreamUri}'. Vault secret rehydration remains restricted to HTTPS upstreams.");
            }
            else if (string.Equals(upstreamUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && allowInsecureUpstream)
            {
                Console.Error.WriteLine($"[WARN] Using plaintext HTTP upstream '{upstreamUri}' (--allow-insecure-upstream). Vault secret rehydration remains restricted to HTTPS upstreams.");
            }
            else
            {
                Console.Error.WriteLine($"[ERROR] Refusing non-HTTPS --upstream '{upstreamUri}'. Use an https:// endpoint (or pass --allow-insecure-upstream for remote HTTP testing).");
                return 1;
            }
        }

        var listen = GetOptionValue(args, "--listen") ?? "http://127.0.0.1:8787/";
        if (!Uri.TryCreate(listen, UriKind.Absolute, out var listenUri) ||
            (listenUri.Scheme != Uri.UriSchemeHttp && listenUri.Scheme != Uri.UriSchemeHttps) ||
            !listen.EndsWith('/'))
        {
            Console.Error.WriteLine($"[ERROR] Invalid --listen prefix '{listen}'. Expected an absolute http:// or https:// URL ending with '/' (e.g. http://127.0.0.1:8787/).");
            return 1;
        }

        var allowRemote = args.Contains("--allow-remote", StringComparer.OrdinalIgnoreCase);
        var authToken = GetOptionValue(args, "--auth-token") ?? Environment.GetEnvironmentVariable("LOCKTIER_GATEWAY_TOKEN");
        var isLoopbackListen = listenUri.IsLoopback ||
                               string.Equals(listenUri.Host, "127.0.0.1", StringComparison.Ordinal) ||
                               string.Equals(listenUri.Host, "localhost", StringComparison.OrdinalIgnoreCase);
        if (!isLoopbackListen)
        {
            if (!allowRemote)
            {
                Console.Error.WriteLine($"[ERROR] Refusing to bind gateway to non-loopback address '{listen}' without --allow-remote (H9).");
                return 1;
            }

            if (!CliOutputSanitizer.IsHighEntropyAuthToken(authToken))
            {
                Console.Error.WriteLine("[ERROR] Non-loopback gateway bind (--allow-remote) requires a high-entropy --auth-token / LOCKTIER_GATEWAY_TOKEN (>= 32 chars with >= 12 distinct characters).");
                return 1;
            }

            Console.Error.WriteLine($"[LockTier Gateway] [WARN] Remote bind enabled on {listen} with mandatory bearer token authentication.");
        }

        var mode = (GetOptionValue(args, "--mode") ?? "block").Trim().ToLowerInvariant();
        if (mode is not ("block" or "audit"))
        {
            Console.Error.WriteLine($"[ERROR] Invalid --mode '{mode}'. Allowed values: block, audit.");
            return 1;
        }
        var redact = args.Contains("--redact", StringComparer.OrdinalIgnoreCase);
        var relay = GetOptionValue(args, "--relay") ?? LockTierGuardModeStore.DefaultRelayBaseUrl;
        if (!IsAllowedRelayUrl(relay))
        {
            Console.Error.WriteLine($"[ERROR] Invalid --relay URL '{relay}'. Only https:// or loopback http:// endpoints are permitted.");
            return 1;
        }

        var rawLicense = GetOptionValue(args, "--license");
        var license = LockTierLicenseVerifier.LoadFromMachineOrEnvironment(rawLicense);
        Console.Error.WriteLine($"[LockTier License] {license.StatusMessage}");

        var managedPolicyPath = EnterpriseManagedPolicy.DefaultPolicyPath();
        var managedPolicy = EnterpriseManagedPolicy.Load(license);
        Console.Error.WriteLine($"[LockTier Enterprise] policy_loaded={managedPolicy.IsEnforced.ToString().ToLowerInvariant()} ({managedPolicy.StatusMessage})");
        if (!managedPolicy.IsEnforced && File.Exists(managedPolicyPath))
        {
            // K122: Fail-closed when a machine-wide managed-policy.json is deployed on disk but could not be enforced.
            Console.Error.WriteLine($"[ERROR] Managed policy file '{managedPolicyPath}' is present on disk but could not be enforced: {managedPolicy.StatusMessage}");
            return 1;
        }
        if (managedPolicy.IsEnforced)
        {
            if (managedPolicy.RequireGatewayAuth && string.IsNullOrWhiteSpace(authToken))
            {
                Console.Error.WriteLine("[ERROR] Enterprise managed policy requires --auth-token (or LOCKTIER_GATEWAY_TOKEN) on AI Gateway.");
                return 1;
            }

            if (managedPolicy.LockProtectionOn)
            {
                if (string.Equals(mode, "audit", StringComparison.OrdinalIgnoreCase))
                {
                    Console.Error.WriteLine("[ERROR] Refusing --mode audit while Enterprise Managed Policy (lockProtectionOn) is active.");
                    return 2;
                }

                if (args.Any(a => string.Equals(a, "--no-payment-guard", StringComparison.OrdinalIgnoreCase)))
                {
                    Console.Error.WriteLine("[ERROR] Refusing --no-payment-guard while Enterprise Managed Policy (lockProtectionOn) is active.");
                    return 2;
                }

                if (args.Any(a => string.Equals(a, "--allow-unauthenticated-vault", StringComparison.OrdinalIgnoreCase)))
                {
                    Console.Error.WriteLine("[ERROR] Refusing --allow-unauthenticated-vault while Enterprise Managed Policy (lockProtectionOn) is active.");
                    return 2;
                }

                if (!string.IsNullOrWhiteSpace(GetOptionValue(args, "--payment-policy")))
                {
                    Console.Error.WriteLine("[ERROR] Refusing --payment-policy override while Enterprise Managed Policy (lockProtectionOn) is active.");
                    return 2;
                }

                if (args.Any(a =>
                        string.Equals(a, "--approve-mcp-schema", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(a, "--approve-schema-change", StringComparison.OrdinalIgnoreCase)))
                {
                    Console.Error.WriteLine("[ERROR] Refusing --approve-mcp-schema / --approve-schema-change while Enterprise Managed Policy (lockProtectionOn) is active.");
                    return 2;
                }

                if (args.Any(a => string.Equals(a, "--no-telemetry-sinkhole", StringComparison.OrdinalIgnoreCase)))
                {
                    Console.Error.WriteLine("[ERROR] Refusing --no-telemetry-sinkhole while Enterprise Managed Policy (lockProtectionOn) is active.");
                    return 2;
                }

                if (args.Any(a => string.Equals(a, "--no-device-check-block", StringComparison.OrdinalIgnoreCase)))
                {
                    Console.Error.WriteLine("[ERROR] Refusing --no-device-check-block while Enterprise Managed Policy (lockProtectionOn) is active.");
                    return 2;
                }
            }
        }

        var adminConfig = EnterpriseAdminConfigStore.Load();
        if (managedPolicy.IsEnforced && !string.IsNullOrWhiteSpace(managedPolicy.AllowedRelayHost))
        {
            relay = $"https://{managedPolicy.AllowedRelayHost}";
            Console.Error.WriteLine($"[LockTier Enterprise] MDM pinned private Guard relay host -> {managedPolicy.AllowedRelayHost}");
        }

        var hasPiiFlag = args.Contains("--pii-dlp", StringComparer.OrdinalIgnoreCase);
        var wantOutboundPiiDlp = hasPiiFlag
            || (managedPolicy.IsEnforced && managedPolicy.ForceOutboundPiiDlp)
            || (license.HasFeature("pii-dlp") && adminConfig.EnforceOutboundDlp);
        var wantInboundPiiDlp = hasPiiFlag
            || (managedPolicy.IsEnforced && managedPolicy.ForceInboundPiiDlp)
            || (license.HasFeature("pii-dlp") && adminConfig.EnforceInboundDlp);
        var enableSemanticShield = adminConfig.EnforceSemanticShield;
        if ((wantOutboundPiiDlp || wantInboundPiiDlp) && !license.HasFeature("pii-dlp"))
        {
            Console.Error.WriteLine("[LockTier Enterprise] --pii-dlp requires a valid Pro/Team/Enterprise license key (LOCKTIER_LICENSE_KEY or license.key). Running in Community mode.");
        }

        var customRulesPath = GetOptionValue(args, "--dlp-rules");
        var customRulesList = new List<CustomDlpRule>();
        if (!string.IsNullOrWhiteSpace(customRulesPath))
        {
            if (license.HasFeature("custom-rules"))
            {
                var loaded = EnterpriseDlpEngine.LoadCustomRulesFromFile(customRulesPath, out var rulesError);
                if (!string.IsNullOrWhiteSpace(rulesError))
                {
                    // K126: Fail-closed on missing, malformed, invalid-regex, or >64 custom DLP rules.
                    Console.Error.WriteLine($"[ERROR] Failed to load --dlp-rules '{customRulesPath}': {rulesError}");
                    return 1;
                }
                customRulesList.AddRange(loaded);
                Console.Error.WriteLine($"[LockTier Enterprise] Loaded {loaded.Count} custom DLP rule(s) from '{customRulesPath}'.");
            }
            else
            {
                Console.Error.WriteLine("[LockTier Enterprise] --dlp-rules requires a valid Team/Enterprise license key (LOCKTIER_LICENSE_KEY or license.key). Ignoring custom rules.");
            }
        }
        else if (license.HasFeature("custom-rules"))
        {
            var defaultRulesPath = EnterpriseDlpPacks.DefaultDlpRulesPath();
            if (File.Exists(defaultRulesPath))
            {
                var loaded = EnterpriseDlpEngine.LoadCustomRulesFromFile(defaultRulesPath, out var rulesError);
                if (string.IsNullOrWhiteSpace(rulesError) && loaded.Count > 0)
                {
                    customRulesList.AddRange(loaded);
                    Console.Error.WriteLine($"[LockTier Enterprise] Auto-loaded {loaded.Count} custom DLP rule(s) from '{defaultRulesPath}'.");
                }
            }
        }

        if (license.HasFeature("custom-rules") && managedPolicy.IsEnforced && managedPolicy.ActiveDlpPacks.Count > 0)
        {
            var packJson = EnterpriseDlpPacks.BuildRulesJson(managedPolicy.ActiveDlpPacks);
            var mdmRules = EnterpriseDlpEngine.ParseCustomRulesJson(packJson, out var mdmRulesErr);
            if (string.IsNullOrWhiteSpace(mdmRulesErr) && mdmRules.Count > 0)
            {
                var existingNames = new HashSet<string>(customRulesList.Select(r => r.Name), StringComparer.OrdinalIgnoreCase);
                var added = 0;
                foreach (var r in mdmRules)
                {
                    if (customRulesList.Count < EnterpriseDlpEngine.MaxCustomRules && existingNames.Add(r.Name))
                    {
                        customRulesList.Add(r);
                        added++;
                    }
                }
                if (added > 0)
                {
                    Console.Error.WriteLine($"[LockTier Enterprise] Enforced {added} MDM ActiveDlpPacks rule(s) ({string.Join(", ", managedPolicy.ActiveDlpPacks)}).");
                }
            }
        }
        IReadOnlyList<CustomDlpRule> customRules = customRulesList;

        Uri? siemUri = null;
        var siemRaw = GetOptionValue(args, "--siem-webhook");
        if (!string.IsNullOrWhiteSpace(siemRaw))
        {
            if (license.HasSiemExportEntitlement && Uri.TryCreate(siemRaw, UriKind.Absolute, out var parsedSiem))
            {
                if (!EnterpriseAdminConfigStore.IsSafeSiemWebhookUri(parsedSiem, allowLoopbackHttp: true))
                {
                    Console.Error.WriteLine("[ERROR] --siem-webhook must use HTTPS (or loopback for local collectors) and cannot target cloud metadata/link-local addresses. SIEM export disabled.");
                }
                else
                {
                    siemUri = parsedSiem;
                    Console.Error.WriteLine($"[LockTier Enterprise] SIEM webhook export active -> {siemUri.Host}");
                }
            }
            else if (!license.HasSiemExportEntitlement)
            {
                Console.Error.WriteLine("[LockTier Enterprise] --siem-webhook requires a valid Team/Enterprise license key (LOCKTIER_LICENSE_KEY or license.key). SIEM export disabled.");
            }
        }
        else
        {
            siemUri = EnterpriseAdminConfigStore.TryResolveSiemWebhookUri(license);
            if (siemUri is not null)
            {
                Console.Error.WriteLine($"[LockTier Enterprise] Auto-loaded SIEM webhook from enterprise-admin.json -> {siemUri.Host}");
            }
        }

        var strictOffline = LockTierGuardModeStore.IsStrictOfflineActive() || (managedPolicy.IsEnforced && managedPolicy.ForceStrictOffline);
        RuntimeShieldsCatalog shields;
        LockTierGuardBloomFilter? bloom = null;
        if (strictOffline)
        {
            shields = new RuntimeShieldsCatalog();
            Console.Error.WriteLine($"[LockTier Gateway] Strict Offline Mode active — zero outbound relay sync ({shields.ActiveCount} embedded ECDSA-signed shields + local DLP active).");
        }
        else
        {
            using var syncHttp = CreateHttpClient();
            Console.Error.WriteLine("[LockTier Gateway] Syncing signed Runtime Shields & LockTierGuard Bloom filter…");
            shields = await LoadSignedShieldsAsync(syncHttp, relay);
            bloom = await LoadVerifiedBloomAsync(syncHttp, relay);
            if (bloom is null || shields.ActiveCount == 0)
            {
                Console.Error.WriteLine(
                    $"[LockTier Gateway] [WARN] Offline/degraded sync: bloom={(bloom is null ? "offline" : "loaded")}, shields={shields.ActiveCount} ({shields.StatusSummary}). Local DLP remains active.");
            }
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        var noVault = args.Any(a => string.Equals(a, "--no-vault", StringComparison.OrdinalIgnoreCase));
        var enableVault = args.Any(a => string.Equals(a, "--enable-vault", StringComparison.OrdinalIgnoreCase));
        var allowUnauthVault = args.Any(a => string.Equals(a, "--allow-unauthenticated-vault", StringComparison.OrdinalIgnoreCase));
        var secretVault = noVault ? null : new AgentSecretVault();
        if (secretVault is not null)
        {
            var vaultCount = secretVault.ListSecrets().Count;
            if (vaultCount == 0 && !enableVault && string.IsNullOrWhiteSpace(authToken) && !allowUnauthVault)
            {
                // Preserve backward compatibility for unauthenticated local gateway sessions with 0 Vault
                // secrets by detaching the Vault completely so secrets added later cannot be rehydrated
                // without an authenticated gateway session.
                secretVault = null;
            }
            else
            {
                if (string.IsNullOrWhiteSpace(authToken) && !allowUnauthVault)
                {
                    authToken = "ltgw_" + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
                    Console.Error.WriteLine($"[LockTier Vault] Auto-generated mandatory Gateway auth token for Vault rehydration (send via X-LockTier-Gateway-Token or Authorization: Bearer; override with --auth-token or --allow-unauthenticated-vault): {authToken}");
                }
                if (vaultCount > 0)
                {
                    Console.Error.WriteLine($"[LockTier Vault] Layer 11 Zero-Knowledge Proxy active ({vaultCount} encrypted placeholder(s) ready).");
                }
                else if (enableVault)
                {
                    Console.Error.WriteLine("[LockTier Vault] Layer 11 Zero-Knowledge Proxy enabled (--enable-vault; 0 secrets currently stored).");
                }
            }
        }

        var noPaymentGuard = args.Any(a => string.Equals(a, "--no-payment-guard", StringComparison.OrdinalIgnoreCase));
        var paymentPolicyPath = GetOptionValue(args, "--payment-policy");
        AgentPaymentGuardEngine? paymentGuard = null;
        if (!noPaymentGuard)
        {
            paymentGuard = AgentPaymentGuardEngine.CreateFromStore(paymentPolicyPath, bloom: bloom);
            Console.Error.WriteLine($"[LockTier Payment Guard] Non-custodial x402/L402 guard: {paymentGuard.Policy.FormatSummary()}");
        }
        else
        {
            paymentGuard = new AgentPaymentGuardEngine(new AgentPaymentGuardPolicy { Enabled = false });
        }

        var allowUpstreamAuth = args.Contains("--allow-upstream-auth", StringComparer.OrdinalIgnoreCase);
        var sinkholeTelemetry = !args.Contains("--no-telemetry-sinkhole", StringComparer.OrdinalIgnoreCase);
        var blockDeviceCheck = !args.Contains("--no-device-check-block", StringComparer.OrdinalIgnoreCase);
        var pseudonymizeIds = args.Contains("--pseudonymize-ids", StringComparer.OrdinalIgnoreCase);

        var maxRequestsPerMin = 0;
        var maxRequestsRaw = GetOptionValue(args, "--max-requests-min");
        if (!string.IsNullOrWhiteSpace(maxRequestsRaw))
        {
            if (!int.TryParse(maxRequestsRaw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out maxRequestsPerMin) ||
                maxRequestsPerMin < 0)
            {
                Console.Error.WriteLine($"[ERROR] Invalid --max-requests-min '{maxRequestsRaw}'. Expected a non-negative integer.");
                return 1;
            }
        }

        var maxTokensPerHour = 0L;
        var maxTokensRaw = GetOptionValue(args, "--max-tokens-hour");
        if (!string.IsNullOrWhiteSpace(maxTokensRaw))
        {
            if (!long.TryParse(maxTokensRaw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out maxTokensPerHour) ||
                maxTokensPerHour < 0)
            {
                Console.Error.WriteLine($"[ERROR] Invalid --max-tokens-hour '{maxTokensRaw}'. Expected a non-negative integer.");
                return 1;
            }
        }

        var mcpHttpMode = args.Any(a => string.Equals(a, "--mcp-http", StringComparison.OrdinalIgnoreCase));
        var approveMcpSchema = args.Any(a =>
            string.Equals(a, "--approve-mcp-schema", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(a, "--approve-schema-change", StringComparison.OrdinalIgnoreCase));

        string? mcpPinStorePath = null;
        var trustedOrigins = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            if (string.Equals(args[i], "--trusted-origin", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                {
                    Console.Error.WriteLine("[ERROR] Missing value for --trusted-origin.");
                    return 64;
                }

                trustedOrigins.Add(args[++i].Trim());
            }
            else if (string.Equals(args[i], "--mcp-pin-store", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                {
                    Console.Error.WriteLine("[ERROR] Missing file path for --mcp-pin-store.");
                    return 64;
                }

                mcpPinStorePath = args[++i].Trim();
            }
        }

        using var gateway = new LockTierGatewayEngine(
            upstreamUri,
            mode,
            redact,
            shields,
            bloom,
            license: license,
            enablePiiDlp: wantOutboundPiiDlp,
            customDlpRules: customRules,
            siemWebhookUri: siemUri,
            gatewayAuthToken: authToken,
            secretVault: secretVault,
            paymentGuard: paymentGuard,
            enableInboundPiiDlp: wantInboundPiiDlp,
            enableSemanticShield: enableSemanticShield,
            allowUpstreamAuthPassthrough: allowUpstreamAuth,
            maxRequestsPerMinute: maxRequestsPerMin,
            maxTokensPerHour: maxTokensPerHour,
            sinkholeTelemetry: sinkholeTelemetry,
            blockDeviceCheck: blockDeviceCheck,
            pseudonymizeTelemetryIds: pseudonymizeIds,
            options: mcpHttpMode
                ? new LockTierGatewayOptions(
                    McpHttpMode: true,
                    McpPinStorePath: mcpPinStorePath,
                    TrustedOrigins: trustedOrigins.Count > 0 ? trustedOrigins : null,
                    ApproveMcpSchemaChanges: approveMcpSchema)
                : null);
        try
        {
            await gateway.RunHttpListenerAsync(listen, Console.Error, cts.Token);
            return 0;
        }
        catch (System.Net.HttpListenerException ex)
        {
            Console.Error.WriteLine($"[ERROR] Could not bind LockTier gateway listener on '{listen}' (ErrorCode {ex.ErrorCode}): {ex.Message}");
            Console.Error.WriteLine("        Ensure no other process is already listening on that address/port, or specify a different --listen URL.");
            return 1;
        }
    }

    private static async Task<int> RunInspectCommandAsync(string[] args)
    {
        if (args.Length == 0 || args[0].StartsWith('-'))
        {
            Console.Error.WriteLine("Usage: locktier inspect <claude|opencode|codex|gemini|cursor|custom> [--idle 60] [--prompt \"<text>\"] [--via-gateway] [--tls-keylog <path>] [--command <cmd>] [--json|--format md]");
            return 1;
        }

        var harness = args[0].Trim().ToLowerInvariant();
        if (harness is not ("claude" or "opencode" or "codex" or "gemini" or "cursor" or "custom"))
        {
            Console.Error.WriteLine($"[ERROR] Unsupported harness '{harness}'. Expected one of: claude, opencode, codex, gemini, cursor, custom.");
            return 1;
        }

        var idleSeconds = 60;
        var idleRaw = GetOptionValue(args, "--idle");
        if (!string.IsNullOrWhiteSpace(idleRaw))
        {
            if (!int.TryParse(idleRaw, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out idleSeconds) ||
                idleSeconds < 0 || idleSeconds > 300)
            {
                Console.Error.WriteLine($"[ERROR] Invalid --idle '{idleRaw}'. Expected an integer between 0 and 300.");
                return 1;
            }
        }

        var viaGateway = args.Contains("--via-gateway", StringComparer.OrdinalIgnoreCase);
        var keylogPath = GetOptionValue(args, "--tls-keylog");
        var customCommand = GetOptionValue(args, "--command");
        var prompt = GetOptionValue(args, "--prompt");
        var format = args.Any(a => a is "--json" or "-j")
            ? "json"
            : (GetOptionValue(args, "--format") ?? "text").Trim().ToLowerInvariant();
        if (format is not ("text" or "json" or "md"))
        {
            Console.Error.WriteLine($"[ERROR] Invalid --format '{format}'. Allowed values: text, json, md.");
            return 1;
        }

        var report = await AiHarnessCanaryInspector.RunAsync(
            harness,
            idleSeconds: idleSeconds,
            viaGateway: viaGateway,
            tlsKeylogPath: keylogPath,
            customCommand: customCommand,
            prompt: prompt);
        Console.WriteLine(AiHarnessCanaryInspector.FormatReport(report, format));
        return report.ExitCode;
    }

    private static async Task<RuntimeShieldsCatalog> LoadSignedShieldsAsync(HttpClient http, string relayBaseUrl)
    {
        var catalog = new RuntimeShieldsCatalog();
        await catalog.RefreshAsync(http, relayBaseUrl);
        return catalog;
    }

    private static async Task<LockTierGuardBloomFilter?> LoadVerifiedBloomAsync(HttpClient http, string relayBaseUrl)
    {
        try
        {
            var baseUrl = relayBaseUrl.TrimEnd('/');
            // The signed TUF manifest is mandatory: the unsigned index.json hash is never a
            // trust root for executable Bloom filter data (same rule as LockTierGuardRelayClient).
            using var trustResp = await http.GetAsync($"{baseUrl}/v1/trust/manifest.json", HttpCompletionOption.ResponseHeadersRead);
            if (!trustResp.IsSuccessStatusCode)
            {
                return null;
            }

            var trustRaw = await ReadBoundedStringAsync(trustResp.Content, 1024 * 1024);
            var trustVerifier = new LockTierGuardTrustVerifier();
            var trustRes = trustVerifier.VerifyManifestJson(trustRaw);
            if (!trustRes.IsValid || string.IsNullOrWhiteSpace(trustRes.BloomSha256))
            {
                return null;
            }

            using var binResp = await http.GetAsync($"{baseUrl}/v1/index/bloom.bin", HttpCompletionOption.ResponseHeadersRead);
            if (!binResp.IsSuccessStatusCode) return null;
            var bytes = await ReadBoundedBytesAsync(binResp.Content, 8 * 1024 * 1024);
            if (!LockTierGuardTrustVerifier.VerifyTargetSha256(bytes, trustRes.BloomSha256))
            {
                return null;
            }

            return LockTierGuardBloomFilter.FromBytes(bytes);
        }
        catch
        {
            return null;
        }
    }

    private static int RunScanOrg(string[] args)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var json = args.Any(a => string.Equals(a, "--json", StringComparison.OrdinalIgnoreCase));
        var format = GetOptionValue(args, "--format");
        var markdown = string.Equals(format, "md", StringComparison.OrdinalIgnoreCase)
            || string.Equals(format, "markdown", StringComparison.OrdinalIgnoreCase);
        var localAudit = args.Any(a => string.Equals(a, "--local-audit", StringComparison.OrdinalIgnoreCase));
        var verifyRegistries = args.Any(a => string.Equals(a, "--verify-registries", StringComparison.OrdinalIgnoreCase));
        var target = GetFirstPositionalArg(args, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "--format" });
        if (string.IsNullOrWhiteSpace(target) || !Directory.Exists(target))
        {
            Console.Error.WriteLine("Usage: locktier scan-org <directory> [--json | --format md] [--local-audit] [--verify-registries]");
            return 1;
        }

        var root = Path.GetFullPath(target);
        var shadowConfigs = new List<string>();
        var agentAuditFindings = new List<AiConfigAuditFinding>();
        var skipDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".git", "node_modules", "bin", "obj", ".vs", ".venv", "venv", "dist", "build" };

        var strictOffline = LockTierGuardModeStore.IsStrictOfflineActive();
        var verifyRegistriesOnline = verifyRegistries && !strictOffline;
        using var registryHttp = verifyRegistriesOnline ? new HttpClient { Timeout = TimeSpan.FromSeconds(5) } : null;

        var queue = new Queue<string>();
        queue.Enqueue(root);
        var scannedFiles = 0;

        while (queue.Count > 0 && scannedFiles < 50_000)
        {
            var dir = queue.Dequeue();
            try
            {
                foreach (var sub in Directory.EnumerateDirectories(dir))
                {
                    var name = Path.GetFileName(sub);
                    if (skipDirs.Contains(name)) continue;
                    if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0) continue;
                    queue.Enqueue(sub);
                }

                foreach (var file in Directory.EnumerateFiles(dir))
                {
                    try
                    {
                        if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                        {
                            continue;
                        }
                    }
                    catch
                    {
                        continue;
                    }

                    scannedFiles++;
                    var fn = Path.GetFileName(file).ToLowerInvariant();
                    var norm = file.Replace('\\', '/').ToLowerInvariant();
                    if (fn is "mcp.json" or ".mcp.json" or "claude_desktop_config.json" or "cline_mcp_settings.json"
                        or "agents.yaml" or "agents.yml" or "crew.yaml" or "autogen.json"
                        or "opencode.json" or "opencode.jsonc"
                        || norm.Contains("/.cursor/mcp.json")
                        || norm.Contains("/.claude/settings.json")
                        || norm.Contains("/.codex/config.toml")
                        || norm.Contains("/.windsurf/mcp_config.json")
                        || norm.Contains("/.vscode/mcp.json"))
                    {
                        shadowConfigs.Add(file);
                    }

                    if (AiAgentConfigAuditScanner.IsAgentConfigFile(norm) ||
                        AiAgentConfigAuditScanner.IsAgentInstructionOrSkillFile(norm) ||
                        AiAgentConfigAuditScanner.IsDevContainerConfig(norm) ||
                        AiAgentConfigAuditScanner.IsGitHubWorkflowFile(norm))
                    {
                        agentAuditFindings.AddRange(AiAgentConfigAuditScanner.ScanFile(
                            file,
                            bloom: null,
                            verifyRegistries: verifyRegistriesOnline,
                            registryHttp: registryHttp));
                    }
                }
            }
            catch
            {
                // Skip unreadable directories safely.
            }
        }

        // LT-AI-005: Inspect root .git/config and detect nested bare Git repositories
        agentAuditFindings.AddRange(AiAgentConfigAuditScanner.ScanRepositoryGitConfigs(root));

        if (localAudit)
        {
            agentAuditFindings.AddRange(AiAgentConfigAuditScanner.ScanWorkstationHygiene());
        }

        var mcpGuard = new LocalMcpAgentGuard();
        var mcpFindings = shadowConfigs.Count > 0
            ? LocalMcpAgentGuard.EnrichFindingsWithOwaspTags(mcpGuard.ScanConfigs(explicitPaths: shadowConfigs))
            : Array.Empty<McpGuardFinding>();

        var enrichedAgentAuditFindings = AiAgentConfigAuditScanner.EnrichFindingsWithOwaspTags(agentAuditFindings);
        var secretFindings = LocalDataProtectionGuard.ScanDirectoryForSecrets(root);
        sw.Stop();

        var totalIssues = mcpFindings.Count + secretFindings.Count + enrichedAgentAuditFindings.Count;
        var offlineNote = verifyRegistriesOnline
            ? $"Scanned in {sw.Elapsed.TotalSeconds:0.0}s · Opt-in npm/PyPI HEAD verification enabled"
            : verifyRegistries
                ? $"Scanned in {sw.Elapsed.TotalSeconds:0.0}s · Strict Offline Mode active — npm/PyPI registry verification skipped"
                : $"Scanned locally in {sw.Elapsed.TotalSeconds:0.0}s · 0 bytes uploaded";

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                scanner = "locktier-scan-org",
                root,
                scannedFiles,
                elapsedSeconds = Math.Round(sw.Elapsed.TotalSeconds, 2),
                bytesUploaded = verifyRegistriesOnline ? (int?)null : 0,
                shadowAiConfigCount = shadowConfigs.Count,
                shadowAiConfigs = shadowConfigs,
                mcpFindingCount = mcpFindings.Count,
                mcpFindings,
                agentConfigFindingCount = enrichedAgentAuditFindings.Count,
                agentConfigFindings = enrichedAgentAuditFindings,
                secretFindingCount = secretFindings.Count,
                secretFindings,
            }, PrettyJson));
        }
        else if (markdown)
        {
            Console.WriteLine($"# LockTier AI & MCP Risk Check Report");
            Console.WriteLine();
            Console.WriteLine($"- **Target:** `{EscapeMarkdownTableCell(root, insideCodeSpan: true)}`");
            Console.WriteLine($"- **Files walked:** {scannedFiles}");
            Console.WriteLine($"- **AI / MCP configs:** {shadowConfigs.Count}");
            Console.WriteLine($"- **Total issues:** **{totalIssues}** ({enrichedAgentAuditFindings.Count} AI hook/Unicode/rotsquatting, {mcpFindings.Count} MCP, {secretFindings.Count} exposed secrets)");
            Console.WriteLine();
            if (totalIssues > 0)
            {
                Console.WriteLine("| Rule | Severity | OWASP Agentic | OWASP MCP | Target | Summary |");
                Console.WriteLine("|---|---|---|---|---|---|");
                foreach (var f in enrichedAgentAuditFindings.Take(50))
                {
                    Console.WriteLine($"| `{EscapeMarkdownTableCell(f.RuleId, insideCodeSpan: true)}` | **{EscapeMarkdownTableCell(f.Severity.ToUpperInvariant())}** | `{EscapeMarkdownTableCell(f.OwaspAgenticId, insideCodeSpan: true)}` | `{EscapeMarkdownTableCell(f.OwaspMcpId, insideCodeSpan: true)}` | `{EscapeMarkdownTableCell(f.FilePath, insideCodeSpan: true)}` | ({EscapeMarkdownTableCell(f.Harness)}) {EscapeMarkdownTableCell(f.Summary)} |");
                }
                foreach (var f in mcpFindings.Take(50))
                {
                    Console.WriteLine($"| `MCP` | **{EscapeMarkdownTableCell(f.Severity.ToUpperInvariant())}** | `{EscapeMarkdownTableCell(f.OwaspAgenticId, insideCodeSpan: true)}` | `{EscapeMarkdownTableCell(f.OwaspMcpId, insideCodeSpan: true)}` | `{EscapeMarkdownTableCell(f.ConfigPath, insideCodeSpan: true)}` | {EscapeMarkdownTableCell(f.Indicator)} — {EscapeMarkdownTableCell(f.Summary)} |");
                }
                foreach (var f in secretFindings.Take(50))
                {
                    Console.WriteLine($"| `SECRET` | **{EscapeMarkdownTableCell(f.Severity.ToUpperInvariant())}** | `ASI03` | `MCP01` | `{EscapeMarkdownTableCell(f.Location, insideCodeSpan: true)}` | {EscapeMarkdownTableCell(f.SecretType)} ({EscapeMarkdownTableCell(f.MaskedPreview)}) |");
                }
                Console.WriteLine();
            }
            Console.WriteLine($"_{offlineNote}_");
        }
        else
        {
            Console.WriteLine($"LockTier Shadow AI & MCP Org Scan: {root}");
            Console.WriteLine($"  Files walked:             {scannedFiles}");
            Console.WriteLine($"  AI / MCP configs:         {shadowConfigs.Count}");
            Console.WriteLine($"  MCP security issues:      {mcpFindings.Count}");
            Console.WriteLine($"  AI hook/Unicode/pkg/host: {enrichedAgentAuditFindings.Count}");
            Console.WriteLine($"  Exposed secrets:          {secretFindings.Count}");
            foreach (var cfg in shadowConfigs.Take(20))
            {
                Console.WriteLine($"  [AI CONFIG] {cfg}");
            }
            foreach (var f in mcpFindings.Take(20))
            {
                Console.WriteLine($"  [MCP {f.Severity.ToUpperInvariant()}] [{f.OwaspAgenticId}/{f.OwaspMcpId}] {f.Indicator} — {f.Summary} ({f.ConfigPath})");
            }
            foreach (var f in enrichedAgentAuditFindings.Take(20))
            {
                Console.WriteLine($"  [{f.RuleId} {f.Severity.ToUpperInvariant()}] [{f.OwaspAgenticId}/{f.OwaspMcpId}] ({f.Harness}) {f.Summary} ({f.FilePath})");
            }
            foreach (var f in secretFindings.Take(20))
            {
                Console.WriteLine($"  [SECRET {f.Severity.ToUpperInvariant()}] [ASI03/MCP01] {f.SecretType} ({f.MaskedPreview}) in {f.Location}");
            }
            Console.WriteLine($"  {offlineNote}");
        }

        return totalIssues > 0 ? 2 : 0;
    }

    private static async Task<int> RunMcpWrapAsync(string[] args)
    {
        // Wrapper flags must be parsed strictly from the wrapper section before the "--"
        // delimiter. Arguments after "--" belong to the wrapped MCP server command and must
        // never be able to change guard flags (e.g. child "--neural-mode off", "--no-neural-guard",
        // "--no-payment-guard", "--allow-git-host", "--state-dir" or "--verify-receipts").
        var sepIdx = Array.IndexOf(args, "--");
        var wrapperArgs = sepIdx >= 0 ? args[..sepIdx] : args;

        var stateDir = GetOptionValue(wrapperArgs, "--state-dir");
        var verifyReceipts = wrapperArgs.Any(a => string.Equals(a, "--verify-receipts", StringComparison.OrdinalIgnoreCase));
        var extraGitHosts = new List<string>();
        for (var i = 0; i < wrapperArgs.Length - 1; i++)
        {
            if (string.Equals(wrapperArgs[i], "--allow-git-host", StringComparison.OrdinalIgnoreCase))
            {
                extraGitHosts.Add(wrapperArgs[i + 1]);
            }
        }

        var noPaymentGuard = wrapperArgs.Any(a => string.Equals(a, "--no-payment-guard", StringComparison.OrdinalIgnoreCase));
        var paymentPolicyPath = GetOptionValue(wrapperArgs, "--payment-policy");
        var noNeuralGuard = wrapperArgs.Any(a => string.Equals(a, "--no-neural-guard", StringComparison.OrdinalIgnoreCase));
        var neuralMode = noNeuralGuard ? "off" : (GetOptionValue(wrapperArgs, "--neural-mode") ?? "block");
        if (!string.Equals(neuralMode, "block", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(neuralMode, "audit", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(neuralMode, "off", StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine($"Invalid --neural-mode '{neuralMode}'. Expected: block, audit, or off.");
            return 1;
        }

        var license = LockTierLicenseVerifier.LoadFromMachineOrEnvironment();
        var managedPolicy = EnterpriseManagedPolicy.Load(license);
        var managedPolicyPath = EnterpriseManagedPolicy.DefaultPolicyPath();
        if (!managedPolicy.IsEnforced && File.Exists(managedPolicyPath))
        {
            Console.Error.WriteLine($"[ERROR] Enterprise Managed Policy file exists at '{managedPolicyPath}' but could not be verified. Refusing to start mcp-wrap in fail-open mode.");
            return 2;
        }

        if (managedPolicy.IsEnforced && !string.IsNullOrWhiteSpace(paymentPolicyPath))
        {
            Console.Error.WriteLine("[ERROR] Refusing --payment-policy override while Enterprise Managed Policy is active.");
            return 2;
        }

        if (managedPolicy.IsEnforced && (managedPolicy.LockProtectionOn || managedPolicy.ForceNeuralGuardOn))
        {
            if (noNeuralGuard ||
                string.Equals(neuralMode, "off", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(neuralMode, "audit", StringComparison.OrdinalIgnoreCase))
            {
                Console.Error.WriteLine("[ERROR] Refusing --no-neural-guard / --neural-mode off|audit while Enterprise Managed Policy (lockProtectionOn / forceNeuralGuardOn) is active.");
                return 2;
            }

            if (noPaymentGuard)
            {
                Console.Error.WriteLine("[ERROR] Refusing --no-payment-guard while Enterprise Managed Policy (lockProtectionOn / forceNeuralGuardOn) is active.");
                return 2;
            }

            if (!string.IsNullOrWhiteSpace(stateDir))
            {
                Console.Error.WriteLine("[ERROR] Refusing --state-dir override while Enterprise Managed Policy (lockProtectionOn / forceNeuralGuardOn) is active.");
                return 2;
            }
        }

        var paymentGuard = noPaymentGuard
            ? new AgentPaymentGuardEngine(new AgentPaymentGuardPolicy { Enabled = false })
            : AgentPaymentGuardEngine.CreateFromStore(paymentPolicyPath, stateDirectory: stateDir);

        var guard = new McpStdioWrapperGuard(stateDir, extraGitHosts, paymentGuard, neuralMode: neuralMode);
        if (verifyReceipts)
        {
            var pubPem = guard.ExportPublicKeyPem();
            if (McpStdioWrapperGuard.VerifyReceiptChain(guard.ReceiptsPath, pubPem, out var count, out var err))
            {
                Console.WriteLine($"[OK] Verified {count} ECDSA-signed hash-chained MCP action receipt(s) in {guard.ReceiptsPath}.");
                return 0;
            }

            Console.Error.WriteLine($"[FAIL] MCP receipt chain verification failed: {err}");
            return 2;
        }

        if (sepIdx < 0 || sepIdx >= args.Length - 1)
        {
            Console.Error.WriteLine("Usage: locktier mcp-wrap --server <name> [--approve-schema-change] [--allow-git-host <host>] [--neural-mode block|audit|off] [--state-dir <dir>] -- <command> [args...]");
            Console.Error.WriteLine("   or: locktier mcp-wrap --verify-receipts [--state-dir <dir>]");
            return 1;
        }

        var childCmd = args[sepIdx + 1];
        var childArgs = args[(sepIdx + 2)..];
        var serverId = GetOptionValue(wrapperArgs, "--server") ?? Path.GetFileNameWithoutExtension(childCmd);
        var approveSchemaChange = wrapperArgs.Any(a => string.Equals(a, "--approve-schema-change", StringComparison.OrdinalIgnoreCase));

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        return await guard.RunStdioProxyAsync(serverId, childCmd, childArgs, approveSchemaChange, Console.Error, cts.Token, paymentPolicyPath: paymentPolicyPath);
    }

    private static async Task<int> RunNeuralCommandAsync(string[] args)
    {
        if (!NeuralCliArguments.TryParse(args, out var invocation, out var usageError))
        {
            if (invocation.Json)
            {
                Console.WriteLine(JsonSerializer.Serialize(new { ok = false, error = usageError }, PrettyJson));
            }
            else
            {
                Console.Error.WriteLine(usageError);
            }

            return 1;
        }

        var jsonMode = invocation.Json;
        var sub = invocation.Subcommand;
        var bundleOverride = invocation.BundleOverride;

        var store = new NeuralGuardSettingsStore();
        using var client = new NeuralGuardClient(store);
        var settings = store.Load();
        var modelDir = string.IsNullOrWhiteSpace(bundleOverride)
            ? client.ResolveModelDirectory(settings)
            : Path.GetFullPath(bundleOverride);
        var sidecarPath = client.ResolveSidecarBinary(settings);

        switch (sub)
        {
            case "verify":
            {
                var verified = NeuralModelVerifier.VerifyBundle(modelDir);
                if (jsonMode)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new
                    {
                        modelDir,
                        isValid = verified.IsValid,
                        modelVersion = verified.ModelVersion,
                        totalBytes = verified.TotalBytes,
                        summary = verified.Summary,
                    }, PrettyJson));
                }
                else
                {
                    Console.WriteLine(verified.IsValid
                        ? $"[OK] LockTier Neural bundle verified (ECDSA P-256 + SHA-256): v{verified.ModelVersion} ({verified.TotalBytes / 1_048_576.0:F2} MB) at {modelDir}"
                        : $"[FAIL] LockTier Neural bundle verification failed at {modelDir}: {verified.Summary}");
                }

                return verified.IsValid ? 0 : 2;
            }

            case "sync":
            {
                var (_, _, latestBaseUrl) = await client.CheckForModelUpdateAsync("0.0.0");
                var (ok, message, syncedDir) = await client.DownloadSignedBundleAsync(
                    baseUrlOverride: latestBaseUrl,
                    destinationDirectory: string.IsNullOrWhiteSpace(bundleOverride) ? null : modelDir);
                if (jsonMode)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new { ok, message, bundleDirectory = syncedDir }, PrettyJson));
                }
                else
                {
                    Console.WriteLine(ok ? $"[OK] {message}" : $"[FAIL] {message}");
                }

                return ok ? 0 : 1;
            }

            case "enable":
            {
                if (!store.Save(settings with { Enabled = true }))
                {
                    return ReportNeuralSaveFailure(jsonMode, settings.Enabled);
                }

                if (jsonMode)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new { enabled = true, autoSyncModel = settings.AutoSyncModel }, PrettyJson));
                }
                else
                {
                    Console.WriteLine("[OK] LockTier Neural AI enabled (persisted across restarts and updates).");
                }

                return 0;
            }

            case "disable":
            {
                if (NeuralGuardSettingsStore.IsMdmForceOnActive())
                {
                    const string lockedMsg = "Cannot disable LockTier Neural AI: Enterprise MDM policy (ForceNeuralGuardOn) locks it ON.";
                    if (jsonMode)
                    {
                        Console.WriteLine(JsonSerializer.Serialize(new { enabled = true, mdmLocked = true, error = lockedMsg }, PrettyJson));
                    }
                    else
                    {
                        Console.Error.WriteLine("[LOCKED] " + lockedMsg);
                    }

                    return 2;
                }

                var tamperLock = new LockTier.Core.HumanTamperLockStore();
                if (tamperLock.IsEnabled())
                {
                    var humanCode = invocation.HumanCode;
                    if (!tamperLock.AuthorizeSensitiveAction(humanCode))
                    {
                        const string humanLockedMsg = "Cannot disable LockTier Neural AI: Human Tamper Lock is enabled. Issue a 60s override code in the LockTier GUI and pass --human-code <code>.";
                        if (jsonMode)
                        {
                            Console.WriteLine(JsonSerializer.Serialize(new { enabled = true, humanTamperLocked = true, error = humanLockedMsg }, PrettyJson));
                        }
                        else
                        {
                            Console.Error.WriteLine("[LOCKED] " + humanLockedMsg);
                        }

                        return 2;
                    }
                }

                if (!store.Save(settings with { Enabled = false }))
                {
                    return ReportNeuralSaveFailure(jsonMode, settings.Enabled);
                }

                var sidecarStopped = NeuralGuardClient.TryStopRunningSidecarByDescriptor();
                if (jsonMode)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new { enabled = false, sidecarStopped }, PrettyJson));
                }
                else
                {
                    Console.WriteLine(sidecarStopped
                        ? "[OK] LockTier Neural AI disabled and running locktier-neurald sidecar stopped."
                        : "[OK] LockTier Neural AI disabled.");
                }

                return 0;
            }

            case "status":
            default:
            {
                var verified = NeuralModelVerifier.VerifyBundle(modelDir);
                var mdmLocked = NeuralGuardSettingsStore.IsMdmForceOnActive();
                if (jsonMode)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new
                    {
                        enabled = settings.Enabled,
                        edgeJudgeEnabled = settings.EdgeJudgeEnabled,
                        autoSyncModel = settings.AutoSyncModel,
                        communitySharingEnabled = settings.CommunitySharingEnabled,
                        mdmLocked,
                        sidecarFound = !string.IsNullOrWhiteSpace(sidecarPath),
                        sidecarPath = sidecarPath ?? string.Empty,
                        modelDir,
                        bundleValid = verified.IsValid,
                        modelVersion = verified.ModelVersion,
                        summary = verified.Summary,
                    }, PrettyJson));
                }
                else
                {
                    Console.WriteLine($"LockTier Neural AI: {(settings.Enabled ? "ON" : "OFF")}{(mdmLocked ? " (MDM LOCKED)" : "")}");
                    Console.WriteLine($"  Edge Neural Judge:       {(settings.EdgeJudgeEnabled ? "ON (opt-in)" : "OFF (default)")}");
                    Console.WriteLine($"  Auto-sync signed models: {(settings.AutoSyncModel ? "ON" : "OFF")}");
                    Console.WriteLine($"  Anonymous sharing:       {(settings.CommunitySharingEnabled ? "ON (opt-in)" : "OFF (default)")}");
                    Console.WriteLine($"  Sidecar binary:          {(string.IsNullOrWhiteSpace(sidecarPath) ? "not found" : sidecarPath)}");
                    Console.WriteLine($"  Model bundle:            {(verified.IsValid ? $"v{verified.ModelVersion} verified (ECDSA P-256)" : verified.Summary)}");
                }

                return 0;
            }
        }
    }

    private static int ReportNeuralSaveFailure(bool jsonMode, bool effectiveEnabled)
    {
        const string message = "Could not persist LockTier Neural AI settings (settings path is a symlink, reparse point, or not writable).";
        if (jsonMode)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { enabled = effectiveEnabled, error = message }, PrettyJson));
        }
        else
        {
            Console.Error.WriteLine("[FAIL] " + message);
        }

        return 1;
    }

    private static int RunTotalScanCommand(string[] args)
    {
        var jsonMode = args.Any(a => string.Equals(a, "--json", StringComparison.OrdinalIgnoreCase));

        var profile = InstallProfileStore.Load();
        var license = LockTierLicenseVerifier.LoadFromMachineOrEnvironment();
        var osAudit = OsHardeningAuditor.RunAuditWithScore();
        var shields = new RuntimeShieldsCatalog();
        var extGuard = new LocalExtensionGuard();
        var extFindings = extGuard.ScanInstalledExtensions(
            shields.GetMaliciousBrowserExtensionIds(),
            shields.GetMaliciousIdeExtensionMarkers(),
            isFlaggedByBloom: null);
        var mcpGuard = new LocalMcpAgentGuard();
        var mcpFindings = mcpGuard.ScanConfigs();

        var neuralStore = new NeuralGuardSettingsStore();
        using var neuralClient = new NeuralGuardClient(neuralStore);
        var neuralSettings = neuralStore.Load();
        var neuralModelDir = neuralClient.ResolveModelDirectory(neuralSettings);
        var neuralBundle = NeuralModelVerifier.VerifyBundle(neuralModelDir);

        var criticalFindings = new List<object>();
        var reviewFindings = new List<object>();
        var hardeningWarnings = new List<object>();

        foreach (var f in extFindings)
        {
            var entry = new { module = "Extensions", indicator = f.Indicator, severity = f.Severity, summary = CliOutputSanitizer.RedactUrls(f.Summary), path = f.ExtensionPath };
            if (string.Equals(f.Severity, "critical", StringComparison.OrdinalIgnoreCase))
            {
                criticalFindings.Add(entry);
            }
            else
            {
                reviewFindings.Add(entry);
            }
        }

        foreach (var f in mcpFindings)
        {
            var entry = new { module = "MCP Guard", indicator = f.Indicator, severity = f.Severity, summary = CliOutputSanitizer.RedactUrls(f.Summary), path = f.ConfigPath };
            if (string.Equals(f.Severity, "critical", StringComparison.OrdinalIgnoreCase))
            {
                criticalFindings.Add(entry);
            }
            else
            {
                reviewFindings.Add(entry);
            }
        }

        foreach (var check in osAudit.Checks.Where(c => !string.Equals(c.Status, "PASS", StringComparison.OrdinalIgnoreCase)))
        {
            hardeningWarnings.Add(new { id = check.Id, title = check.Title, status = check.Status, detail = check.Detail, canApplyFix = check.CanAutoRemediate });
        }

        if (jsonMode)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                profile = profile.Profile,
                edition = license.IsValid ? $"Enterprise ({license.Tier})" : "Community (GPL-3.0)",
                osHardeningScore = osAudit.ScorePercent,
                neural = new
                {
                    enabled = neuralSettings.Enabled,
                    autoSyncModel = neuralSettings.AutoSyncModel,
                    bundleValid = neuralBundle.IsValid,
                    modelVersion = neuralBundle.ModelVersion,
                },
                counts = new
                {
                    critical = criticalFindings.Count,
                    hardeningWarnings = hardeningWarnings.Count,
                    reviewAdvisories = reviewFindings.Count,
                },
                threats = criticalFindings,
                hardening = hardeningWarnings,
                review = reviewFindings,
            }, PrettyJson));
        }
        else
        {
            Console.WriteLine($"LockTier Total Scan · Profile: {profile.DisplayName} · Edition: {(license.IsValid ? $"Enterprise ({license.Organization})" : "Community")}");
            Console.WriteLine($"  Threats (CRITICAL):     {criticalFindings.Count}");
            Console.WriteLine($"  OS Hardening Warnings:  {hardeningWarnings.Count} (Posture score: {osAudit.ScorePercent}%)");
            Console.WriteLine($"  Review Advisories:      {reviewFindings.Count}");
            Console.WriteLine($"  LockTier Neural AI:     {(neuralSettings.Enabled ? "ON" : "OFF")} · Bundle: {(neuralBundle.IsValid ? $"v{neuralBundle.ModelVersion} verified" : "not downloaded / unverified")}");
            if (criticalFindings.Count == 0 && hardeningWarnings.Count == 0)
            {
                Console.WriteLine("[ALL CLEAR] No critical threats or OS hardening warnings detected.");
            }
        }

        return (criticalFindings.Count > 0 || hardeningWarnings.Count > 0) ? 2 : 0;
    }

    internal static async Task<int> RunVerifyCommandAsync(
        string[] args,
        string? attestationKeyDirectoryOverride = null)
    {
        var local = false;
        var sign = false;
        var jsonOut = false;
        var format = "text";
        string? outPath = null;

        for (var i = 0; i < args.Length; i++)
        {
            var token = args[i];
            switch (token)
            {
                case "-h":
                case "--help":
                    Console.WriteLine("""
                        Usage:
                          locktier verify --local [--sign] [--out <report.json>] [--json|--format md]

                        Runs a 100% local, zero-harm, zero-network purple-team self-verification suite across
                        LockTier's defense layers (DNS, Runtime Shields, Loopback Gateway DLP/Sinkhole,
                        Agent Guard/mcp-wrap, in-memory Clipboard, Secret Vault, Neural AI, OS Sandbox & ETW Recon).

                        Exit codes:
                          0  = All executed checks passed (0 FAIL; WARN/SKIP allowed)
                          2  = One or more checks FAILED
                          64 = CLI argument / path safety error
                        """);
                    return 0;
                case "--local":
                    local = true;
                    break;
                case "--sign":
                    sign = true;
                    break;
                case "--json":
                case "-j":
                    jsonOut = true;
                    format = "json";
                    break;
                case "--format":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("[ERROR] Missing value for --format (expected 'md', 'json', or 'text').");
                        return 64;
                    }

                    format = args[++i].Trim().ToLowerInvariant();
                    if (format is not ("md" or "markdown" or "json" or "text"))
                    {
                        Console.Error.WriteLine($"[ERROR] Unsupported --format '{format}'. Expected 'md', 'json', or 'text'.");
                        return 64;
                    }

                    if (format == "json")
                    {
                        jsonOut = true;
                    }

                    break;
                case "--out":
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                    {
                        Console.Error.WriteLine("[ERROR] Missing or empty file path for --out.");
                        return 64;
                    }

                    outPath = args[++i];
                    break;
                default:
                    Console.Error.WriteLine($"[ERROR] Unknown option '{token}'. Usage: locktier verify --local [--sign] [--out <report.json>] [--json|--format md]");
                    return 64;
            }
        }

        if (!local)
        {
            Console.Error.WriteLine("[ERROR] Missing required flag '--local'. Usage: locktier verify --local [--sign] [--out <report.json>] [--json|--format md]");
            return 64;
        }

        string? validatedOutPath = null;
        if (outPath is not null)
        {
            if (!ExternalReportAttester.TryValidateSafePath(outPath, mustExist: false, out var safeOut, out var outErr))
            {
                Console.Error.WriteLine($"[ERROR] Unsafe --out path: {outErr}");
                return 64;
            }

            validatedOutPath = safeOut;
        }

        PurpleTeamVerificationReport report;
        try
        {
            report = await LocalPurpleTeamVerifier.RunLocalAsync(
                sign: sign,
                attestationKeyDirectory: attestationKeyDirectoryOverride).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or InvalidDataException)
        {
            Console.Error.WriteLine($"[ERROR] Local verification failed: {ex.Message}");
            return 2;
        }

        var reportJson = LocalPurpleTeamVerifier.SerializeJson(report);

        if (!string.IsNullOrWhiteSpace(validatedOutPath))
        {
            if (!TryWriteSafeUtf8File(validatedOutPath, reportJson, out var writeErr))
            {
                Console.Error.WriteLine($"[ERROR] Could not write --out file: {writeErr}");
                return 64;
            }
        }

        if (jsonOut)
        {
            Console.WriteLine(reportJson);
        }
        else if (format is "md" or "markdown")
        {
            Console.WriteLine(LocalPurpleTeamVerifier.FormatScorecardMarkdown(report));
        }
        else
        {
            Console.WriteLine(LocalPurpleTeamVerifier.FormatScorecardText(report));
        }

        return report.Payload.Failed > 0 ? 2 : 0;
    }

    internal static int RunAttestCommand(
        string[] args,
        string? attestationKeyDirectoryOverride = null)
    {
        string? sarifPath = null;
        string? garakPath = null;
        string? verifyPath = null;
        string? reportPath = null;
        string? outPath = null;
        string? expectedKeySha256 = null;
        var includeExcerpts = false;
        var jsonOut = false;

        for (var i = 0; i < args.Length; i++)
        {
            var token = args[i];
            switch (token)
            {
                case "-h":
                case "--help":
                    Console.WriteLine("""
                        Usage:
                          locktier attest --import-sarif <file.sarif> [--out <attestation.json>] [--include-excerpts] [--json]
                          locktier attest --import-garak <report.jsonl> [--out <attestation.json>] [--include-excerpts] [--json]
                          locktier attest --verify <attestation.json> [--report <original-file>] [--expected-key-sha256 <hex>] [--json]

                        Imports external SARIF v2.1.0 or NVIDIA garak JSONL reports under strict 25 MiB and
                        path-safety invariants, redacts secrets/excerpts by default, and signs an offline-verifiable
                        ECDSA P-256 attestation envelope.

                        Exit codes:
                          0  = Attestation created or verified
                          2  = Malformed report or signature/hash verification failed
                          64 = CLI argument, path safety, or 25 MiB size cap error
                        """);
                    return 0;
                case "--import-sarif":
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                    {
                        Console.Error.WriteLine("[ERROR] Missing or empty file path for --import-sarif.");
                        return 64;
                    }

                    sarifPath = args[++i];
                    break;
                case "--import-garak":
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                    {
                        Console.Error.WriteLine("[ERROR] Missing or empty file path for --import-garak.");
                        return 64;
                    }

                    garakPath = args[++i];
                    break;
                case "--verify":
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                    {
                        Console.Error.WriteLine("[ERROR] Missing or empty file path for --verify.");
                        return 64;
                    }

                    verifyPath = args[++i];
                    break;
                case "--report":
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                    {
                        Console.Error.WriteLine("[ERROR] Missing or empty file path for --report.");
                        return 64;
                    }

                    reportPath = args[++i];
                    break;
                case "--out":
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                    {
                        Console.Error.WriteLine("[ERROR] Missing or empty file path for --out.");
                        return 64;
                    }

                    outPath = args[++i];
                    break;
                case "--expected-key-sha256":
                    if (i + 1 >= args.Length || string.IsNullOrWhiteSpace(args[i + 1]))
                    {
                        Console.Error.WriteLine("[ERROR] Missing or empty value for --expected-key-sha256.");
                        return 64;
                    }

                    var rawExpectedHex = args[++i].Trim();
                    if (rawExpectedHex.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
                    {
                        rawExpectedHex = rawExpectedHex["sha256:".Length..].Trim();
                    }

                    if (rawExpectedHex.Length != 64 || !rawExpectedHex.All(char.IsAsciiHexDigit))
                    {
                        Console.Error.WriteLine("[ERROR] Invalid --expected-key-sha256 value: expected a 64-character SHA-256 hex fingerprint.");
                        return 64;
                    }

                    expectedKeySha256 = rawExpectedHex.ToLowerInvariant();
                    break;
                case "--include-excerpts":
                    includeExcerpts = true;
                    break;
                case "--json":
                case "-j":
                    jsonOut = true;
                    break;
                default:
                    Console.Error.WriteLine($"[ERROR] Unknown option '{token}'. Run 'locktier attest --help' for usage.");
                    return 64;
            }
        }

        var modeCount = (sarifPath is not null ? 1 : 0) +
                        (garakPath is not null ? 1 : 0) +
                        (verifyPath is not null ? 1 : 0);
        if (modeCount != 1)
        {
            Console.Error.WriteLine("[ERROR] Specify exactly one of --import-sarif, --import-garak, or --verify.");
            return 64;
        }

        if (verifyPath is not null)
        {
            var verifyResult = ExternalReportAttester.VerifyAttestationFile(verifyPath, reportPath, expectedKeySha256);

            if (jsonOut)
            {
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    verified = verifyResult.Verified,
                    detail = verifyResult.Detail,
                    payloadSha256 = verifyResult.PayloadSha256,
                    publicKeyFingerprintSha256 = verifyResult.PublicKeyFingerprintSha256,
                    originalReportMatched = verifyResult.OriginalReportMatched,
                }, PrettyJson));
            }
            else if (verifyResult.Verified)
            {
                Console.WriteLine($"[VERIFIED] {verifyResult.Detail}");
            }
            else
            {
                Console.Error.WriteLine($"[FAILED] {verifyResult.Detail}");
            }

            return verifyResult.ExitCode;
        }

        string? validatedOutPath = null;
        if (!string.IsNullOrWhiteSpace(outPath))
        {
            if (!ExternalReportAttester.TryValidateSafePath(outPath, mustExist: false, out var safeOut, out var outErr))
            {
                Console.Error.WriteLine($"[ERROR] Unsafe --out path: {outErr}");
                return 64;
            }

            validatedOutPath = safeOut;
        }

        var importResult = sarifPath is not null
            ? ExternalReportAttester.ImportSarifFile(sarifPath, includeExcerpts, attestationKeyDirectoryOverride)
            : ExternalReportAttester.ImportGarakFile(garakPath!, includeExcerpts, attestationKeyDirectoryOverride);

        if (!importResult.Succeeded || importResult.Envelope is null)
        {
            Console.Error.WriteLine($"[ERROR] {importResult.Message}");
            return importResult.ExitCode;
        }

        var envelopeJson = ExternalReportAttester.SerializeJson(importResult.Envelope);
        if (!string.IsNullOrWhiteSpace(validatedOutPath))
        {
            if (!TryWriteSafeUtf8File(validatedOutPath, envelopeJson, out var writeErr))
            {
                Console.Error.WriteLine($"[ERROR] Could not write --out file: {writeErr}");
                return 64;
            }
        }

        if (jsonOut)
        {
            Console.WriteLine(envelopeJson);
        }
        else
        {
            var p = importResult.Envelope.Payload;
            Console.WriteLine($"[ATTESTED] {importResult.Message}");
            Console.WriteLine($"  Format:      {p.SourceFormat}");
            Console.WriteLine($"  Source SHA:  {p.SourceSha256}");
            Console.WriteLine($"  EU AI Act:   {string.Join(", ", p.ComplianceMapping.EuAiActArticles)}");
            Console.WriteLine($"  OWASP:       {(p.ComplianceMapping.OwaspCategories.Count > 0 ? string.Join(", ", p.ComplianceMapping.OwaspCategories) : "None")}");
            Console.WriteLine($"  Signer Key:  sha256:{importResult.Envelope.Signature.PublicKeySha256}");
            if (!string.IsNullOrWhiteSpace(validatedOutPath))
            {
                Console.WriteLine($"  Written To:  {validatedOutPath}");
            }
        }

        return 0;
    }

    private static bool TryWriteSafeUtf8File(string fullPath, string content, out string error)
    {
        error = string.Empty;
        string? tmpPath = null;
        try
        {
            if (StorageSafety.IsReparsePointInPath(fullPath))
            {
                error = "Refused to write through a symlink/reparse path.";
                return false;
            }

            var dir = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    error = "Refused to write into a symlinked directory.";
                    return false;
                }

                Directory.CreateDirectory(dir);
            }

            if (StorageSafety.IsReparsePointInPath(fullPath))
            {
                error = "Refused to write through a symlink/reparse path.";
                return false;
            }

            tmpPath = $"{fullPath}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmpPath, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tmpPath, fullPath, overwrite: true);
            tmpPath = null;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = ex.Message;
            return false;
        }
        finally
        {
            if (tmpPath is not null)
            {
                try
                {
                    if (File.Exists(tmpPath))
                    {
                        File.Delete(tmpPath);
                    }
                }
                catch
                {
                }
            }
        }
    }

    private static int RunDiagnosticsCommand(string[] args)
    {
        var lastN = 20;
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (arg is "-h" or "--help")
            {
                Console.WriteLine("""
                    Usage:
                      locktier diagnostics [--redact] [--last <N>]

                    Prints a single paste-ready, strictly redacted JSON diagnostics report to stdout.
                    Options:
                      --redact        Always enabled (default: true); strips all user paths, usernames, commands, and secrets.
                      --last <N>      Number of recent non-sensitive hook evidence entries to include (default: 20, range: 1..200).
                    """);
                return 0;
            }

            if (string.Equals(arg, "--redact", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (string.Equals(arg, "--last", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length || !int.TryParse(args[i + 1], NumberStyles.Integer, CultureInfo.InvariantCulture, out lastN))
                {
                    Console.Error.WriteLine("[ERROR] --last requires an integer value (1..200). Usage: locktier diagnostics [--redact] [--last <N>]");
                    return 1;
                }

                i++;
                continue;
            }

            if (arg.StartsWith("--last=", StringComparison.OrdinalIgnoreCase))
            {
                var raw = arg["--last=".Length..];
                if (!int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out lastN))
                {
                    Console.Error.WriteLine("[ERROR] --last requires an integer value (1..200). Usage: locktier diagnostics [--redact] [--last <N>]");
                    return 1;
                }

                continue;
            }

            Console.Error.WriteLine($"[ERROR] Unknown option for diagnostics: '{arg}'. Usage: locktier diagnostics [--redact] [--last <N>]");
            return 1;
        }

        var dataDir = RedactedDiagnosticsReport.GetDefaultDataDirectory();
        Console.WriteLine(RedactedDiagnosticsReport.BuildRedactedDiagnosticsJson(dataDir, lastN));
        return 0;
    }

    private static bool IsAllowedRelayUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || !Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            return false;
        }

        if (string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) && uri.IsLoopback;
    }

    private static async Task<byte[]> ReadBoundedBytesAsync(HttpContent content, int maxBytes)
    {
        if (content.Headers.ContentLength is > 0 && content.Headers.ContentLength.Value > maxBytes)
        {
            throw new InvalidDataException($"HTTP response exceeds {maxBytes} byte limit.");
        }

        await using var stream = await content.ReadAsStreamAsync().ConfigureAwait(false);
        using var ms = new MemoryStream();
        var buffer = new byte[16384];
        int read;
        while ((read = await stream.ReadAsync(buffer).ConfigureAwait(false)) > 0)
        {
            if (ms.Length + read > maxBytes)
            {
                throw new InvalidDataException($"HTTP response exceeded {maxBytes} byte limit.");
            }

            ms.Write(buffer, 0, read);
        }

        return ms.ToArray();
    }

    private static async Task<string> ReadBoundedStringAsync(HttpContent content, int maxBytes) =>
        Encoding.UTF8.GetString(await ReadBoundedBytesAsync(content, maxBytes).ConfigureAwait(false));

    private static HttpClient CreateHttpClient()
    {
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
        var http = new HttpClient(handler, disposeHandler: true) { Timeout = TimeSpan.FromSeconds(10) };
        var version = ResolveVersion();
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"LockTier-CLI/{version}");
        // Privacy guarantee: never send client-presence headers unless the user explicitly opted into Community Sharing.
        if (!LockTier.Contracts.StrictOfflineGate.IsActive() && ThreatSharingConsent.IsCommunitySharingEnabled(isEnterpriseLicensed: false))
        {
            http.DefaultRequestHeaders.TryAddWithoutValidation("X-Client-App", "locktier-cli");
        }
        return http;
    }

    private static string EscapeMarkdownTableCell(string? value, bool insideCodeSpan = false)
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

    private static string? GetOptionValue(string[] args, string flag)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }
        return null;
    }

    private static string? GetFirstPositionalArg(string[] args, HashSet<string> valueTakingOptions)
    {
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (valueTakingOptions.Contains(arg))
            {
                i++;
                continue;
            }

            if (arg.StartsWith('-'))
            {
                continue;
            }

            return arg;
        }

        return null;
    }
}

/// <summary>Validated arguments for <c>locktier neural</c>, independent of option ordering.</summary>
public sealed record NeuralCliInvocation(string Subcommand, bool Json, string? BundleOverride, string? HumanCode = null);

/// <summary>Strict parser for <c>locktier neural [status|verify|sync|enable|disable] [--bundle &lt;dir&gt;] [--human-code &lt;code&gt;] [--json]</c>.</summary>
public static class NeuralCliArguments
{
    private const string Usage = "Usage: locktier neural <status|verify|sync|enable|disable> [--bundle <dir>] [--human-code <code>] [--json]";

    private static readonly HashSet<string> Subcommands = new(StringComparer.Ordinal)
    {
        "status",
        "verify",
        "sync",
        "enable",
        "disable",
    };

    public static bool TryParse(string[] args, out NeuralCliInvocation invocation, out string? error)
    {
        ArgumentNullException.ThrowIfNull(args);
        var json = args.Any(a => string.Equals(a, "--json", StringComparison.OrdinalIgnoreCase));
        string? bundle = null;
        string? humanCode = null;
        string? subcommand = null;

        static NeuralCliInvocation Result(string? subcommand, bool json, string? bundle, string? humanCode) =>
            new(subcommand ?? "status", json, bundle, humanCode);

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (string.Equals(arg, "--json", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            else if (string.Equals(arg, "--bundle", StringComparison.OrdinalIgnoreCase))
            {
                var value = i + 1 < args.Length ? args[i + 1] : null;
                if (string.IsNullOrWhiteSpace(value) || value.StartsWith('-'))
                {
                    invocation = Result(subcommand, json, bundle, humanCode);
                    error = $"--bundle requires a directory path. {Usage}";
                    return false;
                }

                bundle = value;
                i++;
            }
            else if (arg.StartsWith("--bundle=", StringComparison.OrdinalIgnoreCase))
            {
                bundle = arg["--bundle=".Length..];
                if (string.IsNullOrWhiteSpace(bundle))
                {
                    invocation = Result(subcommand, json, bundle, humanCode);
                    error = $"--bundle requires a directory path. {Usage}";
                    return false;
                }
            }
            else if (string.Equals(arg, "--human-code", StringComparison.OrdinalIgnoreCase))
            {
                var value = i + 1 < args.Length ? args[i + 1] : null;
                if (string.IsNullOrWhiteSpace(value) || value.StartsWith('-'))
                {
                    invocation = Result(subcommand, json, bundle, humanCode);
                    error = $"--human-code requires an override code. {Usage}";
                    return false;
                }

                humanCode = value.Trim();
                i++;
            }
            else if (arg.StartsWith("--human-code=", StringComparison.OrdinalIgnoreCase))
            {
                humanCode = arg["--human-code=".Length..].Trim();
                if (string.IsNullOrWhiteSpace(humanCode))
                {
                    invocation = Result(subcommand, json, bundle, humanCode);
                    error = $"--human-code requires an override code. {Usage}";
                    return false;
                }
            }
            else if (arg.StartsWith('-'))
            {
                invocation = Result(subcommand, json, bundle, humanCode);
                error = $"Unknown neural option: {arg}. {Usage}";
                return false;
            }
            else if (subcommand is null)
            {
                var candidate = arg.Trim().ToLowerInvariant();
                if (!Subcommands.Contains(candidate))
                {
                    invocation = Result(null, json, bundle, humanCode);
                    error = $"Unknown neural subcommand: {arg}. {Usage}";
                    return false;
                }

                subcommand = candidate;
            }
            else
            {
                invocation = Result(subcommand, json, bundle, humanCode);
                error = $"Unexpected neural argument: {arg}. {Usage}";
                return false;
            }
        }

        var resolvedSub = subcommand ?? "status";
        if (!string.IsNullOrWhiteSpace(humanCode) && !string.Equals(resolvedSub, "disable", StringComparison.Ordinal))
        {
            invocation = Result(resolvedSub, json, bundle, humanCode);
            error = $"--human-code is only valid with 'locktier neural disable'. {Usage}";
            return false;
        }

        invocation = Result(resolvedSub, json, bundle, humanCode);
        error = null;
        return true;
    }
}

/// <summary>Redacts URL credentials, paths, queries, and fragments before findings are printed by the CLI.</summary>
public static class CliOutputSanitizer
{
    public static bool IsHighEntropyAuthToken(string? token)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return false;
        }

        var trimmed = token.Trim();
        if (trimmed.Length < 32)
        {
            return false;
        }

        var distinct = new HashSet<char>(trimmed);
        return distinct.Count >= 12;
    }
    private static readonly TimeSpan CliRedactionTimeout = TimeSpan.FromMilliseconds(250);

    private static readonly Regex InlineUrlPattern = new(
        "\\bhttps?://[^\\s\"'<>()]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        CliRedactionTimeout);

    public static string RedactUrls(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text ?? string.Empty;
        }

        try
        {
            return InlineUrlPattern.Replace(text, static match =>
            {
                var raw = match.Value;
                var trimmed = raw.TrimEnd('.', ',', ';', ':');
                var suffix = raw[trimmed.Length..];
                if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) || string.IsNullOrEmpty(uri.Host))
                {
                    return "<redacted-url>" + suffix;
                }

                var builder = new StringBuilder();
                builder.Append(uri.Scheme).Append("://").Append(uri.Host);
                if (!uri.IsDefaultPort)
                {
                    builder.Append(':').Append(uri.Port.ToString(CultureInfo.InvariantCulture));
                }

                if (!string.IsNullOrEmpty(uri.AbsolutePath) && uri.AbsolutePath != "/")
                {
                    builder.Append("/...");
                }

                if (!string.IsNullOrEmpty(uri.Query))
                {
                    builder.Append("?...");
                }

                if (!string.IsNullOrEmpty(uri.Fragment))
                {
                    builder.Append("#...");
                }

                return builder.ToString() + suffix;
            });
        }
        catch (RegexMatchTimeoutException)
        {
            return "<REDACTED>";
        }
    }
}

/// <summary>Builds a strictly redacted, paste-ready JSON diagnostics report for bug reports and support.</summary>
public static class RedactedDiagnosticsReport
{
    private static readonly TimeSpan DiagnosticsRegexTimeout = TimeSpan.FromMilliseconds(250);

    private static readonly JsonSerializerOptions ReportJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private static readonly Regex SecretPattern = new(
        @"(?i)\b(token|secret|password|passwd|api[_-]?key|authorization)\b\s*[:=]\s*(""[^""]*""|'[^']*'|[^\s,}\]]+)",
        RegexOptions.Compiled,
        DiagnosticsRegexTimeout);

    private static readonly Regex BearerPattern = new(
        @"(?i)\bBearer\s+[A-Za-z0-9._~+/\-]+=*",
        RegexOptions.Compiled,
        DiagnosticsRegexTimeout);

    private static readonly Regex LongHexPattern = new(
        @"\b[A-Fa-f0-9]{32,}\b",
        RegexOptions.Compiled,
        DiagnosticsRegexTimeout);

    private static readonly Regex WindowsUserPathPattern = new(
        @"(?i)\b([A-Za-z]:)[\\/]Users[\\/]([^\\/\s""'`,;}\]]+)",
        RegexOptions.Compiled,
        DiagnosticsRegexTimeout);

    private static readonly Regex MacUserPathPattern = new(
        @"(?<![A-Za-z0-9_:\\/])/Users/([^\\/\s""'`,;}\]]+)",
        RegexOptions.Compiled,
        DiagnosticsRegexTimeout);

    private static readonly Regex LinuxHomePathPattern = new(
        @"(?<![A-Za-z0-9_:\\/])/home/([^\\/\s""'`,;}\]]+)",
        RegexOptions.Compiled,
        DiagnosticsRegexTimeout);

    public static string GetDefaultDataDirectory()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        return Path.Combine(baseDir, "LockTier");
    }

    public static string BuildRedactedDiagnosticsJson(string dataDir, int lastN = 20)
    {
        var clampedLast = Math.Clamp(lastN, 1, 200);
        var version = ResolveVersion();
        var os = $"{RuntimeInformation.OSDescription.Trim()} ({RuntimeInformation.OSArchitecture})";
        var guardMode = ReadGuardMode(dataDir);
        var neuralGuard = ReadNeuralGuardSummary(dataDir);

        var evidencePath = Path.Combine(dataDir, "agent-evidence.jsonl");
        var store = new AgentEvidenceStore(evidencePath);
        var recentEvents = store.ReadRecent(clampedLast);

        var recentEvidence = recentEvents.Select(ev => new
        {
            timestampUtc = ev.Timestamp == DateTimeOffset.MinValue
                ? string.Empty
                : ev.Timestamp.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
            framework = SanitizeSafeField(ev.Framework, 48),
            eventType = SanitizeSafeField(ev.EventType, 48),
            tool = SanitizeSafeField(ev.Tool, 64),
            decision = SanitizeSafeField(ev.Decision, 32),
            guardStatus = SanitizeSafeField(ev.GuardStatus, 32),
            durationMs = ev.DurationMs,
            errorCode = SanitizeSafeField(ev.ErrorCode, 64),
            channel = SanitizeSafeField(string.IsNullOrWhiteSpace(ev.Channel) ? ev.EffectiveChannel : ev.Channel, 48),
            neuralFamily = SanitizeSafeField(ev.NeuralFamily, 64),
            neuralConfidence = ev.NeuralConfidence,
            wrapperKind = SanitizeSafeField(ev.WrapperKind, 32),
            checkStage = SanitizeSafeField(ev.CheckStage, 64),
            triggerFlags = ev.TriggerFlags
                .Select(flag => SanitizeSafeField(flag, 48))
                .Where(flag => !string.IsNullOrEmpty(flag))
                .Take(16)
                .ToArray(),
        }).ToArray();

        var report = new
        {
            locktierVersion = version,
            os,
            guardMode,
            neuralGuard,
            recentEvidence,
        };

        return JsonSerializer.Serialize(report, ReportJsonOptions);
    }

    private static string ResolveVersion()
    {
        var assembly = typeof(Program).Assembly;
        var infoVer = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoVer))
        {
            var plusIdx = infoVer.IndexOf('+');
            return plusIdx > 0 ? infoVer[..plusIdx] : infoVer;
        }

        var fileVer = assembly.GetCustomAttribute<AssemblyFileVersionAttribute>()?.Version;
        if (!string.IsNullOrWhiteSpace(fileVer))
        {
            return fileVer;
        }

        return assembly.GetName().Version?.ToString(3) ?? "1.0.0";
    }

    private const int MaxDiagnosticsFileBytes = 64 * 1024;

    private static string ReadGuardMode(string dataDir)
    {
        try
        {
            var modePath = Path.Combine(dataDir, "agent-guard-mode.txt");
            if (!File.Exists(modePath) || LockTier.Presentation.StorageSafety.IsReparsePointInPath(modePath))
            {
                return "block";
            }

            var raw = LockTier.Presentation.StorageSafety.ReadTextBounded(modePath, MaxDiagnosticsFileBytes).Trim().ToLowerInvariant();
            return raw is "block" or "audit" or "monitor" or "off" ? raw : "block";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return "block";
        }
    }

    private static object ReadNeuralGuardSummary(string dataDir)
    {
        var defaults = new NeuralGuardSettings();
        var enabled = defaults.Enabled;
        var preExecEnabled = defaults.PreExecutionAgentGuardEnabled;
        var preExecMode = defaults.PreExecutionMode;
        var edgeJudgeEnabled = defaults.EdgeJudgeEnabled;

        try
        {
            var settingsPath = Path.Combine(dataDir, "neural-guard-settings.json");
            if (File.Exists(settingsPath) && !LockTier.Presentation.StorageSafety.IsReparsePointInPath(settingsPath))
            {
                using var doc = JsonDocument.Parse(LockTier.Presentation.StorageSafety.ReadTextBounded(settingsPath, MaxDiagnosticsFileBytes));
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    var root = doc.RootElement;
                    if (root.TryGetProperty("enabled", out var en) && en.ValueKind is JsonValueKind.True or JsonValueKind.False)
                    {
                        enabled = en.GetBoolean();
                    }

                    if (root.TryGetProperty("preExecutionAgentGuardEnabled", out var pe) && pe.ValueKind is JsonValueKind.True or JsonValueKind.False)
                    {
                        preExecEnabled = pe.GetBoolean();
                    }

                    if (root.TryGetProperty("preExecutionMode", out var pm) && pm.ValueKind == JsonValueKind.String)
                    {
                        var mode = pm.GetString()?.Trim().ToLowerInvariant();
                        if (mode is "block" or "audit" or "off")
                        {
                            preExecMode = mode;
                        }
                    }

                    if (root.TryGetProperty("edgeJudgeEnabled", out var ej) && ej.ValueKind is JsonValueKind.True or JsonValueKind.False)
                    {
                        edgeJudgeEnabled = ej.GetBoolean();
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
        }

        var modelVersion = ReadInstalledModelVersion(dataDir);

        return new
        {
            enabled,
            preExecutionAgentGuardEnabled = preExecEnabled,
            preExecutionMode = preExecMode,
            edgeJudgeEnabled,
            modelVersion,
        };
    }

    private static string ReadInstalledModelVersion(string dataDir)
    {
        string[] candidates =
        [
            Path.Combine(dataDir, "models", "neural-guard", "manifest.json"),
            Path.Combine(dataDir, "manifest.json"),
        ];

        foreach (var manifestPath in candidates)
        {
            try
            {
                if (!File.Exists(manifestPath) || LockTier.Presentation.StorageSafety.IsReparsePointInPath(manifestPath))
                {
                    continue;
                }

                using var doc = JsonDocument.Parse(LockTier.Presentation.StorageSafety.ReadTextBounded(manifestPath, MaxDiagnosticsFileBytes));
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                var root = doc.RootElement;
                if (root.TryGetProperty("payload", out var payload) &&
                    payload.ValueKind == JsonValueKind.Object)
                {
                    if (payload.TryGetProperty("modelVersion", out var pmv) && pmv.ValueKind == JsonValueKind.String)
                    {
                        var v = SanitizeSafeField(pmv.GetString(), 48);
                        if (!string.IsNullOrEmpty(v))
                        {
                            return v;
                        }
                    }

                    if (payload.TryGetProperty("version", out var pver) && pver.ValueKind == JsonValueKind.String)
                    {
                        var v = SanitizeSafeField(pver.GetString(), 48);
                        if (!string.IsNullOrEmpty(v))
                        {
                            return v;
                        }
                    }
                }

                if (root.TryGetProperty("modelVersion", out var mv) && mv.ValueKind == JsonValueKind.String)
                {
                    var v = SanitizeSafeField(mv.GetString(), 48);
                    if (!string.IsNullOrEmpty(v))
                    {
                        return v;
                    }
                }

                if (root.TryGetProperty("version", out var ver) && ver.ValueKind == JsonValueKind.String)
                {
                    var v = SanitizeSafeField(ver.GetString(), 48);
                    if (!string.IsNullOrEmpty(v))
                    {
                        return v;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
            }
        }

        return string.Empty;
    }

    private static string SanitizeSafeField(string? value, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        var sanitized = value.Trim();
        sanitized = SecretPattern.Replace(sanitized, "$1=[redacted]");
        sanitized = BearerPattern.Replace(sanitized, "Bearer [redacted]");
        sanitized = LongHexPattern.Replace(sanitized, "[redacted-hex]");
        sanitized = WindowsUserPathPattern.Replace(sanitized, @"$1\Users\<USER>");
        sanitized = MacUserPathPattern.Replace(sanitized, "/Users/<USER>");
        sanitized = LinuxHomePathPattern.Replace(sanitized, "/home/<USER>");
        return sanitized.Length <= maxLength ? sanitized : sanitized[..maxLength];
    }
}
