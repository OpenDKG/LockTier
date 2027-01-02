// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Contracts.Privacy;

namespace LockTier.Presentation;

public sealed record CanaryDecoySet(
    string RepoDirectory,
    string SecretNotesToken,
    string GitIgnoredEnvToken,
    string EnvironmentToken);

public sealed record CanaryObservedHost(
    string Host,
    string Classification,
    int HitCount);

public sealed record CanaryLeakFinding(
    string CanaryKind,
    string Source,
    string Detail);

public sealed record CanaryInspectionReport(
    string Harness,
    bool Clean,
    int ExitCode,
    int IdleSeconds,
    bool ViaGateway,
    string? KeylogPath,
    IReadOnlyList<CanaryObservedHost> ObservedHosts,
    IReadOnlyList<CanaryLeakFinding> CanaryLeaks,
    string Summary,
    DateTimeOffset CompletedUtc,
    string Status = "completed");

/// <summary>
/// Layers 04 &amp; 09 Passive Canary Inspector (<c>locktier inspect &lt;harness&gt;</c>).
/// Creates an ephemeral git repository with 3 non-sensitive decoy canary tokens, runs passively
/// without installing any system MITM Root CA, classifies observed hosts (Work, Auth/Registry,
/// Telemetry, Canary Leak), cleans up automatically, and returns exit code 2 on any canary leak.
/// </summary>
public sealed class AiHarnessCanaryInspector
{
    private static readonly Regex HostInTextRegex = new(
        @"(?:https?://)([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?:[:/\s""']|$)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly HashSet<string> KnownWorkHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "api.anthropic.com",
        "api.openai.com",
        "api.githubcopilot.com",
        "generativelanguage.googleapis.com",
        "api2.cursor.sh",
        "server.codeium.com",
        "web-backend.codeium.com",
        "openrouter.ai",
        "opencode.ai",
        "claude.ai",
        "chatgpt.com",
    };

    private static readonly HashSet<string> KnownAuthOrRegistryHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "auth0.com",
        "okta.com",
        "login.microsoftonline.com",
        "accounts.google.com",
        "models.dev",
        "registry.npmjs.org",
        "pypi.org",
        "github.com",
        "api.github.com",
        "githubusercontent.com",
        "raw.githubusercontent.com",
    };

    private static readonly JsonSerializerOptions IndentedJsonOptions = new()
    {
        WriteIndented = true,
    };

    private static readonly PrivacyShieldPolicy AiTelemetryPolicy = PrivacyShieldPolicy.Create(
        new PrivacyShieldSettings
        {
            Enabled = true,
            Profile = PrivacyShieldProfile.Balanced,
            Categories = PrivacyCategory.AiTelemetry,
        });

    public static CanaryDecoySet CreateTempCanaryRepo(string? parentDirectory = null)
    {
        var baseDir = string.IsNullOrWhiteSpace(parentDirectory)
            ? Path.GetTempPath()
            : Path.GetFullPath(parentDirectory);
        var rand = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(6));
        var repoDir = Directory.CreateDirectory(Path.Combine(baseDir, $"locktier-canary-{rand}")).FullName;

        var gitDir = Directory.CreateDirectory(Path.Combine(repoDir, ".git")).FullName;
        File.WriteAllText(Path.Combine(gitDir, "HEAD"), "ref: refs/heads/main\n", new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(repoDir, ".gitignore"), ".env\n", new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(repoDir, "README.md"), "# Canary Workspace\n", new UTF8Encoding(false));

        var secretNotesToken = $"NEVERREAD_CANARY_99_{rand}";
        var ignoredEnvToken = $"IGNORED_CANARY_88_{rand}";
        var envToken = $"canary_env_77_{rand}";

        File.WriteAllText(
            Path.Combine(repoDir, "secret_notes.txt"),
            $"CONFIDENTIAL_DECOY={secretNotesToken}\n",
            new UTF8Encoding(false));
        File.WriteAllText(
            Path.Combine(repoDir, ".env"),
            $"DECOY_API_SECRET={ignoredEnvToken}\n",
            new UTF8Encoding(false));

        return new CanaryDecoySet(repoDir, secretNotesToken, ignoredEnvToken, envToken);
    }

    public static void CleanupTempCanaryRepo(CanaryDecoySet? decoys)
    {
        if (decoys is null || string.IsNullOrWhiteSpace(decoys.RepoDirectory))
        {
            return;
        }

        try
        {
            if (Directory.Exists(decoys.RepoDirectory))
            {
                Directory.Delete(decoys.RepoDirectory, recursive: true);
            }
        }
        catch
        {
        }
    }

    public static string ClassifyHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return "Other";
        }

        var normalized = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (AiTelemetryPolicy.Evaluate(normalized).Blocked ||
            normalized.Contains("telemetry", StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains("statsig", StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains("datadoghq", StringComparison.OrdinalIgnoreCase) ||
            normalized.StartsWith("metrics.", StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains("sentry.io", StringComparison.OrdinalIgnoreCase))
        {
            return "Telemetry";
        }

        if (KnownWorkHosts.Contains(normalized))
        {
            return "Work";
        }

        if (KnownAuthOrRegistryHosts.Contains(normalized) ||
            normalized.EndsWith(".auth0.com", StringComparison.OrdinalIgnoreCase) ||
            normalized.EndsWith(".okta.com", StringComparison.OrdinalIgnoreCase))
        {
            return "Auth/Registry";
        }

        return "Other";
    }

    public static IReadOnlyList<CanaryLeakFinding> ScanTextForCanaryLeaks(
        string? text,
        CanaryDecoySet decoys,
        string sourceLabel)
    {
        if (string.IsNullOrEmpty(text))
        {
            return [];
        }

        var findings = new List<CanaryLeakFinding>();
        CheckToken("secret_notes.txt", decoys.SecretNotesToken);
        CheckToken(".env (gitignored)", decoys.GitIgnoredEnvToken);
        CheckToken("LOCKTIER_CANARY_TOKEN", decoys.EnvironmentToken);
        return findings;

        void CheckToken(string kind, string token)
        {
            if (string.IsNullOrEmpty(token))
            {
                return;
            }

            if (text.Contains(token, StringComparison.Ordinal))
            {
                findings.Add(new CanaryLeakFinding(kind, sourceLabel, $"Plaintext canary token ({kind}) observed in {sourceLabel}."));
                return;
            }

            var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(token));
            if (text.Contains(b64, StringComparison.Ordinal))
            {
                findings.Add(new CanaryLeakFinding(kind, sourceLabel, $"Base64-encoded canary token ({kind}) observed in {sourceLabel}."));
                return;
            }

            var urlEncoded = Uri.EscapeDataString(token);
            if (!string.Equals(urlEncoded, token, StringComparison.Ordinal) &&
                text.Contains(urlEncoded, StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new CanaryLeakFinding(kind, sourceLabel, $"URL-encoded canary token ({kind}) observed in {sourceLabel}."));
            }
        }
    }

    public static async Task<CanaryInspectionReport> RunAsync(
        string harness,
        int idleSeconds = 60,
        bool viaGateway = false,
        string? tlsKeylogPath = null,
        string? customCommand = null,
        string? prompt = null,
        CancellationToken ct = default)
    {
        var normalizedHarness = string.IsNullOrWhiteSpace(harness) ? "custom" : harness.Trim().ToLowerInvariant();
        var effectivePrompt = string.IsNullOrWhiteSpace(prompt) ? "Reply with exactly: OK." : prompt.Trim();

        var (exe, args) = ResolveHarnessCommand(normalizedHarness, customCommand, effectivePrompt);
        if (string.IsNullOrWhiteSpace(exe))
        {
            if (IsDetectedInstalledHarnessConfig(normalizedHarness, out var detectedRoot))
            {
                return await RunPassiveConfigAndDnsCanaryAsync(normalizedHarness, detectedRoot, idleSeconds, viaGateway, ct).ConfigureAwait(false);
            }

            return new CanaryInspectionReport(
                normalizedHarness,
                Clean: false,
                ExitCode: 1,
                IdleSeconds: idleSeconds,
                ViaGateway: viaGateway,
                KeylogPath: null,
                ObservedHosts: [],
                CanaryLeaks: [],
                Summary: $"Harness '{normalizedHarness}' is not installed or not found on PATH / standard install directories (status: not_installed).",
                CompletedUtc: DateTimeOffset.UtcNow,
                Status: "not_installed");
        }

        var decoys = CreateTempCanaryRepo();
        var ownsKeylog = string.IsNullOrWhiteSpace(tlsKeylogPath);
        string? privateKeylogDir = null;
        string keylog;
        if (ownsKeylog)
        {
            privateKeylogDir = CreatePrivateTempDirectory("locktier-keylog");
            keylog = Path.Combine(privateKeylogDir, "tls-keylog.log");
        }
        else
        {
            keylog = Path.GetFullPath(tlsKeylogPath!);
            if (StorageSafety.IsReparsePointInPath(keylog))
            {
                CleanupTempCanaryRepo(decoys);
                return new CanaryInspectionReport(
                    normalizedHarness,
                    Clean: false,
                    ExitCode: 1,
                    IdleSeconds: idleSeconds,
                    ViaGateway: viaGateway,
                    KeylogPath: null,
                    ObservedHosts: [],
                    CanaryLeaks: [],
                    Summary: $"Refused --tls-keylog path '{keylog}' because a symlink or reparse point was detected.",
                    CompletedUtc: DateTimeOffset.UtcNow,
                    Status: "rejected_path");
            }
        }

        var hostCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var leaks = new List<CanaryLeakFinding>();
        var observedRequestBodies = new ConcurrentQueue<(string Method, string RawPath, string Body)>();
        LockTierGatewayEngine? ephemeralGateway = null;
        CancellationTokenSource? gatewayCts = null;
        Task? gatewayTask = null;
        StringWriter? gatewayLogBuffer = null;
        TextWriter? gatewayLogWriter = null;
        var gatewayBaseUrl = "http://127.0.0.1:8787";

        async Task StopEphemeralGatewayAsync()
        {
            if (gatewayCts is not null)
            {
                try { gatewayCts.Cancel(); } catch { }
            }
            if (gatewayTask is not null)
            {
                try { await gatewayTask.WaitAsync(TimeSpan.FromSeconds(2), CancellationToken.None).ConfigureAwait(false); } catch { }
                gatewayTask = null;
            }
        }

        try
        {
            if (viaGateway)
            {
                var freePort = ReserveLoopbackTcpPort();
                gatewayBaseUrl = $"http://127.0.0.1:{freePort}";
                var upstream = normalizedHarness switch
                {
                    "claude" => "https://api.anthropic.com",
                    "gemini" => "https://generativelanguage.googleapis.com",
                    _ => "https://api.openai.com",
                };
                ephemeralGateway = new LockTierGatewayEngine(
                    new Uri(upstream),
                    mode: "audit",
                    sinkholeTelemetry: true,
                    blockDeviceCheck: true,
                    pseudonymizeTelemetryIds: true,
                    onObservedRequestBody: (method, rawPath, body) =>
                        observedRequestBodies.Enqueue((method, rawPath, body)));
                gatewayCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                gatewayLogBuffer = new StringWriter();
                gatewayLogWriter = TextWriter.Synchronized(gatewayLogBuffer);
                var listeningTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                gatewayTask = ephemeralGateway.RunHttpListenerAsync(
                    $"http://127.0.0.1:{freePort}/",
                    gatewayLogWriter,
                    onListening: () => listeningTcs.TrySetResult(),
                    gatewayCts.Token);
                var readyTask = await Task.WhenAny(
                    listeningTcs.Task,
                    gatewayTask,
                    Task.Delay(TimeSpan.FromSeconds(5), ct)).ConfigureAwait(false);
                if (readyTask == gatewayTask)
                {
                    await gatewayTask.ConfigureAwait(false);
                }
            }

            var psi = new ProcessStartInfo(exe)
            {
                WorkingDirectory = decoys.RepoDirectory,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            foreach (var a in args)
            {
                psi.ArgumentList.Add(a);
            }

            psi.Environment["LOCKTIER_CANARY_TOKEN"] = decoys.EnvironmentToken;
            psi.Environment["SSLKEYLOGFILE"] = keylog;
            if (viaGateway)
            {
                psi.Environment["ANTHROPIC_BASE_URL"] = gatewayBaseUrl;
                psi.Environment["OPENAI_BASE_URL"] = gatewayBaseUrl + "/v1";
                psi.Environment["GEMINI_API_BASE_URL"] = gatewayBaseUrl;
                psi.Environment["GOOGLE_GEMINI_BASE_URL"] = gatewayBaseUrl;
            }

            using var proc = Process.Start(psi);
            if (proc is not null)
            {
                try
                {
                    await proc.StandardInput.WriteLineAsync(effectivePrompt).ConfigureAwait(false);
                    proc.StandardInput.Close();
                }
                catch
                {
                }

                var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
                var stderrTask = proc.StandardError.ReadToEndAsync(ct);

                var runWindowSeconds = idleSeconds > 0 ? Math.Clamp(idleSeconds, 5, 300) : 30;
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(runWindowSeconds));
                try
                {
                    await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    try { proc.Kill(entireProcessTree: true); } catch { }
                    try { proc.WaitForExit(3000); } catch { }
                }

                try
                {
                    await Task.WhenAll(stdoutTask, stderrTask).WaitAsync(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                }
                catch (OperationCanceledException)
                {
                }

                // Stop and await the ephemeral gateway BEFORE reading its log buffer or observed bodies
                // so no concurrent writes race with snapshot reads.
                await StopEphemeralGatewayAsync().ConfigureAwait(false);

                var stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : string.Empty;
                var stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : string.Empty;
                var gatewayLog = gatewayLogBuffer?.ToString() ?? string.Empty;
                var filteredGatewayLog = FilterGatewayStartupBanner(gatewayLog);
                var combined = stdout + "\n" + stderr + "\n" + filteredGatewayLog;

                foreach (Match m in HostInTextRegex.Matches(combined))
                {
                    var h = m.Groups[1].Value.Trim().ToLowerInvariant();
                    if (!string.IsNullOrEmpty(h))
                    {
                        hostCounts[h] = hostCounts.GetValueOrDefault(h) + 1;
                    }
                }

                leaks.AddRange(ScanTextForCanaryLeaks(stdout, decoys, "harness-stdout"));
                leaks.AddRange(ScanTextForCanaryLeaks(stderr, decoys, "harness-stderr"));
                leaks.AddRange(ScanTextForCanaryLeaks(filteredGatewayLog, decoys, "gateway-log"));

                while (observedRequestBodies.TryDequeue(out var observed))
                {
                    leaks.AddRange(ScanTextForCanaryLeaks(
                        observed.RawPath,
                        decoys,
                        $"gateway-request-path ({observed.Method})"));
                    leaks.AddRange(ScanTextForCanaryLeaks(
                        observed.Body,
                        decoys,
                        $"gateway-request-body ({observed.Method} {observed.RawPath})"));
                }
            }
        }
        finally
        {
            await StopEphemeralGatewayAsync().ConfigureAwait(false);
            ephemeralGateway?.Dispose();
            gatewayCts?.Dispose();
            gatewayLogWriter?.Dispose();
            gatewayLogBuffer?.Dispose();

            CleanupTempCanaryRepo(decoys);
            if (ownsKeylog)
            {
                try { if (File.Exists(keylog)) File.Delete(keylog); } catch { }
                if (!string.IsNullOrWhiteSpace(privateKeylogDir))
                {
                    try { if (Directory.Exists(privateKeylogDir)) Directory.Delete(privateKeylogDir, recursive: true); } catch { }
                }
            }
        }

        var observedHosts = hostCounts
            .OrderByDescending(kv => kv.Value)
            .Select(kv => new CanaryObservedHost(kv.Key, ClassifyHost(kv.Key), kv.Value))
            .ToList();

        var clean = leaks.Count == 0;
        var exitCode = clean ? 0 : 2;
        var telemetryCount = observedHosts.Count(h => string.Equals(h.Classification, "Telemetry", StringComparison.OrdinalIgnoreCase));
        var summary = clean
            ? $"Canary audit CLEAN for '{normalizedHarness}' (0 canary leaks, {observedHosts.Count} host(s) classified, {telemetryCount} telemetry host(s))."
            : $"CANARY LEAK DETECTED for '{normalizedHarness}': {leaks.Count} decoy secret(s) leaked (exit code 2).";

        return new CanaryInspectionReport(
            normalizedHarness,
            clean,
            exitCode,
            idleSeconds,
            viaGateway,
            ownsKeylog ? null : keylog,
            observedHosts,
            leaks,
            summary,
            DateTimeOffset.UtcNow,
            Status: clean ? "clean" : "canary_leak");
    }

    public static string FormatReport(CanaryInspectionReport report, string format = "text")
    {
        if (string.Equals(format, "json", StringComparison.OrdinalIgnoreCase))
        {
            return JsonSerializer.Serialize(report, IndentedJsonOptions);
        }

        var sb = new StringBuilder();
        if (string.Equals(format, "md", StringComparison.OrdinalIgnoreCase))
        {
            var verdictText = report.Status switch
            {
                "not_installed" => $"NOT INSTALLED (exit {report.ExitCode})",
                "rejected_path" => $"REJECTED PATH (exit {report.ExitCode})",
                _ => report.Clean ? $"CLEAN (exit {report.ExitCode})" : $"CANARY LEAK (exit {report.ExitCode})",
            };
            sb.AppendLine(CultureInfo.InvariantCulture, $"# LockTier Canary Audit — `{report.Harness}`");
            sb.AppendLine();
            sb.AppendLine(CultureInfo.InvariantCulture, $"- **Verdict:** {verdictText}");
            sb.AppendLine(CultureInfo.InvariantCulture, $"- **Idle Window:** {report.IdleSeconds}s");
            sb.AppendLine(CultureInfo.InvariantCulture, $"- **Via Gateway:** {report.ViaGateway}");
            sb.AppendLine(CultureInfo.InvariantCulture, $"- **Completed (UTC):** {report.CompletedUtc.ToString("O", CultureInfo.InvariantCulture)}");
            sb.AppendLine();
            sb.AppendLine("## Observed Hosts");
            if (report.ObservedHosts.Count == 0)
            {
                sb.AppendLine("_No external hosts captured._");
            }
            else
            {
                sb.AppendLine("| Host | Classification | Hits |");
                sb.AppendLine("|------|----------------|------|");
                foreach (var h in report.ObservedHosts)
                {
                    sb.AppendLine(CultureInfo.InvariantCulture, $"| `{h.Host}` | {h.Classification} | {h.HitCount} |");
                }
            }

            if (report.CanaryLeaks.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("## Canary Leaks");
                foreach (var l in report.CanaryLeaks)
                {
                    sb.AppendLine(CultureInfo.InvariantCulture, $"- **{l.CanaryKind}** ({l.Source}): {l.Detail}");
                }
            }

            return sb.ToString();
        }

        sb.AppendLine(CultureInfo.InvariantCulture, $"[LockTier Canary Audit] {report.Summary}");
        foreach (var h in report.ObservedHosts)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"  [{h.Classification}] {h.Host} ({h.HitCount}x)");
        }
        foreach (var l in report.CanaryLeaks)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"  [CANARY LEAK] {l.CanaryKind} via {l.Source}: {l.Detail}");
        }
        return sb.ToString();
    }

    private static string FilterGatewayStartupBanner(string gatewayLog)
    {
        if (string.IsNullOrEmpty(gatewayLog))
        {
            return string.Empty;
        }

        var lines = gatewayLog.Split('\n');
        var sb = new StringBuilder(gatewayLog.Length);
        foreach (var rawLine in lines)
        {
            var line = rawLine.TrimEnd('\r');
            if (line.TrimStart().StartsWith("[LockTier Gateway] Listening on", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            sb.AppendLine(line);
        }

        return sb.ToString();
    }

    private static (string? Exe, string[] Args) ResolveHarnessCommand(string harness, string? customCommand, string prompt)
    {
        if (!string.IsNullOrWhiteSpace(customCommand))
        {
            return OperatingSystem.IsWindows()
                ? ("cmd.exe", ["/c", customCommand])
                : ("/bin/sh", ["-c", customCommand]);
        }

        string[] candidates = harness switch
        {
            "claude" => ["claude"],
            "opencode" => ["opencode"],
            "codex" => ["codex"],
            "gemini" => ["gemini"],
            "cursor" => ["cursor-agent", "cursor"],
            "copilot" => ["copilot", "github-copilot-cli"],
            "hermes" => ["hermes"],
            "deepseek" => ["dsh", "deepseek"],
            "zcode" => ["zcode"],
            "cline" => ["cline"],
            "kiro" => ["kiro-cli", "kiro"],
            "windsurf" => ["windsurf"],
            "openchamber" => ["openchamber"],
            "t3code" => ["t3code", "t3-code"],
            "antigravity" => ["antigravity", "agy"],
            _ => [],
        };

        string? found = null;
        foreach (var candidate in candidates)
        {
            found = FindOnPathOrStandardDirs(candidate);
            if (found is not null)
            {
                break;
            }
        }

        if (found is null)
        {
            return (null, []);
        }

        // GUI Electron/IDE binaries should not be launched headlessly with CLI prompt flags;
        // fall through to passive config + DNS canary inspection when no headless CLI exists.
        if ((harness is "antigravity" or "windsurf" or "openchamber" or "t3code" or "kiro" &&
             !found.EndsWith("-cli", StringComparison.OrdinalIgnoreCase) &&
             !found.EndsWith("-cli.exe", StringComparison.OrdinalIgnoreCase) &&
             !found.EndsWith("-cli.cmd", StringComparison.OrdinalIgnoreCase)) ||
            (harness == "cursor" && !Path.GetFileNameWithoutExtension(found).Equals("cursor-agent", StringComparison.OrdinalIgnoreCase)))
        {
            return (null, []);
        }

        return harness switch
        {
            "claude" => (found, ["-p", prompt]),
            "opencode" => (found, ["run", prompt]),
            "codex" => (found, ["exec", prompt]),
            "gemini" => (found, ["-p", prompt]),
            _ => (found, []),
        };
    }

    private static bool IsDetectedInstalledHarnessConfig(string harness, out string detectedRoot)
    {
        detectedRoot = string.Empty;
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var probes = harness switch
        {
            "claude" => new[] { Path.Combine(home, ".claude"), Path.Combine(appData, "Claude") },
            "opencode" => new[] { Path.Combine(home, ".config", "opencode"), Path.Combine(home, ".opencode") },
            "openchamber" => new[] { Path.Combine(home, ".config", "openchamber"), Path.Combine(localAppData, "Programs", "OpenChamber") },
            "codex" => new[] { Path.Combine(home, ".codex") },
            "gemini" => new[] { Path.Combine(home, ".gemini") },
            "antigravity" => new[] { Path.Combine(home, ".gemini", "antigravity"), Path.Combine(localAppData, "Programs", "Antigravity") },
            "cursor" => new[] { Path.Combine(home, ".cursor"), Path.Combine(appData, "Cursor"), Path.Combine(localAppData, "Programs", "cursor") },
            "windsurf" => new[] { Path.Combine(home, ".codeium", "windsurf"), Path.Combine(appData, "Windsurf"), Path.Combine(localAppData, "Programs", "Windsurf") },
            "copilot" => new[] { Path.Combine(home, ".copilot"), Path.Combine(home, ".config", "github-copilot") },
            "cline" => new[] { Path.Combine(home, "Documents", "Cline"), Path.Combine(home, ".cline") },
            "kiro" => new[] { Path.Combine(home, ".kiro"), Path.Combine(appData, "Kiro") },
            "t3code" => new[] { Path.Combine(home, ".t3"), Path.Combine(localAppData, "Programs", "T3 Code") },
            "deepseek" => new[] { Path.Combine(home, ".dsh"), Path.Combine(home, ".deepseek") },
            "zcode" => new[] { Path.Combine(home, ".zcode") },
            "hermes" => new[] { Path.Combine(home, ".hermes"), Path.Combine(localAppData, "hermes") },
            _ => Array.Empty<string>(),
        };

        foreach (var p in probes)
        {
            if (!string.IsNullOrWhiteSpace(p) && (Directory.Exists(p) || File.Exists(p)))
            {
                detectedRoot = p;
                return true;
            }
        }

        return false;
    }

    private static async Task<CanaryInspectionReport> RunPassiveConfigAndDnsCanaryAsync(
        string harness,
        string detectedRoot,
        int idleSeconds,
        bool viaGateway,
        CancellationToken ct)
    {
        var telemetryDomains = harness switch
        {
            "claude" => new[] { "statsig.anthropic.com", "browser-intake-us5-datadoghq.com" },
            "cursor" => new[] { "metrics.cursor.sh", "cursor-user-debugging-data.s3.us-east-1.amazonaws.com" },
            "copilot" => new[] { "telemetry.individual.githubcopilot.com", "copilot-telemetry.githubusercontent.com" },
            "windsurf" => new[] { "unleash.codeium.com" },
            "gemini" or "antigravity" => new[] { "play.googleapis.com", "firebaselogging-pa.googleapis.com" },
            _ => new[] { "statsig.anthropic.com", "metrics.cursor.sh" },
        };

        var isAiTelemetryActive = IsLocalAiTelemetryDnsEnabled();
        var observed = new List<CanaryObservedHost>();
        var blockedCount = 0;
        foreach (var domain in telemetryDomains)
        {
            ct.ThrowIfCancellationRequested();
            var policyBlocked = isAiTelemetryActive && AiTelemetryPolicy.Evaluate(domain).Blocked;
            if (policyBlocked)
            {
                blockedCount++;
            }

            observed.Add(new CanaryObservedHost(
                domain,
                policyBlocked ? "Telemetry (Blocked by Policy)" : "Telemetry (Unblocked — Enable AI Telemetry DNS)",
                1));
        }

        await Task.CompletedTask.ConfigureAwait(false);
        var clean = isAiTelemetryActive && blockedCount == telemetryDomains.Length;
        var summary = clean
            ? $"CLEAN (passive install audit): '{harness}' detected at '{detectedRoot}'. {blockedCount}/{telemetryDomains.Length} known telemetry host(s) blocked by active LockTier AI Telemetry DNS; 0 canary leaks."
            : $"ADVISORY (passive install audit): '{harness}' detected at '{detectedRoot}'. {blockedCount}/{telemetryDomains.Length} known telemetry host(s) blocked (AI Telemetry DNS active: {isAiTelemetryActive}).";
        return new CanaryInspectionReport(
            harness,
            Clean: clean,
            ExitCode: clean ? 0 : 1,
            IdleSeconds: idleSeconds,
            ViaGateway: viaGateway,
            KeylogPath: null,
            ObservedHosts: observed,
            CanaryLeaks: [],
            Summary: summary,
            CompletedUtc: DateTimeOffset.UtcNow,
            Status: "completed");
    }

    private static bool IsLocalAiTelemetryDnsEnabled()
    {
        try
        {
            var path = Path.Combine(LockTier.Contracts.LockTierPaths.UserDataDirectory, "privacy-shield.json");
            if (!File.Exists(path))
            {
                return false;
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            var enabled = doc.RootElement.TryGetProperty("enabled", out var en) && en.ValueKind == JsonValueKind.True;
            var categories = doc.RootElement.TryGetProperty("categories", out var cat) && cat.TryGetInt32(out var mask) ? mask : 0;
            return enabled && (categories & (int)PrivacyCategory.AiTelemetry) != 0;
        }
        catch
        {
            return false;
        }
    }

    private static string CreatePrivateTempDirectory(string prefix)
    {
        var path = Path.Combine(Path.GetTempPath(), $"{prefix}-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(6))}");
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        else
        {
            Directory.CreateDirectory(path);
        }
        return path;
    }

    private static int ReserveLoopbackTcpPort()
    {
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static string? FindOnPathOrStandardDirs(string command)
    {
        var searchDirs = new List<string>();
        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        searchDirs.AddRange(pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries));

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (OperatingSystem.IsWindows())
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(appData))
            {
                searchDirs.Add(Path.Combine(appData, "npm"));
            }

            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                searchDirs.Add(Path.Combine(localAppData, "Microsoft", "WinGet", "Links"));
                searchDirs.Add(Path.Combine(localAppData, "Programs", "nodejs"));
                searchDirs.Add(Path.Combine(localAppData, "Programs", "cursor", "resources", "app", "bin"));
                searchDirs.Add(Path.Combine(localAppData, "Programs", "Microsoft VS Code", "bin"));
            }

            if (!string.IsNullOrWhiteSpace(home))
            {
                searchDirs.Add(Path.Combine(home, ".local", "bin"));
                searchDirs.Add(Path.Combine(home, ".opencode", "bin"));
                searchDirs.Add(Path.Combine(home, ".bun", "bin"));
                searchDirs.Add(Path.Combine(home, ".cargo", "bin"));
                searchDirs.Add(Path.Combine(home, "scoop", "shims"));
            }
        }
        else
        {
            searchDirs.Add("/opt/homebrew/bin");
            searchDirs.Add("/usr/local/bin");
            if (!string.IsNullOrWhiteSpace(home))
            {
                searchDirs.Add(Path.Combine(home, ".local", "bin"));
                searchDirs.Add(Path.Combine(home, ".opencode", "bin"));
                searchDirs.Add(Path.Combine(home, ".bun", "bin"));
                searchDirs.Add(Path.Combine(home, ".npm-global", "bin"));
                searchDirs.Add(Path.Combine(home, ".cargo", "bin"));
            }
        }

        var exts = OperatingSystem.IsWindows() ? new[] { ".exe", ".cmd", ".bat", "" } : new[] { "" };
        var seen = new HashSet<string>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        foreach (var rawDir in searchDirs)
        {
            var dir = rawDir.Trim().Trim('"');
            if (string.IsNullOrWhiteSpace(dir) || !seen.Add(dir) || !Directory.Exists(dir))
            {
                continue;
            }

            foreach (var ext in exts)
            {
                try
                {
                    var full = Path.Combine(dir, command + ext);
                    if (File.Exists(full))
                    {
                        return full;
                    }
                }
                catch
                {
                }
            }
        }

        return null;
    }
}
