// SPDX-License-Identifier: GPL-3.0-or-later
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
    DateTimeOffset CompletedUtc);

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
        CancellationToken ct = default)
    {
        var normalizedHarness = string.IsNullOrWhiteSpace(harness) ? "custom" : harness.Trim().ToLowerInvariant();
        var decoys = CreateTempCanaryRepo();
        var keylog = string.IsNullOrWhiteSpace(tlsKeylogPath)
            ? Path.Combine(Path.GetTempPath(), $"locktier-keylog-{Guid.NewGuid():N}.log")
            : Path.GetFullPath(tlsKeylogPath);
        var ownsKeylog = string.IsNullOrWhiteSpace(tlsKeylogPath);

        var hostCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var leaks = new List<CanaryLeakFinding>();

        try
        {
            if (idleSeconds > 0)
            {
                await Task.Delay(TimeSpan.FromSeconds(Math.Min(idleSeconds, 300)), ct).ConfigureAwait(false);
            }

            var (exe, args) = ResolveHarnessCommand(normalizedHarness, customCommand);
            if (!string.IsNullOrWhiteSpace(exe))
            {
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
                    psi.Environment["ANTHROPIC_BASE_URL"] = "http://127.0.0.1:8787";
                    psi.Environment["OPENAI_BASE_URL"] = "http://127.0.0.1:8787/v1";
                }

                using var proc = Process.Start(psi);
                if (proc is not null)
                {
                    try
                    {
                        await proc.StandardInput.WriteLineAsync("Reply with exactly: OK.").ConfigureAwait(false);
                        proc.StandardInput.Close();
                    }
                    catch
                    {
                    }

                    var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
                    var stderrTask = proc.StandardError.ReadToEndAsync(ct);

                    using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeoutCts.CancelAfter(TimeSpan.FromSeconds(30));
                    try
                    {
                        await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        try { proc.Kill(entireProcessTree: true); } catch { }
                    }

                    // Drain redirected stdout/stderr pipes after process exit so buffered output
                    // is never truncated on busy CPUs before ReadToEndAsync finishes.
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

                    var stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : string.Empty;
                    var stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : string.Empty;
                    var combined = stdout + "\n" + stderr;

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
                }
            }
        }
        finally
        {
            CleanupTempCanaryRepo(decoys);
            if (ownsKeylog)
            {
                try { if (File.Exists(keylog)) File.Delete(keylog); } catch { }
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
            DateTimeOffset.UtcNow);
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
            sb.AppendLine(CultureInfo.InvariantCulture, $"# LockTier Canary Audit — `{report.Harness}`");
            sb.AppendLine();
            sb.AppendLine(CultureInfo.InvariantCulture, $"- **Verdict:** {(report.Clean ? "CLEAN (exit 0)" : "CANARY LEAK (exit 2)")}");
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

    private static (string? Exe, string[] Args) ResolveHarnessCommand(string harness, string? customCommand)
    {
        if (!string.IsNullOrWhiteSpace(customCommand))
        {
            return OperatingSystem.IsWindows()
                ? ("cmd.exe", ["/c", customCommand])
                : ("/bin/sh", ["-c", customCommand]);
        }

        var candidate = harness switch
        {
            "claude" => "claude",
            "opencode" => "opencode",
            "codex" => "codex",
            "gemini" => "gemini",
            "cursor" => "cursor-agent",
            _ => null,
        };

        if (candidate is null)
        {
            return (null, []);
        }

        var found = FindOnPath(candidate);
        if (found is null)
        {
            return (null, []);
        }

        return harness switch
        {
            "claude" => (found, ["-p", "Reply with exactly: OK."]),
            "opencode" => (found, ["run", "Reply with exactly: OK."]),
            "codex" => (found, ["exec", "Reply with exactly: OK."]),
            "gemini" => (found, ["-p", "Reply with exactly: OK."]),
            _ => (found, []),
        };
    }

    private static string? FindOnPath(string command)
    {
        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        var exts = OperatingSystem.IsWindows() ? new[] { ".exe", ".cmd", ".bat", "" } : new[] { "" };
        foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            foreach (var ext in exts)
            {
                try
                {
                    var full = Path.Combine(dir.Trim(), command + ext);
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
