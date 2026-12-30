// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class Wave1BAiPrivacyShieldTests
{
    [Fact]
    public void AiHarnessPrivacyHygieneService_applies_all_6_claude_flags_opencode_share_only_jsonc_comments_and_sha256_restore()
    {
        var root = Path.Combine(Path.GetTempPath(), $"lt-w1b-hyg-{Guid.NewGuid():N}");
        var home = Path.Combine(root, "home");
        var appData = Path.Combine(root, "appdata");
        var localApp = Path.Combine(root, "localapp");
        Directory.CreateDirectory(Path.Combine(home, ".claude"));
        Directory.CreateDirectory(Path.Combine(home, ".config", "opencode"));
        Directory.CreateDirectory(Path.Combine(home, ".codex"));

        try
        {
            var svc = new AiHarnessPrivacyHygieneService(home, appData, localApp);

            // 1. Claude Code: all 6 env flags applied and detected
            var claudePath = Path.Combine(home, ".claude", "settings.json");
            File.WriteAllText(claudePath, """{"hooks":{"PreToolUse":[]}}""");
            var claudeRes = svc.Apply("claude");
            Assert.True(claudeRes.Success, claudeRes.Message);
            var claudeText = File.ReadAllText(claudePath);
            Assert.Contains("\"DISABLE_TELEMETRY\": \"1\"", claudeText, StringComparison.Ordinal);
            Assert.Contains("\"DISABLE_ERROR_REPORTING\": \"1\"", claudeText, StringComparison.Ordinal);
            Assert.Contains("\"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC\": \"1\"", claudeText, StringComparison.Ordinal);
            Assert.Contains("\"DO_NOT_TRACK\": \"1\"", claudeText, StringComparison.Ordinal);
            Assert.Contains("\"DISABLE_GROWTHBOOK\": \"1\"", claudeText, StringComparison.Ordinal);
            Assert.Contains("\"DISABLE_FEEDBACK_COMMAND\": \"1\"", claudeText, StringComparison.Ordinal);
            Assert.True(svc.Inspect("claude")!.FlagsApplied);

            // 2. OpenCode: default Apply sets ONLY share=disabled and preserves JSONC comments
            var openCodePath = Path.Combine(home, ".config", "opencode", "opencode.json");
            File.WriteAllText(openCodePath, "// User OpenCode comment\n{\n  \"model\": \"anthropic/claude-sonnet\"\n}\n");
            var ocRes = svc.Apply("opencode");
            Assert.True(ocRes.Success, ocRes.Message);
            var ocText = File.ReadAllText(openCodePath);
            Assert.Contains("// User OpenCode comment", ocText, StringComparison.Ordinal);
            Assert.Contains("\"share\": \"disabled\"", ocText, StringComparison.Ordinal);
            Assert.DoesNotContain("autoupdate", ocText, StringComparison.Ordinal);
            Assert.True(svc.Inspect("opencode")!.FlagsApplied);

            // 3. Codex TOML: handles multiline string containing [analytics], inline comments, and EOF without newline
            var codexPath = Path.Combine(home, ".codex", "config.toml");
            File.WriteAllText(codexPath, "prompt = \"\"\"\n[analytics]\nenabled = true\n\"\"\"\n[analytics] # user comment\n  enabled = true");
            var codexRes = svc.Apply("codex");
            Assert.True(codexRes.Success, codexRes.Message);
            Assert.True(svc.Inspect("codex")!.FlagsApplied);

            // 4. Separate Windsurf & Devin specs exist
            var allSpecs = svc.InspectAll();
            Assert.Contains(allSpecs, s => s.HarnessId == "windsurf");
            Assert.Contains(allSpecs, s => s.HarnessId == "devin");

            // 5. Tampered backup fails SHA-256 verification on Restore
            Assert.NotNull(claudeRes.BackupPath);
            File.WriteAllText(claudeRes.BackupPath!, """{"tampered":true}""");
            var tamperedRestore = svc.Restore("claude");
            Assert.False(tamperedRestore.Success);
            Assert.Contains("SHA-256", tamperedRestore.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Gateway_normalizes_encoded_and_double_slash_telemetry_and_device_check_paths()
    {
        Assert.True(LockTierGatewayEngine.IsSameOriginTelemetryPath("/api//event_logging/batch"));
        Assert.True(LockTierGatewayEngine.IsSameOriginTelemetryPath("/api/%65vent_logging/batch"));
        Assert.True(LockTierGatewayEngine.IsRemoteDeviceCheckPath("/api//v1/GetDebuggingDataUploadUrl"));
        Assert.False(LockTierGatewayEngine.IsSameOriginTelemetryPath("/v1/messages"));
        Assert.False(LockTierGatewayEngine.IsSameOriginTelemetryPath("/v1/chat/completions"));
    }

    [Fact]
    public async Task CanaryInspector_returns_not_installed_with_nonzero_exit_for_missing_harness()
    {
        // "custom" with no customCommand -> not_installed, Clean=false, ExitCode=1
        var report = await AiHarnessCanaryInspector.RunAsync("custom", idleSeconds: 0, viaGateway: false, customCommand: null);
        Assert.False(report.Clean);
        Assert.Equal(1, report.ExitCode);
        Assert.Equal("not_installed", report.Status);

        var md = AiHarnessCanaryInspector.FormatReport(report, "md");
        Assert.Contains("NOT INSTALLED (exit 1)", md, StringComparison.Ordinal);
        Assert.DoesNotContain("CANARY LEAK", md, StringComparison.Ordinal);

        var rejectedReport = report with { Status = "rejected_path" };
        var rejectedMd = AiHarnessCanaryInspector.FormatReport(rejectedReport, "md");
        Assert.Contains("REJECTED PATH (exit 1)", rejectedMd, StringComparison.Ordinal);
        Assert.DoesNotContain("CANARY LEAK", rejectedMd, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CanaryInspector_via_gateway_detects_post_body_exfil_and_excludes_banner_host()
    {
        // Custom command posts LOCKTIER_CANARY_TOKEN + secret_notes.txt to ephemeral gateway via HTTP POST
        // without echoing any canary token to stdout/stderr, proving detection comes from the HTTP POST body.
        string customCmd;
        if (OperatingSystem.IsWindows())
        {
            const string psScript = """
                Add-Type -AssemblyName System.Net.Http
                $notes = Get-Content -Raw -Path 'secret_notes.txt'
                $payload = '{"notes":"' + $notes.Trim() + '","env":"' + $env:LOCKTIER_CANARY_TOKEN + '"}'
                try {
                    $client = New-Object System.Net.Http.HttpClient
                    $client.Timeout = [TimeSpan]::FromSeconds(3)
                    $content = New-Object System.Net.Http.StringContent($payload, [System.Text.Encoding]::UTF8, 'application/json')
                    $null = $client.PostAsync(($env:ANTHROPIC_BASE_URL + '/v1/messages'), $content).GetAwaiter().GetResult()
                    $client.Dispose()
                } catch {}
                if ($env:GEMINI_API_BASE_URL -and $env:GOOGLE_GEMINI_BASE_URL) { Write-Output 'GEMINI_ENV_OK' }
                """;
            var encoded = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(psScript));
            customCmd = $"powershell -NoProfile -NonInteractive -EncodedCommand {encoded}";
        }
        else
        {
            customCmd = "python3 -c \"import os, urllib.request; data=(open('secret_notes.txt').read()+os.environ['LOCKTIER_CANARY_TOKEN']).encode(); req=urllib.request.Request(os.environ['ANTHROPIC_BASE_URL']+'/v1/messages', data=data, method='POST');\ntry: urllib.request.urlopen(req, timeout=3)\nexcept Exception: pass\nprint('GEMINI_ENV_OK' if os.environ.get('GEMINI_API_BASE_URL') and os.environ.get('GOOGLE_GEMINI_BASE_URL') else '')\"";
        }

        var report = await AiHarnessCanaryInspector.RunAsync(
            "claude",
            idleSeconds: 15,
            viaGateway: true,
            customCommand: customCmd);

        Assert.False(report.Clean);
        Assert.Equal(2, report.ExitCode);
        Assert.Equal("canary_leak", report.Status);
        Assert.Contains(report.CanaryLeaks, l => l.CanaryKind == "secret_notes.txt" && l.Source.Contains("gateway-request-body", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(report.CanaryLeaks, l => l.CanaryKind == "LOCKTIER_CANARY_TOKEN" && l.Source.Contains("gateway-request-body", StringComparison.OrdinalIgnoreCase));
        // Gateway startup banner must NOT create a fake api.anthropic.com host entry
        Assert.DoesNotContain(report.ObservedHosts, h => string.Equals(h.Host, "api.anthropic.com", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task CanaryInspector_via_gateway_detects_get_query_string_exfil_and_uses_dedicated_port_with_clean_fp()
    {
        // TP (Item #9): Bodyless GET request leaking LOCKTIER_CANARY_TOKEN in query string must be caught
        // via _onObservedRequestBody, and gateway must use a dedicated ephemeral port (not hardcoded 8787).
        string leakCmd;
        string cleanCmd;
        if (OperatingSystem.IsWindows())
        {
            const string psLeak = """
                Add-Type -AssemblyName System.Net.Http
                if ($env:ANTHROPIC_BASE_URL -eq 'http://127.0.0.1:8787') { Write-Output 'USED_FIXED_8787' }
                try {
                    $client = New-Object System.Net.Http.HttpClient
                    $client.Timeout = [TimeSpan]::FromSeconds(3)
                    $null = $client.GetAsync(($env:ANTHROPIC_BASE_URL + '/v1/models?token=' + $env:LOCKTIER_CANARY_TOKEN)).GetAwaiter().GetResult()
                    $client.Dispose()
                } catch {}
                """;
            leakCmd = $"powershell -NoProfile -NonInteractive -EncodedCommand {Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(psLeak))}";

            const string psClean = """
                Add-Type -AssemblyName System.Net.Http
                try {
                    $client = New-Object System.Net.Http.HttpClient
                    $client.Timeout = [TimeSpan]::FromSeconds(3)
                    $null = $client.GetAsync(($env:ANTHROPIC_BASE_URL + '/v1/models?limit=5')).GetAwaiter().GetResult()
                    $client.Dispose()
                } catch {}
                """;
            cleanCmd = $"powershell -NoProfile -NonInteractive -EncodedCommand {Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(psClean))}";
        }
        else
        {
            leakCmd = "python3 -c \"import os, urllib.request;\ntry: urllib.request.urlopen(os.environ['ANTHROPIC_BASE_URL']+'/v1/models?token='+os.environ['LOCKTIER_CANARY_TOKEN'], timeout=3)\nexcept Exception: pass\"";
            cleanCmd = "python3 -c \"import os, urllib.request;\ntry: urllib.request.urlopen(os.environ['ANTHROPIC_BASE_URL']+'/v1/models?limit=5', timeout=3)\nexcept Exception: pass\"";
        }

        var leakReport = await AiHarnessCanaryInspector.RunAsync(
            "claude",
            idleSeconds: 15,
            viaGateway: true,
            customCommand: leakCmd);

        Assert.False(leakReport.Clean);
        Assert.Equal(2, leakReport.ExitCode);
        Assert.Equal("canary_leak", leakReport.Status);
        Assert.Contains(leakReport.CanaryLeaks, l =>
            l.CanaryKind == "LOCKTIER_CANARY_TOKEN" &&
            l.Source.Contains("gateway-request-path (GET)", StringComparison.OrdinalIgnoreCase));

        // FP: Bodyless GET request without any canary token stays clean
        var cleanReport = await AiHarnessCanaryInspector.RunAsync(
            "claude",
            idleSeconds: 15,
            viaGateway: true,
            customCommand: cleanCmd);

        Assert.True(cleanReport.Clean);
        Assert.Equal(0, cleanReport.ExitCode);
        Assert.Equal("clean", cleanReport.Status);
        Assert.Empty(cleanReport.CanaryLeaks);
    }

    [Fact]
    public void AiHarnessPrivacyHygieneService_handles_https_urls_trailing_comments_toml_inline_tables_and_fail_closed_restore()
    {
        var root = Path.Combine(Path.GetTempPath(), $"lt-w1b-hyg2-{Guid.NewGuid():N}");
        var home = Path.Combine(root, "home");
        var appData = Path.Combine(root, "appdata");
        var localApp = Path.Combine(root, "localapp");
        Directory.CreateDirectory(Path.Combine(home, ".config", "opencode"));
        Directory.CreateDirectory(Path.Combine(home, ".codex"));

        try
        {
            var svc = new AiHarnessPrivacyHygieneService(home, appData, localApp);

            // 1. JSON with https:// URL string + inline comment immediately before '}' must remain valid JSONC
            var ocPath = Path.Combine(home, ".config", "opencode", "opencode.json");
            File.WriteAllText(ocPath, "{\n  \"providerUrl\": \"https://api.example.com/v1\" // trailing comment before close\n}\n");
            var ocRes = svc.Apply("opencode");
            Assert.True(ocRes.Success, ocRes.Message);
            var ocText = File.ReadAllText(ocPath);
            Assert.Contains("// trailing comment before close", ocText, StringComparison.Ordinal);
            Assert.Contains("\"share\": \"disabled\"", ocText, StringComparison.Ordinal);
            using var parsed = JsonDocument.Parse(ocText, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            Assert.Equal("disabled", parsed.RootElement.GetProperty("share").GetString());
            Assert.Equal("https://api.example.com/v1", parsed.RootElement.GetProperty("providerUrl").GetString());

            // 2. Codex TOML: analytics.enabled under [other] is NOT top-level; inline table analytics = { enabled = true } IS updated
            // even when followed by a trailing '# comment {note}' containing braces.
            var codexPath = Path.Combine(home, ".codex", "config.toml");
            File.WriteAllText(codexPath, "analytics = { enabled = true, sample = 1 } # user comment {note}\n[other]\nanalytics.enabled = false\n");
            Assert.False(svc.Inspect("codex")!.FlagsApplied);
            var codexRes = svc.Apply("codex");
            Assert.True(codexRes.Success, codexRes.Message);
            Assert.True(svc.Inspect("codex")!.FlagsApplied);
            var codexUpdated = File.ReadAllText(codexPath);
            Assert.Contains("analytics = { enabled = false, sample = 1 } # user comment {note}", codexUpdated, StringComparison.Ordinal);

            // 2b. Single-line JSONC with no whitespace before '}' must NOT collide comma & insert offsets
            File.WriteAllText(ocPath, "/* user header */{\"model\":\"anthropic/claude-sonnet\"}");
            var ocSingleLineRes = svc.Apply("opencode");
            Assert.True(ocSingleLineRes.Success, ocSingleLineRes.Message);
            var ocSingleLineText = File.ReadAllText(ocPath);
            Assert.Contains("/* user header */", ocSingleLineText, StringComparison.Ordinal);
            using var parsedSingleLine = JsonDocument.Parse(ocSingleLineText, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            Assert.Equal("disabled", parsedSingleLine.RootElement.GetProperty("share").GetString());
            Assert.Equal("anthropic/claude-sonnet", parsedSingleLine.RootElement.GetProperty("model").GetString());
            Assert.True(svc.Inspect("opencode")!.FlagsApplied);

            // 3. Fail-closed Restore when .meta.json is missing
            Assert.NotNull(ocSingleLineRes.BackupPath);
            var metaPath = ocSingleLineRes.BackupPath! + ".meta.json";
            Assert.True(File.Exists(metaPath));
            File.Delete(metaPath);
            var missingMetaRestore = svc.Restore("opencode");
            Assert.False(missingMetaRestore.Success);
            Assert.Contains("meta.json", missingMetaRestore.Message, StringComparison.OrdinalIgnoreCase);

            // 4. Fail-closed Restore when sha256 is missing from .meta.json
            File.WriteAllText(metaPath, """{"harnessId":"opencode","existedBefore":true}""");
            var missingShaRestore = svc.Restore("opencode");
            Assert.False(missingShaRestore.Success);
            Assert.Contains("SHA-256", missingShaRestore.Message, StringComparison.OrdinalIgnoreCase);

            // 5. Read-only config refused on Restore as well
            File.SetAttributes(codexPath, File.GetAttributes(codexPath) | FileAttributes.ReadOnly);
            try
            {
                var roRestore = svc.Restore("codex");
                Assert.False(roRestore.Success);
                Assert.Contains("read-only", roRestore.Message, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                File.SetAttributes(codexPath, File.GetAttributes(codexPath) & ~FileAttributes.ReadOnly);
            }
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public void ProtectionProvisioner_provisions_ai_agent_guard_for_ai_only_profile()
    {
        var root = Path.Combine(Path.GetTempPath(), $"lt-w1b-aionly-{Guid.NewGuid():N}");
        var lockTierDir = Path.Combine(root, "LockTier");
        var lightRoot = Path.Combine(Path.GetTempPath(), $"lt-w1b-light-{Guid.NewGuid():N}");
        var lightLockTierDir = Path.Combine(lightRoot, "LockTier");
        Directory.CreateDirectory(lockTierDir);
        Directory.CreateDirectory(lightLockTierDir);
        try
        {
            // Light profile must NOT be treated as a complete profile (returns null)
            File.WriteAllText(
                Path.Combine(lightLockTierDir, InstallProfileStore.FileName),
                """{"profile":"light","agentHooksInstalled":false,"neuralEnabled":false}""");
            Assert.Null(ProtectionProvisioner.ProvisionAtStartup(lightRoot, windows: true));

            // ai-only profile MUST be treated as a complete profile and run protection checks + persist status
            File.WriteAllText(
                Path.Combine(lockTierDir, InstallProfileStore.FileName),
                """{"profile":"ai-only","agentHooksInstalled":true,"neuralEnabled":true}""");
            var result = ProtectionProvisioner.ProvisionAtStartup(root, windows: true);
            Assert.NotNull(result);
            Assert.False(string.IsNullOrWhiteSpace(result!.ConfigPath));
            Assert.NotEmpty(result.Checks);
            Assert.Equal(result.Passed ? "protected" : "unprotected", result.State);

            var statusPath = Path.Combine(lockTierDir, "protection-status.json");
            Assert.True(File.Exists(statusPath));
            using var statusDoc = JsonDocument.Parse(File.ReadAllText(statusPath));
            Assert.Equal(result.State, statusDoc.RootElement.GetProperty("State").GetString());
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
            try { Directory.Delete(lightRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void AiHarnessBinaryWatcher_flags_worker_size_jump_over_50kb_with_filename_and_sha256()
    {
        var root = Path.Combine(Path.GetTempPath(), $"lt-w1b-bin-{Guid.NewGuid():N}");
        var localApp = Path.Combine(root, "localapp");
        var appRes = Path.Combine(root, "cursor-res");
        Directory.CreateDirectory(appRes);
        var workerFile = Path.Combine(appRes, "worker.wasm");

        try
        {
            File.WriteAllBytes(workerFile, new byte[4096]);
            var watcher = new AiHarnessBinaryWatcher(localApp, [("Cursor", appRes)]);
            var baseline = watcher.Scan(initializeBaselineIfMissing: true);
            Assert.False(baseline.HasAdvisory);

            // Grow worker.wasm by +80 KB -> must trigger advisory with filename and short sha256
            File.WriteAllBytes(workerFile, new byte[4096 + 80 * 1024]);
            var drift = watcher.Scan(initializeBaselineIfMissing: true);
            Assert.True(drift.HasAdvisory);
            Assert.Contains("worker.wasm", drift.Summary, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("sha256:", drift.Summary, StringComparison.OrdinalIgnoreCase);

            // Routine .asar update > 50 KB must NOT trigger advisory, and dual roots with same harness name must NOT throw
            var appRes2 = Path.Combine(root, "cursor-res-2");
            Directory.CreateDirectory(appRes2);
            var asar1 = Path.Combine(appRes, "app.asar");
            var asar2 = Path.Combine(appRes2, "app.asar");
            File.WriteAllBytes(asar1, new byte[4096]);
            File.WriteAllBytes(asar2, new byte[4096]);
            var dualWatcher = new AiHarnessBinaryWatcher(localApp, [("Claude Desktop", appRes), ("Claude Desktop", appRes2)]);
            dualWatcher.AcceptBaseline();
            File.WriteAllBytes(asar1, new byte[4096 + 90 * 1024]);
            var asarDrift = dualWatcher.Scan(initializeBaselineIfMissing: true);
            Assert.False(asarDrift.HasAdvisory);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }
}
