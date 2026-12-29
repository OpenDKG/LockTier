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
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }
}
