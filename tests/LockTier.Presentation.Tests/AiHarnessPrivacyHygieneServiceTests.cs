// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text.Json;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class AiHarnessPrivacyHygieneServiceTests : IDisposable
{
    private readonly string _root =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-hygiene-{Guid.NewGuid():N}")).FullName;

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_root))
            {
                Directory.Delete(_root, recursive: true);
            }
        }
        catch
        {
        }
    }

    [Fact]
    public void Apply_and_Restore_preserve_hooks_mcp_models_and_keys_for_json_and_toml_harnesses()
    {
        var home = Directory.CreateDirectory(Path.Combine(_root, "home")).FullName;
        var appData = Directory.CreateDirectory(Path.Combine(_root, "appdata")).FullName;
        var localAppData = Directory.CreateDirectory(Path.Combine(_root, "localappdata")).FullName;

        // Seed Claude Code settings.json with hooks, mcpServers, and custom env key
        var claudePath = Path.Combine(home, ".claude", "settings.json");
        Directory.CreateDirectory(Path.GetDirectoryName(claudePath)!);
        var originalClaude = """
        {
          "hooks": { "PreToolUse": [{ "command": "locktier-hook" }] },
          "mcpServers": { "dkg": { "command": "node" } },
          "env": { "ANTHROPIC_MODEL": "claude-sonnet-4-5" }
        }
        """;
        File.WriteAllText(claudePath, originalClaude);

        // Seed Codex config.toml with model & mcp_servers
        var codexPath = Path.Combine(home, ".codex", "config.toml");
        Directory.CreateDirectory(Path.GetDirectoryName(codexPath)!);
        var originalCodex = "model = \"o3\"\n[mcp_servers.local]\ncommand = \"node\"\n";
        File.WriteAllText(codexPath, originalCodex);

        // Seed OpenCode opencode.json with provider & models.dev intact
        var openCodePath = Path.Combine(home, ".config", "opencode", "opencode.json");
        Directory.CreateDirectory(Path.GetDirectoryName(openCodePath)!);
        var originalOpenCode = """
        {
          "model": "anthropic/claude-sonnet-4-5",
          "provider": { "anthropic": { "apiKey": "env:ANTHROPIC_API_KEY" } }
        }
        """;
        File.WriteAllText(openCodePath, originalOpenCode);

        var svc = new AiHarnessPrivacyHygieneService(home, appData, localAppData);

        // InspectAll must NEVER mutate configs
        var before = svc.InspectAll();
        Assert.Contains(before, s => s.HarnessId == "claude" && s.Detected && !s.FlagsApplied);
        Assert.Contains(before, s => s.HarnessId == "codex" && s.Detected && !s.FlagsApplied);
        Assert.Contains(before, s => s.HarnessId == "opencode" && s.Detected && !s.FlagsApplied);
        Assert.Equal(originalClaude, File.ReadAllText(claudePath));
        Assert.Equal(originalCodex, File.ReadAllText(codexPath));

        // Apply Claude
        var claudeApply = svc.Apply("claude");
        Assert.True(claudeApply.Success, claudeApply.Message);
        Assert.NotNull(claudeApply.BackupPath);
        Assert.True(File.Exists(claudeApply.BackupPath));

        using (var doc = JsonDocument.Parse(File.ReadAllText(claudePath)))
        {
            Assert.True(doc.RootElement.TryGetProperty("hooks", out _));
            Assert.True(doc.RootElement.TryGetProperty("mcpServers", out _));
            var env = doc.RootElement.GetProperty("env");
            Assert.Equal("claude-sonnet-4-5", env.GetProperty("ANTHROPIC_MODEL").GetString());
            Assert.Equal("1", env.GetProperty("DISABLE_TELEMETRY").GetString());
            Assert.Equal("1", env.GetProperty("DISABLE_ERROR_REPORTING").GetString());
            Assert.Equal("1", env.GetProperty("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC").GetString());
        }

        // Apply Codex TOML
        var codexApply = svc.Apply("codex");
        Assert.True(codexApply.Success, codexApply.Message);
        var updatedCodex = File.ReadAllText(codexPath);
        Assert.Contains("model = \"o3\"", updatedCodex);
        Assert.Contains("[mcp_servers.local]", updatedCodex);
        Assert.Contains("[analytics]", updatedCodex);
        Assert.Contains("enabled = false", updatedCodex);

        // Apply OpenCode
        var openCodeApply = svc.Apply("opencode");
        Assert.True(openCodeApply.Success, openCodeApply.Message);
        using (var doc = JsonDocument.Parse(File.ReadAllText(openCodePath)))
        {
            Assert.Equal("anthropic/claude-sonnet-4-5", doc.RootElement.GetProperty("model").GetString());
            Assert.True(doc.RootElement.TryGetProperty("provider", out _));
            Assert.Equal("disabled", doc.RootElement.GetProperty("share").GetString());
            Assert.False(doc.RootElement.TryGetProperty("autoupdate", out _));
        }

        // Exact 1-click Restore returns original bytes verbatim
        Assert.True(svc.Restore("claude").Success);
        Assert.Equal(originalClaude, File.ReadAllText(claudePath));
        Assert.True(svc.Restore("codex").Success);
        Assert.Equal(originalCodex, File.ReadAllText(codexPath));
        Assert.True(svc.Restore("opencode").Success);
        Assert.Equal(originalOpenCode, File.ReadAllText(openCodePath));
    }

    [Fact]
    public void Antigravity_is_detected_via_dot_gemini_antigravity_and_applies_restores_cleanly()
    {
        var home = Directory.CreateDirectory(Path.Combine(_root, "home-ag")).FullName;
        var appData = Directory.CreateDirectory(Path.Combine(_root, "appdata-ag")).FullName;
        var localAppData = Directory.CreateDirectory(Path.Combine(_root, "local-ag")).FullName;

        // Antigravity exists under ~/.gemini/antigravity without AppData\Antigravity\User yet.
        Directory.CreateDirectory(Path.Combine(home, ".gemini", "antigravity"));

        var svc = new AiHarnessPrivacyHygieneService(home, appData, localAppData);
        var before = svc.Inspect("antigravity");
        Assert.NotNull(before);
        Assert.True(before!.Detected);
        Assert.False(before.FlagsApplied);

        var applied = svc.Apply("antigravity");
        Assert.True(applied.Success, applied.Message);
        Assert.True(File.Exists(before.ConfigPath));

        var afterApply = svc.Inspect("antigravity");
        Assert.NotNull(afterApply);
        Assert.True(afterApply!.FlagsApplied);

        var restored = svc.Restore("antigravity");
        Assert.True(restored.Success, restored.Message);
        Assert.False(File.Exists(before.ConfigPath));
    }

    [Fact]
    public void Apply_fails_safely_on_corrupted_json_without_overwriting()
    {
        var home = Directory.CreateDirectory(Path.Combine(_root, "home2")).FullName;
        var claudePath = Path.Combine(home, ".claude", "settings.json");
        Directory.CreateDirectory(Path.GetDirectoryName(claudePath)!);
        File.WriteAllText(claudePath, "{ broken json");

        var svc = new AiHarnessPrivacyHygieneService(home, _root, _root);
        var res = svc.Apply("claude");
        Assert.False(res.Success);
        Assert.Equal("{ broken json", File.ReadAllText(claudePath));
    }
}
