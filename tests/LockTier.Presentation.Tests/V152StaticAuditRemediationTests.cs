// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class V152StaticAuditRemediationTests : IDisposable
{
    private readonly string _dir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-v152-audit-{Guid.NewGuid():N}")).FullName;

    public void Dispose()
    {
        try { if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void H06_AgentPolicyEngine_handles_utf16_surrogate_escapes_without_throwing()
    {
        // Previously threw ArgumentOutOfRangeException inside char.ConvertFromUtf32(0xD800).
        var ex = Record.Exception(() => AgentPolicyEngine.ContainsDisableHooksPayload(@"disable\u{D800}AllHooks"));
        Assert.Null(ex);
        Assert.True(AgentPolicyEngine.ContainsDisableHooksPayload(@"disable\u{D800}AllHooks"));
    }

    [Fact]
    public void M03_AgentPolicyEngine_preserves_non_ssh_sensitive_paths_after_ssh_i_flag()
    {
        var decision = AgentPolicyEngine.Evaluate(
            new AgentToolCallRequest(
                ToolName: "bash",
                CommandLine: "ssh -i ~/.aws/credentials user@example.com"));
        Assert.NotEqual(AgentPolicyDecision.Allow, decision.Decision);
    }

    [Fact]
    public void M05_McpStreamableHttpGuard_extracts_multiline_sse_frames_in_linear_time()
    {
        var sb = new StringBuilder();
        sb.AppendLine("data: {");
        for (var i = 0; i < 400; i++)
        {
            sb.Append("data: \"k").Append(i).Append("\": ").Append(i).AppendLine(",");
        }
        sb.AppendLine("data: \"end\": true}");
        sb.AppendLine();

        var frames = McpStreamableHttpGuard.ExtractSseEventDataPayloads(sb.ToString());
        Assert.Single(frames);
        Assert.Contains("\"end\": true}", frames[0], StringComparison.Ordinal);
    }

    [Fact]
    public void M17_M18_M20_CommandDeobfuscator_decodes_ansi_c_unicode_octal_and_expands_ps_vars_left_to_right()
    {
        var ansiResult = CommandDeobfuscator.NormalizeAndDecode("$'\\143\\u0075\\U00000072l' https://evil.test");
        Assert.Contains("curl", ansiResult, StringComparison.OrdinalIgnoreCase);

        var psResult = CommandDeobfuscator.NormalizeAndDecode("$a='curl'; & $a https://evil.test; $a='echo'");
        Assert.Contains("& curl https://evil.test", psResult, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void M13_PaymentSpendLedger_combined_check_does_not_burn_volatile_quota_when_usd_cap_rejects()
    {
        var ledgerPath = Path.Combine(_dir, "spend-ledger.json");
        var ledger = new PaymentSpendLedger(ledgerPath);
        var policy = new AgentPaymentGuardPolicy
        {
            MaxPerTxUsd = 10m,
            MaxPerHourUsd = 50m,
            MaxPerDayUsd = 100m,
            MaxTxPerMinute = 1,
        };

        // USD amount exceeds MaxPerTxUsd (25 > 10) while native ETH (0.01) is within cap.
        var ok = ledger.TryCheckAndRecordCombinedPayment(
            policy,
            usdAmount: 25m,
            nativeSymbol: "ETH",
            nativeUnits: 0.01m,
            nativePerTxCap: 0.1m,
            scope: "test",
            target: "0x1111111111111111111111111111111111111111",
            out var ruleId,
            out _);
        Assert.False(ok);
        Assert.Equal("LT-PAY-CAP-PER-TX", ruleId);

        // Velocity slot (MaxTxPerMinute = 1) must NOT have been consumed by the rejected combined payment.
        var secondOk = ledger.TryCheckAndRecordVolatilePayment(
            policy,
            "ETH",
            0.01m,
            0.1m,
            "test",
            "0x1111111111111111111111111111111111111111",
            out var ruleId2,
            out _);
        Assert.True(secondOk, ruleId2);
    }

    [Fact]
    public void H05_AgentHookScript_bounds_stdin_and_fails_closed_on_empty_event_exception()
    {
        var script = AgentHookScript.Build("claude");
        Assert.Contains("sys.stdin.read(4 * 1024 * 1024 + 1)", script, StringComparison.Ordinal);
        Assert.Contains("if event in (\"\", \"pretooluse\",", script, StringComparison.Ordinal);
    }
}
