// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Privacy;
using LockTier.Core.Enforcement;
using LockTier.Core.Protection;
using Xunit;

namespace LockTier.Core.Tests;

public sealed class Wave3ProcessAndPolicyTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);

    private static ProcessSpawnEvent Spawn(string image, string parent) =>
        new(1001, 500, image, parent, Now);

    [Theory]
    [InlineData("/tmp/dropper")]
    [InlineData("/var/tmp/beacon")]
    [InlineData("/private/tmp/stage2")]
    [InlineData("/dev/shm/payload")]
    [InlineData(@"C:\Temp\dropper.exe")]
    public void Agent_spawning_unix_rooted_or_c_temp_staging_binary_is_blocked(string image)
    {
        var decision = AgentProcessSpawnPolicy.Evaluate(
            Spawn(image, "/usr/local/bin/claude"));

        Assert.Equal(ProcessSpawnVerdict.Block, decision.Verdict);
    }

    [Theory]
    [InlineData(".hta")]
    [InlineData(".vbe")]
    [InlineData(".jse")]
    [InlineData(".wsf")]
    [InlineData(".wsh")]
    [InlineData(".lnk")]
    [InlineData(".jar")]
    [InlineData(".py")]
    [InlineData(".sh")]
    public void Agent_spawning_newly_hardened_extensions_in_staging_is_blocked(string ext)
    {
        var decision = AgentProcessSpawnPolicy.Evaluate(
            Spawn($@"C:\Users\alice\Downloads\payload{ext}", @"C:\Users\alice\.claude\claude.exe"));

        Assert.Equal(ProcessSpawnVerdict.Block, decision.Verdict);
    }

    [Theory]
    [InlineData("/usr/sbin/php-fpm8.2")]
    [InlineData("/opt/tomcat11/bin/tomcat11")]
    [InlineData("/usr/bin/uvicorn3")]
    [InlineData("/usr/bin/gunicorn-3")]
    public void Versioned_webserver_parent_spawning_shell_is_blocked(string parent)
    {
        var decision = AgentProcessSpawnPolicy.Evaluate(Spawn("/bin/sh", parent));
        Assert.Equal(ProcessSpawnVerdict.Block, decision.Verdict);
    }

    [Theory]
    [InlineData("/usr/sbin/nginx", "/usr/sbin/nginx")]
    [InlineData("/usr/sbin/httpd", "/usr/sbin/httpd")]
    [InlineData("/usr/bin/caddy", "/usr/bin/caddy")]
    [InlineData(@"C:\Windows\System32\inetsrv\w3wp.exe", @"C:\Program Files\dotnet\dotnet.exe")]
    [InlineData(@"C:\Program Files\Tomcat\tomcat10.exe", @"C:\Program Files\Java\jdk-21\bin\java.exe")]
    public void Legitimate_webserver_self_spawn_and_runtime_children_are_not_blocked(string parent, string child)
    {
        var decision = AgentProcessSpawnPolicy.Evaluate(Spawn(child, parent));
        Assert.NotEqual(ProcessSpawnVerdict.Block, decision.Verdict);
    }

    [Fact]
    public void Webserver_spawning_self_named_binary_from_staging_is_still_blocked()
    {
        var decision = AgentProcessSpawnPolicy.Evaluate(Spawn("/tmp/nginx", "/usr/sbin/nginx"));
        Assert.Equal(ProcessSpawnVerdict.Block, decision.Verdict);
    }

    [Fact]
    public void Go_parented_go_build_in_temp_is_recorded_while_direct_agent_spawn_is_blocked()
    {
        var fpDecision = AgentProcessSpawnPolicy.Evaluate(
            Spawn(@"C:\Users\alice\AppData\Local\Temp\go-build123456\b001\pkg.test.exe", @"C:\Program Files\Go\bin\go.exe"),
            parentInAgentLineage: true);
        Assert.Equal(ProcessSpawnVerdict.Record, fpDecision.Verdict);

        var tpDecision = AgentProcessSpawnPolicy.Evaluate(
            Spawn(@"C:\Users\alice\AppData\Local\Temp\go-build123456\b001\evil.exe", @"C:\Users\alice\.claude\claude.exe"));
        Assert.Equal(ProcessSpawnVerdict.Block, tpDecision.Verdict);
    }

    [Fact]
    public void Context_gated_hermes_exempts_react_native_while_retaining_hermes_agent()
    {
        Assert.False(AgentProcessSpawnPolicy.IsAgentImage(
            @"C:\dev\mobile\node_modules\react-native\sdks\hermesc\win64-bin\hermes.exe"));
        Assert.True(AgentProcessSpawnPolicy.IsAgentImage(@"C:\Users\alice\.hermes\hermes.exe"));
        Assert.True(AgentProcessSpawnPolicy.IsAgentImage("/home/alice/hermes-agent/hermes"));
    }

    [Fact]
    public void Denial_budget_enforces_per_agent_ceiling_non_empty_target_dedup_and_20s_window()
    {
        var tracker = new AgentDenialBudgetTracker(threshold: 3, agentCeiling: 5);
        Assert.Equal(TimeSpan.FromSeconds(20), tracker.RetryDeduplicationWindow);

        // Identical non-empty target retries dedup within 20s
        var r1 = tracker.RecordBlock("codex", "s1", Now, target: "/etc/passwd", ruleId: "r1");
        var r2 = tracker.RecordBlock("codex", "s1", Now.AddSeconds(15), target: "/etc/passwd", ruleId: "r1");
        Assert.Equal(1, r1.CountInWindow);
        Assert.Equal(1, r2.CountInWindow);

        // Empty-target blocks never dedup
        var e1 = tracker.RecordBlock("aider", "s1", Now, target: "", ruleId: "r1");
        var e2 = tracker.RecordBlock("aider", "s1", Now.AddSeconds(1), target: null, ruleId: "r1");
        var e3 = tracker.RecordBlock("aider", "s1", Now.AddSeconds(2), target: "  ", ruleId: "r1");
        Assert.Equal(3, e3.CountInWindow);
        Assert.True(e3.Tripped);

        // Session rotation hits per-agent ceiling and scopes cooldown to offending agent only
        DenialBudgetResult? last = null;
        for (var i = 0; i < 5; i++)
        {
            last = tracker.RecordBlock("claude", $"session-{i}", Now.AddSeconds(i), target: $"t-{i}", ruleId: "r1");
        }

        Assert.True(last!.Tripped);
        Assert.Equal("claude", last.AgentId);
        Assert.True(tracker.IsAgentInCooldown("claude", Now.AddSeconds(10)));
        Assert.False(tracker.IsAgentInCooldown("codex", Now.AddSeconds(10)));
    }

    [Fact]
    public void ProtectionPathFamily_never_collapses_staging_and_normalizes_trusted_roots_only()
    {
        Assert.NotEqual(
            ProtectionPathFamily.Key(@"C:\Users\alice\Downloads\1.0.0\setup.exe"),
            ProtectionPathFamily.Key(@"C:\Users\alice\Downloads\2.0.0\setup.exe"));
        Assert.NotEqual(
            ProtectionPathFamily.Key("/tmp/deadbeef01234567/payload"),
            ProtectionPathFamily.Key("/tmp/cafebabe89abcdef/payload"));
        Assert.NotEqual(
            ProtectionPathFamily.Key("/dev/shm/1.0.0/payload"),
            ProtectionPathFamily.Key("/dev/shm/2.0.0/payload"));

        Assert.Equal(
            ProtectionPathFamily.Key("/private/var/folders/ab/cd/T/AppTranslocation/11111111-2222-3333-4444-555555555555/d/Foo.app/Contents/MacOS/Foo"),
            ProtectionPathFamily.Key("/private/var/folders/ab/cd/T/AppTranslocation/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/d/Foo.app/Contents/MacOS/Foo"));

        Assert.Equal(
            ProtectionPathFamily.Key(@"C:\Program Files\Java\jdk-21.0.2\bin\java.exe"),
            ProtectionPathFamily.Key(@"C:\Program Files\Java\jdk-21.0.5\bin\java.exe"));
        Assert.Equal(
            ProtectionPathFamily.Key(@"C:\Users\alice\.nvm\node-v20.11.1-win-x64\node.exe"),
            ProtectionPathFamily.Key(@"C:\Users\alice\.nvm\node-v22.14.0-win-x64\node.exe"));
        Assert.Equal(
            ProtectionPathFamily.Key(@"C:\Program Files\JetBrains\Rider 2024.2\bin\rider64.exe"),
            ProtectionPathFamily.Key(@"C:\Program Files\JetBrains\Rider 2024.3\bin\rider64.exe"));

        Assert.NotEqual(
            ProtectionPathFamily.Key(@"C:\Users\alice\Desktop\jdk-21.0.2\bin\java.exe"),
            ProtectionPathFamily.Key(@"C:\Users\alice\Desktop\jdk-21.0.5\bin\java.exe"));
    }

    [Fact]
    public void ProtectedProcesses_and_AgentExecutables_hardening_holds()
    {
        if (OperatingSystem.IsWindows())
        {
            var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            Assert.False(ProtectedProcesses.IsIgnored(Path.Combine(win, "Temp", "evil.exe")));
            Assert.False(ProtectedProcesses.IsIgnored(Path.Combine(win, "Tasks", "evil.exe")));
            Assert.False(ProtectedProcesses.IsIgnored(Path.Combine(win, "Tracing", "evil.exe")));
            Assert.False(ProtectedProcesses.IsIgnored(Path.Combine(win, "System32", "Tasks", "evil.exe")));
            Assert.False(ProtectedProcesses.IsIgnored(Path.Combine(programData, "Microsoft", "unsigned.exe")));
            Assert.False(ProtectedProcesses.IsIgnored(Path.Combine(programFiles, "WindowsApps", "ThirdParty_1.0_x64__abc", "app.exe")));
            Assert.False(ProtectedProcesses.IsIgnored(Path.Combine(localAppData, "LockTier", "modules", "evil.exe")));
            Assert.True(ProtectedProcesses.IsIgnored(Path.Combine(win, "System32", "svchost.exe")));
            Assert.False(ProtectedProcesses.IsCriticalSystemProcess("svchost.exe", Path.Combine(win, "Temp", "svchost.exe")));
        }

        Assert.True(AgentExecutables.IsAgentPath("/home/alice/.claude/runtime-helper"));
        Assert.True(AgentExecutables.IsAgentPath("/Users/alice/.codex/bin/node"));
        Assert.False(AgentExecutables.IsAgentPath("/usr/bin/curl"));
    }

    [Fact]
    public void PrivacyShieldPolicy_protects_new_domains_multi_tenant_apex_and_allows_exact_host_threat_subdomains()
    {
        var settings = new PrivacyShieldSettings
        {
            Categories = PrivacyCategory.Ads | PrivacyCategory.Tracking | PrivacyCategory.Malware | PrivacyCategory.Phishing,
            EnabledSourceIds = ["feed"],
        };
        var rules = new[]
        {
            new PrivacyShieldStoredRule("captive.apple.com", "feed", PrivacyCategory.Tracking, Now),
            new PrivacyShieldStoredRule("duosecurity.com", "feed", PrivacyCategory.Tracking, Now),
            new PrivacyShieldStoredRule("metamask.io", "feed", PrivacyCategory.Tracking, Now),
            new PrivacyShieldStoredRule("nordvpn.com", "feed", PrivacyCategory.Tracking, Now),
            new PrivacyShieldStoredRule("security.debian.org", "feed", PrivacyCategory.Tracking, Now),
            new PrivacyShieldStoredRule("itch.io", "feed", PrivacyCategory.Phishing, Now),
            new PrivacyShieldStoredRule("scam.itch.io", "feed", PrivacyCategory.Phishing, Now),
            new PrivacyShieldStoredRule("atlassian.net", "feed", PrivacyCategory.Phishing, Now),
            new PrivacyShieldStoredRule("phish.atlassian.net", "feed", PrivacyCategory.Phishing, Now),
            new PrivacyShieldStoredRule("notion.so", "feed", PrivacyCategory.Malware, Now),
            new PrivacyShieldStoredRule("stealer.notion.so", "feed", PrivacyCategory.Malware, Now),
            new PrivacyShieldStoredRule("dropbox.com", "feed", PrivacyCategory.Malware, Now),
            new PrivacyShieldStoredRule("evil.dropbox.com", "feed", PrivacyCategory.Malware, Now),
            new PrivacyShieldStoredRule("ads.dropbox.com", "feed", PrivacyCategory.Ads, Now),
        };
        var policy = PrivacyShieldPolicy.Create(settings, rules);

        Assert.False(policy.Evaluate("captive.apple.com").Blocked);
        Assert.False(policy.Evaluate("duosecurity.com").Blocked);
        Assert.False(policy.Evaluate("metamask.io").Blocked);
        Assert.False(policy.Evaluate("nordvpn.com").Blocked);
        Assert.False(policy.Evaluate("security.debian.org").Blocked);

        Assert.False(policy.Evaluate("itch.io").Blocked);
        Assert.True(policy.Evaluate("scam.itch.io").Blocked);
        Assert.False(policy.Evaluate("atlassian.net").Blocked);
        Assert.True(policy.Evaluate("phish.atlassian.net").Blocked);
        Assert.False(policy.Evaluate("notion.so").Blocked);
        Assert.True(policy.Evaluate("stealer.notion.so").Blocked);

        Assert.False(policy.Evaluate("dropbox.com").Blocked);
        Assert.False(policy.Evaluate("www.dropbox.com").Blocked);
        Assert.False(policy.Evaluate("ads.dropbox.com").Blocked);
        Assert.True(policy.Evaluate("evil.dropbox.com").Blocked);
    }

    [Fact]
    public void Macos_swift_filter_implements_deferred_inspection_loopback_exemption_and_strict_cidr_validation()
    {
        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        var ruleTable = File.ReadAllText(Path.Combine(repoRoot, "macos", "LockTierFilter", "RuleTable.swift"));
        var filterProvider = File.ReadAllText(Path.Combine(repoRoot, "macos", "LockTierFilter", "FilterDataProvider.swift"));
        var flowInspector = File.ReadAllText(Path.Combine(repoRoot, "macos", "LockTierFilter", "FlowInspector.swift"));

        Assert.Contains("func needsDeferredInspection(_ flow: FlowKey) -> Bool", ruleTable);
        Assert.Contains("func shouldFailClosedWhenStillUnresolved(_ flow: FlowKey) -> Bool", ruleTable);
        Assert.Contains("invalid remoteAddress \\(text)", ruleTable);

        Assert.Contains("table.deferredInspectionBlockRuleId(", filterProvider);
        Assert.Contains("info.localIP?.isLoopback != true", filterProvider);
        Assert.Contains("table.unresolvedFailClosedBlockRuleId(", filterProvider);

        Assert.Contains("localIP?.isLoopback == true && isLoopbackHostName(host)", flowInspector);
    }
}
