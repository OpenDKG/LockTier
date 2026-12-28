// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Privacy;
using LockTier.Core.Enforcement;
using LockTier.Core.Protection;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class Wave3DnsProcessAndFirewallTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);

    private static ProcessSpawnEvent Spawn(string image, string parent) =>
        new(1001, 500, image, parent, Now);

    // =========================================================================
    // 1. AgentProcessSpawnPolicy (TP-CRITICAL + FP-HIGH)
    // =========================================================================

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
    public void Agent_spawning_newly_hardened_script_and_archive_extensions_in_staging_is_blocked(string ext)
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
        var decision = AgentProcessSpawnPolicy.Evaluate(
            Spawn("/bin/sh", parent));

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
    public void Webserver_spawning_self_named_binary_from_staging_is_still_blocked_tp_retention()
    {
        var decision = AgentProcessSpawnPolicy.Evaluate(
            Spawn("/tmp/nginx", "/usr/sbin/nginx"));

        Assert.Equal(ProcessSpawnVerdict.Block, decision.Verdict);
    }

    [Fact]
    public void Go_parented_go_build_in_temp_is_recorded_not_blocked_fp_fix()
    {
        var decision = AgentProcessSpawnPolicy.Evaluate(
            Spawn(@"C:\Users\alice\AppData\Local\Temp\go-build123456\b001\pkg.test.exe", @"C:\Program Files\Go\bin\go.exe"),
            parentInAgentLineage: true);

        Assert.Equal(ProcessSpawnVerdict.Record, decision.Verdict);
    }

    [Fact]
    public void Non_go_agent_spawning_go_build_temp_binary_is_still_blocked_tp_retention()
    {
        var decision = AgentProcessSpawnPolicy.Evaluate(
            Spawn(@"C:\Users\alice\AppData\Local\Temp\go-build123456\b001\evil.exe", @"C:\Users\alice\.claude\claude.exe"));

        Assert.Equal(ProcessSpawnVerdict.Block, decision.Verdict);
    }

    [Fact]
    public void React_native_hermes_is_not_treated_as_agent_while_hermes_agent_still_is()
    {
        // FP fix: React Native Hermes JS engine must not be flagged as an AI agent.
        Assert.False(AgentProcessSpawnPolicy.IsAgentImage(
            @"C:\dev\mobile\node_modules\react-native\sdks\hermesc\win64-bin\hermes.exe"));
        Assert.False(AgentProcessSpawnPolicy.IsAgentImage(
            "/Users/alice/app/node_modules/hermes-engine/osx-bin/hermes"));

        // TP retention: Hermes AI agent in agent context IS still detected.
        Assert.True(AgentProcessSpawnPolicy.IsAgentImage(@"C:\Users\alice\.hermes\hermes.exe"));
        Assert.True(AgentProcessSpawnPolicy.IsAgentImage("/home/alice/hermes-agent/hermes"));
    }

    // =========================================================================
    // 2. AgentDenialBudgetTracker (TP-CRITICAL + FP-HIGH)
    // =========================================================================

    [Fact]
    public void Session_rotation_cannot_evade_secondary_per_agent_ceiling_tp_retention()
    {
        var tracker = new AgentDenialBudgetTracker(threshold: 3, agentCeiling: 5);
        DenialBudgetResult? last = null;
        for (var i = 0; i < 5; i++)
        {
            last = tracker.RecordBlock("claude", $"session-{i}", Now.AddSeconds(i), target: $"target-{i}", ruleId: "r1");
        }

        Assert.NotNull(last);
        Assert.True(last!.Tripped);
        Assert.True(last.NewlyTripped);
        Assert.Equal("claude", last.AgentId);
        Assert.True(tracker.IsAgentInCooldown("claude", Now.AddSeconds(10)));
        Assert.False(tracker.IsAgentInCooldown("codex", Now.AddSeconds(10)));
    }

    [Fact]
    public void Empty_target_blocks_are_never_deduplicated_while_identical_non_empty_targets_dedup_within_20s()
    {
        var tracker = new AgentDenialBudgetTracker(threshold: 3);
        Assert.Equal(TimeSpan.FromSeconds(20), tracker.RetryDeduplicationWindow);

        // FP fix: identical non-empty target retries within 20s do NOT burn budget.
        var r1 = tracker.RecordBlock("codex", "s1", Now, target: "/etc/passwd", ruleId: "deny-secrets");
        var r2 = tracker.RecordBlock("codex", "s1", Now.AddSeconds(15), target: "/etc/passwd", ruleId: "deny-secrets");
        Assert.Equal(1, r1.CountInWindow);
        Assert.Equal(1, r2.CountInWindow);
        Assert.False(r2.Tripped);

        // TP retention: empty-target blocks with same ruleId are NEVER deduplicated.
        var e1 = tracker.RecordBlock("claude", "s1", Now, target: "", ruleId: "deny-secrets");
        var e2 = tracker.RecordBlock("claude", "s1", Now.AddSeconds(1), target: null, ruleId: "deny-secrets");
        var e3 = tracker.RecordBlock("claude", "s1", Now.AddSeconds(2), target: "   ", ruleId: "deny-secrets");
        Assert.Equal(3, e3.CountInWindow);
        Assert.True(e3.Tripped);
        Assert.True(e3.NewlyTripped);
    }

    // =========================================================================
    // 3. ProtectionPathFamily (TP-CRITICAL + FP-HIGH)
    // =========================================================================

    [Theory]
    [InlineData(@"C:\Users\alice\Downloads\1.0.0\setup.exe", @"C:\Users\alice\Downloads\2.0.0\setup.exe")]
    [InlineData(@"C:\Users\alice\AppData\Local\Temp\deadbeef01234567\tool.exe", @"C:\Users\alice\AppData\Local\Temp\cafebabe89abcdef\tool.exe")]
    [InlineData(@"C:\Users\Public\app-1.0.0\run.exe", @"C:\Users\Public\app-2.0.0\run.exe")]
    [InlineData("/tmp/deadbeef01234567/payload", "/tmp/cafebabe89abcdef/payload")]
    [InlineData("/dev/shm/1.0.0/payload", "/dev/shm/2.0.0/payload")]
    public void Untrusted_staging_paths_never_wildcard_collapse_tp_retention(string pathA, string pathB)
    {
        var keyA = ProtectionPathFamily.Key(pathA);
        var keyB = ProtectionPathFamily.Key(pathB);

        Assert.DoesNotContain("*", keyA);
        Assert.NotEqual(keyA, keyB);
    }

    [Fact]
    public void AppTranslocation_and_trusted_root_toolchains_normalize_while_untrusted_paths_do_not()
    {
        // FP fix: macOS AppTranslocation UUIDs collapse.
        var transA = ProtectionPathFamily.Key("/private/var/folders/ab/cd/T/AppTranslocation/11111111-2222-3333-4444-555555555555/d/Foo.app/Contents/MacOS/Foo");
        var transB = ProtectionPathFamily.Key("/private/var/folders/ab/cd/T/AppTranslocation/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/d/Foo.app/Contents/MacOS/Foo");
        Assert.Equal(transA, transB);

        // FP fix: JDK, Node, and JetBrains normalize inside trusted install roots.
        Assert.Equal(
            ProtectionPathFamily.Key(@"C:\Program Files\Java\jdk-21.0.2\bin\java.exe"),
            ProtectionPathFamily.Key(@"C:\Program Files\Java\jdk-21.0.5\bin\java.exe"));
        Assert.Equal(
            ProtectionPathFamily.Key(@"C:\Users\alice\.nvm\node-v20.11.1-win-x64\node.exe"),
            ProtectionPathFamily.Key(@"C:\Users\alice\.nvm\node-v22.14.0-win-x64\node.exe"));
        Assert.Equal(
            ProtectionPathFamily.Key(@"C:\Program Files\JetBrains\Rider 2024.2\bin\rider64.exe"),
            ProtectionPathFamily.Key(@"C:\Program Files\JetBrains\Rider 2024.3\bin\rider64.exe"));

        // TP retention: Outside trusted install roots, JDK/JetBrains/Node folders do NOT collapse.
        Assert.NotEqual(
            ProtectionPathFamily.Key(@"C:\Users\alice\Desktop\jdk-21.0.2\bin\java.exe"),
            ProtectionPathFamily.Key(@"C:\Users\alice\Desktop\jdk-21.0.5\bin\java.exe"));
        Assert.NotEqual(
            ProtectionPathFamily.Key(@"C:\Users\alice\Desktop\Rider 2024.2\evil.exe"),
            ProtectionPathFamily.Key(@"C:\Users\alice\Desktop\Rider 2024.3\evil.exe"));
    }

    // =========================================================================
    // 4. ProtectedProcesses & AgentExecutables (TP-CRITICAL)
    // =========================================================================

    [Fact]
    public void Writable_windows_subpaths_programdata_windowsapps_and_unsigned_modules_are_not_blindly_ignored()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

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

        // TP retention: canonical Windows System32 binaries remain ignored, and svchost in Temp is NOT critical.
        Assert.True(ProtectedProcesses.IsIgnored(Path.Combine(win, "System32", "svchost.exe")));
        Assert.True(ProtectedProcesses.IsCriticalSystemProcess("svchost.exe", Path.Combine(win, "System32", "svchost.exe")));
        Assert.False(ProtectedProcesses.IsCriticalSystemProcess("svchost.exe", Path.Combine(win, "Temp", "svchost.exe")));
    }

    [Fact]
    public void AgentExecutables_matches_unix_forward_slash_path_hints()
    {
        Assert.True(AgentExecutables.IsAgentPath("/home/alice/.claude/runtime-helper"));
        Assert.True(AgentExecutables.IsAgentPath("/Users/alice/.codex/bin/node"));
        Assert.True(AgentExecutables.IsAgentPath("/opt/opencode-cli/helper"));
        Assert.False(AgentExecutables.IsAgentPath("/usr/bin/curl"));
    }

    // =========================================================================
    // 5. PrivacyShieldPolicy (FP+TP-HIGH)
    // =========================================================================

    [Fact]
    public void PrivacyShieldPolicy_protects_os_apple_2fa_crypto_vpn_and_linux_repo_domains()
    {
        var settings = new PrivacyShieldSettings
        {
            Categories = PrivacyCategory.Ads | PrivacyCategory.Tracking | PrivacyCategory.Telemetry | PrivacyCategory.Malware | PrivacyCategory.Phishing,
            EnabledSourceIds = ["external-feed"],
        };
        string[] domains =
        [
            "captive.apple.com",
            "ocsp.apple.com",
            "duosecurity.com",
            "metamask.io",
            "nordvpn.com",
            "security.debian.org",
            "flathub.org",
            "dl.fedoraproject.org",
        ];
        var rules = domains.Select(d => new PrivacyShieldStoredRule(d, "external-feed", PrivacyCategory.Tracking, Now));
        var policy = PrivacyShieldPolicy.Create(settings, rules);

        foreach (var domain in domains)
        {
            var decision = policy.Evaluate(domain);
            Assert.False(decision.Blocked, $"Expected {domain} to be protected from third-party catalog blocks.");
        }
    }

    [Fact]
    public void Multi_tenant_platforms_protect_exact_apex_while_allowing_subdomain_blocks()
    {
        var settings = new PrivacyShieldSettings
        {
            Categories = PrivacyCategory.Phishing | PrivacyCategory.Malware | PrivacyCategory.Tracking,
            EnabledSourceIds = ["threat-feed"],
        };
        var rules = new[]
        {
            new PrivacyShieldStoredRule("itch.io", "threat-feed", PrivacyCategory.Phishing, Now),
            new PrivacyShieldStoredRule("evil-game.itch.io", "threat-feed", PrivacyCategory.Phishing, Now),
            new PrivacyShieldStoredRule("atlassian.net", "threat-feed", PrivacyCategory.Phishing, Now),
            new PrivacyShieldStoredRule("fake-sso.atlassian.net", "threat-feed", PrivacyCategory.Phishing, Now),
            new PrivacyShieldStoredRule("notion.so", "threat-feed", PrivacyCategory.Malware, Now),
            new PrivacyShieldStoredRule("stealer-doc.notion.so", "threat-feed", PrivacyCategory.Malware, Now),
        };
        var policy = PrivacyShieldPolicy.Create(settings, rules);

        // FP fix: exact apex remains protected.
        Assert.False(policy.Evaluate("itch.io").Blocked);
        Assert.False(policy.Evaluate("atlassian.net").Blocked);
        Assert.False(policy.Evaluate("notion.so").Blocked);

        // TP retention: malicious subdomains on multi-tenant platforms ARE blocked.
        Assert.True(policy.Evaluate("evil-game.itch.io").Blocked);
        Assert.True(policy.Evaluate("fake-sso.atlassian.net").Blocked);
        Assert.True(policy.Evaluate("stealer-doc.notion.so").Blocked);
    }

    [Fact]
    public void Exact_host_malware_or_phishing_catalog_blocks_on_protected_subdomains_succeed_while_ads_and_apex_stay_protected()
    {
        var settings = new PrivacyShieldSettings
        {
            Categories = PrivacyCategory.Ads | PrivacyCategory.Malware | PrivacyCategory.Phishing,
            EnabledSourceIds = ["threat-feed"],
        };
        var rules = new[]
        {
            new PrivacyShieldStoredRule("dropbox.com", "threat-feed", PrivacyCategory.Malware, Now),
            new PrivacyShieldStoredRule("evil-dropper.dropbox.com", "threat-feed", PrivacyCategory.Malware, Now),
            new PrivacyShieldStoredRule("ads.dropbox.com", "threat-feed", PrivacyCategory.Ads, Now),
            new PrivacyShieldStoredRule("phish-invite.discord.com", "threat-feed", PrivacyCategory.Phishing, Now),
        };
        var policy = PrivacyShieldPolicy.Create(settings, rules);

        // TP retention: exact-host Malware/Phishing catalog entries on subdomains ARE blocked.
        Assert.True(policy.Evaluate("evil-dropper.dropbox.com").Blocked);
        Assert.True(policy.Evaluate("phish-invite.discord.com").Blocked);

        // FP protection: apex, non-listed sibling subdomains, and Ads/Tracking entries stay allowed.
        Assert.False(policy.Evaluate("dropbox.com").Blocked);
        Assert.False(policy.Evaluate("www.dropbox.com").Blocked);
        Assert.False(policy.Evaluate("ads.dropbox.com").Blocked);
    }

    // =========================================================================
    // 6. macOS Swift Filter Contract Checks (RuleTable, FilterDataProvider, FlowInspector)
    // =========================================================================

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
