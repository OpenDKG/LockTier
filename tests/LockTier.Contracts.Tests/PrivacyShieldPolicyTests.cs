// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Privacy;
using Xunit;

namespace LockTier.Contracts.Tests;

public sealed class PrivacyShieldPolicyTests
{
    [Fact]
    public void Domain_normalization_handles_case_and_trailing_dot()
    {
        Assert.Equal("example.com", PrivacyShieldPolicy.NormalizeDomain(" Example.COM. "));
        Assert.Equal("xn--bcher-kva.example", PrivacyShieldPolicy.NormalizeDomain("bücher.example"));
        Assert.Null(PrivacyShieldPolicy.NormalizeDomain("127.0.0.1"));
        Assert.Null(PrivacyShieldPolicy.NormalizeDomain(""));
        Assert.Null(PrivacyShieldPolicy.NormalizeDomain("-bad.example"));
    }

    [Fact]
    public void List_parser_supports_hosts_wildcards_and_comments()
    {
        var domains = PrivacyShieldPolicy.ParseList("""
            # comment
            0.0.0.0 ads.example
            127.0.0.1 tracker.example # inline
            *.wild.example
            ||adblock.example^
            bad..example
            advertisements.example
            """);

        Assert.Equal(
            ["ads.example", "tracker.example", "wild.example", "adblock.example", "advertisements.example"],
            domains);
    }

    [Fact]
    public void Single_label_domains_are_rejected()
    {
        Assert.Null(PrivacyShieldPolicy.NormalizeDomain("com"));
        Assert.Null(PrivacyShieldPolicy.NormalizeDomain("localhost"));
        Assert.Equal("example.com", PrivacyShieldPolicy.NormalizeDomain("example.com"));
        Assert.Empty(PrivacyShieldPolicy.ParseList("com\nlocalhost\n"));
    }

    [Fact]
    public void HaGeZi_sources_use_live_upstream_urls_without_stale_commit_pin()
    {
        var pro = Assert.Single(PrivacyShieldSourceCatalog.All, item => item.Id == "hagezi-pro");
        var tif = Assert.Single(PrivacyShieldSourceCatalog.All, item => item.Id == "hagezi-tif");
        var winoffice = Assert.Single(PrivacyShieldSourceCatalog.All, item => item.Id == "hagezi-native-winoffice");

        foreach (var source in new[] { pro, tif, winoffice })
        {
            Assert.Contains("raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/", source.Url, StringComparison.Ordinal);
            Assert.DoesNotContain("cdn.jsdelivr.net", source.Url, StringComparison.Ordinal);
            Assert.DoesNotContain("924bb2a830", source.Url, StringComparison.Ordinal);
            Assert.Equal(string.Empty, source.Sha256);
        }
    }

    [Fact]
    public void Allow_rule_wins_over_starter_block_rule()
    {
        var policy = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            Categories = PrivacyCategory.Ads,
            AllowedDomains = ["doubleclick.net"],
        });

        var decision = policy.Evaluate("ads.doubleclick.net");

        Assert.False(decision.Blocked);
        Assert.Equal("Matched an allow rule.", decision.Reason);
    }

    [Theory]
    [InlineData("safebrowsing.googleapis.com")]
    [InlineData("SafeBrowsing.GoogleApis.com.")]
    [InlineData("client.wns.windows.com")]
    [InlineData("bn2wns1.wns.windows.com")]
    [InlineData("nav.smartscreen.microsoft.com")]
    [InlineData("ctldl.windowsupdate.com")]
    [InlineData("ocsp.digicert.com")]
    public void Catalog_lists_cannot_block_security_critical_domains(string domain)
    {
        var now = DateTimeOffset.UtcNow;
        var policy = PrivacyShieldPolicy.Create(
            new PrivacyShieldSettings(),
            [
                new PrivacyShieldStoredRule("safebrowsing.googleapis.com", "strict-list", PrivacyCategory.Tracking, now),
                new PrivacyShieldStoredRule("googleapis.com", "strict-list", PrivacyCategory.Tracking, now),
                new PrivacyShieldStoredRule("client.wns.windows.com", "strict-list", PrivacyCategory.Telemetry, now),
                new PrivacyShieldStoredRule("bn2wns1.wns.windows.com", "strict-list", PrivacyCategory.Telemetry, now),
                new PrivacyShieldStoredRule("nav.smartscreen.microsoft.com", "strict-list", PrivacyCategory.Telemetry, now),
                new PrivacyShieldStoredRule("windowsupdate.com", "strict-list", PrivacyCategory.Telemetry, now),
                new PrivacyShieldStoredRule("digicert.com", "strict-list", PrivacyCategory.Tracking, now),
            ]);

        var decision = policy.Evaluate(domain);

        Assert.False(decision.Blocked);
        Assert.Equal("Security-critical domain; blocklists cannot block it.", decision.Reason);
    }

    [Theory]
    [InlineData("github.io")]
    [InlineData("dweb.link")]
    [InlineData("opentrackr.org")]
    [InlineData("tracker.opentrackr.org")]
    [InlineData("exodus.desync.com")]
    [InlineData("telegram.org")]
    [InlineData("api.telegram.org")]
    [InlineData("slack-redir.net")]
    [InlineData("vercel.app")]
    [InlineData("pages.dev")]
    [InlineData("netlify.app")]
    public void Catalog_lists_cannot_block_anti_fp_protected_dev_p2p_ipfs_and_chat_roots(string domain)
    {
        Assert.True(PrivacyShieldPolicy.IsProtectedDomain(domain));

        var now = DateTimeOffset.UtcNow;
        var policy = PrivacyShieldPolicy.Create(
            new PrivacyShieldSettings
            {
                Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Strict),
            },
            [
                new PrivacyShieldStoredRule(domain, "phishing-database", PrivacyCategory.Phishing, now),
                new PrivacyShieldStoredRule(domain, "cert-pl-domains", PrivacyCategory.Malware | PrivacyCategory.Phishing, now),
            ]);

        var decision = policy.Evaluate(domain);

        Assert.False(decision.Blocked);
        Assert.Equal("Essential application domain; third-party blocklists cannot break it.", decision.Reason);
    }

    [Theory]
    [InlineData("storeedgefd.dsx.mp.microsoft.com")]
    [InlineData("displaycatalog.mp.microsoft.com")]
    [InlineData("fe3cr.delivery.mp.microsoft.com")]
    [InlineData("update.microsoft.com")]
    [InlineData("licensing.mp.microsoft.com")]
    [InlineData("activation.sls.microsoft.com")]
    [InlineData("ols.officeapps.live.com")]
    [InlineData("officeclient.microsoft.com")]
    [InlineData("login.microsoftonline.com")]
    [InlineData("accounts.google.com")]
    [InlineData("okta.com")]
    [InlineData("github.com")]
    [InlineData("js.stripe.com")]
    [InlineData("api.stripe.com")]
    [InlineData("cardinalcommerce.com")]
    [InlineData("api.openai.com")]
    [InlineData("api.anthropic.com")]
    [InlineData("registry.npmjs.org")]
    [InlineData("pypi.org")]
    [InlineData("crates.io")]
    [InlineData("www.google.com")]
    [InlineData("search.google.com")]
    public void Protected_os_store_office_oauth_payments_ai_registries_and_search_override_all_8_catalog_lists(string domain)
    {
        var now = DateTimeOffset.UtcNow;
        var allRules = PrivacyShieldSourceCatalog.All
            .Select(src => new PrivacyShieldStoredRule(domain, src.Id, src.Category, now))
            .ToArray();

        foreach (var profile in new[] { PrivacyShieldProfile.Balanced, PrivacyShieldProfile.Strict })
        {
            var policy = PrivacyShieldPolicy.Create(
                new PrivacyShieldSettings
                {
                    Enabled = true,
                    Profile = profile,
                    Categories = PrivacyShieldCategories.ForProfile(profile) | PrivacyCategory.Malware | PrivacyCategory.Phishing,
                    EnabledSourceIds = PrivacyShieldSourceCatalog.All.Select(s => s.Id).ToArray(),
                },
                allRules);

            var decision = policy.Evaluate(domain);
            Assert.False(decision.Blocked, $"Domain '{domain}' was unexpectedly blocked under {profile}: {decision.Reason}");
        }
    }

    [Theory]
    [InlineData("evil-metamask.vercel.app")]
    [InlineData("phish.pages.dev")]
    [InlineData("stealer.github.io")]
    [InlineData("scam.netlify.app")]
    [InlineData("bafy.ipfs.dweb.link")]
    public void Phishing_subdomains_on_shared_hosting_platforms_are_blocked_when_listed(string domain)
    {
        Assert.False(PrivacyShieldPolicy.IsProtectedDomain(domain));

        var now = DateTimeOffset.UtcNow;
        var policy = PrivacyShieldPolicy.Create(
            new PrivacyShieldSettings
            {
                Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Strict),
            },
            [
                new PrivacyShieldStoredRule(domain, "phishing-database", PrivacyCategory.Phishing, now),
            ]);

        var decision = policy.Evaluate(domain);

        Assert.True(decision.Blocked);
        Assert.Equal(PrivacyCategory.Phishing, decision.Category);
        Assert.Equal(domain, decision.MatchedRule);
        Assert.Equal("phishing-database", decision.SourceId);
    }

    [Fact]
    public void Catalog_parent_block_still_applies_to_unprotected_siblings()
    {
        var policy = PrivacyShieldPolicy.Create(
            new PrivacyShieldSettings(),
            [new PrivacyShieldStoredRule("googleapis.com", "strict-list", PrivacyCategory.Tracking, DateTimeOffset.UtcNow)]);

        Assert.True(policy.Evaluate("ads.googleapis.com").Blocked);
        Assert.False(policy.Evaluate("safebrowsing.googleapis.com").Blocked);
    }

    [Fact]
    public void User_block_rule_still_applies_to_security_critical_domain()
    {
        var policy = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            BlockedDomains = ["client.wns.windows.com"],
        });

        Assert.True(policy.Evaluate("client.wns.windows.com").Blocked);
    }

    [Fact]
    public void Profile_categories_control_starter_rules()
    {
        var basic = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Basic),
        });
        Assert.True(basic.Evaluate("v10.events.data.microsoft.com").Blocked);
        Assert.False(basic.Evaluate("doubleclick.net").Blocked);

        var balanced = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Balanced),
        });
        Assert.True(balanced.Evaluate("ads.doubleclick.net").Blocked);
        Assert.Equal(PrivacyCategory.Ads, balanced.Evaluate("doubleclick.net").Category);
    }

    [Fact]
    public void Custom_domains_block_their_subdomains()
    {
        var policy = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            Categories = PrivacyCategory.None,
            BlockedDomains = ["custom.example"],
            AllowedDomains = ["safe.custom.example"],
        });

        Assert.True(policy.Evaluate("deep.custom.example").Blocked);
        Assert.False(policy.Evaluate("safe.custom.example").Blocked);
        Assert.False(policy.Evaluate("other.example").Blocked);
    }

    [Fact]
    public void Block_decision_carries_the_matching_source_for_local_provenance()
    {
        var policy = PrivacyShieldPolicy.Create(
            new PrivacyShieldSettings { Categories = PrivacyCategory.Malware },
            [
                new PrivacyShieldStoredRule(
                    "evil.example",
                    "urlhaus-domains",
                    PrivacyCategory.Malware,
                    DateTimeOffset.UtcNow),
            ]);

        var decision = policy.Evaluate("deep.evil.example");

        Assert.True(decision.Blocked);
        Assert.Equal("evil.example", decision.MatchedRule);
        Assert.Equal("urlhaus-domains", decision.SourceId);
        Assert.Equal(PrivacyCategory.Malware, decision.Category);
    }

    [Fact]
    public void Source_catalog_has_eight_license_cleared_entries()
    {
        var sources = PrivacyShieldSourceCatalog.All;

        Assert.Equal(8, sources.Count);
        Assert.Equal(
            sources.Count,
            sources.Select(source => source.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.Equal(
            [
                "cert-pl-domains=CC0-1.0", "hagezi-native-winoffice=GPL-3.0", "hagezi-pro=GPL-3.0",
                "hagezi-tif=GPL-3.0", "oisd-big=GPL-3.0", "phishing-database=MIT",
                "phishing-filter=CC-BY-SA-4.0", "urlhaus-domains=CC0-1.0 / MIT",
            ],
            sources.Select(source => $"{source.Id}={source.License}").Order(StringComparer.Ordinal));
        Assert.All(
            sources,
            source => Assert.DoesNotContain("MIT, ", source.Description, StringComparison.Ordinal));
        Assert.All(sources, source => Assert.StartsWith("https://", source.Url, StringComparison.Ordinal));

        // Only dedicated malware/phishing lists may claim the malware or phishing categories, so a
        // shared indicator is never an ad or tracker mislabelled as malware or phishing.
        var malware = sources
            .Where(source => source.Category.HasFlag(PrivacyCategory.Malware))
            .Select(source => (source.Id, source.Category))
            .ToArray();
        Assert.Equal(3, malware.Length);
        Assert.Contains(("urlhaus-domains", PrivacyCategory.Malware), malware);
        Assert.Contains(("hagezi-tif", PrivacyCategory.Malware | PrivacyCategory.Phishing), malware);
        Assert.Contains(("cert-pl-domains", PrivacyCategory.Malware | PrivacyCategory.Phishing), malware);

        var phishing = sources
            .Where(source => source.Category.HasFlag(PrivacyCategory.Phishing))
            .Select(source => (source.Id, source.Category))
            .ToArray();
        Assert.Equal(4, phishing.Length);
        Assert.Contains(("hagezi-tif", PrivacyCategory.Malware | PrivacyCategory.Phishing), phishing);
        Assert.Contains(("phishing-filter", PrivacyCategory.Phishing), phishing);
        Assert.Contains(("phishing-database", PrivacyCategory.Phishing), phishing);
        Assert.Contains(("cert-pl-domains", PrivacyCategory.Malware | PrivacyCategory.Phishing), phishing);

        Assert.True(PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Strict)
            .HasFlag(PrivacyCategory.Phishing));
        Assert.Equal("Phishing", PrivacyShieldCategories.Label(PrivacyCategory.Phishing));
    }

    [Fact]
    public void Rule_capacity_supports_all_catalogued_lists_and_auto_update_defaults()
    {
        Assert.True(PrivacyShieldPolicy.MaxRules >= 1_000_000);

        var defaults = new PrivacyShieldSettings();
        Assert.Equal(53, defaults.Port);
        Assert.True(defaults.AutoUpdateSources);
        Assert.Equal(24, defaults.AutoUpdateIntervalHours);
        Assert.Equal(string.Empty, defaults.PreferredAdapterAlias);
        Assert.False(defaults.AutoPointAdapterDns);
    }

    [Fact]
    public void With_settings_preserves_compiled_catalog_rules_across_category_and_allow_updates()
    {
        var initial = PrivacyShieldPolicy.Create(
            new PrivacyShieldSettings { Categories = PrivacyCategory.Ads },
            [
                new PrivacyShieldStoredRule("catalog.example", "hagezi-pro", PrivacyCategory.Ads, DateTimeOffset.UtcNow),
            ]);

        // Disabling Ads category suppresses Ads catalog rules while preserving custom rules (#61a).
        var disabledAds = initial.WithSettings(new PrivacyShieldSettings
        {
            Categories = PrivacyCategory.None,
            AllowedDomains = ["sub.catalog.example"],
            BlockedDomains = ["custom-only.example"],
        });

        Assert.False(disabledAds.Evaluate("catalog.example").Blocked);
        Assert.False(disabledAds.Evaluate("sub.catalog.example").Blocked);
        Assert.True(disabledAds.Evaluate("custom-only.example").Blocked);
        Assert.Equal(1, disabledAds.RuleCount);

        // Re-enabling Ads restores the compiled catalog rule without recompiling from disk.
        var reenabled = disabledAds.WithSettings(new PrivacyShieldSettings
        {
            Categories = PrivacyCategory.Ads,
            AllowedDomains = ["sub.catalog.example"],
            BlockedDomains = ["custom-only.example"],
        });
        Assert.True(reenabled.Evaluate("catalog.example").Blocked);
        Assert.Equal("hagezi-pro", reenabled.Evaluate("catalog.example").SourceId);
        Assert.False(reenabled.Evaluate("sub.catalog.example").Blocked);
        Assert.True(reenabled.Evaluate("custom-only.example").Blocked);

        using var reader = new StringReader("0.0.0.0 stream-a.example\nstream-b.example\n");
        var streamed = PrivacyShieldPolicy.ParseList(reader, 100);
        Assert.Equal(["stream-a.example", "stream-b.example"], streamed);
    }

    [Fact]
    public void Right_to_left_suffix_matching_blocks_domains_behind_more_than_128_leading_dots()
    {
        var policy = PrivacyShieldPolicy.Create(new PrivacyShieldSettings
        {
            Categories = PrivacyCategory.Ads,
        });

        var padded = string.Concat(Enumerable.Repeat("a.", 160)) + "doubleclick.net";
        var decision = policy.Evaluate(padded);

        Assert.True(decision.Blocked);
        Assert.Equal("doubleclick.net", decision.MatchedRule);
        Assert.False(decision.InvalidDomain);

        // Single-label localhost is a valid local passthrough (#60a); malformed labels remain InvalidDomain.
        var local = policy.Evaluate("localhost");
        Assert.False(local.Blocked);
        Assert.False(local.InvalidDomain);

        var unnormalizable = policy.Evaluate("-invalid.example");
        Assert.False(unnormalizable.Blocked);
        Assert.True(unnormalizable.InvalidDomain);
    }
}
