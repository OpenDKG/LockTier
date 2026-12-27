// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Text;
using LockTier.Contracts.Privacy;
using Xunit;

namespace LockTier.Service.Tests;

[Collection("R105StrictOfflineSerial")]
public sealed class PrivacyShieldSourceTests
{
    [Fact]
    public async Task Catalogued_source_is_downloaded_parsed_and_normalized()
    {
        var source = new PrivacyShieldSourceInfo(
            "test",
            "Test source",
            "https://example.test/list",
            "MIT",
            PrivacyCategory.Ads,
            "test");
        using var client = new HttpClient(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(
                "0.0.0.0 ads.example\n*.tracker.example\nbad..example\n",
                Encoding.UTF8,
                "text/plain"),
        }));
        using var updater = new PrivacyShieldSourceUpdater(client);

        var result = await updater.UpdateAsync([source], CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal(2, result.Rules.Count);
        Assert.Contains(result.Rules, rule => rule.Domain == "ads.example");
        Assert.Contains(result.Rules, rule => rule.Domain == "tracker.example");
        Assert.Equal(2, result.Sources.Single().Entries);
    }

    [Fact]
    public async Task Malware_source_upgrades_a_duplicate_ad_rule_instead_of_skipping_it()
    {
        var ads = new PrivacyShieldSourceInfo(
            "ads",
            "Ads source",
            "https://example.test/ads",
            "MIT",
            PrivacyCategory.Ads | PrivacyCategory.Tracking,
            "test");
        var malware = new PrivacyShieldSourceInfo(
            "malware",
            "Malware source",
            "https://example.test/malware",
            "MIT",
            PrivacyCategory.Malware,
            "test");

        using var client = new HttpClient(new StubHandler(request =>
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    request.RequestUri!.AbsolutePath.EndsWith("malware", StringComparison.Ordinal)
                        ? "shared.example\nonly-malware.example\n"
                        : "shared.example\nads-only.example\n",
                    Encoding.UTF8,
                    "text/plain"),
            }));
        using var updater = new PrivacyShieldSourceUpdater(client);

        var result = await updater.UpdateAsync([ads, malware], CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal(3, result.Rules.Count);

        var shared = result.Rules.Single(rule => rule.Domain == "shared.example");
        Assert.True(shared.Category.HasFlag(PrivacyCategory.Malware));
        Assert.True(shared.Category.HasFlag(PrivacyCategory.Ads));

        var adsOnly = result.Rules.Single(rule => rule.Domain == "ads-only.example");
        Assert.False(adsOnly.Category.HasFlag(PrivacyCategory.Malware));
        Assert.True(result.Rules.Single(rule => rule.Domain == "only-malware.example")
            .Category.HasFlag(PrivacyCategory.Malware));
    }

    [Fact]
    public async Task Failed_source_does_not_produce_a_partial_update()
    {
        var source = new PrivacyShieldSourceInfo(
            "test",
            "Test source",
            "https://example.test/list",
            "MIT",
            PrivacyCategory.Ads,
            "test");
        using var client = new HttpClient(new StubHandler(_ =>
            new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        using var updater = new PrivacyShieldSourceUpdater(client);

        var result = await updater.UpdateAsync([source], CancellationToken.None);

        Assert.False(result.Success);
        Assert.Empty(result.Rules);
        Assert.NotNull(result.Sources.Single().Error);
    }

    [Fact]
    public void Rule_store_round_trips_and_keeps_previous_snapshot()
    {
        var path = Path.Combine(Path.GetTempPath(), $"locktier-rules-{Guid.NewGuid():N}.json");
        var previous = path + ".previous";
        try
        {
            var store = new PrivacyShieldRuleStore(path);
            var first = new[]
            {
                new PrivacyShieldStoredRule(
                    "first.example",
                    "test",
                    PrivacyCategory.Ads,
                    DateTimeOffset.UtcNow),
            };
            var second = new[]
            {
                new PrivacyShieldStoredRule(
                    "second.example",
                    "test",
                    PrivacyCategory.Tracking,
                    DateTimeOffset.UtcNow),
            };

            Assert.True(store.Save(first));
            Assert.True(store.Save(second));

            Assert.Equal("second.example", Assert.Single(store.Load()).Domain);
            Assert.True(File.Exists(previous));
            Assert.Equal("first.example", Assert.Single(new PrivacyShieldRuleStore(previous).Load()).Domain);
        }
        finally
        {
            File.Delete(path);
            File.Delete(previous);
        }
    }

    [Fact]
    public async Task Updater_processes_malware_sources_before_bulk_lists()
    {
        var adsSource = new PrivacyShieldSourceInfo(
            "bulk-ads",
            "Bulk Ads",
            "https://example.test/ads.txt",
            "MIT",
            PrivacyCategory.Ads,
            "ads");
        var tifSource = new PrivacyShieldSourceInfo(
            "hagezi-tif",
            "HaGeZi TIF",
            "https://example.test/tif.txt",
            "MIT",
            PrivacyCategory.Malware,
            "tif");
        var downloadOrder = new List<string>();
        using var client = new HttpClient(new StubHandler(request =>
        {
            downloadOrder.Add(request.RequestUri!.AbsolutePath);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("bad-domain.example\n"),
            };
        }));
        using var updater = new PrivacyShieldSourceUpdater(client);

        var result = await updater.UpdateAsync([adsSource, tifSource], CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal(["/tif.txt", "/ads.txt"], downloadOrder);
        Assert.Equal("hagezi-tif", Assert.Single(result.Rules).SourceId);
    }

    [Fact]
    public async Task Updater_processes_phishing_sources_before_bulk_lists()
    {
        var adsSource = new PrivacyShieldSourceInfo(
            "bulk-ads",
            "Bulk Ads",
            "https://example.test/ads.txt",
            "MIT",
            PrivacyCategory.Ads,
            "ads");
        var phishingSource = new PrivacyShieldSourceInfo(
            "phishing-filter",
            "Phishing Filter",
            "https://example.test/phishing.txt",
            "MIT",
            PrivacyCategory.Phishing,
            "phishing");
        var downloadOrder = new List<string>();
        using var client = new HttpClient(new StubHandler(request =>
        {
            downloadOrder.Add(request.RequestUri!.AbsolutePath);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("phish-domain.example\n"),
            };
        }));
        using var updater = new PrivacyShieldSourceUpdater(client);

        var result = await updater.UpdateAsync([adsSource, phishingSource], CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal(["/phishing.txt", "/ads.txt"], downloadOrder);
        Assert.Equal("phishing-filter", Assert.Single(result.Rules).SourceId);
        Assert.True(Assert.Single(result.Rules).Category.HasFlag(PrivacyCategory.Phishing));
    }

    [Fact]
    public async Task Transient_connection_reset_is_retried_and_succeeds()
    {
        var source = new PrivacyShieldSourceInfo(
            "oisd-big",
            "OISD Big",
            "https://example.test/oisd.txt",
            "MIT",
            PrivacyCategory.Ads,
            "oisd");
        var attempts = 0;
        using var client = new HttpClient(new StubHandler(_ =>
        {
            attempts++;
            if (attempts == 1)
            {
                throw new IOException("Unable to read data from the transport connection: An existing connection was forcibly closed by the remote host.");
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("retried-ads.example\n"),
            };
        }));
        using var updater = new PrivacyShieldSourceUpdater(client);

        var result = await updater.UpdateAsync([source], CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal(2, attempts);
        Assert.Equal("retried-ads.example", Assert.Single(result.Rules).Domain);
        Assert.Null(result.Error);
    }

    [Fact]
    public async Task Partial_source_failure_keeps_reachable_rules_and_reports_warning()
    {
        var goodSource = new PrivacyShieldSourceInfo(
            "hagezi-pro",
            "HaGeZi Pro",
            "https://example.test/hagezi.txt",
            "GPL-3.0",
            PrivacyCategory.Ads,
            "hagezi");
        var refusedSource = new PrivacyShieldSourceInfo(
            "phishing-database",
            "Phishing.Database active phishing domains",
            "https://example.test/refused.txt",
            "MIT",
            PrivacyCategory.Phishing,
            "phishing-database");
        using var client = new HttpClient(new StubHandler(request =>
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("refused.txt", StringComparison.Ordinal))
            {
                throw new HttpRequestException("No connection could be made because the target machine actively refused it.");
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("working-filter.example\n"),
            };
        }));
        using var updater = new PrivacyShieldSourceUpdater(client);

        var result = await updater.UpdateAsync([goodSource, refusedSource], CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal("working-filter.example", Assert.Single(result.Rules).Domain);
        Assert.Contains("phishing-database", result.Error, StringComparison.Ordinal);
        Assert.NotNull(result.Sources.Single(s => s.Id == "phishing-database").Error);
        Assert.Null(result.Sources.Single(s => s.Id == "hagezi-pro").Error);
    }

    [Fact]
    public async Task Updater_filters_anti_fp_protected_domains_during_feed_ingestion()
    {
        var source = new PrivacyShieldSourceInfo(
            "phishing-database",
            "Phishing.Database active phishing domains",
            "https://example.test/phishing-database.txt",
            "MIT",
            PrivacyCategory.Phishing,
            "phishing-database");
        using var client = new HttpClient(new StubHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(
                "0.0.0.0 github.io\n" +
                "0.0.0.0 stealer.github.io\n" +
                "0.0.0.0 dweb.link\n" +
                "0.0.0.0 opentrackr.org\n" +
                "0.0.0.0 tracker.opentrackr.org\n" +
                "0.0.0.0 exodus.desync.com\n" +
                "0.0.0.0 telegram.org\n" +
                "0.0.0.0 api.telegram.org\n" +
                "0.0.0.0 slack-redir.net\n" +
                "0.0.0.0 vercel.app\n" +
                "0.0.0.0 evil-metamask.vercel.app\n" +
                "0.0.0.0 pages.dev\n" +
                "0.0.0.0 phish.pages.dev\n" +
                "0.0.0.0 netlify.app\n" +
                "0.0.0.0 genuine-c2-malware.example\n",
                Encoding.UTF8,
                "text/plain"),
        }));
        using var updater = new PrivacyShieldSourceUpdater(client);

        var result = await updater.UpdateAsync([source], CancellationToken.None);

        Assert.True(result.Success);
        var keptDomains = result.Rules.Select(r => r.Domain).Order(StringComparer.Ordinal).ToArray();
        Assert.Equal(
            [
                "evil-metamask.vercel.app",
                "genuine-c2-malware.example",
                "phish.pages.dev",
                "stealer.github.io",
            ],
            keptDomains);
    }

    [Fact]
    public void Rule_store_load_pools_repeated_source_ids()
    {
        var path = Path.Combine(Path.GetTempPath(), $"locktier-rules-pool-{Guid.NewGuid():N}.json");
        try
        {
            var store = new PrivacyShieldRuleStore(path);
            var now = DateTimeOffset.UtcNow;
            var sourceA = new string("hagezi-pro".ToCharArray());
            var sourceB = new string("hagezi-pro".ToCharArray());
            Assert.False(ReferenceEquals(sourceA, sourceB));

            Assert.True(store.Save(
            [
                new PrivacyShieldStoredRule("one.example", sourceA, PrivacyCategory.Ads, now),
                new PrivacyShieldStoredRule("two.example", sourceB, PrivacyCategory.Ads, now),
            ]));

            var loaded = store.Load();
            Assert.Equal(2, loaded.Count);
            Assert.True(ReferenceEquals(loaded[0].SourceId, loaded[1].SourceId));
        }
        finally
        {
            File.Delete(path);
            File.Delete(path + ".previous");
        }
    }

    [Fact]
    public async Task Https_redirects_up_to_three_hops_are_followed()
    {
        var source = new PrivacyShieldSourceInfo(
            "oisd-big",
            "OISD Big",
            "https://big.oisd.nl/domainswild",
            "MIT",
            PrivacyCategory.Ads,
            "oisd");
        var visited = new List<string>();
        using var client = new HttpClient(new StubHandler(request =>
        {
            var url = request.RequestUri!.ToString();
            visited.Add(url);
            return url switch
            {
                "https://big.oisd.nl/domainswild" => Redirect(HttpStatusCode.MovedPermanently, "https://cdn.oisd.nl/step1"),
                "https://cdn.oisd.nl/step1" => Redirect(HttpStatusCode.Found, "/step2"),
                "https://cdn.oisd.nl/step2" => Redirect(HttpStatusCode.PermanentRedirect, "https://cdn.oisd.nl/final.txt"),
                _ => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("redirected-ads.example\n", Encoding.UTF8, "text/plain"),
                },
            };
        }));
        using var updater = new PrivacyShieldSourceUpdater(client);

        var result = await updater.UpdateAsync([source], CancellationToken.None);

        Assert.True(result.Success);
        Assert.Equal("redirected-ads.example", Assert.Single(result.Rules).Domain);
        Assert.Equal(
            [
                "https://big.oisd.nl/domainswild",
                "https://cdn.oisd.nl/step1",
                "https://cdn.oisd.nl/step2",
                "https://cdn.oisd.nl/final.txt",
            ],
            visited);
    }

    [Fact]
    public async Task Redirect_to_non_https_target_is_rejected()
    {
        var source = new PrivacyShieldSourceInfo(
            "oisd-big",
            "OISD Big",
            "https://big.oisd.nl/domainswild",
            "MIT",
            PrivacyCategory.Ads,
            "oisd");
        var requests = 0;
        using var client = new HttpClient(new StubHandler(_ =>
        {
            requests++;
            return Redirect(HttpStatusCode.Found, "http://insecure.example/list.txt");
        }));
        using var updater = new PrivacyShieldSourceUpdater(client);

        var result = await updater.UpdateAsync([source], CancellationToken.None);

        Assert.False(result.Success);
        Assert.Equal(1, requests);
        Assert.Contains("non-HTTPS", result.Sources.Single().Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Redirect_chain_exceeding_three_hops_is_rejected()
    {
        var source = new PrivacyShieldSourceInfo(
            "oisd-big",
            "OISD Big",
            "https://big.oisd.nl/hop0",
            "MIT",
            PrivacyCategory.Ads,
            "oisd");
        var requests = 0;
        using var client = new HttpClient(new StubHandler(request =>
        {
            requests++;
            return Redirect(HttpStatusCode.Found, $"https://big.oisd.nl/hop{requests}");
        }));
        using var updater = new PrivacyShieldSourceUpdater(client);

        var result = await updater.UpdateAsync([source], CancellationToken.None);

        Assert.False(result.Success);
        Assert.Equal(4, requests);
        Assert.Contains("maximum of 3 redirects", result.Sources.Single().Error, StringComparison.OrdinalIgnoreCase);
    }

    private static HttpResponseMessage Redirect(HttpStatusCode statusCode, string location)
    {
        var message = new HttpResponseMessage(statusCode);
        message.Headers.Location = new Uri(location, UriKind.RelativeOrAbsolute);
        return message;
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }
}
