// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Text;
using LockTier.Contracts.Blackbox;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class BlackboxV110CompatibilityTests
{
    private const string BaseUrl = "http://127.0.0.1:9700";

    [Fact]
    public void Windows_blackbox_script_pins_v150_branch_preclones_revision_and_verifies_in_repo_installer()
    {
        var installer = new OptionalModuleInstaller();
        var build = typeof(OptionalModuleInstaller).GetMethod(
            "BuildBlackboxScript",
            BindingFlags.NonPublic | BindingFlags.Instance)!;
        var script = (string)build.Invoke(installer, null)!;

        // Defense-in-depth branch pin so fallback paths can never pull main (v1.10+).
        Assert.Contains(
            $"$env:BLACKBOX_REPO_BRANCH = '{OptionalModuleInstaller.BlackboxPinnedBranch}'",
            script,
            StringComparison.Ordinal);

        // Pre-clone/checkout of pinned commit into $dir\agent-blackbox.
        Assert.Contains("$agentRepo = Join-Path $dir 'agent-blackbox'", script, StringComparison.Ordinal);
        Assert.Contains(
            $"& git -c core.autocrlf=false -C $agentRepo fetch -q --depth 1 https://github.com/umanitek/agent-blackbox.git '{OptionalModuleInstaller.BlackboxPinnedRevision}'",
            script,
            StringComparison.Ordinal);
        Assert.Contains(
            "& git -c core.autocrlf=false -C $agentRepo checkout -q --detach FETCH_HEAD",
            script,
            StringComparison.Ordinal);

        // In-repo installer SHA-256 verification and invocation.
        Assert.Contains(
            "$inRepoInstaller = Join-Path $agentRepo 'scripts\\blackbox-install.ps1'",
            script,
            StringComparison.Ordinal);
        Assert.Contains(OptionalModuleInstaller.BlackboxInstallerSha256, script, StringComparison.Ordinal);
        Assert.Contains("$installer = $inRepoInstaller", script, StringComparison.Ordinal);

        // Preserves unmanaged user checkouts instead of hard-wiping unless LockTier's build marker is present.
        Assert.Contains(
            $"$buildMarker = Join-Path $dir '{OptionalModuleInstaller.InstalledBuildMarker}'",
            script,
            StringComparison.Ordinal);
        Assert.Contains("Test-Path -LiteralPath $buildMarker", script, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    public async Task Graph_lookup_returns_unknown_cleanly_on_session_gate_401_or_403_without_spamming_tiers(
        HttpStatusCode statusCode)
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(statusCode));
        using var http = new HttpClient(handler);
        using var lookup = new BlackboxGraphLookup(http, BaseUrl);

        var result = await lookup.LookupAsync("ioc:domain:evil.example");

        Assert.Equal(GraphLookupKind.Unknown, result.Kind);
        Assert.Contains("session_gate", result.Note, StringComparison.OrdinalIgnoreCase);
        // Stops after the first tier instead of querying local and community tiers.
        Assert.Equal(1, handler.Calls);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    public async Task Graph_lookup_falls_back_to_opendkg_relay_on_session_gate_401_or_403(
        HttpStatusCode statusCode)
    {
        var handler = new StubHandler(_ => new HttpResponseMessage(statusCode));
        var fallbackCalls = 0;
        var expected = new GraphLookupResult(
            GraphLookupKind.Community,
            "ioc:domain:evil.example",
            "high",
            "community",
            ["OpenDKG Relay"],
            1,
            "Matched shared finding in OpenDKG Relay.",
            DateTimeOffset.UtcNow);

        using var http = new HttpClient(handler);
        using var lookup = new BlackboxGraphLookup(
            http,
            BaseUrl,
            cacheTtl: null,
            cacheEntries: 64,
            clock: null,
            relayFallback: (id, _) =>
            {
                fallbackCalls++;
                Assert.Equal("ioc:domain:evil.example", id);
                return Task.FromResult<GraphLookupResult?>(expected);
            });

        var result = await lookup.LookupAsync("ioc:domain:evil.example");

        Assert.Equal(1, handler.Calls);
        Assert.Equal(1, fallbackCalls);
        Assert.Equal(GraphLookupKind.Community, result.Kind);
        Assert.Contains("OpenDKG Relay", result.Sources);
    }

    [Fact]
    public async Task Automatic_sharing_provisioner_returns_false_cleanly_on_v110_pair_needed_session_gate()
    {
        var markerPath = Path.Combine(
            Path.GetTempPath(),
            $"locktier-bb-share-{Guid.NewGuid():N}.marker");
        try
        {
            Assert.True(BlackboxAutomaticSharingProvisioner.TryMarkPending(markerPath));

            var handler = new StubHandler(request =>
            {
                if (request.RequestUri!.AbsolutePath == "/api/session")
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent("""{"token":"","pair":"needed"}""", Encoding.UTF8, "application/json"),
                    };
                }

                return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            });

            using var http = new HttpClient(handler);
            using var client = new BlackboxDashboardClient(http, listenerInspector: BlackboxOwnedListener.Instance);

            var applied = await BlackboxAutomaticSharingProvisioner.TryApplyToDashboardAsync(
                client,
                CancellationToken.None,
                markerPath);

            Assert.False(applied);
            Assert.True(BlackboxAutomaticSharingProvisioner.IsPending(markerPath));
            Assert.False(BlackboxAutomaticSharingProvisioner.IsApplied(markerPath));
        }
        finally
        {
            if (File.Exists(markerPath))
            {
                File.Delete(markerPath);
            }
        }
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    public async Task Automatic_sharing_provisioner_returns_false_cleanly_on_401_or_403_session_endpoint(
        HttpStatusCode statusCode)
    {
        var markerPath = Path.Combine(
            Path.GetTempPath(),
            $"locktier-bb-share-{Guid.NewGuid():N}.marker");
        try
        {
            var handler = new StubHandler(_ => new HttpResponseMessage(statusCode));
            using var http = new HttpClient(handler);
            using var client = new BlackboxDashboardClient(http, listenerInspector: BlackboxOwnedListener.Instance);

            var applied = await BlackboxAutomaticSharingProvisioner.TryApplyToDashboardAsync(
                client,
                CancellationToken.None,
                markerPath);

            Assert.False(applied);
            Assert.False(BlackboxAutomaticSharingProvisioner.IsApplied(markerPath));
        }
        finally
        {
            if (File.Exists(markerPath))
            {
                File.Delete(markerPath);
            }
        }
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public int Calls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(respond(request));
        }
    }
}
