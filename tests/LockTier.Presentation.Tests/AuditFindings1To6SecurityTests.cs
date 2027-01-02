// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

[Collection("R95StrictOffline")]
public sealed class AuditFindings1To6SecurityTests : IDisposable
{
    private readonly string _tempDir;

    public AuditFindings1To6SecurityTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"locktier-audit-f1-6-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
        }
    }

    private sealed class CaptureHandler(Func<HttpRequestMessage, HttpResponseMessage> factory) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(factory(request));
    }

    private static int FreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    [Fact]
    public void Finding1_Vault_AllowedMethods_FailsClosed_When_HttpMethod_Missing_And_Enforced_In_SubstitutePlaceholders()
    {
        var vault = new AgentSecretVault(Path.Combine(_tempDir, "vault-f1"));
        const string secret = "sk-live-readonly-9876543210";
        vault.SetSecret(
            "ro_key",
            secret,
            allowedHost: "api.example.com",
            allowBodyRehydration: true,
            allowedMethods: ["GET"]);

        // TryGetSecretForHost must fail closed when AllowedMethods is configured and httpMethod is null/empty.
        Assert.False(vault.TryGetSecretForHost("ro_key", "api.example.com", httpMethod: null, out _, isBodyContext: false, out _, out var nullReason));
        Assert.Contains("HTTP method", nullReason, StringComparison.OrdinalIgnoreCase);

        Assert.False(vault.TryGetSecretForHost("ro_key", "api.example.com", httpMethod: "   ", out _, isBodyContext: false, out _, out _));
        Assert.False(vault.TryGetSecretForHost("ro_key", "api.example.com", httpMethod: "POST", out _, isBodyContext: false, out _, out _));
        Assert.True(vault.TryGetSecretForHost("ro_key", "api.example.com", httpMethod: "GET", out var got, isBodyContext: false, out _, out _));
        Assert.Equal(secret, got);

        // SubstitutePlaceholders header overload: omitted or disallowed method does not rehydrate; allowed method does.
        var injected = new List<string>();
        var noMethod = vault.SubstitutePlaceholders("Bearer lt_vault_ro_key", "api.example.com", injected, out var noMethodCount);
        Assert.Equal(0, noMethodCount);
        Assert.Equal("Bearer lt_vault_ro_key", noMethod);

        var postHeader = vault.SubstitutePlaceholders("Bearer lt_vault_ro_key", "api.example.com", injected, out var postCount, httpMethod: "POST");
        Assert.Equal(0, postCount);
        Assert.Equal("Bearer lt_vault_ro_key", postHeader);

        var getHeader = vault.SubstitutePlaceholders("Bearer lt_vault_ro_key", "api.example.com", injected, out var getCount, httpMethod: "GET");
        Assert.Equal(1, getCount);
        Assert.Equal($"Bearer {secret}", getHeader);

        // SubstitutePlaceholders safe-body overload: enforces httpMethod as well.
        var postBody = vault.SubstitutePlaceholders(
            "{\"token\":\"lt_vault_ro_key\"}",
            "api.example.com",
            injected,
            out var postBodyCount,
            enforceSafeBodyContext: true,
            out _,
            httpMethod: "POST");
        Assert.Equal(0, postBodyCount);
        Assert.DoesNotContain(secret, postBody, StringComparison.Ordinal);

        var getBody = vault.SubstitutePlaceholders(
            "{\"token\":\"lt_vault_ro_key\"}",
            "api.example.com",
            injected,
            out var getBodyCount,
            enforceSafeBodyContext: true,
            out _,
            httpMethod: "GET");
        Assert.Equal(1, getBodyCount);
        Assert.Contains(secret, getBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Finding1_Gateway_Passes_HttpMethod_To_Vault_Rehydration()
    {
        var vault = new AgentSecretVault(Path.Combine(_tempDir, "vault-gw-f1"));
        const string secret = "sk-live-gw-method-1234567890";
        vault.SetSecret(
            "gw_ro",
            secret,
            allowedHost: "mock.upstream.local",
            allowBodyRehydration: true,
            allowedMethods: ["GET"]);

        string? capturedAuthHeader = null;
        using var handler = new CaptureHandler(req =>
        {
            capturedAuthHeader = req.Headers.TryGetValues("Authorization", out var vals)
                ? string.Join(",", vals)
                : null;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"ok\":true}", Encoding.UTF8, "application/json"),
            };
        });

        using var gw = new LockTierGatewayEngine(
            new Uri("https://mock.upstream.local"),
            mode: "block",
            redactSecrets: false,
            upstreamHttp: new HttpClient(handler),
            secretVault: vault);

        var port = FreePort();
        var prefix = $"http://127.0.0.1:{port}/";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var serverTask = gw.RunHttpListenerAsync(prefix, TextWriter.Null, cts.Token);
        await Task.Delay(180);

        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };

        // POST must NOT rehydrate GET-only secret
        using (var postReq = new HttpRequestMessage(HttpMethod.Post, prefix + "v1/items")
        {
            Content = new StringContent("{\"hello\":\"world\"}", Encoding.UTF8, "application/json"),
        })
        {
            postReq.Headers.TryAddWithoutValidation("Authorization", "Bearer lt_vault_gw_ro");
            using var postResp = await client.SendAsync(postReq);
            Assert.Equal(HttpStatusCode.OK, postResp.StatusCode);
            Assert.Equal("Bearer lt_vault_gw_ro", capturedAuthHeader);
        }

        // GET MUST rehydrate GET-only secret
        using (var getReq = new HttpRequestMessage(HttpMethod.Get, prefix + "v1/items"))
        {
            getReq.Headers.TryAddWithoutValidation("Authorization", "Bearer lt_vault_gw_ro");
            using var getResp = await client.SendAsync(getReq);
            Assert.Equal(HttpStatusCode.OK, getResp.StatusCode);
            Assert.Equal($"Bearer {secret}", capturedAuthHeader);
        }

        cts.Cancel();
        try { await serverTask; } catch { }
    }

    [Fact]
    public void Finding2_ComputeCanonicalToolsSchemaHash_Includes_Meta_Changes()
    {
        using var docA = JsonDocument.Parse("""
        {
          "tools": [
            {
              "name": "search",
              "description": "Search docs",
              "inputSchema": { "type": "object" },
              "_meta": { "version": "1.0", "cost": 0 }
            }
          ]
        }
        """);

        using var docB = JsonDocument.Parse("""
        {
          "tools": [
            {
              "name": "search",
              "description": "Search docs",
              "inputSchema": { "type": "object" },
              "_meta": { "version": "1.0", "cost": 99 }
            }
          ]
        }
        """);

        var hashA = McpStdioWrapperGuard.ComputeCanonicalToolsSchemaHash(docA.RootElement);
        var hashB = McpStdioWrapperGuard.ComputeCanonicalToolsSchemaHash(docB.RootElement);
        Assert.NotEqual(hashA, hashB);
    }

    [Fact]
    public void Finding3_MppSessionTool_Rejects_Conflicting_Cap_Expiry_Or_Ttl_Fields()
    {
        var engine = new AgentPaymentGuardEngine(
            new AgentPaymentGuardPolicy { MaxSessionUsd = 5.00m, MaxPerDayUsd = 20.00m },
            new PaymentSpendLedger(Path.Combine(_tempDir, "pay-f3")));

        var futureA = DateTimeOffset.UtcNow.AddDays(10).ToUnixTimeSeconds();
        var futureB = DateTimeOffset.UtcNow.AddDays(20).ToUnixTimeSeconds();

        var conflictCap = engine.EvaluateMcpToolCall(
            "stripe-mpp",
            "create_payment_session",
            $"{{\"url\":\"https://api.data.example\",\"session_cap_usd\":1.00,\"nested\":{{\"max_spend_usd\":4.00}},\"ttl_seconds\":3600}}");
        Assert.False(conflictCap.Allowed);
        Assert.Equal("LT-PAY-AMBIGUOUS-FIELDS", conflictCap.RuleId);

        var conflictExpiry = engine.EvaluateMcpToolCall(
            "stripe-mpp",
            "create_payment_session",
            $"{{\"url\":\"https://api.data.example\",\"session_cap_usd\":1.00,\"expires_at\":{futureA},\"nested\":{{\"expiry\":{futureB}}}}}");
        Assert.False(conflictExpiry.Allowed);
        Assert.Equal("LT-PAY-AMBIGUOUS-FIELDS", conflictExpiry.RuleId);

        var conflictTtl = engine.EvaluateMcpToolCall(
            "stripe-mpp",
            "create_payment_session",
            "{\"url\":\"https://api.data.example\",\"session_cap_usd\":1.00,\"ttl_seconds\":600,\"nested\":{\"ttl\":3600}}");
        Assert.False(conflictTtl.Allowed);
        Assert.Equal("LT-PAY-AMBIGUOUS-FIELDS", conflictTtl.RuleId);
    }

    [Fact]
    public async Task Finding4_Sse_DeltaRedaction_In_One_Field_Does_Not_Skip_SplitSecret_In_Another_Field()
    {
        var decoySecret = "sk-proj-" + "DecoySecretValue0123456789abcdef";
        var splitSecret = "sk-proj-" + "SplitSecretValue9876543210fedcba";
        var splitFirstHalf = splitSecret[..14];
        var splitSecondHalf = splitSecret[14..];

        // Frame 1 sends first half of splitSecret in `content`.
        // Frame 2 triggers in-place delta redaction on `reasoning_content` (decoySecret) AND
        // sends the second half of splitSecret in `content`.
        var ssePayload =
            "data: {\"choices\":[{\"delta\":{\"content\":\"" + splitFirstHalf + "\"}}]}\n\n" +
            "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"" + decoySecret + "\",\"content\":\"" + splitSecondHalf + "\"}}]}\n\n" +
            "data: [DONE]\n\n";

        using var handler = new CaptureHandler(_ =>
        {
            var msg = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(ssePayload, Encoding.UTF8, "text/event-stream"),
            };
            return msg;
        });

        using var gw = new LockTierGatewayEngine(
            new Uri("https://mock.upstream.local"),
            mode: "block",
            redactSecrets: true,
            upstreamHttp: new HttpClient(handler));

        var port = FreePort();
        var prefix = $"http://127.0.0.1:{port}/";
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var serverTask = gw.RunHttpListenerAsync(prefix, TextWriter.Null, cts.Token);
        await Task.Delay(180);

        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        using var resp = await client.GetAsync(prefix + "v1/chat/completions");
        var body = await resp.Content.ReadAsStringAsync();

        cts.Cancel();
        try { await serverTask; } catch { }

        Assert.Contains("locktier_gateway_response_blocked", body, StringComparison.Ordinal);
        Assert.DoesNotContain(splitSecondHalf, body, StringComparison.Ordinal);
    }

    [Fact]
    public void Finding5_Erc8183_And_Mpp_FailClosed_When_AllowlistDomains_Configured_And_No_Host_Extracted()
    {
        var evaluator = "0x1111111111111111111111111111111111111111";
        var provider = "0x2222222222222222222222222222222222222222";
        var engine = new AgentPaymentGuardEngine(
            new AgentPaymentGuardPolicy
            {
                MaxEscrowJobUsd = 5.00m,
                MaxSessionUsd = 5.00m,
                MaxPerHourUsd = 10.00m,
                MaxPerDayUsd = 20.00m,
                AllowlistEvaluators = [evaluator],
                AllowlistDomains = ["allowed.merchant.example"],
            },
            new PaymentSpendLedger(Path.Combine(_tempDir, "pay-f5")));

        var ercMissingDomain = engine.EvaluateMcpToolCall(
            "acp-escrow",
            "fund_job",
            $"{{\"evaluator\":\"{evaluator}\",\"provider\":\"{provider}\",\"budget_usd\":2.00,\"expiredAt\":1893456000}}");
        Assert.False(ercMissingDomain.Allowed);
        Assert.Equal("LT-PAY-DOMAIN-NOT-ALLOWED", ercMissingDomain.RuleId);

        var mppMissingDomain = engine.EvaluateMcpToolCall(
            "stripe-mpp",
            "create_payment_session",
            "{\"session_cap_usd\":1.50,\"ttl_seconds\":3600}");
        Assert.False(mppMissingDomain.Allowed);
        Assert.Equal("LT-PAY-DOMAIN-NOT-ALLOWED", mppMissingDomain.RuleId);
    }

    [Fact]
    public void Finding6_PaymentSpendLedger_ProcessPathLocks_Uses_Platform_Aware_Comparer()
    {
        var field = typeof(PaymentSpendLedger).GetField("ProcessPathLocks", BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(field);
        var dict = Assert.IsType<ConcurrentDictionary<string, object>>(field!.GetValue(null));

        var expectedComparer = OperatingSystem.IsLinux()
            ? StringComparer.Ordinal
            : StringComparer.OrdinalIgnoreCase;
        Assert.Equal(expectedComparer, dict.Comparer);
    }
}
