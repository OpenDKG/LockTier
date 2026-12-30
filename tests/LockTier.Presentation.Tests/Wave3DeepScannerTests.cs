// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Text;
using LockTier.Presentation.Scanning;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class Wave3DeepScannerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "locktier-w3-scan-" + Guid.NewGuid().ToString("N"));

    public Wave3DeepScannerTests()
    {
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_dir))
            {
                Directory.Delete(_dir, recursive: true);
            }
        }
        catch
        {
        }
    }

    [Fact]
    public async Task CirclNsrlClient_honors_strict_offline_without_network_calls()
    {
        var requestsSent = 0;
        using var handler = new StubHttpHandler(_ =>
        {
            requestsSent++;
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        using var client = new CirclNsrlClient(handler: handler, isOfflineCheck: () => true);

        var res = await client.LookupSha256Async(new string('a', 64));

        Assert.False(res.Checked);
        Assert.True(res.SkippedOffline);
        Assert.Equal(0, requestsSent);
    }

    [Fact]
    public async Task CirclNsrlClient_parses_known_good_and_caches_result()
    {
        var requestsSent = 0;
        using var handler = new StubHttpHandler(_ =>
        {
            requestsSent++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"FileName":"notepad.exe","source":"NSRL","hashlookup:trust":95}""",
                    Encoding.UTF8,
                    "application/json"),
            };
        });
        using var client = new CirclNsrlClient(handler: handler, isOfflineCheck: () => false);
        var sha = new string('b', 64);

        var first = await client.LookupSha256Async(sha);
        var second = await client.LookupSha256Async(sha);

        Assert.True(first.Checked);
        Assert.True(first.IsKnownGood);
        Assert.Equal("notepad.exe", first.FileName);
        Assert.True(second.IsKnownGood);
        Assert.Equal(1, requestsSent);
    }

    [Fact]
    public async Task OsvDependencyScanner_parses_lockfiles_and_skips_network_when_offline()
    {
        var pkgLock = Path.Combine(_dir, "package-lock.json");
        File.WriteAllText(pkgLock, """{"packages":{"node_modules/lodash":{"version":"4.17.15"}}}""");
        var reqTxt = Path.Combine(_dir, "requirements.txt");
        File.WriteAllText(reqTxt, "requests==2.25.0\n");

        var requestsSent = 0;
        using var handler = new StubHttpHandler(_ =>
        {
            requestsSent++;
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        using var offlineScanner = new OsvDependencyScanner(handler: handler, isOfflineCheck: () => true);

        var report = await offlineScanner.ScanPathAsync(_dir);

        Assert.True(report.SkippedOffline);
        Assert.Equal(2, report.LockfilesParsed);
        Assert.Equal(2, report.PackagesParsed);
        Assert.Equal(0, requestsSent);
    }

    [Fact]
    public async Task OsvDependencyScanner_reports_vulnerabilities_with_fixed_version()
    {
        var cargoLock = Path.Combine(_dir, "Cargo.lock");
        File.WriteAllText(cargoLock, "[[package]]\nname = \"openssl\"\nversion = \"0.10.30\"\n");

        using var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(
                """
                {
                  "results": [
                    {
                      "vulns": [
                        {
                          "id": "GHSA-test-1234",
                          "summary": "Buffer over-read in parser",
                          "database_specific": { "severity": "HIGH" },
                          "affected": [
                            { "ranges": [ { "events": [ { "introduced": "0.10.0" }, { "fixed": "0.10.55" } ] } ] }
                          ]
                        }
                      ]
                    }
                  ]
                }
                """,
                Encoding.UTF8,
                "application/json"),
        });
        using var scanner = new OsvDependencyScanner(handler: handler, isOfflineCheck: () => false);

        var report = await scanner.ScanPathAsync(_dir);

        Assert.False(report.SkippedOffline);
        var vuln = Assert.Single(report.Vulnerabilities);
        Assert.Equal("GHSA-test-1234", vuln.VulnerabilityId);
        Assert.Equal("HIGH", vuln.Severity);
        Assert.Equal("0.10.55", vuln.FixedVersion);
        Assert.Equal("crates.io", vuln.Ecosystem);
    }

    [Fact]
    public async Task DeepFileScannerEngine_marks_signed_nsrl_binary_as_known_good_and_yara_hit_as_malicious()
    {
        var benignPath = Path.Combine(_dir, "trusted.exe");
        File.WriteAllText(benignPath, "benign binary content");

        using var nsrlHandler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(
                """{"FileName":"trusted.exe","source":"NSRL","hashlookup:trust":99}""",
                Encoding.UTF8,
                "application/json"),
        });
        using var nsrl = new CirclNsrlClient(handler: nsrlHandler, isOfflineCheck: () => false);
        var osAvClean = new OsAvCorroborator(
            runner: (_, _, _) => Task.FromResult((0, "clean", "")),
            defenderPathResolver: () => "MpCmdRun.exe",
            clamPathResolver: () => "/usr/bin/clamscan");

        using var engineGood = new DeepFileScannerEngine(
            nsrlClient: nsrl,
            osAvCorroborator: osAvClean,
            neuralScanOverride: (_, _, _) => Task.FromResult<NeuralStaticScanResult?>(new NeuralStaticScanResult(
                true, new string('c', 64), 21, "pe", Array.Empty<YaraMatchInfo>(), "built-in",
                0.05f, "ember-2024.1", true, 4.1f, 4.2f, false, Array.Empty<string>(), false, false, false)),
            signatureCheckOverride: _ => true);

        var goodResult = await engineGood.ScanFileAsync(benignPath);
        Assert.Equal(DeepScanVerdict.KnownGood, goodResult.Verdict);
        Assert.Contains("NSRL", goodResult.EngineChipsSummary);
        Assert.Contains("Known Good", goodResult.Explanation);

        using var engineMal = new DeepFileScannerEngine(
            nsrlClient: nsrl,
            osAvCorroborator: osAvClean,
            neuralScanOverride: (_, _, _) => Task.FromResult<NeuralStaticScanResult?>(new NeuralStaticScanResult(
                true, new string('d', 64), 21, "pe",
                [new YaraMatchInfo("LockTier_PE_ProcessInjection_Imports", "default", ["pe", "injection"])],
                "built-in", 0.94f, "ember-2024.1", true, 7.8f, 7.9f, true,
                ["High section entropy (7.90 bits/byte)"], true, false, true)),
            signatureCheckOverride: _ => false);

        var malResult = await engineMal.ScanFileAsync(benignPath);
        Assert.Equal(DeepScanVerdict.Malicious, malResult.Verdict);
        Assert.Contains("YARA-X (1)", malResult.EngineChipsSummary);
        Assert.Contains("EMBER 0.94", malResult.EngineChipsSummary);
        Assert.True(malResult.NeuralStatic?.TaintInjected);
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }
}
