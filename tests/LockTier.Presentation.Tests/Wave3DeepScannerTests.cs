// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using LockTier.Cli;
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
        File.WriteAllText(
            cargoLock,
            "[[package]]\nname = \"openssl\"\nversion = \"0.10.30\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n");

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

    [Fact]
    public async Task DeepFileScannerEngine_never_flags_own_locktier_binary_and_respects_allowlist()
    {
        var samplePath = Path.Combine(_dir, "sample.exe");
        File.WriteAllText(samplePath, "sample binary bytes");

        var neuralCalled = 0;
        using var nsrl = new CirclNsrlClient(isOfflineCheck: () => true);
        var osAvMal = new OsAvCorroborator(
            runner: (_, _, _) => Task.FromResult((2, "Threat : Trojan:Win32/Test", "")),
            defenderPathResolver: () => "MpCmdRun.exe",
            clamPathResolver: () => "/usr/bin/clamscan");

        using var engine = new DeepFileScannerEngine(
            nsrlClient: nsrl,
            osAvCorroborator: osAvMal,
            neuralScanOverride: (_, _, _) =>
            {
                neuralCalled++;
                return Task.FromResult<NeuralStaticScanResult?>(new NeuralStaticScanResult(
                    true, new string('e', 64), 19, "pe",
                    [new YaraMatchInfo("LockTier_PE_ProcessInjection_Imports", "default", ["pe"])],
                    "built-in", 0.99f, "ember-2024.1", true, 7.9f, 7.9f, true,
                    Array.Empty<string>(), true, false, true));
            },
            signatureCheckOverride: _ => false);

        // Own LockTier process PID is immediately KnownGood without invoking neural/AV.
        var ownResult = await engine.ScanFileAsync(samplePath, new DeepScanOptions { ProcessId = Environment.ProcessId });
        Assert.Equal(DeepScanVerdict.KnownGood, ownResult.Verdict);
        Assert.Contains("LockTier Protected", ownResult.EngineChipsSummary);
        Assert.Equal(0, neuralCalled);

        // Allowlisted SHA-256 downgrades to KnownGood without invoking neural/AV.
        engine.IsAllowedSha256 = sha => string.Equals(sha, ownResult.Sha256, StringComparison.OrdinalIgnoreCase);
        var allowedResult = await engine.ScanFileAsync(samplePath);
        Assert.Equal(DeepScanVerdict.KnownGood, allowedResult.Verdict);
        Assert.Contains("Allowlisted", allowedResult.EngineChipsSummary);
        Assert.Contains("allowlist", allowedResult.Explanation, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, neuralCalled);
    }

    [Fact]
    public async Task DeepFileScannerEngine_downgrades_builtin_heuristic_yara_when_nsrl_and_signed()
    {
        var devToolPath = Path.Combine(_dir, "devtool.exe");
        File.WriteAllText(devToolPath, "signed dev tool binary");

        using var nsrlHandler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(
                """{"FileName":"devtool.exe","source":"NSRL","hashlookup:trust":95}""",
                Encoding.UTF8,
                "application/json"),
        });
        using var nsrl = new CirclNsrlClient(handler: nsrlHandler, isOfflineCheck: () => false);
        var osAvClean = new OsAvCorroborator(
            runner: (_, _, _) => Task.FromResult((0, "clean", "")),
            defenderPathResolver: () => "MpCmdRun.exe",
            clamPathResolver: () => "/usr/bin/clamscan");

        using var engine = new DeepFileScannerEngine(
            nsrlClient: nsrl,
            osAvCorroborator: osAvClean,
            neuralScanOverride: (_, _, _) => Task.FromResult<NeuralStaticScanResult?>(new NeuralStaticScanResult(
                true, new string('f', 64), 22, "pe",
                [new YaraMatchInfo("LockTier_PE_ProcessInjection_Imports", "default", ["pe", "heuristic"])],
                "built-in", 0.30f, "ember-2024.1", true, 5.2f, 5.5f, false,
                Array.Empty<string>(), true, false, false)),
            signatureCheckOverride: _ => true);

        var result = await engine.ScanFileAsync(devToolPath);
        Assert.Equal(DeepScanVerdict.KnownGood, result.Verdict);
        Assert.Contains("downgraded", result.Explanation, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("LockTier_PE_ProcessInjection_Imports", result.Explanation);
    }

    [Fact]
    public async Task DeepFileScannerEngine_opens_shared_locked_file_and_fixes_signed_suspicious_explanation()
    {
        var lockedPath = Path.Combine(_dir, "running.exe");
        File.WriteAllText(lockedPath, "in-use executable payload");

        using var lockStream = new FileStream(lockedPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
        using var nsrl = new CirclNsrlClient(isOfflineCheck: () => true);
        var osAvClean = new OsAvCorroborator(
            runner: (_, _, _) => Task.FromResult((0, "clean", "")),
            defenderPathResolver: () => "MpCmdRun.exe",
            clamPathResolver: () => "/usr/bin/clamscan");

        using var engine = new DeepFileScannerEngine(
            nsrlClient: nsrl,
            osAvCorroborator: osAvClean,
            neuralScanOverride: (_, _, _) => Task.FromResult<NeuralStaticScanResult?>(new NeuralStaticScanResult(
                true, new string('1', 64), 25, "pe", Array.Empty<YaraMatchInfo>(), "built-in",
                0.70f, "ember-2024.1", true, 6.0f, 6.1f, false,
                Array.Empty<string>(), false, true, false)),
            signatureCheckOverride: _ => true);

        var result = await engine.ScanFileAsync(lockedPath);
        Assert.Equal(DeepScanVerdict.Suspicious, result.Verdict);
        Assert.Contains("valid vendor signature", result.Explanation, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("without a trusted vendor signature", result.Explanation, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CirclNsrlClient_validates_trust_default_identity_and_response_size()
    {
        var sha1 = new string('1', 64);
        var sha2 = new string('2', 64);
        var sha3 = new string('3', 64);
        var sha4 = new string('4', 64);
        var sha5 = new string('5', 64);

        using var handler = new StubHttpHandler(req =>
        {
            var url = req.RequestUri!.AbsoluteUri;
            if (url.EndsWith(sha1, StringComparison.Ordinal))
            {
                // Missing hashlookup:trust -> defaults to 0 -> NOT known good
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"FileName":"foo.exe","source":"NSRL"}""", Encoding.UTF8, "application/json"),
                };
            }
            if (url.EndsWith(sha2, StringComparison.Ordinal))
            {
                // Missing FileName and SHA-256 -> NOT known good
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"source":"NSRL","hashlookup:trust":95}""", Encoding.UTF8, "application/json"),
                };
            }
            if (url.EndsWith(sha3, StringComparison.Ordinal))
            {
                // Matching SHA-256 with trust >= 50 -> KnownGood
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent($$"""{"SHA-256":"{{sha3.ToUpperInvariant()}}","hashlookup:trust":80}""", Encoding.UTF8, "application/json"),
                };
            }
            if (url.EndsWith(sha4, StringComparison.Ordinal))
            {
                // Mismatched SHA-256 -> NOT known good
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent($$"""{"FileName":"foo.exe","SHA-256":"{{sha1}}","hashlookup:trust":99}""", Encoding.UTF8, "application/json"),
                };
            }

            // Oversized > 64 KB response -> rejected gracefully
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(new string('x', CirclNsrlClient.MaxResponseBytes + 1024), Encoding.UTF8, "application/json"),
            };
        });

        using var client = new CirclNsrlClient(handler: handler, isOfflineCheck: () => false);
        Assert.False((await client.LookupSha256Async(sha1)).IsKnownGood);
        Assert.False((await client.LookupSha256Async(sha2)).IsKnownGood);
        Assert.True((await client.LookupSha256Async(sha3)).IsKnownGood);
        Assert.False((await client.LookupSha256Async(sha4)).IsKnownGood);
        var oversized = await client.LookupSha256Async(sha5);
        Assert.False(oversized.Checked);
        Assert.False(oversized.IsKnownGood);

        // Internal timeout (TaskCanceledException when caller ct not cancelled) returns graceful skip
        using var timeoutHandler = new StubHttpHandler(_ => throw new TaskCanceledException("simulated timeout"));
        using var timeoutClient = new CirclNsrlClient(handler: timeoutHandler, isOfflineCheck: () => false);
        var timeoutRes = await timeoutClient.LookupSha256Async(sha1);
        Assert.False(timeoutRes.Checked);

        // Caller cancellation rethrows OperationCanceledException
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => timeoutClient.LookupSha256Async(sha1, cts.Token));
    }

    [Fact]
    public async Task OsvDependencyScanner_follows_next_page_token_and_hydrates_vulns()
    {
        var reqTxt = Path.Combine(_dir, "requirements.txt");
        File.WriteAllText(reqTxt, "requests[security]==2.31.0\n");

        var batchCalls = 0;
        var hydrateCalls = 0;
        using var handler = new StubHttpHandler(req =>
        {
            if (req.Method == HttpMethod.Post)
            {
                batchCalls++;
                var body = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
                if (!body.Contains("tok-page-2", StringComparison.Ordinal))
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(
                            """{"results":[{"vulns":[{"id":"GHSA-page-1"}],"next_page_token":"tok-page-2"}]}""",
                            Encoding.UTF8,
                            "application/json"),
                    };
                }

                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        """{"results":[{"vulns":[{"id":"GHSA-page-2"}]}]}""",
                        Encoding.UTF8,
                        "application/json"),
                };
            }

            hydrateCalls++;
            var id = req.RequestUri!.Segments.Last();
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    $$"""
                    {
                      "id": "{{id}}",
                      "summary": "Hydrated summary for {{id}}",
                      "database_specific": { "severity": "CRITICAL" },
                      "affected": [
                        { "ranges": [ { "events": [ { "introduced": "2.0.0" }, { "fixed": "2.32.0" } ] } ] }
                      ]
                    }
                    """,
                    Encoding.UTF8,
                    "application/json"),
            };
        });

        using var scanner = new OsvDependencyScanner(handler: handler, isOfflineCheck: () => false);
        var report = await scanner.ScanPathAsync(_dir);

        Assert.False(report.HasError);
        Assert.Equal(2, batchCalls);
        Assert.Equal(2, hydrateCalls);
        Assert.Equal(2, report.Vulnerabilities.Count);
        Assert.All(report.Vulnerabilities, v =>
        {
            Assert.Equal("CRITICAL", v.Severity);
            Assert.Equal("2.32.0", v.FixedVersion);
            Assert.StartsWith("Hydrated summary for GHSA-page-", v.Summary);
        });
    }

    [Fact]
    public async Task OsvDependencyScanner_returns_explicit_error_never_clean_on_http_failure()
    {
        var reqTxt = Path.Combine(_dir, "requirements.txt");
        File.WriteAllText(reqTxt, "urllib3==1.26.0\n");

        using var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        using var osv = new OsvDependencyScanner(handler: handler, isOfflineCheck: () => false);
        using var engine = new DeepFileScannerEngine(osvScanner: osv);

        var results = await engine.ScanDependenciesAsync(_dir);
        var item = Assert.Single(results);
        Assert.Equal(DeepScanVerdict.Error, item.Verdict);
        Assert.Contains("503", item.Explanation);
    }

    [Fact]
    public void OsvDependencyScanner_parses_pep508_extras_npm_workspaces_v1_recursive_and_cargo_registry_source()
    {
        var reqTxt = Path.Combine(_dir, "requirements.txt");
        File.WriteAllText(reqTxt, "requests[security]==2.31.0\nuvicorn[standard,http2] == 0.29.0\n# comment\n");
        var pyPkgs = OsvDependencyScanner.ParseLockfile(reqTxt);
        Assert.Equal(2, pyPkgs.Count);
        Assert.Contains(pyPkgs, p => p.Name == "requests" && p.Version == "2.31.0");
        Assert.Contains(pyPkgs, p => p.Name == "uvicorn" && p.Version == "0.29.0");

        var npmV2 = Path.Combine(_dir, "package-lock.json");
        File.WriteAllText(npmV2, """
            {
              "packages": {
                "": { "version": "1.0.0" },
                "packages/local-app": { "version": "1.0.0" },
                "node_modules/local-app": { "link": true, "resolved": "packages/local-app", "version": "1.0.0" },
                "node_modules/express": { "version": "4.18.2" }
              }
            }
            """);
        var npmV2Pkgs = OsvDependencyScanner.ParseLockfile(npmV2);
        var onlyExpress = Assert.Single(npmV2Pkgs);
        Assert.Equal("express", onlyExpress.Name);

        var v1Dir = Path.Combine(_dir, "v1");
        Directory.CreateDirectory(v1Dir);
        var npmV1 = Path.Combine(v1Dir, "package-lock.json");
        File.WriteAllText(npmV1, """
            {
              "dependencies": {
                "outer": {
                  "version": "1.0.0",
                  "dependencies": {
                    "inner": { "version": "2.3.4" }
                  }
                }
              }
            }
            """);
        var npmV1Pkgs = OsvDependencyScanner.ParseLockfile(npmV1);
        Assert.Equal(2, npmV1Pkgs.Count);
        Assert.Contains(npmV1Pkgs, p => p.Name == "outer" && p.Version == "1.0.0");
        Assert.Contains(npmV1Pkgs, p => p.Name == "inner" && p.Version == "2.3.4");

        var cargoLock = Path.Combine(_dir, "Cargo.lock");
        File.WriteAllText(cargoLock, """
            [[package]]
            name = "my-local-crate"
            version = "0.1.0"

            [[package]]
            name = "git-crate"
            version = "0.2.0"
            source = "git+https://github.com/example/git-crate"

            [[package]]
            name = "serde"
            version = "1.0.210"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            """);
        var cargoPkgs = OsvDependencyScanner.ParseLockfile(cargoLock);
        var onlySerde = Assert.Single(cargoPkgs);
        Assert.Equal("serde", onlySerde.Name);
        Assert.Equal("1.0.210", onlySerde.Version);
    }

    [Fact]
    public async Task OsAvCorroborator_rethrows_only_caller_cancel_and_handles_internal_timeout()
    {
        var sample = Path.Combine(_dir, "av-test.bin");
        File.WriteAllText(sample, "bytes");

        var av = new OsAvCorroborator(
            runner: (_, _, ct) =>
            {
                ct.ThrowIfCancellationRequested();
                throw new TaskCanceledException("internal 15s timeout");
            },
            defenderPathResolver: () => "MpCmdRun.exe",
            clamPathResolver: () => "/usr/bin/clamscan");

        var timeoutResult = await av.ScanFileAsync(sample);
        Assert.False(timeoutResult.Available);
        Assert.False(timeoutResult.Malicious);

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => av.ScanFileAsync(sample, cts.Token));
    }

    [Fact]
    public async Task NeuralGuardClient_ScanFileAgainstEndpointAsync_sends_entityId_and_rethrows_caller_cancel()
    {
        string? capturedBody = null;
        using var handler = new StubHttpHandler(req =>
        {
            capturedBody = req.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"sha256":"aaaa","fileSize":10,"format":"pe","yaraMatches":[],"yaraRulesSource":"built-in","emberScore":0.12,"emberLoaded":true,"malicious":false,"suspicious":false,"taintInjected":false}""",
                    Encoding.UTF8,
                    "application/json"),
            };
        });
        using var http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };

        var res = await NeuralGuardClient.ScanFileAgainstEndpointAsync(
            http,
            new Uri("http://127.0.0.1:19999"),
            "tok",
            @"C:\tmp\test.exe",
            "proc:test:42",
            "built-in",
            false,
            CancellationToken.None);

        Assert.NotNull(res);
        Assert.True(res!.Available);
        Assert.Contains("proc:test:42", capturedBody);

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            NeuralGuardClient.ScanFileAgainstEndpointAsync(
                http,
                new Uri("http://127.0.0.1:19999"),
                "tok",
                @"C:\tmp\test.exe",
                "proc:test:42",
                "built-in",
                false,
                cts.Token));
    }

    [Fact]
    public async Task Cli_scan_file_serializes_enum_strings_supports_double_dash_and_exits_64_on_usage_or_invalid_path()
    {
        var json = JsonSerializer.Serialize(
            new DeepScanResult { Verdict = DeepScanVerdict.Malicious, TargetKind = DeepScanTargetKind.Process },
            Program.DeepScanJsonOptions);
        Assert.Contains("\"Malicious\"", json);
        Assert.Contains("\"Process\"", json);

        Assert.True(Program.TryParseScanTargetArgs(["--json", "--", "-weird-name.exe"], true, out var target, out var jsonMode, out var err));
        Assert.Equal("-weird-name.exe", target);
        Assert.True(jsonMode);
        Assert.Null(err);

        Assert.Equal(64, await Program.RunScanFileAsync([]));
        Assert.Equal(64, await Program.RunScanFileAsync(["--unknown-flag", "file.exe"]));
        Assert.Equal(64, await Program.RunScanFileAsync(["bad\0path.exe"]));
    }

    [Theory]
    [InlineData(@"\\server\share\payload.exe")]
    [InlineData("//server/share/payload.exe")]
    [InlineData(@"\/server\share\payload.exe")]
    [InlineData(@"/\server\share\payload.exe")]
    [InlineData(@"\??\C:\Windows\notepad.exe")]
    [InlineData("/??/C:/Windows/notepad.exe")]
    public async Task DeepFileScannerEngine_and_OsAvCorroborator_reject_mixed_slash_unc_and_nt_device_paths(string disallowedPath)
    {
        var runnerInvoked = 0;
        var neuralInvoked = 0;
        var osAv = new OsAvCorroborator(
            runner: (_, _, _) =>
            {
                runnerInvoked++;
                return Task.FromResult((0, "clean", ""));
            },
            defenderPathResolver: () => "MpCmdRun.exe",
            clamPathResolver: () => "/usr/bin/clamscan");

        var avResult = await osAv.ScanFileAsync(disallowedPath);
        Assert.False(avResult.Available);
        Assert.False(avResult.Malicious);
        Assert.Equal(0, runnerInvoked);

        using var nsrl = new CirclNsrlClient(isOfflineCheck: () => true);
        using var engine = new DeepFileScannerEngine(
            nsrlClient: nsrl,
            osAvCorroborator: osAv,
            neuralScanOverride: (_, _, _) =>
            {
                neuralInvoked++;
                return Task.FromResult<NeuralStaticScanResult?>(null);
            },
            signatureCheckOverride: _ => false);

        var scanResult = await engine.ScanFileAsync(disallowedPath);
        Assert.Equal(DeepScanVerdict.Error, scanResult.Verdict);
        Assert.Contains("UNC", scanResult.Explanation, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, neuralInvoked);
        Assert.Equal(0, runnerInvoked);
    }

    [Fact]
    public async Task OsvDependencyScanner_matches_affected_package_and_ecosystem_on_multi_package_advisories()
    {
        // Direct unit check on ExtractAffectedInfo: selects matching package & ecosystem, ignores unrelated packages,
        // and falls back gracefully when affected entries omit a package object.
        using (var multiDoc = JsonDocument.Parse(
            """
            {
              "id": "GHSA-multi-0001",
              "affected": [
                {
                  "package": { "name": "other-pkg", "ecosystem": "npm" },
                  "ranges": [ { "events": [ { "introduced": "1.0.0" }, { "fixed": "1.9.9" } ] } ]
                },
                {
                  "package": { "name": "target-pkg", "ecosystem": "PyPI" },
                  "ranges": [ { "events": [ { "introduced": "0.1.0" }, { "fixed": "0.2.0" } ] } ]
                },
                {
                  "package": { "name": "target-pkg", "ecosystem": "npm" },
                  "ranges": [ { "events": [ { "introduced": "2.0.0" }, { "fixed": "2.4.1" } ] } ]
                }
              ]
            }
            """))
        {
            var (npmFixed, npmRange) = OsvDependencyScanner.ExtractAffectedInfo(multiDoc.RootElement, "target-pkg", "npm");
            Assert.Equal("2.4.1", npmFixed);
            Assert.Equal(">=2.0.0, <2.4.1", npmRange);

            var (pypiFixed, pypiRange) = OsvDependencyScanner.ExtractAffectedInfo(multiDoc.RootElement, "target_pkg", "PyPI");
            Assert.Equal("0.2.0", pypiFixed);
            Assert.Equal(">=0.1.0, <0.2.0", pypiRange);

            var (missingFixed, missingRange) = OsvDependencyScanner.ExtractAffectedInfo(multiDoc.RootElement, "unrelated", "npm");
            Assert.Null(missingFixed);
            Assert.Null(missingRange);
        }

        using (var noPkgDoc = JsonDocument.Parse(
            """
            {
              "id": "GHSA-nopkg-0002",
              "affected": [
                { "ranges": [ { "events": [ { "introduced": "3.0.0" }, { "fixed": "3.1.0" } ] } ] }
              ]
            }
            """))
        {
            var (fallbackFixed, fallbackRange) = OsvDependencyScanner.ExtractAffectedInfo(noPkgDoc.RootElement, "any-pkg", "npm");
            Assert.Equal("3.1.0", fallbackFixed);
            Assert.Equal(">=3.0.0, <3.1.0", fallbackRange);
        }

        // End-to-end hydration test: two packages sharing one multi-package advisory ID get their own fixed versions.
        var pkgLock = Path.Combine(_dir, "package-lock.json");
        File.WriteAllText(pkgLock, """
            {
              "packages": {
                "node_modules/alpha": { "version": "1.0.0" },
                "node_modules/beta": { "version": "2.0.0" }
              }
            }
            """);

        using var handler = new StubHttpHandler(req =>
        {
            if (req.Method == HttpMethod.Post)
            {
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(
                        """{"results":[{"vulns":[{"id":"GHSA-shared-9999"}]},{"vulns":[{"id":"GHSA-shared-9999"}]}]}""",
                        Encoding.UTF8,
                        "application/json"),
                };
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """
                    {
                      "id": "GHSA-shared-9999",
                      "summary": "Shared multi-package advisory",
                      "database_specific": { "severity": "HIGH" },
                      "affected": [
                        {
                          "package": { "name": "alpha", "ecosystem": "npm" },
                          "ranges": [ { "events": [ { "introduced": "1.0.0" }, { "fixed": "1.2.3" } ] } ]
                        },
                        {
                          "package": { "name": "beta", "ecosystem": "npm" },
                          "ranges": [ { "events": [ { "introduced": "2.0.0" }, { "fixed": "2.5.0" } ] } ]
                        }
                      ]
                    }
                    """,
                    Encoding.UTF8,
                    "application/json"),
            };
        });

        using var scanner = new OsvDependencyScanner(handler: handler, isOfflineCheck: () => false);
        var report = await scanner.ScanPathAsync(_dir);

        Assert.False(report.HasError);
        Assert.Equal(2, report.Vulnerabilities.Count);
        var alphaVuln = Assert.Single(report.Vulnerabilities, v => v.PackageName == "alpha");
        var betaVuln = Assert.Single(report.Vulnerabilities, v => v.PackageName == "beta");
        Assert.Equal("1.2.3", alphaVuln.FixedVersion);
        Assert.Equal(">=1.0.0, <1.2.3", alphaVuln.AffectedRange);
        Assert.Equal("2.5.0", betaVuln.FixedVersion);
        Assert.Equal(">=2.0.0, <2.5.0", betaVuln.AffectedRange);
    }

    [Fact]
    public async Task DeepFileScannerEngine_does_not_flag_signed_chromium_heuristic_imports_as_malicious_without_nsrl()
    {
        var sample = Path.Combine(_dir, "chrome.exe");
        File.WriteAllText(sample, "signed browser binary stub");

        var heuristicMatch = new NeuralStaticScanResult(
            Available: true,
            Sha256: new string('a', 64),
            FileSize: 26,
            Format: "pe",
            YaraMatches: [new YaraMatchInfo("LockTier_PE_ProcessInjection_Imports", "default", ["pe", "injection", "heuristic"])],
            YaraRulesSource: "built-in",
            EmberScore: null,
            EmberModelVersion: null,
            EmberLoaded: false,
            Entropy: 6.5f,
            MaxSectionEntropy: 6.8f,
            HasRwxSection: false,
            TopFeatures: ["Suspicious API/symbols: VirtualAllocEx, WriteProcessMemory, CreateRemoteThread"],
            Malicious: false,
            Suspicious: false,
            TaintInjected: false);

        using var signedEngine = new DeepFileScannerEngine(
            nsrlClient: new CirclNsrlClient(isOfflineCheck: () => true),
            osAvCorroborator: new OsAvCorroborator(
                runner: (_, _, _) => Task.FromResult((0, "clean", "")),
                defenderPathResolver: () => null,
                clamPathResolver: () => null),
            neuralScanOverride: (_, _, _) => Task.FromResult<NeuralStaticScanResult?>(heuristicMatch),
            signatureCheckOverride: _ => true);

        var signedRes = await signedEngine.ScanFileAsync(sample);
        Assert.Equal(DeepScanVerdict.Clean, signedRes.Verdict);
        Assert.Contains("sandbox", signedRes.Explanation, StringComparison.OrdinalIgnoreCase);

        using var unsignedEngine = new DeepFileScannerEngine(
            nsrlClient: new CirclNsrlClient(isOfflineCheck: () => true),
            osAvCorroborator: new OsAvCorroborator(
                runner: (_, _, _) => Task.FromResult((0, "clean", "")),
                defenderPathResolver: () => null,
                clamPathResolver: () => null),
            neuralScanOverride: (_, _, _) => Task.FromResult<NeuralStaticScanResult?>(heuristicMatch with { Malicious = true }),
            signatureCheckOverride: _ => false);

        var unsignedRes = await unsignedEngine.ScanFileAsync(sample);
        Assert.Equal(DeepScanVerdict.Malicious, unsignedRes.Verdict);
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }
}
