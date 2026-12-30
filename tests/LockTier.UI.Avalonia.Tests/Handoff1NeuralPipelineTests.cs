// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading.Channels;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.Neural;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

[Collection("LocalGuardMode")]
public sealed class Handoff1NeuralPipelineTests
{
    private static T Uninit<T>() => (T)RuntimeHelpers.GetUninitializedObject(typeof(T));

    private static void SetField(object target, string name, object? value)
    {
        var f = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)
            ?? throw new InvalidOperationException($"field {name} not found on {target.GetType().Name}");
        f.SetValue(target, value);
    }

    private static ConnectionRow MakeRow(
        string app,
        string endpoint,
        string path,
        ConnectionDirection direction = ConnectionDirection.Outbound,
        string remoteHost = "",
        string signatureStatus = "Unavailable",
        int pid = 2468)
    {
        var lc = new LiveConnection
        {
            AppDisplayName = app,
            AppPath = path,
            ProcessId = pid,
            Protocol = TransportProtocol.Tcp,
            LocalEndpoint = "192.168.1.10:51234",
            RemoteEndpoint = endpoint,
            RemoteHost = remoteHost,
            State = "Established",
            Direction = direction,
            InterfaceName = "Ethernet",
            FirstObservedUtc = DateTimeOffset.UtcNow,
            SignatureStatus = signatureStatus,
        };
        return new ConnectionRow(lc);
    }

    private static (LockTierNeuralDashboardPageViewModel Vm, Channel<NormalizedBehaviorEvent> Queue) CreateVmWithQueue()
    {
        var queue = Channel.CreateBounded<NormalizedBehaviorEvent>(new BoundedChannelOptions(512)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false,
        });
        var client = Uninit<NeuralGuardClient>();
        SetField(client, "_queue", queue);
        SetField(client, "_benignAllowlist", new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        SetField(client, "_sync", new object());
        SetField(client, "_sidecar", System.Diagnostics.Process.GetCurrentProcess());
        SetField(client, "_port", 45680);
        SetField(client, "_disposed", false);
        SetField(client, "_textAgentEnabled", true);
        SetField(client, "_endpointNetEnabled", true);

        var vm = Uninit<LockTierNeuralDashboardPageViewModel>();
        SetField(vm, "_client", client);
        SetField(vm, "_observedFlows", new ConcurrentDictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase));
        SetField(vm, "_entityAppPaths", new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase));
        SetField(vm, "_entityProcessIdentities", new ConcurrentDictionary<string, LockTierNeuralDashboardPageViewModel.ObservedProcessIdentity>(StringComparer.OrdinalIgnoreCase));
        SetField(vm, "_disposed", false);
        SetField(vm, "_neuralEnabled", true);
        SetField(vm, "_textAgentEnabled", true);
        SetField(vm, "_endpointNetEnabled", true);
        SetField(vm, "_lastLiveHealthRefreshUtc", DateTimeOffset.UtcNow);
        return (vm, queue);
    }

    private static List<NormalizedBehaviorEvent> Drain(Channel<NormalizedBehaviorEvent> q)
    {
        var list = new List<NormalizedBehaviorEvent>();
        while (q.Reader.TryRead(out var ev))
        {
            list.Add(ev);
        }

        return list;
    }

    [Fact]
    public void NeedsSignatureVerification_checks_all_user_writable_and_staging_paths_regardless_of_app_name()
    {
        var prevSync = LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests;
        LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests = _ => true;
        try
        {
            // Browsers, P2P/media, IDEs, and AI agents in user-writable or staging paths MUST be verified.
            Assert.True(LockTierNeuralDashboardPageViewModel.NeedsSignatureVerification(
                "chrome", @"C:\Users\dev\AppData\Local\Google\Chrome\Application\chrome.exe"));
            Assert.True(LockTierNeuralDashboardPageViewModel.NeedsSignatureVerification(
                "discord", @"C:\Users\dev\AppData\Local\Discord\app-1.0\Discord.exe"));
            Assert.True(LockTierNeuralDashboardPageViewModel.NeedsSignatureVerification(
                "code", @"C:\Users\dev\AppData\Local\Programs\Microsoft VS Code\Code.exe"));
            Assert.True(LockTierNeuralDashboardPageViewModel.NeedsSignatureVerification(
                "claude", @"C:\Users\dev\AppData\Roaming\claude.exe"));
            Assert.True(LockTierNeuralDashboardPageViewModel.NeedsSignatureVerification(
                "dropper", "/tmp/dropper"));

            // System install paths and LOLBins do not trigger user-writable signature deferral.
            Assert.False(LockTierNeuralDashboardPageViewModel.NeedsSignatureVerification(
                "chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe"));
            Assert.False(LockTierNeuralDashboardPageViewModel.NeedsSignatureVerification(
                "powershell", @"C:\Users\dev\AppData\Local\Temp\powershell.exe"));
            Assert.False(LockTierNeuralDashboardPageViewModel.NeedsSignatureVerification(
                "vssadmin", @"C:\Users\dev\AppData\Local\Temp\vssadmin.exe"));
            Assert.False(LockTierNeuralDashboardPageViewModel.NeedsSignatureVerification(
                "chrome", string.Empty));
        }
        finally
        {
            LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests = prevSync;
        }
    }

    [Fact]
    public void ObserveConnections_reuses_valid_signature_status_fast_path_without_deferral()
    {
        var prevAsync = LockTierNeuralDashboardPageViewModel.AsyncSignatureVerifierForTests;
        var prevSync = LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests;
        var asyncCalls = 0;
        LockTierNeuralDashboardPageViewModel.ClearAuthenticodeCacheForTests();
        LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests = null;
        LockTierNeuralDashboardPageViewModel.AsyncSignatureVerifierForTests = _ =>
        {
            Interlocked.Increment(ref asyncCalls);
            return Task.FromResult(false);
        };
        try
        {
            var (vm, queue) = CreateVmWithQueue();
            vm.ObserveConnections(new[]
            {
                MakeRow(
                    "installer.exe",
                    "93.184.216.34:443",
                    @"C:\Users\dev\Downloads\installer.exe",
                    signatureStatus: "Valid"),
            });

            var events = Drain(queue);
            Assert.Single(events);
            Assert.Equal(0, Volatile.Read(ref asyncCalls));
            Assert.True(events[0].IsSignedBinary);
            Assert.False(events[0].IsTempOrDownloads);
            Assert.True(events[0].UserTrustedApp);
        }
        finally
        {
            LockTierNeuralDashboardPageViewModel.AsyncSignatureVerifierForTests = prevAsync;
            LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests = prevSync;
            LockTierNeuralDashboardPageViewModel.ClearAuthenticodeCacheForTests();
        }
    }

    [Fact]
    public void Unsigned_ai_agent_and_ide_spoofs_in_appdata_or_temp_never_get_fake_isSigned()
    {
        var prevSync = LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests;
        LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests = _ => false;
        try
        {
            // Adversarial TP: unsigned claude.exe and code.exe spoofs in bare AppData or Temp.
            var claudeSpoof = LockTierNeuralDashboardPageViewModel.BuildObservedNetworkFlowEvent(
                "claude.exe",
                @"C:\Users\dev\AppData\Roaming\claude.exe",
                "198.51.100.77",
                443,
                isLocalOrPrivate: false);
            Assert.False(claudeSpoof.IsSignedBinary);
            Assert.Equal("unknown", claudeSpoof.ParentClass);
            Assert.False(claudeSpoof.UserTrustedApp);
            Assert.True(claudeSpoof.DestIsNewEndpoint);

            var codeSpoof = LockTierNeuralDashboardPageViewModel.BuildObservedNetworkFlowEvent(
                "code.exe",
                @"C:\Users\dev\AppData\Local\Temp\code.exe",
                "198.51.100.78",
                443,
                isLocalOrPrivate: false);
            Assert.False(codeSpoof.IsSignedBinary);
            Assert.True(codeSpoof.IsTempOrDownloads);
            Assert.Equal("unknown", codeSpoof.ParentClass);
            Assert.False(codeSpoof.UserTrustedApp);
        }
        finally
        {
            LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests = prevSync;
        }

        // Benign FP: recognized installed user-space IDE/AI roots on port 443 stay trusted when not unsigned.
        var installedVsCode = LockTierNeuralDashboardPageViewModel.BuildObservedNetworkFlowEvent(
            "Code.exe",
            @"C:\Users\dev\AppData\Local\Programs\Microsoft VS Code\Code.exe",
            "13.107.246.40",
            443,
            isLocalOrPrivate: false,
            knownSignatureValid: true);
        Assert.True(installedVsCode.IsSignedBinary);
        Assert.Equal("ide", installedVsCode.ParentClass);
        Assert.True(installedVsCode.UserTrustedApp);
        Assert.False(installedVsCode.DestIsNewEndpoint);
    }

    [Fact]
    public async Task Concurrent_signature_verification_shares_single_in_flight_task_without_false_race()
    {
        var prevAsync = LockTierNeuralDashboardPageViewModel.AsyncSignatureVerifierForTests;
        var prevSync = LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests;
        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var verifierInvocations = 0;

        LockTierNeuralDashboardPageViewModel.ClearAuthenticodeCacheForTests();
        LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests = null;
        LockTierNeuralDashboardPageViewModel.AsyncSignatureVerifierForTests = async _ =>
        {
            Interlocked.Increment(ref verifierInvocations);
            return await gate.Task.ConfigureAwait(false);
        };
        try
        {
            const string sharedPath = @"C:\Users\dev\AppData\Local\Temp\signed-updater\updater.exe";
            var t1 = LockTierNeuralDashboardPageViewModel.VerifyAndCacheAuthenticodeSignatureAsync(sharedPath);
            var t2 = LockTierNeuralDashboardPageViewModel.VerifyAndCacheAuthenticodeSignatureAsync(sharedPath);
            var t3 = LockTierNeuralDashboardPageViewModel.VerifyAndCacheAuthenticodeSignatureAsync(sharedPath);

            gate.SetResult(true);
            var results = await Task.WhenAll(t1, t2, t3);

            Assert.Equal(1, Volatile.Read(ref verifierInvocations));
            Assert.All(results, Assert.True);

            // Also verify ObserveConnections enqueues both concurrent flows with IsSignedBinary=true.
            LockTierNeuralDashboardPageViewModel.ClearAuthenticodeCacheForTests();
            var flowGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var flowCalls = 0;
            LockTierNeuralDashboardPageViewModel.AsyncSignatureVerifierForTests = async _ =>
            {
                Interlocked.Increment(ref flowCalls);
                return await flowGate.Task.ConfigureAwait(false);
            };

            var (vm, queue) = CreateVmWithQueue();
            vm.ObserveConnections(new[]
            {
                MakeRow("updater.exe", "93.184.216.34:443", sharedPath),
                MakeRow("updater.exe", "93.184.216.35:443", sharedPath),
            });

            flowGate.SetResult(true);
            using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var received = new List<NormalizedBehaviorEvent>();
            while (received.Count < 2)
            {
                try
                {
                    received.Add(await queue.Reader.ReadAsync(readCts.Token));
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }

            Assert.Equal(1, Volatile.Read(ref flowCalls));
            Assert.Equal(2, received.Count);
            Assert.All(received, ev =>
            {
                Assert.True(ev.IsSignedBinary);
                Assert.False(ev.IsTempOrDownloads);
                Assert.True(ev.UserTrustedApp);
            });
        }
        finally
        {
            LockTierNeuralDashboardPageViewModel.AsyncSignatureVerifierForTests = prevAsync;
            LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests = prevSync;
            LockTierNeuralDashboardPageViewModel.ClearAuthenticodeCacheForTests();
        }
    }

    [Theory]
    [InlineData(@"C:\Windows\Temp\dropper.exe")]
    [InlineData(@"C:\Windows\Tasks\sched.exe")]
    [InlineData(@"C:\Users\dev\AppData\Local\Microsoft\Windows\INetCache\IE\stage.exe")]
    [InlineData("/var/folders/ab/12345/T/payload")]
    [InlineData("/private/var/folders/ab/12345/T/payload")]
    public void Writable_windows_and_macos_staging_paths_are_not_system_dirs(string stagingPath)
    {
        Assert.True(LockTierNeuralDashboardPageViewModel.IsTempOrDownloadsStagingPath(stagingPath));
        Assert.False(LockTierNeuralDashboardPageViewModel.IsSystemDirectoryPath(stagingPath));

        var ev = LockTierNeuralDashboardPageViewModel.BuildObservedProcessSpawnEvent(
            "dropper",
            999,
            stagingPath,
            "dropper.exe --run-stage");
        Assert.False(ev.IsSystemDir);
        Assert.True(ev.IsTempOrDownloads);
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\svchost.exe")]
    [InlineData("/usr/bin/ssh")]
    [InlineData("/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder")]
    public void Real_system_directories_are_classified_as_system_dirs(string systemPath)
    {
        Assert.False(LockTierNeuralDashboardPageViewModel.IsTempOrDownloadsStagingPath(systemPath));
        Assert.True(LockTierNeuralDashboardPageViewModel.IsSystemDirectoryPath(systemPath));
    }

    [Theory]
    [InlineData(@"C:\Users\dev\AppData\Local\Programs\OpenChamber\OpenChamber.exe", true)]
    [InlineData(@"C:\Users\dev\AppData\Local\Vivaldi\Application\vivaldi.exe", true)]
    [InlineData(@"C:\Users\dev\AppData\Local\Discord\app-1.0\Discord.exe", true)]
    [InlineData(@"C:\Users\dev\AppData\Local\Google\Chrome\Application\chrome.exe", true)]
    [InlineData(@"C:\Users\dev\AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe", true)]
    [InlineData(@"C:\Users\dev\AppData\Roaming\Spotify\Spotify.exe", true)]
    [InlineData(@"C:\Users\dev\AppData\Roaming\Zoom\bin\Zoom.exe", true)]
    [InlineData(@"C:\Users\dev\AppData\Roaming\Telegram Desktop\Telegram.exe", true)]
    [InlineData(@"C:\Users\dev\AppData\Local\JetBrains\Toolbox\bin\jetbrains-toolbox.exe", true)]
    [InlineData("~/Applications/MyApp.app/Contents/MacOS/MyApp", true)]
    [InlineData("/Users/dev/Applications/MyApp.app/Contents/MacOS/MyApp", true)]
    [InlineData("~/.local/bin/tool", true)]
    [InlineData("~/.cargo/bin/rg", true)]
    [InlineData("~/scoop/apps/git/current/bin/git.exe", true)]
    [InlineData(@"C:\Users\dev\AppData\Roaming\evil.exe", false)]
    [InlineData(@"C:\Users\dev\AppData\Local\evil.exe", false)]
    [InlineData(@"C:\Users\dev\AppData\Local\Temp\Discord\evil.exe", false)]
    public void IsRecognizedUserInstallRoot_matches_known_install_roots_without_exempting_bare_appdata_or_temp(
        string path,
        bool expected)
    {
        Assert.Equal(expected, LockTierNeuralDashboardPageViewModel.IsRecognizedUserInstallRoot(path));
    }

    [Fact]
    public void Finding_pipeline_gates_staging_concepts_and_blocks_quarantine_for_signed_network_flow()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"locktier-handoff1-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var fakeSignedFile = Path.Combine(tempDir, "legit-app.exe");
        var fakeDropperFile = Path.Combine(tempDir, "dropper.exe");
        File.WriteAllText(fakeSignedFile, "stub");
        File.WriteAllText(fakeDropperFile, "stub");
        try
        {
            var (vm, _) = CreateVmWithQueue();
            var entityPaths = (ConcurrentDictionary<string, string>)typeof(LockTierNeuralDashboardPageViewModel)
                .GetField("_entityAppPaths", BindingFlags.Instance | BindingFlags.NonPublic)!
                .GetValue(vm)!;

            // Benign-FP guard: signed network_flow binary with !IsTempOrDownloads.
            entityPaths["net:vivaldi"] = fakeSignedFile;
            var signedNetEv = new NormalizedBehaviorEvent(
                EntityId: "net:vivaldi",
                Surface: "network_flow",
                AppFamily: "vivaldi",
                ParentClass: "browser",
                Text: "outbound vivaldi -> 93.184.216.34:443",
                IsSignedBinary: true,
                IsTempOrDownloads: false);
            var score = new NeuralScoreResult(
                RiskScore: 0.72f,
                Advisory: true,
                HighConfidence: false,
                Family: "c2_beacon_dga",
                Concepts: ["staging_drop", "temp_staging", "unfamiliar_egress"],
                LatencyMs: 1.5f);

            var signedRow = vm.BuildFindingRow(signedNetEv, score);
            Assert.Null(signedRow.FilePath);
            Assert.False(signedRow.HasFilePath);
            Assert.DoesNotContain("staging_drop", signedRow.Concepts);
            Assert.DoesNotContain("temp_staging", signedRow.Concepts);
            Assert.Contains("unfamiliar_egress", signedRow.Concepts);

            var signedExplanation = LockTierNeuralDashboardPageViewModel.BuildPlainExplanation(
                signedRow with { AppPath = @"C:\Program Files\Vivaldi\Application\vivaldi.exe", Concepts = ["staging_drop", "unfamiliar_egress"] });
            Assert.DoesNotContain("temporary/Downloads", signedExplanation, StringComparison.OrdinalIgnoreCase);

            // Adversarial TP: unsigned staging dropper keeps staging_drop and quarantine FilePath.
            entityPaths["net:dropper"] = fakeDropperFile;
            var unsignedStagingEv = new NormalizedBehaviorEvent(
                EntityId: "net:dropper",
                Surface: "network_flow",
                AppFamily: "dropper",
                ParentClass: "unknown",
                Text: "outbound dropper -> 198.51.100.77:4444",
                IsSignedBinary: false,
                IsTempOrDownloads: true);

            var dropperRow = vm.BuildFindingRow(unsignedStagingEv, score);
            Assert.Equal(fakeDropperFile, dropperRow.FilePath);
            Assert.True(dropperRow.HasFilePath);
            Assert.Contains("staging_drop", dropperRow.Concepts);

            var dropperExplanation = LockTierNeuralDashboardPageViewModel.BuildPlainExplanation(dropperRow);
            Assert.Contains("temporary/Downloads", dropperExplanation, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
            }
        }
    }

    [Fact]
    public void ObserveConnections_prefers_remote_host_and_skips_inbound_connections()
    {
        var (vm, queue) = CreateVmWithQueue();
        vm.ObserveConnections(new[]
        {
            MakeRow(
                "sshd",
                "198.51.100.50:54321",
                "/usr/sbin/sshd",
                direction: ConnectionDirection.Inbound),
            MakeRow(
                "git",
                "140.82.121.6:443",
                @"C:\Program Files\Git\cmd\git.exe",
                direction: ConnectionDirection.Outbound,
                remoteHost: "api.github.com"),
        });

        var events = Drain(queue);
        Assert.Single(events);
        Assert.Equal("git", events[0].AppFamily);
        Assert.Equal("api.github.com", events[0].Domain);
        Assert.True(events[0].IsProtectedInfraDomain);
    }

    [Theory]
    [InlineData("vssadmin")]
    [InlineData("wbadmin")]
    [InlineData("bcdedit")]
    public void Ransomware_shadow_copy_lolbins_are_flagged_as_lolbin(string tool)
    {
        var procEv = LockTierNeuralDashboardPageViewModel.BuildObservedProcessSpawnEvent(
            tool,
            4040,
            $@"C:\Windows\System32\{tool}.exe",
            $"{tool}.exe delete shadows /all /quiet");
        Assert.True(procEv.IsLolbin);
        Assert.Equal("shell", procEv.ParentClass);
        Assert.False(procEv.UserTrustedApp);
    }

    [Fact]
    public void HasPublicIpLiteral_excludes_tailscale_cgnat_and_multicast_but_keeps_public_ips()
    {
        static float HasIpFeature(string text)
        {
            var ev = new NormalizedBehaviorEvent(
                EntityId: "net:test",
                Surface: "network_flow",
                AppFamily: "test",
                ParentClass: "system",
                Text: text);
            var (_, feats, _) = NeuralBehaviorFeatureExtractor.Extract(ev);
            return feats[17];
        }

        // Benign FP: Tailscale/CGNAT (100.64.0.0/10) and multicast (224.0.0.0/4) are NOT public IPs.
        Assert.Equal(0.0f, HasIpFeature("outbound tailscaled -> 100.64.12.34:41641"));
        Assert.Equal(0.0f, HasIpFeature("outbound tailscaled -> 100.127.255.254:443"));
        Assert.Equal(0.0f, HasIpFeature("outbound mdns -> 224.0.0.251:5353"));
        Assert.Equal(0.0f, HasIpFeature("outbound ssdp -> 239.255.255.250:1900"));

        // Adversarial TP & parity: real public IPs and RFC 5737 parity test IPs remain flagged.
        Assert.Equal(1.0f, HasIpFeature("outbound dropper -> 1.1.1.1:4444"));
        Assert.Equal(1.0f, HasIpFeature("outbound dropper -> 198.51.100.77:4444"));
        Assert.Equal(1.0f, HasIpFeature("outbound dropper -> 100.63.0.1:4444"));
        Assert.Equal(1.0f, HasIpFeature("outbound dropper -> 100.128.0.1:4444"));
    }
}
