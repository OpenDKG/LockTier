// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Neural;
using LockTier.Presentation;
using LockTier.Presentation.Scanning;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class Wave3NeuralAdvisoryCorroborationTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "locktier-w3-adv-" + Guid.NewGuid().ToString("N"));

    public Wave3NeuralAdvisoryCorroborationTests()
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
    public async Task AttachDeepScanHandler_4arg_overload_passes_path_pid_processName_and_entityId()
    {
        var sample = Path.Combine(_dir, "suspect.exe");
        File.WriteAllText(sample, "payload");

        using var vm = new LockTierNeuralDashboardPageViewModel(new NullUserInteraction(), new NeuralGuardSettingsStore(_dir));

        string? gotPath = null;
        int? gotPid = null;
        string? gotProc = null;
        string? gotEntity = null;
        vm.AttachDeepScanHandler((path, pid, procName, entityId) =>
        {
            gotPath = path;
            gotPid = pid;
            gotProc = procName;
            gotEntity = entityId;
        });

        var row = new NeuralFindingRow(
            DateTimeOffset.UtcNow,
            EntityId: "proc:suspect:4242",
            AppFamily: "suspect",
            Family: "c2_beacon",
            RiskScore: 0.72f,
            HighConfidence: false,
            Concepts: ["beacon"],
            ConceptsSummary: "beacon",
            Detail: "advisory finding",
            FilePath: null,
            AppPath: sample,
            ProcessId: 4242,
            RecordedProcessName: "suspect.exe");

        await vm.DeepScanFindingBinaryCommand.ExecuteAsync(row);

        Assert.Equal(sample, gotPath);
        Assert.Equal(4242, gotPid);
        Assert.Equal("suspect.exe", gotProc);
        Assert.Equal("proc:suspect:4242", gotEntity);
    }

    [Fact]
    public async Task AdvisoryCorroboration_enforces_cooldown_concurrency_1_and_skips_signed_os_and_locktier()
    {
        var sample1 = Path.Combine(_dir, "advisory1.exe");
        var sample2 = Path.Combine(_dir, "advisory2.exe");
        File.WriteAllText(sample1, "payload1");
        File.WriteAllText(sample2, "payload2");

        using var vm = new LockTierNeuralDashboardPageViewModel(new NullUserInteraction(), new NeuralGuardSettingsStore(_dir));
        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var scanCalls = 0;
        string? scannedEntity = null;

        vm.AdvisoryDeepScanOverrideForTests = async (path, opts, _) =>
        {
            Interlocked.Increment(ref scanCalls);
            scannedEntity = opts.EntityId;
            started.TrySetResult(true);
            await gate.Task.ConfigureAwait(false);
            return new DeepScanResult { TargetPath = path, Verdict = DeepScanVerdict.Clean };
        };

        var ev1 = new NormalizedBehaviorEvent(
            EntityId: "proc:advisory1:100",
            Surface: "network_flow",
            AppFamily: "advisory1",
            ParentClass: "user",
            Text: "connect",
            IsSignedBinary: false,
            IsSystemDir: false);
        var advScore = new NeuralScoreResult(0.68f, true, false, "c2_beacon", ["beacon"], 1.2f);
        var row1 = new NeuralFindingRow(
            DateTimeOffset.UtcNow, ev1.EntityId, ev1.AppFamily, advScore.Family, advScore.RiskScore, false,
            advScore.Concepts, "beacon", "detail", AppPath: sample1, ProcessId: 100);

        var now = DateTimeOffset.UtcNow;
        var task1 = vm.TryScheduleAdvisoryCorroborationAsync(ev1, advScore, row1, now);
        Assert.NotNull(task1);
        await started.Task;

        // Concurrency 1: second distinct path while first is in flight is skipped immediately.
        var ev2 = ev1 with { EntityId = "proc:advisory2:200", AppFamily = "advisory2" };
        var row2 = row1 with { EntityId = ev2.EntityId, AppFamily = ev2.AppFamily, AppPath = sample2, ProcessId = 200 };
        var concurrentTask = vm.TryScheduleAdvisoryCorroborationAsync(ev2, advScore, row2, now);
        Assert.Null(concurrentTask);

        gate.SetResult(true);
        await task1!;
        Assert.Equal(1, scanCalls);
        Assert.Equal("proc:advisory1:100", scannedEntity);

        // Cooldown: same path within 10 minutes is skipped.
        var cooldownTask = vm.TryScheduleAdvisoryCorroborationAsync(ev1, advScore, row1, now.AddMinutes(5));
        Assert.Null(cooldownTask);

        // Signed OS binary is skipped.
        var signedOsEv = ev1 with { IsSignedBinary = true, IsSystemDir = true };
        var signedOsTask = vm.TryScheduleAdvisoryCorroborationAsync(signedOsEv, advScore, row2, now.AddMinutes(15));
        Assert.Null(signedOsTask);

        // Own LockTier process PID is skipped.
        var ownRow = row2 with { ProcessId = Environment.ProcessId };
        var ownTask = vm.TryScheduleAdvisoryCorroborationAsync(ev2, advScore, ownRow, now.AddMinutes(15));
        Assert.Null(ownTask);

        Assert.Equal(1, scanCalls);
    }
}
