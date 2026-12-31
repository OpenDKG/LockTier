// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

public sealed partial class AgentsPageViewModel
{
    private readonly ConnectAiToolWizardService _connectWizard = new();
    private string? _lastWizardBackupPath;
    private string? _lastWizardEnvPath;

    [ObservableProperty]
    private string _wizardEnvPathInput = string.Empty;

    [ObservableProperty]
    private bool _wizardUse24hTtl = true;

    [ObservableProperty]
    private string _wizardDiffPreview = "Enter a workspace .env file path and click 'Preview Diff' to inspect secrets before migrating to LockTier Vault.";

    [ObservableProperty]
    private string _wizardStatusText = string.Empty;

    [ObservableProperty]
    private bool _wizardHasBackup;

    public string WizardDetectedToolsSummary
    {
        get
        {
            var detected = _connectWizard.DetectInstalledTools()
                .Where(t => t.Detected)
                .OrderByDescending(t => t.IsRunning)
                .ThenBy(t => t.DisplayName, StringComparer.OrdinalIgnoreCase)
                .Select(t => t.IsRunning ? $"{t.DisplayName} (running)" : t.DisplayName)
                .ToArray();
            return detected.Length == 0
                ? "No local AI coding tools detected yet (OpenCode, OpenChamber, Antigravity, Cursor, Claude Code, Codex, VS Code, Windsurf, Gemini, Hermes, OpenClaw, Cline, Kiro, T3 Code)."
                : $"Detected AI tools ({detected.Length}): {string.Join(" · ", detected)}";
        }
    }

    [RelayCommand]
    private void PreviewConnectAiTool()
    {
        OnPropertyChanged(nameof(WizardDetectedToolsSummary));
        var path = WizardEnvPathInput?.Trim();
        if (string.IsNullOrWhiteSpace(path))
        {
            WizardStatusText = "Enter the full path to a workspace .env file first.";
            return;
        }

        var plan = _connectWizard.BuildPlan(path);
        WizardDiffPreview = plan.DiffPreview;
        WizardStatusText = plan.SecretsToMigrate.Count == 0
            ? "No raw API keys needing migration were found."
            : $"Ready to migrate {plan.SecretsToMigrate.Count} secret(s) into LockTier Vault ({(WizardUse24hTtl ? "24h TTL" : "persistent")}).";
    }

    [RelayCommand]
    private void ApplyConnectAiTool()
    {
        var path = WizardEnvPathInput?.Trim();
        if (string.IsNullOrWhiteSpace(path))
        {
            WizardStatusText = "Enter the full path to a workspace .env file first.";
            return;
        }

        TimeSpan? ttl = WizardUse24hTtl ? TimeSpan.FromHours(24) : null;
        var result = _connectWizard.ApplyMigration(path, secretTtl: ttl);
        WizardStatusText = result.Message;
        if (result.Success && !string.IsNullOrWhiteSpace(result.BackupFilePath))
        {
            _lastWizardEnvPath = Path.GetFullPath(path);
            _lastWizardBackupPath = result.BackupFilePath;
            WizardHasBackup = true;
            WizardDiffPreview = _connectWizard.BuildPlan(path).DiffPreview;
        }
    }

    [RelayCommand]
    private void RollbackConnectAiTool()
    {
        if (string.IsNullOrWhiteSpace(_lastWizardEnvPath) || string.IsNullOrWhiteSpace(_lastWizardBackupPath))
        {
            WizardStatusText = "No recent Connect AI Tool migration backup is available to roll back.";
            return;
        }

        var result = _connectWizard.Rollback(_lastWizardEnvPath, _lastWizardBackupPath);
        WizardStatusText = result.Message;
        if (result.Success)
        {
            WizardDiffPreview = _connectWizard.BuildPlan(_lastWizardEnvPath).DiffPreview;
        }
    }
}
