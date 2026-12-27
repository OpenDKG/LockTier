// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using LockTier.Contracts;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Community;
using LockTier.Contracts.Files;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.Modules;
using LockTier.Contracts.Reputation;
using LockTier.Presentation;


namespace LockTier.UI.Avalonia;

public sealed partial class SecurityPageViewModel
{
    [RelayCommand]
    private async Task SetBlackboxRelayAsync(string? state)
    {
        var enable = string.Equals(state, "on", StringComparison.OrdinalIgnoreCase);
        if (DistributionContext.IsStorePackage)
        {
            InstallStatusText = "This optional third-party module is not included in the Microsoft Store build.";
            return;
        }

        if (enable && IsStrictOfflineActive())
        {
            _blackboxRelayEnabled = false;
            InstallStatusText = "Strict Offline Mode is active — Blackbox Light Relay stays off and cannot be enabled.";
            return;
        }

        if (_blackboxRelayEnabled == enable && BlackboxConnected == enable)
        {
            return;
        }

        _blackboxRelayEnabled = enable;
        SaveRelayPreferences(_blackboxRelayEnabled, _dkgRelayEnabled);
        InstallStatusText = _blackboxRelayEnabled
            ? "Connecting Blackbox Light Relay..."
            : "Blackbox Light Relay disconnected.";
        await RefreshAsync().ConfigureAwait(true);
        if (_blackboxRelayEnabled)
        {
            InstallStatusText = BlackboxConnected
                ? "Blackbox Light Relay connected."
                : "Blackbox Light Relay enabled (checking connectivity).";
        }
    }

    [RelayCommand]
    private async Task SetDkgRelayAsync(string? state)
    {
        var enable = string.Equals(state, "on", StringComparison.OrdinalIgnoreCase);
        if (DistributionContext.IsStorePackage)
        {
            InstallStatusText = "This optional third-party module is not included in the Microsoft Store build.";
            return;
        }

        if (enable && IsStrictOfflineActive())
        {
            _dkgRelayEnabled = false;
            InstallStatusText = "Strict Offline Mode is active — OriginTrail DKG Light Relay stays off and cannot be enabled.";
            return;
        }

        if (_dkgRelayEnabled == enable && DkgConnected == enable)
        {
            return;
        }

        _dkgRelayEnabled = enable;
        SaveRelayPreferences(_blackboxRelayEnabled, _dkgRelayEnabled);
        InstallStatusText = _dkgRelayEnabled
            ? "Connecting OriginTrail DKG Light Relay..."
            : "OriginTrail DKG Light Relay disconnected.";
        await RefreshAsync().ConfigureAwait(true);
        if (_dkgRelayEnabled)
        {
            InstallStatusText = DkgConnected
                ? "OriginTrail DKG Light Relay connected."
                : "OriginTrail DKG Light Relay enabled (checking connectivity).";
        }
    }

    [RelayCommand]
    private async Task ActOnModuleAsync(string? module)
    {
        if (string.IsNullOrWhiteSpace(module))
        {
            return;
        }

        if (DistributionContext.IsStorePackage &&
            (module.Equals("Blackbox", StringComparison.Ordinal) ||
             module.StartsWith("OriginTrail", StringComparison.Ordinal)))
        {
            InstallStatusText = "This optional third-party module is not included in the Microsoft Store build.";
            return;
        }

        if (module.Equals("File scanning", StringComparison.Ordinal))
        {
            await ScanFilesAsync().ConfigureAwait(true);
            return;
        }

        if (module.Equals("Reputation provider", StringComparison.Ordinal))
        {
            await SetupReputationAsync().ConfigureAwait(true);
            return;
        }

        if (module.Equals("Community feed", StringComparison.Ordinal))
        {
            await SetupCommunityAsync().ConfigureAwait(true);
            return;
        }

        if (module.Equals("Blackbox", StringComparison.Ordinal))
        {
            if (IsStrictOfflineActive())
            {
                _blackboxRelayEnabled = false;
                InstallStatusText = "Strict Offline Mode is active — Blackbox Light Relay stays off and cannot be enabled.";
                return;
            }

            _blackboxRelayEnabled = !_blackboxRelayEnabled;
            SaveRelayPreferences(_blackboxRelayEnabled, _dkgRelayEnabled);
            InstallStatusText = _blackboxRelayEnabled
                ? "Connecting Blackbox Light Relay..."
                : "Blackbox Light Relay disconnected.";
            await RefreshAsync().ConfigureAwait(true);
            if (_blackboxRelayEnabled)
            {
                InstallStatusText = BlackboxConnected
                    ? "Blackbox Light Relay connected."
                    : "Blackbox Light Relay enabled (checking connectivity).";
            }
            return;
        }

        if (module.Equals("OriginTrail DKG", StringComparison.Ordinal))
        {
            if (IsStrictOfflineActive())
            {
                _dkgRelayEnabled = false;
                InstallStatusText = "Strict Offline Mode is active — OriginTrail DKG Light Relay stays off and cannot be enabled.";
                return;
            }

            _dkgRelayEnabled = !_dkgRelayEnabled;
            SaveRelayPreferences(_blackboxRelayEnabled, _dkgRelayEnabled);
            InstallStatusText = _dkgRelayEnabled
                ? "Connecting OriginTrail DKG Light Relay..."
                : "OriginTrail DKG Light Relay disconnected.";
            await RefreshAsync().ConfigureAwait(true);
            if (_dkgRelayEnabled)
            {
                InstallStatusText = DkgConnected
                    ? "OriginTrail DKG Light Relay connected."
                    : "OriginTrail DKG Light Relay enabled (checking connectivity).";
            }
            return;
        }

        if (_moduleActionRunning)
        {
            return;
        }

        _moduleActionRunning = true;
        try
        {
            await StartOrInstallModuleAsync(module).ConfigureAwait(true);
        }
        finally
        {
            _moduleActionRunning = false;
        }
    }

    private async Task StartOrInstallModuleAsync(string module)
    {
        if (IsStrictOfflineActive() &&
            (module.Equals("Blackbox", StringComparison.Ordinal) ||
             module.StartsWith("OriginTrail", StringComparison.Ordinal)))
        {
            InstallStatusText = "Strict Offline Mode is active — optional DKG/Blackbox modules cannot be installed or started.";
            return;
        }

        if (module.Equals("Blackbox", StringComparison.Ordinal))
        {
            if (_uninstaller.IsBlackboxRuntimeInstalled)
            {
                SetModuleActionLabel(module, "Starting...");
                InstallStatusText = "Starting the Blackbox dashboard...";
                var started = await Task.Run(_installer.StartBlackboxDashboard).ConfigureAwait(true);
                if (!started)
                {
                    SetModuleActionLabel(module, _uninstaller.HasBlackboxFiles ? "Repair" : "Install");
                    InstallStatusText = "Blackbox venv is missing. Click Repair to reinstall it.";
                    return;
                }

                InstallStatusText = "Waiting for the Blackbox dashboard to answer...";
                if (!await WaitForModuleStartAsync(module).ConfigureAwait(true))
                {
                    InstallStatusText = "Blackbox did not answer after 24 seconds. Check its local log or start it manually.";
                }

                return;
            }

            if (!OptionalModuleInstaller.IsInstallSupported)
            {
                InstallStatusText = OptionalModuleInstaller.UnsupportedInstallMessage;
                return;
            }

            if (!await EnsureModulePrerequisitesAsync(includeVcRedist: true, module).ConfigureAwait(true))
            {
                return;
            }

            var isRepair = _uninstaller.HasBlackboxFiles;
            var confirmed = await _ui.ConfirmAsync(
                isRepair ? "Repair Blackbox" : "Install Blackbox",
                (OperatingSystem.IsWindows()
                    ? "This downloads and runs Umanitek's official Windows installer with the Oxigraph backend (no Docker).\n\n"
                    : $"This clones and configures Umanitek's pinned agent-blackbox runtime for {BlackboxPlatformSupport.CurrentOsName} with the Oxigraph backend (no Docker).\n\n") +
                "It installs Python packages and sets up the local guard/dashboard. Continue?",
                isRepair ? "Repair" : "Install",
                destructive: true,
                CancellationToken.None).ConfigureAwait(true);

            if (!confirmed || _disposed)
            {
                return;
            }

            SetModuleActionLabel(module, isRepair ? "Repairing..." : "Installing...");
            InstallStatusText = isRepair ? "Reinstalling the pinned Blackbox runtime..." : "Installing Blackbox runtime...";
            string? lastOutput = null;
            IProgress<string> blackboxProgress = new Progress<string>(line =>
            {
                if (_disposed || string.IsNullOrWhiteSpace(line))
                {
                    return;
                }

                lastOutput = line;
                InstallStatusText = line;
            });

            var installed = await Task.Run(
                () => _installer.InstallBlackboxAndWait(line => blackboxProgress.Report(line), forceReinstall: isRepair),
                CancellationToken.None).ConfigureAwait(true);
            if (_disposed)
            {
                return;
            }

            if (!installed)
            {
                SetModuleActionLabel(module, isRepair ? "Repair" : "Install");
                InstallStatusText = _installer.LastError
                    ?? lastOutput
                    ?? "Blackbox installation did not complete. Click Repair to try again.";
                return;
            }

            InstallStatusText = "Waiting for the Blackbox dashboard to answer...";
            if (!await WaitForModuleStartAsync(module, attempts: 15).ConfigureAwait(true) && !_disposed)
            {
                SetModuleActionLabel(module, "Start");
                InstallStatusText = "Blackbox installed, but did not answer within 30 seconds. Review %LOCALAPPDATA%\\LockTier\\logs\\blackbox-dashboard.log or click Repair.";
            }

            return;
        }

        if (module.StartsWith("OriginTrail", StringComparison.Ordinal))
        {
            if (IsDkgRuntimeReady)
            {
                SetModuleActionLabel(module, "Starting...");
                InstallStatusText = "Starting the DKG node...";
                var started = await Task.Run(_installer.StartDkg).ConfigureAwait(true);
                if (!started)
                {
                    SetModuleActionLabel(module, _uninstaller.HasDkgFiles ? "Repair" : "Install");
                    InstallStatusText = "DKG CLI is missing. Click Repair to reinstall it.";
                    return;
                }

                InstallStatusText = "Waiting for the DKG node to become ready...";
                if (!await WaitForModuleStartAsync(module, attempts: 45).ConfigureAwait(true))
                {
                    InstallStatusText = "DKG did not answer after 90 seconds. Check its local log or start it manually.";
                }

                return;
            }

            if (!OptionalModuleInstaller.IsInstallSupported)
            {
                InstallStatusText = OptionalModuleInstaller.UnsupportedInstallMessage;
                return;
            }

            if (!await EnsureModulePrerequisitesAsync(includeVcRedist: false, module).ConfigureAwait(true))
            {
                return;
            }

            var isRepair = _uninstaller.HasDkgFiles;
            var dkgTarget = OperatingSystem.IsWindows()
                ? @"%LOCALAPPDATA%\LockTier\modules"
                : OperatingSystem.IsMacOS()
                    ? "~/Library/Application Support/LockTier/modules"
                    : "~/.local/share/LockTier/modules";
            var confirmed = await _ui.ConfirmAsync(
                isRepair ? "Repair OriginTrail DKG" : "Install OriginTrail DKG",
                $"This installs @origintrail-official/dkg into {dkgTarget}, " +
                "configures testnet and starts the node.\n\nIt needs Node.js/npm. Continue?",
                isRepair ? "Repair" : "Install",
                destructive: true,
                CancellationToken.None).ConfigureAwait(true);

            if (!confirmed || _disposed)
            {
                return;
            }

            SetModuleActionLabel(module, isRepair ? "Repairing..." : "Installing...");
            InstallStatusText = isRepair ? "Reinstalling the pinned DKG runtime..." : "Installing OriginTrail DKG node...";
            string? lastDkgOutput = null;
            IProgress<string> dkgProgress = new Progress<string>(line =>
            {
                if (_disposed || string.IsNullOrWhiteSpace(line))
                {
                    return;
                }

                lastDkgOutput = line;
                InstallStatusText = line;
            });

            var installed = await Task.Run(
                () => _installer.InstallDkgAndWait(line => dkgProgress.Report(line)),
                CancellationToken.None).ConfigureAwait(true);
            if (_disposed)
            {
                return;
            }

            if (!installed)
            {
                SetModuleActionLabel(module, isRepair ? "Repair" : "Install");
                InstallStatusText = _installer.LastError
                    ?? lastDkgOutput
                    ?? "DKG installation did not complete. Click Repair to try again.";
                return;
            }

            InstallStatusText = "Waiting for the DKG node to become ready...";
            if (!await WaitForModuleStartAsync(module, attempts: 45).ConfigureAwait(true) && !_disposed)
            {
                SetModuleActionLabel(module, "Start");
                InstallStatusText = "DKG installed, but did not answer within 90 seconds. Check View DKG log or click Repair.";
            }
        }
    }

    /// <summary>
    /// Runs the full installer when the DKG CLI is present but its config.json is missing, so
    /// Repair cannot loop on dkg start for an uninitialized home.
    /// </summary>
    private async Task RepairDkgRuntimeAsync(string module)
    {
        _moduleActionRunning = true;
        try
        {
            if (!await EnsureModulePrerequisitesAsync(includeVcRedist: false, module).ConfigureAwait(true))
            {
                return;
            }

            var isRepair = _uninstaller.HasDkgFiles;
            var dkgTarget = OperatingSystem.IsWindows()
                ? @"%LOCALAPPDATA%\LockTier\modules"
                : OperatingSystem.IsMacOS()
                    ? "~/Library/Application Support/LockTier/modules"
                    : "~/.local/share/LockTier/modules";
            var confirmed = await _ui.ConfirmAsync(
                isRepair ? "Repair OriginTrail DKG" : "Install OriginTrail DKG",
                $"The DKG CLI is present but its config.json is missing. " +
                $"This installs @origintrail-official/dkg into {dkgTarget}, configures testnet and starts the node.\n\n" +
                "It needs Node.js/npm. Continue?",
                isRepair ? "Repair" : "Open installer",
                destructive: true,
                CancellationToken.None).ConfigureAwait(true);
            if (!confirmed)
            {
                return;
            }

            SetModuleActionLabel(module, "Repairing...");
            InstallStatusText = "Installing the pinned DKG runtime and writing config.json...";
            var installed = await Task.Run(
                () => _installer.InstallDkgAndWait(),
                CancellationToken.None).ConfigureAwait(true);
            if (!installed)
            {
                SetModuleActionLabel(module, "Repair");
                InstallStatusText = _installer.LastError
                    ?? "The DKG runtime could not be installed. Check the local log, then try Repair again.";
                return;
            }

            InstallStatusText = "Waiting for the DKG node to become ready...";
            if (!await WaitForModuleStartAsync(module, attempts: 45).ConfigureAwait(true))
            {
                InstallStatusText = "DKG did not answer after 90 seconds. Check its local log or start it manually.";
            }
        }
        finally
        {
            _moduleActionRunning = false;
            if (!_disposed)
            {
                await RefreshAsync().ConfigureAwait(true);
            }
        }
    }

    /// <summary>
    /// Repairs an installed local service without reinstalling it: one clean runtime, one port.
    /// A module that has no runtime yet falls through to the normal Install/Repair path.
    /// </summary>
    [RelayCommand]
    private async Task RepairModuleAsync(string? module)
    {
        if (string.IsNullOrWhiteSpace(module) || _moduleActionRunning ||
            module is not ("Blackbox" or "OriginTrail DKG"))
        {
            return;
        }

        if (DistributionContext.IsStorePackage)
        {
            InstallStatusText = "This optional third-party module is not included in the Microsoft Store build.";
            return;
        }

        if (IsStrictOfflineActive())
        {
            _blackboxRelayEnabled = false;
            _dkgRelayEnabled = false;
            InstallStatusText = "Strict Offline Mode is active — DKG and Blackbox modules cannot be repaired or started.";
            return;
        }

        if (!OptionalModuleInstaller.IsInstallSupported)
        {
            InstallStatusText = OptionalModuleInstaller.UnsupportedInstallMessage;
            return;
        }

        var isBlackbox = module.Equals("Blackbox", StringComparison.Ordinal);
        if (isBlackbox)
        {
            _blackboxRelayEnabled = true;
        }
        else
        {
            _dkgRelayEnabled = true;
        }

        SaveRelayPreferences(_blackboxRelayEnabled, _dkgRelayEnabled);
        InstallStatusText = $"Reconnecting {module} Light Relay...";
        await RefreshAsync().ConfigureAwait(true);
        InstallStatusText = (isBlackbox ? BlackboxConnected : DkgConnected)
            ? $"{module} Light Relay connected."
            : $"{module} Light Relay enabled (relay unreachable right now).";
    }

    /// <summary>
    /// Starts both local modules in dependency order. Blackbox can block on its own; DKG adds the
    /// shared verified graph, so it is started first and its failure does not stop Blackbox.
    /// </summary>
    [RelayCommand]
    private async Task StartAllModulesAsync()
    {
        if (DistributionContext.IsStorePackage || _moduleActionRunning)
        {
            return;
        }

        if (IsStrictOfflineActive())
        {
            _blackboxRelayEnabled = false;
            _dkgRelayEnabled = false;
            InstallStatusText = "Strict Offline Mode is active — DKG and Blackbox modules stay off.";
            return;
        }

        _moduleActionRunning = true;
        try
        {
            _blackboxRelayEnabled = true;
            _dkgRelayEnabled = true;
            SaveRelayPreferences(_blackboxRelayEnabled, _dkgRelayEnabled);
            SetModuleActionLabel("OriginTrail DKG", "Connecting...");
            SetModuleActionLabel("Blackbox", "Connecting...");
            InstallStatusText = "Reconnecting Blackbox and OriginTrail DKG light relays...";

            await RefreshAsync().ConfigureAwait(true);
            InstallStatusText = DkgConnected && BlackboxConnected
                ? "Blackbox and OriginTrail DKG light relays connected."
                : StartLocalModulesResultText(DkgConnected, BlackboxConnected);
        }
        catch (OperationCanceledException) when (_disposed)
        {
        }
        finally
        {
            _moduleActionRunning = false;
            if (!_disposed)
            {
                await RefreshAsync().ConfigureAwait(true);
            }
        }
    }

    /// <summary>
    /// Result line of "Start local modules". Unix Complete setup runs from the terminal.
    /// </summary>
    internal static string StartLocalModulesResultText(bool dkgUp, bool blackboxUp) => (dkgUp, blackboxUp) switch
    {
        (true, true) => "Local modules are up: DKG node and Blackbox dashboard connected.",
        (false, true) when !OptionalModuleInstaller.IsInstallSupported =>
            "The Blackbox dashboard is up. DKG is offline, and blocking in the agent host remains unverified.",
        (false, true) => "Blackbox is up. DKG is still offline, so local blocking works but shared-graph evidence is unavailable.",
        (true, false) when !OptionalModuleInstaller.IsInstallSupported =>
            "DKG is up. Blackbox is still offline. Run the LockTier installer with --complete or start an existing Blackbox installation manually, then click Check again.",
        (true, false) => "DKG is up. Blackbox is still offline, so agent protection is not enforcing; use Repair on its card.",
        _ when !OptionalModuleInstaller.IsInstallSupported =>
            "Neither local module answered. Run the LockTier installer with --complete or start existing modules manually, then click Check again.",
        _ => "Neither local module answered. Install or Repair each card, then try Start local modules again.",
    };

    [RelayCommand]
    private async Task UninstallModuleAsync(string? module)
    {
        if (string.IsNullOrWhiteSpace(module))
        {
            return;
        }

        if (DistributionContext.IsStorePackage &&
            (module.Equals("Blackbox", StringComparison.Ordinal) ||
             module.Equals("OriginTrail DKG", StringComparison.Ordinal)))
        {
            InstallStatusText = "This optional third-party module is not included in the Microsoft Store build.";
            return;
        }

        var message = module switch
        {
            "Blackbox" =>
                "Remove LockTier's Blackbox runtime, its command, the managed Hermes plugin, .hermes\\blackbox and the Blackbox login tasks? Other Hermes data and global packages are kept.",
            "OriginTrail DKG" =>
                "Remove the local DKG package and its testnet home? No global npm package is removed.",
            "Reputation provider" =>
                "Delete the stored VirusTotal API key and disable the provider?",
            "Community feed" =>
                "Delete the stored community feed URL and token?",
            _ => null,
        };

        if (message is null)
        {
            return;
        }

        var confirmed = await _ui.ConfirmAsync(
            "Uninstall optional module",
            message,
            "Remove",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);

        if (!confirmed)
        {
            return;
        }

        var protectedBefore = await Task.Run(() => _userStateProtection.Capture()).ConfigureAwait(true);
        var allowedChanges = new List<string>();
        var uninstallSucceeded = true;

        switch (module)
        {
            case "Blackbox":
                allowedChanges.AddRange(_codexProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_claudeProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_antigravityProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_cursorProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_copilotProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_geminiProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_windsurfProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_clineProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_zCodeProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_deepSeekProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_t3CodeProtection.AllAllowedHookPaths);
                allowedChanges.AddRange(_openCodeProtection.AllAllowedHookPaths);
                allowedChanges.Add(_uninstaller.OpenCodePlugin);
                allowedChanges.Add(_uninstaller.OpenCodeV1Plugin);
                allowedChanges.Add(_uninstaller.OpenCodeLegacyPlugin);
                uninstallSucceeded = await Task.Run(
                    () => _uninstaller.UninstallBlackboxAndWait()).ConfigureAwait(true);
                InstallStatusText = uninstallSucceeded
                    ? "Blackbox uninstall finished."
                    : "Blackbox uninstall failed: " + (_uninstaller.LastError ?? "check the local log.");
                break;
            case "OriginTrail DKG":
                uninstallSucceeded = await Task.Run(
                    () => _uninstaller.UninstallDkgAndWait()).ConfigureAwait(true);
                InstallStatusText = uninstallSucceeded
                    ? "DKG uninstall finished."
                    : "DKG uninstall failed: " + (_uninstaller.LastError ?? "check the local log.");
                break;
            case "Reputation provider":
                allowedChanges.Add(_uninstaller.ReputationSettingsPath);
                await Task.Run(_uninstaller.RemoveReputationSettings).ConfigureAwait(true);
                _reputationSettings = new ReputationSettings(false, string.Empty);
                OnPropertyChanged(nameof(IsReputationConfigured));
                OnPropertyChanged(nameof(ReputationDropHint));
                _reputationSettings = new ReputationSettings(false, string.Empty);
                InstallStatusText = "VirusTotal key removed.";
                break;
            case "Community feed":
                allowedChanges.Add(_uninstaller.CommunitySettingsPath);
                await Task.Run(_uninstaller.RemoveCommunitySettings).ConfigureAwait(true);
                _communitySettings = new CommunityFeedSettings(false, string.Empty, string.Empty);
                _communityConnected = false;
                CommunityEntries.Clear();
                _notifiedCommunityHashes.Clear();
                ApplyCommunityMatches();
                InstallStatusText = "Community feed settings removed.";
                break;
        }

        var unexpectedChanges = await Task.Run(
            () => _userStateProtection.Verify(protectedBefore, allowedChanges)).ConfigureAwait(true);
        if (unexpectedChanges.Count > 0)
        {
            var restoreFailures = await Task.Run(
                () => _userStateProtection.Restore(protectedBefore, unexpectedChanges)).ConfigureAwait(true);
            InstallStatusText = restoreFailures.Count == 0
                ? $"Uninstall detected {unexpectedChanges.Count} protected user-state change(s) and restored them."
                : $"Uninstall detected {unexpectedChanges.Count} protected user-state change(s); " +
                  $"{restoreFailures.Count} could not be restored. Review agent sessions, projects, credentials and Antigravity history.";
        }

        await Task.Delay(500).ConfigureAwait(true);
        await RefreshAsync().ConfigureAwait(true);
    }

    private static OptionalModuleStatus StoreModule(string detail) => new()
    {
        Status = "NOT INCLUDED",
        Detail = detail,
        IsConnected = false,
    };

    private void SeedCheckingState()
    {
        Modules.Add(CreateReputationModule());
        if (!DistributionContext.IsStorePackage)
        {
            var blackboxRuntime = _uninstaller.IsBlackboxRuntimeInstalled;
            var blackboxFiles = _uninstaller.HasBlackboxFiles;
            Modules.Add(new SecurityModule(
                "Blackbox",
                "CHECKING",
                "Checking Native Agent Guard & local Blackbox...",
                "\uE7BA",
                false,
                true,
                blackboxRuntime ? "Start" : blackboxFiles ? "Repair" : "Install",
                blackboxRuntime,
                _blackboxMode.IsAvailable || LiteModuleRuntime.IsMcpGuardAvailable,
                blackboxRuntime));
            var dkgAvailable = _installer.IsDkgAvailable;
            var dkgRuntime = _uninstaller.IsDkgRuntimeInstalled;
            var dkgFiles = _uninstaller.HasDkgFiles;
            Modules.Add(new SecurityModule(
                "OriginTrail DKG",
                "CHECKING",
                "Checking DKG Edge Lite & OpenDKG Relay...",
                "\uE968",
                false,
                true,
                dkgAvailable && _installer.IsDkgInitialized() ? "Start" : dkgFiles ? "Repair" : "Install",
                dkgRuntime,
                false,
                dkgAvailable));
        }

        Modules.Add(CreateCommunityModule());
        Modules.Add(CreateFileScanningModule());
    }

    private SecurityModule CreateReputationModule()
    {
        var configured = _reputationSettings.Enabled && !string.IsNullOrWhiteSpace(_reputationSettings.ApiKey);
        return new SecurityModule(
            "Reputation provider",
            ReputationStatus,
            ReputationDetail,
            "\uE9D9",
            configured,
            true,
            "Setup",
            _reputationSettings.Enabled || !string.IsNullOrWhiteSpace(_reputationSettings.ApiKey));
    }

    private SecurityModule CreateFileScanningModule() => new(
        "File scanning",
        "ON DEMAND",
        "Hashes folders locally (SHA-256) and checks them against your Community feed; VirusTotal VT Check is optional.",
        "\uE8A5",
        false,
        true,
        "Scan");

    private SecurityModule CreateCommunityModule() => new(
        "Community feed",
        CommunityStatus,
        CommunityDetail,
        "\uE774",
        _communityConnected,
        true,
        "Setup",
        IsCommunityConfigured);

    private void ReplaceCommunityModule()
    {
        for (var index = 0; index < Modules.Count; index++)
        {
            if (Modules[index].Name == "Community feed")
            {
                Modules[index] = CreateCommunityModule();
                break;
            }
        }

        NotifyStatusProperties();
    }

    private void NotifyStatusProperties()
    {
        OnPropertyChanged(nameof(StatusTitle));
        OnPropertyChanged(nameof(StatusBadge));
        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(AgentStatusTitle));
        OnPropertyChanged(nameof(IsAgentConnected));
        OnPropertyChanged(nameof(AgentStatusBadge));
        OnPropertyChanged(nameof(AgentStatusText));
        OnPropertyChanged(nameof(SecurityStatusTitle));
        OnPropertyChanged(nameof(IsSecurityConnected));
        OnPropertyChanged(nameof(SecurityStatusBadge));
        OnPropertyChanged(nameof(SecurityStatusText));
    }

    private void Rebuild(OptionalModuleStatus dkg, OptionalModuleStatus blackbox)
    {
        ApplyBrandLabels(dkg.IsConnected, blackbox.IsConnected);
        Modules.Clear();
        Modules.Add(CreateReputationModule());
        if (!DistributionContext.IsStorePackage)
        {
            var blackboxFullNodeInstalled = _uninstaller.IsBlackboxRuntimeInstalled;
            Modules.Add(new SecurityModule(
                "Blackbox",
                blackbox.Status,
                blackbox.Detail,
                "\uE7BA",
                blackbox.IsConnected,
                true,
                _blackboxRelayEnabled && blackbox.IsConnected ? "Disconnect" : "Connect",
                blackboxFullNodeInstalled,
                _blackboxMode.IsAvailable || LiteModuleRuntime.IsNativeAgentGuardAvailable(),
                false));
            var dkgFullNodeInstalled = _uninstaller.IsDkgRuntimeInstalled;
            Modules.Add(new SecurityModule(
                "OriginTrail DKG",
                dkg.Status,
                dkg.Detail,
                "\uE968",
                dkg.IsConnected,
                true,
                _dkgRelayEnabled && dkg.IsConnected ? "Disconnect" : "Connect",
                dkgFullNodeInstalled,
                false,
                false));
        }

        Modules.Add(CreateCommunityModule());
        Modules.Add(CreateFileScanningModule());
    }

    private static string RelayPrefsPath() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "LockTier",
            "relay-modules.json");

    private static bool LoadRelayEnabled(string key, bool defaultValue)
    {
        try
        {
            var path = RelayPrefsPath();
            if (!File.Exists(path))
            {
                return defaultValue;
            }

            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(path));
            if (doc.RootElement.TryGetProperty(key, out var prop) &&
                prop.ValueKind is System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False)
            {
                return prop.GetBoolean();
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
        }

        return defaultValue;
    }

    private static void SaveRelayPreferences(bool blackboxEnabled, bool dkgEnabled)
    {
        try
        {
            var path = RelayPrefsPath();
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var json = System.Text.Json.JsonSerializer.Serialize(new { blackbox = blackboxEnabled, dkg = dkgEnabled });
            File.WriteAllText(path, json);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }
}
