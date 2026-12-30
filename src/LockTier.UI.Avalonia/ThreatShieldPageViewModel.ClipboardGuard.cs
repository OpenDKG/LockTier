// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts.Neural;
using LockTier.Contracts.Threat;
using LockTier.Presentation;


namespace LockTier.UI.Avalonia;

public sealed partial class ThreatShieldPageViewModel
{
    /// <summary>
    /// Defense-in-depth gate for the Layer 10 Hybrid Neural ClickFix escalation: only narrow
    /// grey-zone shell candidates may invoke the sidecar. Deterministic Block, crypto-address
    /// snapshots, and high-risk secret auto-clear warnings (which may contain a shell-like
    /// snippet) must never be overridden by a neural verdict.
    /// </summary>
    private readonly NeuralGuardSettingsStore _neuralGuardSettingsStore = new();
    private bool _cachedHybridClickFixEscalationEnabled = true;
    private long _hybridClickFixSettingsLoadedAtMs = -1;

    private bool IsHybridClickFixEscalationEnabledCached()
    {
        var nowMs = Environment.TickCount64;
        if (_hybridClickFixSettingsLoadedAtMs < 0 || nowMs - _hybridClickFixSettingsLoadedAtMs >= 5000)
        {
            var settings = _neuralGuardSettingsStore.Load();
            _cachedHybridClickFixEscalationEnabled =
                settings.HybridClickFixEscalationEnabled &&
                (NeuralGuardSettingsStore.IsMdmForceOnActive() || settings.TextAgentEnabled);
            _hybridClickFixSettingsLoadedAtMs = nowMs;
        }

        return _cachedHybridClickFixEscalationEnabled;
    }

    internal static bool ShouldEscalateClipboardToHybridNeural(
        string? clipboardText,
        ClipboardInspectionResult deterministicResult,
        bool hybridClickFixEscalationEnabled)
    {
        if (!hybridClickFixEscalationEnabled || deterministicResult is null)
        {
            return false;
        }

        if (deterministicResult.Verdict == ClipboardVerdict.Block ||
            deterministicResult.DetectedAddressType is not null ||
            string.Equals(deterministicResult.RuleId, "clipboard.secret-auto-clear", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(deterministicResult.Category, "privacy:clipboard-secret", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(deterministicResult.Category, "security:secret-clipboard", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return ClipboardClickFixGuard.IsGreyZoneShellCandidate(clipboardText, deterministicResult);
    }

    /// <summary>
    /// Marks a clipboard payload written by LockTier's own UI as single-use allowed so Layer 10
    /// does not self-clear internal copy buttons (e.g. rollback commands or audit details).
    /// </summary>
    public static void AllowInternalUiCopyOnce(string? text) =>
        ClipboardClickFixGuard.AllowInternalUiCopyOnce(text);

    internal static TimeSpan GetClipboardPollDelay(bool isWindows, bool isMacOs, bool isLinux)
    {
        if (isWindows)
        {
            return TimeSpan.FromMilliseconds(350);
        }

        if (isMacOs)
        {
            return TimeSpan.FromMilliseconds(750);
        }

        if (isLinux)
        {
            return TimeSpan.FromSeconds(1);
        }

        return TimeSpan.FromSeconds(2);
    }

    internal static TimeSpan GetLinuxClipboardPollDelay(bool isWindowVisible, int consecutiveUnchangedReads)
    {
        if (!isWindowVisible)
        {
            return consecutiveUnchangedReads >= 5
                ? TimeSpan.FromSeconds(10)
                : TimeSpan.FromSeconds(5);
        }

        return consecutiveUnchangedReads switch
        {
            < 5 => TimeSpan.FromSeconds(1),
            < 15 => TimeSpan.FromSeconds(2),
            < 30 => TimeSpan.FromSeconds(4),
            _ => TimeSpan.FromSeconds(5),
        };
    }

    private static bool IsDesktopWindowVisible()
    {
        try
        {
            if (global::Avalonia.Application.Current?.ApplicationLifetime is
                global::Avalonia.Controls.ApplicationLifetimes.IClassicDesktopStyleApplicationLifetime desktop)
            {
                var main = desktop.MainWindow;
                return main is not null &&
                       main.IsVisible &&
                       main.WindowState != global::Avalonia.Controls.WindowState.Minimized;
            }
        }
        catch
        {
        }

        return true;
    }

    internal static TimeSpan GetCryptoClipperWindow(bool isLinux) =>
        isLinux ? TimeSpan.FromSeconds(3) : TimeSpan.FromSeconds(5);

    internal static NormalizedBehaviorEvent BuildClipboardBehaviorEvent(string clipboardText)
    {
        var (domain, isProtectedInfra) = ClipboardClickFixGuard.ExtractPrimaryUrlDomain(clipboardText);
        return new NormalizedBehaviorEvent(
            EntityId: $"clipboard:{Guid.NewGuid():N}",
            Surface: "clipboard_event",
            AppFamily: "clipboard-guard",
            ParentClass: "browser",
            Text: clipboardText,
            Domain: domain,
            IsProtectedInfraDomain: isProtectedInfra);
    }

    internal static bool ShouldSuppressProtectedInfraAutoClear(
        NormalizedBehaviorEvent behaviorEvent,
        ClipboardInspectionResult deterministicResult,
        bool strictRemotePipeBlock)
    {
        if (strictRemotePipeBlock || !behaviorEvent.IsProtectedInfraDomain)
        {
            return false;
        }

        var text = behaviorEvent.Text ?? string.Empty;
        if (text.Contains(';') ||
            text.Contains("&&", StringComparison.Ordinal) ||
            text.Contains("||", StringComparison.Ordinal) ||
            text.Contains('\n') ||
            text.Contains('\r'))
        {
            return false;
        }

        return deterministicResult.Verdict == ClipboardVerdict.Warn &&
               string.Equals(deterministicResult.Category, "security:clickfix-pipe", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Layer 10: Ultra-lightweight background Clipboard &amp; ClickFix watcher.
    /// On Windows checks GetClipboardSequenceNumber() (zero allocations when unchanged).
    /// On macOS polls NSPasteboard.general.changeCount every 750ms (zero subprocesses when unchanged).
    /// On Linux polls every 1s with a 3s crypto-clipper window.
    /// Clears confirmed ClickFix / Crypto-Clipper hijacks in Block mode and auto-clears copied API secrets after 45s.
    /// </summary>
    private async Task RunClipboardClickFixGuardLoopAsync(CancellationToken ct)
    {
        uint lastSeq = OperatingSystem.IsWindows() ? ClipboardClickFixGuard.GetWindowsClipboardSequenceNumber() : 0u;
        long lastMacChangeCount = OperatingSystem.IsMacOS() ? ClipboardClickFixGuard.GetMacOsClipboardChangeCount() : -1L;
        string? lastText = null;
        string? lastCryptoAddress = null;
        var lastCryptoAt = DateTimeOffset.MinValue;
        var pollDelay = GetClipboardPollDelay(
            OperatingSystem.IsWindows(),
            OperatingSystem.IsMacOS(),
            OperatingSystem.IsLinux());
        var clipperWindow = GetCryptoClipperWindow(OperatingSystem.IsLinux());
        var linuxConsecutiveUnchanged = 0;

        while (!ct.IsCancellationRequested && !_disposed)
        {
            try
            {
                var currentDelay = OperatingSystem.IsLinux()
                    ? GetLinuxClipboardPollDelay(IsDesktopWindowVisible(), linuxConsecutiveUnchanged)
                    : pollDelay;
                await Task.Delay(currentDelay, ct).ConfigureAwait(false);
                if (_disposed || ct.IsCancellationRequested) break;
                if (!ClipboardShieldEnabled) continue;

                if (OperatingSystem.IsWindows())
                {
                    var seq = ClipboardClickFixGuard.GetWindowsClipboardSequenceNumber();
                    if (seq == lastSeq) continue;
                    lastSeq = seq;
                }
                else if (OperatingSystem.IsMacOS())
                {
                    var changeCount = ClipboardClickFixGuard.GetMacOsClipboardChangeCount();
                    if (changeCount >= 0)
                    {
                        if (changeCount == lastMacChangeCount) continue;
                        lastMacChangeCount = changeCount;
                    }
                }

                var current = ClipboardClickFixGuard.TryReadOsClipboardText();
                if (string.IsNullOrWhiteSpace(current) || string.Equals(current, lastText, StringComparison.Ordinal))
                {
                    if (OperatingSystem.IsLinux() && linuxConsecutiveUnchanged < 100)
                    {
                        linuxConsecutiveUnchanged++;
                    }
                    continue;
                }

                linuxConsecutiveUnchanged = 0;

                lastText = current;
                if (ClipboardClickFixGuard.ConsumeInternalUiCopyOnce(current) ||
                    IsTemporarilyAllowedClipboardPayload(current))
                {
                    continue;
                }

                var elapsedSinceCrypto = lastCryptoAddress is not null
                    ? DateTimeOffset.UtcNow - lastCryptoAt
                    : (TimeSpan?)null;

                var result = ClipboardClickFixGuard.Inspect(
                    current,
                    lastCryptoAddress,
                    elapsedSinceCrypto,
                    strictRemotePipeBlock: ClipboardStrictRemotePipeBlock,
                    cryptoClipperWindow: clipperWindow);
                if (ClipboardClickFixEnabled &&
                    ClipboardClickFixGuard.IsGreyZoneShellCandidate(current, result) &&
                    ShouldEscalateClipboardToHybridNeural(
                        current,
                        result,
                        IsHybridClickFixEscalationEnabledCached()))
                {
                    var behaviorEvent = BuildClipboardBehaviorEvent(current);
                    var neuralScore = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                        behaviorEvent,
                        timeoutMs: 45,
                        descriptorPath: null,
                        settingsStore: _neuralGuardSettingsStore,
                        ct: ct).ConfigureAwait(false);
                    if (neuralScore is { HighConfidence: true } &&
                        string.Equals(neuralScore.Family, "clickfix_lure", StringComparison.OrdinalIgnoreCase) &&
                        !ShouldSuppressProtectedInfraAutoClear(behaviorEvent, result, ClipboardStrictRemotePipeBlock))
                    {
                        var engineLabel = neuralScore.EdgeVerified
                            ? "Edge Neural Judge"
                            : "Local ONNX";
                        result = new ClipboardInspectionResult(
                            ClipboardVerdict.Block,
                            "security:clickfix",
                            "clipboard.clickfix.neural",
                            $"Hybrid Neural ClickFix Guard ({engineLabel}, risk={neuralScore.RiskScore:F2}) confirmed obfuscated ClickFix/InstallFix shell lure.",
                            ShouldAutoClear: true,
                            RecommendedClearSeconds: 0);
                    }
                }
                if (result.DetectedAddressType is not null && result.Verdict == ClipboardVerdict.Clean)
                {
                    lastCryptoAddress = current.Trim();
                    lastCryptoAt = DateTimeOffset.UtcNow;
                    continue;
                }

                if (result.DetectedAddressType is null)
                {
                    lastCryptoAddress = null;
                    lastCryptoAt = DateTimeOffset.MinValue;
                }

                if (_auditStore.IsTrusted(result.RuleId))
                {
                    continue;
                }

                if (result.Verdict == ClipboardVerdict.Block)
                {
                    if (string.Equals(result.Category, "security:crypto-clipper", StringComparison.OrdinalIgnoreCase))
                    {
                        lastCryptoAddress = null;
                        lastCryptoAt = DateTimeOffset.MinValue;
                        if (!ClipboardCryptoClipperEnabled)
                        {
                            continue;
                        }
                    }

                    if (string.Equals(result.Category, "security:clickfix", StringComparison.OrdinalIgnoreCase) &&
                        !ClipboardClickFixEnabled)
                    {
                        continue;
                    }

                    var enforced = IsBlockMode && ClipboardAutoClearOnThreat;
                    if (enforced)
                    {
                        RememberClearedClipboardPayload(current, result.RuleId);
                        _ = ClipboardClickFixGuard.TryClearOsClipboard();
                        lastText = null;
                        if (OperatingSystem.IsWindows())
                        {
                            lastSeq = ClipboardClickFixGuard.GetWindowsClipboardSequenceNumber();
                        }
                        else if (OperatingSystem.IsMacOS())
                        {
                            lastMacChangeCount = ClipboardClickFixGuard.GetMacOsClipboardChangeCount();
                        }
                    }

                    _auditStore.RecordHit(
                        indicator: result.RuleId,
                        category: result.Category,
                        decision: enforced ? "BLOCKED" : "FLAGGED",
                        processOrSource: "LockTier Clipboard Shield (Layer 10)",
                        detail: enforced
                            ? $"{result.Summary} Clipboard cleared automatically (use Restore in Device Dashboard if intentional)."
                            : $"{result.Summary} Flagged (auto-clear disabled or Audit mode).");

                    if (enforced)
                    {
                        var alertTitle = string.Equals(result.Category, "security:crypto-clipper", StringComparison.OrdinalIgnoreCase)
                            ? "Crypto-Clipper blocked · Clipboard cleared"
                            : "ClickFix threat blocked · Clipboard cleared";
                        var ruleId = result.RuleId;
                        LockTierAlertService.Show(
                            alertTitle,
                            $"{result.Summary} Click to inspect or restore once if intentional.",
                            onOpen: () => OnClipboardAlertSelected?.Invoke(ruleId),
                            page: typeof(DeviceDashboardPageViewModel),
                            critical: true);
                    }
                }
                else if (result.Verdict == ClipboardVerdict.Warn &&
                         string.Equals(result.Category, "security:clickfix-pipe", StringComparison.OrdinalIgnoreCase))
                {
                    if (!ClipboardClickFixEnabled)
                    {
                        continue;
                    }

                    _auditStore.RecordHit(
                        indicator: result.RuleId,
                        category: result.Category,
                        decision: "FLAGGED",
                        processOrSource: "LockTier Clipboard Shield (Layer 10)",
                        detail: $"{result.Summary} Flagged without clearing clipboard.");
                }
                else if (result.Verdict == ClipboardVerdict.Warn &&
                         string.Equals(result.Category, "security:crypto-clipper", StringComparison.OrdinalIgnoreCase))
                {
                    lastCryptoAddress = current.Trim();
                    lastCryptoAt = DateTimeOffset.UtcNow;
                    if (!ClipboardCryptoClipperEnabled)
                    {
                        continue;
                    }

                    _auditStore.RecordHit(
                        indicator: result.RuleId,
                        category: result.Category,
                        decision: "FLAGGED",
                        processOrSource: "LockTier Clipboard Shield (Layer 10)",
                        detail: $"{result.Summary} Flagged without clearing clipboard.");
                }
                else if (result.Verdict == ClipboardVerdict.Warn && ClipboardSecretAutoClearEnabled)
                {
                    var clearSeconds = ClipboardSecretClearSeconds;
                    var secretSnapshot = current;
                    var capturedSeq = lastSeq;

                    _auditStore.RecordHit(
                        indicator: result.RuleId,
                        category: result.Category,
                        decision: "FLAGGED",
                        processOrSource: "LockTier Clipboard Shield (Layer 10)",
                        detail: clearSeconds > 0
                            ? $"Sensitive API token or private key copied to clipboard. Scheduled auto-clear in {clearSeconds}s."
                            : "Sensitive API token or private key copied to clipboard (warn-only mode).");

                    if (clearSeconds > 0)
                    {
                        var clearDelay = TimeSpan.FromSeconds(clearSeconds);
                        _ = Task.Run(async () =>
                        {
                            try
                            {
                                await Task.Delay(clearDelay, ct).ConfigureAwait(false);
                                if (ct.IsCancellationRequested || _disposed) return;
                                if (OperatingSystem.IsWindows())
                                {
                                    if (ClipboardClickFixGuard.GetWindowsClipboardSequenceNumber() != capturedSeq) return;
                                }
                                else
                                {
                                    var nowText = ClipboardClickFixGuard.TryReadOsClipboardText();
                                    if (!string.Equals(nowText, secretSnapshot, StringComparison.Ordinal)) return;
                                }
                                _ = ClipboardClickFixGuard.TryClearOsClipboard();
                            }
                            catch
                            {
                                // Best-effort auto-clear
                            }
                        }, ct);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Keep background watcher resilient
            }
        }
    }
}
