// SPDX-License-Identifier: GPL-3.0-or-later
using CommunityToolkit.Mvvm.Input;
using LockTier.UI.Avalonia.Controls;

namespace LockTier.UI.Avalonia;

public sealed partial class SimpleHomePageViewModel
{
    private IReadOnlyList<MiniRingSegment>? _cachedRingSegments;
    private string? _selectedShieldId;

    public string? SelectedShieldId
    {
        get => _selectedShieldId;
        set
        {
            var normalized = string.IsNullOrWhiteSpace(value) ? null : value.Trim().ToLowerInvariant();
            if (string.Equals(_selectedShieldId, normalized, StringComparison.Ordinal))
            {
                return;
            }

            _selectedShieldId = normalized;
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsAgentShieldSelected));
            OnPropertyChanged(nameof(IsGuardShieldSelected));
            OnPropertyChanged(nameof(IsNeuralShieldSelected));
            OnPropertyChanged(nameof(IsFirewallShieldSelected));
            OnPropertyChanged(nameof(IsPrivacyShieldSelected));
            OnPropertyChanged(nameof(IsDeviceShieldSelected));
        }
    }

    public bool IsAgentShieldSelected => string.Equals(_selectedShieldId, "agent", StringComparison.Ordinal);
    public bool IsGuardShieldSelected => string.Equals(_selectedShieldId, "guard", StringComparison.Ordinal);
    public bool IsNeuralShieldSelected => string.Equals(_selectedShieldId, "neural", StringComparison.Ordinal);
    public bool IsFirewallShieldSelected => string.Equals(_selectedShieldId, "firewall", StringComparison.Ordinal);
    public bool IsPrivacyShieldSelected => string.Equals(_selectedShieldId, "privacy", StringComparison.Ordinal);
    public bool IsDeviceShieldSelected => string.Equals(_selectedShieldId, "device", StringComparison.Ordinal);

    [RelayCommand]
    private void OpenShieldById(string? shieldId)
    {
        switch (shieldId?.Trim().ToLowerInvariant())
        {
            case "agent":
                OpenAgents();
                break;
            case "guard":
                OpenThreatShield();
                break;
            case "neural":
                OpenNeural();
                break;
            case "firewall":
                OpenFirewall();
                break;
            case "privacy":
                OpenPrivacy();
                break;
            case "device":
                OpenDeviceShield();
                break;
        }
    }

    public IReadOnlyList<MiniRingSegment> RingSegments => _cachedRingSegments ??= BuildRingSegments();

    private MiniRingSegment[] BuildRingSegments()
    {
        var agentBlock = Agents.Security.BlackboxModeIsBlock;
        var agentAudit = Agents.Security.BlackboxModeIsAudit;
        var guardBlock = ThreatShield?.IsBlockMode == true;
        var guardAudit = ThreatShield?.IsAuditMode == true;
        var neuralOn = Neural?.IsNeuralOn == true;
        var fwOn = Firewall.ProtectionKnown && Firewall.ShieldEnabled;
        var dnsOn = PrivacyShield.Enabled;
        var deviceOn = DeviceShield?.ClipboardShieldEnabled == true;

        var segments = new List<MiniRingSegment>(6);
        if (!IsSlimInstallProfile)
        {
            segments.Add(new("agent", "Agent", agentBlock ? "BLK" : agentAudit ? "AUD" : "OFF",
                agentBlock ? "ok" : agentAudit ? "warn" : "idle", agentBlock));
        }

        segments.Add(new("guard", "Guard", guardBlock ? "BLK" : guardAudit ? "AUD" : "OFF",
            guardBlock ? "ok" : guardAudit ? "warn" : "idle", guardBlock));
        segments.Add(new("neural", "Neural", neuralOn ? "ON" : "OFF",
            neuralOn ? "ok" : "idle", neuralOn));

        if (!IsAiOnlyInstallProfile)
        {
            segments.Add(new("firewall", "Firewall", fwOn ? "ON" : "OFF",
                fwOn ? "ok" : "idle", fwOn));
            segments.Add(new("privacy", "Privacy", dnsOn ? "ON" : "OFF",
                dnsOn ? "ok" : "idle", dnsOn));
        }

        segments.Add(new("device", "Device", deviceOn ? "ON" : "OFF",
            deviceOn ? "ok" : "idle", deviceOn));

        return segments.ToArray();
    }

    private void InvalidateRingCache()
    {
        _cachedRingSegments = null;
        OnPropertyChanged(nameof(RingSegments));
        OnPropertyChanged(nameof(RingActiveCount));
        OnPropertyChanged(nameof(RingTotalCount));
        OnPropertyChanged(nameof(RingActivityPulseRatio));
        OnPropertyChanged(nameof(RingTotalBlocked));
    }

    public int RingActiveCount => RingSegments.Count(s => s.IsActive);

    public double RingActivityPulseRatio => Math.Clamp(RingActiveCount / (double)Math.Max(1, RingTotalCount), 0.08, 1.0);

    public int RingTotalCount => Math.Max(1, RingSegments.Count);

    public int RingTotalBlocked =>
        Agents.BlockedFindingCount + (ThreatShield?.BlockedHitCount ?? 0);

    public bool IsAgentGuardOn => Agents.Security.BlackboxModeIsBlock;
    public bool IsAgentGuardAudit => Agents.Security.BlackboxModeIsAudit;
    public string AgentToggleText => Agents.Security.BlackboxModeIsBlock ? "Block" : Agents.Security.BlackboxModeIsAudit ? "Audit" : "Off";
    public string AgentPrimaryMetric => $"{Agents.Security.ProtectedAgents.Count} tools · {Agents.BlockedFindingCount} blocked";

    public bool IsThreatGuardBlock => ThreatShield?.IsBlockMode == true;
    public string ThreatToggleText => ThreatShield?.IsBlockMode == true ? "Block" : "Audit";
    public string ThreatPrimaryMetric => ThreatShield is null
        ? "Ready"
        : $"{ThreatShield.BlockedHitCount} blocked · {ThreatShield.ModeBadge}";

    public bool IsNeuralShieldOn => Neural?.IsNeuralOn == true;
    public string NeuralToggleText => Neural?.IsNeuralOn == true ? "On" : "Off";
    public string NeuralPrimaryMetric => Neural?.SimpleStatusBadge ?? "Local ONNX";

    public string FirewallToggleText => Firewall.ShieldEnabled ? "On" : "Off";
    public string FirewallPrimaryMetric => Firewall.PendingCount > 0
        ? $"{Firewall.PendingCount} awaiting · {Firewall.ShieldBadgeText}"
        : Firewall.ShieldBadgeText;

    public string PrivacyToggleText => PrivacyShield.Enabled ? "On" : "Off";
    public string PrivacyPrimaryMetric => PrivacyShield.Enabled
        ? $"{PrivacyShield.BlockedCountText} blocked"
        : "Off";
    public string PrivacyAiTelemetryNote => PrivacyShield.Enabled && PrivacyShield.AiTelemetry
        ? "AI Telemetry DNS shield active"
        : "AI Telemetry DNS shield off";

    public bool IsDeviceShieldOn => DeviceShield?.ClipboardShieldEnabled == true;
    public string DeviceToggleText => IsDeviceShieldOn ? "On" : "Off";

    public string DevicePrimaryMetric => DeviceShield is null
        ? "Ready"
        : $"OS {DeviceShield.OsPostureScoreBadge} · {DeviceShield.VaultSummaryBadge}";

    public bool HasNoPendingDecisions => !Firewall.HasPending;

    public bool IsHeroToneCritical => IsAiOnlyInstallProfile
        ? RingActiveCount == 0
        : !Firewall.ProtectionKnown || (!Firewall.ShieldEnabled && RingActiveCount == 0);

    public bool IsHeroToneSuccess => IsAiOnlyInstallProfile
        ? !IsHeroToneCritical &&
          Agents.Security.BlackboxModeIsBlock &&
          (ThreatShield is null || ThreatShield.IsBlockMode) &&
          (DeviceShield is null || DeviceShield.ClipboardShieldEnabled) &&
          (Neural is null || Neural.IsNeuralOn)
        : !IsHeroToneCritical &&
          Firewall.ProtectionKnown &&
          Firewall.ShieldEnabled &&
          !IsShieldUnverified &&
          !Firewall.HasPending &&
          PrivacyShield.Enabled &&
          (ThreatShield is null || ThreatShield.IsBlockMode) &&
          (DeviceShield is null || DeviceShield.ClipboardShieldEnabled) &&
          (Neural is null || Neural.IsNeuralOn);

    public bool IsHeroToneWarning => !IsHeroToneSuccess && !IsHeroToneCritical;

    public bool IsPendingSectionAllClear => IsAiOnlyInstallProfile
        ? true
        : HasNoPendingDecisions &&
          Firewall.ProtectionKnown &&
          Firewall.ShieldEnabled &&
          !IsShieldUnverified;

    public bool IsPendingSectionWarning => !IsAiOnlyInstallProfile && HasNoPendingDecisions && !IsPendingSectionAllClear;

    public string PendingEmptyHeadlineText => IsAiOnlyInstallProfile
        ? "AI-Only mode — OS Firewall prompts are intentionally disabled"
        : !Firewall.ProtectionKnown
            ? "Firewall status unknown — unable to monitor app approvals"
            : !Firewall.ShieldEnabled
                ? "Firewall is off — outbound app approvals are paused"
                : IsShieldUnverified
                    ? "Firewall enforcement not verified — open Firewall to check"
                    : "All clear — no apps waiting for approval";

    public string PendingEmptyDetailText => IsAiOnlyInstallProfile
        ? "Your existing corporate EDR/firewall handles OS sockets while LockTier protects AI agents, MCP servers, and Neural AI."
        : !Firewall.ProtectionKnown
            ? "Open Firewall to reconnect the local service and verify protection."
            : !Firewall.ShieldEnabled
                ? "Turn on Firewall Shield above to review and control outbound app connections."
                : IsShieldUnverified
                    ? Firewall.Enforcement.NotVerifiedReason
                    : Agents.BlockSummaryText;

    [RelayCommand]
    private async Task ToggleAgentGuardAsync()
    {
        var next = Agents.Security.BlackboxModeIsBlock ? "off" : "block";
        if (Agents.Security.SetBlackboxModeCommand.CanExecute(next))
        {
            await Agents.Security.SetBlackboxModeCommand.ExecuteAsync(next);
        }
        NotifyUxRedesignStateChanged();
    }

    [RelayCommand]
    private void ToggleThreatShield()
    {
        if (ThreatShield is null)
        {
            return;
        }

        if (ThreatShield.IsBlockMode)
        {
            ThreatShield.SetAuditModeCommand.Execute(null);
        }
        else
        {
            ThreatShield.SetBlockModeCommand.Execute(null);
        }

        NotifyUxRedesignStateChanged();
    }

    [RelayCommand]
    private void ToggleNeuralShield()
    {
        if (Neural is null)
        {
            return;
        }

        if (Neural.IsNeuralOn)
        {
            Neural.SetNeuralOffCommand.Execute(null);
        }
        else
        {
            Neural.SetNeuralOnCommand.Execute(null);
        }

        NotifyUxRedesignStateChanged();
    }

    [RelayCommand]
    private void ToggleDeviceShield()
    {
        if (DeviceShield is null)
        {
            return;
        }

        DeviceShield.ToggleClipboardShieldCommand.Execute(null);
        NotifyUxRedesignStateChanged();
    }

    private void NotifyUxRedesignStateChanged()
    {
        _cachedRingSegments = null;
        OnPropertyChanged(nameof(RingSegments));
        OnPropertyChanged(nameof(RingActiveCount));
        OnPropertyChanged(nameof(RingTotalCount));
        OnPropertyChanged(nameof(RingActivityPulseRatio));
        OnPropertyChanged(nameof(RingTotalBlocked));
        OnPropertyChanged(nameof(IsAgentGuardOn));
        OnPropertyChanged(nameof(IsAgentGuardAudit));
        OnPropertyChanged(nameof(AgentToggleText));
        OnPropertyChanged(nameof(AgentPrimaryMetric));
        OnPropertyChanged(nameof(IsThreatGuardBlock));
        OnPropertyChanged(nameof(ThreatToggleText));
        OnPropertyChanged(nameof(ThreatPrimaryMetric));
        OnPropertyChanged(nameof(IsNeuralShieldOn));
        OnPropertyChanged(nameof(NeuralToggleText));
        OnPropertyChanged(nameof(NeuralPrimaryMetric));
        OnPropertyChanged(nameof(FirewallToggleText));
        OnPropertyChanged(nameof(FirewallPrimaryMetric));
        OnPropertyChanged(nameof(PrivacyToggleText));
        OnPropertyChanged(nameof(PrivacyPrimaryMetric));
        OnPropertyChanged(nameof(PrivacyAiTelemetryNote));
        OnPropertyChanged(nameof(IsDeviceShieldOn));
        OnPropertyChanged(nameof(DeviceToggleText));
        OnPropertyChanged(nameof(DevicePrimaryMetric));
        OnPropertyChanged(nameof(HasNoPendingDecisions));
        OnPropertyChanged(nameof(IsHeroToneSuccess));
        OnPropertyChanged(nameof(IsHeroToneWarning));
        OnPropertyChanged(nameof(IsHeroToneCritical));
        OnPropertyChanged(nameof(IsPendingSectionAllClear));
        OnPropertyChanged(nameof(IsPendingSectionWarning));
        OnPropertyChanged(nameof(PendingEmptyHeadlineText));
        OnPropertyChanged(nameof(PendingEmptyDetailText));
    }
}
