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
    private static readonly TimeSpan ConfirmationWindow = TimeSpan.FromSeconds(8);
    private string? _pendingConfirmDeleteId;
    private DateTimeOffset _pendingConfirmDeleteUntilUtc = DateTimeOffset.MinValue;
    private string? _pendingConfirmQuarantinePath;
    private DateTimeOffset _pendingConfirmQuarantineUntilUtc = DateTimeOffset.MinValue;

    public string? PendingConfirmDeleteId =>
        DateTimeOffset.UtcNow <= _pendingConfirmDeleteUntilUtc ? _pendingConfirmDeleteId : null;

    public bool HasPendingDeleteConfirmation => !string.IsNullOrWhiteSpace(PendingConfirmDeleteId);

    public string? PendingConfirmQuarantinePath =>
        DateTimeOffset.UtcNow <= _pendingConfirmQuarantineUntilUtc ? _pendingConfirmQuarantinePath : null;

    public bool IsSelectedHitQuarantineArmed =>
        SelectedHit is not null &&
        !string.IsNullOrWhiteSpace(SelectedHit.FilePath) &&
        string.Equals(PendingConfirmQuarantinePath, SelectedHit.FilePath, StringComparison.OrdinalIgnoreCase);

    public string SelectedHitQuarantineButtonText =>
        IsSelectedHitQuarantineArmed ? "Confirm Quarantine" : "Quarantine";

    [RelayCommand]
    private void CancelPendingQuarantineConfirmations()
    {
        ClearPendingDeleteConfirmation();
        ClearPendingQuarantineConfirmation();
    }

    private void ClearPendingDeleteConfirmation()
    {
        _pendingConfirmDeleteId = null;
        _pendingConfirmDeleteUntilUtc = DateTimeOffset.MinValue;
        OnPropertyChanged(nameof(PendingConfirmDeleteId));
        OnPropertyChanged(nameof(HasPendingDeleteConfirmation));
    }

    private void ClearPendingQuarantineConfirmation()
    {
        _pendingConfirmQuarantinePath = null;
        _pendingConfirmQuarantineUntilUtc = DateTimeOffset.MinValue;
        OnPropertyChanged(nameof(PendingConfirmQuarantinePath));
        OnPropertyChanged(nameof(IsSelectedHitQuarantineArmed));
        OnPropertyChanged(nameof(SelectedHitQuarantineButtonText));
    }

    [RelayCommand]
    private void QuarantineFileFromInput()
    {
        var path = (QuarantinePathInput ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (!string.Equals(_pendingConfirmQuarantinePath, path, StringComparison.OrdinalIgnoreCase) ||
            now > _pendingConfirmQuarantineUntilUtc)
        {
            _pendingConfirmQuarantinePath = path;
            _pendingConfirmQuarantineUntilUtc = now.Add(ConfirmationWindow);
            HasQuarantineStatus = true;
            QuarantineStatusText = $"Click Quarantine File again within 8s to isolate '{Path.GetFileName(path)}' into Safe Quarantine.";
            OnPropertyChanged(nameof(PendingConfirmQuarantinePath));
            OnPropertyChanged(nameof(IsSelectedHitQuarantineArmed));
            OnPropertyChanged(nameof(SelectedHitQuarantineButtonText));
            return;
        }

        ClearPendingQuarantineConfirmation();
        var res = _quarantineStore.QuarantineFile(path, "Manual quarantine from ThreatShield Dashboard");
        HasQuarantineStatus = true;
        QuarantineStatusText = res.Message;
        if (res.Success)
        {
            QuarantinePathInput = string.Empty;
        }
    }

    [RelayCommand]
    private void QuarantineHit(ThreatShieldHitRecord? hit)
    {
        if (hit is null || string.IsNullOrWhiteSpace(hit.FilePath))
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (!string.Equals(_pendingConfirmQuarantinePath, hit.FilePath, StringComparison.OrdinalIgnoreCase) ||
            now > _pendingConfirmQuarantineUntilUtc)
        {
            _pendingConfirmQuarantinePath = hit.FilePath;
            _pendingConfirmQuarantineUntilUtc = now.Add(ConfirmationWindow);
            var prompt = $"Click Confirm Quarantine again within 8s to isolate '{Path.GetFileName(hit.FilePath)}' into Safe Quarantine.";
            HasQuarantineStatus = true;
            QuarantineStatusText = prompt;
            CopyStatusText = prompt;
            HasCopyStatus = true;
            OnPropertyChanged(nameof(PendingConfirmQuarantinePath));
            OnPropertyChanged(nameof(IsSelectedHitQuarantineArmed));
            OnPropertyChanged(nameof(SelectedHitQuarantineButtonText));
            return;
        }

        ClearPendingQuarantineConfirmation();
        var res = _quarantineStore.QuarantineFile(hit.FilePath, $"Quarantined from {hit.Category} hit ({hit.Indicator})");
        HasQuarantineStatus = true;
        QuarantineStatusText = res.Message;
        CopyStatusText = res.Message;
        HasCopyStatus = true;
    }

    [RelayCommand]
    private void RestoreQuarantined(QuarantinedFileEntry? entry)
    {
        if (entry is null)
        {
            return;
        }

        if (string.Equals(_pendingConfirmDeleteId, entry.Id, StringComparison.Ordinal))
        {
            ClearPendingDeleteConfirmation();
        }

        var res = _quarantineStore.RestoreFile(entry.Id);
        HasQuarantineStatus = true;
        QuarantineStatusText = res.Message;
    }

    [RelayCommand]
    private void DeleteQuarantined(QuarantinedFileEntry? entry)
    {
        if (entry is null)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        if (!string.Equals(_pendingConfirmDeleteId, entry.Id, StringComparison.Ordinal) ||
            now > _pendingConfirmDeleteUntilUtc)
        {
            _pendingConfirmDeleteId = entry.Id;
            _pendingConfirmDeleteUntilUtc = now.Add(ConfirmationWindow);
            HasQuarantineStatus = true;
            QuarantineStatusText = $"Click Delete again within 8s to permanently delete '{entry.FileName}' (cannot be undone).";
            OnPropertyChanged(nameof(PendingConfirmDeleteId));
            OnPropertyChanged(nameof(HasPendingDeleteConfirmation));
            return;
        }

        ClearPendingDeleteConfirmation();
        var res = _quarantineStore.DeletePermanently(entry.Id);
        HasQuarantineStatus = true;
        QuarantineStatusText = res.Message;
    }

    private void OnQuarantineStoreUpdated(object? sender, EventArgs e)
    {
        if (Dispatcher.UIThread.CheckAccess())
        {
            RefreshQuarantineList();
        }
        else
        {
            Dispatcher.UIThread.Post(RefreshQuarantineList);
        }
    }

    [RelayCommand]
    private void RevokeAllowedHash(AllowedHashEntry? entry)
    {
        if (entry is null) return;
        if (_quarantineStore.RevokeAllowedHash(entry.Sha256))
        {
            HasQuarantineStatus = true;
            QuarantineStatusText = $"Revoked local trust for '{entry.FileName}' ({entry.ShortSha256}).";
        }
    }

    private void RefreshQuarantineList()
    {
        QuarantinedItems.Clear();
        foreach (var item in _quarantineStore.GetEntries())
        {
            QuarantinedItems.Add(item);
        }

        AllowedHashes.Clear();
        foreach (var allowed in _quarantineStore.GetAllowedHashes())
        {
            AllowedHashes.Add(allowed);
        }

        OnPropertyChanged(nameof(HasQuarantinedItems));
        OnPropertyChanged(nameof(HasNoQuarantinedItems));
        OnPropertyChanged(nameof(HasAllowedHashes));
    }

    private void OnRansomwareAlert(RansomwareAlert alert)
    {
        if (_disposed || alert is null)
        {
            return;
        }

        if (_auditStore.IsTrusted(alert.Indicator))
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(alert.FilePath) && File.Exists(alert.FilePath))
        {
            try
            {
                using var stream = new FileStream(alert.FilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var sha = Convert.ToHexStringLower(SHA256.HashData(stream));
                if (_quarantineStore.IsAllowedHash(sha))
                {
                    return;
                }
            }
            catch
            {
                // Continue containment check if file cannot be hashed.
            }
        }

        // In Block mode, attempt real active containment via Win32 Restart Manager (terminate
        // offending non-system encryptor process tree + quarantine dropped ransom notes), while
        // always reporting truthful BLOCKED vs DETECTED status.
        var containment = RansomwareContainment.TryContain(alert, IsBlockMode, _quarantineStore);
        var action = containment.Action;
        var detail = alert.Detail + containment.DetailSuffix;
        _auditStore.RecordHit(
            alert.Indicator,
            "security:ransomware",
            action,
            alert.Reason,
            detail,
            alert.FilePath);

        if (containment.FileQuarantined)
        {
            Dispatcher.UIThread.Post(RefreshQuarantineList);
        }

        var ransomIndicator = alert.Indicator;
        var toastTitle = containment.ProcessTerminated
            ? "Ransomware process terminated"
            : containment.FileQuarantined
                ? "Ransomware note quarantined"
                : "Ransomware activity detected";
        var toastBody = containment.ProcessTerminated
            ? $"{alert.Reason} — terminated {string.Join(", ", containment.TerminatedProcesses)}. Click to inspect in Guard."
            : $"{alert.Reason} — click to inspect and isolate immediately in Guard.";
        LockTierAlertService.Show(
            toastTitle,
            toastBody,
            onOpen: () => SelectLatestMatchingHit(ransomIndicator),
            page: typeof(ThreatShieldPageViewModel),
            critical: true);

        // Share only generic ransomware family/extension signature (never local filenames or paths).
        if (alert.Indicator.StartsWith("ioc:ransomware:", StringComparison.OrdinalIgnoreCase))
        {
            _ = PushLocalFlagAsync(new LocalHeuristicMatch(alert.Indicator, "security:ransomware", alert.Reason, 0.92));
        }
    }
}
