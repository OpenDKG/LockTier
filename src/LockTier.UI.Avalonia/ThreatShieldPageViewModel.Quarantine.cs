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
    [RelayCommand]
    private void QuarantineFileFromInput()
    {
        var res = _quarantineStore.QuarantineFile(QuarantinePathInput, "Manual quarantine from ThreatShield Dashboard");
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

        var res = _quarantineStore.QuarantineFile(hit.FilePath, $"Quarantined from {hit.Category} hit ({hit.Indicator})");
        HasQuarantineStatus = true;
        QuarantineStatusText = res.Message;
    }

    [RelayCommand]
    private void RestoreQuarantined(QuarantinedFileEntry? entry)
    {
        if (entry is null)
        {
            return;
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
