// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Community;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Privacy;

namespace LockTier.Presentation;

/// <summary>
/// Applies the maximum-protection privacy preset for a complete install: Strict profile, every
/// category, every pinned public blocklist source, and the recommended community feed bundle. The
/// settings are written per user and pushed to the running service; community sharing stays off.
/// </summary>
public static class PrivacyShieldProvisioner
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };

    /// <summary>
    /// Default source IDs for fresh installs under the Balanced profile. <c>hagezi-native-winoffice</c>
    /// remains opt-in so enterprise/consumer Windows services (Store, Xbox, Office telemetry) are
    /// not disrupted out of the box.
    /// </summary>
    public static IReadOnlyList<string> DefaultBalancedSourceIds { get; } =
        PrivacyShieldSourceCatalog.All
            .Where(source => !string.Equals(source.Id, "hagezi-native-winoffice", StringComparison.OrdinalIgnoreCase))
            .Select(source => source.Id)
            .ToArray();

    /// <summary>The settings a complete install uses (Balanced profile; hagezi-native-winoffice opt-in).</summary>
    public static PrivacyShieldSettings CompleteProfileSettings() => new()
    {
        Enabled = true,
        Profile = PrivacyShieldProfile.Balanced,
        Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Balanced)
                     | PrivacyCategory.Malware
                     | PrivacyCategory.Phishing
                     | PrivacyCategory.Custom,
        Port = 53,
        UpstreamDns = PrivacyShieldPolicy.DefaultDohUpstream,
        EncryptDnsViaDoh = true,
        EnabledSourceIds = DefaultBalancedSourceIds,
        LogQueries = false,
        AutoPointAdapterDns = true,
        AutoUpdateSources = true,
        AutoUpdateIntervalHours = 24,
    };

    /// <summary>Writes <c>privacy-shield.json</c> and <c>community-feed.json</c> atomically.</summary>
    public static void WriteSettings(string localAppData)
    {
        var root = Path.Combine(localAppData, "LockTier");
        if (StorageSafety.IsReparsePointInPath(root))
        {
            return;
        }

        Directory.CreateDirectory(root);

        var privacyPath = Path.Combine(root, "privacy-shield.json");
        PreserveIfCorruptJson(privacyPath);
        WriteTextAtomically(
            privacyPath,
            JsonSerializer.Serialize(CompleteProfileSettings(), JsonOptions));

        var communityPath = Path.Combine(root, "community-feed.json");
        PreserveIfCorruptJson(communityPath);
        WriteTextAtomically(
            communityPath,
            JsonSerializer.Serialize(
                new
                {
                    enabled = true,
                    url = CommunityFeedCatalog.RecommendedBundleUrl,
                    autoSync = true,
                    tokenProtected = string.Empty,
                },
                JsonOptions));
    }

    private static void PreserveIfCorruptJson(string path)
    {
        try
        {
            if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
            {
                return;
            }

            var raw = File.ReadAllText(path, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(raw))
            {
                return;
            }

            using var _ = JsonDocument.Parse(raw);
        }
        catch (JsonException ex)
        {
            try
            {
                var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddTHHmmssZ", CultureInfo.InvariantCulture);
                var backupPath = $"{path}.corrupt-{stamp}";
                if (!StorageSafety.IsReparsePointInPath(backupPath))
                {
                    File.Move(path, backupPath, overwrite: true);
                    Trace.TraceWarning(
                        $"[LockTier] Preserved corrupt '{Path.GetFileName(path)}' as '{Path.GetFileName(backupPath)}' ({ex.Message}).");
                }
            }
            catch (Exception moveEx) when (moveEx is IOException or UnauthorizedAccessException)
            {
                Trace.TraceWarning($"[LockTier] Could not preserve corrupt '{Path.GetFileName(path)}': {moveEx.Message}");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static void WriteTextAtomically(string targetPath, string content)
    {
        if (StorageSafety.IsReparsePointInPath(targetPath))
        {
            return;
        }

        string? tmpPath = $"{targetPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            var bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(content);
            using (var stream = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(flushToDisk: true);
            }

            if (StorageSafety.IsReparsePointInPath(targetPath))
            {
                return;
            }

            File.Move(tmpPath, targetPath, overwrite: true);
            tmpPath = null;
        }
        finally
        {
            if (tmpPath is not null)
            {
                try
                {
                    if (File.Exists(tmpPath))
                    {
                        File.Delete(tmpPath);
                    }
                }
                catch
                {
                }
            }
        }
    }

    /// <summary>
    /// Upgrades an unconfigured enabled request (zero blocklist sources selected) to the seamless
    /// full-protection preset (Strict, all pinned sources, encrypted DoH, and automatic adapter DNS)
    /// while preserving explicit user selections once configured.
    /// </summary>
    public static PrivacyShieldSettings ApplySeamlessDefaultsIfUnconfigured(PrivacyShieldSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (!settings.Enabled || settings.EnabledSourceIds.Count > 0)
        {
            return settings;
        }

        return settings with
        {
            Profile = PrivacyShieldProfile.Balanced,
            Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Balanced)
                         | PrivacyCategory.Malware
                         | PrivacyCategory.Phishing
                         | PrivacyCategory.Custom,
            Port = settings.Port <= 0 ? 53 : settings.Port,
            UpstreamDns = string.IsNullOrWhiteSpace(settings.UpstreamDns)
                ? PrivacyShieldPolicy.DefaultDohUpstream
                : settings.UpstreamDns,
            EncryptDnsViaDoh = true,
            EnabledSourceIds = DefaultBalancedSourceIds,
            AutoPointAdapterDns = true,
            AutoUpdateSources = true,
            AutoUpdateIntervalHours = settings.AutoUpdateIntervalHours > 0 ? settings.AutoUpdateIntervalHours : 24,
        };
    }

    /// <summary>
    /// Pushes the preset to the service and asks it to download the blocklists. Best effort: a
    /// stopped service must not fail provisioning, the files remain for the next start.
    /// </summary>
    public static async Task<bool> ApplyAsync(CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                var client = new IpcPipeClient(requestTimeout: TimeSpan.FromSeconds(60));
                var status = await client.SendAsync<PrivacyShieldStatus>(
                    IpcCommandTypes.PrivacyConfigure,
                    CompleteProfileSettings(),
                    cancellationToken).ConfigureAwait(false);
                if (!status.Enabled || !status.Running)
                {
                    if (attempt < 4)
                    {
                        await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
                        continue;
                    }

                    return false;
                }

                // PrivacyConfigure already signals PrivacyShieldWorker to download missing/stale
                // blocklist sources in the background without blocking setup or desktop startup.
                return true;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return false;
            }
            catch (Exception exception) when (exception is IpcClientException or IOException or TimeoutException)
            {
                if (attempt < 4)
                {
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return false;
                    }
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Ensures a freshly installed or previously unconfigured service/daemon receives the complete
    /// Privacy Shield preset on startup across Windows, Linux, and macOS.
    /// </summary>
    public static Task<bool> EnsureAppliedIfPendingAsync(CancellationToken cancellationToken) =>
        EnsureAppliedIfPendingInDirectoryAsync(LockTier.Contracts.LockTierPaths.UserDataDirectory, cancellationToken);

    /// <summary>
    /// Ensures a freshly installed or previously unconfigured service receives the complete
    /// Privacy Shield preset on startup, even when Setup wrote the user file before the service
    /// pipe was reachable. Respects an explicit user disable or custom configuration on the service.
    /// </summary>
    public static Task<bool> EnsureAppliedIfPendingAsync(
        string localAppData,
        CancellationToken cancellationToken) =>
        EnsureAppliedIfPendingInDirectoryAsync(Path.Combine(localAppData, "LockTier"), cancellationToken);

    private static async Task<bool> EnsureAppliedIfPendingInDirectoryAsync(
        string locktierDataDirectory,
        CancellationToken cancellationToken)
    {
        var profileSnapshot = InstallProfileStore.Load(Path.Combine(locktierDataDirectory, InstallProfileStore.FileName));
        if (profileSnapshot.IsOsFirewallAndDnsDisabled)
        {
            return false;
        }

        var managedPolicy = LockTier.Core.EnterpriseManagedPolicy.Load(
            LockTier.Core.LockTierLicenseVerifier.LoadFromMachineOrEnvironment());
        if (managedPolicy.IsEnforced && managedPolicy.IsAiOnlyDeployment)
        {
            return false;
        }

        var privacyConfigPath = Path.Combine(locktierDataDirectory, "privacy-shield.json");
        if (StorageSafety.IsReparsePointInPath(locktierDataDirectory) ||
            StorageSafety.IsReparsePointInPath(privacyConfigPath))
        {
            return false;
        }

        if (!File.Exists(privacyConfigPath))
        {
            var parent = Path.GetDirectoryName(locktierDataDirectory);
            if (!string.IsNullOrWhiteSpace(parent))
            {
                WriteSettings(parent);
            }
            return await ApplyAsync(cancellationToken).ConfigureAwait(false);
        }

        string? json = null;
        try
        {
            if (StorageSafety.IsReparsePointInPath(privacyConfigPath))
            {
                return false;
            }

            json = File.ReadAllText(privacyConfigPath);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }

        if (!IsCompleteProfile(json))
        {
            PreserveIfCorruptJson(privacyConfigPath);
            return false;
        }

        try
        {
            var client = new IpcPipeClient(connectTimeout: TimeSpan.FromSeconds(2), requestTimeout: TimeSpan.FromSeconds(15));
            var status = await client.SendAsync<PrivacyShieldStatus>(
                IpcCommandTypes.PrivacyStatus,
                null,
                cancellationToken).ConfigureAwait(false);
            var serviceUnconfigured = !status.Enabled &&
                                      status.Settings.EnabledSourceIds.Count == 0 &&
                                      !status.Settings.AutoPointAdapterDns;
            if (!serviceUnconfigured)
            {
                return status.Enabled;
            }
        }
        catch (Exception exception) when (exception is IpcClientException or IOException or TimeoutException or OperationCanceledException)
        {
            return false;
        }

        return await ApplyAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>True when the settings file asks for an enabled Balanced or Strict profile with sources enabled.</summary>
    public static bool IsCompleteProfile(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            var enabled = root.TryGetProperty("enabled", out var enabledElement) &&
                          enabledElement.ValueKind == JsonValueKind.True;
            var profile = root.TryGetProperty("profile", out var profileElement) &&
                          profileElement.ValueKind == JsonValueKind.Number &&
                          profileElement.TryGetInt32(out var parsedProfile)
                ? parsedProfile
                : -1;
            var sources = root.TryGetProperty("enabledSourceIds", out var sourcesElement) &&
                          sourcesElement.ValueKind == JsonValueKind.Array &&
                          sourcesElement.GetArrayLength() > 0;
            return enabled
                && (profile == (int)PrivacyShieldProfile.Balanced || profile == (int)PrivacyShieldProfile.Strict)
                && sources;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return false;
        }
    }
}
