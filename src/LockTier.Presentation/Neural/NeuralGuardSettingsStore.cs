// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Neural;
using LockTier.Core;

namespace LockTier.Presentation;

/// <summary>
/// Atomic, symlink-safe, trim-safe persistence for opt-in LockTier Neural Guard settings
/// (<c>neural-guard-settings.json</c>). Uses explicit <see cref="JsonDocument"/> /
/// <see cref="Utf8JsonWriter"/> serialization so trimmed single-file setup and CLI builds
/// never lose record metadata. Defaults to OFF so zero background resources are used until
/// the user explicitly enables it or Enterprise MDM enforces <c>ForceNeuralGuardOn</c>.
/// </summary>
public sealed class NeuralGuardSettingsStore
{
    public const string EdgeJudgeMigrationMarkerFileName = "edge-judge-optin-migrated-v133.marker";

    private static readonly object FileIoGate = new();
    private readonly string _path;
    private readonly string _dataDir;

    public NeuralGuardSettingsStore(string? localAppData = null)
    {
        var baseDir = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        _dataDir = Path.Combine(baseDir, "LockTier");
        _path = Path.Combine(_dataDir, "neural-guard-settings.json");
    }

    public string SettingsPath => _path;

    public string EdgeJudgeMigrationMarkerPath => Path.Combine(_dataDir, EdgeJudgeMigrationMarkerFileName);

    public static string DefaultModelDirectory()
    {
        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        return Path.Combine(baseDir, "LockTier", "models", "neural-guard");
    }

    public static bool IsMdmForceOnActive()
    {
        var managed = StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
        return managed.IsEnforced && managed.ForceNeuralGuardOn;
    }

    /// <summary>
    /// Attempts to read and parse an existing <c>neural-guard-settings.json</c> file without
    /// falling back to defaults on I/O or JSON errors. Returns <c>false</c> if the file does
    /// not exist, is a reparse point, or cannot be parsed cleanly.
    /// </summary>
    public bool TryLoadRaw(out NeuralGuardSettings settings)
    {
        settings = new NeuralGuardSettings();
        try
        {
            lock (FileIoGate)
            {
                if (!File.Exists(_path) || StorageSafety.IsReparsePointInPath(_path))
                {
                    return false;
                }

                using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream, Encoding.UTF8);
                var raw = reader.ReadToEnd();
                if (!TryParseSettingsJson(raw, out var parsed))
                {
                    return false;
                }

                settings = parsed;
                return true;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    public NeuralGuardSettings Load()
    {
        var settings = TryLoadRaw(out var loaded) ? loaded : new NeuralGuardSettings();

        var managed = StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
        if (managed.IsEnforced && managed.ForceNeuralGuardOn)
        {
            settings = settings with
            {
                Enabled = true,
                StartWithWindows = true,
                Mode = NeuralGuardMode.HighConfidenceAlert,
                ModelDirectory = null,
                SidecarPath = null,
                PreExecutionAgentGuardEnabled = true,
                PreExecutionMode = "block",
                HybridClickFixEscalationEnabled = true,
                TextAgentEnabled = true,
                EndpointNetEnabled = true,
                AllowlistedAppFamilies = Array.Empty<string>(),
                AllowlistedMcpServers = Array.Empty<string>(),
                AllowlistedTools = Array.Empty<string>(),
            };
        }

        return settings;
    }

    /// <summary>
    /// One-time upgrade migration from releases where <c>edgeJudgeEnabled</c> defaulted to <c>true</c>.
    /// Preserves every other user setting (including <c>enabled</c>), verifies that <see cref="Save"/>
    /// actually succeeded before writing the migration marker, and never overwrites a user who later
    /// re-enables Edge Judge after migration.
    /// </summary>
    public bool TryMigrateEdgeJudgeToOptIn()
    {
        var markerPath = EdgeJudgeMigrationMarkerPath;
        if (File.Exists(markerPath) ||
            StorageSafety.IsReparsePointInPath(_dataDir) ||
            StorageSafety.IsReparsePointInPath(_path) ||
            StorageSafety.IsReparsePointInPath(markerPath))
        {
            return false;
        }

        if (!File.Exists(_path))
        {
            return false;
        }

        if (!TryLoadRaw(out var existing))
        {
            // Never write the marker when reading/parsing failed — retry next run.
            return false;
        }

        var changed = false;
        if (existing.EdgeJudgeEnabled)
        {
            if (!Save(existing with { EdgeJudgeEnabled = false }))
            {
                // Never write the marker when Save() failed — retry next run.
                return false;
            }

            changed = true;
        }

        TryWriteMarkerFile(markerPath);
        return changed;
    }

    public void MarkEdgeJudgeOptInMigrated()
    {
        TryWriteMarkerFile(EdgeJudgeMigrationMarkerPath);
    }

    public bool Save(NeuralGuardSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        string? tmp = null;
        try
        {
            lock (FileIoGate)
            {
                var dir = Path.GetDirectoryName(_path);
                if (!string.IsNullOrWhiteSpace(dir))
                {
                    if (StorageSafety.IsReparsePointInPath(dir))
                    {
                        return false;
                    }

                    Directory.CreateDirectory(dir);
                }

                if (StorageSafety.IsReparsePointInPath(_path))
                {
                    return false;
                }

                var tmpFile = $"{_path}.{Guid.NewGuid():N}.tmp";
                tmp = tmpFile;
                File.WriteAllText(tmpFile, SerializeSettingsJson(settings), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                for (var attempt = 0; attempt < 5; attempt++)
                {
                    try
                    {
                        File.Move(tmpFile, _path, overwrite: true);
                        tmp = null;
                        return true;
                    }
                    catch (Exception ex) when (attempt < 4 && (ex is IOException or UnauthorizedAccessException))
                    {
                        Thread.Sleep(20 * (attempt + 1));
                    }
                }

                return false;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
        finally
        {
            if (tmp is not null)
            {
                try
                {
                    if (File.Exists(tmp))
                    {
                        File.Delete(tmp);
                    }
                }
                catch
                {
                }
            }
        }
    }

    private static void TryWriteMarkerFile(string markerPath)
    {
        try
        {
            if (StorageSafety.IsReparsePointInPath(markerPath))
            {
                return;
            }

            var dir = Path.GetDirectoryName(markerPath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return;
                }

                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(markerPath, DateTimeOffset.UtcNow.ToString("O"), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch
        {
        }
    }

    private static bool TryParseSettingsJson(string raw, out NeuralGuardSettings settings)
    {
        settings = new NeuralGuardSettings();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        using var doc = JsonDocument.Parse(raw);
        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        var enabled = false;
        var startWithWindows = false;
        var mode = NeuralGuardMode.ShadowAdvisory;
        string? modelDirectory = null;
        string? sidecarPath = null;
        IReadOnlyList<string>? allowlisted = null;
        IReadOnlyList<string>? allowlistedMcpServers = null;
        IReadOnlyList<string>? allowlistedTools = null;
        var communitySharing = false;
        var autoSyncModel = true;
        var edgeJudgeEnabled = false;
        var preExecEnabled = true;
        var preExecMode = "block";
        var hybridClickFix = true;
        var textAgentEnabled = true;
        var endpointNetEnabled = true;
        var autoBlockUntrustedHighConf = false;
        var siemFormat = "ocsf";

        foreach (var prop in doc.RootElement.EnumerateObject())
        {
            var name = prop.Name;
            var val = prop.Value;
            if (name.Equals("enabled", StringComparison.OrdinalIgnoreCase) && (val.ValueKind is JsonValueKind.True or JsonValueKind.False))
            {
                enabled = val.GetBoolean();
            }
            else if (name.Equals("startWithWindows", StringComparison.OrdinalIgnoreCase) && (val.ValueKind is JsonValueKind.True or JsonValueKind.False))
            {
                startWithWindows = val.GetBoolean();
            }
            else if (name.Equals("mode", StringComparison.OrdinalIgnoreCase))
            {
                if (val.ValueKind == JsonValueKind.Number && val.TryGetInt32(out var modeInt) && Enum.IsDefined(typeof(NeuralGuardMode), modeInt))
                {
                    mode = (NeuralGuardMode)modeInt;
                }
                else if (val.ValueKind == JsonValueKind.String && Enum.TryParse<NeuralGuardMode>(val.GetString(), ignoreCase: true, out var modeEnum))
                {
                    mode = modeEnum;
                }
            }
            else if (name.Equals("modelDirectory", StringComparison.OrdinalIgnoreCase))
            {
                modelDirectory = val.ValueKind == JsonValueKind.String ? val.GetString() : null;
            }
            else if (name.Equals("sidecarPath", StringComparison.OrdinalIgnoreCase))
            {
                sidecarPath = val.ValueKind == JsonValueKind.String ? val.GetString() : null;
            }
            else if (name.Equals("allowlistedAppFamilies", StringComparison.OrdinalIgnoreCase) && val.ValueKind == JsonValueKind.Array)
            {
                var list = new List<string>();
                foreach (var item in val.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                    {
                        list.Add(s);
                    }
                }

                allowlisted = list;
            }
            else if (name.Equals("allowlistedMcpServers", StringComparison.OrdinalIgnoreCase) && val.ValueKind == JsonValueKind.Array)
            {
                var list = new List<string>();
                foreach (var item in val.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                    {
                        list.Add(s);
                    }
                }

                allowlistedMcpServers = list;
            }
            else if (name.Equals("allowlistedTools", StringComparison.OrdinalIgnoreCase) && val.ValueKind == JsonValueKind.Array)
            {
                var list = new List<string>();
                foreach (var item in val.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                    {
                        list.Add(s);
                    }
                }

                allowlistedTools = list;
            }
            else if (name.Equals("communitySharingEnabled", StringComparison.OrdinalIgnoreCase) && (val.ValueKind is JsonValueKind.True or JsonValueKind.False))
            {
                communitySharing = val.GetBoolean();
            }
            else if (name.Equals("autoSyncModel", StringComparison.OrdinalIgnoreCase) && (val.ValueKind is JsonValueKind.True or JsonValueKind.False))
            {
                autoSyncModel = val.GetBoolean();
            }
            else if (name.Equals("edgeJudgeEnabled", StringComparison.OrdinalIgnoreCase) && (val.ValueKind is JsonValueKind.True or JsonValueKind.False))
            {
                edgeJudgeEnabled = val.GetBoolean();
            }
            else if (name.Equals("preExecutionAgentGuardEnabled", StringComparison.OrdinalIgnoreCase) && (val.ValueKind is JsonValueKind.True or JsonValueKind.False))
            {
                preExecEnabled = val.GetBoolean();
            }
            else if (name.Equals("preExecutionMode", StringComparison.OrdinalIgnoreCase) && val.ValueKind == JsonValueKind.String && val.GetString() is { Length: > 0 } m)
            {
                preExecMode = m;
            }
            else if (name.Equals("hybridClickFixEscalationEnabled", StringComparison.OrdinalIgnoreCase) && (val.ValueKind is JsonValueKind.True or JsonValueKind.False))
            {
                hybridClickFix = val.GetBoolean();
            }
            else if (name.Equals("textAgentEnabled", StringComparison.OrdinalIgnoreCase) && (val.ValueKind is JsonValueKind.True or JsonValueKind.False))
            {
                textAgentEnabled = val.GetBoolean();
            }
            else if (name.Equals("endpointNetEnabled", StringComparison.OrdinalIgnoreCase) && (val.ValueKind is JsonValueKind.True or JsonValueKind.False))
            {
                endpointNetEnabled = val.GetBoolean();
            }
            else if (name.Equals("autoBlockUntrustedHighConf", StringComparison.OrdinalIgnoreCase) && (val.ValueKind is JsonValueKind.True or JsonValueKind.False))
            {
                autoBlockUntrustedHighConf = val.GetBoolean();
            }
            else if (name.Equals("siemFormat", StringComparison.OrdinalIgnoreCase) && val.ValueKind == JsonValueKind.String && val.GetString() is { Length: > 0 } sf)
            {
                siemFormat = sf.Equals("cef", StringComparison.OrdinalIgnoreCase) ? "cef" : "ocsf";
            }
        }

        settings = new NeuralGuardSettings(
            Enabled: enabled,
            StartWithWindows: startWithWindows,
            Mode: mode,
            ModelDirectory: modelDirectory,
            SidecarPath: sidecarPath,
            AllowlistedAppFamilies: allowlisted,
            CommunitySharingEnabled: communitySharing,
            AutoSyncModel: autoSyncModel,
            EdgeJudgeEnabled: edgeJudgeEnabled,
            PreExecutionAgentGuardEnabled: preExecEnabled,
            PreExecutionMode: preExecMode,
            HybridClickFixEscalationEnabled: hybridClickFix,
            AllowlistedMcpServers: allowlistedMcpServers,
            AllowlistedTools: allowlistedTools,
            TextAgentEnabled: textAgentEnabled,
            EndpointNetEnabled: endpointNetEnabled,
            AutoBlockUntrustedHighConf: autoBlockUntrustedHighConf,
            SiemFormat: siemFormat);
        return true;
    }

    private static string SerializeSettingsJson(NeuralGuardSettings settings)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartObject();
            writer.WriteBoolean("enabled", settings.Enabled);
            writer.WriteBoolean("startWithWindows", settings.StartWithWindows);
            writer.WriteNumber("mode", (int)settings.Mode);
            if (settings.ModelDirectory is null) writer.WriteNull("modelDirectory");
            else writer.WriteString("modelDirectory", settings.ModelDirectory);
            if (settings.SidecarPath is null) writer.WriteNull("sidecarPath");
            else writer.WriteString("sidecarPath", settings.SidecarPath);
            if (settings.AllowlistedAppFamilies is null)
            {
                writer.WriteNull("allowlistedAppFamilies");
            }
            else
            {
                writer.WriteStartArray("allowlistedAppFamilies");
                foreach (var app in settings.AllowlistedAppFamilies)
                {
                    writer.WriteStringValue(app);
                }

                writer.WriteEndArray();
            }

            writer.WriteBoolean("communitySharingEnabled", settings.CommunitySharingEnabled);
            writer.WriteBoolean("autoSyncModel", settings.AutoSyncModel);
            writer.WriteBoolean("edgeJudgeEnabled", settings.EdgeJudgeEnabled);
            writer.WriteBoolean("preExecutionAgentGuardEnabled", settings.PreExecutionAgentGuardEnabled);
            writer.WriteString("preExecutionMode", string.IsNullOrWhiteSpace(settings.PreExecutionMode) ? "block" : settings.PreExecutionMode);
            writer.WriteBoolean("hybridClickFixEscalationEnabled", settings.HybridClickFixEscalationEnabled);
            writer.WriteBoolean("textAgentEnabled", settings.TextAgentEnabled);
            writer.WriteBoolean("endpointNetEnabled", settings.EndpointNetEnabled);
            writer.WriteBoolean("autoBlockUntrustedHighConf", settings.AutoBlockUntrustedHighConf);
            writer.WriteString("siemFormat", string.Equals(settings.SiemFormat, "cef", StringComparison.OrdinalIgnoreCase) ? "cef" : "ocsf");
            if (settings.AllowlistedMcpServers is not null)
            {
                writer.WriteStartArray("allowlistedMcpServers");
                foreach (var srv in settings.AllowlistedMcpServers)
                {
                    writer.WriteStringValue(srv);
                }

                writer.WriteEndArray();
            }

            if (settings.AllowlistedTools is not null)
            {
                writer.WriteStartArray("allowlistedTools");
                foreach (var tool in settings.AllowlistedTools)
                {
                    writer.WriteStringValue(tool);
                }

                writer.WriteEndArray();
            }

            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.ToArray());
    }
}
