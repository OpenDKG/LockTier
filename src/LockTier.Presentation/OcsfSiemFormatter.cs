// SPDX-License-Identifier: GPL-3.0-or-later
#pragma warning disable CA1707 // OCSF version enum members mirror the specification's V1_1 / V1_8 / V1_9 labels.
using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace LockTier.Presentation;

/// <summary>
/// OCSF schema versions supported by <see cref="OcsfSiemFormatter"/>.
/// <see cref="V1_1"/> is the backward-compatible default for <c>siemFormat == "ocsf"</c>.
/// </summary>
public enum OcsfSchemaVersion
{
    V1_1 = 0,
    V1_8 = 1,
    V1_9 = 2,
}

/// <summary>
/// Secret-free OCSF Detection Finding (<c>class_uid 2004</c>) serializer for enterprise SIEM
/// ingestion (Splunk, Microsoft Sentinel, Elastic, IBM QRadar). Supports OCSF v1.1.0
/// (backward-compatible default), v1.8.0, and v1.9.0-dev. Mirrors <see cref="CefSiemFormatter"/>:
/// strips control/BiDi/zero-width/line-separator characters, redacts secrets, credentials and
/// user paths from ALL fields via <see cref="SensitiveTextRedactor"/>, and bounds every field.
/// </summary>
public static class OcsfSiemFormatter
{
    public const string VendorName = "OpenDKG";
    public const string ProductName = "LockTier";
    public const string ProductVersion = "1.4";

    public const string SchemaVersionV1_1 = "1.1.0";
    public const string SchemaVersionV1_8 = "1.8.0";
    public const string SchemaVersionV1_9 = "1.9.0-dev";

    public const int DetectionFindingClassUid = 2004;
    public const int FindingsCategoryUid = 2;
    public const int CreateActivityId = 1;
    public const long CreateDetectionFindingTypeUid = 200401;

    private const int MaxSignatureRunes = 128;
    private const int MaxTitleRunes = 256;
    private const int MaxActionRunes = 48;
    private const int MaxCategoryRunes = 96;
    private const int MaxAppNameRunes = 96;
    private const int MaxDetailRunes = 256;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = false,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static string ToVersionString(this OcsfSchemaVersion version) => version switch
    {
        OcsfSchemaVersion.V1_8 => SchemaVersionV1_8,
        OcsfSchemaVersion.V1_9 => SchemaVersionV1_9,
        _ => SchemaVersionV1_1,
    };

    public static string GetVersionString(OcsfSchemaVersion version) => version.ToVersionString();

    /// <summary>
    /// Maps a persisted or UI <c>siemFormat</c> token to an <see cref="OcsfSchemaVersion"/>.
    /// Unknown/legacy OCSF tokens default to <see cref="OcsfSchemaVersion.V1_1"/>.
    /// </summary>
    public static OcsfSchemaVersion ResolveSchemaVersion(string? siemFormat) =>
        siemFormat?.Trim().ToLowerInvariant() switch
        {
            "ocsf-1.8" => OcsfSchemaVersion.V1_8,
            "ocsf-1.9" => OcsfSchemaVersion.V1_9,
            _ => OcsfSchemaVersion.V1_1,
        };

    public static string FormatDetection(
        string? signatureId,
        string? name,
        int severity,
        string? action,
        string? category = null,
        string? appName = null,
        string? detail = null,
        DateTimeOffset? timestampUtc = null,
        OcsfSchemaVersion schemaVersion = OcsfSchemaVersion.V1_1,
        string? modelVersion = null)
    {
        var timestamp = timestampUtc ?? DateTimeOffset.UtcNow;
        var sev = MapSeverity(severity);
        var normalizedAction = string.IsNullOrWhiteSpace(action) ? "observed" : action.Trim().ToLowerInvariant();
        var act = PrepareField(normalizedAction, "observed", MaxActionRunes);
        var actionInfo = MapAction(act);

        var sig = PrepareField(signatureId, "LT-EVENT", MaxSignatureRunes);
        var title = PrepareField(name, "LockTier Detection", MaxTitleRunes);
        var categorySafe = PrepareField(category, string.Empty, MaxCategoryRunes);
        var typeList = new List<string>(1);
        if (!string.IsNullOrWhiteSpace(categorySafe))
        {
            typeList.Add(categorySafe);
        }
        else
        {
            typeList.Add("security_detection");
        }

        var app = PrepareField(appName, "unknown", MaxAppNameRunes);
        var message = PrepareField(detail, title, MaxDetailRunes);
        var version = schemaVersion.ToVersionString();

        var product = new Dictionary<string, object?>(3)
        {
            ["vendor_name"] = VendorName,
            ["name"] = ProductName,
            ["version"] = ProductVersion,
        };

        var metadata = new Dictionary<string, object?>(2)
        {
            ["version"] = version,
            ["product"] = product,
        };

        var findingInfo = new Dictionary<string, object?>(3)
        {
            ["uid"] = sig,
            ["title"] = title,
            ["types"] = typeList,
        };

        var actor = new Dictionary<string, object?>(1)
        {
            ["process"] = new Dictionary<string, object?>(1)
            {
                ["name"] = app,
            },
        };

        var detection = new Dictionary<string, object?>(18)
        {
            ["class_uid"] = DetectionFindingClassUid,
            ["class_name"] = "Detection Finding",
            ["category_uid"] = FindingsCategoryUid,
            ["category_name"] = "Findings",
            ["activity_id"] = CreateActivityId,
            ["activity_name"] = "Create",
            ["type_uid"] = CreateDetectionFindingTypeUid,
            ["type_name"] = "Detection Finding: Create",
            ["severity_id"] = sev.Id,
            ["severity"] = sev.Name,
            ["time"] = timestamp.ToUnixTimeMilliseconds(),
            ["time_dt"] = timestamp.UtcDateTime.ToString("O", CultureInfo.InvariantCulture),
            ["metadata"] = metadata,
            ["finding_info"] = findingInfo,
            ["actor"] = actor,
            ["action_id"] = actionInfo.Id,
            ["action"] = actionInfo.Name,
            ["message"] = message,
            ["is_alert"] = sev.Id >= 1,
            ["status_id"] = 1,
            ["status"] = "New",
        };

        return JsonSerializer.Serialize(detection, JsonOptions);
    }

    private static (int Id, string Name) MapSeverity(int severity)
    {
        var clamped = Math.Clamp(severity, 0, 10);
        return clamped switch
        {
            0 => (0, "Unknown"),
            <= 2 => (1, "Informational"),
            <= 4 => (2, "Low"),
            <= 6 => (3, "Medium"),
            <= 8 => (4, "High"),
            9 => (5, "Critical"),
            _ => (6, "Fatal"),
        };
    }

    private static (int Id, string Name) MapAction(string normalizedAction)
    {
        if (normalizedAction.StartsWith("block", StringComparison.Ordinal))
        {
            return (2, "Blocked");
        }

        if (normalizedAction.StartsWith("quarantin", StringComparison.Ordinal))
        {
            return (3, "Quarantined");
        }

        if (normalizedAction.StartsWith("isolat", StringComparison.Ordinal))
        {
            return (4, "Isolated");
        }

        if (normalizedAction.StartsWith("delet", StringComparison.Ordinal))
        {
            return (5, "Deleted");
        }

        if (normalizedAction.StartsWith("allow", StringComparison.Ordinal))
        {
            return (1, "Allowed");
        }

        return (0, "Unknown");
    }

    /// <summary>
    /// Strips OCSF-hostile control/format characters first, then redacts secrets/paths and bounds
    /// the result so control characters cannot split a secret token before redaction and
    /// reassemble it in plaintext afterward.
    /// </summary>
    private static string PrepareField(string? value, string fallback, int maxRunes)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        var clean = SanitizeOcsfText(value);
        if (clean.Length == 0)
        {
            return fallback;
        }

        var redacted = SensitiveTextRedactor.Redact(clean, maxRunes);
        var final = SanitizeOcsfText(redacted);
        return final.Length == 0 ? fallback : final;
    }

    private static string SanitizeOcsfText(string value)
    {
        // Rune-safe: unpaired surrogates are replaced with U+FFFD by EnumerateRunes.
        var sb = new StringBuilder(value.Length);
        foreach (var rune in value.EnumerateRunes())
        {
            if (rune.Value is '\r' or '\n' or '\t')
            {
                sb.Append(' ');
                continue;
            }

            var category = Rune.GetUnicodeCategory(rune);
            if (category is UnicodeCategory.Control
                or UnicodeCategory.Format
                or UnicodeCategory.LineSeparator
                or UnicodeCategory.ParagraphSeparator
                or UnicodeCategory.Surrogate)
            {
                continue;
            }

            sb.Append(rune.ToString());
        }

        return sb.ToString().Trim();
    }
}
