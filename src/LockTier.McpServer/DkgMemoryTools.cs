// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using LockTier.Contracts;
using LockTier.Contracts.Dkg;
using ModelContextProtocol.Server;

namespace LockTier.McpServer;

/// <summary>
/// Read-and-memory MCP tools bridging LockTier's cross-platform agent security findings with a local
/// OriginTrail DKG v10 Edge Node over loopback HTTP (Working Memory and Shared Working Memory only).
/// Never writes on-chain Verifiable Memory and never mutates firewall rules.
/// Mutating Working Memory / Shared Working Memory tools require explicit opt-in via
/// <c>LOCKTIER_MCP_ENABLE_DKG_WRITE=1</c> (and SWM promotion is additionally blocked in Strict Offline Mode).
/// </summary>
[McpServerToolType]
public sealed class DkgMemoryTools
{
    private const string SchemaVersion = "1";
    public const string EnableDkgWriteEnvVar = "LOCKTIER_MCP_ENABLE_DKG_WRITE";
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        MaxDepth = 16,
    };

    private static readonly HashSet<string> AllowedIndicatorTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "domain", "ip", "command", "package", "skill", "process",
    };

    private static readonly HashSet<string> AllowedSeverities = new(StringComparer.OrdinalIgnoreCase)
    {
        "low", "medium", "high", "critical",
    };

    private static readonly HashSet<string> AllowedActions = new(StringComparer.OrdinalIgnoreCase)
    {
        "blocked", "alerted", "advised",
    };

    private static Func<DkgMemoryToolService> _serviceFactory = static () => new DkgMemoryToolService();

    internal static Func<DkgMemoryToolService> ServiceFactory
    {
        get => _serviceFactory;
        set => _serviceFactory = value ?? (static () => new DkgMemoryToolService());
    }

    internal static Func<bool>? WriteEnabledOverrideForTests { get; set; }

    internal static bool IsDkgWriteEnabled()
    {
        if (WriteEnabledOverrideForTests is { } testOverride)
        {
            return testOverride();
        }

        var value = Environment.GetEnvironmentVariable(EnableDkgWriteEnvVar);
        return string.Equals(value, "1", StringComparison.Ordinal) ||
               string.Equals(value, "true", StringComparison.OrdinalIgnoreCase);
    }

    [McpServerTool(Name = "locktier_dkg_status")]
    [Description("Return local OriginTrail DKG v10 Edge Node connectivity, agent DID/address identity, and known Context Graphs.")]
    public static Task<string> GetDkgStatus() =>
        GuardDkgAsync("locktier_dkg_status", async client =>
        {
            var identity = await client.GetIdentityAsync().ConfigureAwait(false);
            var graphs = identity.Verified
                ? await client.ListContextGraphsAsync().ConfigureAwait(false)
                : [];

            return new
            {
                schemaVersion = SchemaVersion,
                status = identity.Verified ? "OK" : "UNAVAILABLE",
                endpoint = client.BaseUri.AbsoluteUri,
                verified = identity.Verified,
                statusCode = identity.StatusCode,
                agentAddress = identity.AgentAddress,
                agentDid = identity.AgentDid,
                contextGraphCount = graphs.Count,
                contextGraphs = graphs.Select(g => new { id = g.Id, name = g.Name, accessPolicy = g.AccessPolicy }),
                detail = identity.Detail,
            };
        });

    [McpServerTool(Name = "locktier_query_threat_memory")]
    [Description("Query sanitized LockTier threat findings stored in a local DKG v10 Context Graph (working-memory or shared-working-memory). Advisory read-only.")]
    public static Task<string> QueryThreatMemory(
        [Description("Target Context Graph id (e.g. locktier-security-memory).")] string contextGraphId,
        [Description("Optional case-insensitive indicator substring filter (domain, IP, command, package, or skill).")] string? indicator = null,
        [Description("Memory view: 'shared-working-memory' (default) or 'working-memory'.")] string view = DkgMemoryClient.SharedWorkingMemoryView,
        [Description("Maximum number of matches to return (1..200, default 50).")] int limit = 50) =>
        GuardDkgAsync("locktier_query_threat_memory", async client =>
        {
            if (string.IsNullOrWhiteSpace(contextGraphId))
            {
                throw new ArgumentException("contextGraphId is required.", nameof(contextGraphId));
            }

            var result = await client.QueryThreatMemoryAsync(
                    contextGraphId.Trim(),
                    indicatorFilter: string.IsNullOrWhiteSpace(indicator) ? null : indicator.Trim(),
                    view: string.IsNullOrWhiteSpace(view) ? DkgMemoryClient.SharedWorkingMemoryView : view.Trim(),
                    limit: Math.Clamp(limit, 1, 200))
                .ConfigureAwait(false);

            return new
            {
                schemaVersion = SchemaVersion,
                status = result.Success ? "OK" : "UNAVAILABLE",
                contextGraphId = result.ContextGraphId,
                view = result.View,
                statusCode = result.StatusCode,
                matchCount = result.Matches.Count,
                matches = result.Matches,
                enforcesBlock = false,
                detail = result.Detail,
            };
        });

    [McpServerTool(Name = "locktier_record_threat_memory_wm")]
    [Description("Record and finalize a privacy-scrubbed PROV-O threat finding into private DKG v10 Working Memory (WM). Requires LOCKTIER_MCP_ENABLE_DKG_WRITE=1. Never writes on-chain Verifiable Memory.")]
    public static Task<string> RecordThreatMemoryWm(
        [Description("Target Context Graph id (created locally if missing).")] string contextGraphId,
        [Description("Knowledge asset name (1..120 chars matching [a-zA-Z0-9._-]).")] string assetName,
        [Description("Threat indicator (domain, IP, command, package, skill, or process).")] string indicator,
        [Description("Category such as c2-beaconing, suspicious-command, supply-chain, or prompt-injection.")] string category,
        [Description("Short summary describing what LockTier observed (auto-redacted for paths/tokens).")] string summary,
        [Description("Indicator type: domain, ip, command, package, skill, or process.")] string indicatorType = "domain",
        [Description("Severity: low, medium, high, or critical.")] string severity = "medium",
        [Description("Firewall/guard action: blocked, alerted, or advised.")] string actionTaken = "advised",
        [Description("Finalize the Working Memory assertion immediately (default true).")] bool finalize = true) =>
        GuardDkgWriteAsync("locktier_record_threat_memory_wm", requireOnline: false, async client =>
        {
            if (string.IsNullOrWhiteSpace(contextGraphId) || contextGraphId.Trim().Length > 128)
            {
                throw new ArgumentException("contextGraphId is required (max 128 chars).", nameof(contextGraphId));
            }

            if (string.IsNullOrWhiteSpace(assetName) || assetName.Trim().Length > 256)
            {
                throw new ArgumentException("assetName is required (max 256 chars).", nameof(assetName));
            }

            if (string.IsNullOrWhiteSpace(indicator) || indicator.Trim().Length > 512)
            {
                throw new ArgumentException("indicator is required (max 512 chars).", nameof(indicator));
            }

            if (string.IsNullOrWhiteSpace(category) || category.Trim().Length > 128)
            {
                throw new ArgumentException("category is required (max 128 chars).", nameof(category));
            }

            if (string.IsNullOrWhiteSpace(summary) || summary.Trim().Length > 2048)
            {
                throw new ArgumentException("summary is required (max 2048 chars).", nameof(summary));
            }

            var normType = string.IsNullOrWhiteSpace(indicatorType)
                ? "domain"
                : indicatorType.Trim().ToLowerInvariant();
            if (!AllowedIndicatorTypes.Contains(normType))
            {
                throw new ArgumentException($"Unsupported indicatorType '{indicatorType}'.", nameof(indicatorType));
            }

            var normSeverity = string.IsNullOrWhiteSpace(severity)
                ? "medium"
                : severity.Trim().ToLowerInvariant();
            if (!AllowedSeverities.Contains(normSeverity))
            {
                throw new ArgumentException($"Unsupported severity '{severity}'.", nameof(severity));
            }

            var normAction = string.IsNullOrWhiteSpace(actionTaken)
                ? "advised"
                : actionTaken.Trim().ToLowerInvariant();
            if (!AllowedActions.Contains(normAction))
            {
                throw new ArgumentException($"Unsupported actionTaken '{actionTaken}'.", nameof(actionTaken));
            }

            var cgId = contextGraphId.Trim();
            var asset = assetName.Trim();
            await client.EnsureContextGraphAsync(cgId, cgId, "LockTier agent security memory", accessPolicy: 1)
                .ConfigureAwait(false);

            var finding = new DkgThreatFinding(
                FindingId: asset,
                Indicator: indicator.Trim(),
                IndicatorType: normType,
                Category: category.Trim(),
                Severity: normSeverity,
                Summary: summary.Trim(),
                ObservedUtc: DateTimeOffset.UtcNow,
                SourceComponent: "LockTier.McpServer",
                ActionTaken: normAction);

            var writeResult = await client.WriteFindingToWorkingMemoryAsync(
                    cgId,
                    asset,
                    finding,
                    finalize: finalize)
                .ConfigureAwait(false);

            return new
            {
                schemaVersion = SchemaVersion,
                status = writeResult.Success ? "OK" : "UNAVAILABLE",
                contextGraphId = writeResult.ContextGraphId,
                assetName = writeResult.AssetName,
                quadCount = writeResult.QuadCount,
                finalized = writeResult.Finalized,
                assertionUri = writeResult.AssertionUri,
                merkleRoot = writeResult.MerkleRoot,
                authorAddress = writeResult.AuthorAddress,
                kaUal = writeResult.KaUal,
                statusCode = writeResult.StatusCode,
                detail = writeResult.Detail,
            };
        });

    [McpServerTool(Name = "locktier_share_threat_memory_swm")]
    [Description("Explicitly promote/share a finalized Working Memory finding into Shared Working Memory (SWM) of a bound DKG Context Graph. Requires LOCKTIER_MCP_ENABLE_DKG_WRITE=1 and is blocked in Strict Offline Mode.")]
    public static Task<string> ShareThreatMemorySwm(
        [Description("Target Context Graph id.")] string contextGraphId,
        [Description("Finalized Working Memory knowledge asset name to share.")] string assetName) =>
        GuardDkgWriteAsync("locktier_share_threat_memory_swm", requireOnline: true, async client =>
        {
            if (string.IsNullOrWhiteSpace(contextGraphId))
            {
                throw new ArgumentException("contextGraphId is required.", nameof(contextGraphId));
            }

            if (string.IsNullOrWhiteSpace(assetName))
            {
                throw new ArgumentException("assetName is required.", nameof(assetName));
            }

            var result = await client.ShareFindingToSharedWorkingMemoryAsync(
                    contextGraphId.Trim(),
                    assetName.Trim())
                .ConfigureAwait(false);

            return new
            {
                schemaVersion = SchemaVersion,
                status = result.Success ? "OK" : "UNAVAILABLE",
                contextGraphId = result.ContextGraphId,
                assetName = result.AssetName,
                swmShared = result.SwmShared,
                promotedCount = result.PromotedCount,
                isSealed = result.Sealed,
                publishReady = result.PublishReady,
                shareOperationId = result.ShareOperationId,
                statusCode = result.StatusCode,
                detail = result.Detail,
            };
        });

    private static Task<string> GuardDkgWriteAsync(
        string toolName,
        bool requireOnline,
        Func<DkgMemoryClient, Task<object?>> action)
    {
        if (!IsDkgWriteEnabled())
        {
            McpAuditLog.Record(toolName, "READ_ONLY", 0);
            return Task.FromResult(Serialize(new
            {
                schemaVersion = SchemaVersion,
                status = "READ_ONLY",
                error = $"DKG memory writes are disabled by default (read-only MCP mode). Set {EnableDkgWriteEnvVar}=1 to explicitly opt in.",
            }));
        }

        if (requireOnline && StrictOfflineGate.IsActive())
        {
            McpAuditLog.Record(toolName, "OFFLINE_BLOCKED", 0);
            return Task.FromResult(Serialize(new
            {
                schemaVersion = SchemaVersion,
                status = "OFFLINE_BLOCKED",
                error = "Strict Offline Mode is active; sharing findings to Shared Working Memory (SWM) is blocked.",
            }));
        }

        return GuardDkgAsync(toolName, action);
    }

    private static async Task<string> GuardDkgAsync(string toolName, Func<DkgMemoryClient, Task<object?>> action)
    {
        var started = Stopwatch.GetTimestamp();
        try
        {
            var service = ServiceFactory();
            using var client = service.TryCreateClient();
            if (client is null)
            {
                McpAuditLog.Record(toolName, "UNAVAILABLE", ElapsedMs(started));
                return Serialize(new
                {
                    schemaVersion = SchemaVersion,
                    status = "UNAVAILABLE",
                    error = "Local DKG v10 home not found or LOCKTIER_DKG_URL not configured.",
                    message = "Local DKG v10 Edge Node is unavailable. No data was fabricated.",
                });
            }

            var payload = await action(client).ConfigureAwait(false);
            var json = Serialize(payload);
            var status = ReadPayloadStatus(json);
            McpAuditLog.Record(toolName, status, ElapsedMs(started));
            return json;
        }
        catch (ArgumentException exception)
        {
            Console.Error.WriteLine($"[LockTier.McpServer] {toolName} INVALID_INPUT: {exception.Message}");
            McpAuditLog.Record(toolName, "INVALID_INPUT", ElapsedMs(started));
            return Serialize(new
            {
                schemaVersion = SchemaVersion,
                status = "INVALID_INPUT",
                error = LockTier.Contracts.Dkg.DkgThreatQuadBuilder.Redact(exception.Message),
            });
        }
        catch (Exception exception) when (exception is IOException or JsonException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"[LockTier.McpServer] {toolName} ERROR: {exception.GetType().Name}: {exception.Message}");
            McpAuditLog.Record(toolName, "ERROR", ElapsedMs(started));
            return Serialize(new
            {
                schemaVersion = SchemaVersion,
                status = "ERROR",
                error = "Local I/O or data parsing error.",
            });
        }
    }

    private static string ReadPayloadStatus(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("status", out var statusProp) &&
                statusProp.ValueKind == JsonValueKind.String &&
                !string.IsNullOrWhiteSpace(statusProp.GetString()))
            {
                return statusProp.GetString()!;
            }
        }
        catch (JsonException)
        {
        }

        return "OK";
    }

    private static long ElapsedMs(long started) =>
        (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds;

    private static string Serialize(object? value) =>
        JsonSerializer.Serialize(value, JsonOptions);
}
