// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;

namespace LockTier.Infrastructure.Windows.Dns;

/// <summary>
/// Reads the adapter DNS snapshot the Privacy Shield helper saves before it changes an adapter.
/// The snapshot is the source of the fallback servers, so reading it back must be forgiving: a
/// missing, unreadable or malformed file simply yields no fallback instead of failing the change.
/// </summary>
public static class DnsAdapterSnapshot
{
    public static bool TryReadServerAddresses(
        string? backupPath,
        string interfaceAlias,
        out IReadOnlyList<string> addresses)
    {
        addresses = [];

        if (string.IsNullOrWhiteSpace(backupPath) ||
            string.IsNullOrWhiteSpace(interfaceAlias) ||
            !File.Exists(backupPath))
        {
            return false;
        }

        try
        {
            using var document = JsonDocument.Parse(File.ReadAllText(backupPath));
            if (!document.RootElement.TryGetProperty("interfaces", out var interfaces) ||
                interfaces.ValueKind != JsonValueKind.Array)
            {
                return false;
            }

            var aggregated = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var matchedAny = false;
            foreach (var entry in interfaces.EnumerateArray())
            {
                if (!entry.TryGetProperty("interfaceAlias", out var alias) ||
                    !string.Equals(alias.GetString(), interfaceAlias, StringComparison.OrdinalIgnoreCase) ||
                    !entry.TryGetProperty("serverAddresses", out var servers) ||
                    servers.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                matchedAny = true;
                foreach (var server in servers.EnumerateArray())
                {
                    if (server.ValueKind != JsonValueKind.String)
                    {
                        continue;
                    }

                    var value = server.GetString();
                    if (!string.IsNullOrWhiteSpace(value) && seen.Add(value))
                    {
                        aggregated.Add(value);
                    }
                }
            }

            if (matchedAny)
            {
                addresses = aggregated;
                return true;
            }

            return false;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return false;
        }
    }
}
