// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;

namespace LockTier.Presentation;

/// <summary>
/// Shared JSON safety helpers for fail-closed MCP and Payment guards.
/// </summary>
internal static class JsonGuardHelpers
{
    /// <summary>
    /// True when any JSON object in the tree repeats a property name under <paramref name="comparer"/>
    /// (defaults to <see cref="StringComparer.Ordinal"/>).
    /// </summary>
    internal static bool HasDuplicatePropertyNames(JsonElement element, StringComparer? comparer = null)
    {
        var keyComparer = comparer ?? StringComparer.Ordinal;
        if (element.ValueKind == JsonValueKind.Object)
        {
            var seen = new HashSet<string>(keyComparer);
            foreach (var property in element.EnumerateObject())
            {
                if (!seen.Add(property.Name) || HasDuplicatePropertyNames(property.Value, keyComparer))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasDuplicatePropertyNames(item, keyComparer))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
