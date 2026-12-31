// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using LockTier.Core.RuntimeGuards;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Bounded, non-blocking in-memory cache of OS binary signature status for UI badges
/// (<c>Signed</c> vs <c>Unsigned</c>) shown on pending firewall prompts and grouped connection rows.
/// Never blocks the UI thread on cold paths: unknown paths return <see cref="SignerBadgeState.Checking"/>
/// and trigger a single background verification that invokes <paramref name="onResolved"/> when done.
/// </summary>
public static class BinarySignerBadgeCache
{
    public enum SignerBadgeState
    {
        Unknown = 0,
        Checking = 1,
        TrustedSignature = 2,
        UntrustedOrUnsigned = 3,
    }

    public readonly record struct SignerBadgeInfo(
        SignerBadgeState State,
        string Label,
        string Tooltip)
    {
        public bool IsSigned => State == SignerBadgeState.TrustedSignature;
        public bool IsUnsigned => State == SignerBadgeState.UntrustedOrUnsigned;
        public bool IsVisible => State is SignerBadgeState.TrustedSignature or SignerBadgeState.UntrustedOrUnsigned;
    }

    private const int MaxEntries = 512;

    private static readonly ConcurrentDictionary<string, SignerBadgeInfo> Cache =
        new(StringComparer.OrdinalIgnoreCase);

    private static readonly ConcurrentDictionary<string, byte> InFlight =
        new(StringComparer.OrdinalIgnoreCase);

    public static SignerBadgeInfo LookupOrQueue(string? executablePath, Action? onResolved = null)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return new SignerBadgeInfo(SignerBadgeState.Unknown, string.Empty, string.Empty);
        }

        var key = executablePath.Trim();
        if (Cache.TryGetValue(key, out var cached))
        {
            return cached;
        }

        if (InFlight.TryAdd(key, 0))
        {
            _ = Task.Run(() =>
            {
                try
                {
                    var info = VerifyNow(key);
                    if (Cache.Count >= MaxEntries)
                    {
                        foreach (var oldKey in Cache.Keys.Take(128))
                        {
                            Cache.TryRemove(oldKey, out _);
                        }
                    }

                    Cache[key] = info;
                    onResolved?.Invoke();
                }
                catch
                {
                    Cache[key] = new SignerBadgeInfo(SignerBadgeState.Unknown, string.Empty, string.Empty);
                }
                finally
                {
                    InFlight.TryRemove(key, out _);
                }
            });
        }

        return new SignerBadgeInfo(SignerBadgeState.Checking, string.Empty, "Checking binary signature…");
    }

    public static bool TryGetCached(string? executablePath, out SignerBadgeInfo info)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            info = default;
            return false;
        }

        return Cache.TryGetValue(executablePath.Trim(), out info);
    }

    private static SignerBadgeInfo VerifyNow(string path)
    {
        if (!File.Exists(path))
        {
            return new SignerBadgeInfo(SignerBadgeState.Unknown, string.Empty, string.Empty);
        }

        var isSigned = BinarySignatureVerifier.HasTrustedAuthenticodeSignature(path);
        return isSigned
            ? new SignerBadgeInfo(
                SignerBadgeState.TrustedSignature,
                "Signed",
                "Valid OS / vendor digital signature verified offline.")
            : new SignerBadgeInfo(
                SignerBadgeState.UntrustedOrUnsigned,
                "Unsigned",
                "No trusted OS or vendor digital signature was found for this executable.");
    }
}
