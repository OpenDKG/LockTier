// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Dkg;

namespace LockTier.McpServer;

/// <summary>
/// Cross-platform factory and service seam for DKG v10 Working Memory (WM) and
/// Shared Working Memory (SWM) operations exposed via <see cref="DkgMemoryTools"/>.
/// </summary>
internal sealed class DkgMemoryToolService
{
    private readonly Func<DkgMemoryClient?> _clientFactory;

    internal DkgMemoryToolService(Func<DkgMemoryClient?>? clientFactory = null)
    {
        _clientFactory = clientFactory ?? CreateDefaultClient;
    }

    internal DkgMemoryClient? TryCreateClient() => _clientFactory();

    internal static DkgMemoryClient? CreateDefaultClient()
    {
        var envUrl = Environment.GetEnvironmentVariable("LOCKTIER_DKG_URL");
        var envToken = Environment.GetEnvironmentVariable("LOCKTIER_DKG_TOKEN");
        if (!string.IsNullOrWhiteSpace(envUrl) &&
            Uri.TryCreate(envUrl.Trim(), UriKind.Absolute, out var explicitUri) &&
            (string.Equals(explicitUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(explicitUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) &&
            explicitUri.IsLoopback)
        {
            // Never forward the local DKG home's auth.token to an arbitrary LOCKTIER_DKG_URL
            // unless the caller explicitly provided LOCKTIER_DKG_TOKEN or the port matches api.port.
            if (string.IsNullOrWhiteSpace(envToken))
            {
                var home = ResolveDkgHome();
                if (!string.IsNullOrWhiteSpace(home) && MatchesHomeApiPort(home, explicitUri.Port))
                {
                    envToken = ReadTokenFromHome(home);
                }
            }

            return new DkgMemoryClient(explicitUri, envToken);
        }

        var dkgHome = ResolveDkgHome();
        if (string.IsNullOrWhiteSpace(dkgHome))
        {
            return null;
        }

        return new DkgMemoryClient(dkgHome);
    }

    internal static string? ResolveDkgHome()
    {
        foreach (var envName in new[] { "LOCKTIER_DKG_HOME", "DKG_HOME" })
        {
            var envPath = Environment.GetEnvironmentVariable(envName);
            if (!string.IsNullOrWhiteSpace(envPath) && Directory.Exists(envPath.Trim()))
            {
                return envPath.Trim();
            }
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            var resolved = DkgHomeResolver.ResolveEffective(
                localAppData,
                static path =>
                {
                    if (!File.Exists(path) || LockTier.Contracts.PathSafety.IsReparsePointInPath(path))
                    {
                        return null;
                    }

                    var info = new FileInfo(path);
                    return info.Exists && info.Length > 0 && info.Length <= 4096
                        ? File.ReadAllText(path)
                        : null;
                },
                Directory.Exists);

            if (Directory.Exists(resolved))
            {
                return resolved;
            }
        }

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(userProfile))
        {
            foreach (var fallback in new[]
                     {
                         Path.Combine(userProfile, ".local", "share", "LockTier", "modules", "dkg-home"),
                         Path.Combine(userProfile, ".local", "share", "hermes", "blackbox", "dkg"),
                         Path.Combine(userProfile, ".hermes", "blackbox", "dkg"),
                         Path.Combine(userProfile, ".dkg"),
                     })
            {
                if (Directory.Exists(fallback))
                {
                    return fallback;
                }
            }
        }

        return null;
    }

    private static bool MatchesHomeApiPort(string dkgHome, int port)
    {
        var portPath = Path.Combine(dkgHome, "api.port");
        try
        {
            var info = new FileInfo(portPath);
            if (!info.Exists || info.Length <= 0 || info.Length > 4096 ||
                (info.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            var configuredPort = DkgHomeResolver.ReadApiPort(File.ReadAllText(portPath));
            return configuredPort.HasValue && configuredPort.Value == port;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static string? ReadTokenFromHome(string dkgHome)
    {
        var tokenPath = Path.Combine(dkgHome, "auth.token");
        try
        {
            var info = new FileInfo(tokenPath);
            if (!info.Exists || info.Length <= 0 || info.Length > 16 * 1024 ||
                (info.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return null;
            }

            return DkgHomeResolver.ReadToken(File.ReadAllText(tokenPath));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
