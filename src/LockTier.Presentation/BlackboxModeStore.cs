// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;

namespace LockTier.Presentation;

/// <summary>
/// Reads and writes Blackbox's enforcement mode in the Hermes config. The write is a line-preserving
/// edit of only <c>plugins.entries.blackbox.mode</c>; comments, key order and unrelated YAML stay
/// byte-identical. The original file is backed up before any change.
/// </summary>
public sealed class BlackboxModeStore
{
    private const string DefaultConfig = """
        plugins:
          entries:
            blackbox:
              mode: audit
        """;

    public BlackboxModeStore(string? userProfile = null, string? localAppData = null)
    {
        var profile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var local = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        BlackboxRoot = Path.Combine(local, "LockTier", "modules", "blackbox", "agent-blackbox");
        ConfigPath = Path.Combine(
            BlackboxPaths.ResolveHermesHome(profile, local),
            "config.yaml");
    }

    public string BlackboxRoot { get; }

    public string PythonPath => AgentPlatform.VenvPython(BlackboxRoot);

    public string ConfigPath { get; }

    public bool IsAvailable => File.Exists(PythonPath);

    private const int MaxConfigBytes = 512 * 1024;

    public string GetMode()
    {
        try
        {
            if (!File.Exists(ConfigPath) || StorageSafety.IsReparsePointInPath(ConfigPath))
            {
                return "audit";
            }

            return BlackboxYamlMode.ReadMode(StorageSafety.ReadTextBounded(ConfigPath, MaxConfigBytes));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return "audit";
        }
    }

    public bool SetMode(string mode)
    {
        if (mode is not ("audit" or "block") || StorageSafety.IsReparsePointInPath(ConfigPath))
        {
            return false;
        }

        try
        {
            var yaml = File.Exists(ConfigPath)
                ? StorageSafety.ReadTextBounded(ConfigPath, MaxConfigBytes)
                : DefaultConfig;
            var updated = BlackboxYamlMode.SetMode(yaml, mode);
            if (updated is null)
            {
                return false;
            }

            if (File.Exists(ConfigPath))
            {
                StorageSafety.BackupFile(ConfigPath);
            }
            else
            {
                var dir = Path.GetDirectoryName(ConfigPath)!;
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return false;
                }

                Directory.CreateDirectory(dir);
            }

            StorageSafety.WriteTextAtomically(ConfigPath, updated);
            return string.Equals(BlackboxYamlMode.ReadMode(updated), mode, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
