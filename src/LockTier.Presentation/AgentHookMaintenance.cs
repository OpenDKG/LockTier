// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;

namespace LockTier.Presentation;

/// <summary>
/// Provisions LockTier-managed hooks for every detected harness once per build. It never overwrites
/// user-authored hooks and never grants host-owned trust (Codex still owns its /hooks approval).
/// </summary>
public static class AgentHookMaintenance
{
    public const string OptOutFileName = "agent-hooks-optout.txt";

    /// <summary>
    /// Returns false when the user explicitly disabled AI agent hooks via <c>install-profile.json</c>
    /// (<c>agentHooksInstalled: false</c>) or persisted opt-out (e.g. after <c>locktier remove-hooks</c>).
    /// </summary>
    public static bool ShouldAutoProvisionHooks(string? localAppData = null)
    {
        var baseDir = string.IsNullOrWhiteSpace(localAppData)
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : localAppData;
        var lockTierDir = Path.Combine(baseDir, "LockTier");

        var optOutPath = Path.Combine(lockTierDir, OptOutFileName);
        if (File.Exists(optOutPath))
        {
            return false;
        }

        var profilePath = Path.Combine(lockTierDir, InstallProfileStore.FileName);
        if (File.Exists(profilePath))
        {
            var profile = InstallProfileStore.Load(profilePath);
            if (!profile.AgentHooksInstalled)
            {
                return false;
            }
        }

        return true;
    }

    public static void SetHooksOptOut(bool optedOut, string? localAppData = null)
    {
        try
        {
            var baseDir = string.IsNullOrWhiteSpace(localAppData)
                ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
                : localAppData;
            var lockTierDir = Path.Combine(baseDir, "LockTier");
            var optOutPath = Path.Combine(lockTierDir, OptOutFileName);
            if (StorageSafety.IsReparsePointInPath(lockTierDir) || StorageSafety.IsReparsePointInPath(optOutPath))
            {
                return;
            }

            if (optedOut)
            {
                Directory.CreateDirectory(lockTierDir);
                File.WriteAllText(optOutPath, "opted-out" + Environment.NewLine);
            }
            else if (File.Exists(optOutPath))
            {
                File.Delete(optOutPath);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    /// <summary>Runs best-effort startup maintenance off the calling thread. The task never faults.</summary>
    public static Task RunInBackground(Action maintenance, Action<Exception>? onError = null) =>
        Task.Run(() =>
        {
            try
            {
                maintenance();
            }
#pragma warning disable CA1031 // Hook maintenance is best-effort and must not stop the app.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                onError?.Invoke(exception);
            }
        });

    public static void ProvisionDetectedHooks()
    {
        if (!ShouldAutoProvisionHooks())
        {
            return;
        }

        var marker = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "LockTier",
            "hook-maintenance.version");
        var version = typeof(AgentHookMaintenance).Assembly.GetName().Version?.ToString() ?? "unknown";
        try
        {
            var assemblyPath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(assemblyPath) || !File.Exists(assemblyPath))
            {
                assemblyPath = Path.Combine(AppContext.BaseDirectory, "LockTier.UI.dll");
            }

            if (File.Exists(assemblyPath))
            {
                version += ":" + File.GetLastWriteTimeUtc(assemblyPath).Ticks.ToString(CultureInfo.InvariantCulture);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // A version-only marker is still better than repairing on every start.
        }

        var refreshExisting = true;
        try
        {
            refreshExisting = !File.Exists(marker) ||
                              StorageSafety.IsReparsePointInPath(marker) ||
                              !string.Equals(
                                  File.ReadAllText(marker).Trim(),
                                  version,
                                  StringComparison.Ordinal);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            refreshExisting = true;
        }

        var openCode = new OpenCodeProtection();
        Ensure(() => openCode.IsInstalled, () => openCode.EnsureInstalled(), refreshExisting);

        var codex = new CodexProtection();
        Ensure(() => codex.IsInstalled, () => codex.EnsureInstalled(), refreshExisting);

        var claude = new ClaudeProtection();
        Ensure(() => claude.IsInstalled, () => claude.EnsureInstalled(), refreshExisting);

        var antigravity = new AntigravityProtection();
        Ensure(() => antigravity.IsInstalled, () => antigravity.EnsureInstalled(), refreshExisting);

        var cursor = new CursorProtection();
        Ensure(() => cursor.IsInstalled, () => cursor.EnsureInstalled(), refreshExisting);

        var copilot = new CopilotProtection();
        Ensure(() => copilot.IsInstalled, () => copilot.EnsureInstalled(), refreshExisting);

        var gemini = new GeminiProtection();
        Ensure(() => gemini.IsInstalled, () => gemini.EnsureInstalled(), refreshExisting);

        var windsurf = new WindsurfProtection();
        Ensure(() => windsurf.IsInstalled, () => windsurf.EnsureInstalled(), refreshExisting);

        var cline = new ClineProtection();
        Ensure(() => cline.IsInstalled, () => cline.EnsureInstalled(), refreshExisting);

        var zCode = new ZCodeProtection();
        Ensure(() => zCode.IsInstalled, () => zCode.EnsureInstalled(), refreshExisting);

        var deepSeek = new DeepSeekProtection();
        Ensure(() => deepSeek.IsConfigured, () => deepSeek.EnsureInstalled(), refreshExisting);

        var t3Code = new T3CodeProtection();
        Ensure(() => t3Code.IsInstalled, () => t3Code.EnsureInstalled(), refreshExisting);

        try
        {
            var markerDir = Path.GetDirectoryName(marker);
            if (!string.IsNullOrWhiteSpace(markerDir) && !StorageSafety.IsReparsePointInPath(markerDir))
            {
                Directory.CreateDirectory(markerDir);
                StorageSafety.WriteTextAtomically(marker, version);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // The maintenance pass may run again next start; it is idempotent.
        }
    }

    private static void Ensure(
        Func<bool> isInstalled,
        Func<bool> ensureInstalled,
        bool refreshExisting)
    {
        try
        {
            if (refreshExisting || !isInstalled())
            {
                _ = ensureInstalled();
            }
        }
        catch
        {
            // A provisioning pass must never prevent LockTier from starting.
        }
    }
}
