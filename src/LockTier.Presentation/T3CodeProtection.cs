// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace LockTier.Presentation;

public sealed record T3CodeInspection(
    bool Detected,
    bool Installed,
    string RootPath,
    string SettingsPath,
    string HookScriptPath,
    IReadOnlyList<string> IsolatedProviders);

/// <summary>
/// Installs the LockTier Python-free lifecycle guard hook for T3 Code (<c>t3code</c>).
/// T3 Code stores user configuration in <c>&lt;t3_root&gt;/userdata/settings.json</c> (default
/// <c>~/.t3/userdata/settings.json</c>, or via <c>T3_DATA_DIR</c>/<c>T3_HOME</c> / OS config dirs)
/// and may run underlying provider harnesses using isolated provider homes under
/// <c>&lt;t3_root&gt;/userdata/providers/&lt;provider&gt;/</c>. Existing user settings,
/// <c>providerInstances</c>, <c>mcpServers</c>, and user-authored hooks are always preserved.
/// </summary>
public sealed class T3CodeProtection
{
    private const string ScriptStem = "locktier-t3code-hook";

    private const string AntigravityScriptStem = "locktier-t3code-hook-antigravity";

    private const string AntigravityHookName = "locktier-guard";

    private static readonly (string Name, bool Matcher, string? Status)[] HookEvents =
    [
        ("SessionStart", true, "Starting LockTier guard"),
        ("UserPromptSubmit", false, "Scanning prompt with LockTier"),
        ("PreToolUse", true, "Checking tool call with LockTier"),
        ("PostToolUse", true, null),
        ("Stop", false, null),
    ];

    private static readonly JsonDocumentOptions JsoncOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    private static readonly JsonSerializerOptions WriteJsonOptions = new()
    {
        WriteIndented = true,
    };

    private readonly string _userProfile;

    private readonly string _localAppData;

    private readonly string _appData;

    private readonly bool _allowSystemPython;

    private readonly bool _allowHostDiscovery;

    private readonly string _t3Root;

    public T3CodeProtection(
        string? userProfile = null,
        string? localAppData = null,
        string? appData = null,
        string? t3Root = null)
    {
        _userProfile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _localAppData = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _appData = appData ?? (userProfile is null
            ? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
            : Path.Combine(_userProfile, "AppData", "Roaming"));
        _allowSystemPython = localAppData is null;
        _allowHostDiscovery = userProfile is null && t3Root is null;
        _t3Root = !string.IsNullOrWhiteSpace(t3Root)
            ? Path.GetFullPath(t3Root)
            : ResolveT3Root(_userProfile, _appData, _localAppData);
    }

    public string T3Root => _t3Root;

    public string UserDataDirectory => Path.Combine(T3Root, "userdata");

    public string SettingsPath => Path.Combine(UserDataDirectory, "settings.json");

    public string ProvidersDirectory => Path.Combine(UserDataDirectory, "providers");

    public string HooksDirectory => Path.Combine(UserDataDirectory, "hooks");

    public string ClaudeProviderDirectory => Path.Combine(ProvidersDirectory, "claude");

    public string ClaudeProviderSettingsPath => Path.Combine(ClaudeProviderDirectory, "settings.json");

    public string AntigravityProviderDirectory => Path.Combine(ProvidersDirectory, "antigravity");

    public string AntigravityProviderHooksPath => Path.Combine(AntigravityProviderDirectory, "hooks.json");

    private string BlackboxAgentRoot => Path.Combine(
        _localAppData,
        "LockTier",
        "modules",
        "blackbox",
        "agent-blackbox");

    private ResolvedHookRuntime? HookRuntime => AgentPlatform.ResolveHookRuntime(BlackboxAgentRoot, _allowSystemPython);

    private HookRuntimeKind ActiveRuntimeKind => HookRuntime?.Kind ?? HookRuntimeKind.Python;

    public string HookScriptPath => Path.Combine(HooksDirectory, ScriptStem + AgentPlatform.ScriptExtension(ActiveRuntimeKind));

    public string AntigravityHookScriptPath => Path.Combine(HooksDirectory, AntigravityScriptStem + AgentPlatform.ScriptExtension(ActiveRuntimeKind));

    public string AntigravityHookCmdPath => Path.Combine(HooksDirectory, AntigravityScriptStem + ".cmd");

    private string RuntimeExecutablePath => HookRuntime?.ExecutablePath ?? AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython);

    private bool RequiresAntigravityCmdWrapper =>
        OperatingSystem.IsWindows() &&
        (ActiveRuntimeKind == HookRuntimeKind.PowerShell ||
         NeedsCmdEscaping(RuntimeExecutablePath) ||
         NeedsCmdEscaping(AntigravityHookScriptPath));

    public IReadOnlyList<string> AllAllowedHookPaths =>
        [
            SettingsPath,
            .. DiscoverClaudeSettingsPaths(),
            .. DiscoverAntigravityHooksPaths(),
            AntigravityHookCmdPath,
            .. AgentPlatform.ManagedScriptVariants(HooksDirectory, ScriptStem),
            .. AgentPlatform.ManagedScriptVariants(HooksDirectory, AntigravityScriptStem),
        ];

    private string ManagedCommand => HookRuntime is { } rt
        ? AgentPlatform.BuildPosixCommandLine(rt, HookScriptPath, "--bridge-version", AgentHookScript.Version)
        : $"{AgentPlatform.QuotePosix(AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython))} {AgentPlatform.QuotePosix(HookScriptPath)} --bridge-version {AgentHookScript.Version}";

    private string ManagedAntigravityCommand
    {
        get
        {
            if (!OperatingSystem.IsWindows())
            {
                return HookRuntime is { } rt
                    ? AgentPlatform.BuildPosixCommandLine(rt, AntigravityHookScriptPath, "--bridge-version", AgentHookScript.Version)
                    : $"{AgentPlatform.QuotePosix(RuntimeExecutablePath)} {AgentPlatform.QuotePosix(AntigravityHookScriptPath)} --bridge-version {AgentHookScript.Version}";
            }

            // Antigravity invokes hooks on Windows via Go's exec.Command("cmd", "/c", command).
            // Go's syscall.EscapeArg escapes any embedded '"' as '\"', which cmd.exe rejects.
            // Never wrap paths in double quotes inside the command string; use a local .cmd wrapper
            // with caret escaping when paths contain spaces or cmd metacharacters.
            if (RequiresAntigravityCmdWrapper)
            {
                return EscapeCmdPath(AntigravityHookCmdPath);
            }

            ValidateWindowsCmdPath(RuntimeExecutablePath);
            ValidateWindowsCmdPath(AntigravityHookScriptPath);
            return $"{RuntimeExecutablePath} {AntigravityHookScriptPath} --bridge-version {AgentHookScript.Version}";
        }
    }

    public bool IsT3CodeDetected =>
        Directory.Exists(T3Root) ||
        File.Exists(SettingsPath) ||
        Directory.Exists(ProvidersDirectory) ||
        (!string.IsNullOrWhiteSpace(_appData) && Directory.Exists(Path.Combine(_appData, "t3code"))) ||
        (!string.IsNullOrWhiteSpace(_localAppData) && Directory.Exists(Path.Combine(_localAppData, "t3code"))) ||
        Directory.Exists(Path.Combine(_userProfile, "Library", "Application Support", "t3code")) ||
        Directory.Exists(Path.Combine(_userProfile, ".config", "t3code")) ||
        (_allowHostDiscovery && (AgentBinaryLocator.IsT3CodeAvailable() || AgentProcessProbe.IsRunning("t3code")));

    public bool Detect() => IsT3CodeDetected;

    public bool IsInstalled
    {
        get
        {
            if (HookRuntime is not { } rt || !File.Exists(rt.ExecutablePath) || !File.Exists(HookScriptPath))
            {
                return false;
            }

            var claudePaths = DiscoverClaudeSettingsPaths();
            var agPaths = DiscoverAntigravityHooksPaths();
            if (claudePaths.Any(p => !HasAllHookEntries(p)))
            {
                return false;
            }

            if (agPaths.Count > 0 &&
                (!File.Exists(AntigravityHookScriptPath) ||
                 (RequiresAntigravityCmdWrapper && !File.Exists(AntigravityHookCmdPath)) ||
                 agPaths.Any(p => !HasAntigravityOwnedHook(p))))
            {
                return false;
            }

            return !ShouldManageRootSettingsHooks(claudePaths, agPaths) || HasAllHookEntries(SettingsPath);
        }
    }

    public T3CodeInspection Inspect()
    {
        var providers = new List<string>();
        try
        {
            if (Directory.Exists(ProvidersDirectory) && !StorageSafety.IsReparsePointInPath(ProvidersDirectory))
            {
                foreach (var dir in Directory.EnumerateDirectories(ProvidersDirectory))
                {
                    var name = Path.GetFileName(dir);
                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        providers.Add(name);
                    }
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }

        return new T3CodeInspection(
            Detected: IsT3CodeDetected,
            Installed: IsInstalled,
            RootPath: T3Root,
            SettingsPath: SettingsPath,
            HookScriptPath: HookScriptPath,
            IsolatedProviders: providers);
    }

    public bool Install() => EnsureInstalled();

    public bool EnsureInstalled()
    {
        var runtime = HookRuntime;
        if (!IsT3CodeDetected || runtime is null || !File.Exists(runtime.ExecutablePath))
        {
            return false;
        }

        try
        {
            var claudePaths = DiscoverClaudeSettingsPaths();
            var agPaths = DiscoverAntigravityHooksPaths();
            if (StorageSafety.IsReparsePointInPath(T3Root) ||
                StorageSafety.IsReparsePointInPath(UserDataDirectory) ||
                StorageSafety.IsReparsePointInPath(SettingsPath) ||
                StorageSafety.IsReparsePointInPath(HooksDirectory) ||
                StorageSafety.IsReparsePointInPath(HookScriptPath) ||
                StorageSafety.IsReparsePointInPath(AntigravityHookScriptPath) ||
                StorageSafety.IsReparsePointInPath(AntigravityHookCmdPath) ||
                StorageSafety.IsReparsePointInPath(ProvidersDirectory) ||
                claudePaths.Any(StorageSafety.IsReparsePointInPath) ||
                agPaths.Any(StorageSafety.IsReparsePointInPath))
            {
                return false;
            }

            AgentPlatform.DeleteInactiveScriptVariants(HooksDirectory, ScriptStem, HookScriptPath);
            var script = AgentNativeHookScript.Build(runtime.Kind, "t3code", () => AgentHookScript.Build("t3code"));
            Directory.CreateDirectory(HooksDirectory);
            if (!File.Exists(HookScriptPath) || File.ReadAllText(HookScriptPath) != script)
            {
                File.WriteAllText(
                    HookScriptPath,
                    script,
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }

            if (ShouldManageRootSettingsHooks(claudePaths, agPaths) && !MergeClaudeStyleHooks(SettingsPath))
            {
                return false;
            }

            foreach (var claudePath in claudePaths)
            {
                if (!MergeClaudeStyleHooks(claudePath))
                {
                    return false;
                }
            }

            if (agPaths.Count > 0)
            {
                AgentPlatform.DeleteInactiveScriptVariants(HooksDirectory, AntigravityScriptStem, AntigravityHookScriptPath);
                var agScript = AgentNativeHookScript.Build(runtime.Kind, "antigravity", () => AgentHookScript.Build("antigravity"));
                if (!File.Exists(AntigravityHookScriptPath) || File.ReadAllText(AntigravityHookScriptPath) != agScript)
                {
                    File.WriteAllText(
                        AntigravityHookScriptPath,
                        agScript,
                        new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                }

                if (RequiresAntigravityCmdWrapper)
                {
                    var wrapper = BuildAntigravityCmdWrapper();
                    if (!File.Exists(AntigravityHookCmdPath) || File.ReadAllText(AntigravityHookCmdPath) != wrapper)
                    {
                        File.WriteAllText(
                            AntigravityHookCmdPath,
                            wrapper,
                            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                    }
                }
                else if (File.Exists(AntigravityHookCmdPath))
                {
                    File.Delete(AntigravityHookCmdPath);
                }

                foreach (var agPath in agPaths)
                {
                    if (!MergeAntigravityHook(agPath))
                    {
                        return false;
                    }
                }
            }

            return IsInstalled;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
        {
            return false;
        }
    }

    public void Remove()
    {
        try
        {
            if (StorageSafety.IsReparsePointInPath(T3Root) ||
                StorageSafety.IsReparsePointInPath(UserDataDirectory) ||
                StorageSafety.IsReparsePointInPath(SettingsPath) ||
                StorageSafety.IsReparsePointInPath(HooksDirectory))
            {
                return;
            }

            foreach (var variant in AgentPlatform.ManagedScriptVariants(HooksDirectory, ScriptStem)
                .Concat(AgentPlatform.ManagedScriptVariants(HooksDirectory, AntigravityScriptStem)))
            {
                if (File.Exists(variant) && !StorageSafety.IsReparsePointInPath(variant))
                {
                    File.Delete(variant);
                }
            }

            if (File.Exists(AntigravityHookCmdPath) && !StorageSafety.IsReparsePointInPath(AntigravityHookCmdPath))
            {
                File.Delete(AntigravityHookCmdPath);
            }

            RemoveClaudeStyleHooks(SettingsPath);

            foreach (var claudePath in DiscoverClaudeSettingsPaths())
            {
                if (!StorageSafety.IsReparsePointInPath(claudePath))
                {
                    RemoveClaudeStyleHooks(claudePath);
                }
            }

            foreach (var agPath in DiscoverAntigravityHooksPaths())
            {
                if (!StorageSafety.IsReparsePointInPath(agPath))
                {
                    RemoveAntigravityHook(agPath);
                }
            }
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
        }
    }

    private bool HasIsolatedClaudeProvider =>
        Directory.Exists(ClaudeProviderDirectory) || File.Exists(ClaudeProviderSettingsPath);

    private bool HasIsolatedAntigravityProvider =>
        Directory.Exists(AntigravityProviderDirectory) || File.Exists(AntigravityProviderHooksPath);

    /// <summary>
    /// Discovers both flat <c>providers/claude/settings.json</c> and per-instance hashed
    /// subdirectories <c>providers/claude/&lt;instance-hash&gt;/settings.json</c>.
    /// </summary>
    public IReadOnlyList<string> DiscoverClaudeSettingsPaths()
    {
        var results = new List<string>();
        if (!HasIsolatedClaudeProvider || StorageSafety.IsReparsePointInPath(ClaudeProviderDirectory))
        {
            return results;
        }

        var subDirs = Directory.Exists(ClaudeProviderDirectory)
            ? Directory.EnumerateDirectories(ClaudeProviderDirectory)
                .Where(d => !StorageSafety.IsReparsePointInPath(d))
                .ToList()
            : [];

        if (subDirs.Count > 0)
        {
            foreach (var instanceDir in subDirs)
            {
                results.Add(Path.Combine(instanceDir, "settings.json"));
            }
        }

        if (subDirs.Count == 0 || File.Exists(ClaudeProviderSettingsPath))
        {
            results.Add(ClaudeProviderSettingsPath);
        }

        return results;
    }

    /// <summary>
    /// Discovers both flat <c>providers/antigravity/hooks.json</c> and per-instance hashed
    /// subdirectories <c>providers/antigravity/&lt;instance-hash&gt;/(config/)hooks.json</c>.
    /// </summary>
    public IReadOnlyList<string> DiscoverAntigravityHooksPaths()
    {
        var results = new List<string>();
        if (!HasIsolatedAntigravityProvider || StorageSafety.IsReparsePointInPath(AntigravityProviderDirectory))
        {
            return results;
        }

        var subDirs = Directory.Exists(AntigravityProviderDirectory)
            ? Directory.EnumerateDirectories(AntigravityProviderDirectory)
                .Where(d => !StorageSafety.IsReparsePointInPath(d))
                .ToList()
            : [];

        if (subDirs.Count > 0)
        {
            foreach (var instanceDir in subDirs)
            {
                var nestedConfigHooks = Path.Combine(instanceDir, "config", "hooks.json");
                results.Add(Directory.Exists(Path.Combine(instanceDir, "config"))
                    ? nestedConfigHooks
                    : Path.Combine(instanceDir, "hooks.json"));
            }
        }

        if (subDirs.Count == 0 || File.Exists(AntigravityProviderHooksPath))
        {
            results.Add(AntigravityProviderHooksPath);
        }

        return results;
    }

    /// <summary>
    /// Avoid injecting an unknown top-level <c>"hooks"</c> key into T3 Code's own
    /// <c>userdata/settings.json</c> when isolated provider homes exist and <c>settings.json</c>
    /// does not already declare a <c>"hooks"</c> section (preserving strict T3 schema validation).
    /// </summary>
    private bool ShouldManageRootSettingsHooks(
        IReadOnlyList<string> claudePaths,
        IReadOnlyList<string> agPaths)
    {
        if (claudePaths.Count == 0 && agPaths.Count == 0)
        {
            return true;
        }

        if (!File.Exists(SettingsPath) || StorageSafety.IsReparsePointInPath(SettingsPath))
        {
            return false;
        }

        try
        {
            var root = JsonNode.Parse(File.ReadAllText(SettingsPath), documentOptions: JsoncOptions) as JsonObject;
            return root?["hooks"] is JsonObject;
        }
        catch
        {
            return false;
        }
    }

    private bool MergeClaudeStyleHooks(string path)
    {
        JsonObject root;
        if (File.Exists(path))
        {
            root = JsonNode.Parse(File.ReadAllText(path), documentOptions: JsoncOptions) as JsonObject
                   ?? throw new JsonException($"T3 Code settings file '{path}' is not a JSON object.");
        }
        else
        {
            var parent = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(parent))
            {
                Directory.CreateDirectory(parent);
            }

            root = [];
        }

        if (root["hooks"] is not null && root["hooks"] is not JsonObject)
        {
            return false;
        }

        if (root["hooks"] is not JsonObject hooks)
        {
            hooks = [];
            root["hooks"] = hooks;
        }

        foreach (var (eventName, useMatcher, statusMessage) in HookEvents)
        {
            if (hooks[eventName] is not null && hooks[eventName] is not JsonArray)
            {
                return false;
            }

            if (hooks[eventName] is not JsonArray groups)
            {
                groups = [];
                hooks[eventName] = groups;
            }

            for (var index = groups.Count - 1; index >= 0; index--)
            {
                if (groups[index] is not JsonObject group ||
                    group["hooks"] is not JsonArray handlers)
                {
                    continue;
                }

                for (var handlerIndex = handlers.Count - 1; handlerIndex >= 0; handlerIndex--)
                {
                    if (handlers[handlerIndex] is JsonObject existingHandler && IsOwnedHandler(existingHandler))
                    {
                        handlers.RemoveAt(handlerIndex);
                    }
                }

                if (handlers.Count == 0)
                {
                    groups.RemoveAt(index);
                }
            }

            var handler = new JsonObject
            {
                ["type"] = "command",
                ["command"] = ManagedCommand,
                ["timeout"] = 30,
            };
            if (!string.IsNullOrWhiteSpace(statusMessage))
            {
                handler["statusMessage"] = statusMessage;
            }

            var newGroup = new JsonObject
            {
                ["hooks"] = new JsonArray(handler),
            };
            if (useMatcher)
            {
                newGroup["matcher"] = "*";
            }

            groups.Add(newGroup);
        }

        StorageSafety.BackupFile(path);
        File.WriteAllText(
            path,
            root.ToJsonString(WriteJsonOptions),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return true;
    }

    private void RemoveClaudeStyleHooks(string path)
    {
        if (!File.Exists(path))
        {
            return;
        }

        var root = JsonNode.Parse(File.ReadAllText(path), documentOptions: JsoncOptions) as JsonObject;
        if (root?["hooks"] is not JsonObject hooks)
        {
            return;
        }

        var removed = false;
        foreach (var (eventName, _, _) in HookEvents)
        {
            if (hooks[eventName] is not JsonArray groups)
            {
                continue;
            }

            for (var index = groups.Count - 1; index >= 0; index--)
            {
                if (groups[index] is not JsonObject group ||
                    group["hooks"] is not JsonArray handlers)
                {
                    continue;
                }

                for (var handlerIndex = handlers.Count - 1; handlerIndex >= 0; handlerIndex--)
                {
                    if (handlers[handlerIndex] is JsonObject handler && IsOwnedHandler(handler))
                    {
                        handlers.RemoveAt(handlerIndex);
                        removed = true;
                    }
                }

                if (handlers.Count == 0)
                {
                    groups.RemoveAt(index);
                }
            }

            if (groups.Count == 0)
            {
                hooks.Remove(eventName);
            }
        }

        if (!removed)
        {
            return;
        }

        if (hooks.Count == 0)
        {
            root.Remove("hooks");
        }

        StorageSafety.BackupFile(path);
        File.WriteAllText(
            path,
            root.ToJsonString(WriteJsonOptions),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    private bool MergeAntigravityHook(string path)
    {
        JsonObject root;
        if (File.Exists(path))
        {
            root = JsonNode.Parse(File.ReadAllText(path), documentOptions: JsoncOptions) as JsonObject
                   ?? throw new JsonException($"T3 Code Antigravity hooks file '{path}' is not a JSON object.");
        }
        else
        {
            var parent = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(parent))
            {
                Directory.CreateDirectory(parent);
            }

            root = [];
        }

        root.Remove("axiom-guard");
        root.Remove("ironshroud-guard");
        root.Remove("netpetra-guard");
        root[AntigravityHookName] = new JsonObject
        {
            ["PreToolUse"] = new JsonArray
            {
                new JsonObject
                {
                    ["matcher"] = "*",
                    ["hooks"] = new JsonArray
                    {
                        new JsonObject
                        {
                            ["type"] = "command",
                            ["command"] = ManagedAntigravityCommand,
                            ["timeout"] = 30,
                        },
                    },
                },
            },
        };

        StorageSafety.BackupFile(path);
        File.WriteAllText(
            path,
            root.ToJsonString(WriteJsonOptions),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return true;
    }

    private static void RemoveAntigravityHook(string path)
    {
        if (!File.Exists(path))
        {
            return;
        }

        var root = JsonNode.Parse(File.ReadAllText(path), documentOptions: JsoncOptions) as JsonObject;
        if (root is null)
        {
            return;
        }

        var changed = false;
        changed |= root.Remove(AntigravityHookName);
        changed |= root.Remove("ironshroud-guard");
        changed |= root.Remove("axiom-guard");
        changed |= root.Remove("netpetra-guard");
        if (!changed)
        {
            return;
        }

        StorageSafety.BackupFile(path);
        File.WriteAllText(
            path,
            root.ToJsonString(WriteJsonOptions),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    private bool HasAllHookEntries(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return false;
            }

            var root = JsonNode.Parse(File.ReadAllText(path), documentOptions: JsoncOptions) as JsonObject;
            if (root?["hooks"] is not JsonObject hooks)
            {
                return false;
            }

            return HookEvents.All(hook =>
                hooks[hook.Name] is JsonArray groups &&
                groups.OfType<JsonObject>().Any(group =>
                    group["hooks"] is JsonArray handlers &&
                    handlers.OfType<JsonObject>().Any(IsCurrentHandler)));
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    private bool HasAntigravityOwnedHook(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return false;
            }

            var root = JsonNode.Parse(File.ReadAllText(path), documentOptions: JsoncOptions) as JsonObject;
            if (root?[AntigravityHookName]?["PreToolUse"] is not JsonArray groups)
            {
                return false;
            }

            return groups.OfType<JsonObject>().Any(group =>
                group["hooks"] is JsonArray handlers &&
                handlers.OfType<JsonObject>().Any(IsCurrentAntigravityHandler));
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    private bool IsCurrentHandler(JsonObject handler) =>
        handler["command"] is JsonValue commandValue &&
        commandValue.TryGetValue<string>(out var command) &&
        string.Equals(command, ManagedCommand, StringComparison.OrdinalIgnoreCase) &&
        handler["args"] is null &&
        handler["timeout"] is JsonValue timeoutValue &&
        timeoutValue.TryGetValue<int>(out var timeout) &&
        timeout == 30;

    private bool IsCurrentAntigravityHandler(JsonObject handler) =>
        handler["command"] is JsonValue commandValue &&
        commandValue.TryGetValue<string>(out var command) &&
        (!OperatingSystem.IsWindows() || !command.Contains('"', StringComparison.Ordinal)) &&
        string.Equals(command, ManagedAntigravityCommand, StringComparison.OrdinalIgnoreCase) &&
        handler["args"] is null &&
        handler["timeout"] is JsonValue timeoutValue &&
        timeoutValue.TryGetValue<int>(out var timeout) &&
        timeout == 30;

    private static void ValidateNoControlChars(string path)
    {
        foreach (var ch in path)
        {
            if (ch is '\r' or '\n' or '\0')
            {
                throw new InvalidOperationException("Hook path contains forbidden control characters.");
            }
        }
    }

    private static void ValidateWindowsCmdPath(string path)
    {
        ValidateNoControlChars(path);
        foreach (var ch in path)
        {
            if (ch is '!' or '|' or '<' or '>' or '"')
            {
                throw new InvalidOperationException($"Hook path contains unsafe cmd metacharacter '{ch}'.");
            }
        }
    }

    private static bool NeedsCmdEscaping(string path)
    {
        foreach (var ch in path)
        {
            if (char.IsWhiteSpace(ch) ||
                ch is '\r' or '\n' or '\0' or '&' or '(' or ')' or '^' or ',' or ';' or '=' or '[' or ']' or '%' or '!' or '|' or '<' or '>' or '"')
            {
                return true;
            }
        }

        return false;
    }

    private static string EscapeCmdPath(string path)
    {
        ValidateWindowsCmdPath(path);
        var sb = new StringBuilder(path.Length + 8);
        foreach (var ch in path)
        {
            if (ch is ' ' or '&' or '^' or '(' or ')' or ',' or ';' or '=' or '[' or ']')
            {
                sb.Append('^');
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    private static string EscapeCmdBatchPercent(string value) =>
        value.Replace("%", "%%", StringComparison.Ordinal);

    private string BuildAntigravityCmdWrapper()
    {
        ValidateWindowsCmdPath(RuntimeExecutablePath);
        var scriptFile = Path.GetFileName(AntigravityHookScriptPath);
        ValidateWindowsCmdPath(scriptFile);
        var escapedScriptFile = EscapeCmdBatchPercent(scriptFile);
        var escapedRuntime = EscapeCmdBatchPercent(RuntimeExecutablePath);
        if (ActiveRuntimeKind == HookRuntimeKind.PowerShell)
        {
            return $"@echo off\r\n\"{escapedRuntime}\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"%~dp0{escapedScriptFile}\" --bridge-version {AgentHookScript.Version} %*\r\n";
        }

        return $"@echo off\r\n\"{escapedRuntime}\" \"%~dp0{escapedScriptFile}\" --bridge-version {AgentHookScript.Version} %*\r\n";
    }

    private bool IsOwnedHandler(JsonObject handler) =>
        IsCurrentHandler(handler) ||
        (handler["command"] is JsonValue commandValue &&
         commandValue.TryGetValue<string>(out var command) &&
         (AgentPlatform.ContainsManagedHookStem(command, ScriptStem) ||
          LegacyHookIdentity.IsLegacyCommand(command)));

    private static string ResolveT3Root(string userProfile, string appData, string localAppData)
    {
        var t3DataDir = Environment.GetEnvironmentVariable("T3_DATA_DIR");
        if (!string.IsNullOrWhiteSpace(t3DataDir))
        {
            return Path.GetFullPath(t3DataDir);
        }

        var t3Home = Environment.GetEnvironmentVariable("T3_HOME");
        if (!string.IsNullOrWhiteSpace(t3Home))
        {
            return Path.GetFullPath(t3Home);
        }

        var defaultHome = Path.Combine(userProfile, ".t3");
        if (Directory.Exists(defaultHome) ||
            File.Exists(Path.Combine(defaultHome, "userdata", "settings.json")))
        {
            return defaultHome;
        }

        var candidates = new[]
        {
            string.IsNullOrWhiteSpace(appData) ? string.Empty : Path.Combine(appData, "t3code"),
            string.IsNullOrWhiteSpace(localAppData) ? string.Empty : Path.Combine(localAppData, "t3code"),
            Path.Combine(userProfile, "Library", "Application Support", "t3code"),
            Path.Combine(userProfile, ".config", "t3code"),
        };
        foreach (var candidate in candidates)
        {
            if (!string.IsNullOrWhiteSpace(candidate) && Directory.Exists(candidate))
            {
                return candidate;
            }
        }

        return defaultHome;
    }
}
