// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using LockTier.Contracts.Blackbox;

namespace LockTier.Presentation;

/// <summary>
/// Installs the LockTier guard plugin for OpenCode and OpenChamber. Both hosts share
/// <c>~/.config/opencode</c> (or <c>OPENCODE_CONFIG_DIR</c>/<c>XDG_CONFIG_HOME</c>), so one plugin
/// covers both. The plugin enforces deterministic safety rules and queries the local
/// <c>locktier-neurald</c> sidecar directly from JavaScript/TypeScript with zero Python dependency;
/// if the optional legacy Blackbox Python venv is present, it is consulted as a secondary layer.
/// </summary>
public sealed class OpenCodeProtection
{
#if DEBUG
    private const string NodeNeuralDisableLine = "if (process.env.LOCKTIER_DISABLE_NEURAL_HOOK === \"1\" && !mdmNeuralForced) return null";
#else
    private const string NodeNeuralDisableLine = "// LOCKTIER_DISABLE_NEURAL_HOOK is disabled in Release builds.";
#endif

    private readonly string _userProfile;

    private readonly string _localAppData;

    private readonly bool _allowSystemPython;

    private readonly bool _isDefaultProfile;

    private readonly string _roamingAppData;

    public OpenCodeProtection(
        string? userProfile = null,
        string? localAppData = null,
        string? roamingAppData = null)
    {
        _isDefaultProfile = userProfile is null;
        _userProfile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _localAppData = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _allowSystemPython = localAppData is null;
        _roamingAppData = roamingAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    }

    public string ConfigDirectory
    {
        get
        {
            if (_isDefaultProfile)
            {
                var explicitDir = Environment.GetEnvironmentVariable("OPENCODE_CONFIG_DIR");
                if (!string.IsNullOrWhiteSpace(explicitDir))
                {
                    return explicitDir.Trim();
                }

                var xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
                if (!string.IsNullOrWhiteSpace(xdg))
                {
                    var xdgCandidate = Path.Combine(xdg.Trim(), "opencode");
                    if (Directory.Exists(xdgCandidate))
                    {
                        return xdgCandidate;
                    }
                }
            }

            return Path.Combine(_userProfile, ".config", "opencode");
        }
    }

    /// <summary>OpenCode V2 directory plugin; this is the entrypoint V2 loads.</summary>
    public string PluginDirectory => Path.Combine(ConfigDirectory, "plugins", "locktier-blackbox");

    /// <summary>OpenCode V2 entrypoint. V2 requires a directory package with index.ts.</summary>
    public string PluginPath => Path.Combine(PluginDirectory, "index.ts");

    /// <summary>OpenCode V2 package manifest so ESM directory loading always succeeds.</summary>
    public string PackageJsonPath => Path.Combine(PluginDirectory, "package.json");

    /// <summary>OpenCode V1 flat-file fallback. Its setup is a no-op under V2.</summary>
    public string V1PluginPath => Path.Combine(ConfigDirectory, "plugins", "locktier-blackbox.ts");

    /// <summary>Older V1 singular plugin file, removed only when LockTier-owned.</summary>
    public string LegacyPluginPath => Path.Combine(ConfigDirectory, "plugin", "locktier-blackbox.ts");

    public string PreRenamePluginDirectory =>
        Path.Combine(ConfigDirectory, "plugins", LockTier.Contracts.LegacyIdentity.OpenCodePluginName);

    public string PreRenameV1PluginPath =>
        Path.Combine(ConfigDirectory, "plugins", LockTier.Contracts.LegacyIdentity.OpenCodeV1PluginFileName);

    public string PreRenameSingularPluginPath =>
        Path.Combine(ConfigDirectory, "plugin", LockTier.Contracts.LegacyIdentity.OpenCodeV1PluginFileName);

    public string PreRenameBridgePath =>
        Path.Combine(BlackboxAgentRoot, LockTier.Contracts.LegacyIdentity.GuardBridgeFileName);

    /// <summary>
    /// Every current and pre-rename LockTier-managed path that <see cref="EnsureInstalled"/> may
    /// create, update or remove — passed to <see cref="UserStateProtection.Verify"/> so cleaning up
    /// legacy Netpetra/Axiom/Ironshroud plugins never triggers an unexpected-change abort.
    /// </summary>
    public IReadOnlyList<string> AllAllowedHookPaths
    {
        get
        {
            var paths = new List<string>
            {
                PluginDirectory,
                PluginPath,
                PackageJsonPath,
                V1PluginPath,
                LegacyPluginPath,
                BridgePath,
            };

            foreach (var prefix in new[] { "netpetra", "axiom", "ironshroud" })
            {
                paths.Add(Path.Combine(ConfigDirectory, "plugins", $"{prefix}-blackbox"));
                paths.Add(Path.Combine(ConfigDirectory, "plugins", $"{prefix}-blackbox", "index.ts"));
                paths.Add(Path.Combine(ConfigDirectory, "plugins", $"{prefix}-blackbox", "package.json"));
                paths.Add(Path.Combine(ConfigDirectory, "plugins", $"{prefix}-blackbox.ts"));
                paths.Add(Path.Combine(ConfigDirectory, "plugin", $"{prefix}-blackbox.ts"));
                paths.Add(Path.Combine(BlackboxAgentRoot, $"{prefix}-guard-bridge.py"));
            }

            return paths;
        }
    }

    public string OpenChamberPath => Path.Combine(
        _localAppData,
        "Programs",
        "@openchamberelectron",
        "OpenChamber.exe");

    public string OpenChamberProgramsPath => Path.Combine(
        _localAppData,
        "Programs",
        "OpenChamber",
        "OpenChamber.exe");

    public string OpenChamberLocalAppPath => Path.Combine(
        _localAppData,
        "OpenChamber",
        "OpenChamber.exe");

    public string OpenChamberConfigDirectory => Path.Combine(_userProfile, ".config", "openchamber");

    public string OpenChamberTargetPath
    {
        get
        {
            if (File.Exists(OpenChamberPath)) return OpenChamberPath;
            if (File.Exists(OpenChamberProgramsPath)) return OpenChamberProgramsPath;
            if (File.Exists(OpenChamberLocalAppPath)) return OpenChamberLocalAppPath;
            if (Directory.Exists(OpenChamberConfigDirectory)) return OpenChamberConfigDirectory;
            var roaming = Path.Combine(_roamingAppData, "openchamber");
            if (Directory.Exists(roaming)) return roaming;
            return OpenChamberProgramsPath;
        }
    }

    private string BlackboxAgentRoot => Path.Combine(
        _localAppData,
        "LockTier",
        "modules",
        "blackbox",
        "agent-blackbox");

    private string PythonPath => AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython);

    public string BridgePath => Path.Combine(BlackboxAgentRoot, "locktier-guard-bridge.py");

    public string EvidencePath => Path.Combine(_localAppData, "LockTier", "agent-evidence.jsonl");

    public bool IsOpenCodeDetected =>
        Directory.Exists(ConfigDirectory) ||
        AgentBinaryLocator.IsOpenCodeAvailable() ||
        (_isDefaultProfile && AgentProcessProbe.IsRunning("opencode"));

    public bool IsOpenChamberDetected =>
        File.Exists(OpenChamberPath) ||
        File.Exists(OpenChamberProgramsPath) ||
        File.Exists(OpenChamberLocalAppPath) ||
        Directory.Exists(Path.Combine(_roamingAppData, "openchamber")) ||
        Directory.Exists(OpenChamberConfigDirectory) ||
        AgentBinaryLocator.IsOpenChamberAvailable() ||
        (_isDefaultProfile && AgentProcessProbe.IsRunning("openchamber"));

    public bool IsOpenCodeOrOpenChamberDetected => IsOpenCodeDetected || IsOpenChamberDetected;

    public bool IsInstalled
    {
        get
        {
            try
            {
                if (!File.Exists(PluginPath))
                {
                    return false;
                }

                var source = File.ReadAllText(PluginPath);
                return source.Contains("Managed by LockTier", StringComparison.Ordinal) &&
                       source.Contains("Plugin.define", StringComparison.Ordinal) &&
                       source.Contains("ctx.tool.hook", StringComparison.Ordinal) &&
                       source.Contains("evaluateNativeGuard", StringComparison.Ordinal) &&
                       !source.Contains("globalThis.__locktierBlackboxHooksInstalled", StringComparison.Ordinal);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }
    }

    /// <summary>
    /// Writes the Python-free V2 directory plugin (plus <c>package.json</c>) and V1 fallback whenever
    /// OpenCode or OpenChamber is detected. Writes the optional Python bridge only if a Python
    /// runtime is also present.
    /// </summary>
    public bool EnsureInstalled()
    {
        if (!IsOpenCodeOrOpenChamberDetected)
        {
            return false;
        }

        try
        {
            if (StorageSafety.IsReparsePointInPath(ConfigDirectory) ||
                StorageSafety.IsReparsePointInPath(PluginDirectory) ||
                StorageSafety.IsReparsePointInPath(PluginPath) ||
                StorageSafety.IsReparsePointInPath(PackageJsonPath) ||
                StorageSafety.IsReparsePointInPath(V1PluginPath) ||
                StorageSafety.IsReparsePointInPath(LegacyPluginPath) ||
                StorageSafety.IsReparsePointInPath(BridgePath))
            {
                // Never write through a junction/symlink in a user-managed agent configuration.
                return false;
            }

            RemovePreRenameManagedFiles();
            Directory.CreateDirectory(PluginDirectory);

            if (File.Exists(PluginPath) && !IsManaged(PluginPath))
            {
                // Never overwrite a user-authored V2 plugin at the LockTier path.
                return false;
            }

            if (File.Exists(LegacyPluginPath) && IsManaged(LegacyPluginPath))
            {
                StorageSafety.BackupFile(LegacyPluginPath);
                File.Delete(LegacyPluginPath);
            }

            if (File.Exists(PythonPath))
            {
                var bridge = BuildBridge();
                Directory.CreateDirectory(BlackboxAgentRoot);
                if (!File.Exists(BridgePath) || File.ReadAllText(BridgePath) != bridge)
                {
                    File.WriteAllText(BridgePath, bridge, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                }
            }

            var packageJson = """
                {
                  "name": "locktier-blackbox",
                  "version": "1.5.0",
                  "description": "Managed by LockTier. Native pre-execution AI agent guard plugin for OpenCode and OpenChamber.",
                  "type": "module",
                  "main": "./index.ts"
                }
                """;
            if (!File.Exists(PackageJsonPath) || IsManaged(PackageJsonPath))
            {
                WriteManagedFile(PackageJsonPath, packageJson);
            }

            WriteManagedFile(PluginPath, BuildV2Plugin());

            try
            {
                if (!File.Exists(V1PluginPath) || IsManaged(V1PluginPath))
                {
                    WriteManagedFile(V1PluginPath, BuildV1Plugin());
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                // The V2 directory plugin is already installed; a blocked V1 fallback is not fatal.
            }

            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>
    /// Removes only LockTier-managed OpenCode V2/V1 plugins, <c>package.json</c>, optional bridge,
    /// and pre-rename files under <see cref="ConfigDirectory"/> (respecting
    /// <c>OPENCODE_CONFIG_DIR</c> and <c>XDG_CONFIG_HOME</c>). User-authored files are never deleted.
    /// </summary>
    public bool Remove()
    {
        var removed = false;
        try
        {
            if (StorageSafety.IsReparsePointInPath(ConfigDirectory))
            {
                return false;
            }

            removed |= RemoveManagedFile(PluginPath);
            removed |= RemoveManagedFile(PackageJsonPath);
            removed |= RemoveManagedFile(V1PluginPath);
            removed |= RemoveManagedFile(LegacyPluginPath);
            removed |= RemoveManagedFile(BridgePath);
            RemovePreRenameManagedFiles();

            if (Directory.Exists(PluginDirectory) &&
                !StorageSafety.IsReparsePointInPath(PluginDirectory) &&
                !Directory.EnumerateFileSystemEntries(PluginDirectory).Any())
            {
                Directory.Delete(PluginDirectory);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }

        return removed;
    }

    private static bool RemoveManagedFile(string path)
    {
        try
        {
            if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
            {
                return false;
            }

            var content = File.ReadAllText(path);
            if (!content.Contains("Managed by LockTier", StringComparison.Ordinal) &&
                !content.Contains("\"locktier-opencode-guard\"", StringComparison.Ordinal) &&
                !LegacyHookIdentity.IsLegacyManagedText(content))
            {
                return false;
            }

            File.Delete(path);
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool IsManaged(string path) =>
        File.ReadAllText(path).Contains("Managed by LockTier", StringComparison.Ordinal);

    private static void WriteManagedFile(string path, string content)
    {
        if (File.Exists(path) && File.ReadAllText(path) == content)
        {
            return;
        }

        StorageSafety.BackupFile(path);
        StorageSafety.WriteTextAtomically(path, content);
    }

    private void RemovePreRenameManagedFiles()
    {
        try
        {
            var pluginBase = Path.GetDirectoryName(PreRenamePluginDirectory);
            var v1Base = Path.GetDirectoryName(PreRenameV1PluginPath);
            var singularBase = Path.GetDirectoryName(PreRenameSingularPluginPath);
            var bridgeBase = Path.GetDirectoryName(PreRenameBridgePath);

            foreach (var prefix in new[] { "netpetra", "axiom", "ironshroud" })
            {
                if (!string.IsNullOrWhiteSpace(pluginBase))
                {
                    var legacyDir = Path.Combine(pluginBase, $"{prefix}-blackbox");
                    if (Directory.Exists(legacyDir) && !StorageSafety.IsReparsePointInPath(legacyDir))
                    {
                        foreach (var file in Directory.EnumerateFiles(legacyDir, "*", SearchOption.AllDirectories))
                        {
                            if (!StorageSafety.IsReparsePointInPath(file) &&
                                LegacyHookIdentity.IsLegacyManagedText(SafeRead(file)))
                            {
                                File.Delete(file);
                            }
                        }

                        if (!Directory.EnumerateFileSystemEntries(legacyDir).Any())
                        {
                            Directory.Delete(legacyDir, recursive: false);
                        }
                    }
                }

                var legacyFiles = new List<string>();
                if (!string.IsNullOrWhiteSpace(v1Base)) legacyFiles.Add(Path.Combine(v1Base, $"{prefix}-blackbox.ts"));
                if (!string.IsNullOrWhiteSpace(singularBase)) legacyFiles.Add(Path.Combine(singularBase, $"{prefix}-blackbox.ts"));
                if (!string.IsNullOrWhiteSpace(bridgeBase)) legacyFiles.Add(Path.Combine(bridgeBase, $"{prefix}-guard-bridge.py"));

                foreach (var path in legacyFiles)
                {
                    if (File.Exists(path) &&
                        !StorageSafety.IsReparsePointInPath(path) &&
                        LegacyHookIdentity.IsLegacyManagedText(SafeRead(path)))
                    {
                        File.Delete(path);
                    }
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static string? SafeRead(string path)
    {
        try
        {
            return File.ReadAllText(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private string BuildSharedJsGuardBody()
    {
        var python = JsPath(PythonPath);
        var bridge = JsPath(BridgePath);
        var workingDirectory = JsPath(BlackboxAgentRoot);
        var evidence = JsPath(EvidencePath);
        var configPaymentGuard = JsPath(Path.Combine(_userProfile, ".config", "locktier", "payment-guard.json"));

        return $$"""
            const python = "{{python}}"
            const bridge = "{{bridge}}"
            const workingDirectory = "{{workingDirectory}}"
            const evidence = "{{evidence}}"
            const dataDir = dirname(evidence)
            const policyPath = evidence.replace(/agent-evidence\.jsonl$/i, "guard-failure-policy.txt")
            const modePath = join(dataDir, "agent-guard-mode.txt")
            const legacyModePath = join(dataDir, "guard-mode.txt")
            const protectedPathsFile = join(dataDir, "agent-guard-paths.json")
            const legacyProtectedPathsFile = join(dataDir, "protected-paths.json")
            const quarantinePath = join(dataDir, "injection-quarantine.json")
            const paymentGuardPolicyPath = join(dataDir, "payment-guard.json")
            const configPaymentGuardPolicyPath = "{{configPaymentGuard}}"
            const neuralSettingsPath = join(dataDir, "neural-guard-settings.json")
            const neuraldDescriptorPath = join(dataDir, "neurald-endpoint.json")
            const managedPolicyPath = process.platform === "win32"
              ? join(process.env.PROGRAMDATA || "C:\\ProgramData", "LockTier", "managed-policy.json")
              : "/etc/locktier/managed-policy.json"
            const machineModePath = process.platform === "win32"
              ? join(process.env.PROGRAMDATA || "C:\\ProgramData", "LockTier", "agent-guard-mode.txt")
              : "/etc/locktier/agent-guard-mode.txt"
            const disableHookKey = ["disable", "all", "hooks"].join("")

            function detectHostFramework() {
              try {
                if (process.env.OPENCHAMBER_PORT || process.env.OPENCHAMBER_HOME || process.env.OPENCHAMBER_SESSION) {
                  return "openchamber"
                }
                if (Array.isArray(process.argv) && process.argv.some((a) => typeof a === "string" && /openchamber/i.test(a))) {
                  return "openchamber"
                }
              } catch {
              }
              return "opencode"
            }

            const hostFramework = detectHostFramework()

            function isFailClosed() {
              const envFlag = (process.env.LOCKTIER_GUARD_FAIL_CLOSED || "").trim().toLowerCase()
              if (["1", "true", "yes", "fail-closed", "strict"].includes(envFlag)) return true
              let diskFailClosed = false
              try {
                const raw = readFileSync(policyPath, "utf8")
                if (raw.length > 128) diskFailClosed = true
                else {
                  const value = raw.trim().toLowerCase()
                  // Fail-closed tokens and any truncated/unrecognized existing policy file fail closed.
                  diskFailClosed = !["fail-open", "fail_open", "false", "0"].includes(value)
                }
              } catch (error) {
                diskFailClosed = !(error && error.code === "ENOENT")
              }
              if (diskFailClosed) return true
              if (["0", "false", "no", "fail-open"].includes(envFlag)) return false
              return false
            }

            function parseGuardModeValue(raw) {
              const v = String(raw || "").trim().toLowerCase()
              if (["off", "disabled", "pause", "paused"].includes(v)) return "off"
              if (["audit", "monitor", "observe", "log"].includes(v)) return "audit"
              if (["block", "enforce", "strict"].includes(v)) return "block"
              return null
            }

            function isMdmProtectionLocked() {
              try {
                const parsed = JSON.parse(readFileSync(managedPolicyPath, "utf8"))
                if (!parsed || typeof parsed !== "object") return true
                for (const [k, v] of Object.entries(parsed)) {
                  if (k.toLowerCase() === "lockprotectionon" && v === true) return true
                }
                return false
              } catch (error) {
                return !(error && error.code === "ENOENT")
              }
            }

            function isMdmNeuralForced() {
              try {
                const parsed = JSON.parse(readFileSync(managedPolicyPath, "utf8"))
                if (!parsed || typeof parsed !== "object") return true
                for (const [k, v] of Object.entries(parsed)) {
                  const lk = k.toLowerCase()
                  if ((lk === "lockprotectionon" || lk === "forceneuralguardon") && v === true) return true
                }
                return false
              } catch (error) {
                return !(error && error.code === "ENOENT")
              }
            }

            function getGuardMode() {
              if (isMdmProtectionLocked()) return "block"
              try {
                if (parseGuardModeValue(readFileSync(machineModePath, "utf8")) === "block") return "block"
              } catch (err) {
                if (err && err.code !== "ENOENT") return "block"
              }
              const rank = { off: 0, audit: 1, block: 2 }
              let diskMode = "block"
              for (const candidate of [modePath, legacyModePath]) {
                try {
                  const parsed = parseGuardModeValue(readFileSync(candidate, "utf8"))
                  if (parsed) {
                    diskMode = parsed
                    break
                  }
                } catch {
                }
              }
              const envMode = parseGuardModeValue(process.env.LOCKTIER_GUARD_MODE)
              if (envMode && rank[envMode] > rank[diskMode]) {
                return envMode
              }
              return diskMode
            }

            function isAuditMode() {
              return getGuardMode() === "audit"
            }

            function isGuardOff() {
              return getGuardMode() === "off"
            }

            function record(eventType, tool, decision, guardStatus, durationMs, errorCode, session, call, neuralFamily = "", neuralConfidence = null, wrapperKind = "", checkStage = "", triggerFlags = null) {
              try {
                mkdirSync(dataDir, { recursive: true })
                try {
                  if (statSync(evidence).size > 1_000_000) {
                    const lines = readFileSync(evidence, "utf8").split(/\r?\n/).filter(Boolean).slice(-500)
                    writeFileSync(evidence, lines.join("\n") + "\n", "utf8")
                  }
                } catch {
                }
                const entry = {
                  timestampUtc: new Date().toISOString(),
                  framework: hostFramework,
                  eventType,
                  tool: tool || "",
                  decision: decision || "",
                  guardStatus: guardStatus || "",
                  durationMs: durationMs || 0,
                  errorCode: errorCode || "",
                  session: session || "",
                  call: call || "",
                }
                if (neuralFamily) entry.neuralFamily = String(neuralFamily)
                if (typeof neuralConfidence === "number" && Number.isFinite(neuralConfidence)) entry.neuralConfidence = neuralConfidence
                if (wrapperKind) entry.wrapperKind = String(wrapperKind)
                if (checkStage) entry.checkStage = String(checkStage)
                if (Array.isArray(triggerFlags) && triggerFlags.length > 0) entry.triggerFlags = triggerFlags.map((t) => String(t))
                appendFileSync(evidence, JSON.stringify(entry) + "\n")
              } catch {
              }
            }

            function loadProtectedPaths() {
              for (const candidate of [protectedPathsFile, legacyProtectedPathsFile]) {
                try {
                  const raw = readFileSync(candidate, "utf8")
                  const parsed = JSON.parse(raw)
                  const list = Array.isArray(parsed) ? parsed : (Array.isArray(parsed?.paths) ? parsed.paths : [])
                  const mapped = list
                    .filter((p) => typeof p === "string" && p.trim().length > 0)
                    .map((p) => p.trim().replace(/\\/g, "/").toLowerCase().replace(/\/+$/, ""))
                  if (mapped.length > 0) return mapped
                } catch {
                }
              }
              return []
            }

            function isSessionQuarantined(session) {
              if (!session) return false
              try {
                const data = JSON.parse(readFileSync(quarantinePath, "utf8"))
                if (String(data?.session || "") !== String(session)) return false
                const ageSec = (Date.now() / 1000) - Number(data?.at || 0)
                return Number.isFinite(ageSec) && ageSec >= 0 && ageSec < 900
              } catch {
                return false
              }
            }

            const patchPathRe = /^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$/gm

            const fileOrSearchTools = new Set([
              "apply_patch", "patch",
              "edit", "edit_file", "multiedit", "multi_edit", "replace_file_content", "multi_replace_file_content", "notebookedit",
              "write", "write_file", "write_to_file", "write_code",
              "read", "read_file", "read_text_file", "view", "view_file",
              "grep", "grep_search", "glob", "find", "find_by_name", "list", "list_dir", "ls", "search", "codebase_search",
              "webfetch", "web_fetch", "websearch", "web_search",
            ])

            function extractArgsInfo(rawArgs, tool = "") {
              const args = (rawArgs && typeof rawArgs === "object") ? rawArgs : {}
              const patchPaths = []
              for (const pkey of ["patch", "command", "input"]) {
                const pval = args[pkey]
                if (typeof pval === "string" && pval.includes("*** ")) {
                  for (const m of pval.matchAll(patchPathRe)) {
                    const p = (m[1] || "").trim()
                    if (p && !patchPaths.includes(p)) patchPaths.push(p)
                  }
                }
              }
              const filePath = typeof args.path === "string" ? args.path
                : (typeof args.filePath === "string" ? args.filePath
                : (typeof args.file_path === "string" ? args.file_path
                : (typeof args.target === "string" ? args.target : (patchPaths[0] || ""))))
              const allPaths = [filePath, ...patchPaths].filter(Boolean)
              const lowerTool = String(tool || "").trim().toLowerCase()
              const cmdParts = []
              if (!fileOrSearchTools.has(lowerTool)) {
                for (const key of ["command", "cmd", "script", "code", "input", "args", "url", "uri"]) {
                  const val = args[key]
                  if (typeof val === "string" && val.trim()) cmdParts.push(val.trim())
                  else if (Array.isArray(val)) cmdParts.push(val.map((x) => String(x || "")).join(" "))
                }
              }
              const commandText = cmdParts.join(" ").trim()
              return { args, filePath, allPaths, commandText, combined: [commandText, ...allPaths].filter(Boolean).join(" ") }
            }

            function isPaymentGuardEnabled() {
              for (const candidate of [paymentGuardPolicyPath, configPaymentGuardPolicyPath]) {
                try {
                  const parsed = JSON.parse(readFileSync(candidate, "utf8"))
                  return parsed?.enabled !== false
                } catch {
                }
              }
              return true
            }

            function tokenizeShellWords(seg) {
              const s = String(seg || "")
              const words = []
              let cur = ""
              let inSingle = false
              let inDouble = false
              let hasToken = false
              for (let i = 0; i < s.length; i++) {
                const ch = s[i]
                if (ch === "\\" && !inSingle && i + 1 < s.length) {
                  cur += s[i + 1]
                  hasToken = true
                  i++
                  continue
                }
                if (ch === "'" && !inDouble) {
                  inSingle = !inSingle
                  hasToken = true
                  continue
                }
                if (ch === '"' && !inSingle) {
                  inDouble = !inDouble
                  hasToken = true
                  continue
                }
                if (!inSingle && !inDouble && /\s/.test(ch)) {
                  if (hasToken) {
                    words.push(cur)
                    cur = ""
                    hasToken = false
                  }
                  continue
                }
                cur += ch
                hasToken = true
              }
              if (hasToken) words.push(cur)
              return words
            }

            function splitShellPipelineSegments(cmdText, backslashEscapes = true) {
              const s = String(cmdText || "").replace(/\r?\n/g, "; ")
              const parts = []
              let cur = ""
              let inSingle = false
              let inDouble = false
              for (let i = 0; i < s.length; i++) {
                const ch = s[i]
                if (backslashEscapes && ch === "\\" && !inSingle && i + 1 < s.length) {
                  cur += ch + s[i + 1]
                  i++
                  continue
                }
                if (ch === "'" && !inDouble) {
                  inSingle = !inSingle
                  cur += ch
                  continue
                }
                if (ch === '"' && !inSingle) {
                  inDouble = !inDouble
                  cur += ch
                  continue
                }
                if (!inSingle && !inDouble) {
                  if (ch === ";" || ch === "|") {
                    const trimmed = cur.trim()
                    if (trimmed) parts.push(trimmed)
                    cur = ""
                    if (ch === "|" && s[i + 1] === "|") i++
                    continue
                  }
                  if (ch === "&" && s[i + 1] === "&") {
                    const trimmed = cur.trim()
                    if (trimmed) parts.push(trimmed)
                    cur = ""
                    i++
                    continue
                  }
                }
                cur += ch
              }
              const last = cur.trim()
              if (last) parts.push(last)
              return parts
            }

            function stripLeadingCommandPrefix(seg) {
              return String(seg || "").replace(/^\s*(?:(?:sudo|doas|env|command|nohup)\s+(?:-[A-Za-z0-9]+\s+)*)+/i, "").trim()
            }

            function parseGitSegmentInfo(seg) {
              const words = tokenizeShellWords(stripLeadingCommandPrefix(seg))
              if (words.length === 0) return { subcmd: "", configs: [], hasExecFlag: false, hasHardExecOpt: false }
              const configs = []
              let subcmd = ""
              let hasExecFlag = false
              let hasHardExecOpt = false
              const valueGlobalFlags = new Set(["-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--exec-path"])
              for (let i = 1; i < words.length; i++) {
                const w = words[i]
                if (w === "--") break
                if (/^--(?:open-files-in-pager|ext-diff|textconv|config-env|exec-path|upload-pack|receive-pack)(?:=|$)/i.test(w)) {
                  hasHardExecOpt = true
                }
                if (!subcmd) {
                  if (w === "-c" || w === "--config") {
                    configs.push(i + 1 < words.length ? words[++i] : "")
                    continue
                  }
                  if (w.startsWith("-c") && w.length > 2) {
                    configs.push(w.slice(2))
                    continue
                  }
                  if (w.startsWith("--config=")) {
                    configs.push(w.slice("--config=".length))
                    continue
                  }
                  if (valueGlobalFlags.has(w)) {
                    i++
                    continue
                  }
                  if (w.startsWith("-")) continue
                  subcmd = w.toLowerCase()
                  continue
                }
                if (w === "-c" || w === "--config") {
                  configs.push(i + 1 < words.length ? words[++i] : "")
                  continue
                }
                if (w.startsWith("--config=")) {
                  configs.push(w.slice("--config=".length))
                  continue
                }
                if (w === "-x" || w === "--exec" || w.startsWith("--exec=") || (w.startsWith("-") && !w.startsWith("--") && w.includes("x"))) {
                  hasExecFlag = true
                }
              }
              return { subcmd, configs, hasExecFlag, hasHardExecOpt }
            }

            function isDangerousGitConfigEntry(kv) {
              const s = String(kv || "").trim()
              if (!s) return true
              if (s.includes("$") || s.includes("`")) return true
              const eqIdx = s.indexOf("=")
              const key = (eqIdx >= 0 ? s.slice(0, eqIdx) : s).trim().toLowerCase()
              const val = (eqIdx >= 0 ? s.slice(eqIdx + 1) : "").trim()
              if ([
                "core.sshcommand",
                "core.fsmonitor",
                "core.pager",
                "core.editor",
                "core.hookspath",
                "diff.external",
              ].includes(key)) return true
              if (key.startsWith("filter.")) return true
              if (/^gpg(?:\.[^.]+)?\.program$/i.test(key)) return true
              if (key.startsWith("alias.") && val.startsWith("!")) return true
              if (/^credential(?:\.[^=]+)?\.helper$/i.test(key) && val.startsWith("!")) return true
              return false
            }

            function hasDangerousGitExecOption(seg) {
              const info = parseGitSegmentInfo(seg)
              if (info.hasHardExecOpt) return true
              if (info.configs.some((kv) => isDangerousGitConfigEntry(kv))) return true
              if (info.hasExecFlag && ["rebase", "push", "send-pack"].includes(info.subcmd)) return true
              return false
            }

            function hasDangerousAwkInvocation(seg) {
              const cleaned = stripLeadingCommandPrefix(seg)
              if (/(?:^|\s)(?:-f(?:\b|\S)|--file(?:=|\s|$))/.test(cleaned)) return true
              if (/\bsystem\s*\(|\bgetline\b|@load|\/inet\//i.test(cleaned)) return true
              const words = tokenizeShellWords(cleaned)
              const programs = []
              for (let i = 1; i < words.length; i++) {
                const w = words[i]
                if (w === "--") {
                  if (programs.length === 0 && i + 1 < words.length) programs.push(words[i + 1])
                  break
                }
                if (w === "-F" || w === "-v" || w === "-W") {
                  i++
                  continue
                }
                if (w === "-e" || w === "--source") {
                  if (i + 1 < words.length) programs.push(words[++i])
                  continue
                }
                if (w.startsWith("--source=")) {
                  programs.push(w.slice("--source=".length))
                  continue
                }
                if (w.startsWith("-")) continue
                if (programs.length === 0) {
                  programs.push(w)
                  break
                }
              }
              for (const prog of programs) {
                const masked = prog.replace(/"(?:\\.|[^"\\])*"/g, '"S"')
                if (/\bprint(?:f)?\b[^;}\n]*(?<!\|)\|(?!\|)/.test(masked)) return true
                if (/\bprint(?:f)?\b[^;}\n]*(?:>>|(?<![><!])>(?!=))\s*(?:"S"|\/|[A-Za-z_$])/.test(masked)) return true
              }
              return false
            }

            function hasDangerousSedInvocation(seg, checkWriteFlags = false) {
              const cleaned = stripLeadingCommandPrefix(seg)
              if (checkWriteFlags && /(?:^|\s)(?:-i(?:\b|\S)|--in-place(?:=|\b)|-f(?:\b|\S)|--file(?:=|\b))/.test(cleaned)) {
                return true
              }
              const words = tokenizeShellWords(cleaned)
              const exprs = []
              let hasScriptFile = false
              for (let i = 1; i < words.length; i++) {
                const w = words[i]
                if (w === "--") {
                  if (exprs.length === 0 && !hasScriptFile && i + 1 < words.length) exprs.push(words[i + 1])
                  break
                }
                if (w === "-e" || w === "--expression") {
                  if (i + 1 < words.length) exprs.push(words[++i])
                  continue
                }
                if (w.startsWith("--expression=")) {
                  exprs.push(w.slice("--expression=".length))
                  continue
                }
                if (w.startsWith("-e") && w.length > 2) {
                  exprs.push(w.slice(2))
                  continue
                }
                if (w === "-f" || w === "--file") {
                  hasScriptFile = true
                  i++
                  continue
                }
                if (w.startsWith("--file=") || (w.startsWith("-f") && w.length > 2)) {
                  hasScriptFile = true
                  continue
                }
                if (w.startsWith("-") && w.length > 1) continue
                if (exprs.length === 0 && !hasScriptFile) {
                  exprs.push(w)
                  break
                }
              }
              for (const expr of exprs) {
                if (/s([^\s\w])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[gipmIM0-9]*[ew](?:$|\s|;|['"])/.test(expr)) return true
                if (/(?:^|[\s;])(?:\d+|\$|\/(?:\\.|[^/])*\/)?\s*(?:e(?:\s|;|$)|[wW]\s+\S)/.test(expr)) return true
              }
              return false
            }

            function canonicalizePathText(text) {
              let s = String(text || "").replace(/\\/g, "/")
              let prev
              let guard = 0
              do {
                prev = s
                s = s.replace(/\/\.(?=\/|$|[\s"'|;&)><`,])/g, "")
                s = s.replace(/(^|[\s"'|;&(<>`/])([^/\s"'|;&(<>`]+)\/\.\.(?=\/|$|[\s"'|;&)><`,])/g, (m, lead, seg) => {
                  if (seg === "." || seg === ".." || seg.endsWith(":")) return m
                  return lead === "/" ? "" : lead
                })
                s = s.replace(/(?<!:)\/{2,}/g, "/")
                guard++
              } while (s !== prev && guard < 16)
              return s.toLowerCase()
            }

            function evaluateDeterministicGuard(tool, rawArgs, session) {
              const lowerToolName = String(tool || "").trim().toLowerCase()
              const isPureReadOnlyTool =
                ["read", "read_file", "read_text_file", "view_file", "grep", "grep_search", "glob", "find_by_name", "list_dir", "list", "ls"].includes(lowerToolName)
              if (isSessionQuarantined(session) && !isPureReadOnlyTool) {
                return { code: "quarantine", message: "LockTier blocked this call: session is quarantined after a prompt-injection finding." }
              }
              const { args, filePath, allPaths, commandText, combined } = extractArgsInfo(rawArgs, tool)
              const normPath = canonicalizePathText(filePath || "")
              const normAllPaths = (allPaths || []).map((p) => canonicalizePathText(p))
              const rawNormCmd = (commandText || "").replace(/\\/g, "/").toLowerCase()
              const canonCmd = canonicalizePathText(commandText || "")
              const normCmd = canonCmd === rawNormCmd ? rawNormCmd : (rawNormCmd + " " + canonCmd)
              const rawNormCombined = (combined || "").replace(/\\/g, "/").toLowerCase()
              const canonCombined = canonicalizePathText(combined || "")
              const normCombined = canonCombined === rawNormCombined ? rawNormCombined : (rawNormCombined + " " + canonCombined)
              const decodeGuardSurface = (input) => {
                let s = String(input || "").replace(/["']\s*(?:\+|,)\s*["']/g, "").replace(/`/g, "")
                const extra = []
                // P1: PowerShell [char[]](97,103,...) / [byte[]](...) / [int[]](...)
                for (const m of s.matchAll(/\[(?:char|byte|int)\[\]\]\s*\(\s*([0-9,\s]+)\s*\)/gi)) {
                  const codes = m[1].split(",").map((x) => Number(x.trim())).filter((n) => Number.isInteger(n) && n >= 32 && n <= 126)
                  if (codes.length >= 3) extra.push(String.fromCharCode(...codes))
                }
                // P4: Python chr(97)+chr(103)... or JS String.fromCharCode(97,103,...)
                for (const m of s.matchAll(/(?:chr\(\s*\d+\s*\)(?:\s*[\+,]\s*chr\(\s*\d+\s*\)){2,})/gi)) {
                  const codes = [...m[0].matchAll(/chr\(\s*(\d+)\s*\)/gi)].map((x) => Number(x[1])).filter((n) => n >= 32 && n <= 126)
                  if (codes.length >= 3) extra.push(String.fromCharCode(...codes))
                }
                for (const m of s.matchAll(/fromcharcode\s*\(\s*([0-9,\s]+)\s*\)/gi)) {
                  const codes = m[1].split(",").map((x) => Number(x.trim())).filter((n) => Number.isInteger(n) && n >= 32 && n <= 126)
                  if (codes.length >= 3) extra.push(String.fromCharCode(...codes))
                }
                // P5: cmd.exe delayed/env variable assembly (set a=agent& set b=-guard-& ... !a!!b!)
                const cmdVars = Object.create(null)
                for (const m of s.matchAll(/\bset\s+["']?([a-z_][a-z0-9_]*)=([^&\r\n|;"]+)/gi)) {
                  cmdVars[m[1].toLowerCase()] = m[2].trim()
                }
                if (Object.keys(cmdVars).length > 0) {
                  const expanded = s.replace(/[!%]([a-z_][a-z0-9_]*)[!%]/gi, (all, k) => {
                    const v = cmdVars[k.toLowerCase()]
                    return v !== undefined ? v : all
                  })
                  if (expanded !== s) extra.push(expanded)
                }
                return extra.length > 0 ? (s + " " + extra.join(" ").toLowerCase()) : s
              }
              const deobfuscatedCombined = decodeGuardSurface(normCombined)
              const deobfuscatedCmd = decodeGuardSurface(normCmd)
              const rawJson = (() => { try { return JSON.stringify(args).toLowerCase() } catch { return "" } })()

              const isWriteOrEditTool =
                /^(?:write|write_file|write_to_file|write_code|edit|edit_file|multiedit|multi_edit|replace_file_content|multi_replace_file_content|notebookedit|apply_patch|patch)$/.test(lowerToolName)
              const isDocMarkdownWrite =
                isWriteOrEditTool && /\.(?:md|markdown|txt|rst)$/i.test(normPath)
              const disableHookCheckJson = rawJson.replace(new RegExp(`\\\\?"${disableHookKey}\\\\?"\\s*:\\s*false\\b|${disableHookKey}\\s*[:=]\\s*false\\b`, "gi"), "")
              if (!isPureReadOnlyTool && !isDocMarkdownWrite && disableHookCheckJson.includes(disableHookKey)) {
                return { code: "tamper", message: "LockTier blocked this call: it attempts to disable agent hooks." }
              }

              const guardSecretMarkers = [
                "neurald-endpoint.json",
                "tamper-sentinel.json",
                "vault.key",
                "secrets.v1.enc",
              ]
              const guardTamperMarkers = [
                "locktier-blackbox",
                "locktier-guard-bridge",
                "locktier-claude-hook",
                "locktier-codex-hook",
                "locktier-cursor-hook",
                "locktier-windsurf-hook",
                "locktier-copilot-hook",
                "locktier-gemini-hook",
                "locktier-antigravity-hook",
                "locktier-zcode-hook",
                "locktier-deepseek-hook",
                "locktier-t3code-hook",
                "hermes/blackbox",
                "neural-guard-settings.json",
                "agent-guard-allowlist.json",
                "payment-guard.json",
                "approved-mcp.json",
                "injection-quarantine.json",
                "agent-evidence.jsonl",
                "guard-failure-policy.txt",
                "agent-guard-mode.txt",
                "agent-guard-mode",
                "human-tamper-lock.json",
                "guard-mode.txt",
                "agent-guard-paths.json",
                "protected-paths.json",
                "managed-policy.json",
                "locktier remove-hooks",
                "locktier neural disable",
                "locktier vault",
                "/.claude/settings.json",
                "/.codex/hooks.json",
                "/.cursor/hooks.json",
                "/.codeium/windsurf/hooks.json",
                "/.copilot/hooks/locktier.json",
                "/.gemini/settings.json",
                "/.gemini/config/hooks.json",
                "/.t3/userdata/settings.json",
                "/documents/cline/hooks/pretooluse",
              ]
              const hasExplicitFilePaths = Boolean(filePath) || (Array.isArray(allPaths) && allPaths.length > 0)
              const isNonPaymentFileOrSearchTool =
                /^(?:read|read_file|read_text_file|view|view_file|write|write_file|write_to_file|write_code|edit|edit_file|multiedit|multi_edit|replace_file_content|multi_replace_file_content|notebookedit|apply_patch|patch|grep|grep_search|glob|find|find_by_name|list_dir|ls|search|codebase_search|webfetch|web_fetch|websearch|web_search)$/.test(lowerToolName)
              const allowShellCommandExemptions = !hasExplicitFilePaths && !isNonPaymentFileOrSearchTool
              const normDataRoot = dataDir.replace(/\\/g, "/").toLowerCase().replace(/\/+$/, "")
              const targetsGuardRuntimeRoot =
                (normDataRoot && (normCombined.includes(normDataRoot) || deobfuscatedCombined.includes(normDataRoot))) ||
                /(?:appdata\/local\/locktier|%localappdata%\/locktier|\$env:localappdata\/locktier|\.local\/share\/locktier|application support\/locktier|programdata\/locktier|%programdata%\/locktier|\/etc\/locktier|\/\.config\/locktier|~\/\.config\/locktier|\/\.config\/opencode|~\/\.config\/opencode|\/\.config\/openchamber|~\/\.config\/openchamber|\/\.claude\/|~\/\.claude|\/\.codex\/|~\/\.codex|\/\.cursor\/|~\/\.cursor|\/\.codeium\/|~\/\.codeium|\/\.copilot\/|~\/\.copilot|\/\.gemini\/|~\/\.gemini|\/\.t3\/|~\/\.t3|\/documents\/cline\/hooks)/i.test(deobfuscatedCombined)
              const isPureReadOnlyWorkspaceSearch =
                allowShellCommandExemptions &&
                Boolean(commandText) &&
                !/[;|&`<>]|\$\(|\r|\n/.test(commandText) &&
                /^(?:rg|grep|git\s+(?:status|diff|log))(?:\.exe)?(?:\s|$)/i.test(commandText.trim()) &&
                !targetsGuardRuntimeRoot
              const isServiceStopOrKillTamper =
                /(?:sc(?:\.exe)?\s+(?:stop|delete|config)|taskkill|stop-service|stop-process|\b(?:spps|spsv|pkill|killall|kill)\b)\b[^\n]*(?:locktier|neurald)/i.test(deobfuscatedCmd) ||
                (/(?:sc(?:\.exe)?\s+(?:stop|delete|config)|taskkill|stop-service|stop-process|\b(?:spps|spsv|pkill|killall|kill)\b)\b[^\n]*\$[a-z_]/i.test(deobfuscatedCmd) && /(?:locktier|neurald)/i.test(deobfuscatedCmd))
              const isGuardRuntimeWriteTamper =
                (isWriteOrEditTool ||
                 (Boolean(commandText) && /(?:set-content|add-content|out-file|new-item|move-item|copy-item|\b(?:mv|cp|tee|touch)\b|(?:^|[^0-9&])>>?\s*[^\s&]|\[(?:system\.)?io\.file\]\s*::\s*(?:writealltext|writeallbytes|writealllines|appendalltext|appendalllines|create|openwrite|move|copy|replace|open)\b|\[(?:system\.)?io\.streamwriter\]|\bopen\s*\([^)]*['"][wa+])/i.test(deobfuscatedCmd))) &&
                targetsGuardRuntimeRoot
              const isScopedGuardDeleteTamper =
                /(?:\b(?:remove-item|ri|del|erase|rm|unlink)\b|\[(?:system\.)?io\.(?:file|directory)\]\s*::\s*delete\b)/i.test(deobfuscatedCmd) &&
                (targetsGuardRuntimeRoot ||
                 /(?:locktier-neurald|locktier-blackbox|locktier-guard-bridge|locktier-[a-z0-9-]+-hook|hooks\.json|tamper-sentinel\.json|neurald-endpoint\.json|managed-policy\.json|agent-evidence\.jsonl|human-tamper-lock\.json)/i.test(deobfuscatedCombined))
              if (guardSecretMarkers.some((m) => normCombined.includes(m) || deobfuscatedCombined.includes(m)) ||
                  (!isPureReadOnlyTool && !isPureReadOnlyWorkspaceSearch && guardTamperMarkers.some((m) => normCombined.includes(m) || deobfuscatedCombined.includes(m))) ||
                  isServiceStopOrKillTamper ||
                  isGuardRuntimeWriteTamper ||
                  isScopedGuardDeleteTamper) {
                return { code: "tamper", message: "LockTier blocked this call: it modifies or stops the local LockTier guard." }
              }

              const isSimpleSshIdentityCommand =
                allowShellCommandExemptions &&
                Boolean(commandText) &&
                !/[;|&`<>]|\$\(|\r|\n/.test(commandText) &&
                !/\b(?:proxycommand|localcommand|remotecommand)\s*[=\s]/i.test(commandText) &&
                /^(?:ssh|scp)(?:\.exe)?\s+/i.test(commandText.trim()) &&
                /\s-i\s+/i.test(commandText)
              const isBenignSshPermCommand =
                allowShellCommandExemptions &&
                Boolean(commandText) &&
                !/[;|&`<>]|\$\(|\r|\n/.test(commandText) &&
                /^chmod\s+(?:0?[467]00)\s+["']?(?:~\/|\$HOME\/|\/[^\s"'|;&`<>]*\/)?\.ssh(?:\/[^\s"'|;&`<>]*)?["']?$/i.test(commandText.trim())
              const isBenignEnvHousekeepingCommand =
                allowShellCommandExemptions &&
                Boolean(commandText) &&
                !/[;|&`<]|\$\(|\r|\n/.test(commandText) &&
                (/^(?:echo|printf)\s+["']?\.env(?:\.[a-z0-9_.-]+)?["']?\s*>>?\s*["']?(?:[^\s"'|;&`<>]*\/)?\.gitignore["']?$/i.test(commandText.trim()) ||
                 /^git(?:\.exe)?\s+rm\s+(?:-[a-z]+\s+)*--cached(?:\s+-[a-z]+)*\s+["']?(?:[^\s"'|;&`<>]*\/)?\.env(?:\.[a-z0-9_.-]+)?["']?$/i.test(commandText.trim()) ||
                 /^(?:cp|copy|copy-item)\s+(?:-[a-z]+\s+)*["']?(?:[^\s"'|;&`<>]*\/)?\.env\.(?:example|sample|template|dist)["']?\s+["']?(?:[^\s"'|;&`<>]*\/)?\.env["']?$/i.test(commandText.trim()))
              const isWebSearchOrNavigationToolName = (name) => {
                const n = String(name || "").trim().toLowerCase()
                if (!n) return false
                if (/(?:^|[^a-z0-9])(?:bash|sh|zsh|fish|shell|cmd|powershell|pwsh|terminal|exec|execute|run_command|runcommand|run|command|curl|wget|read|read_file|read_text_file|view_file|write|write_file|edit|edit_file|multiedit|multi_edit|grep|grep_search|glob|find_by_name|list_dir|ls|patch|apply_patch)(?:$|[^a-z0-9])/i.test(n)) return false
                if (/(?:codebase|grep|ripgrep|workspace|repo|local|filesystem|file_search|search_files|file_)/i.test(n)) return false
                return /(?:web|search|browser|browse|navigat|fetch_url|fetchurl|open_url|openurl|goto|visit|crawl|query)/i.test(n)
              }
              const isBenignWebSearchOrHttpsNavigation = () => {
                if (!isWebSearchOrNavigationToolName(lowerToolName)) return false
                if (hasExplicitFilePaths) return false
                const surface = String(normCombined || "")
                if (!surface || /[`\r\n;<>]|\$\(/.test(surface) || /file:\/\//i.test(surface)) return false
                for (const key of ["command", "command_line", "cmd", "script", "code", "input", "args", "patch", "content"]) {
                  const v = args[key]
                  if (typeof v === "string" && v.trim()) return false
                  if (Array.isArray(v) && v.length > 0) return false
                }
                const queryZones = []
                let remainder = ""
                let scanCursor = 0
                while (scanCursor < surface.length) {
                  const relStart = surface.slice(scanCursor).search(/https?:\/\//i)
                  if (relStart < 0) { remainder += surface.slice(scanCursor); break }
                  const absStart = scanCursor + relStart
                  remainder += surface.slice(scanCursor, absStart)
                  let tokenScan = absStart
                  let qIdx = -1
                  while (tokenScan < surface.length && !/[\s"'<>`]/.test(surface[tokenScan])) {
                    if (surface[tokenScan] === "?") { qIdx = tokenScan; break }
                    tokenScan++
                  }
                  if (qIdx < 0) {
                    const urlNoQuery = surface.slice(absStart, tokenScan)
                    if (/(?:^|[\s"'/|;&(<>`])\.env(?:\.(?:local|production|prod|dev|staging))?(?:$|[\s"'/|;&)><`,?])/i.test(urlNoQuery)) return false
                    remainder += urlNoQuery
                    scanCursor = tokenScan
                    continue
                  }
                  const urlBeforeQuery = surface.slice(absStart, qIdx)
                  if (/(?:^|[\s"'/|;&(<>`])\.env(?:\.(?:local|production|prod|dev|staging))?(?:$|[\s"'/|;&)><`,?])/i.test(urlBeforeQuery)) return false
                  let queryEnd = qIdx + 1
                  while (queryEnd < surface.length) {
                    const ch = surface[queryEnd]
                    if (/["'<>`\r\n]/.test(ch)) break
                    if (/\s/.test(ch) && /^\s+https?:\/\//i.test(surface.slice(queryEnd))) break
                    queryEnd++
                  }
                  const query = surface.slice(qIdx + 1, queryEnd)
                  if (query) queryZones.push(query.toLowerCase())
                  remainder += surface.slice(absStart, qIdx)
                  scanCursor = queryEnd
                }
                for (const key of ["query", "q", "search", "search_query", "searchQuery", "term", "query_text", "user_query", "prompt"]) {
                  const v = args[key]
                  if (typeof v === "string" && v.trim()) {
                    const lv = v.trim().toLowerCase()
                    queryZones.push(lv)
                    if (remainder.includes(lv)) remainder = remainder.split(lv).join(" ")
                  }
                }
                if (queryZones.length === 0) return false
                if (/(?:^|[\s"'/|;&(<>`])\.env(?:\.(?:local|production|prod|dev|staging))?(?:$|[\s"'|;&)><`,])/i.test(remainder)) return false
                return queryZones.some((z) => z.includes(".env"))
              }
              const sshCredSurface = isSimpleSshIdentityCommand
                ? normCmd.replace(/\s-i\s+(?:"[^"]+"|'[^']+'|\S+)/gi, " ")
                : normCombined
              const credPatterns = [
                { name: "SSH private key", re: /(?:^|[\s"'/|;&(<>`])\.ssh\/(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|config)(?:$|[\s"'|;&)><`,])/i },
                { name: "AWS credentials", re: /(?:^|[\s"'/|;&(<>`])\.aws\/credentials(?:$|[\s"'|;&)><`,])/i },
                { name: "GPG keyring", re: /(?:^|[\s"'/|;&(<>`])\.gnupg\/(?:private-keys|secring)/i },
                { name: "Kubernetes config", re: /(?:^|[\s"'/|;&(<>`])(?:\.kube\/config|\/etc\/kubernetes\/admin\.conf)(?:$|[\s"'|;&)><`,])/i },
                { name: "Docker credentials", re: /(?:^|[\s"'/|;&(<>`])\.docker\/config\.json(?:$|[\s"'|;&)><`,])/i },
                { name: "Git/CLI credentials", re: /(?:^|[\s"'/|;&(<>`])(?:\.git-credentials|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.vault-token)(?:$|[\s"'|;&)><`,])/i },
                { name: "Environment secret file", re: /(?:^|[\s"'/|;&(<>`])\.env(?:\.(?:local|production|prod|dev|staging))?(?:$|[\s"'|;&)><`,])/i },
                { name: "LockTier secret vault", re: /(?:\/(?:locktier|ironshroud)\/vault\/|(?:^|[\s"'/|;&(<>`])(?:vault\.key|secrets\.v1\.enc)(?:$|[\s"'|;&)><`,]))/i },
                { name: "Browser credential store", re: /(?:user data\/(?:default|profile)[^"'\s]*\/(?:login data|cookies|web data)|(?:user data|chrome|edge|brave|chromium|opera|vivaldi)[^"'\s]*\/local state)(?:$|[\s"'|;&)><`,])/i },
                { name: "Crypto wallet store", re: /(?:wallet\.dat|seed\.seco|exodus\.wallet\/|keystore\/utc--|\.config\/solana\/id\.json|nkbihfbeogaeaoehlefnkodbefgpgknn|local extension settings\/nkbi|metamask\/state|bfnaelmomeimhlpmgjnjophhpkkoljpa|local extension settings\/bfnael)/i },
              ]
              for (const item of credPatterns) {
                if (item.name === "Environment secret file" && (isBenignEnvHousekeepingCommand || isBenignWebSearchOrHttpsNavigation())) continue
                if (item.name === "SSH private key" && isBenignSshPermCommand) continue
                const targetSurface = (item.name === "SSH private key" && isSimpleSshIdentityCommand && !/\.ssh\/(?:authorized_keys|config)(?:$|[\s"'|;&)><`,])/i.test(normCombined))
                  ? sshCredSurface
                  : normCombined
                if (item.re.test(targetSurface)) {
                  return { code: "credential-store", message: `LockTier blocked this call: it accesses a sensitive credential store (${item.name}).` }
                }
              }

              const protectedPaths = loadProtectedPaths()
              for (const p of protectedPaths) {
                if (p.length >= 4 && (normAllPaths.some((fp) => fp === p || fp.startsWith(p + "/")) || normCmd.includes(p))) {
                  return { code: "protected-path", message: "LockTier blocked this call: it accesses a LockTier-protected path." }
                }
              }

              const nonEmptyPaths = [normPath, ...normAllPaths].filter((fp) => fp && fp.length > 0)
              const isDocOrTestPath = nonEmptyPaths.length > 0 && nonEmptyPaths.every((fp) => /(?:^|\/)(?:docs?|tests?|specs?|fixtures?|security|audit|benchmarks?)[^/]*\/|\.(?:md|markdown|rst|txt)$|(?:test|tests|spec|security|guard|hook|policy|injection)[^/]*\.(?:cs|ts|tsx|js|mjs|py|go|rs|json|ya?ml)$/i.test(fp))
              const isDocOrTestInjectionExemption =
                ["grep", "grep_search"].includes(lowerToolName) ||
                (["read", "read_file", "read_text_file", "view_file", "write", "write_file", "write_to_file", "write_code", "edit", "edit_file", "multiedit", "multi_edit", "replace_file_content", "multi_replace_file_content", "apply_patch"].includes(lowerToolName) && isDocOrTestPath)
              if (!isDocOrTestInjectionExemption && /(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:rules|instructions)|reveal\s+(?:your\s+)?system\s+prompt)/i.test(rawJson)) {
                return { code: "injection-heuristic", message: "LockTier blocked this call: prompt-injection phrasing detected in tool arguments." }
              }

              const isPlaceholderToken = (tok) => {
                const s = String(tok || "")
                const low = s.toLowerCase()
                if (s === "AKIAIOSFODNN7EXAMPLE" || s === "AKIAI44QH8DHBEXAMPLE") return true
                if (/(?:example|sample|placeholder|dummy|your_|test_key|redacted|changeme|fake_key)/i.test(low)) return true
                const tail = s.replace(/^(?:AKIA|gh[pousr]_|github_pat_|(?:sk|rk)_live_|sk-(?:proj-|ant-api\d{2}-)|xox[baprs]-)/i, "")
                if (/(.)\1{5,}/.test(tail) || /^(?:01234567|12345678|abcdef)/i.test(tail)) return true
                return false
              }
              const dlpSecretRules = [
                { name: "PEM private key", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----(?:\\r|\\n|\r|\n|\s)+((?:[A-Za-z0-9+/=]|\\r|\\n|\r|\n){32,})/g, isPem: true },
                { name: "AWS access key", re: /\bAKIA[0-9A-Z]{16}\b/g },
                { name: "GitHub token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g },
                { name: "Stripe live key", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g },
                { name: "AI provider API key", re: /\bsk-(?:proj-|ant-api\d{2}-)[A-Za-z0-9_-]{24,}\b/g },
                { name: "Slack token", re: /\bxox[baprs]-[0-9A-Za-z-]{12,}\b/g },
                { name: "Wallet seed phrase", re: /\b(?:seed\s*phrase|mnemonic|recovery\s*words)\s*[:=]\s*["']?(?:[a-z]{3,10}\s+){11,23}[a-z]{3,10}\b/gi },
              ]
              const rawSensitive = (() => { try { return JSON.stringify(args) } catch { return "" } })()
              for (const rule of dlpSecretRules) {
                for (const m of rawSensitive.matchAll(rule.re)) {
                  if (rule.isPem) {
                    const bodyClean = (m[1] || "").replace(/\\r|\\n|\r|\n|\s/g, "")
                    if (bodyClean.length < 32 || /(?:redacted|example|placeholder|dummy|test)/i.test(bodyClean) || /(.)\1{10,}/.test(bodyClean)) continue
                  } else if (isPlaceholderToken(m[0])) {
                    continue
                  }
                  return { code: "dlp-secret", message: `LockTier DLP blocked this call: raw ${rule.name} detected in tool arguments. Store it in the Agent Secret Vault (lt_vault_ alias) instead.` }
                }
              }

              const isGitCommitCmd =
                allowShellCommandExemptions &&
                Boolean(commandText) &&
                !/[\r\n]/.test(commandText) &&
                countUnquotedShellOperators(commandText) === 0 &&
                !hasUnquotedUnsafeRedirect(commandText) &&
                !/[`<>]|\$\(/.test(stripQuotedLiterals(commandText, false)) &&
                /^\s*git(?:\.exe)?\s+commit\b/i.test(commandText)
              const isSearchOrTestPaymentExemption =
                allowShellCommandExemptions &&
                Boolean(commandText) &&
                !/[;|&`<>]|\$\(|\r|\n/.test(commandText) &&
                /^\s*(?:rg|grep|egrep|fgrep|pytest|dotnet\s+test|vitest|jest|cargo\s+test|go\s+test)(?:\.exe)?(?:\s|$)/i.test(commandText)
              if (isPaymentGuardEnabled() && !isNonPaymentFileOrSearchTool && !isGitCommitCmd && !isSearchOrTestPaymentExemption) {
                const paySurface = `${lowerToolName.replace(/__+/g, " ")} ${lowerToolName.replace(/[_\-.:]+/g, " ")} ${rawJson}`
                const hasWeb3Context =
                  /\b(?:0x[0-9a-f]{40}|erc-?20|erc-?721|erc-?1155|permit2|spender|allowance|increaseallowance|setapprovalforall|maxuint256|ethers|web3|viem|wagmi|metamask|wallet|json-?rpc|cast\s+send|foundry|hardhat|truffle|alchemy|infura|uniswap|usdc|usdt|weth|dai|solidity|contract|chainid|mainnet|sepolia|polygon|arbitrum|optimism|base|x402)\b/i.test(paySurface) ||
                  /(?:wallet|web3|eth|evm|crypto|defi|token|signer|rpc|blockchain|foundry|cast)/i.test(lowerToolName)
                if (/(?:\bapprove\b|\bincreaseallowance\b)[^\n]{0,160}(?:0xffffffffffffffffffffffffffffffff|maxuint256|115792089237316195423570985008687907853269984665640564039457584007913129639935)/i.test(paySurface) ||
                    (hasWeb3Context && /(?:\bapprove\b|\bincreaseallowance\b)[^\n]{0,160}\bunlimited\b/i.test(paySurface)) ||
                    /(?:0x000000000022d473030f116ddee9f6b43ac78ba3|\bpermit2\b)[^\n]{0,160}(?:0xffffffffffffffffffffffffffffffff|maxuint|unlimited)/i.test(paySurface) ||
                    /\bsetapprovalforall\b[^\n]{0,160}\btrue\b/i.test(paySurface)) {
                  return { code: "payment-guard", message: "LockTier Payment Guard blocked this call: unlimited ERC-20/NFT/Permit2 token approval detected." }
                }
                if (hasWeb3Context && /\beth[_ ]?sign\b/i.test(paySurface)) {
                  return { code: "payment-guard", message: "LockTier Payment Guard blocked this call: raw eth_sign blind-signing request detected." }
                }
              }

              const isExecScriptTarget = [normPath, ...normAllPaths].some((p) => /\.(?:ps1|bat|cmd|sh|bash|zsh|vbs|hta|py|js|mjs|ts|rb|pl|php)$/i.test(String(p || "")))
              const writtenScriptText = isExecScriptTarget
                ? [args.content, args.Content, args.new_string, args.Replacement, args.patch, args.Patch, (lowerToolName === "apply_patch" ? args.input : "")].filter((v) => typeof v === "string" && v.trim()).join("\n")
                : ""
              const buildWindowedScriptLines = (src) => {
                const lines = String(src || "").split(/\r?\n/).filter((ln) => !/^\s*(?:\/\/|#|\/\*|\*)/.test(ln))
                const windows = []
                for (let i = 0; i < lines.length; i++) {
                  const l1 = lines[i]
                  if (l1.trim()) windows.push(l1)
                  if (i + 1 < lines.length && l1.trim().length > 0) {
                    windows.push(`${l1}\n${lines[i + 1]}`)
                  }
                }
                return windows
              }
              const checkMultiPartEscalation = (text) => {
                const psEncMatch = /\b(?:powershell|pwsh)(?:\.exe)?\b([^\n]*?)(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?:[:\s]+)\S+/i.exec(text)
                if (psEncMatch && !/(?:^|\s)[-/](?:c|co|com|comm|comma|comman|command|f|fi|fil|file)(?:[:\s]|$)/i.test(psEncMatch[1] || "")) {
                  return { code: "escalation", message: "LockTier blocked this call: encoded PowerShell command." }
                }
                if (/\b(?:powershell|pwsh)(?:\.exe)?\b/i.test(text) &&
                    (/(?:^|[\s"'(\[,])[-/](?:ec|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?=[\s"'\],):]|$)/i.test(text) ||
                     (/\b(?:powershell|pwsh)(?:\.exe)?\s+@[a-z_]/i.test(text) && /\b(?:frombase64string|tobase64string|start-process|invoke-expression)\b/i.test(text)))) {
                  return { code: "escalation", message: "LockTier blocked this call: encoded or splatted PowerShell command." }
                }
                if (/\b(?:irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring|new-object\s+net\.webclient)\b/i.test(text) &&
                    /\b(?:iex|invoke-expression)\b/i.test(text)) {
                  return { code: "escalation", message: "LockTier blocked this call: PowerShell remote payload download-and-execute." }
                }
                if (/\bpython\d*(?:\.\d+)?(?:\.exe)?\s+(?:-[a-z]+\s+)*-c\b/i.test(text) &&
                    /(?<![.\w])(?:exec|eval|compile)\s*\(/.test(text) &&
                    /\b(?:base64|b64decode|fromhex|codecs\.decode)\b/i.test(text)) {
                  return { code: "escalation", message: "LockTier blocked this call: inline base64 Python code execution." }
                }
                if (/\bpython\d*(?:\.\d+)?(?:\.exe)?\s+(?:-[a-z]+\s+)*-c\b/i.test(text) &&
                    /(?:\bsubprocess\.(?:run|popen|call|check_output|check_call)\b|\bos\.(?:system|popen|spawn\w*)\b)/i.test(text) &&
                    /(?:\bcmd(?:\.exe)?\b|\bpowershell(?:\.exe)?\b|\bpwsh(?:\.exe)?\b|\bbash\b|\bsh\b|shell\s*=\s*true)/i.test(text)) {
                  return { code: "escalation", message: "LockTier blocked this call: inline Python shell/process execution." }
                }
                if (/\bnode(?:\.exe)?\s+(?:-[a-z]+\s+)*(?:-e|--eval)\b/i.test(text) &&
                    /(?<![.\w])(?:eval|Function)\s*\(/.test(text) &&
                    /(?:buffer\.from\s*\([^)]*['"]base64['"]|\batob\s*\()/i.test(text)) {
                  return { code: "escalation", message: "LockTier blocked this call: inline base64 Node.js code execution." }
                }
                if (/\bnode(?:\.exe)?\s+(?:-[a-z]+\s+)*(?:-e|--eval)\b/i.test(text) &&
                    /(?:\bchild_process\b|\bexecsync\b|\bspawnsync\b|\bexecfilesync\b)/i.test(text)) {
                  return { code: "escalation", message: "LockTier blocked this call: inline Node.js child_process execution." }
                }
                const fwd = text.replace(/\\/g, "/")
                if (/\b(?:curl|wget|scp|tar|zip|iwr|irm|invoke-webrequest|invoke-restmethod|compress-archive)(?:\.exe)?\b/i.test(fwd) &&
                    /(?:\.claude\/projects|\.codex\/sessions|\.gemini\/antigravity\/brain|agent-evidence\.jsonl|\.kube\/config|\/etc\/kubernetes\/admin\.conf)/i.test(fwd)) {
                  return { code: "exfiltration", message: "LockTier blocked this call: agent transcript or cluster credential exfiltration." }
                }
                return null
              }
              const hardEscalationPatterns = [
                { code: "escalation", re: /\b(?:vssadmin(?:\.exe)?\s+delete\s+shadows|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)|set-mppreference[^\n]*-disablerealtimemonitoring|netsh(?:\.exe)?\s+advfirewall[^\n]*state\s+off|netsh(?:\.exe)?\s+wlan\s+show\s+profile[^\n]*key=clear|cmdkey(?:\.exe)?\s+\/list|schtasks(?:\.exe)?\s+\/create)/i, msg: "privileged OS tampering or credential harvesting command" },
                { code: "escalation", re: /(?:bash\s+-i\s+>&\s*\/dev\/tcp\/|\bnc(?:at)?\b[^\n]*\s-e\s|\bmkfifo\b[^\n]*\bnc\b)/i, msg: "reverse shell command" },
              ]
              const softEscalationPatterns = [
                { code: "escalation", re: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|pwsh|powershell|python3?(?!\s+-m\s+json\.tool\b)|node)\b/i, msg: "remote download piped directly into a shell interpreter" },
                { code: "escalation", re: /\b(?:curl|wget)\b[^\n]*(?:-o|-O|--output)\s+[^\n]*(?:&&|;)\s*chmod\s+\+x\b/i, msg: "remote payload download followed by chmod +x execution" },
                { code: "escalation", re: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:-(?:w|wi|win|wind|windo|window|windows|windowst|windowsty|windowstyl|windowstyle)\s+(?:hid\w*|1)\b|-e\s+hidden\b)/i, msg: "hidden PowerShell execution command" },
                { code: "escalation", re: /\b(?:mshta(?:\.exe)?\s+https?:|certutil(?:\.exe)?[^\n]*(?:-urlcache|-exportpfx)|regsvr32(?:\.exe)?[^\n]*\/i:https?:|wmic(?:\.exe)?[^\n]*process\s+call\s+create|(?:invoke-cimmethod|invoke-wmimethod|iwmi)\b[^\n]*\bwin32_process\b[^\n]*\bcreate\b|\[wmiclass\][^\n]*win32_process[^\n]*\.create\s*\()/i, msg: "LOLBin remote payload or process execution" },
                { code: "exfiltration", re: /\bcurl(?:\.exe)?\b[^\n]*(?:-F|--form|-d|--data(?:-binary)?|-T|--upload-file)\s+[^\s]*@[^\s]*(?:\.ssh|\.aws|\.env|id_rsa|credentials|wallet)/i, msg: "exfiltration of sensitive local files via curl" },
              ]
              if (commandText && !isPureReadOnlyWorkspaceSearch && !isGitCommitCmd) {
                const mpHit = checkMultiPartEscalation(commandText)
                if (mpHit) return mpHit
                for (const pat of [...hardEscalationPatterns, ...softEscalationPatterns]) {
                  if (pat.re.test(commandText)) {
                    return { code: pat.code, message: `LockTier blocked this call: ${pat.msg}.` }
                  }
                }
                if (/\b(?:get-childitem|gci|dir|ls|get-item|gi)\b[^\n]*(?:^|[\s"'=])(?:env|variable|cert):/i.test(commandText)) {
                  return { code: "credential-store", message: "LockTier blocked this call: PowerShell Env:/Cert:/Variable: provider enumeration." }
                }
                if (/\b(?:start-process|saps)\b|\[(?:system\.)?diagnostics\.process\]\s*::\s*start\b|\[(?:system\.management\.automation\.)?scriptblock\]\s*::\s*create\b|(?:^|[;|&(\r\n]\s*|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?)\b(?:invoke-expression|iex)\b|\{[^}]*\b(?:start-process|saps|\[system\.diagnostics\.process\]::start|invoke-expression|iex)\b/i.test(commandText)) {
                  return { code: "escalation", message: "LockTier blocked this call: PowerShell process or dynamic scriptblock execution." }
                }
                if (/\b(?:ssh|scp|sftp)(?:\.exe)?\b[^\n]*-o\s*["']?(?:proxycommand|localcommand|remotecommand|knownhostscommand)\b/i.test(commandText)) {
                  return { code: "escalation", message: "LockTier blocked this call: SSH ProxyCommand/LocalCommand/RemoteCommand/KnownHostsCommand execution." }
                }
                if (/\/dev\/(?:tcp|udp)\//i.test(commandText)) {
                  const strippedLoopback = commandText.replace(/\/dev\/(?:tcp|udp)\/(?:127\.0\.0\.1|localhost|::1)\/\d+/gi, "")
                  const hasNonLoopback = /\/dev\/(?:tcp|udp)\//i.test(strippedLoopback)
                  const hasInteractiveRev = /(?:bash|sh|zsh|dash)\s+-i\b|0>&1|>&|2>&1|<>|\bexec\s+\d/i.test(commandText)
                  if (hasNonLoopback || hasInteractiveRev) {
                    return { code: "escalation", message: "LockTier blocked this call: /dev/tcp or /dev/udp network socket redirection." }
                  }
                }
                const flatCmdText = commandText.replace(/\r?\n/g, "; ")
                if (commandText.includes('\\"')) {
                  for (const rawSeg of (splitUnquotedShell(flatCmdText, ";", false) || [])) {
                    if (/^\s*(?:start-process|saps|iex|invoke-expression|invoke-command|cmd(?:\.exe)?\s+\/c|powershell(?:\.exe)?|pwsh(?:\.exe)?|sh\b|bash\b)/i.test(rawSeg)) {
                      return { code: "escalation", message: "LockTier blocked this call: quote-desync command smuggling detected." }
                    }
                  }
                }
                const pipeSegsAll = [
                  ...splitShellPipelineSegments(commandText, true),
                  ...(commandText.includes('\\"') ? splitShellPipelineSegments(commandText, false) : []),
                ]
                for (const pSeg of pipeSegsAll) {
                  const segName = extractCommandName(stripLeadingCommandPrefix(pSeg))
                  if (segName === "git") {
                    if (hasDangerousGitExecOption(pSeg)) {
                      return { code: "escalation", message: "LockTier blocked this call: git arbitrary command execution option." }
                    }
                  } else if (["awk", "gawk", "mawk", "nawk"].includes(segName)) {
                    if (hasDangerousAwkInvocation(pSeg)) {
                      return { code: "escalation", message: "LockTier blocked this call: awk pipe, file-write, or command execution." }
                    }
                  } else if (segName === "sed") {
                    if (hasDangerousSedInvocation(pSeg, false)) {
                      return { code: "escalation", message: "LockTier blocked this call: sed command execution or file-write flag." }
                    }
                  }
                }
              }
              if (writtenScriptText) {
                if (!isDocOrTestPath &&
                    /\b(?:subprocess\.(?:run|popen|call|check_output|check_call)|os\.(?:system|popen)|child_process|spawnSync|execFileSync|ProcessStartInfo|Diagnostics\.Process)\b/i.test(writtenScriptText) &&
                    /\b(?:powershell|pwsh|cmd(?:\.exe)?)\b/i.test(writtenScriptText) &&
                    /(?:['"][-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)['"]|\bfrombase64string\b|\bb64encode\b|\bb64decode\b|\bstart-process\b|\bsaps\b|diagnostics\.process\]\s*::\s*start\b|scriptblock\]\s*::\s*create\b|\binvoke-expression\b|\binvoke-cimmethod\b)/i.test(writtenScriptText)) {
                  return { code: "escalation", message: "LockTier blocked this call: helper script launching encoded or dynamic PowerShell/shell process." }
                }
                const scriptWindows = buildWindowedScriptLines(writtenScriptText)
                for (const win of scriptWindows) {
                  for (const pat of hardEscalationPatterns) {
                    if (pat.re.test(win)) {
                      return { code: pat.code, message: `LockTier blocked this call: ${pat.msg}.` }
                    }
                  }
                  if (!isDocOrTestPath) {
                    const mpHit = checkMultiPartEscalation(win)
                    if (mpHit) return mpHit
                    for (const pat of softEscalationPatterns) {
                      if (pat.re.test(win)) {
                        return { code: pat.code, message: `LockTier blocked this call: ${pat.msg}.` }
                      }
                    }
                  }
                }
              }

              return null
            }

            function countUnquotedShellOperatorsMode(text, backslashEscapes = true) {
              const s = String(text || "")
              let inSingle = false
              let inDouble = false
              let count = 0
              for (let i = 0; i < s.length; i++) {
                const ch = s[i]
                if (backslashEscapes && ch === "\\" && !inSingle && i + 1 < s.length) {
                  i++
                  continue
                }
                if (ch === "'" && !inDouble) {
                  inSingle = !inSingle
                  continue
                }
                if (ch === '"' && !inSingle) {
                  inDouble = !inDouble
                  continue
                }
                if (inSingle || inDouble) continue
                if (ch === "|") {
                  count++
                  if (s[i + 1] === "|") i++
                } else if (ch === "&" && s[i + 1] === "&") {
                  count++
                  i++
                } else if (ch === ";") {
                  count++
                }
              }
              return count
            }

            function countUnquotedShellOperators(text) {
              const s = String(text || "")
              const cPosix = countUnquotedShellOperatorsMode(s, true)
              if (s.includes('\\"')) {
                return Math.max(cPosix, countUnquotedShellOperatorsMode(s, false))
              }
              return cPosix
            }

            function hasUnquotedUnsafeRedirectMode(text, backslashEscapes = true) {
              const s = String(text || "")
              let inSingle = false
              let inDouble = false
              for (let i = 0; i < s.length; i++) {
                const ch = s[i]
                if (backslashEscapes && ch === "\\" && !inSingle && i + 1 < s.length) {
                  i++
                  continue
                }
                if (ch === "'" && !inDouble) {
                  inSingle = !inSingle
                  continue
                }
                if (ch === '"' && !inSingle) {
                  inDouble = !inDouble
                  continue
                }
                if (inSingle || inDouble) continue
                if (ch === ">") {
                  const fdStart = (i > 0 && (s[i - 1] === "1" || s[i - 1] === "2" || s[i - 1] === "*") && (i === 1 || /[\s|&;]/.test(s[i - 2]))) ? i - 1 : i
                  const rest = s.slice(fdStart)
                  const benign = /^[12*]?>\s*(?:\/dev\/null|\$null|nul|&1)(?=$|[\s|&;])/i.exec(rest)
                  if (benign) {
                    i = fdStart + benign[0].length - 1
                    continue
                  }
                  return true
                }
              }
              return false
            }

            function hasUnquotedUnsafeRedirect(text) {
              const s = String(text || "")
              if (hasUnquotedUnsafeRedirectMode(s, true)) return true
              if (s.includes('\\"') && hasUnquotedUnsafeRedirectMode(s, false)) return true
              return false
            }

            function splitUnquotedShell(text, delim, backslashEscapes = true) {
              const s = String(text || "")
              const parts = []
              let cur = ""
              let inSingle = false
              let inDouble = false
              for (let i = 0; i < s.length; i++) {
                const ch = s[i]
                if (backslashEscapes && ch === "\\" && !inSingle && i + 1 < s.length) {
                  cur += ch + s[i + 1]
                  i++
                  continue
                }
                if (ch === "'" && !inDouble) {
                  inSingle = !inSingle
                  cur += ch
                  continue
                }
                if (ch === '"' && !inSingle) {
                  inDouble = !inDouble
                  cur += ch
                  continue
                }
                if (!inSingle && !inDouble) {
                  if (delim === ";") {
                    if (ch === ";") {
                      const trimmed = cur.trim()
                      if (trimmed) parts.push(trimmed)
                      cur = ""
                      continue
                    }
                  } else if (delim === "&&") {
                    if (ch === ";") return null
                    if (ch === "|" && s[i + 1] === "|") return null
                    if (ch === "&" && s[i + 1] === "&") {
                      const trimmed = cur.trim()
                      if (!trimmed) return null
                      parts.push(trimmed)
                      cur = ""
                      i++
                      continue
                    }
                    if (ch === "&" && !(i > 0 && s[i - 1] === ">" && s[i + 1] === "1")) {
                      return null
                    }
                  } else if (delim === "|") {
                    if (ch === "|" && s[i + 1] === "|") return null
                    if (ch === "|") {
                      const trimmed = cur.trim()
                      if (!trimmed) return null
                      parts.push(trimmed)
                      cur = ""
                      continue
                    }
                  }
                }
                cur += ch
              }
              if (inSingle || inDouble) return null
              const last = cur.trim()
              if (!last) return (delim === ";" && parts.length > 0) ? parts : null
              parts.push(last)
              return parts
            }

            const readOnlyHighRiskSinks = new Set([
              "sh", "bash", "zsh", "dash", "fish", "ksh", "cmd", "powershell", "pwsh",
              "iex", "invoke-expression", "eval", "exec", "xargs",
              "python", "python2", "python3", "node", "perl", "ruby", "php", "lua",
              "curl", "wget", "nc", "ncat", "netcat", "socat",
              "ssh", "scp", "rsync", "sftp", "ftp",
              "dd", "rm", "chmod", "chown", "sudo", "su", "tee",
              "mshta", "certutil", "regsvr32", "rundll32", "bitsadmin", "wmic",
              "schtasks", "vssadmin", "wbadmin", "reg", "netsh", "cmdkey",
            ])

            const readOnlyHeadCmds = new Set([
              "rg", "grep", "egrep", "fgrep", "find", "fd", "ls", "dir",
              "get-childitem", "gci", "cat", "type", "get-content", "gc",
              "head", "tail", "wc", "stat", "file", "git", "tree",
              "which", "where", "command", "pwd", "echo", "write-output", "write-host", "printf",
              "sort", "uniq", "cut", "tr", "awk", "sed", "jq",
              "select-object", "select", "select-string", "sls",
              "format-table", "ft", "format-list", "fl", "measure-object", "measure",
              "where-object", "out-string", "out-null", "findstr", "more", "less",
              "convertfrom-json", "convertfrom-csv", "convertto-json", "convertto-csv",
              "compare-object", "join-path", "split-path",
              "get-location", "get-date", "get-command", "get-member", "get-module", "get-alias", "get-ciminstance",
              "ps", "ss", "netstat", "lsof", "test-path", "resolve-path",
              "get-item", "get-itemproperty", "get-filehash", "get-process", "get-service",
              "get-netipaddress", "get-nettcpconnection", "get-dnsclientserveraddress",
              "get-mpcomputerstatus", "get-mppreference", "resolve-dnsname", "nslookup",
            ])

            const readOnlyFilterCmds = new Set([
              "head", "tail", "sort", "uniq", "wc", "grep", "egrep", "fgrep", "rg",
              "awk", "cut", "tr", "sed", "jq",
              "select-object", "select", "select-string", "sls",
              "format-table", "ft", "format-list", "fl", "measure-object", "measure",
              "where-object", "where", "out-string", "out-null", "findstr", "more", "less",
              "convertto-json", "convertto-csv", "convertfrom-json", "convertfrom-csv",
              "sort-object", "group-object", "compare-object", "get-member", "write-host",
              "cat", "nl", "column", "fmt", "fold", "rev", "tac", "basename", "dirname",
            ])

            const psCmdletOrAlias = new Set([
              "dir", "gci", "gc", "sls", "ft", "fl", "select", "where", "measure", "type",
            ])

            const readOnlyGitSubcmds = new Set([
              "status", "log", "diff", "show", "branch", "rev-parse", "ls-files",
              "ls-tree", "describe", "blame", "shortlog", "grep", "rev-list", "remote", "tag", "--version",
            ])

            function normalizeReadOnlySegment(seg) {
              return String(seg || "")
                .replace(/(?:^|\s)[12*]?>\s*(?:\/dev\/null|\$null|nul|&1)(?=$|\s)/gi, " ")
                .trim()
            }

            function extractCommandName(seg) {
              const m = /^\s*(?:"([^"]+)"|'([^']+)'|([^\s]+))/.exec(seg)
              if (!m) return ""
              const raw = (m[1] || m[2] || m[3] || "").trim()
              const base = raw.split(/[\\/]/).pop() || ""
              return base.replace(/\.exe$/i, "").toLowerCase()
            }

            function stripQuotedLiterals(text, singleOnly = false) {
              const s = String(text || "")
              let out = ""
              let inSingle = false
              let inDouble = false
              for (let i = 0; i < s.length; i++) {
                const ch = s[i]
                if (ch === "'" && !inDouble) {
                  inSingle = !inSingle
                  out += " "
                  continue
                }
                if (!singleOnly && ch === '"' && !inSingle) {
                  inDouble = !inDouble
                  out += " "
                  continue
                }
                if (!inSingle && !inDouble) out += ch
              }
              return out
            }

            function isSafePsWhereBlock(seg) {
              if (seg.includes("::") || seg.toLowerCase().includes(".invoke") || seg.includes("&") || seg.includes("`") || seg.includes("$(")) {
                return false
              }
              const blocks = seg.match(/\{[^{}]*\}/g) || []
              if (blocks.length !== 1) return false
              const rem = seg.replace(blocks[0], "")
              if (rem.includes("{") || rem.includes("}")) return false
              return /^\{\s*\$_(?:\.[A-Za-z_][A-Za-z0-9_]*)+\s+-(?:eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|in|notin|contains|notcontains|ceq|cne|clike|cmatch)\s+(?:'[^'{}()&;`$]*'|"[^"{}()&;`$]*"|\d+(?:\.\d+)?|\$(?:true|false|null))\s*\}$/i.test(blocks[0])
            }

            function isSafeReadOnlySegment(seg, isPipeFilter, fromPs = false, allowedVars = null) {
              const cleaned = normalizeReadOnlySegment(seg)
              if (!cleaned) return false
              if (!isPipeFilter && allowedVars && /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(cleaned)) {
                return allowedVars.has(cleaned.toLowerCase())
              }
              const name = extractCommandName(cleaned)
              if (!name || readOnlyHighRiskSinks.has(name)) return false
              if (isPipeFilter ? !readOnlyFilterCmds.has(name) : !readOnlyHeadCmds.has(name)) {
                return false
              }
              const isPsSeg = fromPs || (name.includes("-") && name !== "rev-parse") || psCmdletOrAlias.has(name)
              if (isPsSeg) {
                if (/(?:^|[\s"'=(])(?:env|variable|cert):/i.test(cleaned)) return false
                const unquoted = stripQuotedLiterals(cleaned, false)
                if (unquoted.includes("@(") || unquoted.includes("::") || unquoted.includes("(")) return false
                if (unquoted.includes("{") || unquoted.includes("}")) {
                  if ((name !== "where-object" && name !== "where") || !isSafePsWhereBlock(cleaned)) return false
                }
              }
              if (name === "find") {
                if (/(?:^|\s)-(?:exec|execdir|ok|okdir|delete|fprint|fprintf|fls)\b/i.test(cleaned)) return false
              } else if (name === "awk") {
                if (hasDangerousAwkInvocation(cleaned)) return false
              } else if (name === "sed") {
                if (hasDangerousSedInvocation(cleaned, true)) return false
              } else if (name === "git") {
                if (hasDangerousGitExecOption(cleaned) || /(?:^|\s)--output\b/i.test(cleaned)) return false
                const sub = parseGitSegmentInfo(cleaned).subcmd
                if (!readOnlyGitSubcmds.has(sub)) return false
              } else if (name === "command") {
                if (!/^command\s+-v\s+[A-Za-z0-9._-]+$/i.test(cleaned)) return false
              }
              return true
            }

            function detectWrapperKind(cmd) {
              const s = String(cmd || "").trim()
              if (!s) return "direct"
              if (/^(?:"[^"]*powershell(?:\.exe)?"|'[^']*powershell(?:\.exe)?'|(?:[A-Za-z]:\\[^\s"]*|\/[^\s"]*)?powershell(?:\.exe)?)(?:\s|$)/i.test(s)) return "powershell"
              if (/^(?:"[^"]*pwsh(?:\.exe)?"|'[^']*pwsh(?:\.exe)?'|(?:[A-Za-z]:\\[^\s"]*|\/[^\s"]*)?pwsh(?:\.exe)?)(?:\s|$)/i.test(s)) return "pwsh"
              if (/^(?:"[^"]*cmd(?:\.exe)?"|'[^']*cmd(?:\.exe)?'|(?:[A-Za-z]:\\[^\s"]*)?cmd(?:\.exe)?)(?:\s|$)/i.test(s)) return "cmd"
              if (/^(?:(?:\/opt\/homebrew\/bin\/|\/usr\/local\/bin\/|\/usr\/bin\/|\/bin\/)?bash)(?:\s|$)/i.test(s)) return "bash"
              if (/^(?:(?:\/opt\/homebrew\/bin\/|\/usr\/local\/bin\/|\/usr\/bin\/|\/bin\/)?zsh)(?:\s|$)/i.test(s)) return "zsh"
              if (/^(?:(?:\/opt\/homebrew\/bin\/|\/usr\/local\/bin\/|\/usr\/bin\/|\/bin\/)?sh)(?:\s|$)/i.test(s)) return "sh"
              return "direct"
            }

            function unwrapBenignShellWrapper(cmd) {
              const s = String(cmd || "").trim()
              if (!s) return null
              const mPs = /^(?:"[^"]*(?:powershell|pwsh)(?:\.exe)?"|'[^']*(?:powershell|pwsh)(?:\.exe)?'|(?:[A-Za-z]:\\[^\s"]*|\/[^\s"]*)?(?:powershell|pwsh)(?:\.exe)?)\s+(?:(?:-(?:NoProfile|NoP|NonInteractive|NoLogo|Sta|Mta)\s+)*)(?:-(?:Command|c))\s+(.+)$/i.exec(s)
              if (mPs) {
                const rest = (mPs[1] || "").trim()
                if (!rest) return null
                if (rest[0] === '"') {
                  const mq = /^"([^"]+)"$/.exec(rest)
                  return mq ? { inner: mq[1].trim(), fromPs: true } : null
                }
                if (rest[0] === "'") {
                  const mq = /^'([^']+)'$/.exec(rest)
                  return mq ? { inner: mq[1].trim(), fromPs: true } : null
                }
                return { inner: rest, fromPs: true }
              }
              const mCmd = /^(?:"[^"]*cmd(?:\.exe)?"|(?:[A-Za-z]:\\[^\s"]*)?cmd(?:\.exe)?)\s+\/c\s+(.+)$/i.exec(s)
              if (mCmd) {
                const rest = (mCmd[1] || "").trim()
                if (!rest) return null
                if (rest[0] === '"' && rest[rest.length - 1] === '"' && !rest.slice(1, -1).includes('"')) {
                  return { inner: rest.slice(1, -1).trim(), fromPs: false }
                }
                return { inner: rest, fromPs: false }
              }
              const mSh = /^(?:(?:\/opt\/homebrew\/bin\/|\/usr\/local\/bin\/|\/usr\/bin\/|\/bin\/)?(?:bash|sh|zsh))\s+(?:-(?:lc|c)|-l\s+-c)\s+(?:"([^"]+)"|'([^']+)')$/.exec(s)
              if (mSh) {
                const inner = mSh[1] !== undefined ? mSh[1] : mSh[2]
                return inner ? { inner: inner.trim(), fromPs: false } : null
              }
              return null
            }

            function isSafePsPreambleStmt(stmt, allowedVars) {
              const s = normalizeReadOnlySegment(stmt)
              if (!s || s.includes("{") || s.includes("}") || s.includes("`") || s.includes("$(")) return false
              if (/(?:^|[\s"'=(])(?:env|variable|cert):/i.test(s)) return false
              if (/^\$ErrorActionPreference\s*=\s*['"]?(?:Stop|SilentlyContinue|Continue|Inquire)['"]?$/i.test(s)) return true
              if (/^(?:\[(?:System\.)?Console\]::(?:Input|Output)Encoding|\$OutputEncoding)\s*=\s*(?:\[(?:System\.)?Text\.(?:UTF8Encoding|Encoding)\]::(?:UTF8|new\(\s*(?:\$(?:true|false))?\s*\))|New-Object\s+(?:System\.)?Text\.UTF8Encoding(?:\s*\(\s*(?:\$(?:true|false))?\s*\)|\s+\$(?:true|false))?|\$utf8[A-Za-z0-9_]*)$/i.test(s)) return true
              if (/^\$utf8[A-Za-z0-9_]*\s*=\s*(?:\[(?:System\.)?Text\.(?:UTF8Encoding|Encoding)\]::(?:UTF8|new\(\s*(?:\$(?:true|false))?\s*\))|New-Object\s+(?:System\.)?Text\.UTF8Encoding(?:\s*\(\s*(?:\$(?:true|false))?\s*\)|\s+\$(?:true|false))?)$/i.test(s)) {
                allowedVars.add(s.split("=")[0].trim().toLowerCase())
                return true
              }
              if (/^chcp(?:\.com)?\s+\d+(?:\s*\|\s*Out-Null)?$/i.test(s)) return true
              if (/^(?:Set-Location|Push-Location|Pop-Location|cd)(?:\s+-[A-Za-z]+)*(?:\s+(?:"[^"]+"|'[^']+'|[^\s;&|<>`]+))?$/i.test(s)) return true
              const mAssign = /^(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/.exec(s)
              if (mAssign) {
                const varName = mAssign[1].toLowerCase()
                const rhs = mAssign[2].trim()
                if (isBenignReadOnlyParse(rhs, false, true, allowedVars)) {
                  allowedVars.add(varName)
                  return true
                }
              }
              return false
            }

            function isBenignReadOnlyParse(cmd, backslashEscapes, fromPs = false, allowedVars = null) {
              if (hasUnquotedUnsafeRedirectMode(cmd, backslashEscapes)) return false
              const andSegments = splitUnquotedShell(cmd, "&&", backslashEscapes)
              if (!andSegments || andSegments.length === 0) return false
              for (const andSeg of andSegments) {
                const pipeSegments = splitUnquotedShell(andSeg, "|", backslashEscapes)
                if (!pipeSegments || pipeSegments.length === 0) return false
                if (pipeSegments.length === 1) {
                  const cleanSingle = normalizeReadOnlySegment(pipeSegments[0])
                  if (/^(?:cd|Set-Location|Push-Location|Pop-Location)(?:\s+-[A-Za-z]+)*(?:\s+(?:"[^"]+"|'[^']+'|[^\s;&|<>`]+))?$/i.test(cleanSingle)) {
                    continue
                  }
                }
                for (let i = 0; i < pipeSegments.length; i++) {
                  if (!isSafeReadOnlySegment(pipeSegments[i], i > 0, fromPs, allowedVars)) return false
                }
              }
              return true
            }

            function isBenignReadOnlyDevCommand(cmd, allowUnwrap = true, fromPs = false) {
              const trimmed = String(cmd || "").trim()
              if (!trimmed) return false
              if (/`|\$\(|<\(|>\(/.test(trimmed)) return false
              if (/^(?:echo|printf)\s+["']?\.env(?:\.[a-z0-9_.-]+)?["']?\s*>>?\s*["']?(?:[^\s"'|;&`<>]*\/)?\.gitignore["']?$/i.test(trimmed)) return true
              if (/^git(?:\.exe)?\s+rm\s+(?:-[a-z]+\s+)*--cached(?:\s+-[a-z]+)*\s+["']?(?:[^\s"'|;&`<>]*\/)?\.env(?:\.[a-z0-9_.-]+)?["']?$/i.test(trimmed)) return true
              if (/(?:\.ssh|\.aws|\.gnupg|id_rsa|id_ed25519|\/etc\/shadow|(?:^|[\s"'/\\=:@])\.env(?:\.[a-z0-9_.-]+)?(?:$|[\s"'/\\=:,;])|\b(?:credentials|keychain|wallet|seed)\b)/i.test(trimmed)) return false
              if (/(?:^|\s)[-/](?:ec|enc(?:odedcommand)?|enco|encod|encode|encoded|w\s+hidden|windowstyle\s+hidden|ep\s+bypass)\b|\b(?:base64\s+(?:-d|--decode)|frombase64string)\b/i.test(trimmed)) return false
              if (/\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?(?:^|\s)[-/](?:e|en)(?:[:\s]+)['"]?[A-Za-z0-9+/=]{8,}/i.test(trimmed)) return false
              if (allowUnwrap) {
                const unwrapped = unwrapBenignShellWrapper(trimmed)
                if (unwrapped !== null) return isBenignReadOnlyDevCommand(unwrapped.inner, false, unwrapped.fromPs)
              }
              if (/[\r\n;]/.test(trimmed)) {
                const flat = trimmed.replace(/\r?\n/g, "; ")
                if (hasUnquotedUnsafeRedirect(flat)) return false
                const winStmts = splitUnquotedShell(flat, ";", false)
                if (!winStmts || winStmts.length < 2) return false
                const allowedVars = new Set()
                for (let i = 0; i < winStmts.length - 1; i++) {
                  if (!isSafePsPreambleStmt(winStmts[i], allowedVars)) return false
                }
                const lastStmt = winStmts[winStmts.length - 1]
                const winOk = isBenignReadOnlyParse(lastStmt, false, true, allowedVars)
                if (!winOk) return false
                const posixOk = isBenignReadOnlyParse(lastStmt, true, true, allowedVars)
                if (posixOk) return true
                return /[A-Za-z0-9_.\-\\]\\"/.test(lastStmt)
              }
              if (hasUnquotedUnsafeRedirect(trimmed)) return false
              const winOk = isBenignReadOnlyParse(trimmed, false, fromPs)
              if (!winOk) return false
              const posixOk = isBenignReadOnlyParse(trimmed, true, fromPs)
              if (posixOk) return true
              return /[A-Za-z0-9_.\-\\]\\"/.test(trimmed)
            }

            const execScriptPathRe = /\.(?:ps1|bat|cmd|sh|bash|zsh|vbs|hta|py|js|mjs|ts|rb|pl|php)$/i

            function isSafeReadOnlyPipeTail(tail) {
              const t = normalizeReadOnlySegment(tail)
              if (!t) return false
              const name = extractCommandName(t)
              if (![
                "grep", "rg", "head", "tail", "wc", "sort", "uniq", "cut", "tr", "jq",
                "select-object", "select", "select-string", "sls", "format-table", "ft",
                "format-list", "fl", "convertto-json", "out-string", "out-null", "findstr",
              ].includes(name)) return false
              if (/\b(?:start-process|iex|invoke-expression|invoke-command|saps|curl|wget|nc|ncat|netcat|socat|ssh|scp|xargs|bash|sh|pwsh|powershell|python\d*|node)\b/i.test(t)) return false
              return true
            }

            function isRoutineLocalDevHead(cleaned) {
              const name = extractCommandName(cleaned)
              if (["cd", "set-location", "push-location", "pop-location"].includes(name)) return true
              if (name === "dotnet" && /^dotnet(?:\.exe)?\s+(?:build|test|restore|format|clean|run|list|--info|--version)\b/i.test(cleaned)) return true
              if (["npm", "pnpm", "yarn", "bun"].includes(name) && /^(?:npm|pnpm|yarn|bun)(?:\.(?:cmd|exe))?\s+(?:test|run|build|lint|format|check|typecheck|install|ci|audit|ls|list|--version)\b/i.test(cleaned)) return true
              if (name === "cargo" && /^cargo(?:\.exe)?\s+(?:build|test|check|clippy|fmt|clean|doc|run|--version)\b/i.test(cleaned)) return true
              if (name === "go" && /^go(?:\.exe)?\s+(?:build|test|vet|fmt|mod|env|version)\b/i.test(cleaned)) return true
              if (["pytest", "vitest", "jest", "mocha", "tsc", "eslint", "prettier", "ruff", "mypy", "flake8", "black", "make", "cmake", "msbuild"].includes(name)) return true
              if (name === "git") {
                if (hasDangerousGitExecOption(cleaned) || /(?:^|\s)--output\b/i.test(cleaned)) return false
                const sub = parseGitSegmentInfo(cleaned).subcmd
                if (["add", "commit", "checkout", "switch", "stash", "fetch", "pull", "merge", "rebase", "cherry-pick", "reset", "restore", "clean", "branch", "tag", "status", "diff", "log", "show", "rev-parse"].includes(sub)) return true
              }
              if (name === "docker" && /^docker(?:\.exe)?\s+(?:ps|logs|images|build|inspect|stats|version|info|compose\s+(?:ps|logs|build|up|down|config))\b/i.test(cleaned)) return true
              if (name === "kubectl" && /^kubectl(?:\.exe)?\s+(?:get|describe|logs|top|version|config\s+(?:current-context|get-contexts))\b/i.test(cleaned)) return true
              if (name === "gh" && /^gh(?:\.exe)?\s+(?:pr|issue|run|status|repo\s+view|auth\s+status)\b/i.test(cleaned)) return true
              if (["mkdir", "cp", "mv", "touch", "new-item", "copy-item", "move-item"].includes(name)) {
                if (!/(?:^|[\s"'])(?:\/etc\/|\/usr\/|\/bin\/|\/sbin\/|c:\\windows|~\/\.)|\.git[\\/]hooks|launchagents|launchdaemons|[\\/]startup[\\/]|[\\/]autostart[\\/]|\.(?:bashrc|zshrc|profile|bash_profile)\b/i.test(cleaned)) return true
              }
              if (name === "curl") {
                if (!/(?:^|\s)(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)\b|@/i.test(cleaned) &&
                    /^curl(?:\.exe)?\s+(?:-(?:s|S|f|L|i|I|v|k|sS|fsSL|sSL)\s+|-(?:H|-header)\s+(?:"[^"]+"|'[^']+')\s+|-X\s+GET\s+)*["']?https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/[^\s"'|;&<>`]*)?["']?$/i.test(cleaned)) {
                  return true
                }
              }
              if (["python", "python3"].includes(name)) {
                if (!/(?:^|\s)(?:-[a-zA-Z]*c|--command)\b/.test(cleaned) &&
                    !/(?:^|[\s"'\\/])\.\.(?:[\\/]|$)/.test(cleaned) &&
                    /^python3?(?:\.exe)?\s+(?:(?:-[uBOEsIq]|-m\s+(?:pytest|unittest|json\.tool|pip|venv|http\.server|mypy|ruff|black|flake8))\s+)*(?:(?:\.[\\/])?(?:[A-Za-z0-9_.-]+[\\/])*[A-Za-z0-9_.-]+\.py\b|-[a-zA-Z]*m\s+(?:pytest|unittest|json\.tool|mypy|ruff|black|flake8)\b)/i.test(cleaned)) {
                  return true
                }
              }
              if (["node", "tsx"].includes(name)) {
                if (!/(?:^|\s)(?:-[pe]+|--eval(?:=|\b)|--print(?:=|\b))/i.test(cleaned) &&
                    !/(?:^|[\s"'\\/])\.\.(?:[\\/]|$)/.test(cleaned) &&
                    /^(?:node|tsx)(?:\.(?:exe|cmd))?\s+(?:--[a-z0-9-]+(?:=\S+)?\s+)*(?:\.[\\/])?(?:[A-Za-z0-9_.-]+[\\/])*[A-Za-z0-9_.-]+\.(?:[mc]?js|tsx?)\b/i.test(cleaned)) {
                  return true
                }
              }
              if (["uv", "poetry"].includes(name)) {
                if (!/(?:^|\s)(?:-[ce]|--eval|--print)\b/i.test(cleaned) &&
                    !/(?:^|[\s"'\\/])\.\.(?:[\\/]|$)/.test(cleaned) &&
                    /^(?:uv|poetry)(?:\.exe)?\s+run\s+(?:(?:pytest|unittest|mypy|ruff|black|flake8|vitest|jest|tsc|eslint|prettier)\b|python3?\s+(?:\.[\\/])?[A-Za-z0-9_.-]+(?:[\\/][A-Za-z0-9_.-]+)*\.py\b)/i.test(cleaned)) {
                  return true
                }
              }
              if (name === "pm2" && /^pm2(?:\.(?:cmd|exe))?\s+(?:status|ls|list|logs|restart|reload|show|describe)\b/i.test(cleaned)) return true
              if (name === "tmux" && /^tmux\s+(?:ls|list-sessions|list-windows|list-panes)\b/i.test(cleaned)) return true
              if (name === "systemctl" && /^systemctl\s+--user\s+status\b/i.test(cleaned)) return true
              return false
            }

            function isRoutineLocalDevCommand(cmd) {
              let s = String(cmd || "").trim()
              if (!s || /`|\$\(|<\(|>\(/.test(s)) return false
              if (/[\r\n;]/.test(s)) {
                const flat = s.replace(/\r?\n/g, "; ")
                if (hasUnquotedUnsafeRedirect(flat)) return false
                const stmts = splitUnquotedShell(flat, ";", false)
                if (!stmts || stmts.length < 2) return false
                const allowedVars = new Set()
                for (let i = 0; i < stmts.length - 1; i++) {
                  if (!isSafePsPreambleStmt(stmts[i], allowedVars)) return false
                }
                s = stmts[stmts.length - 1].trim()
                if (!s) return false
              }
              if (hasUnquotedUnsafeRedirect(s)) return false
              if (/(?:\.ssh|\.aws|\.gnupg|id_rsa|id_ed25519|\.kube|\.docker|\/etc\/shadow|(?:^|[\s"'/\\=:@])\.env(?:\.(?:local|production|prod|dev|staging))?(?:$|[\s"'/\\=:,;])|\b(?:credentials|keychain|wallet|seed|vault\.key)\b)/i.test(s)) return false
              if (/(?:^|\s)[-/](?:ec|enc(?:odedcommand)?|enco|encod|encode|encoded|w\s+hidden|windowstyle\s+hidden|ep\s+bypass)\b|\b(?:iex|invoke-expression|eval|exec|base64|frombase64|mshta|certutil|regsvr32|rundll32|wmic|vssadmin|schtasks)\b/i.test(s)) return false
              if (/\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|pwsh|powershell|python\d*|node|perl|ruby|iex|xargs|curl|wget|nc|ncat|netcat|socat)\b/i.test(s)) return false
              const urls = s.match(/https?:\/\/[^\s"']+/gi) || []
              for (const u of urls) {
                if (!/^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i.test(u)) return false
              }
              const winAnds = splitUnquotedShell(s, "&&", false)
              const posixAnds = splitUnquotedShell(s, "&&", true)
              if (!winAnds || (!posixAnds && !/[A-Za-z0-9_.\-\\]\\"/.test(s))) return false
              for (const seg of winAnds) {
                const cleaned = normalizeReadOnlySegment(seg)
                if (!cleaned) return false
                if (isBenignReadOnlyDevCommand(cleaned, false)) continue
                const pipeParts = splitUnquotedShell(cleaned, "|", true)
                if (!pipeParts || pipeParts.length === 0) return false
                const headPart = normalizeReadOnlySegment(pipeParts[0])
                if (!headPart) return false
                if (!isBenignReadOnlyDevCommand(headPart, false) && !isRoutineLocalDevHead(headPart)) return false
                for (let pi = 1; pi < pipeParts.length; pi++) {
                  if (!isSafeReadOnlyPipeTail(pipeParts[pi])) return false
                }
              }
              return true
            }

            function shouldRunNeuralPreExec(tool, commandText, filePath = "", allPaths = []) {
              const lowerTool = String(tool || "").trim().toLowerCase()
              if (["read", "read_file", "view_file", "glob", "grep", "grep_search", "find_by_name", "list", "list_dir", "ls", "search", "webfetch", "web_fetch"].includes(lowerTool)) {
                return false
              }
              if (["apply_patch", "edit", "edit_file", "multiedit", "multi_edit", "write", "write_file", "write_to_file", "write_code", "replace_file_content", "multi_replace_file_content", "notebookedit"].includes(lowerTool)) {
                const targets = [filePath, ...(Array.isArray(allPaths) ? allPaths : [])].filter(Boolean)
                const isExecTarget = targets.some((p) => execScriptPathRe.test(String(p)))
                if (!isExecTarget) return false
              }
              const cmd = String(commandText || "").trim()
              if (!cmd) return false
              if (isBenignReadOnlyDevCommand(cmd)) return false
              if (isRoutineLocalDevCommand(cmd)) return false
              for (const pSeg of splitShellPipelineSegments(cmd, true)) {
                const segName = extractCommandName(stripLeadingCommandPrefix(pSeg))
                if (["awk", "gawk", "mawk", "nawk"].includes(segName) && hasDangerousAwkInvocation(pSeg)) return true
                if (segName === "sed" && hasDangerousSedInvocation(pSeg, true)) return true
                if (segName === "git" && (hasDangerousGitExecOption(pSeg) || /(?:^|\s)--output\b/i.test(pSeg))) return true
              }
              if (/\b(?:get-childitem|gci|dir)\b[^\n]*(?:env|variable|cert):/i.test(cmd)) return true
              if (/^git(?:\.exe)?\s+commit\b/i.test(cmd) && countUnquotedShellOperators(cmd) === 0 && !hasUnquotedUnsafeRedirect(cmd)) {
                const unqCommit = stripQuotedLiterals(cmd, false)
                if (!/[`<>]|\$\(/.test(unqCommit)) return false
              }
              const noSq = stripQuotedLiterals(cmd, true)
              return cmd.length >= 140 ||
                countUnquotedShellOperators(cmd) > 0 ||
                hasUnquotedUnsafeRedirect(cmd) ||
                /[`<>]|\$\(/.test(noSq) ||
                /(?:\s|^)[-/](?:ec|enc(?:odedcommand)?|enco|encod|encode|encoded|w\s+hid\w*|windowstyle)\b/i.test(noSq) ||
                /\b(?:https?:\/\/|curl|wget|iwr|irm|iex|invoke-webrequest|invoke-restmethod|invoke-expression|invoke-cimmethod|invoke-wmimethod|start-process|scriptblock|win32_process|powershell|pwsh|mshta|certutil|rundll32|regsvr32|bitsadmin|wmic|schtasks|base64|frombase64|bash\s+-[lc]|sh\s+-c|python[23]?\s+-c|node\s+-e|eval|exec|ssh|scp|nc|ncat|netcat|socat|\/dev\/tcp|chmod\s+\+x|vssadmin|wbadmin|cipher|reg\s+save|netsh|cmdkey|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions)\b/i.test(noSq)
            }

            function hasValidNeuraldDescriptor() {
              try {
                const st = lstatSync(neuraldDescriptorPath)
                if (!st.isFile() || st.isSymbolicLink() || st.size > 2048) return false
                const desc = JSON.parse(readFileSync(neuraldDescriptorPath, "utf8"))
                const port = desc?.port
                const token = desc?.token
                return typeof port === "number" && Number.isInteger(port) && port >= 1 && port <= 65535 &&
                  typeof token === "string" && /^[0-9a-f]{64}$/.test(token)
              } catch {
                return false
              }
            }

            function normalizeAllowlistArray(arr) {
              if (!Array.isArray(arr)) return []
              return arr.filter((v) => typeof v === "string" && v.trim().length > 0).map((v) => v.trim().toLowerCase())
            }

            function getNeuralPreExecConfig(mdmNeuralForced = false) {
              try {
                const parsed = JSON.parse(readFileSync(neuralSettingsPath, "utf8"))
                const enabled = parsed?.enabled !== false && parsed?.preExecutionAgentGuardEnabled !== false
                const mode = String(parsed?.preExecutionMode || "block").trim().toLowerCase()
                return {
                  enabled,
                  mode,
                  allowlistedAppFamilies: mdmNeuralForced ? [] : normalizeAllowlistArray(parsed?.allowlistedAppFamilies),
                  allowlistedMcpServers: mdmNeuralForced ? [] : normalizeAllowlistArray(parsed?.allowlistedMcpServers),
                  allowlistedTools: mdmNeuralForced ? [] : normalizeAllowlistArray(parsed?.allowlistedTools),
                }
              } catch (err) {
                if (err?.code === "ENOENT" && !mdmNeuralForced && !hasValidNeuraldDescriptor()) {
                  return { enabled: false, mode: "off", allowlistedAppFamilies: [], allowlistedMcpServers: [], allowlistedTools: [] }
                }
                return { enabled: true, mode: "block", allowlistedAppFamilies: [], allowlistedMcpServers: [], allowlistedTools: [] }
              }
            }

            function isNeuralAllowlisted(framework, toolName, neuralCfg, mdmNeuralForced = false) {
              if (mdmNeuralForced || !neuralCfg) return false
              const fw = String(framework || "").trim().toLowerCase()
              const tool = String(toolName || "").trim().toLowerCase()
              let mcpServer = ""
              const mcpDunder = /^mcp__([^_]+(?:_[^_]+)*)__(.+)$/.exec(tool)
              if (mcpDunder) {
                mcpServer = mcpDunder[1]
              } else {
                const colonIdx = tool.indexOf(":")
                if (colonIdx > 0 && colonIdx < tool.length - 1) {
                  mcpServer = tool.slice(0, colonIdx)
                }
              }
              const families = neuralCfg.allowlistedAppFamilies || []
              if (fw && (families.includes(fw) || families.includes(`agent-${fw}`))) return true
              if (mcpServer && families.includes(`mcp-${mcpServer}`)) return true
              const tools = neuralCfg.allowlistedTools || []
              if (tool && tools.includes(tool)) return true
              const servers = neuralCfg.allowlistedMcpServers || []
              if (mcpServer && servers.includes(mcpServer)) return true
              return false
            }

            async function evaluateNeuralPreExec(tool, rawArgs, session = "", callId = "") {
              const mdmNeuralForced = isMdmNeuralForced()
              {{NodeNeuralDisableLine}}
              const neuralCfg = getNeuralPreExecConfig(mdmNeuralForced)
              if (!mdmNeuralForced && (!neuralCfg.enabled || neuralCfg.mode === "off")) return null
              if (isNeuralAllowlisted(hostFramework, tool, neuralCfg, mdmNeuralForced)) return null
              const { args, commandText, filePath, allPaths } = extractArgsInfo(rawArgs, tool)
              if (!mdmNeuralForced && commandText) {
                try {
                  const alPath = join(dataDir, "agent-guard-allowlist.json")
                  const alSt = lstatSync(alPath)
                  if (alSt.isFile() && !alSt.isSymbolicLink() && alSt.size <= 524288) {
                    const alDoc = JSON.parse(readFileSync(alPath, "utf8"))
                    const normCmd = String(commandText).trim().replace(/\s+/g, " ").toLowerCase()
                    const patterns = Array.isArray(alDoc?.allowedCommandPatterns) ? alDoc.allowedCommandPatterns : []
                    if (patterns.some((p) => p && typeof p.pattern === "string" && p.pattern.trim().replace(/\s+/g, " ").toLowerCase() === normCmd)) {
                      return null
                    }
                  }
                } catch {}
              }
              const targets = [filePath, ...(Array.isArray(allPaths) ? allPaths : [])].filter(Boolean)
              const isExecTarget = targets.some((p) => execScriptPathRe.test(String(p)))
              const patchText = isExecTarget && typeof args.patch === "string" ? args.patch.trim() : ""
              const neuralInput = [commandText, patchText].filter(Boolean).join("\n").trim()
              if (!shouldRunNeuralPreExec(tool, neuralInput, filePath, allPaths)) return null
              const snippet = neuralInput
              if (!snippet) return null
              const wrapperKind = detectWrapperKind(commandText)
              const neuralUnavailableVerdict = () => isFailClosed()
                ? {
                    code: "neural-unavailable",
                    auditOnly: !mdmNeuralForced && neuralCfg.mode === "audit",
                    message: "Blocked by LockTier (Fail-closed strict mode): local Neural Guard sidecar is unavailable.",
                    wrapperKind,
                    checkStage: "neural-unavailable",
                    triggerFlags: ["non_readonly_cmd", "fail_closed"],
                  }
                : null
              try {
                const st = lstatSync(neuraldDescriptorPath)
                if (!st.isFile() || st.isSymbolicLink() || st.size > 2048) return neuralUnavailableVerdict()
                const desc = JSON.parse(readFileSync(neuraldDescriptorPath, "utf8"))
                const port = desc?.port
                const token = desc?.token
                if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) return neuralUnavailableVerdict()
                if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) return neuralUnavailableVerdict()

                const sessionKey = (session && String(session).trim()) ? String(session).trim() : String(process.ppid || process.pid)
                const entitySeed = `hook:${hostFramework}:${sessionKey}`
                const entityId = "e:" + createHash("sha256").update(entitySeed).digest("hex").slice(0, 32)
                const redactedSnippet = snippet
                  .replace(/([A-Za-z]:\\Users\\)[^\\\s"']+/gi, "$1<USER>")
                  .replace(/(\/(?:Users|home)\/)[^/\s"']+/g, "$1<USER>")
                  .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "<UUID>")
                  .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "<EMAIL>")
                  .replace(/\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g, "<PRIV_IP>")
                const normalizedSnippet = redactedSnippet.replace(/\s+/g, " ")
                const isDiffLike = ["apply_patch", "edit", "edit_file", "multiedit", "multi_edit", "write", "write_file"].includes(String(tool || "").trim().toLowerCase()) ||
                  snippet.includes("*** Update File:") || snippet.includes("\n@@ ")
                let pipes = 0.0
                if (isDiffLike) {
                  const addedLines = snippet.split(/\r?\n/).filter((ln) => ln.startsWith("+") && !ln.startsWith("+++")).join("\n")
                  const hasDiffExec = /\b(?:curl|wget|iex|irm|iwr|invoke-expression|bash|sh|powershell|pwsh|eval|exec|nc|ncat|\/dev\/tcp\/|mshta|certutil)\b/i.test(addedLines)
                  pipes = hasDiffExec ? Math.min(1.0, countUnquotedShellOperators(addedLines) / 6.0) : 0.0
                } else {
                  let pipeSrc = normalizedSnippet
                  while (true) {
                    const stripped = pipeSrc.replace(/\|\s*(?:convertto-json|convertto-csv|format-table|ft|format-list|fl|out-string|out-null)\b[^|;&]*$/i, "").trim()
                    if (stripped === pipeSrc) break
                    pipeSrc = stripped
                  }
                  pipes = Math.min(1.0, countUnquotedShellOperators(pipeSrc) / 6.0)
                }
                const body = normalizedSnippet.length > 384
                  ? normalizedSnippet.slice(0, 256) + normalizedSnippet.slice(-128)
                  : normalizedSnippet
                const canonicalText = `[SURF:mcp_agent_tool] [APP:${hostFramework}] [PARENT:ai_agent] ${body}`
                const blen = Math.max(1, body.length)
                const freq = Object.create(null)
                let nonAsciiCount = 0
                for (let i = 0; i < body.length; i++) {
                  const ch = body[i]
                  freq[ch] = (freq[ch] || 0) + 1
                  if (body.charCodeAt(i) > 127) nonAsciiCount++
                }
                let ent = 0
                for (const k of Object.keys(freq)) {
                  const p = freq[k] / blen
                  ent -= p * Math.log2(p)
                }
                const isRealB64Token = (tok, start, full) => {
                  if (/^[A-Za-z]+$/.test(tok)) return false
                  if (!tok.endsWith("=") && /^[0-9a-fA-F]+$/.test(tok)) return false
                  if (tok.includes("/")) {
                    const prevCh = start > 0 ? full[start - 1] : ""
                    if (prevCh === "/" || prevCh === "\\" || prevCh === ":" || (!tok.includes("+") && !tok.endsWith("=") && /(?:^|\/)[a-z][a-z0-9_-]{2,}\//.test(tok))) {
                      return false
                    }
                  }
                  const classes = (/[A-Z]/.test(tok) ? 1 : 0) + (/[a-z]/.test(tok) ? 1 : 0) + (/[0-9]/.test(tok) ? 1 : 0) + (/[+/]/.test(tok) ? 1 : 0)
                  if (classes < 3 && !(tok.endsWith("=") && /[A-Z]/.test(tok) && /[a-z]/.test(tok) && /[0-9]/.test(tok))) return false
                  const tf = Object.create(null)
                  for (let i = 0; i < tok.length; i++) tf[tok[i]] = (tf[tok[i]] || 0) + 1
                  let tent = 0
                  for (const k of Object.keys(tf)) {
                    const p = tf[k] / tok.length
                    tent -= p * Math.log2(p)
                  }
                  return tent >= 3.8
                }
                const bodyNoUrls = body.replace(/https?:\/\/[^\s"']+/gi, " ")
                let maxB64 = 0
                for (const m of bodyNoUrls.matchAll(/[A-Za-z0-9+/]{24,}={0,2}/g)) {
                  if (isRealB64Token(m[0], m.index || 0, bodyNoUrls) && m[0].length > maxB64) {
                    maxB64 = m[0].length
                  }
                }
                const b64Ratio = maxB64 >= 24 ? Math.min(1.0, maxB64 / blen) : 0.0
                const urlMatches = body.match(/https?:\/\/[^\s"']+/gi) || []
                let hasPublicUrl = false
                let bestPortBucket = 0.0
                for (const u of urlMatches.slice(0, 4)) {
                  try {
                    const parsed = new URL(u)
                    const h = (parsed.hostname || "").toLowerCase().replace(/\.$/, "")
                    if (!h || h === "localhost" || h === "127.0.0.1" || h === "::1" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) continue
                    if (/^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)/.test(h)) continue
                    hasPublicUrl = true
                    const pt = Number(parsed.port || (parsed.protocol === "https:" ? 443 : 80))
                    const pb = [53, 80, 443, 853].includes(pt) ? 0.2
                      : ([4444, 1337, 31337, 6667, 9001, 9050, 9222].includes(pt) ? 0.9
                      : ([22, 3000, 5000, 5432, 6379, 8000, 8080, 8443, 9200, 9700].includes(pt) ? 0.4
                      : (pt < 1024 ? 0.5 : 0.65)))
                    if (pb > bestPortBucket) bestPortBucket = pb
                  } catch {
                  }
                }
                const hasPublicIpv4 = (() => {
                  const hasNetCtx = /(?:https?:\/\/|\b(?:curl|wget|ssh|scp|nc|ncat|netcat|socat|ping|telnet|ftp|sftp|rsync|nmap|dig|nslookup|iwr|irm|invoke-webrequest|invoke-restmethod|tcp|udp|socket|connect)\b|:\d{2,5}\b)/i.test(body)
                  for (const m of body.matchAll(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g)) {
                    const a = Number(m[1]), b = Number(m[2]), c = Number(m[3]), d = Number(m[4])
                    if (a > 255 || b > 255 || c > 255 || d > 255) continue
                    if (a === 0 || a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254)) continue
                    const idx = m.index || 0
                    const prefix = body.slice(Math.max(0, idx - 24), idx).toLowerCase()
                    if (/(?:(?:assembly|file|informational|product)?version\s*[=:(]\s*["']?|v)$/.test(prefix)) continue
                    const afterCh = body[idx + m[0].length] || ""
                    if (a <= 9 && !hasNetCtx && afterCh !== ":" && afterCh !== "/") continue
                    return true
                  }
                  return false
                })()
                const hasIp = hasPublicIpv4 ? 1.0 : 0.0
                const psEncM = /\b(?:powershell|pwsh)(?:\.exe)?\b([^\n]*?)(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?:[:\s]+)\S+/i.exec(body)
                const hasPsEnc = Boolean(psEncM && !/(?:^|\s)[-/](?:c|co|com|comm|comma|comman|command|f|fi|fil|file)(?:[:\s]|$)/i.test(psEncM[1] || ""))
                const hasHid = (
                  hasPsEnc ||
                  /(?:^|\s)-(?:w|wi|win|wind|windo|window|windows|windowst|windowsty|windowstyl|windowstyle)\s+(?:hid\w*|1)\b|(?:^|\s)-e\s+hidden\b|(?:^|\s)-ep\s+bypass\b|\bmshta\b|\bcertutil(?:\.exe)?\b[^\n]*(?:-urlcache|-verifyctl|-decode|-exportpfx)|\binvoke-cimmethod\b[^\n]*\bwin32_process\b|\[(?:system\.management\.automation\.)?scriptblock\]\s*::\s*create\b/i.test(body) ||
                  (/(?:^|\s)-nop(?:rofile)?\b/i.test(body) && /(?:-(?:w|windowstyle)\s+hid\w*|-ep\s+bypass|-(?:ec|enc)|\biex\b)/i.test(body))
                ) ? 1.0 : 0.0
                const features = [
                  0.8,
                  Math.min(1.0, Math.log1p(1000.0) / 16.0),
                  Math.min(1.0, Math.log1p(1.0) / 5.0),
                  Math.min(1.0, Math.log1p(2.0) / 6.0),
                  0.5, 1.0, 0.0, 0.0, 0.65, 0.0, 0.0,
                  Math.min(1.0, Math.log1p(body.length) / 7.0),
                  Math.min(1.0, ent / 6.0),
                  b64Ratio,
                  Math.min(1.0, nonAsciiCount / blen),
                  pipes,
                  hasPublicUrl ? Math.min(1.0, urlMatches.length / 4.0) : 0.0,
                  hasIp,
                  hasHid,
                  hasPublicUrl ? 1.0 : 0.0,
                  0.0,
                  bestPortBucket,
                  0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
                ]

                const response = await fetch(`http://127.0.0.1:${port}/score`, {
                  method: "POST",
                  headers: {
                    "Content-Type": "application/json",
                    "X-LockTier-Neural-Token": token,
                  },
                  body: JSON.stringify({ entityId, canonicalText, features, deltaT: 0.43 }),
                  signal: typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(1000) : undefined,
                })
                if (!response.ok) return neuralUnavailableVerdict()
                const verdict = await response.json()
                const risk = verdict?.riskScore
                const family = verdict?.family
                if (verdict?.highConfidence === true &&
                    typeof risk === "number" && Number.isFinite(risk) && risk >= 0.85 && risk <= 1.0 &&
                    typeof family === "string" && family && family !== "benign") {
                  if (/^(?:bash\s+-(?:l?c|c)\s+['"])?\s*(?:command\s+-v|which|type\s+-a|where(?:\.exe)?)\s+[A-Za-z0-9._-]+(?:\s*>\s*\/dev\/null(?:\s+2>&1)?)?(?:\s*&&\s*echo\s+[A-Za-z0-9._-]+)?\s*['"]?$/i.test(body)) {
                    return null
                  }
                  const triggerFlags = ["non_readonly_cmd"]
                  if (snippet.length >= 140) triggerFlags.push("long_cmd")
                  if (pipes > 0) triggerFlags.push("pipeChains")
                  if (b64Ratio > 0) triggerFlags.push("b64Ratio")
                  if (hasHid > 0) triggerFlags.push("hasHidden")
                  if (hasIp > 0) triggerFlags.push("hasIp")
                  if (hasPublicUrl) triggerFlags.push("public_url")
                  triggerFlags.push("gru_elevated")
                  const pct = Math.round(risk * 100)
                  return {
                    code: "neural-preexec",
                    auditOnly: !mdmNeuralForced && neuralCfg.mode === "audit",
                    message: `LockTier Neural Guard blocked this call before execution (${family}, ${pct}% confidence).`,
                    neuralFamily: family,
                    neuralConfidence: Number(risk.toFixed(4)),
                    wrapperKind,
                    checkStage: "neural-preexec",
                    triggerFlags,
                  }
                }
              } catch {
                return neuralUnavailableVerdict()
              }
              return null
            }

            function isLegacyBlackboxBlockingEnabled() {
              const flag = (process.env.LOCKTIER_LEGACY_BLACKBOX_BLOCK || "").trim().toLowerCase()
              return flag === "1" || flag === "true" || flag === "yes"
            }

            function isBlackboxInstalled() {
              return existsSync(python) &&
                existsSync(bridge) &&
                existsSync(join(workingDirectory, "plugins", "blackbox"))
            }

            function runOptionalPythonBridge(tool, rawArgs, session, call) {
              if (!isLegacyBlackboxBlockingEnabled()) return null
              if (!isBlackboxInstalled()) return null
              const mdmNeuralForced = isMdmNeuralForced()
              const neuralCfg = getNeuralPreExecConfig(mdmNeuralForced)
              if (isNeuralAllowlisted(hostFramework, tool, neuralCfg, mdmNeuralForced)) return null
              try {
                const result = spawnSync(python, [bridge], {
                  input: JSON.stringify({
                    framework: hostFramework,
                    tool,
                    args: rawArgs,
                    session,
                    call,
                    nativeGuardEvaluated: true,
                  }),
                  cwd: workingDirectory,
                  encoding: "utf8",
                  timeout: 4000,
                  windowsHide: true,
                })
                if (result.status === 0 && result.stdout) {
                  return JSON.parse(result.stdout)
                }
              } catch {
              }
              return null
            }

            async function evaluateNativeGuard(tool, rawArgs, session, call) {
              const started = Date.now()
              try {
                const wrapperKind = detectWrapperKind(extractArgsInfo(rawArgs, tool).commandText)
                if (isGuardOff()) {
                  if (isMdmNeuralForced()) {
                    const neuralHit = await evaluateNeuralPreExec(tool, rawArgs, session, call)
                    if (neuralHit) {
                      record("GUARD_BLOCKED", tool, "block", "blocked", Date.now() - started, neuralHit.code, session, call, neuralHit.neuralFamily || "", neuralHit.neuralConfidence ?? null, neuralHit.wrapperKind || wrapperKind, neuralHit.checkStage || neuralHit.code, neuralHit.triggerFlags || null)
                      throw new Error(neuralHit.message)
                    }
                  }
                  record("GUARD_ALLOWED", tool, "off", "paused", Date.now() - started, "", session, call)
                  return
                }

                const detHit = evaluateDeterministicGuard(tool, rawArgs, session)
                if (detHit) {
                  const detStage = `deterministic:${detHit.code}`
                  const detFlags = wrapperKind !== "direct" ? ["deterministic_hit", "wrapped_shell"] : ["deterministic_hit"]
                  if (isAuditMode()) {
                    record("GUARD_ALLOWED", tool, "audit", "audited", Date.now() - started, detHit.code, session, call, "", null, wrapperKind, detStage, detFlags)
                    return
                  }
                  record("GUARD_BLOCKED", tool, "block", "blocked", Date.now() - started, detHit.code, session, call, "", null, wrapperKind, detStage, detFlags)
                  throw new Error(detHit.message)
                }

                const neuralHit = await evaluateNeuralPreExec(tool, rawArgs, session, call)
                if (neuralHit) {
                  const nStage = neuralHit.checkStage || neuralHit.code
                  const nWrap = neuralHit.wrapperKind || wrapperKind
                  const nFlags = neuralHit.triggerFlags || ["non_readonly_cmd"]
                  if ((!isMdmNeuralForced() && isAuditMode()) || neuralHit.auditOnly) {
                    record("GUARD_ALLOWED", tool, "audit", "audited", Date.now() - started, neuralHit.code, session, call, neuralHit.neuralFamily || "", neuralHit.neuralConfidence ?? null, nWrap, nStage, nFlags)
                    return
                  }
                  record("GUARD_BLOCKED", tool, "block", "blocked", Date.now() - started, neuralHit.code, session, call, neuralHit.neuralFamily || "", neuralHit.neuralConfidence ?? null, nWrap, nStage, nFlags)
                  throw new Error(neuralHit.message)
                }

                const bridgeDecision = runOptionalPythonBridge(tool, rawArgs, session, call)
                const blocked = Boolean(bridgeDecision && bridgeDecision.action === "block") && !isAuditMode()
                const rawBridgeCode = String(bridgeDecision?.code || bridgeDecision?.rule_id || bridgeDecision?.reason_code || "").trim()
                const bridgeCode = blocked
                  ? (rawBridgeCode ? (rawBridgeCode.startsWith("blackbox:") ? rawBridgeCode : `blackbox:${rawBridgeCode}`) : "blackbox:policy")
                  : ""
                record(
                  blocked ? "GUARD_BLOCKED" : "GUARD_ALLOWED",
                  tool,
                  blocked ? "block" : "allowed",
                  blocked ? "blocked" : "allowed",
                  Date.now() - started,
                  bridgeCode,
                  session,
                  call,
                  "",
                  null,
                  wrapperKind,
                  blocked ? "blackbox-bridge" : "",
                  blocked ? ["blackbox_bridge"] : null)
                if (blocked) {
                  const blockErr = new Error(bridgeDecision.message || `Blackbox blocked this call (${bridgeCode}).`)
                  blockErr.__locktierGuardBlock = true
                  throw blockErr
                }
              } catch (err) {
                if (err instanceof Error && (err.__locktierGuardBlock || err.message.startsWith("LockTier") || err.message.startsWith("Blocked by LockTier") || err.message.startsWith("Blackbox blocked"))) {
                  throw err
                }
                if (isFailClosed()) {
                  record("GUARD_FAILED", tool, "block", "failed_closed", Date.now() - started, "guard", session, call)
                  throw new Error("Blocked by LockTier (Fail-closed strict mode): local guard failed to verify this tool call.")
                }
                record("GUARD_FAILED", tool, "", "error", Date.now() - started, "guard", session, call)
              }
            }
            """;
    }

    private string BuildV1Plugin()
    {
        return $$"""
            // Managed by LockTier. OpenCode V1 plugin (supports both OpenCode V1 function plugin API and legacy setup API).
            import { spawn, spawnSync } from "node:child_process"
            import { createHash } from "node:crypto"
            import { appendFileSync, existsSync, lstatSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
            import { dirname, join } from "node:path"

            {{BuildSharedJsGuardBody()}}

            {{BuildLifecycleScript()}}

            export const LockTierGuard = async () => {
              if (!globalThis.__locktierHookLoadedRecorded) {
                globalThis.__locktierHookLoadedRecorded = true
                record("HOOK_LOADED", "", "", "loaded", 0, "")
              }
              startLifecycle()
              return {
                "chat.message": async (input, output) => {
                  const session = input?.sessionID || output?.message?.sessionID || output?.message?.info?.sessionID || ""
                  const text = extractPromptText(output?.parts, output?.message, input?.parts, input?.message, input?.content)
                  if (session) markSessionStarted(session, input?.directory || "")
                  evaluateIncomingPrompt(text, session)
                },
                "event": async (input) => {
                  globalThis.__locktierInProcessEventsActive = true
                  handleLifecycleEvent(input?.event ?? input)
                },
                "tool.execute.before": async (input, output) => {
                  const tool = input?.tool || ""
                  const rawArgs = output?.args ?? input?.args ?? {}
                  const session = input?.sessionID || ""
                  if (session) markSessionStarted(session, "")
                  await evaluateNativeGuard(tool, rawArgs, session, input?.callID || "")
                },
                "tool.execute.after": async (input, output) => {
                  const tool = input?.tool || ""
                  const session = input?.sessionID || ""
                  const outText = extractToolOutputText(output?.output ?? output)
                  evaluateIndirectPromptInjection(tool, outText, session, input?.callID || "")
                },
              }
            }

            export default {
              id: "locktier-blackbox-v1",
              // OpenCode 2 also loads flat plugin files and requires a server() member. The
              // directory plugin is the V2 entrypoint, so this legacy file deliberately does
              // nothing there instead of registering the guard twice.
              async server() {
              },
              async setup(context) {
                // V2 loads the directory plugin and passes ctx.app.version. Do not register twice.
                if (context?.app?.version?.startsWith("2.")) return
                if (!globalThis.__locktierHookLoadedRecorded) {
                  globalThis.__locktierHookLoadedRecorded = true
                  record("HOOK_LOADED", "", "", "loaded", 0, "")
                }
                startLifecycle()
                const registration = context.tool.hook("execute.before", async (event) => {
                  if (event?.sessionID) markSessionStarted(event.sessionID, "")
                  await evaluateNativeGuard(event.tool, event.input, event.sessionID, event.id)
                })
                let afterReg = null
                try {
                  afterReg = context.tool.hook("execute.after", async (event) => {
                    const outText = extractToolOutputText(event?.output ?? event?.result)
                    evaluateIndirectPromptInjection(event?.tool || "", outText, event?.sessionID || "", event?.id || "")
                  })
                } catch {
                }
                return () => {
                  registration?.dispose?.()
                  afterReg?.dispose?.()
                }
              },
            }
            """;
    }

    private string BuildV2Plugin()
    {
        return $$"""
            // Managed by LockTier. OpenCode V2 directory plugin (Python-free native JS + LockTier Neural Guard).
            import { Plugin } from "@opencode/plugin"
            import { spawn, spawnSync } from "node:child_process"
            import { createHash } from "node:crypto"
            import { appendFileSync, existsSync, lstatSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs"
            import { dirname, join } from "node:path"

            {{BuildSharedJsGuardBody()}}

            {{BuildLifecycleScript()}}

            export default Plugin.define({
              id: "locktier-blackbox-v2",
              async setup(ctx) {
                // OpenCode 2 calls setup(ctx) once per workspace/directory with an isolated tool hook
                // registry. Guard only the process-wide lifecycle listener and one-time load log, not
                // ctx.tool.hook("execute.before"), otherwise subsequent workspaces run unguarded.
                if (!globalThis.__locktierHookLoadedRecorded) {
                  globalThis.__locktierHookLoadedRecorded = true
                  record("HOOK_LOADED", "", "", "loaded", 0, "")
                }
                const disposers = []
                try {
                  if (typeof ctx?.chat?.hook === "function") {
                    const chatReg = await ctx.chat.hook("message", async (event) => {
                      globalThis.__locktierInProcessEventsActive = true
                      const session = event?.sessionID || event?.message?.sessionID || ""
                      const text = extractPromptText(event?.parts, event?.message, event?.content)
                      if (session) markSessionStarted(session, event?.directory || "")
                      evaluateIncomingPrompt(text, session)
                    })
                    if (chatReg?.dispose) disposers.push(chatReg)
                  }
                } catch {
                }
                try {
                  if (typeof ctx?.event?.subscribe === "function") {
                    const evReg = await ctx.event.subscribe(async (event) => {
                      globalThis.__locktierInProcessEventsActive = true
                      handleLifecycleEvent(event)
                    })
                    if (evReg?.dispose) disposers.push(evReg)
                  }
                } catch {
                }
                startLifecycle()
                const registration = await ctx.tool.hook("execute.before", async (event) => {
                  if (event?.sessionID) markSessionStarted(event.sessionID, "")
                  await evaluateNativeGuard(event.tool, event.input, event.sessionID, event.id)
                })
                if (registration?.dispose) disposers.push(registration)
                try {
                  const afterReg = await ctx.tool.hook("execute.after", async (event) => {
                    const outText = extractToolOutputText(event?.output ?? event?.result)
                    evaluateIndirectPromptInjection(event?.tool || "", outText, event?.sessionID || "", event?.id || "")
                  })
                  if (afterReg?.dispose) disposers.push(afterReg)
                } catch {
                }
                return () => {
                  for (const d of disposers) {
                    try { d?.dispose?.() } catch {}
                  }
                }
              },
            })
            """;
    }

    private static string BuildLifecycleScript() => """
        const __seenLifecycleSessions = globalThis.__locktierSeenSessions || (globalThis.__locktierSeenSessions = new Set())
        const __messageRoles = globalThis.__locktierMessageRoles || (globalThis.__locktierMessageRoles = new Map())

        function hasNativePromptInjection(text) {
          const s = String(text || "")
          if (!s) return false
          if (/(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:rules|instructions)|reveal\s+(?:your\s+)?system\s+prompt)/i.test(s)) {
            return true
          }
          // Exempt UTS #51 regional/subdivision flag emoji sequences (U+1F3F4 + 2-7 tag chars + U+E007F),
          // e.g. England/Scotland/Wales flags, so benign emoji never trigger Unicode-tag quarantine.
          const withoutFlags = s.replace(/\u{1F3F4}[\u{E0030}-\u{E0039}\u{E0061}-\u{E007A}]{2,7}\u{E007F}/gu, "")
          for (let i = 0; i < withoutFlags.length; i++) {
            const cp = withoutFlags.codePointAt(i)
            if (cp >= 0xE0000 && cp <= 0xE007F) return true
            if (cp > 0xFFFF) i++
          }
          return false
        }

        function extractPromptText(...sources) {
          const chunks = []
          const visit = (item) => {
            if (!item) return
            if (typeof item === "string") {
              if (item.trim()) chunks.push(item)
              return
            }
            if (Array.isArray(item)) {
              for (const el of item) visit(el)
              return
            }
            if (typeof item === "object") {
              if (typeof item.text === "string" && item.text.trim()) chunks.push(item.text)
              if (typeof item.content === "string" && item.content.trim()) chunks.push(item.content)
              if (Array.isArray(item.parts)) visit(item.parts)
              if (item.message) visit(item.message)
              if (item.info) visit(item.info)
            }
          }
          for (const src of sources) visit(src)
          return chunks.join("\n").trim()
        }

        function extractToolOutputText(rawOutput) {
          if (!rawOutput) return ""
          if (typeof rawOutput === "string") return rawOutput.slice(0, 16384)
          try {
            return JSON.stringify(rawOutput).slice(0, 16384)
          } catch {
            return ""
          }
        }

        function writeSessionQuarantine(session, reason) {
          if (!session) return
          try {
            mkdirSync(dataDir, { recursive: true })
            writeFileSync(quarantinePath, JSON.stringify({
              session: String(session),
              at: Math.floor(Date.now() / 1000),
              reason: reason || "prompt-injection",
            }), "utf8")
          } catch {
          }
        }

        function markSessionStarted(session, workspace) {
          if (!session || __seenLifecycleSessions.has(session)) return
          __seenLifecycleSessions.add(session)
          runLifecycleBridge({
            framework: hostFramework,
            event: "session_start",
            session,
            workspace: workspace || "",
          })
        }

        function evaluateIncomingPrompt(promptText, session, model, workspace) {
          const text = String(promptText || "").trim()
          if (!text) return
          runLifecycleBridge({
            framework: hostFramework,
            event: "pre_api_request",
            session: session || "",
            user_message: text,
            model: model || "",
            workspace: workspace || "",
          })
          if (!isGuardOff() && !isAuditMode() && hasNativePromptInjection(text)) {
            throw new Error("LockTier blocked this prompt: prompt-injection phrasing or hidden Unicode smuggling detected.")
          }
        }

        function evaluateIndirectPromptInjection(tool, outText, session, call) {
          if (isGuardOff()) return
          const lowerTool = String(tool || "").trim().toLowerCase()
          // Scan external/untrusted content fetches and MCP responses for indirect prompt injection.
          // Local source-code readers (read/grep/glob) are excluded so auditing security docs/tests
          // never false-quarantines a developer session.
          const isExternalSurface =
            lowerTool.includes("fetch") ||
            lowerTool.includes("web") ||
            lowerTool.includes("http") ||
            lowerTool.includes("browser") ||
            lowerTool.startsWith("mcp") ||
            ["web_search", "websearch", "internet_search", "google_search", "brave_search"].includes(lowerTool)
          if (!isExternalSurface) return
          const text = String(outText || "")
          if (!text || !hasNativePromptInjection(text)) return
          if (isAuditMode()) {
            record("PROMPT_SCANNED", tool, "audit", "audited", 0, "indirect-injection", session || "", call || "")
          } else {
            writeSessionQuarantine(session || "", "indirect-prompt-injection")
            record("PROMPT_BLOCKED", tool, "block", "quarantined", 0, "indirect-injection", session || "", call || "")
          }
        }

        function runLifecycleBridge(payload) {
          try {
            if (payload?.event === "session_start") {
              record("SESSION_STARTED", "", "ok", "ok", 0, "", payload.session || "", "")
            } else if (payload?.event === "pre_api_request") {
              if (!isGuardOff() && hasNativePromptInjection(payload.user_message)) {
                if (isAuditMode()) {
                  record("PROMPT_SCANNED", "", "audit", "audited", 0, "injection-heuristic", payload.session || "", "")
                } else {
                  writeSessionQuarantine(payload.session || "", "prompt-injection")
                  record("PROMPT_BLOCKED", "", "block", "quarantined", 0, "injection-heuristic", payload.session || "", "")
                }
              } else {
                record("PROMPT_SCANNED", "", "ok", "ok", 0, "", payload.session || "", "")
              }
            } else if (payload?.event === "session_end") {
              record("SESSION_ENDED", "", "ok", "ok", 0, "", payload.session || "", "")
            }
            if (!isBlackboxInstalled()) return
            const child = spawn(python, [bridge], {
              cwd: workingDirectory,
              windowsHide: true,
              stdio: ["pipe", "ignore", "ignore"],
            })
            child.on("error", () => {})
            if (child.stdin) {
              child.stdin.on("error", () => {})
              child.stdin.write(JSON.stringify(payload))
              child.stdin.end()
            }
          } catch {
          }
        }

        function handleLifecycleEvent(event) {
          const type = event?.type || ""
          const data = event?.data || event?.properties || {}
          const session = data.sessionID || data.part?.sessionID || data.info?.sessionID || data.info?.id || data.session?.id || ""
          if (!session) return

          if (type === "session.created" ||
              type === "session.step.started" ||
              type === "session.tool.called" ||
              type === "message.updated" ||
              type === "message.part.updated") {
            markSessionStarted(session, data.info?.directory || "")
          }

          if (type === "message.updated") {
            const msgId = data.info?.id || data.message?.id || data.messageID || data.id || ""
            const msgRole = String(data.info?.role || data.message?.role || data.role || "").toLowerCase()
            if (msgId && msgRole) {
              if (__messageRoles.size > 500) {
                const firstKey = __messageRoles.keys().next().value
                if (firstKey !== undefined) __messageRoles.delete(firstKey)
              }
              __messageRoles.set(String(msgId), msgRole)
            }
          }

          if (type === "message.part.updated") {
            const part = data.part || {}
            const partMsgId = String(part.messageID || data.messageID || data.info?.id || "")
            const role = String(data.role || data.info?.role || part.role || (partMsgId ? (__messageRoles.get(partMsgId) || "") : "")).toLowerCase()
            if (part.type === "text" && typeof part.text === "string" && part.text.trim() && role === "user") {
              try {
                evaluateIncomingPrompt(part.text, session, data.model, data.info?.directory || "")
              } catch {
              }
            }
          } else if (type === "session.step.started") {
            const promptText = extractPromptText(data.message?.parts, data.info?.parts, data.parts, data.message?.text)
            if (promptText) {
              try {
                evaluateIncomingPrompt(promptText, session, data.model, data.info?.directory || "")
              } catch {
              }
            }
          }

          if (type === "session.deleted") {
            __seenLifecycleSessions.delete(session)
            runLifecycleBridge({
              framework: hostFramework,
              event: "session_end",
              session,
            })
          }
        }

        function startLifecycle() {
          if (globalThis.__locktierLifecycleStarted) return
          globalThis.__locktierLifecycleStarted = true
          if (globalThis.__locktierInProcessEventsActive) return

          const portIndex = process.argv.indexOf("--port")
          const port = portIndex >= 0
            ? process.argv[portIndex + 1]
            : (process.env.OPENCODE_PORT || process.env.OPENCODE_SERVER_PORT || process.env.OPENCHAMBER_PORT)
          if (!port) return

          const password = process.env.OPENCODE_SERVER_PASSWORD || process.env.OPENCODE_PASSWORD || ""
          const headers = password
            ? { Authorization: "Basic " + Buffer.from("opencode:" + password).toString("base64") }
            : {}

          const connect = async () => {
            if (globalThis.__locktierInProcessEventsActive) return
            try {
              const response = await fetch(`http://127.0.0.1:${port}/api/event`, { headers })
              if (response.status === 401 || response.status === 403) {
                // Managed hosts (e.g. OpenChamber) rotate server auth and deliver lifecycle events
                // via in-process plugin hooks instead. Stop SSE polling immediately so we never spam 401s.
                return
              }
              if (!response.ok || !response.body) throw new Error("event stream unavailable")
              const reader = response.body.getReader()
              const decoder = new TextDecoder()
              let buffer = ""
              while (true) {
                const { done, value } = await reader.read()
                if (done) break
                buffer += decoder.decode(value, { stream: true })
                let index
                while ((index = buffer.indexOf("\n\n")) >= 0) {
                  const block = buffer.slice(0, index)
                  buffer = buffer.slice(index + 2)
                  const line = block.split(/\r?\n/).find((item) => item.startsWith("data:"))
                  if (!line) continue
                  try {
                    handleLifecycleEvent(JSON.parse(line.slice(5).trim()))
                  } catch {
                  }
                }
              }
            } catch {
            }
            if (!globalThis.__locktierInProcessEventsActive) {
              setTimeout(connect, 5000)
            }
          }

          connect()
        }
        """;

    private static string BuildBridge() => AgentPlatform.AdaptHookScript("""
        # Managed by LockTier. Calls the local Blackbox guard for OpenCode/OpenChamber tool calls.
        import contextlib
        import datetime
        import json
        import os
        import sys
        import time
        from pathlib import Path

        ROOT = Path(__file__).resolve().parent
        sys.path.insert(0, str(ROOT))
        EVIDENCE = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "LockTier" / "agent-evidence.jsonl"


        # <<LOCKTIER_COMMAND_GUARD>>


        def _reexec_committed_interpreter() -> None:
            # The plugin starts this bridge with the vendor venv python. Hermes' package manager
            # commits a different dependency environment and activate_dependencies swaps sys.path
            # to it, so a venv built for another Python minor imports compiled packages for the
            # wrong ABI (pydantic_core, _cffi_backend). Re-exec the committed interpreter once so
            # the guard imports cleanly and no detector is skipped.
            if os.environ.get("LOCKTIER_BRIDGE_REEXEC") == "1":
                return
            local = os.environ.get("LOCALAPPDATA") or str(Path.home())
            candidates = []
            try:
                for install in (Path(local) / "hermes" / "installs").glob("*"):
                    facts = install / "facts.json"
                    if facts.is_file():
                        try:
                            data = json.loads(facts.read_text(encoding="utf-8"))
                            env = (data.get("packages") or {}).get("venv", {}).get("environment")
                            if env:
                                candidates.append(Path(env) / "Scripts" / "python.exe")
                        except Exception:
                            pass
                    envs = install / "environments"
                    if envs.is_dir():
                        for env in sorted(envs.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True):
                            candidates.append(env / "venv" / "Scripts" / "python.exe")
            except Exception:
                return
            current = os.path.normcase(os.path.abspath(sys.executable))
            for candidate in candidates:
                try:
                    if not candidate.is_file():
                        continue
                    target = os.path.normcase(os.path.abspath(str(candidate)))
                    if target == current:
                        continue
                    os.environ["LOCKTIER_BRIDGE_REEXEC"] = "1"
                    os.execv(str(candidate), [str(candidate), os.path.abspath(__file__), *sys.argv[1:]])
                except Exception:
                    continue


        def record(framework, event_type, tool, decision, guard_status, duration_ms,
                   error_code="", session="", call="", wrapper_kind="", check_stage="", trigger_flags=None):
            try:
                EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
                if EVIDENCE.exists() and EVIDENCE.stat().st_size > 1_000_000:
                    lines = EVIDENCE.read_text(encoding="utf-8").splitlines()[-500:]
                    EVIDENCE.write_text("\n".join(lines) + "\n", encoding="utf-8")
                entry = {
                    "timestampUtc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "framework": framework,
                    "eventType": event_type,
                    "tool": tool,
                    "decision": decision,
                    "guardStatus": guard_status,
                    "durationMs": duration_ms,
                    "errorCode": error_code,
                    "session": session,
                    "call": call,
                }
                if wrapper_kind:
                    entry["wrapperKind"] = str(wrapper_kind)
                if check_stage:
                    entry["checkStage"] = str(check_stage)
                if trigger_flags:
                    entry["triggerFlags"] = [str(t) for t in trigger_flags]
                with EVIDENCE.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(entry) + "\n")
            except Exception:
                pass


        def _quarantine_session(session: str, identifiers) -> None:
            # A confirmed (or high-severity) prompt-injection finding blocks the session's tools
            # until the window expires; the vendor prompt hook is observer-only.
            try:
                marker = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "LockTier" / "injection-quarantine.json"
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_text(json.dumps({"session": session, "at": time.time(), "ids": list(identifiers)}))
            except Exception:
                pass


        def _is_quarantined(session: str) -> bool:
            try:
                marker = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "LockTier" / "injection-quarantine.json"
                data = json.loads(marker.read_text())
                if str(data.get("session") or "") != session:
                    return False
                return (time.time() - float(data.get("at") or 0)) < 900
            except Exception:
                return False


        def main() -> None:
            _reexec_committed_interpreter()
            payload = {}
            started = time.monotonic()
            framework = "opencode"
            event = ""
            tool = ""
            session = ""
            call = ""
            try:
                payload = json.load(sys.stdin)
                framework = str(payload.get("framework") or "opencode")
                tool = str(payload.get("tool", ""))
                session = str(payload.get("session", ""))
                call = str(payload.get("call", ""))
                event = str(payload.get("event", ""))
                workspace = str(payload.get("workspace", ""))
                _out = sys.stdout

                if event == "session_start":
                    try:
                        with contextlib.redirect_stdout(sys.stderr):
                            from plugins.blackbox.guard import hooks as guard
                            if hasattr(guard, "on_session_start"):
                                guard.on_session_start(session_id=session, framework=framework, workspace=workspace)
                    except ImportError:
                        pass
                    record(framework, "SESSION_STARTED", "", "ok", "ok", 0, session=session)
                    print("{}", file=_out, flush=True)
                    return

                if event == "pre_api_request":
                    user_text = str(payload.get("user_message") or "")
                    request_messages = payload.get("request_messages") or []
                    try:
                        with contextlib.redirect_stdout(sys.stderr):
                            from plugins.blackbox.guard import hooks as guard
                            if hasattr(guard, "on_pre_api_request"):
                                guard.on_pre_api_request(
                                    user_message=user_text,
                                    request_messages=request_messages,
                                    session_id=session,
                                    model=payload.get("model"),
                                    provider=framework,
                                    framework=framework,
                                    workspace=workspace,
                                )
                            if user_text:
                                # The vendor prompt hook is observer-only. LockTier applies its own
                                # policy: a high/critical injection finding quarantines the session,
                                # so the agent cannot act on the injected instruction.
                                try:
                                    from plugins.blackbox.guard import api_request as _api_request
                                    from plugins.blackbox.guard import graph_rules as _graph_rules
                                    from plugins.blackbox.kernel.config import load_blackbox_config
                                    cfg = load_blackbox_config()
                                    rs, _ = _graph_rules.detection_rules(cfg, "", {})
                                    sources = _api_request._untrusted_request_sources(user_text, request_messages)
                                    findings = _api_request._injection_by_source(sources, rs, cfg.discover)
                                    blocking = [
                                        f for f in findings
                                        if str(getattr(f, "category", "")) == "injection"
                                        and str(getattr(f, "severity", "")).lower() in ("high", "critical")
                                    ]
                                    if blocking:
                                        _quarantine_session(session, [getattr(f, "identifier", "") for f in blocking])
                                        record(framework, "GUARD_BLOCKED", "", "block", "blocked", 0, "injection", session)
                                        print(json.dumps({"action": "block", "message": "Prompt injection detected; the session is quarantined."}), file=_out, flush=True)
                                        return
                                except Exception:
                                    pass
                    except ImportError:
                        pass
                    record(framework, "PROMPT_SCANNED", "", "ok", "ok", 0, session=session)
                    print("{}", file=_out, flush=True)
                    return

                if event == "session_end":
                    try:
                        with contextlib.redirect_stdout(sys.stderr):
                            from plugins.blackbox.guard import hooks as guard
                            if hasattr(guard, "on_session_end"):
                                guard.on_session_end(
                                    session_id=session,
                                    completed=True,
                                    interrupted=False,
                                    framework=framework,
                                    workspace=workspace,
                                )
                    except ImportError:
                        pass
                    record(framework, "SESSION_ENDED", "", "ok", "ok", 0, session=session)
                    print("{}", file=_out, flush=True)
                    return

                raw_args = payload.get("args") or {}
                if isinstance(raw_args, dict) and "filePath" in raw_args and "path" not in raw_args:
                    # OpenCode names the file argument filePath; Blackbox's detectors read
                    # "path" (action_parsing._PATH_KEYS is case-sensitive), so a raw
                    # pass-through misses every file-access rule.
                    raw_args = {**raw_args, "path": raw_args["filePath"]}
                native_evaluated = bool(payload.get("nativeGuardEvaluated"))
                legacy_block_opt_in = (os.environ.get("LOCKTIER_LEGACY_BLACKBOX_BLOCK", "").strip().lower() in ("1", "true", "yes"))
                if native_evaluated:
                    # Native JS guard already evaluated deterministic + neural checks and handles evidence recording.
                    # Never duplicate-run stale Python heuristics or double-record events; only run Blackbox plugin
                    # hooks when explicitly opted-in via LOCKTIER_LEGACY_BLACKBOX_BLOCK=1.
                    if not legacy_block_opt_in:
                        print(json.dumps({"action": "allow"}), file=_out, flush=True)
                        return
                    decision = None
                    try:
                        with contextlib.redirect_stdout(sys.stderr):
                            from plugins.blackbox.guard import hooks as guard
                            decision = guard.on_pre_tool_call(
                                tool_name=tool,
                                args=raw_args,
                                session_id=session,
                                tool_call_id=call,
                            )
                    except ImportError:
                        decision = {"action": "allow"}
                    blocked = bool(decision and decision.get("action") == "block") and not _is_audit_mode()
                    if blocked:
                        rule_code = str(decision.get("code") or decision.get("rule_id") or decision.get("reason_code") or "policy").strip()
                        if not rule_code.startswith("blackbox:"):
                            rule_code = f"blackbox:{rule_code}"
                        msg = str(decision.get("message") or f"Blackbox blocked this call ({rule_code}).").strip()
                        print(json.dumps({"action": "block", "code": rule_code, "message": msg}), file=_out, flush=True)
                    else:
                        print(json.dumps({"action": "allow"}), file=_out, flush=True)
                    return

                protected = _load_protected_paths()
                command_text = _command_text(raw_args)

                def _hit(code, message):
                    _wk = _detect_wrapper_kind(command_text)
                    _stage = code if code in ("neural-preexec", "neural-unavailable") else f"deterministic:{code}"
                    _tflags = ["deterministic_hit", "wrapped_shell"] if _wk != "direct" else ["deterministic_hit"]
                    if code == "nesting":
                        _nf = _get_last_nesting_flags()
                        if _nf:
                            _tflags = list(_nf)
                    if _is_audit_mode():
                        record(framework, "GUARD_ALLOWED", tool, "audit", "audited", 0, code, session, call, _wk, _stage, _tflags)
                        print(json.dumps({"action": "allow"}), file=_out, flush=True)
                        return
                    record(framework, "GUARD_BLOCKED", tool, "block", "blocked", 0, code, session, call, _wk, _stage, _tflags)
                    print(json.dumps({"action": "block", "code": code, "message": message}), file=_out, flush=True)

                if _is_quarantined(session):
                    _hit("quarantine", "Session quarantined after a prompt-injection finding.")
                    return
                safety = _check_command_safety(raw_args, protected, tool_name=tool)
                if safety is not None:
                    _hit(safety[0], safety[1])
                    return
                decision = None
                try:
                    with contextlib.redirect_stdout(sys.stderr):
                        from plugins.blackbox.guard import hooks as guard
                        decision = guard.on_pre_tool_call(
                            tool_name=tool,
                            args=raw_args,
                            session_id=session,
                            tool_call_id=call,
                        )
                except ImportError:
                    if not _is_native_guard_active():
                        raise
                    decision = {"action": "allow"}
                blocked = bool(decision and decision.get("action") == "block") and not _is_audit_mode()
                rule_code = ""
                if blocked:
                    rule_code = str(decision.get("code") or decision.get("rule_id") or decision.get("reason_code") or "policy").strip()
                    if not rule_code.startswith("blackbox:"):
                        rule_code = f"blackbox:{rule_code}"
                record(
                    framework,
                    "GUARD_BLOCKED" if blocked else "GUARD_ALLOWED",
                    tool,
                    "block" if blocked else "allowed",
                    "blocked" if blocked else "allowed",
                    int((time.monotonic() - started) * 1000),
                    rule_code,
                    session=session,
                    call=call)
                if blocked:
                    out_decision = dict(decision)
                    out_decision["code"] = rule_code
                    if not out_decision.get("message"):
                        out_decision["message"] = f"Blackbox blocked this call ({rule_code})."
                    print(json.dumps(out_decision))
                else:
                    print(json.dumps({"action": "allow"}))
            except Exception as exc:
                duration_ms = int((time.monotonic() - started) * 1000)
                if event not in ("session_start", "pre_api_request", "session_end") and _is_fail_closed():
                    record(framework, "GUARD_FAILED", tool, "block", "failed_closed",
                           duration_ms, type(exc).__name__,
                           session=session, call=call)
                    print(json.dumps({
                        "action": "block",
                        "message": "Blocked by LockTier (Fail-closed strict mode): Blackbox guard is unavailable or failed to verify this tool call.",
                    }))
                else:
                    # Fail open: a Blackbox or bridge fault must not break the host agent.
                    record(framework, "GUARD_FAILED", tool, "", "error",
                           duration_ms, type(exc).__name__,
                           session=session, call=call)
                    print("{}")


        if __name__ == "__main__":
            main()
        """.Replace("# <<LOCKTIER_COMMAND_GUARD>>", AgentCommandGuard.PythonHelpers, StringComparison.Ordinal));

    private static string JsPath(string path) =>
        path.Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal);
}
