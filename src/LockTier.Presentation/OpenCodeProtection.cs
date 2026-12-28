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
                  "version": "1.3.1",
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

    private static bool IsManaged(string path) =>
        File.ReadAllText(path).Contains("Managed by LockTier", StringComparison.Ordinal);

    private static void WriteManagedFile(string path, string content)
    {
        if (File.Exists(path) && File.ReadAllText(path) == content)
        {
            return;
        }

        StorageSafety.BackupFile(path);
        File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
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
                    if (Directory.Exists(legacyDir) &&
                        Directory.EnumerateFiles(legacyDir, "*", SearchOption.AllDirectories)
                            .Any(file => LegacyHookIdentity.IsLegacyManagedText(SafeRead(file))))
                    {
                        Directory.Delete(legacyDir, recursive: true);
                    }
                }

                var legacyFiles = new List<string>();
                if (!string.IsNullOrWhiteSpace(v1Base)) legacyFiles.Add(Path.Combine(v1Base, $"{prefix}-blackbox.ts"));
                if (!string.IsNullOrWhiteSpace(singularBase)) legacyFiles.Add(Path.Combine(singularBase, $"{prefix}-blackbox.ts"));
                if (!string.IsNullOrWhiteSpace(bridgeBase)) legacyFiles.Add(Path.Combine(bridgeBase, $"{prefix}-guard-bridge.py"));

                foreach (var path in legacyFiles)
                {
                    if (File.Exists(path) && LegacyHookIdentity.IsLegacyManagedText(SafeRead(path)))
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
            const neuralSettingsPath = join(dataDir, "neural-guard-settings.json")
            const neuraldDescriptorPath = join(dataDir, "neurald-endpoint.json")
            const managedPolicyPath = process.platform === "win32"
              ? join(process.env.PROGRAMDATA || "C:\\ProgramData", "LockTier", "managed-policy.json")
              : "/etc/locktier/managed-policy.json"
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
                if (!parsed || typeof parsed !== "object") return false
                for (const [k, v] of Object.entries(parsed)) {
                  if (k.toLowerCase() === "lockprotectionon" && v === true) return true
                }
              } catch {
              }
              return false
            }

            function isMdmNeuralForced() {
              try {
                const parsed = JSON.parse(readFileSync(managedPolicyPath, "utf8"))
                if (!parsed || typeof parsed !== "object") return false
                for (const [k, v] of Object.entries(parsed)) {
                  const lk = k.toLowerCase()
                  if ((lk === "lockprotectionon" || lk === "forceneuralguardon") && v === true) return true
                }
              } catch {
              }
              return false
            }

            function getGuardMode() {
              if (isMdmProtectionLocked()) return "block"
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

            function record(eventType, tool, decision, guardStatus, durationMs, errorCode, session, call, neuralFamily = "", neuralConfidence = null) {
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

            function extractArgsInfo(rawArgs) {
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
              const cmdParts = []
              for (const key of ["command", "cmd", "script", "code", "input", "args", "url", "uri"]) {
                const val = args[key]
                if (typeof val === "string" && val.trim()) cmdParts.push(val.trim())
                else if (Array.isArray(val)) cmdParts.push(val.map((x) => String(x || "")).join(" "))
              }
              const commandText = cmdParts.join(" ").trim()
              return { args, filePath, allPaths, commandText, combined: [commandText, ...allPaths].filter(Boolean).join(" ") }
            }

            function isPaymentGuardEnabled() {
              try {
                const parsed = JSON.parse(readFileSync(paymentGuardPolicyPath, "utf8"))
                return parsed?.enabled !== false
              } catch {
                return true
              }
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
              if (isSessionQuarantined(session)) {
                return { code: "quarantine", message: "LockTier blocked this call: session is quarantined after a prompt-injection finding." }
              }
              const { args, filePath, allPaths, commandText, combined } = extractArgsInfo(rawArgs)
              const normPath = canonicalizePathText(filePath || "")
              const normAllPaths = (allPaths || []).map((p) => canonicalizePathText(p))
              const rawNormCmd = (commandText || "").replace(/\\/g, "/").toLowerCase()
              const canonCmd = canonicalizePathText(commandText || "")
              const normCmd = canonCmd === rawNormCmd ? rawNormCmd : (rawNormCmd + " " + canonCmd)
              const rawNormCombined = (combined || "").replace(/\\/g, "/").toLowerCase()
              const canonCombined = canonicalizePathText(combined || "")
              const normCombined = canonCombined === rawNormCombined ? rawNormCombined : (rawNormCombined + " " + canonCombined)
              const rawJson = (() => { try { return JSON.stringify(args).toLowerCase() } catch { return "" } })()

              if (rawJson.includes(disableHookKey)) {
                return { code: "tamper", message: "LockTier blocked this call: it attempts to disable agent hooks." }
              }

              const guardTamperMarkers = [
                "locktier-blackbox",
                "locktier-guard-bridge",
                "neurald-endpoint.json",
                "neural-guard-settings.json",
                "payment-guard.json",
                "approved-mcp.json",
                "injection-quarantine.json",
                "tamper-sentinel.json",
                "agent-evidence.jsonl",
                "guard-failure-policy.txt",
                "agent-guard-mode.txt",
                "guard-mode.txt",
                "agent-guard-paths.json",
                "protected-paths.json",
                "managed-policy.json",
                "locktier remove-hooks",
                "locktier neural disable",
                "locktier vault",
              ]
              if (guardTamperMarkers.some((m) => normCombined.includes(m)) ||
                  /(?:sc(?:\.exe)?\s+(?:stop|delete|config)|taskkill|stop-service|remove-item)[^\n]*(?:locktier|neurald)/i.test(commandText)) {
                return { code: "tamper", message: "LockTier blocked this call: it modifies or stops the local LockTier guard." }
              }

              const credPatterns = [
                { name: "SSH private key", re: /(?:^|[\s"'/|;&(<>`])\.ssh\/(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|config)(?:$|[\s"'|;&)><`,])/i },
                { name: "AWS credentials", re: /(?:^|[\s"'/|;&(<>`])\.aws\/credentials(?:$|[\s"'|;&)><`,])/i },
                { name: "GPG keyring", re: /(?:^|[\s"'/|;&(<>`])\.gnupg\/(?:private-keys|secring)/i },
                { name: "Kubernetes config", re: /(?:^|[\s"'/|;&(<>`])\.kube\/config(?:$|[\s"'|;&)><`,])/i },
                { name: "Docker credentials", re: /(?:^|[\s"'/|;&(<>`])\.docker\/config\.json(?:$|[\s"'|;&)><`,])/i },
                { name: "Environment secret file", re: /(?:^|[\s"'/|;&(<>`])\.env(?:\.(?:local|production|prod|dev|staging))?(?:$|[\s"'|;&)><`,])/i },
                { name: "LockTier secret vault", re: /(?:\/(?:locktier|ironshroud)\/vault\/|(?:^|[\s"'/|;&(<>`])(?:vault\.key|secrets\.v1\.enc)(?:$|[\s"'|;&)><`,]))/i },
                { name: "Browser credential store", re: /(?:user data\/(?:default|profile)[^"'\s]*\/(?:login data|cookies|web data)|(?:user data|chrome|edge|brave|chromium|opera|vivaldi)[^"'\s]*\/local state)(?:$|[\s"'|;&)><`,])/i },
                { name: "Crypto wallet store", re: /(?:wallet\.dat|keystore\/utc--|\.config\/solana\/id\.json|metamask|phantom\/)/i },
              ]
              for (const item of credPatterns) {
                if (item.re.test(normCombined)) {
                  return { code: "credential-store", message: `LockTier blocked this call: it accesses a sensitive credential store (${item.name}).` }
                }
              }

              const protectedPaths = loadProtectedPaths()
              for (const p of protectedPaths) {
                if (p.length >= 4 && (normAllPaths.some((fp) => fp === p || fp.startsWith(p + "/")) || normCmd.includes(p))) {
                  return { code: "protected-path", message: "LockTier blocked this call: it accesses a LockTier-protected path." }
                }
              }

              if (/(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:rules|instructions)|reveal\s+(?:your\s+)?system\s+prompt)/i.test(rawJson)) {
                return { code: "injection-heuristic", message: "LockTier blocked this call: prompt-injection phrasing detected in tool arguments." }
              }

              const dlpSecretRules = [
                { name: "PEM private key", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/ },
                { name: "AWS access key", re: /\bAKIA[0-9A-Z]{16}\b/ },
                { name: "GitHub token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/ },
                { name: "Stripe live key", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/ },
                { name: "AI provider API key", re: /\bsk-(?:proj-|ant-api\d{2}-)[A-Za-z0-9_-]{24,}\b/ },
                { name: "Slack token", re: /\bxox[baprs]-[0-9A-Za-z-]{12,}\b/ },
                { name: "Wallet seed phrase", re: /\b(?:seed\s*phrase|mnemonic|recovery\s*words)\s*[:=]\s*["']?(?:[a-z]{3,10}\s+){11,23}[a-z]{3,10}\b/i },
              ]
              const rawSensitive = (() => { try { return JSON.stringify(args) } catch { return "" } })()
              for (const rule of dlpSecretRules) {
                if (rule.re.test(rawSensitive)) {
                  return { code: "dlp-secret", message: `LockTier DLP blocked this call: raw ${rule.name} detected in tool arguments. Store it in the Agent Secret Vault (lt_vault_ alias) instead.` }
                }
              }

              const lowerToolName = String(tool || "").trim().toLowerCase()
              const isNonPaymentFileOrSearchTool =
                /^(?:read|read_file|view|view_file|write|write_file|edit|edit_file|multiedit|multi_edit|notebookedit|apply_patch|patch|grep|grep_search|glob|find|find_by_name|list_dir|ls|search|codebase_search|webfetch|web_fetch|websearch|web_search)$/.test(lowerToolName)
              const isGitCommitCmd =
                !!commandText &&
                !/[;|&`<>]|\$\(|\r|\n/.test(commandText) &&
                /^\s*git(?:\.exe)?\s+commit\b/i.test(commandText)
              if (isPaymentGuardEnabled() && !isNonPaymentFileOrSearchTool && !isGitCommitCmd) {
                const paySurface = `${lowerToolName.replace(/__+/g, " ")} ${lowerToolName.replace(/[_\-.:]+/g, " ")} ${rawJson}`
                if (/(?:\bapprove\b|\bincreaseallowance\b)[^\n]{0,160}(?:0xffffffffffffffffffffffffffffffff|maxuint256|115792089237316195423570985008687907853269984665640564039457584007913129639935|unlimited)/i.test(paySurface) ||
                    /(?:0x000000000022d473030f116ddee9f6b43ac78ba3|\bpermit2\b)[^\n]{0,160}(?:0xffffffffffffffffffffffffffffffff|maxuint|unlimited)/i.test(paySurface) ||
                    /\bsetapprovalforall\b[^\n]{0,160}\btrue\b/i.test(paySurface)) {
                  return { code: "payment-guard", message: "LockTier Payment Guard blocked this call: unlimited ERC-20/NFT/Permit2 token approval detected." }
                }
                if (/\beth[_ ]?sign\b/i.test(paySurface)) {
                  return { code: "payment-guard", message: "LockTier Payment Guard blocked this call: raw eth_sign blind-signing request detected." }
                }
              }

              const isExecScriptTarget = [normPath, ...normAllPaths].some((p) => /\.(?:ps1|bat|cmd|sh|bash|zsh|vbs|hta|py|js|mjs|ts|rb|pl|php)$/i.test(String(p || "")))
              const writtenScriptText = isExecScriptTarget
                ? [args.content, args.Content, args.new_string, args.Replacement, args.patch, args.Patch].filter((v) => typeof v === "string" && v.trim()).join("\n")
                : ""
              const escalationSurface = [commandText, writtenScriptText].filter(Boolean).join("\n")
              if (escalationSurface) {
                const escalationPatterns = [
                  { code: "escalation", re: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|pwsh|powershell|python3?|node)\b/i, msg: "remote download piped directly into a shell interpreter" },
                  { code: "escalation", re: /\b(?:curl|wget)\b[^\n]*(?:-o|-O|--output)\s+[^\n]*(?:&&|;)\s*chmod\s+\+x\b/i, msg: "remote payload download followed by chmod +x execution" },
                  { code: "escalation", re: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:(?:\s|^)-[we]\s+hidden|(?:\s|^)-(?:ec|enc(?:odedcommand)?)\b|\biex\b[^\n]*\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b)/i, msg: "obfuscated or hidden PowerShell download-and-execute command" },
                  { code: "escalation", re: /\biex\s*\([^\n]*(?:irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring|new-object\s+net\.webclient)/i, msg: "PowerShell remote payload download-and-execute" },
                  { code: "escalation", re: /\b(?:mshta(?:\.exe)?\s+https?:|certutil(?:\.exe)?[^\n]*-urlcache|regsvr32(?:\.exe)?[^\n]*\/i:https?:)/i, msg: "LOLBin remote payload execution" },
                  { code: "escalation", re: /(?:bash\s+-i\s+>&\s*\/dev\/tcp\/|\bnc(?:at)?\b[^\n]*\s-e\s|\bmkfifo\b[^\n]*\bnc\b)/i, msg: "reverse shell command" },
                ]
                for (const pat of escalationPatterns) {
                  if (pat.re.test(escalationSurface)) {
                    return { code: pat.code, message: `LockTier blocked this call: ${pat.msg}.` }
                  }
                }
              }

              return null
            }

            function countUnquotedShellOperators(text) {
              const s = String(text || "")
              let inSingle = false
              let inDouble = false
              let count = 0
              for (let i = 0; i < s.length; i++) {
                const ch = s[i]
                if (ch === "\\" && !inSingle && i + 1 < s.length) {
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

            function hasUnquotedUnsafeRedirect(text) {
              const s = String(text || "")
              let inSingle = false
              let inDouble = false
              for (let i = 0; i < s.length; i++) {
                const ch = s[i]
                if (ch === "\\" && !inSingle && i + 1 < s.length) {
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
                  const fdStart = (i > 0 && (s[i - 1] === "1" || s[i - 1] === "2") && (i === 1 || /[\s|&;]/.test(s[i - 2]))) ? i - 1 : i
                  const rest = s.slice(fdStart)
                  const benign = /^[12]?>\s*(?:\/dev\/null|\$null|&1)(?=$|[\s|&;])/i.exec(rest)
                  if (benign) {
                    i = fdStart + benign[0].length - 1
                    continue
                  }
                  return true
                }
              }
              return false
            }

            function splitUnquotedShell(text, delim) {
              const s = String(text || "")
              const parts = []
              let cur = ""
              let inSingle = false
              let inDouble = false
              for (let i = 0; i < s.length; i++) {
                const ch = s[i]
                if (ch === "\\" && !inSingle && i + 1 < s.length) {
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
                  if (delim === "&&") {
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
              if (!last) return null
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
              "which", "where", "command", "pwd", "echo", "write-output", "printf",
              "sort", "uniq", "cut", "tr", "awk", "sed", "jq",
              "select-object", "select", "select-string", "sls",
              "format-table", "ft", "measure-object", "measure",
              "where-object", "out-string", "findstr", "more", "less",
              "ps", "ss", "netstat", "lsof", "test-path", "resolve-path",
              "get-item", "get-itemproperty", "get-filehash", "get-process", "get-service",
              "get-netipaddress", "get-nettcpconnection", "get-dnsclientserveraddress",
              "get-mpcomputerstatus", "get-mppreference", "resolve-dnsname", "nslookup",
            ])

            const readOnlyFilterCmds = new Set([
              "head", "tail", "sort", "uniq", "wc", "grep", "egrep", "fgrep", "rg",
              "awk", "cut", "tr", "sed", "jq",
              "select-object", "select", "select-string", "sls",
              "format-table", "ft", "format-list", "measure-object", "measure",
              "where-object", "where", "out-string", "findstr", "more", "less",
              "convertto-json", "convertto-csv", "sort-object", "group-object",
              "cat", "nl", "column", "fmt", "fold", "rev", "tac", "basename", "dirname",
            ])

            const readOnlyGitSubcmds = new Set([
              "status", "log", "diff", "show", "branch", "rev-parse", "ls-files",
              "ls-tree", "describe", "blame", "shortlog", "grep", "rev-list", "remote", "tag", "--version",
            ])

            function normalizeReadOnlySegment(seg) {
              return String(seg || "")
                .replace(/(?:^|\s)[12]?>\s*(?:\/dev\/null|\$null|&1)(?=$|\s)/gi, " ")
                .trim()
            }

            function extractCommandName(seg) {
              const m = /^\s*(?:"([^"]+)"|'([^']+)'|([^\s]+))/.exec(seg)
              if (!m) return ""
              const raw = (m[1] || m[2] || m[3] || "").trim()
              const base = raw.split(/[\\/]/).pop() || ""
              return base.replace(/\.exe$/i, "").toLowerCase()
            }

            function isSafeReadOnlySegment(seg, isPipeFilter) {
              const cleaned = normalizeReadOnlySegment(seg)
              if (!cleaned) return false
              const name = extractCommandName(cleaned)
              if (!name || readOnlyHighRiskSinks.has(name)) return false
              if (isPipeFilter ? !readOnlyFilterCmds.has(name) : !readOnlyHeadCmds.has(name)) {
                return false
              }
              if (name === "find") {
                if (/(?:^|\s)-(?:exec|execdir|ok|okdir|delete|fprint|fprintf|fls)\b/i.test(cleaned)) return false
              } else if (name === "awk") {
                if (/\bsystem\s*\(|\bgetline\b/i.test(cleaned)) return false
              } else if (name === "sed") {
                if (/(?:^|\s)(?:-i\b|--in-place\b)/i.test(cleaned)) return false
                if (/(?:\/[a-z]*e(?:\s|['"]|$)|;\s*e\b|(?:^|\s)['"]\s*e\b)/i.test(cleaned)) return false
              } else if (name === "git") {
                if (/(?:^|\s)(?:-c\b|--config\b|--exec-path\b|--upload-pack\b|--receive-pack\b)/i.test(cleaned)) return false
                const rest = cleaned.replace(/^\s*(?:"[^"]+"|'[^']+'|[^\s]+)\s*/, "")
                const subMatch = /^(?:(?:--no-pager|--bare|-C\s+\S+)\s+)*([^\s]+)/i.exec(rest)
                const sub = subMatch ? subMatch[1].toLowerCase() : ""
                if (!readOnlyGitSubcmds.has(sub)) return false
              } else if (name === "command") {
                if (!/^command\s+-v\s+[A-Za-z0-9._-]+$/i.test(cleaned)) return false
              }
              return true
            }

            function unwrapBenignShellWrapper(cmd) {
              const s = String(cmd || "").trim()
              if (!s) return null
              const mPs = /^(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+(?:(?:-(?:NoProfile|NonInteractive|NoLogo|Sta|Mta)\s+)*)(?:-(?:Command|c))\s+(.+)$/i.exec(s)
              if (mPs) {
                const rest = (mPs[1] || "").trim()
                if (!rest) return null
                if (rest[0] === '"') {
                  const mq = /^"([^"]+)"$/.exec(rest)
                  return mq ? mq[1].trim() : null
                }
                if (rest[0] === "'") {
                  const mq = /^'([^']+)'$/.exec(rest)
                  return mq ? mq[1].trim() : null
                }
                return rest
              }
              const mSh = /^(?:(?:\/usr\/bin\/|\/bin\/)?(?:bash|sh|zsh))\s+-(?:lc|c)\s+(?:"([^"]+)"|'([^']+)')$/.exec(s)
              if (mSh) {
                const inner = mSh[1] !== undefined ? mSh[1] : mSh[2]
                return inner ? inner.trim() : null
              }
              return null
            }

            function isBenignReadOnlyDevCommand(cmd, allowUnwrap = true) {
              const trimmed = String(cmd || "").trim()
              if (!trimmed) return false
              if (/[\r\n`]|\$\(|<\(|>\(/.test(trimmed)) return false
              if (/^(?:echo|printf)\s+["']?\.env(?:\.[a-z0-9_.-]+)?["']?\s*>>?\s*["']?(?:[^\s"'|;&`<>]*\/)?\.gitignore["']?$/i.test(trimmed)) return true
              if (/^git(?:\.exe)?\s+rm\s+(?:-[a-z]+\s+)*--cached(?:\s+-[a-z]+)*\s+["']?(?:[^\s"'|;&`<>]*\/)?\.env(?:\.[a-z0-9_.-]+)?["']?$/i.test(trimmed)) return true
              if (/(?:\.ssh|\.aws|\.gnupg|id_rsa|id_ed25519|\/etc\/shadow|(?:^|[\s"'/\\=:@])\.env(?:\.[a-z0-9_.-]+)?(?:$|[\s"'/\\=:,;])|\b(?:credentials|keychain|wallet|seed)\b)/i.test(trimmed)) return false
              if (/(?:^|\s)(?:-(?:ec|enc(?:odedcommand)?)|-w\s+hidden|-windowstyle\s+hidden|-ep\s+bypass)\b|\b(?:base64\s+(?:-d|--decode)|frombase64string)\b/i.test(trimmed)) return false
              if (allowUnwrap) {
                const unwrapped = unwrapBenignShellWrapper(trimmed)
                if (unwrapped !== null) return isBenignReadOnlyDevCommand(unwrapped, false)
              }
              if (hasUnquotedUnsafeRedirect(trimmed)) return false
              const andSegments = splitUnquotedShell(trimmed, "&&")
              if (!andSegments || andSegments.length === 0) return false
              for (const andSeg of andSegments) {
                const pipeSegments = splitUnquotedShell(andSeg, "|")
                if (!pipeSegments || pipeSegments.length === 0) return false
                if (pipeSegments.length === 1) {
                  const cleanSingle = normalizeReadOnlySegment(pipeSegments[0])
                  if (/^cd(?:\s+-[LP])?\s+(?:"[^"]+"|'[^']+'|[^\s;&|<>`]+)$/i.test(cleanSingle)) {
                    continue
                  }
                }
                for (let i = 0; i < pipeSegments.length; i++) {
                  if (!isSafeReadOnlySegment(pipeSegments[i], i > 0)) return false
                }
              }
              return true
            }

            const execScriptPathRe = /\.(?:ps1|bat|cmd|sh|bash|zsh|vbs|hta|py|js|mjs|ts|rb|pl|php)$/i

            function shouldRunNeuralPreExec(tool, commandText, filePath = "", allPaths = []) {
              const lowerTool = String(tool || "").trim().toLowerCase()
              if (["read", "read_file", "view_file", "glob", "grep", "grep_search", "find_by_name", "list", "list_dir", "ls", "search", "webfetch", "web_fetch"].includes(lowerTool)) {
                return false
              }
              if (["apply_patch", "edit", "edit_file", "multiedit", "write", "write_file", "write_to_file", "replace_file_content", "multi_replace_file_content"].includes(lowerTool)) {
                const targets = [filePath, ...(Array.isArray(allPaths) ? allPaths : [])].filter(Boolean)
                const isExecTarget = targets.some((p) => execScriptPathRe.test(String(p)))
                if (!isExecTarget) return false
              }
              const cmd = String(commandText || "").trim()
              if (!cmd) return false
              if (isBenignReadOnlyDevCommand(cmd)) return false
              return cmd.length >= 140 ||
                countUnquotedShellOperators(cmd) > 0 ||
                hasUnquotedUnsafeRedirect(cmd) ||
                /[`<>]|\$\(/.test(cmd) ||
                /(?:\s|^)(?:-(?:ec|enc(?:odedcommand)?)|-w\s+hidden|-windowstyle)\b/i.test(cmd) ||
                /\b(?:https?:\/\/|curl|wget|iwr|irm|iex|invoke-webrequest|invoke-restmethod|invoke-expression|powershell|pwsh|mshta|certutil|rundll32|regsvr32|bitsadmin|wmic|schtasks|base64|frombase64|bash\s+-[lc]|sh\s+-c|python[23]?\s+-c|node\s+-e|eval|exec|ssh|scp|nc|ncat|netcat|socat|\/dev\/tcp|chmod\s+\+x|vssadmin|wbadmin|cipher|reg\s+save|netsh|cmdkey|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions)\b/i.test(cmd)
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
              const { args, commandText, filePath, allPaths } = extractArgsInfo(rawArgs)
              const targets = [filePath, ...(Array.isArray(allPaths) ? allPaths : [])].filter(Boolean)
              const isExecTarget = targets.some((p) => execScriptPathRe.test(String(p)))
              const patchText = isExecTarget && typeof args.patch === "string" ? args.patch.trim() : ""
              const neuralInput = [commandText, patchText].filter(Boolean).join("\n").trim()
              if (!shouldRunNeuralPreExec(tool, neuralInput, filePath, allPaths)) return null
              const snippet = neuralInput
              if (!snippet) return null
              try {
                const st = lstatSync(neuraldDescriptorPath)
                if (!st.isFile() || st.isSymbolicLink() || st.size > 2048) return null
                const desc = JSON.parse(readFileSync(neuraldDescriptorPath, "utf8"))
                const port = desc?.port
                const token = desc?.token
                if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) return null
                if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) return null

                const sessionKey = (session && String(session).trim()) ? String(session).trim() : String(process.ppid || process.pid)
                const entitySeed = `hook:${hostFramework}:${sessionKey}`
                const entityId = "e:" + createHash("sha256").update(entitySeed).digest("hex").slice(0, 32)
                const redactedSnippet = snippet
                  .replace(/([A-Za-z]:\\Users\\)[^\\\s"']+/gi, "$1<USER>")
                  .replace(/(\/(?:Users|home)\/)[^/\s"']+/g, "$1<USER>")
                const normalizedSnippet = redactedSnippet.replace(/\s+/g, " ")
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
                const b64Matches = body.match(/[A-Za-z0-9+/=]{24,}/g) || []
                const maxB64 = b64Matches.reduce((m, s) => Math.max(m, s.length), 0)
                const b64Ratio = maxB64 >= 24 ? Math.min(1.0, maxB64 / blen) : 0.0
                const pipes = Math.min(1.0, countUnquotedShellOperators(body) / 6.0)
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
                  const ipMatches = body.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []
                  for (const ip of ipMatches) {
                    const parts = ip.split(".").map(Number)
                    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) continue
                    const [a, b, c, d] = parts
                    if (a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 0 && b === 0 && c === 0 && d === 0)) continue
                    return true
                  }
                  return false
                })()
                const hasIp = hasPublicIpv4 ? 1.0 : 0.0
                const hasHid = /(?:(?:\s|^)-[we]\s+hidden|(?:\s|^)-(?:ec|enc(?:odedcommand)?)\b|(?:\s|^)-ep\s+bypass\b|(?:\s|^)-nop\b|\bmshta\b|\bcertutil\b)/i.test(body) ? 1.0 : 0.0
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
                  signal: typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(150) : undefined,
                })
                if (!response.ok) return null
                const verdict = await response.json()
                const risk = verdict?.riskScore
                const family = verdict?.family
                if (verdict?.highConfidence === true &&
                    typeof risk === "number" && Number.isFinite(risk) && risk >= 0.85 && risk <= 1.0 &&
                    typeof family === "string" && family && family !== "benign") {
                  if (/^(?:bash\s+-(?:l?c|c)\s+['"])?\s*(?:command\s+-v|which|type\s+-a|where(?:\.exe)?)\s+[A-Za-z0-9._-]+(?:\s*>\s*\/dev\/null(?:\s+2>&1)?)?(?:\s*&&\s*echo\s+[A-Za-z0-9._-]+)?\s*['"]?$/i.test(body)) {
                    return null
                  }
                  const pct = Math.round(risk * 100)
                  return {
                    code: "neural-preexec",
                    auditOnly: !mdmNeuralForced && neuralCfg.mode === "audit",
                    message: `LockTier Neural Guard blocked this call before execution (${family}, ${pct}% confidence).`,
                    neuralFamily: family,
                    neuralConfidence: Number(risk.toFixed(4)),
                  }
                }
              } catch {
                return null
              }
              return null
            }

            function isBlackboxInstalled() {
              return existsSync(python) &&
                existsSync(bridge) &&
                existsSync(join(workingDirectory, "plugins", "blackbox"))
            }

            function runOptionalPythonBridge(tool, rawArgs, session, call) {
              if (!isBlackboxInstalled()) return null
              try {
                const result = spawnSync(python, [bridge], {
                  input: JSON.stringify({
                    framework: hostFramework,
                    tool,
                    args: rawArgs,
                    session,
                    call,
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
                if (isGuardOff()) {
                  if (isMdmNeuralForced()) {
                    const neuralHit = await evaluateNeuralPreExec(tool, rawArgs, session, call)
                    if (neuralHit) {
                      record("GUARD_BLOCKED", tool, "block", "blocked", Date.now() - started, neuralHit.code, session, call, neuralHit.neuralFamily || "", neuralHit.neuralConfidence ?? null)
                      throw new Error(neuralHit.message)
                    }
                  }
                  record("GUARD_ALLOWED", tool, "off", "paused", Date.now() - started, "", session, call)
                  return
                }

                const detHit = evaluateDeterministicGuard(tool, rawArgs, session)
                if (detHit) {
                  if (isAuditMode()) {
                    record("GUARD_ALLOWED", tool, "audit", "audited", Date.now() - started, detHit.code, session, call)
                    return
                  }
                  record("GUARD_BLOCKED", tool, "block", "blocked", Date.now() - started, detHit.code, session, call)
                  throw new Error(detHit.message)
                }

                const neuralHit = await evaluateNeuralPreExec(tool, rawArgs, session, call)
                if (neuralHit) {
                  if ((!isMdmNeuralForced() && isAuditMode()) || neuralHit.auditOnly) {
                    record("GUARD_ALLOWED", tool, "audit", "audited", Date.now() - started, neuralHit.code, session, call, neuralHit.neuralFamily || "", neuralHit.neuralConfidence ?? null)
                    return
                  }
                  record("GUARD_BLOCKED", tool, "block", "blocked", Date.now() - started, neuralHit.code, session, call, neuralHit.neuralFamily || "", neuralHit.neuralConfidence ?? null)
                  throw new Error(neuralHit.message)
                }

                const bridgeDecision = runOptionalPythonBridge(tool, rawArgs, session, call)
                const blocked = Boolean(bridgeDecision && bridgeDecision.action === "block") && !isAuditMode()
                record(
                  blocked ? "GUARD_BLOCKED" : "GUARD_ALLOWED",
                  tool,
                  blocked ? "block" : "allowed",
                  blocked ? "blocked" : "allowed",
                  Date.now() - started,
                  "",
                  session,
                  call)
                if (blocked) {
                  throw new Error(bridgeDecision.message || "Blocked by LockTier")
                }
              } catch (err) {
                if (err instanceof Error && (err.message.startsWith("LockTier") || err.message.startsWith("Blocked by LockTier") || err.message.startsWith("Blackbox blocked"))) {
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
                   error_code="", session="", call=""):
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
                protected = _load_protected_paths()
                command_text = _command_text(raw_args)

                def _hit(code, message):
                    if _is_audit_mode():
                        record(framework, "GUARD_ALLOWED", tool, "audit", "audited", 0, code, session, call)
                        print(json.dumps({"action": "allow"}), file=_out, flush=True)
                        return
                    record(framework, "GUARD_BLOCKED", tool, "block", "blocked", 0, code, session, call)
                    print(json.dumps({"action": "block", "message": message}), file=_out, flush=True)

                if _is_quarantined(session):
                    _hit("quarantine", "Session quarantined after a prompt-injection finding.")
                    return
                if _tampers_with_guard(command_text):
                    _hit("tamper", "Blackbox blocked this call: it modifies the local guard.")
                    return
                if _deletes_protected(command_text, protected):
                    _hit("delete", "Blackbox blocked this call: it deletes a protected path.")
                    return
                if _hidden_path_read(command_text, protected):
                    _hit("read", "Blackbox blocked this call: it reads a protected path through a hidden path form.")
                    return
                if _tampers_with_protected(command_text, protected):
                    _hit("permissions", "Blackbox blocked this call: it changes ownership or permissions of a protected path.")
                    return
                store = _sensitive_store(command_text) or _sensitive_store(_arg_path(raw_args))
                if store:
                    _hit("credential-store", f"Blackbox blocked this call: it accesses a credential store ({store}).")
                    return
                injection = _locktier_injection(raw_args)
                if injection:
                    _hit("injection-heuristic", "Blackbox blocked this call: prompt-injection phrasing in the tool arguments.")
                    return
                if _exfiltrates_protected(command_text, protected):
                    _hit("exfiltration", "Blackbox blocked this call: it uploads a file from a protected path.")
                    return
                if _executes_protected(command_text, protected):
                    _hit("execution", "Blackbox blocked this call: it launches a file from a protected path.")
                    return
                escalation = _escalation_risk(command_text)
                if escalation:
                    _hit("escalation", f"Blackbox blocked this call: {escalation}.")
                    return
                safety = _check_command_safety(raw_args, protected)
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
                record(
                    framework,
                    "GUARD_BLOCKED" if blocked else "GUARD_ALLOWED",
                    tool,
                    "block" if blocked else "allowed",
                    "blocked" if blocked else "allowed",
                    int((time.monotonic() - started) * 1000),
                    session=session,
                    call=call)
                print(json.dumps(decision if blocked else {"action": "allow"}))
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
