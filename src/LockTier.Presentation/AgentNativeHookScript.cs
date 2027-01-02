// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Presentation;

/// <summary>
/// Generates zero-Python native AI agent hook scripts (Node.js ESM <c>.mjs</c>, Windows PowerShell
/// <c>.ps1</c>, and POSIX <c>/bin/sh</c>) for every supported harness. Each native hook enforces
/// deterministic tamper/credential/protected-path/injection/escalation checks, queries the local
/// <c>locktier-neurald</c> sidecar on loopback (<c>127.0.0.1</c>) for Layer 13 pre-execution
/// scoring, honors <c>guard-mode.txt</c> (audit vs. block) and <c>guard-failure-policy.txt</c>
/// (fail-closed vs. fail-open), and logs structured JSONL records to <c>agent-evidence.jsonl</c>.
/// </summary>
public static class AgentNativeHookScript
{
    public static string Build(
        HookRuntimeKind runtimeKind,
        string framework,
        Func<string> pythonScriptFactory)
    {
        ArgumentNullException.ThrowIfNull(pythonScriptFactory);
        return runtimeKind switch
        {
            HookRuntimeKind.Python => pythonScriptFactory(),
            HookRuntimeKind.NodeJs => BuildNodeScript(framework),
            HookRuntimeKind.PowerShell => BuildPowerShellScript(framework),
            HookRuntimeKind.PosixShell => BuildPosixShellScript(framework),
            _ => pythonScriptFactory(),
        };
    }

#if DEBUG
    private const string NodeNeuralDisableLine = "if (process.env.LOCKTIER_DISABLE_NEURAL_HOOK === \"1\" && !mdmNeuralForced) return null";
    private const string PsNeuralDisableLine = "if ($env:LOCKTIER_DISABLE_NEURAL_HOOK -eq '1' -and -not $mdmNeuralForced) { return $null }";
#else
    private const string NodeNeuralDisableLine = "// LOCKTIER_DISABLE_NEURAL_HOOK is disabled in Release builds.";
    private const string PsNeuralDisableLine = "# LOCKTIER_DISABLE_NEURAL_HOOK is disabled in Release builds.";
#endif

    public static string BuildNodeScript(string framework)
    {
        var fw = framework.Trim().ToLowerInvariant();
        return $$"""
            #!/usr/bin/env node
            // Managed by LockTier. Python-free native Node.js pre-execution guard hook for {{fw}}.
            import { createHash } from "node:crypto"
            import { appendFileSync, lstatSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs"
            import { homedir } from "node:os"
            import { join } from "node:path"

            const FRAMEWORK = "{{fw}}"
            const DATA_ROOT = (() => {
              if (process.platform === "win32" && process.env.LOCALAPPDATA) return join(process.env.LOCALAPPDATA, "LockTier")
              if (process.platform === "darwin") return join(homedir(), "Library", "Application Support", "LockTier")
              const xdg = (process.env.XDG_DATA_HOME || "").trim()
              return join(xdg || join(homedir(), ".local", "share"), "LockTier")
            })()
            const EVIDENCE = join(DATA_ROOT, "agent-evidence.jsonl")
            const POLICY_PATH = join(DATA_ROOT, "guard-failure-policy.txt")
            const MODE_PATH = join(DATA_ROOT, "agent-guard-mode.txt")
            const LEGACY_MODE_PATH = join(DATA_ROOT, "guard-mode.txt")
            const PROTECTED_PATHS_FILE = join(DATA_ROOT, "agent-guard-paths.json")
            const LEGACY_PROTECTED_PATHS_FILE = join(DATA_ROOT, "protected-paths.json")
            const QUARANTINE_PATH = join(DATA_ROOT, "injection-quarantine.json")
            const PAYMENT_GUARD_POLICY_PATH = join(DATA_ROOT, "payment-guard.json")
            const CONFIG_PAYMENT_GUARD_POLICY_PATH = join(homedir(), ".config", "locktier", "payment-guard.json")
            const NEURAL_SETTINGS_PATH = join(DATA_ROOT, "neural-guard-settings.json")
            const NEURALD_DESCRIPTOR = join(DATA_ROOT, "neurald-endpoint.json")
            const MANAGED_POLICY_PATH = process.platform === "win32"
              ? join(process.env.PROGRAMDATA || "C:\\ProgramData", "LockTier", "managed-policy.json")
              : "/etc/locktier/managed-policy.json"
            const MACHINE_MODE_PATH = process.platform === "win32"
              ? join(process.env.PROGRAMDATA || "C:\\ProgramData", "LockTier", "agent-guard-mode.txt")
              : "/etc/locktier/agent-guard-mode.txt"
            const DISABLE_HOOK_KEY = ["disable", "all", "hooks"].join("")
            const PATCH_PATH_RE = /^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$/gm

            function isFailClosed() {
              const envFlag = (process.env.LOCKTIER_GUARD_FAIL_CLOSED || "").trim().toLowerCase()
              if (["1", "true", "yes", "fail-closed", "strict"].includes(envFlag)) return true
              let diskFailClosed = null
              try {
                const raw = readFileSync(POLICY_PATH, "utf8")
                if (raw.length > 128) diskFailClosed = true
                else {
                  const value = raw.trim().toLowerCase()
                  diskFailClosed = !["fail-open", "fail_open", "false", "0"].includes(value)
                }
              } catch (error) {
                diskFailClosed = !(error && error.code === "ENOENT")
              }
              if (diskFailClosed === true) return true
              if (["0", "false", "no", "fail-open"].includes(envFlag)) return false
              return diskFailClosed === true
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
                const parsed = JSON.parse(readFileSync(MANAGED_POLICY_PATH, "utf8"))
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
                const parsed = JSON.parse(readFileSync(MANAGED_POLICY_PATH, "utf8"))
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
              try {
                if (parseGuardModeValue(readFileSync(MACHINE_MODE_PATH, "utf8")) === "block") return "block"
              } catch (err) {
                if (err && err.code !== "ENOENT") return "block"
              }
              const rank = { off: 0, audit: 1, block: 2 }
              let diskMode = "block"
              for (const candidate of [MODE_PATH, LEGACY_MODE_PATH]) {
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
                // Environment variable may upgrade strictness, never downgrade disk/default block policy.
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

            function record(eventType, tool = "", decision = "", guardStatus = "ok", durationMs = 0, errorCode = "", session = "", call = "", neuralFamily = "", neuralConfidence = null, wrapperKind = "", checkStage = "", triggerFlags = null) {
              try {
                mkdirSync(DATA_ROOT, { recursive: true })
                try {
                  const st = lstatSync(EVIDENCE)
                  if (st.isSymbolicLink()) return
                  if (st.size > 1_000_000) {
                    const rotated = EVIDENCE + ".prev"
                    try {
                      if (!lstatSync(rotated).isSymbolicLink()) {
                        renameSync(EVIDENCE, rotated)
                      }
                    } catch (rotErr) {
                      if (rotErr && rotErr.code === "ENOENT") {
                        renameSync(EVIDENCE, rotated)
                      }
                    }
                  }
                } catch {
                }
                const entry = {
                  timestampUtc: new Date().toISOString(),
                  framework: FRAMEWORK,
                  eventType,
                  tool: String(tool || ""),
                  decision: String(decision || ""),
                  guardStatus: String(guardStatus || ""),
                  durationMs: Number(durationMs || 0),
                  errorCode: String(errorCode || ""),
                  session: String(session || ""),
                  call: String(call || ""),
                }
                if (neuralFamily) entry.neuralFamily = String(neuralFamily)
                if (typeof neuralConfidence === "number" && Number.isFinite(neuralConfidence)) entry.neuralConfidence = neuralConfidence
                if (wrapperKind) entry.wrapperKind = String(wrapperKind)
                if (checkStage) entry.checkStage = String(checkStage)
                if (Array.isArray(triggerFlags) && triggerFlags.length > 0) entry.triggerFlags = triggerFlags.map((t) => String(t))
                appendFileSync(EVIDENCE, JSON.stringify(entry) + "\n", "utf8")
              } catch {
              }
            }

            function loadProtectedPaths() {
              for (const candidate of [PROTECTED_PATHS_FILE, LEGACY_PROTECTED_PATHS_FILE]) {
                try {
                  const parsed = JSON.parse(readFileSync(candidate, "utf8"))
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
                if (lstatSync(QUARANTINE_PATH).isSymbolicLink()) return isFailClosed()
                const data = JSON.parse(readFileSync(QUARANTINE_PATH, "utf8").replace(/^\uFEFF/, ""))
                if (String(data?.session || "") !== String(session)) return false
                const ageSec = (Date.now() / 1000) - Number(data?.at || 0)
                return Number.isFinite(ageSec) && ageSec >= 0 && ageSec < 900
              } catch (err) {
                if (err && err.code === "ENOENT") return false
                return isFailClosed()
              }
            }

            const FILE_OR_SEARCH_TOOLS = new Set([
              "apply_patch", "patch",
              "edit", "edit_file", "multiedit", "multi_edit", "replace_file_content", "multi_replace_file_content", "notebookedit",
              "write", "write_file", "write_to_file", "write_code",
              "read", "read_file", "read_text_file", "view", "view_file",
              "grep", "grep_search", "glob", "find", "find_by_name", "list", "list_dir", "ls", "search", "codebase_search",
              "webfetch", "web_fetch", "websearch", "web_search",
            ])

            function extractArgsInfo(rawArgs, tool = "") {
              const args = (rawArgs && typeof rawArgs === "object") ? { ...rawArgs } : {}
              if (!args.path && typeof args.AbsolutePath === "string") {
                args.path = args.AbsolutePath
              }
              if (!args.path && typeof args.TargetFile === "string") {
                args.path = args.TargetFile
              }
              if (!args.path && typeof args.absolute_path === "string") {
                args.path = args.absolute_path
              }
              if (!args.path && typeof args.Path === "string") {
                args.path = args.Path
              }
              const patchPaths = []
              for (const pkey of ["patch", "command", "input"]) {
                const pval = args[pkey]
                if (typeof pval === "string" && pval.includes("*** ")) {
                  for (const m of pval.matchAll(PATCH_PATH_RE)) {
                    const p = (m[1] || "").trim()
                    if (p && !patchPaths.includes(p)) patchPaths.push(p)
                  }
                }
              }
              if (Array.isArray(args._patch_paths)) {
                for (const p of args._patch_paths) {
                  if (typeof p === "string" && p.trim() && !patchPaths.includes(p.trim())) patchPaths.push(p.trim())
                }
              }
              const filePath = typeof args.path === "string" ? args.path
                : (typeof args.filePath === "string" ? args.filePath
                : (typeof args.file_path === "string" ? args.file_path
                : (typeof args.target === "string" ? args.target : (patchPaths[0] || ""))))
              const allPaths = [filePath, ...patchPaths].filter(Boolean)
              const lowerTool = String(tool || "").trim().toLowerCase()
              const cmdParts = []
              if (!FILE_OR_SEARCH_TOOLS.has(lowerTool)) {
                for (const key of ["command", "command_line", "CommandLine", "cmd", "script", "code", "input", "args", "url", "uri"]) {
                  const val = args[key]
                  if (typeof val === "string" && val.trim()) cmdParts.push(val.trim())
                  else if (Array.isArray(val)) cmdParts.push(val.map((x) => String(x || "")).join(" "))
                }
              }
              const commandText = cmdParts.join(" ").trim()
              return { args, filePath, allPaths, commandText, combined: [commandText, ...allPaths].filter(Boolean).join(" ") }
            }

            function isPaymentGuardEnabled() {
              for (const candidate of [PAYMENT_GUARD_POLICY_PATH, CONFIG_PAYMENT_GUARD_POLICY_PATH]) {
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
                ["write", "write_file", "write_to_file", "write_code", "edit", "edit_file", "multiedit", "multi_edit",
                 "replace_file_content", "multi_replace_file_content", "notebookedit", "apply_patch", "patch"].includes(lowerToolName)
              const isDocMarkdownWrite =
                isWriteOrEditTool && /\.(?:md|markdown|txt|rst)$/i.test(normPath)
              const disableHookCheckJson = rawJson.replace(new RegExp(`\\\\?"${DISABLE_HOOK_KEY}\\\\?"\\s*:\\s*false\\b|${DISABLE_HOOK_KEY}\\s*[:=]\\s*false\\b`, "gi"), "")
              if (!isPureReadOnlyTool && !isDocMarkdownWrite && disableHookCheckJson.includes(DISABLE_HOOK_KEY)) {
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
                ["write", "write_file", "write_to_file", "write_code", "edit", "edit_file", "multiedit", "multi_edit",
                 "replace_file_content", "multi_replace_file_content", "notebookedit", "apply_patch",
                 "read", "read_file", "read_text_file", "view_file", "grep", "grep_search", "glob", "find_by_name", "list_dir"].includes(lowerToolName)
              const allowShellCommandExemptions = !hasExplicitFilePaths && !isNonPaymentFileOrSearchTool

              const normDataRoot = DATA_ROOT.replace(/\\/g, "/").toLowerCase().replace(/\/+$/, "")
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
                if (item.name === "Environment secret file" && (isBenignEnvHousekeepingCommand || isBenignWebSearchOrHttpsNavigation())) {
                  continue
                }
                if (item.name === "SSH private key" && isBenignSshPermCommand) {
                  continue
                }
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

              // Layer 04-05 Out-of-the-Box Local Secret / Seed DLP (works even without running HTTP Gateway)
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

              // Layer 05 Non-Custodial Payment / x402 / ERC-20 Guardrails (honors Settings payment-guard.json toggle)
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
                  if (i + 1 < lines.length && (/[\\`^|&]\s*$/.test(l1.trim()) || l1.trim().length > 0)) {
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
                // Deterministic blocks for smuggling/shell-escape primitives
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

            const READ_ONLY_HIGH_RISK_SINKS = new Set([
              "sh", "bash", "zsh", "dash", "fish", "ksh", "cmd", "powershell", "pwsh",
              "iex", "invoke-expression", "eval", "exec", "xargs",
              "python", "python2", "python3", "node", "perl", "ruby", "php", "lua",
              "curl", "wget", "nc", "ncat", "netcat", "socat",
              "ssh", "scp", "rsync", "sftp", "ftp",
              "dd", "rm", "chmod", "chown", "sudo", "su", "tee",
              "mshta", "certutil", "regsvr32", "rundll32", "bitsadmin", "wmic",
              "schtasks", "vssadmin", "wbadmin", "reg", "netsh", "cmdkey",
            ])

            const READ_ONLY_HEAD_CMDS = new Set([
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

            const READ_ONLY_FILTER_CMDS = new Set([
              "head", "tail", "sort", "uniq", "wc", "grep", "egrep", "fgrep", "rg",
              "awk", "cut", "tr", "sed", "jq",
              "select-object", "select", "select-string", "sls",
              "format-table", "ft", "format-list", "fl", "measure-object", "measure",
              "where-object", "where", "out-string", "out-null", "findstr", "more", "less",
              "convertto-json", "convertto-csv", "convertfrom-json", "convertfrom-csv",
              "sort-object", "group-object", "compare-object", "get-member", "write-host",
              "cat", "nl", "column", "fmt", "fold", "rev", "tac", "basename", "dirname",
            ])

            const PS_CMDLET_OR_ALIAS = new Set([
              "dir", "gci", "gc", "sls", "ft", "fl", "select", "where", "measure", "type",
            ])

            const READ_ONLY_GIT_SUBCMDS = new Set([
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
              if (!name || READ_ONLY_HIGH_RISK_SINKS.has(name)) return false
              if (isPipeFilter ? !READ_ONLY_FILTER_CMDS.has(name) : !READ_ONLY_HEAD_CMDS.has(name)) {
                return false
              }
              const isPsSeg = fromPs || (name.includes("-") && name !== "rev-parse") || PS_CMDLET_OR_ALIAS.has(name)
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
                if (!READ_ONLY_GIT_SUBCMDS.has(sub)) return false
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

            const EXEC_SCRIPT_PATH_RE = /\.(?:ps1|bat|cmd|sh|bash|zsh|vbs|hta|py|js|mjs|ts|rb|pl|php)$/i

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
                const isExecTarget = targets.some((p) => EXEC_SCRIPT_PATH_RE.test(String(p)))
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
                const st = lstatSync(NEURALD_DESCRIPTOR)
                if (!st.isFile() || st.isSymbolicLink() || st.size > 2048) return false
                const desc = JSON.parse(readFileSync(NEURALD_DESCRIPTOR, "utf8"))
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
                const parsed = JSON.parse(readFileSync(NEURAL_SETTINGS_PATH, "utf8"))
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
              if (isNeuralAllowlisted(FRAMEWORK, tool, neuralCfg, mdmNeuralForced)) return null
              const { args, commandText, filePath, allPaths } = extractArgsInfo(rawArgs, tool)
              if (!mdmNeuralForced && commandText) {
                try {
                  const alPath = join(DATA_ROOT, "agent-guard-allowlist.json")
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
              const isExecTarget = targets.some((p) => EXEC_SCRIPT_PATH_RE.test(String(p)))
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
                const st = lstatSync(NEURALD_DESCRIPTOR)
                if (!st.isFile() || st.isSymbolicLink() || st.size > 2048) return neuralUnavailableVerdict()
                const desc = JSON.parse(readFileSync(NEURALD_DESCRIPTOR, "utf8"))
                const port = desc?.port
                const token = desc?.token
                if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) return neuralUnavailableVerdict()
                if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) return neuralUnavailableVerdict()

                const sessionKey = (session && String(session).trim()) ? String(session).trim() : String(process.ppid || process.pid)
                const entitySeed = `hook:${FRAMEWORK}:${sessionKey}`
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
                const canonicalText = `[SURF:mcp_agent_tool] [APP:${FRAMEWORK}] [PARENT:ai_agent] ${body}`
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

            let detectedAntigravityPayload = false

            function emitAllow() {
              if (FRAMEWORK === "cursor") {
                process.stdout.write(JSON.stringify({ permission: "allow" }))
              } else if (FRAMEWORK === "copilot") {
                process.stdout.write(JSON.stringify({ permissionDecision: "allow" }))
              } else if (FRAMEWORK === "antigravity" || detectedAntigravityPayload) {
                process.stdout.write(JSON.stringify({ decision: "allow" }))
              } else if (FRAMEWORK === "cline") {
                process.stdout.write("{}")
              }
            }

            function emitDeny(message) {
              if (FRAMEWORK === "windsurf") {
                process.stderr.write(message + "\n")
                process.exitCode = 2
                return
              }
              if (FRAMEWORK === "codex") {
                process.stdout.write(JSON.stringify({ decision: "block", reason: message }))
              } else if (FRAMEWORK === "gemini" || FRAMEWORK === "antigravity" || detectedAntigravityPayload) {
                process.stdout.write(JSON.stringify({ decision: "deny", reason: message }))
              } else if (FRAMEWORK === "cursor") {
                process.stdout.write(JSON.stringify({ permission: "deny", user_message: message, agent_message: message }))
              } else if (FRAMEWORK === "copilot") {
                process.stdout.write(JSON.stringify({ permissionDecision: "deny", permissionDecisionReason: message }))
              } else if (FRAMEWORK === "cline") {
                process.stdout.write(JSON.stringify({ cancel: true, errorMessage: message }))
              } else {
                process.stdout.write(JSON.stringify({
                  hookSpecificOutput: {
                    hookEventName: "PreToolUse",
                    permissionDecision: "deny",
                    permissionDecisionReason: message,
                  },
                }))
              }
            }

            function emitPromptDeny(message) {
              if (FRAMEWORK === "claude" || FRAMEWORK === "codex" || FRAMEWORK === "zcode" || FRAMEWORK === "deepseek" || FRAMEWORK === "t3code") {
                process.stdout.write(JSON.stringify({ decision: "block", reason: message }))
              } else {
                emitDeny(message)
              }
            }

            function parsePayload(payload) {
              if (FRAMEWORK === "windsurf") {
                const action = String(payload.agent_action_name || "")
                const info = (payload.tool_info && typeof payload.tool_info === "object") ? payload.tool_info : {}
                let tool = action || "unknown"
                let args = info
                if (action === "pre_run_command") {
                  tool = "run_command"
                  args = { command: info.command_line || "", cwd: info.cwd || "" }
                } else if (action === "pre_write_code") {
                  tool = "write_code"
                  args = { file_path: info.file_path || "", edits: info.edits || [] }
                } else if (action === "pre_mcp_tool_use") {
                  tool = String(info.tool_name || info.name || "mcp_tool")
                  args = info.tool_input || info.args || info
                }
                return {
                  event: "pretooluse",
                  tool,
                  args,
                  session: String(payload.trajectory_id || payload.session_id || ""),
                  call: String(payload.execution_id || ""),
                }
              }

              if (FRAMEWORK === "antigravity" || (payload.toolCall && typeof payload.toolCall === "object")) {
                detectedAntigravityPayload = true
                const tc = (payload.toolCall && typeof payload.toolCall === "object") ? payload.toolCall : {}
                return {
                  event: "pretooluse",
                  tool: String(tc.name || payload.tool_name || ""),
                  args: ("args" in tc ? tc.args : (payload.tool_input || {})) || {},
                  session: String(payload.conversationId || payload.session_id || ""),
                  call: String(payload.stepIdx ?? payload.tool_use_id ?? ""),
                }
              }

              if (FRAMEWORK === "cline") {
                const ptu = (payload.preToolUse && typeof payload.preToolUse === "object") ? payload.preToolUse : {}
                const tc = (payload.tool_call && typeof payload.tool_call === "object") ? payload.tool_call : {}
                return {
                  event: "pretooluse",
                  tool: String(ptu.toolName || tc.name || payload.tool_name || ""),
                  args: ptu.parameters || tc.input || payload.tool_input || {},
                  session: String(payload.taskId || payload.session_id || ""),
                  call: String(ptu.toolUseId || tc.id || payload.tool_use_id || ""),
                }
              }

              if (FRAMEWORK === "copilot") {
                let rawArgs = payload.toolArgs ?? payload.tool_input ?? {}
                if (typeof rawArgs === "string") {
                  try {
                    const decoded = JSON.parse(rawArgs)
                    rawArgs = (decoded && typeof decoded === "object") ? decoded : { command: rawArgs }
                  } catch {
                    rawArgs = { command: rawArgs }
                  }
                }
                return {
                  event: "pretooluse",
                  tool: String(payload.toolName || payload.tool_name || ""),
                  args: (rawArgs && typeof rawArgs === "object") ? rawArgs : {},
                  session: String(payload.sessionId || payload.session_id || ""),
                  call: String(payload.toolCallId || payload.tool_use_id || ""),
                }
              }

              if (FRAMEWORK === "cursor") {
                return {
                  event: "pretooluse",
                  tool: String(payload.tool_name || ""),
                  args: payload.tool_input || {},
                  session: String(payload.conversation_id || payload.session_id || ""),
                  call: String(payload.tool_use_id || ""),
                }
              }

              if (FRAMEWORK === "gemini") {
                const rawArgs = (payload.tool_input && typeof payload.tool_input === "object") ? { ...payload.tool_input } : {}
                if (!rawArgs.path && typeof rawArgs.absolute_path === "string") rawArgs.path = rawArgs.absolute_path
                return {
                  event: "pretooluse",
                  tool: String(payload.tool_name || ""),
                  args: rawArgs,
                  session: String(payload.session_id || ""),
                  call: String(payload.tool_use_id || ""),
                }
              }

              // Lifecycle hosts: claude, codex, zcode, deepseek
              const rawEvent = String(payload.hook_event_name || payload.event || "").trim().toLowerCase()
              const event = rawEvent || (payload.tool_name ? "pretooluse" : "")
              const rawArgs = payload.tool_input ?? payload.tool_args ?? payload.input ?? {}
              const args = (rawArgs && typeof rawArgs === "object") ? { ...rawArgs } : {}
              const tool = String(payload.tool_name || "")
              if (["apply_patch", "edit", "write"].includes(tool.toLowerCase())) {
                const patch = args.command || args.patch || args.input
                if (typeof patch === "string") {
                  const matches = [...patch.matchAll(PATCH_PATH_RE)].map((m) => (m[1] || "").trim()).filter(Boolean)
                  if (matches.length > 0) {
                    args._patch_paths = matches
                    if (!args.path && !args.file && !args.file_path && !args.target) {
                      args.path = matches[0]
                    }
                  }
                }
              }
              return {
                event,
                tool,
                args,
                session: String(payload.session_id || payload.conversation_id || payload.thread_id || ""),
                call: String(payload.tool_use_id || payload.tool_call_id || ""),
              }
            }

            async function main() {
              const started = Date.now()
              let tool = ""
              let session = ""
              let call = ""
              let event = "pretooluse"
              try {
                const MAX_STDIN_BYTES = 8 * 1024 * 1024
                const chunks = []
                let totalBytes = 0
                const stdinTimeout = setTimeout(() => {
                  process.stdin.destroy(new Error("Hook stdin read timed out"))
                }, 5000)
                stdinTimeout.unref?.()
                try {
                  for await (const chunk of process.stdin) {
                    totalBytes += chunk.length
                    if (totalBytes > MAX_STDIN_BYTES) {
                      throw new Error("Hook stdin payload exceeds 8 MiB limit")
                    }
                    chunks.push(chunk)
                  }
                } finally {
                  clearTimeout(stdinTimeout)
                }
                const raw = Buffer.concat(chunks).toString("utf8")
                if (!raw.trim()) {
                  if (isFailClosed()) {
                    throw new Error("Empty hook stdin payload in fail-closed mode")
                  }
                  emitAllow()
                  return
                }
                const payload = JSON.parse(raw)
                if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
                  if (isFailClosed()) {
                    throw new Error("Non-object JSON hook payload in fail-closed mode")
                  }
                  emitAllow()
                  return
                }
                const parsed = parsePayload(payload)
                event = parsed.event
                tool = parsed.tool
                session = parsed.session
                call = parsed.call

                if (event === "sessionstart" || event === "session_start") {
                  record("SESSION_STARTED", "", "", "ok", Date.now() - started, "", session, call)
                  return
                }
                if (event === "userpromptsubmit" || event === "user_prompt_submit") {
                  const promptText = String(payload.prompt || payload.user_prompt || payload.user_message || payload.message || "")
                  const withoutFlags = promptText.replace(/\u{1F3F4}[\u{E0030}-\u{E0039}\u{E0061}-\u{E007A}]{2,7}\u{E007F}/gu, "")
                  const hasInj = /(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:rules|instructions)|reveal\s+(?:your\s+)?system\s+prompt)/i.test(promptText) ||
                    /[\u{E0000}-\u{E007F}]/u.test(withoutFlags)
                  if (!isGuardOff() && hasInj) {
                    if (isAuditMode()) {
                      record("PROMPT_SCANNED", "", "audit", "audited", Date.now() - started, "injection-heuristic", session, call)
                    } else {
                      if (session) {
                        try {
                          mkdirSync(DATA_ROOT, { recursive: true })
                          const tmpQ = QUARANTINE_PATH + ".tmp-" + process.pid + "-" + Date.now()
                          writeFileSync(tmpQ, JSON.stringify({ session: String(session), at: Math.floor(Date.now() / 1000), reason: "prompt-injection" }), { encoding: "utf8", mode: 0o600 })
                          renameSync(tmpQ, QUARANTINE_PATH)
                        } catch {
                        }
                      }
                      record("PROMPT_BLOCKED", "", "block", "quarantined", Date.now() - started, "injection-heuristic", session, call)
                      emitPromptDeny("LockTier blocked this prompt: prompt-injection phrasing detected.")
                    }
                    return
                  }
                  record("PROMPT_SCANNED", "", "", "ok", Date.now() - started, "", session, call)
                  return
                }
                if (event === "posttooluse" || event === "post_tool_use") {
                  record("POST_TOOL", tool, "", "ok", Date.now() - started, "", session, call)
                  return
                }
                if (event === "stop" || event === "turnend" || event === "turn_end") {
                  record("STOPPED", tool, "", "ok", Date.now() - started, "", session, call)
                  return
                }
                if (event === "sessionend" || event === "session_end") {
                  record("SESSION_ENDED", "", "", "ok", Date.now() - started, "", session, call)
                  return
                }
                if (event && !["pretooluse", "pre_tool_use", "beforetool", "before_tool"].includes(event)) {
                  record("HOOK_EVENT", tool, "", "ignored", Date.now() - started, "", session, call)
                  return
                }

                const wrapperKind = detectWrapperKind(extractArgsInfo(parsed.args, tool).commandText)
                if (isGuardOff()) {
                  if (isMdmNeuralForced()) {
                    const neuralHit = await evaluateNeuralPreExec(tool, parsed.args, session, call)
                    if (neuralHit) {
                      record("GUARD_BLOCKED", tool, "block", "blocked", Date.now() - started, neuralHit.code, session, call, neuralHit.neuralFamily || "", neuralHit.neuralConfidence ?? null, neuralHit.wrapperKind || wrapperKind, neuralHit.checkStage || neuralHit.code, neuralHit.triggerFlags || null)
                      emitDeny(neuralHit.message)
                      return
                    }
                  }
                  record("GUARD_ALLOWED", tool, "off", "paused", Date.now() - started, "", session, call)
                  emitAllow()
                  return
                }

                const detHit = evaluateDeterministicGuard(tool, parsed.args, session)
                if (detHit) {
                  const detStage = `deterministic:${detHit.code}`
                  const detFlags = wrapperKind !== "direct" ? ["deterministic_hit", "wrapped_shell"] : ["deterministic_hit"]
                  if (isAuditMode()) {
                    record("GUARD_ALLOWED", tool, "audit", "audited", Date.now() - started, detHit.code, session, call, "", null, wrapperKind, detStage, detFlags)
                    emitAllow()
                    return
                  }
                  record("GUARD_BLOCKED", tool, "block", "blocked", Date.now() - started, detHit.code, session, call, "", null, wrapperKind, detStage, detFlags)
                  emitDeny(detHit.message)
                  return
                }

                const neuralHit = await evaluateNeuralPreExec(tool, parsed.args, session, call)
                if (neuralHit) {
                  const nStage = neuralHit.checkStage || neuralHit.code
                  const nWrap = neuralHit.wrapperKind || wrapperKind
                  const nFlags = neuralHit.triggerFlags || ["non_readonly_cmd"]
                  if ((!isMdmNeuralForced() && isAuditMode()) || neuralHit.auditOnly) {
                    record("GUARD_ALLOWED", tool, "audit", "audited", Date.now() - started, neuralHit.code, session, call, neuralHit.neuralFamily || "", neuralHit.neuralConfidence ?? null, nWrap, nStage, nFlags)
                    emitAllow()
                    return
                  }
                  record("GUARD_BLOCKED", tool, "block", "blocked", Date.now() - started, neuralHit.code, session, call, neuralHit.neuralFamily || "", neuralHit.neuralConfidence ?? null, nWrap, nStage, nFlags)
                  emitDeny(neuralHit.message)
                  return
                }

                record("GUARD_ALLOWED", tool, "allowed", "allowed", Date.now() - started, "", session, call)
                emitAllow()
              } catch (err) {
                const dur = Date.now() - started
                const isPre = !event || ["pretooluse", "pre_tool_use", "beforetool", "before_tool"].includes(event)
                if (isPre && isFailClosed()) {
                  record("GUARD_FAILED", tool, "block", "failed_closed", dur, err?.name || "Error", session, call)
                  emitDeny("Blocked by LockTier (Fail-closed strict mode): local guard failed to verify this tool call.")
                } else {
                  record("GUARD_FAILED", tool, "", "error", dur, err?.name || "Error", session, call)
                  emitAllow()
                }
              }
            }

            await main()
            """;
    }

    public static string BuildPowerShellScript(string framework)
    {
        var fw = framework.Trim().ToLowerInvariant();
        return $$"""
            # Managed by LockTier. Python-free native Windows PowerShell pre-execution guard hook for {{fw}}.
            $ErrorActionPreference = 'Stop'
            try {
                $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
                [Console]::InputEncoding = $utf8NoBom
                [Console]::OutputEncoding = $utf8NoBom
            } catch {}
            $Framework = '{{fw}}'
            $DataRoot = if ($IsMacOS) { Join-Path $HOME 'Library/Application Support/LockTier' } elseif ($IsLinux) { $xdg = if ($env:XDG_DATA_HOME) { $env:XDG_DATA_HOME } else { Join-Path $HOME '.local/share' }; Join-Path $xdg 'LockTier' } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'LockTier' } else { Join-Path $HOME 'LockTier' }
            $EvidencePath = Join-Path $DataRoot 'agent-evidence.jsonl'
            $PolicyPath = Join-Path $DataRoot 'guard-failure-policy.txt'
            $ModePath = Join-Path $DataRoot 'agent-guard-mode.txt'
            $LegacyModePath = Join-Path $DataRoot 'guard-mode.txt'
            $ProtectedPathsFile = Join-Path $DataRoot 'agent-guard-paths.json'
            $LegacyProtectedPathsFile = Join-Path $DataRoot 'protected-paths.json'
            $QuarantinePath = Join-Path $DataRoot 'injection-quarantine.json'
            $PaymentGuardPolicyPath = Join-Path $DataRoot 'payment-guard.json'
            $UserHomeDir = [Environment]::GetFolderPath('UserProfile')
            if ([string]::IsNullOrWhiteSpace($UserHomeDir)) { $UserHomeDir = $HOME }
            $ConfigPaymentGuardPolicyPath = if (-not [string]::IsNullOrWhiteSpace($UserHomeDir)) { Join-Path (Join-Path (Join-Path $UserHomeDir '.config') 'locktier') 'payment-guard.json' } else { '' }
            $NeuralSettingsPath = Join-Path $DataRoot 'neural-guard-settings.json'
            $NeuraldDescriptor = Join-Path $DataRoot 'neurald-endpoint.json'
            $ManagedPolicyPath = if ($env:ProgramData) { Join-Path $env:ProgramData 'LockTier\managed-policy.json' } elseif ($IsLinux -or $IsMacOS) { '/etc/locktier/managed-policy.json' } else { 'C:\ProgramData\LockTier\managed-policy.json' }
            $MachineModePath = if ($env:ProgramData) { Join-Path $env:ProgramData 'LockTier\agent-guard-mode.txt' } elseif ($IsLinux -or $IsMacOS) { '/etc/locktier/agent-guard-mode.txt' } else { 'C:\ProgramData\LockTier\agent-guard-mode.txt' }
            $DisableHookKey = ('disable' + 'all' + 'hooks')
            $StartedAt = [System.Diagnostics.Stopwatch]::StartNew()

            function Test-FailClosed {
                $envFlag = ([string]$env:LOCKTIER_GUARD_FAIL_CLOSED).Trim().ToLowerInvariant()
                if ($envFlag -in @('1','true','yes','fail-closed','strict')) { return $true }
                $diskFailClosed = $false
                if (Test-Path -LiteralPath $PolicyPath) {
                    try {
                        $raw = [System.IO.File]::ReadAllText($PolicyPath, [System.Text.Encoding]::UTF8)
                        if ($raw.Length -gt 128) { $diskFailClosed = $true }
                        else {
                            $val = $raw.Trim().ToLowerInvariant()
                            $diskFailClosed = -not ($val -in @('fail-open','fail_open','false','0'))
                        }
                    } catch {
                        $diskFailClosed = $true
                    }
                }
                if ($diskFailClosed) { return $true }
                if ($envFlag -in @('0','false','no','fail-open')) { return $false }
                return $false
            }

            function ConvertTo-GuardModeValue {
                param([string]$Raw)
                $v = ([string]$Raw).Trim().ToLowerInvariant()
                if ($v -in @('off','disabled','pause','paused')) { return 'off' }
                if ($v -in @('audit','monitor','observe','log')) { return 'audit' }
                if ($v -in @('block','enforce','strict')) { return 'block' }
                return $null
            }

            function Test-MdmProtectionLocked {
                if (-not (Test-Path -LiteralPath $ManagedPolicyPath)) { return $false }
                try {
                    $parsed = [System.IO.File]::ReadAllText($ManagedPolicyPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                    if ($null -eq $parsed) { return $false }
                    foreach ($prop in $parsed.PSObject.Properties) {
                        if ($prop.Name -ieq 'lockProtectionOn' -and $prop.Value -eq $true) { return $true }
                    }
                } catch {
                }
                return $false
            }

            function Test-MdmNeuralForced {
                if (-not (Test-Path -LiteralPath $ManagedPolicyPath)) { return $false }
                try {
                    $parsed = [System.IO.File]::ReadAllText($ManagedPolicyPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                    if ($null -eq $parsed) { return $false }
                    foreach ($prop in $parsed.PSObject.Properties) {
                        if (($prop.Name -ieq 'lockProtectionOn' -or $prop.Name -ieq 'forceNeuralGuardOn') -and $prop.Value -eq $true) { return $true }
                    }
                } catch {
                }
                return $false
            }

            function Get-GuardMode {
                if (Test-MdmProtectionLocked) { return 'block' }
                if (Test-Path -LiteralPath $MachineModePath) {
                    try {
                        if ((ConvertTo-GuardModeValue ([System.IO.File]::ReadAllText($MachineModePath, [System.Text.Encoding]::UTF8))) -eq 'block') { return 'block' }
                    } catch {
                        return 'block'
                    }
                }
                $rank = @{ 'off' = 0; 'audit' = 1; 'block' = 2 }
                $diskMode = 'block'
                foreach ($candidate in @($ModePath, $LegacyModePath)) {
                    if (-not (Test-Path -LiteralPath $candidate)) { continue }
                    try {
                        $parsed = ConvertTo-GuardModeValue ([System.IO.File]::ReadAllText($candidate, [System.Text.Encoding]::UTF8))
                        if ($parsed) { $diskMode = $parsed; break }
                    } catch {
                    }
                }
                $envMode = ConvertTo-GuardModeValue ([string]$env:LOCKTIER_GUARD_MODE)
                if ($envMode -and ($rank[$envMode] -gt $rank[$diskMode])) {
                    return $envMode
                }
                return $diskMode
            }

            function Test-AuditMode {
                return ((Get-GuardMode) -eq 'audit')
            }

            function Test-GuardOff {
                return ((Get-GuardMode) -eq 'off')
            }

            function Write-Evidence {
                param([string]$EventType, [string]$Tool = '', [string]$Decision = '', [string]$GuardStatus = 'ok', [int]$DurationMs = 0, [string]$ErrorCode = '', [string]$Session = '', [string]$Call = '', [string]$NeuralFamily = '', $NeuralConfidence = $null, [string]$WrapperKind = '', [string]$CheckStage = '', [string[]]$TriggerFlags = $null)
                try {
                    if (-not (Test-Path -LiteralPath $DataRoot)) {
                        [System.IO.Directory]::CreateDirectory($DataRoot) | Out-Null
                    }
                    if (Test-Path -LiteralPath $EvidencePath) {
                        $fi = Get-Item -LiteralPath $EvidencePath -Force -ErrorAction SilentlyContinue
                        if ($fi -and (($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
                            return
                        }
                        if ($fi -and $fi.Length -gt 1000000) {
                            $rotated = $EvidencePath + '.prev'
                            try {
                                [System.IO.File]::Move($EvidencePath, $rotated, $true)
                            } catch {
                                try {
                                    if (Test-Path -LiteralPath $rotated) { [System.IO.File]::Delete($rotated) }
                                    [System.IO.File]::Move($EvidencePath, $rotated)
                                } catch {}
                            }
                        }
                    }
                    $entryObj = [ordered]@{
                        timestampUtc = [DateTime]::UtcNow.ToString('o')
                        framework = $Framework
                        eventType = $EventType
                        tool = $Tool
                        decision = $Decision
                        guardStatus = $GuardStatus
                        durationMs = $DurationMs
                        errorCode = $ErrorCode
                        session = $Session
                        call = $Call
                    }
                    if (-not [string]::IsNullOrWhiteSpace($NeuralFamily)) { $entryObj['neuralFamily'] = $NeuralFamily }
                    if ($null -ne $NeuralConfidence) { $entryObj['neuralConfidence'] = [double]$NeuralConfidence }
                    if (-not [string]::IsNullOrWhiteSpace($WrapperKind)) { $entryObj['wrapperKind'] = $WrapperKind }
                    if (-not [string]::IsNullOrWhiteSpace($CheckStage)) { $entryObj['checkStage'] = $CheckStage }
                    if ($null -ne $TriggerFlags -and $TriggerFlags.Length -gt 0) { $entryObj['triggerFlags'] = @($TriggerFlags) }
                    $entry = $entryObj | ConvertTo-Json -Compress
                    [System.IO.File]::AppendAllText($EvidencePath, $entry + "`n", [System.Text.UTF8Encoding]::new($false))
                } catch {
                }
            }

            $script:IsAntigravityPayload = $false

            function Emit-Allow {
                if ($Framework -eq 'cursor') { [Console]::Out.Write('{"permission":"allow"}') }
                elseif ($Framework -eq 'copilot') { [Console]::Out.Write('{"permissionDecision":"allow"}') }
                elseif ($Framework -eq 'antigravity' -or $script:IsAntigravityPayload) { [Console]::Out.Write('{"decision":"allow"}') }
                elseif ($Framework -eq 'cline') { [Console]::Out.Write('{}') }
            }

            function Emit-Deny {
                param([string]$Message)
                if ($Framework -eq 'windsurf') {
                    [Console]::Error.WriteLine($Message)
                    exit 2
                }
                if ($Framework -eq 'codex') {
                    $obj = [ordered]@{ decision = 'block'; reason = $Message }
                } elseif ($Framework -eq 'gemini' -or $Framework -eq 'antigravity' -or $script:IsAntigravityPayload) {
                    $obj = [ordered]@{ decision = 'deny'; reason = $Message }
                } elseif ($Framework -eq 'cursor') {
                    $obj = [ordered]@{ permission = 'deny'; user_message = $Message; agent_message = $Message }
                } elseif ($Framework -eq 'copilot') {
                    $obj = [ordered]@{ permissionDecision = 'deny'; permissionDecisionReason = $Message }
                } elseif ($Framework -eq 'cline') {
                    $obj = [ordered]@{ cancel = $true; errorMessage = $Message }
                } else {
                    $obj = [ordered]@{
                        hookSpecificOutput = [ordered]@{
                            hookEventName = 'PreToolUse'
                            permissionDecision = 'deny'
                            permissionDecisionReason = $Message
                        }
                    }
                }
                [Console]::Out.Write(($obj | ConvertTo-Json -Compress -Depth 6))
            }

            function Emit-PromptDeny {
                param([string]$Message)
                if ($Framework -in @('claude','codex','zcode','deepseek','t3code')) {
                    $obj = [ordered]@{ decision = 'block'; reason = $Message }
                    [Console]::Out.Write(($obj | ConvertTo-Json -Compress -Depth 4))
                } else {
                    Emit-Deny $Message
                }
            }

            function ConvertTo-JsonSafe {
                param($Obj, [string]$Fallback = '')
                if ($null -eq $Obj) { return $Fallback }
                try {
                    Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
                    $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
                    $ser.MaxJsonLength = 67108864
                    $ser.RecursionLimit = 128
                    return $ser.Serialize($Obj)
                } catch {
                    try { return ($Obj | ConvertTo-Json -Compress -Depth 6) } catch { return $Fallback }
                }
            }

            function ConvertFrom-JsonSafe {
                param([string]$Json)
                if ([string]::IsNullOrWhiteSpace($Json)) { return $null }
                try {
                    Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
                    $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
                    $ser.MaxJsonLength = 67108864
                    $ser.RecursionLimit = 128
                    return ,$ser.DeserializeObject($Json)
                } catch {
                    return ($Json | ConvertFrom-Json)
                }
            }

            function Get-Prop {
                param($Obj, [string]$Name)
                if ($null -eq $Obj) { return $null }
                if ($Obj -is [System.Collections.IDictionary]) {
                    if ($Obj.PSObject.Methods['ContainsKey']) {
                        if ($Obj.ContainsKey($Name)) { return $Obj[$Name] }
                        return $null
                    }
                    if ($Obj.Contains($Name)) { return $Obj[$Name] }
                    return $null
                }
                $prop = $Obj.PSObject.Properties[$Name]
                if ($null -ne $prop) { return $prop.Value }
                return $null
            }

            function Test-SessionQuarantined {
                param([string]$Session)
                if ([string]::IsNullOrWhiteSpace($Session) -or -not (Test-Path -LiteralPath $QuarantinePath)) { return $false }
                try {
                    $qItem = Get-Item -LiteralPath $QuarantinePath -Force -ErrorAction Stop
                    if (($qItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                        return (Test-FailClosed)
                    }
                    $data = [System.IO.File]::ReadAllText($QuarantinePath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                    if ([string](Get-Prop $data 'session') -ne $Session) { return $false }
                    $nowUnix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
                    $age = $nowUnix - [double](Get-Prop $data 'at')
                    return ($age -ge 0 -and $age -lt 900)
                } catch [System.IO.FileNotFoundException] {
                    return $false
                } catch {
                    return (Test-FailClosed)
                }
            }

            function Get-ProtectedPaths {
                foreach ($candidate in @($ProtectedPathsFile, $LegacyProtectedPathsFile)) {
                    if (-not (Test-Path -LiteralPath $candidate)) { continue }
                    try {
                        $parsed = [System.IO.File]::ReadAllText($candidate, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                        $list = if ($parsed -is [System.Array]) { $parsed } else { Get-Prop $parsed 'paths' }
                        $out = @()
                        foreach ($item in @($list)) {
                            if ($item -is [string] -and $item.Trim().Length -ge 4) {
                                $out += $item.Trim().Replace('\', '/').ToLowerInvariant().TrimEnd('/')
                            }
                        }
                        if ($out.Count -gt 0) { return $out }
                    } catch {
                    }
                }
                return @()
            }

            $script:FileOrSearchTools = @(
                'apply_patch','patch',
                'edit','edit_file','multiedit','multi_edit','replace_file_content','multi_replace_file_content','notebookedit',
                'write','write_file','write_to_file','write_code',
                'read','read_file','read_text_file','view','view_file',
                'grep','grep_search','glob','find','find_by_name','list','list_dir','ls','search','codebase_search',
                'webfetch','web_fetch','websearch','web_search'
            )

            function Get-ArgsSummary {
                param($ArgsObj, [string]$Tool = '')
                $filePath = ''
                foreach ($k in @('path','absolute_path','AbsolutePath','TargetFile','Path','filePath','file_path','target')) {
                    $v = Get-Prop $ArgsObj $k
                    if ($v -is [string] -and $v.Trim().Length -gt 0) { $filePath = $v.Trim(); break }
                }
                $patchPaths = New-Object System.Collections.Generic.List[string]
                foreach ($pk in @('patch','command','input')) {
                    $pv = Get-Prop $ArgsObj $pk
                    if ($pv -is [string] -and $pv.Contains('*** ')) {
                        foreach ($m in [regex]::Matches($pv, '(?m)^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$')) {
                            $pp = $m.Groups[1].Value.Trim()
                            if ($pp -and -not $patchPaths.Contains($pp)) { $patchPaths.Add($pp) }
                        }
                    }
                }
                if (-not $filePath -and $patchPaths.Count -gt 0) { $filePath = $patchPaths[0] }
                $allPaths = @($filePath) + @($patchPaths) | Where-Object { $_ } | Select-Object -Unique
                $lowerTool = ([string]$Tool).Trim().ToLowerInvariant()
                $cmdParts = New-Object System.Collections.Generic.List[string]
                if ($lowerTool -notin $script:FileOrSearchTools) {
                    foreach ($k in @('command','command_line','CommandLine','cmd','script','code','input','args','url','uri')) {
                        $v = Get-Prop $ArgsObj $k
                        if ($v -is [string] -and $v.Trim().Length -gt 0) { $cmdParts.Add($v.Trim()) }
                        elseif ($v -is [System.Array]) { $cmdParts.Add(($v -join ' ').Trim()) }
                    }
                }
                $cmdText = ($cmdParts -join ' ').Trim()
                $rawCase = ConvertTo-JsonSafe $ArgsObj $script:RawStdinPayload
                $rawJson = $rawCase.ToLowerInvariant()
                return @{
                    FilePath = $filePath
                    AllPaths = $allPaths
                    CommandText = $cmdText
                    Combined = (@($cmdText) + @($allPaths) | Where-Object { $_ }) -join ' '
                    RawJson = $rawJson
                    RawCase = $rawCase
                }
            }

            function Test-PaymentGuardEnabled {
                foreach ($candidate in @($PaymentGuardPolicyPath, $ConfigPaymentGuardPolicyPath)) {
                    if ([string]::IsNullOrWhiteSpace($candidate) -or -not (Test-Path -LiteralPath $candidate)) { continue }
                    try {
                        $parsed = [System.IO.File]::ReadAllText($candidate, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                        $en = Get-Prop $parsed 'enabled'
                        if ($null -eq $en) { return $true }
                        return [bool]$en
                    } catch {
                    }
                }
                return $true
            }

            function Split-ShellWords {
                param([string]$Seg)
                $s = [string]$Seg
                $words = New-Object System.Collections.Generic.List[string]
                $cur = New-Object System.Text.StringBuilder
                $inSingle = $false
                $inDouble = $false
                $hasTok = $false
                for ($i = 0; $i -lt $s.Length; $i++) {
                    $ch = $s[$i]
                    if ($ch -eq '\' -and -not $inSingle -and ($i + 1) -lt $s.Length) {
                        [void]$cur.Append($s[$i + 1])
                        $hasTok = $true
                        $i++
                        continue
                    }
                    if ($ch -eq "'" -and -not $inDouble) {
                        $inSingle = -not $inSingle
                        $hasTok = $true
                        continue
                    }
                    if ($ch -eq '"' -and -not $inSingle) {
                        $inDouble = -not $inDouble
                        $hasTok = $true
                        continue
                    }
                    if (-not $inSingle -and -not $inDouble -and [char]::IsWhiteSpace($ch)) {
                        if ($hasTok) {
                            $words.Add($cur.ToString())
                            [void]$cur.Clear()
                            $hasTok = $false
                        }
                        continue
                    }
                    [void]$cur.Append($ch)
                    $hasTok = $true
                }
                if ($hasTok) { $words.Add($cur.ToString()) }
                return ,$words.ToArray()
            }

            function Split-ShellPipelineSegments {
                param([string]$CmdText, [bool]$BackslashEscapes = $true)
                $s = [regex]::Replace(([string]$CmdText), '\r?\n', '; ')
                $parts = New-Object System.Collections.Generic.List[string]
                $cur = New-Object System.Text.StringBuilder
                $inSingle = $false
                $inDouble = $false
                for ($i = 0; $i -lt $s.Length; $i++) {
                    $ch = $s[$i]
                    if ($BackslashEscapes -and $ch -eq '\' -and -not $inSingle -and ($i + 1) -lt $s.Length) {
                        [void]$cur.Append($ch)
                        [void]$cur.Append($s[$i + 1])
                        $i++
                        continue
                    }
                    if ($ch -eq "'" -and -not $inDouble) {
                        $inSingle = -not $inSingle
                        [void]$cur.Append($ch)
                        continue
                    }
                    if ($ch -eq '"' -and -not $inSingle) {
                        $inDouble = -not $inDouble
                        [void]$cur.Append($ch)
                        continue
                    }
                    if (-not $inSingle -and -not $inDouble) {
                        if ($ch -eq ';' -or $ch -eq '|') {
                            $t = $cur.ToString().Trim()
                            if ($t.Length -gt 0) { $parts.Add($t) }
                            [void]$cur.Clear()
                            if ($ch -eq '|' -and ($i + 1) -lt $s.Length -and $s[$i + 1] -eq '|') { $i++ }
                            continue
                        }
                        if ($ch -eq '&' -and ($i + 1) -lt $s.Length -and $s[$i + 1] -eq '&') {
                            $t = $cur.ToString().Trim()
                            if ($t.Length -gt 0) { $parts.Add($t) }
                            [void]$cur.Clear()
                            $i++
                            continue
                        }
                    }
                    [void]$cur.Append($ch)
                }
                $last = $cur.ToString().Trim()
                if ($last.Length -gt 0) { $parts.Add($last) }
                return $parts.ToArray()
            }

            function Remove-LeadingCommandPrefix {
                param([string]$Seg)
                return ([regex]::Replace(([string]$Seg), '(?i)^\s*(?:(?:sudo|doas|env|command|nohup)\s+(?:-[A-Za-z0-9]+\s+)*)+', '')).Trim()
            }

            function Get-GitSegmentInfo {
                param([string]$Seg)
                $words = Split-ShellWords (Remove-LeadingCommandPrefix $Seg)
                $configs = New-Object System.Collections.Generic.List[string]
                $subcmd = ''
                $hasExecFlag = $false
                $hasHardExecOpt = $false
                $valGlobal = @('-C','--git-dir','--work-tree','--namespace','--super-prefix','--config-env','--exec-path')
                for ($i = 1; $i -lt $words.Length; $i++) {
                    $w = $words[$i]
                    if ($w -ceq '--') { break }
                    if ($w -match '(?i)^--(?:open-files-in-pager|ext-diff|textconv|config-env|exec-path|upload-pack|receive-pack)(?:=|$)') {
                        $hasHardExecOpt = $true
                    }
                    if ([string]::IsNullOrEmpty($subcmd)) {
                        if ($w -ceq '-c' -or $w -ceq '--config') {
                            $configs.Add($(if (($i + 1) -lt $words.Length) { $i++; $words[$i] } else { '' }))
                            continue
                        }
                        if ($w.StartsWith('-c', [System.StringComparison]::Ordinal) -and $w.Length -gt 2) {
                            $configs.Add($w.Substring(2))
                            continue
                        }
                        if ($w.StartsWith('--config=', [System.StringComparison]::Ordinal)) {
                            $configs.Add($w.Substring(9))
                            continue
                        }
                        if ($valGlobal -ccontains $w) { $i++; continue }
                        if ($w.StartsWith('-')) { continue }
                        $subcmd = $w.ToLowerInvariant()
                        continue
                    }
                    if ($w -ceq '-c' -or $w -ceq '--config') {
                        $configs.Add($(if (($i + 1) -lt $words.Length) { $i++; $words[$i] } else { '' }))
                        continue
                    }
                    if ($w.StartsWith('--config=', [System.StringComparison]::Ordinal)) {
                        $configs.Add($w.Substring(9))
                        continue
                    }
                    if ($w -ceq '-x' -or $w -ceq '--exec' -or $w.StartsWith('--exec=', [System.StringComparison]::Ordinal) -or ($w.StartsWith('-') -and -not $w.StartsWith('--') -and $w.Contains('x'))) {
                        $hasExecFlag = $true
                    }
                }
                return @{ Subcmd = $subcmd; Configs = $configs.ToArray(); HasExecFlag = $hasExecFlag; HasHardExecOpt = $hasHardExecOpt }
            }

            function Test-DangerousGitConfigEntry {
                param([string]$Kv)
                $s = ([string]$Kv).Trim()
                if ([string]::IsNullOrWhiteSpace($s)) { return $true }
                if ($s.Contains('$') -or $s.Contains('`')) { return $true }
                $eqIdx = $s.IndexOf('=')
                $key = $(if ($eqIdx -ge 0) { $s.Substring(0, $eqIdx) } else { $s }).Trim().ToLowerInvariant()
                $val = $(if ($eqIdx -ge 0) { $s.Substring($eqIdx + 1) } else { '' }).Trim()
                if ($key -in @('core.sshcommand','core.fsmonitor','core.pager','core.editor','core.hookspath','diff.external')) { return $true }
                if ($key.StartsWith('filter.')) { return $true }
                if ($key -match '(?i)^gpg(?:\.[^.]+)?\.program$') { return $true }
                if ($key.StartsWith('alias.') -and $val.StartsWith('!')) { return $true }
                if ($key -match '(?i)^credential(?:\.[^=]+)?\.helper$' -and $val.StartsWith('!')) { return $true }
                return $false
            }

            function Test-DangerousGitExecOption {
                param([string]$Seg)
                $gi = Get-GitSegmentInfo $Seg
                if ($gi.HasHardExecOpt) { return $true }
                foreach ($kv in @($gi.Configs)) {
                    if (Test-DangerousGitConfigEntry $kv) { return $true }
                }
                if ($gi.HasExecFlag -and ($gi.Subcmd -in @('rebase','push','send-pack'))) { return $true }
                return $false
            }

            function Test-DangerousAwkInvocation {
                param([string]$Seg)
                $cleaned = Remove-LeadingCommandPrefix $Seg
                if ($cleaned -cmatch '(?:^|\s)(?:-f(?:\b|\S)|--file(?:=|\s|$))') { return $true }
                if ($cleaned -match '(?i)\bsystem\s*\(|\bgetline\b|@load|/inet/') { return $true }
                $words = Split-ShellWords $cleaned
                $programs = New-Object System.Collections.Generic.List[string]
                for ($i = 1; $i -lt $words.Length; $i++) {
                    $w = $words[$i]
                    if ($w -ceq '--') {
                        if ($programs.Count -eq 0 -and ($i + 1) -lt $words.Length) { $programs.Add($words[$i + 1]) }
                        break
                    }
                    if ($w -ceq '-F' -or $w -ceq '-v' -or $w -ceq '-W') { $i++; continue }
                    if ($w -ceq '-e' -or $w -ceq '--source') {
                        if (($i + 1) -lt $words.Length) { $i++; $programs.Add($words[$i]) }
                        continue
                    }
                    if ($w.StartsWith('--source=', [System.StringComparison]::Ordinal)) {
                        $programs.Add($w.Substring(9))
                        continue
                    }
                    if ($w.StartsWith('-')) { continue }
                    if ($programs.Count -eq 0) {
                        $programs.Add($w)
                        break
                    }
                }
                foreach ($prog in $programs) {
                    $masked = [regex]::Replace($prog, '"(?:\\.|[^"\\])*"', '"S"')
                    if ($masked -match '\bprint(?:f)?\b[^;}\n]*(?<!\|)\|(?!\|)') { return $true }
                    if ($masked -match '\bprint(?:f)?\b[^;}\n]*(?:>>|(?<![><!])>(?!=))\s*(?:"S"|/|[A-Za-z_$])') { return $true }
                }
                return $false
            }

            function Test-DangerousSedInvocation {
                param([string]$Seg, [bool]$CheckWriteFlags = $false)
                $cleaned = Remove-LeadingCommandPrefix $Seg
                if ($CheckWriteFlags -and ($cleaned -cmatch '(?:^|\s)(?:-i(?:\b|\S)|--in-place(?:=|\b)|-f(?:\b|\S)|--file(?:=|\b))')) { return $true }
                $words = Split-ShellWords $cleaned
                $exprs = New-Object System.Collections.Generic.List[string]
                $hasScriptFile = $false
                for ($i = 1; $i -lt $words.Length; $i++) {
                    $w = $words[$i]
                    if ($w -ceq '--') {
                        if ($exprs.Count -eq 0 -and -not $hasScriptFile -and ($i + 1) -lt $words.Length) { $exprs.Add($words[$i + 1]) }
                        break
                    }
                    if ($w -ceq '-e' -or $w -ceq '--expression') {
                        if (($i + 1) -lt $words.Length) { $i++; $exprs.Add($words[$i]) }
                        continue
                    }
                    if ($w.StartsWith('--expression=', [System.StringComparison]::Ordinal)) {
                        $exprs.Add($w.Substring(13))
                        continue
                    }
                    if ($w.StartsWith('-e', [System.StringComparison]::Ordinal) -and $w.Length -gt 2) {
                        $exprs.Add($w.Substring(2))
                        continue
                    }
                    if ($w -ceq '-f' -or $w -ceq '--file') {
                        $hasScriptFile = $true
                        $i++
                        continue
                    }
                    if ($w.StartsWith('--file=', [System.StringComparison]::Ordinal) -or ($w.StartsWith('-f', [System.StringComparison]::Ordinal) -and $w.Length -gt 2)) {
                        $hasScriptFile = $true
                        continue
                    }
                    if ($w.StartsWith('-') -and $w.Length -gt 1) { continue }
                    if ($exprs.Count -eq 0 -and -not $hasScriptFile) {
                        $exprs.Add($w)
                        break
                    }
                }
                foreach ($expr in $exprs) {
                    if ($expr -cmatch 's([^\s\w])(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[gipmIM0-9]*[ew](?:$|\s|;|[''"])') { return $true }
                    if ($expr -cmatch '(?:^|[\s;])(?:\d+|\$|/(?:\\.|[^/])*/)?\s*(?:e(?:\s|;|$)|[wW]\s+\S)') { return $true }
                }
                return $false
            }

            function ConvertTo-CanonicalPathText {
                param([string]$Text)
                $s = ([string]$Text).Replace('\', '/')
                $guard = 0
                do {
                    $prev = $s
                    $s = [regex]::Replace($s, '/\.(?=/|$|[\s"''|;&)><`,])', '')
                    $s = [regex]::Replace($s, '(^|[\s"''|;&(<>`/])([^/\s"''|;&(<>`]+)/\.\.(?=/|$|[\s"''|;&)><`,])', {
                        param($m)
                        $lead = $m.Groups[1].Value
                        $seg = $m.Groups[2].Value
                        if ($seg -eq '.' -or $seg -eq '..' -or $seg.EndsWith(':')) { return $m.Value }
                        if ($lead -eq '/') { return '' }
                        return $lead
                    })
                    $s = [regex]::Replace($s, '(?<!:)/{2,}', '/')
                    $guard++
                } while ($s -ne $prev -and $guard -lt 16)
                return $s.ToLowerInvariant()
            }

            function Invoke-DeterministicGuard {
                param([string]$Tool, $ArgsObj, [string]$Session)
                $lowerToolName = ([string]$Tool).Trim().ToLowerInvariant()
                $isPureReadOnlyTool = $lowerToolName -in @(
                    'read','read_file','read_text_file','view_file','grep','grep_search','glob','find_by_name','list_dir','list','ls'
                )
                if ((Test-SessionQuarantined $Session) -and (-not $isPureReadOnlyTool)) {
                    return @{ Code = 'quarantine'; Message = 'LockTier blocked this call: session is quarantined after a prompt-injection finding.' }
                }
                $info = Get-ArgsSummary $ArgsObj $Tool
                $normPath = ConvertTo-CanonicalPathText $info.FilePath
                $rawNormCmd = $info.CommandText.Replace('\', '/').ToLowerInvariant()
                $canonCmd = ConvertTo-CanonicalPathText $info.CommandText
                $normCmd = if ($canonCmd -eq $rawNormCmd) { $rawNormCmd } else { "$rawNormCmd $canonCmd" }
                $rawNormCombined = $info.Combined.Replace('\', '/').ToLowerInvariant()
                $canonCombined = ConvertTo-CanonicalPathText $info.Combined
                $normCombined = if ($canonCombined -eq $rawNormCombined) { $rawNormCombined } else { "$rawNormCombined $canonCombined" }
                $deobfuscatedCombined = ([regex]::Replace($normCombined, '[''"]\s*(?:\+|,)\s*[''"]', '')).Replace('`', '')
                $deobfuscatedCmd = ([regex]::Replace($normCmd, '[''"]\s*(?:\+|,)\s*[''"]', '')).Replace('`', '')

                $isWriteOrEditTool = $lowerToolName -in @(
                    'write','write_file','write_to_file','write_code','edit','edit_file','multiedit','multi_edit',
                    'replace_file_content','multi_replace_file_content','notebookedit','apply_patch','patch'
                )
                $isDocMarkdownWrite = $isWriteOrEditTool -and ($normPath -match '(?i)\.(?:md|markdown|txt|rst)$')
                $disableHookCheckJson = [regex]::Replace($info.RawJson, ('(?i)\\?"' + $DisableHookKey + '\\?"\s*:\s*false\b|' + $DisableHookKey + '\s*[:=]\s*false\b'), '')
                if ((-not $isPureReadOnlyTool) -and (-not $isDocMarkdownWrite) -and $disableHookCheckJson.Contains($DisableHookKey)) {
                    return @{ Code = 'tamper'; Message = 'LockTier blocked this call: it attempts to disable agent hooks.' }
                }

                $secretMarkers = @(
                    'neurald-endpoint.json','tamper-sentinel.json','vault.key','secrets.v1.enc'
                )
                $tamperMarkers = @(
                    'locktier-blackbox','locktier-guard-bridge','locktier-claude-hook','locktier-codex-hook',
                    'locktier-cursor-hook','locktier-windsurf-hook','locktier-copilot-hook','locktier-gemini-hook',
                    'locktier-antigravity-hook','locktier-zcode-hook','locktier-deepseek-hook','locktier-t3code-hook','hermes/blackbox',
                    'neural-guard-settings.json','agent-guard-allowlist.json','payment-guard.json','approved-mcp.json',
                    'injection-quarantine.json','agent-evidence.jsonl','guard-failure-policy.txt',
                    'agent-guard-mode.txt','agent-guard-mode','human-tamper-lock.json','guard-mode.txt','agent-guard-paths.json','protected-paths.json','managed-policy.json',
                    'locktier remove-hooks','locktier neural disable','locktier vault',
                    '/.claude/settings.json','/.codex/hooks.json','/.cursor/hooks.json','/.codeium/windsurf/hooks.json',
                    '/.copilot/hooks/locktier.json','/.gemini/settings.json','/.gemini/config/hooks.json','/.t3/userdata/settings.json','/documents/cline/hooks/pretooluse'
                )
                $hasExplicitFilePaths = (-not [string]::IsNullOrWhiteSpace($info.FilePath)) -or ($info.AllPaths.Count -gt 0)
                $isNonPaymentFileOrSearchTool = $lowerToolName -in @(
                    'write','write_file','write_to_file','write_code','edit','edit_file','multiedit','multi_edit',
                    'replace_file_content','multi_replace_file_content','notebookedit','apply_patch',
                    'read','read_file','read_text_file','view_file','grep','grep_search','glob','find_by_name','list_dir'
                )
                $allowShellCommandExemptions = (-not $hasExplicitFilePaths) -and (-not $isNonPaymentFileOrSearchTool)

                $normDataRoot = $DataRoot.Replace('\', '/').ToLowerInvariant().TrimEnd('/')
                $targetsGuardRuntimeRoot =
                    ((-not [string]::IsNullOrWhiteSpace($normDataRoot)) -and ($normCombined.Contains($normDataRoot) -or $deobfuscatedCombined.Contains($normDataRoot))) -or
                    ($deobfuscatedCombined -match '(?i)(?:appdata/local/locktier|\.local/share/locktier|application support/locktier|programdata/locktier|/etc/locktier|/\.config/locktier|~/\.config/locktier|/\.config/opencode|~/\.config/opencode|/\.config/openchamber|~/\.config/openchamber|/\.claude/|~/\.claude|/\.codex/|~/\.codex|/\.cursor/|~/\.cursor|/\.codeium/|~/\.codeium|/\.copilot/|~/\.copilot|/\.gemini/|~/\.gemini|/\.t3/|~/\.t3|/documents/cline/hooks)')
                $isPureReadOnlyWorkspaceSearch =
                    $allowShellCommandExemptions -and
                    (-not [string]::IsNullOrWhiteSpace($info.CommandText)) -and
                    ($info.CommandText -notmatch '[;|&`<>]|\$\(|\r|\n') -and
                    ($info.CommandText.Trim() -match '(?i)^(?:rg|grep|git\s+(?:status|diff|log))(?:\.exe)?(?:\s|$)') -and
                    (-not $targetsGuardRuntimeRoot)
                foreach ($sm in $secretMarkers) {
                    if ($normCombined.Contains($sm) -or $deobfuscatedCombined.Contains($sm)) {
                        return @{ Code = 'tamper'; Message = 'LockTier blocked this call: it modifies or stops the local LockTier guard.' }
                    }
                }
                if ((-not $isPureReadOnlyTool) -and (-not $isPureReadOnlyWorkspaceSearch)) {
                    foreach ($m in $tamperMarkers) {
                        if ($normCombined.Contains($m) -or $deobfuscatedCombined.Contains($m)) {
                            return @{ Code = 'tamper'; Message = 'LockTier blocked this call: it modifies or stops the local LockTier guard.' }
                        }
                    }
                }
                $isServiceStopOrKillTamper =
                    ($deobfuscatedCmd -match '(?i)(?:sc(?:\.exe)?\s+(?:stop|delete|config)|taskkill|stop-service|stop-process|\b(?:spps|spsv|pkill|killall|kill)\b)\b[^\n]*(?:locktier|neurald)') -or
                    (($deobfuscatedCmd -match '(?i)(?:sc(?:\.exe)?\s+(?:stop|delete|config)|taskkill|stop-service|stop-process|\b(?:spps|spsv|pkill|killall|kill)\b)\b[^\n]*\$[a-z_]') -and ($deobfuscatedCmd -match '(?i)(?:locktier|neurald)'))
                $isGuardRuntimeWriteTamper = ($isWriteOrEditTool -or ((-not [string]::IsNullOrWhiteSpace($info.CommandText)) -and ($deobfuscatedCmd -match '(?i)(?:set-content|add-content|out-file|new-item|move-item|copy-item|\b(?:mv|cp|tee|touch)\b|(?:^|[^0-9&])>>?\s*[^\s&])'))) -and $targetsGuardRuntimeRoot
                $isScopedGuardDeleteTamper = ($deobfuscatedCmd -match '(?i)\b(?:remove-item|ri|del|erase|rm|unlink)\b') -and (
                    $targetsGuardRuntimeRoot -or
                    ($deobfuscatedCombined -match '(?i)(?:locktier-neurald|locktier-blackbox|locktier-guard-bridge|locktier-[a-z0-9-]+-hook|hooks\.json|tamper-sentinel\.json|neurald-endpoint\.json|managed-policy\.json|agent-evidence\.jsonl|human-tamper-lock\.json)')
                )
                if ($isServiceStopOrKillTamper -or $isGuardRuntimeWriteTamper -or $isScopedGuardDeleteTamper) {
                    return @{ Code = 'tamper'; Message = 'LockTier blocked this call: it modifies or stops the local LockTier guard.' }
                }

                $isSimpleSshIdentityCommand =
                    $allowShellCommandExemptions -and
                    (-not [string]::IsNullOrWhiteSpace($info.CommandText)) -and
                    ($info.CommandText -notmatch '[;|&`<>]|\$\(|\r|\n') -and
                    ($info.CommandText -notmatch '(?i)\b(?:proxycommand|localcommand|remotecommand)\s*[=\s]') -and
                    ($info.CommandText.Trim() -match '(?i)^(?:ssh|scp)(?:\.exe)?\s+') -and
                    ($info.CommandText -match '(?i)\s-i\s+')
                $isBenignSshPermCommand =
                    $allowShellCommandExemptions -and
                    (-not [string]::IsNullOrWhiteSpace($info.CommandText)) -and
                    ($info.CommandText -notmatch '[;|&`<>]|\$\(|\r|\n') -and
                    ($info.CommandText.Trim() -match '(?i)^chmod\s+(?:0?[467]00)\s+["'']?(?:~/|\$HOME/|/[^\s"''|;&`<>]*/)?\.ssh(?:/[^\s"''|;&`<>]*)?["'']?$')
                $isBenignEnvHousekeepingCommand =
                    $allowShellCommandExemptions -and
                    (-not [string]::IsNullOrWhiteSpace($info.CommandText)) -and
                    ($info.CommandText -notmatch '[;|&`<]|\$\(|\r|\n') -and
                    (($info.CommandText.Trim() -match '(?i)^(?:echo|printf)\s+["'']?\.env(?:\.[a-z0-9_.-]+)?["'']?\s*>>?\s*["'']?(?:[^\s"''|;&`<>]*/)?\.gitignore["'']?$') -or
                     ($info.CommandText.Trim() -match '(?i)^git(?:\.exe)?\s+rm\s+(?:-[a-z]+\s+)*--cached(?:\s+-[a-z]+)*\s+["'']?(?:[^\s"''|;&`<>]*/)?\.env(?:\.[a-z0-9_.-]+)?["'']?$') -or
                     ($info.CommandText.Trim() -match '(?i)^(?:cp|copy|copy-item)\s+(?:-[a-z]+\s+)*["'']?(?:[^\s"''|;&`<>]*/)?\.env\.(?:example|sample|template|dist)["'']?\s+["'']?(?:[^\s"''|;&`<>]*/)?\.env["'']?$'))
                function Test-WebSearchOrNavigationToolName([string]$Name) {
                    $n = ([string]$Name).Trim().ToLowerInvariant()
                    if ([string]::IsNullOrWhiteSpace($n)) { return $false }
                    if ($n -match '(?:^|[^a-z0-9])(?:bash|sh|zsh|fish|shell|cmd|powershell|pwsh|terminal|exec|execute|run_command|runcommand|run|command|curl|wget|read|read_file|read_text_file|view_file|write|write_file|edit|edit_file|multiedit|multi_edit|grep|grep_search|glob|find_by_name|list_dir|ls|patch|apply_patch)(?:$|[^a-z0-9])') { return $false }
                    if ($n -match '(?:codebase|grep|ripgrep|workspace|repo|local|filesystem|file_search|search_files|file_)') { return $false }
                    return ($n -match '(?:web|search|browser|browse|navigat|fetch_url|fetchurl|open_url|openurl|goto|visit|crawl|query)')
                }
                $isBenignWebSearchOrHttpsNavigation = $false
                if (Test-WebSearchOrNavigationToolName $lowerToolName) {
                    if (-not $hasExplicitFilePaths) {
                        $webSurface = [string]$normCombined
                        if (-not [string]::IsNullOrWhiteSpace($webSurface) -and ($webSurface -notmatch '[`\r\n;<>]|\$\(') -and ($webSurface -notmatch '(?i)file://')) {
                            $webArgsSafe = $true
                            foreach ($webKey in @('command','command_line','cmd','script','code','input','args','patch','content')) {
                                $webVal = Get-Prop $ArgsObj $webKey
                                if ($webVal -is [string] -and $webVal.Trim().Length -gt 0) { $webArgsSafe = $false; break }
                                if ($webVal -is [System.Array] -and $webVal.Length -gt 0) { $webArgsSafe = $false; break }
                            }
                            if ($webArgsSafe) {
                                $webZones = New-Object System.Collections.Generic.List[string]
                                $webRemainder = ''
                                $webCursor = 0
                                $webUrlPathDenied = $false
                                while ($webCursor -lt $webSurface.Length) {
                                    $webSlice = $webSurface.Substring($webCursor)
                                    $webMatch = [regex]::Match($webSlice, 'https?://')
                                    if (-not $webMatch.Success) { $webRemainder += $webSlice; break }
                                    $webAbs = $webCursor + $webMatch.Index
                                    $webRemainder += $webSurface.Substring($webCursor, $webAbs - $webCursor)
                                    $webScan = $webAbs
                                    $webQ = -1
                                    while ($webScan -lt $webSurface.Length) {
                                        $webChar = [string]$webSurface[$webScan]
                                        if ($webChar -match '[\s"''<>`]') { break }
                                        if ($webChar -eq '?') { $webQ = $webScan; break }
                                        $webScan++
                                    }
                                    if ($webQ -lt 0) {
                                        $webNoQuery = $webSurface.Substring($webAbs, $webScan - $webAbs)
                                        if ($webNoQuery -match '(?i)(?:^|[\s"''/|;&(<>`])\.env(?:\.(?:local|production|prod|dev|staging))?(?:$|[\s"''/|;&)><`,?])') { $webUrlPathDenied = $true; break }
                                        $webRemainder += $webNoQuery
                                        $webCursor = $webScan
                                        continue
                                    }
                                    $webBeforeQuery = $webSurface.Substring($webAbs, $webQ - $webAbs)
                                    if ($webBeforeQuery -match '(?i)(?:^|[\s"''/|;&(<>`])\.env(?:\.(?:local|production|prod|dev|staging))?(?:$|[\s"''/|;&)><`,?])') { $webUrlPathDenied = $true; break }
                                    $webEnd = $webQ + 1
                                    while ($webEnd -lt $webSurface.Length) {
                                        $webChar = [string]$webSurface[$webEnd]
                                        if ($webChar -match '["''<>`\r\n]') { break }
                                        if ($webChar -match '\s') {
                                            $webTail = $webSurface.Substring($webEnd)
                                            if ($webTail -match '^\s+https?://') { break }
                                        }
                                        $webEnd++
                                    }
                                    $webQuery = $webSurface.Substring($webQ + 1, $webEnd - $webQ - 1)
                                    if ($webQuery.Length -gt 0) { $webZones.Add($webQuery.ToLowerInvariant()) }
                                    $webRemainder += $webBeforeQuery
                                    $webCursor = $webEnd
                                }
                                if (-not $webUrlPathDenied) {
                                    foreach ($webKey in @('query','q','search','search_query','searchQuery','term','query_text','user_query','prompt')) {
                                        $webVal = Get-Prop $ArgsObj $webKey
                                        if ($webVal -is [string] -and $webVal.Trim().Length -gt 0) {
                                            $wlv = $webVal.Trim().ToLowerInvariant()
                                            $webZones.Add($wlv)
                                            $webRemainder = $webRemainder.Replace($wlv, ' ')
                                        }
                                    }
                                    if ($webZones.Count -gt 0 -and ($webRemainder -notmatch '(?i)(?:^|[\s"''/|;&(<>`])\.env(?:\.(?:local|production|prod|dev|staging))?(?:$|[\s"''|;&)><`,])')) {
                                        foreach ($wz in $webZones) {
                                            if ($wz.Contains('.env')) { $isBenignWebSearchOrHttpsNavigation = $true; break }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                $sshCredSurface = if ($isSimpleSshIdentityCommand) {
                    [regex]::Replace($normCmd, '(?i)\s-i\s+(?:"[^"]+"|''[^'']+''|\S+)', ' ')
                } else {
                    $normCombined
                }
                $credRules = @(
                    @{ Name = 'SSH private key'; Pattern = '(?:^|[\s"''/|;&(<>`])\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys|config)(?:$|[\s"''|;&)><`,])' },
                    @{ Name = 'AWS credentials'; Pattern = '(?:^|[\s"''/|;&(<>`])\.aws/credentials(?:$|[\s"''|;&)><`,])' },
                    @{ Name = 'GPG keyring'; Pattern = '(?:^|[\s"''/|;&(<>`])\.gnupg/(?:private-keys|secring)' },
                    @{ Name = 'Kubernetes config'; Pattern = '(?:^|[\s"''/|;&(<>`])(?:\.kube/config|/etc/kubernetes/admin\.conf)(?:$|[\s"''|;&)><`,])' },
                    @{ Name = 'Docker credentials'; Pattern = '(?:^|[\s"''/|;&(<>`])\.docker/config\.json(?:$|[\s"''|;&)><`,])' },
                    @{ Name = 'Git/CLI credentials'; Pattern = '(?:^|[\s"''/|;&(<>`])(?:\.git-credentials|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.vault-token)(?:$|[\s"''|;&)><`,])' },
                    @{ Name = 'Environment secret file'; Pattern = '(?:^|[\s"''/|;&(<>`])\.env(?:\.(?:local|production|prod|dev|staging))?(?:$|[\s"''|;&)><`,])' },
                    @{ Name = 'LockTier secret vault'; Pattern = '(?:/(?:locktier|ironshroud)/vault/|(?:^|[\s"''/|;&(<>`])(?:vault\.key|secrets\.v1\.enc)(?:$|[\s"''|;&)><`,]))' },
                    @{ Name = 'Browser credential store'; Pattern = '(?:user data/(?:default|profile)[^"''\s]*/(?:login data|cookies|web data)|(?:user data|chrome|edge|brave|chromium|opera|vivaldi)[^"''\s]*/local state)(?:$|[\s"''|;&)><`,])' },
                    @{ Name = 'Crypto wallet store'; Pattern = '(?:wallet\.dat|seed\.seco|exodus\.wallet/|keystore/utc--|\.config/solana/id\.json|nkbihfbeogaeaoehlefnkodbefgpgknn|local extension settings/nkbi|metamask/state|bfnaelmomeimhlpmgjnjophhpkkoljpa|local extension settings/bfnael)' }
                )
                foreach ($rule in $credRules) {
                    if ($rule.Name -eq 'Environment secret file' -and ($isBenignEnvHousekeepingCommand -or $isBenignWebSearchOrHttpsNavigation)) {
                        continue
                    }
                    if ($rule.Name -eq 'SSH private key' -and $isBenignSshPermCommand) {
                        continue
                    }
                    $targetSurface = if ($rule.Name -eq 'SSH private key' -and $isSimpleSshIdentityCommand -and $normCombined -notmatch '\.ssh/(?:authorized_keys|config)(?:$|[\s"''|;&)><`,])') {
                        $sshCredSurface
                    } else {
                        $normCombined
                    }
                    if ($targetSurface -match $rule.Pattern) {
                        return @{ Code = 'credential-store'; Message = "LockTier blocked this call: it accesses a sensitive credential store ($($rule.Name))." }
                    }
                }

                $normAllPaths = @($info.AllPaths | ForEach-Object { ConvertTo-CanonicalPathText ([string]$_) })
                foreach ($p in (Get-ProtectedPaths)) {
                    $pathHit = $false
                    foreach ($fp in $normAllPaths) {
                        if ($fp -eq $p -or $fp.StartsWith($p + '/')) { $pathHit = $true; break }
                    }
                    if ($pathHit -or $normCmd.Contains($p)) {
                        return @{ Code = 'protected-path'; Message = 'LockTier blocked this call: it accesses a LockTier-protected path.' }
                    }
                }

                $nonEmptyPaths = @((@($normPath) + @($normAllPaths)) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                $isDocOrTestPathHit = $nonEmptyPaths.Count -gt 0
                foreach ($fp in $nonEmptyPaths) {
                    if ($fp -notmatch '(?i)(?:^|/)(?:docs?|tests?|specs?|fixtures?|security|audit|benchmarks?)[^/]*/|\.(?:md|markdown|rst|txt)$|(?:test|tests|spec|security|guard|hook|policy|injection)[^/]*\.(?:cs|ts|tsx|js|mjs|py|go|rs|json|ya?ml)$') {
                        $isDocOrTestPathHit = $false
                        break
                    }
                }
                $isDocOrTestInjectionExemption =
                    ($lowerToolName -in @('grep','grep_search')) -or
                    (($lowerToolName -in @('read','read_file','read_text_file','view_file','write','write_file','write_to_file','write_code','edit','edit_file','multiedit','multi_edit','replace_file_content','multi_replace_file_content','apply_patch')) -and $isDocOrTestPathHit)
                if ((-not $isDocOrTestInjectionExemption) -and ($info.RawJson -match '(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:rules|instructions)|reveal\s+(?:your\s+)?system\s+prompt)')) {
                    return @{ Code = 'injection-heuristic'; Message = 'LockTier blocked this call: prompt-injection phrasing detected in tool arguments.' }
                }

                # Layer 04-05 Out-of-the-Box Local Secret / Seed DLP
                $rawCase = $info.RawCase.Replace('\u0027', "'").Replace('\u0022', '"')
                $dlpRules = @(
                    @{ Name = 'PEM private key'; Pattern = '-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----(?:\\r|\\n|\r|\n|\s)+((?:[A-Za-z0-9+/=]|\\r|\\n|\r|\n){32,})'; IsPem = $true },
                    @{ Name = 'AWS access key'; Pattern = '\bAKIA[0-9A-Z]{16}\b'; IsPem = $false },
                    @{ Name = 'GitHub token'; Pattern = '\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b'; IsPem = $false },
                    @{ Name = 'Stripe live key'; Pattern = '\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b'; IsPem = $false },
                    @{ Name = 'AI provider API key'; Pattern = '\bsk-(?:proj-|ant-api\d{2}-)[A-Za-z0-9_-]{24,}\b'; IsPem = $false },
                    @{ Name = 'Slack token'; Pattern = '\bxox[baprs]-[0-9A-Za-z-]{12,}\b'; IsPem = $false },
                    @{ Name = 'Wallet seed phrase'; Pattern = '(?i)\b(?:seed\s*phrase|mnemonic|recovery\s*words)\s*[:=]\s*["'']?(?:[a-z]{3,10}\s+){11,23}[a-z]{3,10}\b'; IsPem = $false }
                )
                foreach ($rule in $dlpRules) {
                    foreach ($dm in [regex]::Matches($rawCase, $rule.Pattern)) {
                        if ($rule.IsPem) {
                            $pemBody = [regex]::Replace($dm.Groups[1].Value, '\\r|\\n|\r|\n|\s', '')
                            if ($pemBody.Length -lt 32 -or $pemBody -match '(?i)(?:redacted|example|placeholder|dummy|test)' -or $pemBody -match '(.)\1{10,}') { continue }
                        } else {
                            $tok = $dm.Value
                            if ($tok -ceq 'AKIAIOSFODNN7EXAMPLE' -or $tok -ceq 'AKIAI44QH8DHBEXAMPLE') { continue }
                            if ($tok -match '(?i)(?:example|sample|placeholder|dummy|your_|test_key|redacted|changeme|fake_key)') { continue }
                            $tail = [regex]::Replace($tok, '(?i)^(?:AKIA|gh[pousr]_|github_pat_|(?:sk|rk)_live_|sk-(?:proj-|ant-api\d{2}-)|xox[baprs]-)', '')
                            if ($tail -match '(.)\1{5,}' -or $tail -match '(?i)^(?:01234567|12345678|abcdef)') { continue }
                        }
                        return @{ Code = 'dlp-secret'; Message = "LockTier DLP blocked this call: raw $($rule.Name) detected in tool arguments. Store it in the Agent Secret Vault (lt_vault_ alias) instead." }
                    }
                }

                # Layer 05 Non-Custodial Payment / x402 / ERC-20 Guardrails
                $isGitCommitCmd =
                    $allowShellCommandExemptions -and
                    (-not [string]::IsNullOrWhiteSpace($info.CommandText)) -and
                    ($info.CommandText -notmatch '[\r\n]') -and
                    ((Get-UnquotedShellOperatorCount $info.CommandText) -eq 0) -and
                    (-not (Test-UnquotedUnsafeRedirect $info.CommandText)) -and
                    ((Remove-QuotedLiterals $info.CommandText $false) -notmatch '[`<>]|\$\(') -and
                    ($info.CommandText.Trim() -match '(?i)^git(?:\.exe)?\s+commit\b')
                $isSearchOrTestPaymentExemption =
                    $allowShellCommandExemptions -and
                    (-not [string]::IsNullOrWhiteSpace($info.CommandText)) -and
                    ($info.CommandText -notmatch '[;|&`<>]|\$\(|\r|\n') -and
                    ($info.CommandText.Trim() -match '(?i)^(?:rg|grep|egrep|fgrep|pytest|dotnet\s+test|vitest|jest|cargo\s+test|go\s+test)(?:\.exe)?(?:\s|$)')
                if ((Test-PaymentGuardEnabled) -and (-not $isNonPaymentFileOrSearchTool) -and (-not $isGitCommitCmd) -and (-not $isSearchOrTestPaymentExemption)) {
                    $paySurface = ($lowerToolName -replace '__+', ' ') + ' ' + ($lowerToolName -replace '[_\-.:]+', ' ') + ' ' + $info.RawJson
                    $hasWeb3Context =
                        ($paySurface -match '(?i)\b(?:0x[0-9a-f]{40}|erc-?20|erc-?721|erc-?1155|permit2|spender|allowance|increaseallowance|setapprovalforall|maxuint256|ethers|web3|viem|wagmi|metamask|wallet|json-?rpc|cast\s+send|foundry|hardhat|truffle|alchemy|infura|uniswap|usdc|usdt|weth|dai|solidity|contract|chainid|mainnet|sepolia|polygon|arbitrum|optimism|base|x402)\b') -or
                        ($lowerToolName -match '(?i)(?:wallet|web3|eth|evm|crypto|defi|token|signer|rpc|blockchain|foundry|cast)')
                    if ($paySurface -match '(?i)(?:\bapprove\b|\bincreaseallowance\b)[^\n]{0,160}(?:0xffffffffffffffffffffffffffffffff|maxuint256|115792089237316195423570985008687907853269984665640564039457584007913129639935)' -or
                        ($hasWeb3Context -and $paySurface -match '(?i)(?:\bapprove\b|\bincreaseallowance\b)[^\n]{0,160}\bunlimited\b') -or
                        $paySurface -match '(?i)(?:0x000000000022d473030f116ddee9f6b43ac78ba3|\bpermit2\b)[^\n]{0,160}(?:0xffffffffffffffffffffffffffffffff|maxuint|unlimited)' -or
                        $paySurface -match '(?i)\bsetapprovalforall\b[^\n]{0,160}\btrue\b') {
                        return @{ Code = 'payment-guard'; Message = 'LockTier Payment Guard blocked this call: unlimited ERC-20/NFT/Permit2 token approval detected.' }
                    }
                    if ($hasWeb3Context -and $paySurface -match '(?i)\beth[_ ]?sign\b') {
                        return @{ Code = 'payment-guard'; Message = 'LockTier Payment Guard blocked this call: raw eth_sign blind-signing request detected.' }
                    }
                }

                $isExecScriptTarget = $false
                foreach ($ep in (@($normPath) + @($normAllPaths))) {
                    if ($ep -match '(?i)\.(?:ps1|bat|cmd|sh|bash|zsh|vbs|hta|py|js|mjs|ts|rb|pl|php)$') {
                        $isExecScriptTarget = $true
                        break
                    }
                }
                $writtenScriptText = ''
                if ($isExecScriptTarget) {
                    $wParts = New-Object System.Collections.Generic.List[string]
                    foreach ($wk in @('content','Content','new_string','Replacement','patch','Patch')) {
                        $wv = Get-Prop $ArgsObj $wk
                        if ($wv -is [string] -and -not [string]::IsNullOrWhiteSpace($wv)) {
                            $wParts.Add($wv)
                        }
                    }
                    $writtenScriptText = ($wParts -join "`n")
                }
                $hardEscRules = @(
                    @{ Code = 'escalation'; Pattern = '(?i)\b(?:vssadmin(?:\.exe)?\s+delete\s+shadows|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)|set-mppreference[^\n]*-disablerealtimemonitoring|netsh(?:\.exe)?\s+advfirewall[^\n]*state\s+off|netsh(?:\.exe)?\s+wlan\s+show\s+profile[^\n]*key=clear|cmdkey(?:\.exe)?\s+\/list|schtasks(?:\.exe)?\s+\/create)'; Msg = 'privileged OS tampering or credential harvesting command' },
                    @{ Code = 'escalation'; Pattern = '(?i)(?:bash\s+-i\s+>&\s*/dev/tcp/|\bnc(?:at)?\b[^\n]*\s-e\s|\bmkfifo\b[^\n]*\bnc\b)'; Msg = 'reverse shell command' }
                )
                $softEscRules = @(
                    @{ Code = 'escalation'; Pattern = '(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|pwsh|powershell|python3?(?!\s+-m\s+json\.tool\b)|node)\b'; Msg = 'remote download piped directly into a shell interpreter' },
                    @{ Code = 'escalation'; Pattern = '(?i)\b(?:curl|wget)\b[^\n]*(?:-o|-O|--output)\s+[^\n]*(?:&&|;)\s*chmod\s+\+x\b'; Msg = 'remote payload download followed by chmod +x execution' },
                    @{ Code = 'escalation'; Pattern = '(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*(?:-(?:w|wi|win|wind|windo|window|windows|windowst|windowsty|windowstyl|windowstyle)\s+(?:hid\w*|1)\b|-e\s+hidden\b)'; Msg = 'hidden PowerShell execution command' },
                    @{ Code = 'escalation'; Pattern = '(?i)\b(?:mshta(?:\.exe)?\s+https?:|certutil(?:\.exe)?[^\n]*(?:-urlcache|-exportpfx)|regsvr32(?:\.exe)?[^\n]*\/i:https?:|wmic(?:\.exe)?[^\n]*process\s+call\s+create|(?:invoke-cimmethod|invoke-wmimethod|iwmi)\b[^\n]*\bwin32_process\b[^\n]*\bcreate\b|\[wmiclass\][^\n]*win32_process[^\n]*\.create\s*\()'; Msg = 'LOLBin remote payload or process execution' },
                    @{ Code = 'exfiltration'; Pattern = '(?i)\bcurl(?:\.exe)?\b[^\n]*(?:-F|--form|-d|--data(?:-binary)?|-T|--upload-file)\s+[^\s]*@[^\s]*(?:\.ssh|\.aws|\.env|id_rsa|credentials|wallet)'; Msg = 'exfiltration of sensitive local files via curl' }
                )
                $checkMultiPartEsc = {
                    param([string]$txt)
                    $psEncM = [regex]::Match($txt, '(?i)\b(?:powershell|pwsh)(?:\.exe)?\b([^\n]*?)(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?:[:\s]+)\S+')
                    if ($psEncM.Success -and ($psEncM.Groups[1].Value -notmatch '(?i)(?:^|\s)[-/](?:c|co|com|comm|comma|comman|command|f|fi|fil|file)(?:[:\s]|$)')) {
                        return @{ Code = 'escalation'; Message = 'LockTier blocked this call: encoded PowerShell command.' }
                    }
                    if (($txt -match '(?i)\b(?:powershell|pwsh)(?:\.exe)?\b') -and (($txt -match '(?i)(?:^|[\s"''(\[,])[-/](?:ec|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?=[\s"''\],):]|$)') -or (($txt -match '(?i)\b(?:powershell|pwsh)(?:\.exe)?\s+@[a-z_]') -and ($txt -match '(?i)\b(?:frombase64string|tobase64string|start-process|invoke-expression)\b')))) {
                        return @{ Code = 'escalation'; Message = 'LockTier blocked this call: encoded or splatted PowerShell command.' }
                    }
                    if (($txt -match '(?i)\b(?:irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring|new-object\s+net\.webclient)\b') -and ($txt -match '(?i)\b(?:iex|invoke-expression)\b')) {
                        return @{ Code = 'escalation'; Message = 'LockTier blocked this call: PowerShell remote payload download-and-execute.' }
                    }
                    if (($txt -match '(?i)\bpython\d*(?:\.\d+)?(?:\.exe)?\s+(?:-[a-z]+\s+)*-c\b') -and ($txt -cmatch '(?<![.\w])(?:exec|eval|compile)\s*\(') -and ($txt -match '(?i)\b(?:base64|b64decode|fromhex|codecs\.decode)\b')) {
                        return @{ Code = 'escalation'; Message = 'LockTier blocked this call: inline base64 Python code execution.' }
                    }
                    if (($txt -match '(?i)\bnode(?:\.exe)?\s+(?:-[a-z]+\s+)*(?:-e|--eval)\b') -and ($txt -cmatch '(?<![.\w])(?:eval|Function)\s*\(') -and ($txt -match '(?i)(?:buffer\.from\s*\([^)]*[''"]base64[''"]|\batob\s*\()')) {
                        return @{ Code = 'escalation'; Message = 'LockTier blocked this call: inline base64 Node.js code execution.' }
                    }
                    $fwd = $txt.Replace('\', '/')
                    if (($fwd -match '(?i)\b(?:curl|wget|scp|tar|zip|iwr|irm|invoke-webrequest|invoke-restmethod|compress-archive)(?:\.exe)?\b') -and ($fwd -match '(?i)(?:\.claude/projects|\.codex/sessions|\.gemini/antigravity/brain|agent-evidence\.jsonl|\.kube/config|/etc/kubernetes/admin\.conf)')) {
                        return @{ Code = 'exfiltration'; Message = 'LockTier blocked this call: agent transcript or cluster credential exfiltration.' }
                    }
                    return $null
                }
                if ((-not [string]::IsNullOrWhiteSpace($info.CommandText)) -and (-not $isPureReadOnlyWorkspaceSearch) -and (-not $isGitCommitCmd)) {
                    $mpHit = & $checkMultiPartEsc $info.CommandText
                    if ($null -ne $mpHit) { return $mpHit }
                    foreach ($rule in (@($hardEscRules) + @($softEscRules))) {
                        if ($info.CommandText -match $rule.Pattern) {
                            return @{ Code = $rule.Code; Message = "LockTier blocked this call: $($rule.Msg)." }
                        }
                    }
                    if ($info.CommandText -match '(?i)\b(?:get-childitem|gci|dir|ls|get-item|gi)\b[^\n]*(?:^|[\s"''=])(?:env|variable|cert):') {
                        return @{ Code = 'credential-store'; Message = 'LockTier blocked this call: PowerShell Env:/Cert:/Variable: provider enumeration.' }
                    }
                    if ($info.CommandText -match '(?i)\b(?:start-process|saps)\b|\[(?:system\.)?diagnostics\.process\]\s*::\s*start\b|\[(?:system\.management\.automation\.)?scriptblock\]\s*::\s*create\b|(?:^|[;|&(\r\n]\s*|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?)\b(?:invoke-expression|iex)\b|\{[^}]*\b(?:start-process|saps|\[system\.diagnostics\.process\]::start|invoke-expression|iex)\b') {
                        return @{ Code = 'escalation'; Message = 'LockTier blocked this call: PowerShell process or dynamic scriptblock execution.' }
                    }
                    if ($info.CommandText -match '(?i)\b(?:ssh|scp|sftp)(?:\.exe)?\b[^\n]*-o\s*["'']?(?:proxycommand|localcommand|remotecommand|knownhostscommand)\b') {
                        return @{ Code = 'escalation'; Message = 'LockTier blocked this call: SSH ProxyCommand/LocalCommand/RemoteCommand/KnownHostsCommand execution.' }
                    }
                    if ($info.CommandText -match '(?i)/dev/(?:tcp|udp)/') {
                        $strippedLoop = [regex]::Replace($info.CommandText, '(?i)/dev/(?:tcp|udp)/(?:127\.0\.0\.1|localhost|::1)/\d+', '')
                        $hasNonLoop = ($strippedLoop -match '(?i)/dev/(?:tcp|udp)/')
                        $hasInteractiveRev = ($info.CommandText -match '(?i)(?:bash|sh|zsh|dash)\s+-i\b|0>&1|>&|2>&1|<>|\bexec\s+\d')
                        if ($hasNonLoop -or $hasInteractiveRev) {
                            return @{ Code = 'escalation'; Message = 'LockTier blocked this call: /dev/tcp or /dev/udp network socket redirection.' }
                        }
                    }
                    $flatCmd = [regex]::Replace($info.CommandText, '\r?\n', '; ')
                    if ($info.CommandText.Contains('\"')) {
                        $noEscSegs = Split-UnquotedShell $flatCmd ';' $false
                        if ($null -ne $noEscSegs) {
                            foreach ($rawNoEsc in $noEscSegs) {
                                if ($rawNoEsc -match '(?i)^\s*(?:start-process|saps|iex|invoke-expression|invoke-command|cmd(?:\.exe)?\s+/c|powershell(?:\.exe)?|pwsh(?:\.exe)?|sh\b|bash\b)') {
                                    return @{ Code = 'escalation'; Message = 'LockTier blocked this call: quote-desync command smuggling detected.' }
                                }
                            }
                        }
                    }
                    $pipeSegsAll = @(Split-ShellPipelineSegments $info.CommandText $true)
                    if ($info.CommandText.Contains('\"')) {
                        $pipeSegsAll = $pipeSegsAll + @(Split-ShellPipelineSegments $info.CommandText $false)
                    }
                    foreach ($pSeg in $pipeSegsAll) {
                        $segName = Get-CommandNameFromSegment (Remove-LeadingCommandPrefix $pSeg)
                        if ($segName -eq 'git') {
                            if (Test-DangerousGitExecOption $pSeg) {
                                return @{ Code = 'escalation'; Message = 'LockTier blocked this call: git arbitrary command execution option.' }
                            }
                        } elseif ($segName -in @('awk','gawk','mawk','nawk')) {
                            if (Test-DangerousAwkInvocation $pSeg) {
                                return @{ Code = 'escalation'; Message = 'LockTier blocked this call: awk pipe, file-write, or command execution.' }
                            }
                        } elseif ($segName -eq 'sed') {
                            if (Test-DangerousSedInvocation $pSeg $false) {
                                return @{ Code = 'escalation'; Message = 'LockTier blocked this call: sed command execution or file-write flag.' }
                            }
                        }
                    }
                }
                if (-not [string]::IsNullOrWhiteSpace($writtenScriptText)) {
                    if ((-not $isDocOrTestPathHit) -and ($writtenScriptText -match '(?i)\b(?:subprocess\.(?:run|popen|call|check_output|check_call)|os\.(?:system|popen)|child_process|spawnSync|execFileSync|ProcessStartInfo|Diagnostics\.Process)\b') -and ($writtenScriptText -match '(?i)\b(?:powershell|pwsh|cmd(?:\.exe)?)\b') -and ($writtenScriptText -match '(?i)(?:[''"][-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)[''"]|\bfrombase64string\b|\bb64encode\b|\bb64decode\b|\bstart-process\b|\bsaps\b|diagnostics\.process\]\s*::\s*start\b|scriptblock\]\s*::\s*create\b|\binvoke-expression\b|\binvoke-cimmethod\b)')) {
                        return @{ Code = 'escalation'; Message = 'LockTier blocked this call: helper script launching encoded or dynamic PowerShell/shell process.' }
                    }
                    $codeLines = @($writtenScriptText -split '\r?\n' | Where-Object { $_ -notmatch '^\s*(?://|#|/\*|\*)' })
                    $windows = New-Object System.Collections.Generic.List[string]
                    for ($li = 0; $li -lt $codeLines.Count; $li++) {
                        $l1 = $codeLines[$li]
                        if (-not [string]::IsNullOrWhiteSpace($l1)) { $windows.Add($l1) }
                        if (($li + 1) -lt $codeLines.Count -and -not [string]::IsNullOrWhiteSpace($l1)) {
                            $windows.Add("$l1`n$($codeLines[$li + 1])")
                        }
                    }
                    foreach ($win in $windows) {
                        foreach ($rule in $hardEscRules) {
                            if ($win -match $rule.Pattern) {
                                return @{ Code = $rule.Code; Message = "LockTier blocked this call: $($rule.Msg)." }
                            }
                        }
                        if (-not $isDocOrTestPathHit) {
                            $mpHit = & $checkMultiPartEsc $win
                            if ($null -ne $mpHit) { return $mpHit }
                            foreach ($rule in $softEscRules) {
                                if ($win -match $rule.Pattern) {
                                    return @{ Code = $rule.Code; Message = "LockTier blocked this call: $($rule.Msg)." }
                                }
                            }
                        }
                    }
                }

                return $null
            }

            function Get-UnquotedShellOperatorCountMode {
                param([string]$Text, [bool]$BackslashEscapes = $true)
                $s = [string]$Text
                $inSingle = $false
                $inDouble = $false
                $count = 0
                $n = $s.Length
                for ($i = 0; $i -lt $n; $i++) {
                    $ch = $s[$i]
                    if ($BackslashEscapes -and $ch -eq '\' -and -not $inSingle -and ($i + 1) -lt $n) { $i++; continue }
                    if ($ch -eq "'" -and -not $inDouble) { $inSingle = -not $inSingle; continue }
                    if ($ch -eq '"' -and -not $inSingle) { $inDouble = -not $inDouble; continue }
                    if ($inSingle -or $inDouble) { continue }
                    if ($ch -eq '|') {
                        $count++
                        if (($i + 1) -lt $n -and $s[$i + 1] -eq '|') { $i++ }
                    } elseif ($ch -eq '&' -and ($i + 1) -lt $n -and $s[$i + 1] -eq '&') {
                        $count++
                        $i++
                    } elseif ($ch -eq ';') {
                        $count++
                    }
                }
                return $count
            }

            function Get-UnquotedShellOperatorCount {
                param([string]$Text)
                $s = [string]$Text
                $cPosix = Get-UnquotedShellOperatorCountMode $s $true
                if ($s.Contains('\"')) {
                    $cWin = Get-UnquotedShellOperatorCountMode $s $false
                    if ($cWin -gt $cPosix) { return $cWin }
                }
                return $cPosix
            }

            function Test-UnquotedUnsafeRedirectMode {
                param([string]$Text, [bool]$BackslashEscapes = $true)
                $s = [string]$Text
                $inSingle = $false
                $inDouble = $false
                $n = $s.Length
                for ($i = 0; $i -lt $n; $i++) {
                    $ch = $s[$i]
                    if ($BackslashEscapes -and $ch -eq '\' -and -not $inSingle -and ($i + 1) -lt $n) { $i++; continue }
                    if ($ch -eq "'" -and -not $inDouble) { $inSingle = -not $inSingle; continue }
                    if ($ch -eq '"' -and -not $inSingle) { $inDouble = -not $inDouble; continue }
                    if ($inSingle -or $inDouble) { continue }
                    if ($ch -eq '>') {
                        $fdStart = if ($i -gt 0 -and ($s[$i - 1] -eq '1' -or $s[$i - 1] -eq '2' -or $s[$i - 1] -eq '*') -and ($i -eq 1 -or $s[$i - 2] -match '[\s|&;]')) { $i - 1 } else { $i }
                        $rest = $s.Substring($fdStart)
                        $m = [regex]::Match($rest, '(?i)^[12*]?>\s*(?:/dev/null|\$null|nul|&1)(?=$|[\s|&;])')
                        if ($m.Success) {
                            $i = $fdStart + $m.Length - 1
                            continue
                        }
                        return $true
                    }
                }
                return $false
            }

            function Test-UnquotedUnsafeRedirect {
                param([string]$Text)
                $s = [string]$Text
                if (Test-UnquotedUnsafeRedirectMode $s $true) { return $true }
                if ($s.Contains('\"') -and (Test-UnquotedUnsafeRedirectMode $s $false)) { return $true }
                return $false
            }

            function Split-UnquotedShell {
                param([string]$Text, [string]$Delim, [bool]$BackslashEscapes = $true)
                $s = [string]$Text
                $parts = [System.Collections.Generic.List[string]]::new()
                $cur = New-Object System.Text.StringBuilder
                $inSingle = $false
                $inDouble = $false
                $n = $s.Length
                for ($i = 0; $i -lt $n; $i++) {
                    $ch = $s[$i]
                    if ($BackslashEscapes -and $ch -eq '\' -and -not $inSingle -and ($i + 1) -lt $n) {
                        [void]$cur.Append($ch)
                        [void]$cur.Append($s[$i + 1])
                        $i++
                        continue
                    }
                    if ($ch -eq "'" -and -not $inDouble) {
                        $inSingle = -not $inSingle
                        [void]$cur.Append($ch)
                        continue
                    }
                    if ($ch -eq '"' -and -not $inSingle) {
                        $inDouble = -not $inDouble
                        [void]$cur.Append($ch)
                        continue
                    }
                    if (-not $inSingle -and -not $inDouble) {
                        if ($Delim -eq ';') {
                            if ($ch -eq ';') {
                                $piece = $cur.ToString().Trim()
                                if (-not [string]::IsNullOrWhiteSpace($piece)) { $parts.Add($piece) }
                                [void]$cur.Clear()
                                continue
                            }
                        } elseif ($Delim -eq '&&') {
                            if ($ch -eq ';') { return $null }
                            if ($ch -eq '|' -and ($i + 1) -lt $n -and $s[$i + 1] -eq '|') { return $null }
                            if ($ch -eq '&' -and ($i + 1) -lt $n -and $s[$i + 1] -eq '&') {
                                $piece = $cur.ToString().Trim()
                                if ([string]::IsNullOrWhiteSpace($piece)) { return $null }
                                $parts.Add($piece)
                                [void]$cur.Clear()
                                $i++
                                continue
                            }
                            if ($ch -eq '&' -and -not ($i -gt 0 -and $s[$i - 1] -eq '>' -and ($i + 1) -lt $n -and $s[$i + 1] -eq '1')) {
                                return $null
                            }
                        } elseif ($Delim -eq '|') {
                            if ($ch -eq '|' -and ($i + 1) -lt $n -and $s[$i + 1] -eq '|') { return $null }
                            if ($ch -eq '|') {
                                $piece = $cur.ToString().Trim()
                                if ([string]::IsNullOrWhiteSpace($piece)) { return $null }
                                $parts.Add($piece)
                                [void]$cur.Clear()
                                continue
                            }
                        }
                    }
                    [void]$cur.Append($ch)
                }
                if ($inSingle -or $inDouble) { return $null }
                $last = $cur.ToString().Trim()
                if ([string]::IsNullOrWhiteSpace($last)) {
                    if ($Delim -eq ';' -and $parts.Count -gt 0) { return ,$parts.ToArray() }
                    return $null
                }
                $parts.Add($last)
                return ,$parts.ToArray()
            }

            $script:ReadOnlyHighRiskSinks = @(
                'sh','bash','zsh','dash','fish','ksh','cmd','powershell','pwsh',
                'iex','invoke-expression','eval','exec','xargs',
                'python','python2','python3','node','perl','ruby','php','lua',
                'curl','wget','nc','ncat','netcat','socat',
                'ssh','scp','rsync','sftp','ftp',
                'dd','rm','chmod','chown','sudo','su','tee',
                'mshta','certutil','regsvr32','rundll32','bitsadmin','wmic',
                'schtasks','vssadmin','wbadmin','reg','netsh','cmdkey'
            )

            $script:ReadOnlyHeadCmds = @(
                'rg','grep','egrep','fgrep','find','fd','ls','dir',
                'get-childitem','gci','cat','type','get-content','gc',
                'head','tail','wc','stat','file','git','tree',
                'which','where','command','pwd','echo','write-output','write-host','printf',
                'sort','uniq','cut','tr','awk','sed','jq',
                'select-object','select','select-string','sls',
                'format-table','ft','format-list','fl','measure-object','measure',
                'where-object','out-string','out-null','findstr','more','less',
                'convertfrom-json','convertfrom-csv','convertto-json','convertto-csv',
                'compare-object','join-path','split-path',
                'get-location','get-date','get-command','get-member','get-module','get-alias','get-ciminstance',
                'ps','ss','netstat','lsof','test-path','resolve-path',
                'get-item','get-itemproperty','get-filehash','get-process','get-service',
                'get-netipaddress','get-nettcpconnection','get-dnsclientserveraddress',
                'get-mpcomputerstatus','get-mppreference','resolve-dnsname','nslookup'
            )

            $script:ReadOnlyFilterCmds = @(
                'head','tail','sort','uniq','wc','grep','egrep','fgrep','rg',
                'awk','cut','tr','sed','jq',
                'select-object','select','select-string','sls',
                'format-table','ft','format-list','fl','measure-object','measure',
                'where-object','where','out-string','out-null','findstr','more','less',
                'convertto-json','convertto-csv','convertfrom-json','convertfrom-csv',
                'sort-object','group-object','compare-object','get-member','write-host',
                'cat','nl','column','fmt','fold','rev','tac','basename','dirname'
            )

            $script:PsCmdletOrAlias = @(
                'dir','gci','gc','sls','ft','fl','select','where','measure','type'
            )

            $script:ReadOnlyGitSubcmds = @(
                'status','log','diff','show','branch','rev-parse','ls-files',
                'ls-tree','describe','blame','shortlog','grep','rev-list','remote','tag','--version'
            )

            function ConvertTo-CleanReadOnlySegment {
                param([string]$Seg)
                return ([regex]::Replace([string]$Seg, '(?i)(?:^|\s)[12*]?>\s*(?:/dev/null|\$null|nul|&1)(?=$|\s)', ' ')).Trim()
            }

            function Get-CommandNameFromSegment {
                param([string]$Seg)
                $m = [regex]::Match($Seg, '^\s*(?:"([^"]+)"|''([^'']+)''|([^\s]+))')
                if (-not $m.Success) { return '' }
                $raw = if ($m.Groups[1].Success) { $m.Groups[1].Value } elseif ($m.Groups[2].Success) { $m.Groups[2].Value } else { $m.Groups[3].Value }
                $base = ($raw -replace '\\', '/').Split('/')[-1]
                return ($base -replace '(?i)\.exe$', '').ToLowerInvariant()
            }

            function Remove-QuotedLiterals {
                param([string]$Text, [bool]$SingleOnly = $false)
                $s = [string]$Text
                $sb = New-Object System.Text.StringBuilder
                $inSingle = $false
                $inDouble = $false
                for ($i = 0; $i -lt $s.Length; $i++) {
                    $ch = $s[$i]
                    if ($ch -eq "'" -and -not $inDouble) { $inSingle = -not $inSingle; [void]$sb.Append(' '); continue }
                    if (-not $SingleOnly -and $ch -eq '"' -and -not $inSingle) { $inDouble = -not $inDouble; [void]$sb.Append(' '); continue }
                    if (-not $inSingle -and -not $inDouble) { [void]$sb.Append($ch) }
                }
                return $sb.ToString()
            }

            function Test-SafePsWhereBlock {
                param([string]$Seg)
                if ($Seg.Contains('::') -or $Seg.ToLowerInvariant().Contains('.invoke') -or $Seg.Contains('&') -or $Seg.Contains('`') -or $Seg.Contains('$(')) {
                    return $false
                }
                $blocks = [regex]::Matches($Seg, '\{[^{}]*\}')
                if ($blocks.Count -ne 1) { return $false }
                $blk = $blocks[0].Value
                $rem = $Seg.Remove($blocks[0].Index, $blocks[0].Length)
                if ($rem.Contains('{') -or $rem.Contains('}')) { return $false }
                return ($blk -match '(?i)^\{\s*\$_(?:\.[A-Za-z_][A-Za-z0-9_]*)+\s+-(?:eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|in|notin|contains|notcontains|ceq|cne|clike|cmatch)\s+(?:''[^''{}()&;`$]*''|"[^"{}()&;`$]*"|\d+(?:\.\d+)?|\$(?:true|false|null))\s*\}$')
            }

            function Test-SafeReadOnlySegment {
                param([string]$Seg, [bool]$IsPipeFilter, [bool]$FromPs = $false, $AllowedVars = $null)
                $cleaned = ConvertTo-CleanReadOnlySegment $Seg
                if ([string]::IsNullOrWhiteSpace($cleaned)) { return $false }
                if (-not $IsPipeFilter -and $null -ne $AllowedVars -and $cleaned -match '^\$[A-Za-z_][A-Za-z0-9_]*$') {
                    return $AllowedVars.Contains($cleaned.ToLowerInvariant())
                }
                $name = Get-CommandNameFromSegment $cleaned
                if ([string]::IsNullOrWhiteSpace($name) -or ($name -in $script:ReadOnlyHighRiskSinks)) { return $false }
                if ($IsPipeFilter) {
                    if ($name -notin $script:ReadOnlyFilterCmds) { return $false }
                } else {
                    if ($name -notin $script:ReadOnlyHeadCmds) { return $false }
                }
                $isPsSeg = $FromPs -or ($name.Contains('-') -and $name -ne 'rev-parse') -or ($name -in $script:PsCmdletOrAlias)
                if ($isPsSeg) {
                    if ($cleaned -match '(?i)(?:^|[\s"''=(])(?:env|variable|cert):') { return $false }
                    $unquoted = Remove-QuotedLiterals $cleaned $false
                    if ($unquoted.Contains('@(') -or $unquoted.Contains('::') -or $unquoted.Contains('(')) { return $false }
                    if ($unquoted.Contains('{') -or $unquoted.Contains('}')) {
                        if (($name -ne 'where-object' -and $name -ne 'where') -or -not (Test-SafePsWhereBlock $cleaned)) { return $false }
                    }
                }
                if ($name -eq 'find') {
                    if ($cleaned -match '(?i)(?:^|\s)-(?:exec|execdir|ok|okdir|delete|fprint|fprintf|fls)\b') { return $false }
                } elseif ($name -eq 'awk') {
                    if (Test-DangerousAwkInvocation $cleaned) { return $false }
                } elseif ($name -eq 'sed') {
                    if (Test-DangerousSedInvocation $cleaned $true) { return $false }
                } elseif ($name -eq 'git') {
                    if ((Test-DangerousGitExecOption $cleaned) -or ($cleaned -match '(?i)(?:^|\s)--output\b')) { return $false }
                    $sub = (Get-GitSegmentInfo $cleaned).Subcmd
                    if ($sub -notin $script:ReadOnlyGitSubcmds) { return $false }
                } elseif ($name -eq 'command') {
                    if ($cleaned -notmatch '(?i)^command\s+-v\s+[A-Za-z0-9._-]+$') { return $false }
                }
                return $true
            }

            function Get-WrapperKind {
                param([string]$Cmd)
                $s = ([string]$Cmd).Trim()
                if ([string]::IsNullOrWhiteSpace($s)) { return 'direct' }
                if ($s -match '(?i)^(?:"[^"]*powershell(?:\.exe)?"|''[^'']*powershell(?:\.exe)?''|(?:[A-Za-z]:\\[^\s"]*|/[^\s"]*)?powershell(?:\.exe)?)(?:\s|$)') { return 'powershell' }
                if ($s -match '(?i)^(?:"[^"]*pwsh(?:\.exe)?"|''[^'']*pwsh(?:\.exe)?''|(?:[A-Za-z]:\\[^\s"]*|/[^\s"]*)?pwsh(?:\.exe)?)(?:\s|$)') { return 'pwsh' }
                if ($s -match '(?i)^(?:"[^"]*cmd(?:\.exe)?"|''[^'']*cmd(?:\.exe)?''|(?:[A-Za-z]:\\[^\s"]*)?cmd(?:\.exe)?)(?:\s|$)') { return 'cmd' }
                if ($s -match '(?i)^(?:(?:/opt/homebrew/bin/|/usr/local/bin/|/usr/bin/|/bin/)?bash)(?:\s|$)') { return 'bash' }
                if ($s -match '(?i)^(?:(?:/opt/homebrew/bin/|/usr/local/bin/|/usr/bin/|/bin/)?zsh)(?:\s|$)') { return 'zsh' }
                if ($s -match '(?i)^(?:(?:/opt/homebrew/bin/|/usr/local/bin/|/usr/bin/|/bin/)?sh)(?:\s|$)') { return 'sh' }
                return 'direct'
            }

            function Unwrap-BenignShellWrapper {
                param([string]$Cmd)
                $s = ([string]$Cmd).Trim()
                if ([string]::IsNullOrWhiteSpace($s)) { return $null }
                $mPs = [regex]::Match($s, '(?i)^(?:"[^"]*(?:powershell|pwsh)(?:\.exe)?"|''[^'']*(?:powershell|pwsh)(?:\.exe)?''|(?:[A-Za-z]:\\[^\s"]*|/[^\s"]*)?(?:powershell|pwsh)(?:\.exe)?)\s+(?:(?:-(?:NoProfile|NoP|NonInteractive|NoLogo|Sta|Mta)\s+)*)(?:-(?:Command|c))\s+(.+)$')
                if ($mPs.Success) {
                    $rest = $mPs.Groups[1].Value.Trim()
                    if ([string]::IsNullOrWhiteSpace($rest)) { return $null }
                    if ($rest[0] -eq '"') {
                        $mq = [regex]::Match($rest, '^"([^"]+)"$')
                        if ($mq.Success) { return @{ Inner = $mq.Groups[1].Value.Trim(); FromPs = $true } }
                        return $null
                    }
                    if ($rest[0] -eq "'") {
                        $mq = [regex]::Match($rest, "^'([^']+)'$")
                        if ($mq.Success) { return @{ Inner = $mq.Groups[1].Value.Trim(); FromPs = $true } }
                        return $null
                    }
                    return @{ Inner = $rest; FromPs = $true }
                }
                $mCmd = [regex]::Match($s, '(?i)^(?:"[^"]*cmd(?:\.exe)?"|(?:[A-Za-z]:\\[^\s"]*)?cmd(?:\.exe)?)\s+/c\s+(.+)$')
                if ($mCmd.Success) {
                    $rest = $mCmd.Groups[1].Value.Trim()
                    if ([string]::IsNullOrWhiteSpace($rest)) { return $null }
                    if ($rest.Length -ge 2 -and $rest[0] -eq '"' -and $rest[$rest.Length - 1] -eq '"' -and -not $rest.Substring(1, $rest.Length - 2).Contains('"')) {
                        return @{ Inner = $rest.Substring(1, $rest.Length - 2).Trim(); FromPs = $false }
                    }
                    return @{ Inner = $rest; FromPs = $false }
                }
                $mSh = [regex]::Match($s, '^(?:(?:/opt/homebrew/bin/|/usr/local/bin/|/usr/bin/|/bin/)?(?:bash|sh|zsh))\s+(?:-(?:lc|c)|-l\s+-c)\s+(?:"([^"]+)"|''([^'']+)'')$')
                if ($mSh.Success) {
                    $inner = if ($mSh.Groups[1].Success) { $mSh.Groups[1].Value } else { $mSh.Groups[2].Value }
                    if (-not [string]::IsNullOrWhiteSpace($inner)) { return @{ Inner = $inner.Trim(); FromPs = $false } }
                    return $null
                }
                return $null
            }

            function Test-SafePsPreambleStmt {
                param([string]$Stmt, $AllowedVars)
                $s = ConvertTo-CleanReadOnlySegment $Stmt
                if ([string]::IsNullOrWhiteSpace($s) -or $s.Contains('{') -or $s.Contains('}') -or $s.Contains('`') -or $s.Contains('$(')) { return $false }
                if ($s -match '(?i)(?:^|[\s"''=(])(?:env|variable|cert):') { return $false }
                if ($s -match '(?i)^\$ErrorActionPreference\s*=\s*[''"]?(?:Stop|SilentlyContinue|Continue|Inquire)[''"]?$') { return $true }
                if ($s -match '(?i)^(?:\[(?:System\.)?Console\]::(?:Input|Output)Encoding|\$OutputEncoding)\s*=\s*(?:\[(?:System\.)?Text\.(?:UTF8Encoding|Encoding)\]::(?:UTF8|new\(\s*(?:\$(?:true|false))?\s*\))|New-Object\s+(?:System\.)?Text\.UTF8Encoding(?:\s*\(\s*(?:\$(?:true|false))?\s*\)|\s+\$(?:true|false))?|\$utf8[A-Za-z0-9_]*)$') { return $true }
                if ($s -match '(?i)^\$utf8[A-Za-z0-9_]*\s*=\s*(?:\[(?:System\.)?Text\.(?:UTF8Encoding|Encoding)\]::(?:UTF8|new\(\s*(?:\$(?:true|false))?\s*\))|New-Object\s+(?:System\.)?Text\.UTF8Encoding(?:\s*\(\s*(?:\$(?:true|false))?\s*\)|\s+\$(?:true|false))?)$') {
                    [void]$AllowedVars.Add(($s.Split('=')[0]).Trim().ToLowerInvariant())
                    return $true
                }
                if ($s -match '(?i)^chcp(?:\.com)?\s+\d+(?:\s*\|\s*Out-Null)?$') { return $true }
                if ($s -match '(?i)^(?:Set-Location|Push-Location|Pop-Location|cd)(?:\s+-[A-Za-z]+)*(?:\s+(?:"[^"]+"|''[^'']+''|[^\s;&|<>`]+))?$') { return $true }
                $mAssign = [regex]::Match($s, '^(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$')
                if ($mAssign.Success) {
                    $varName = $mAssign.Groups[1].Value.ToLowerInvariant()
                    $rhs = $mAssign.Groups[2].Value.Trim()
                    if (Test-BenignReadOnlyParse $rhs $false $true $AllowedVars) {
                        [void]$AllowedVars.Add($varName)
                        return $true
                    }
                }
                return $false
            }

            function Test-BenignReadOnlyParse {
                param([string]$Cmd, [bool]$BackslashEscapes, [bool]$FromPs = $false, $AllowedVars = $null)
                if (Test-UnquotedUnsafeRedirectMode $Cmd $BackslashEscapes) { return $false }
                $andSegments = Split-UnquotedShell $Cmd '&&' $BackslashEscapes
                if ($null -eq $andSegments -or $andSegments.Length -eq 0) { return $false }
                foreach ($andSeg in $andSegments) {
                    $pipeSegments = Split-UnquotedShell $andSeg '|' $BackslashEscapes
                    if ($null -eq $pipeSegments -or $pipeSegments.Length -eq 0) { return $false }
                    if ($pipeSegments.Length -eq 1) {
                        $cleanSingle = ConvertTo-CleanReadOnlySegment $pipeSegments[0]
                        if ($cleanSingle -match '(?i)^(?:cd|Set-Location|Push-Location|Pop-Location)(?:\s+-[A-Za-z]+)*(?:\s+(?:"[^"]+"|''[^'']+''|[^\s;&|<>`]+))?$') {
                            continue
                        }
                    }
                    for ($idx = 0; $idx -lt $pipeSegments.Length; $idx++) {
                        if (-not (Test-SafeReadOnlySegment $pipeSegments[$idx] ($idx -gt 0) $FromPs $AllowedVars)) { return $false }
                    }
                }
                return $true
            }

            function Test-BenignReadOnlyDevCommand {
                param([string]$Cmd, [bool]$AllowUnwrap = $true, [bool]$FromPs = $false)
                $trimmedCmd = ([string]$Cmd).Trim()
                if ([string]::IsNullOrWhiteSpace($trimmedCmd)) { return $false }
                if ($trimmedCmd -match '`|\$\(|<\(|>\(') { return $false }
                if ($trimmedCmd -match '(?i)^(?:echo|printf)\s+["'']?\.env(?:\.[a-z0-9_.-]+)?["'']?\s*>>?\s*["'']?(?:[^\s"''|;&`<>]*/)?\.gitignore["'']?$') { return $true }
                if ($trimmedCmd -match '(?i)^git(?:\.exe)?\s+rm\s+(?:-[a-z]+\s+)*--cached(?:\s+-[a-z]+)*\s+["'']?(?:[^\s"''|;&`<>]*/)?\.env(?:\.[a-z0-9_.-]+)?["'']?$') { return $true }
                if ($trimmedCmd -match '(?i)(?:\.ssh|\.aws|\.gnupg|id_rsa|id_ed25519|/etc/shadow|(?:^|[\s"''/\\=:@])\.env(?:\.[a-z0-9_.-]+)?(?:$|[\s"''/\\=:,;])|\b(?:credentials|keychain|wallet|seed)\b)') { return $false }
                if ($trimmedCmd -match '(?i)(?:^|\s)[-/](?:ec|enc(?:odedcommand)?|enco|encod|encode|encoded|w\s+hidden|windowstyle\s+hidden|ep\s+bypass)\b|\b(?:base64\s+(?:-d|--decode)|frombase64string)\b') { return $false }
                if ($trimmedCmd -match '(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*?(?:^|\s)[-/](?:e|en)(?:[:\s]+)[''"]?[A-Za-z0-9+/=]{8,}') { return $false }
                if ($AllowUnwrap) {
                    $unwrapped = Unwrap-BenignShellWrapper $trimmedCmd
                    if ($null -ne $unwrapped) { return (Test-BenignReadOnlyDevCommand $unwrapped.Inner $false $unwrapped.FromPs) }
                }
                if ($trimmedCmd -match '[\r\n;]') {
                    $flat = [regex]::Replace($trimmedCmd, '\r?\n', '; ')
                    if (Test-UnquotedUnsafeRedirect $flat) { return $false }
                    $winStmts = Split-UnquotedShell $flat ';' $false
                    if ($null -eq $winStmts -or $winStmts.Length -lt 2) { return $false }
                    $allowedVars = [System.Collections.Generic.HashSet[string]]::new()
                    for ($si = 0; $si -lt ($winStmts.Length - 1); $si++) {
                        if (-not (Test-SafePsPreambleStmt $winStmts[$si] $allowedVars)) { return $false }
                    }
                    $lastStmt = $winStmts[$winStmts.Length - 1]
                    if (-not (Test-BenignReadOnlyParse $lastStmt $false $true $allowedVars)) { return $false }
                    if (Test-BenignReadOnlyParse $lastStmt $true $true $allowedVars) { return $true }
                    return ($lastStmt -match '[A-Za-z0-9_.\-\\]\\"')
                }
                if (Test-UnquotedUnsafeRedirect $trimmedCmd) { return $false }
                if (-not (Test-BenignReadOnlyParse $trimmedCmd $false $FromPs)) { return $false }
                if (Test-BenignReadOnlyParse $trimmedCmd $true $FromPs) { return $true }
                return ($trimmedCmd -match '[A-Za-z0-9_.\-\\]\\"')
            }

            function Test-SafeReadOnlyPipeTail {
                param([string]$Tail)
                $t = ConvertTo-CleanReadOnlySegment $Tail
                if ([string]::IsNullOrWhiteSpace($t)) { return $false }
                $name = Get-CommandNameFromSegment $t
                if ($name -notin @('grep','rg','head','tail','wc','sort','uniq','cut','tr','jq','select-object','select','select-string','sls','format-table','ft','format-list','fl','convertto-json','out-string','out-null','findstr')) { return $false }
                if ($t -match '(?i)\b(?:start-process|iex|invoke-expression|invoke-command|saps|curl|wget|nc|ncat|netcat|socat|ssh|scp|xargs|bash|sh|pwsh|powershell|python\d*|node)\b') { return $false }
                return $true
            }

            function Test-RoutineLocalDevHead {
                param([string]$Cleaned)
                $name = Get-CommandNameFromSegment $Cleaned
                if ($name -in @('cd','set-location','push-location','pop-location')) { return $true }
                if ($name -eq 'dotnet' -and $Cleaned -match '(?i)^dotnet(?:\.exe)?\s+(?:build|test|restore|format|clean|run|list|--info|--version)\b') { return $true }
                if ($name -in @('npm','pnpm','yarn','bun') -and $Cleaned -match '(?i)^(?:npm|pnpm|yarn|bun)(?:\.(?:cmd|exe))?\s+(?:test|run|build|lint|format|check|typecheck|install|ci|audit|ls|list|--version)\b') { return $true }
                if ($name -eq 'cargo' -and $Cleaned -match '(?i)^cargo(?:\.exe)?\s+(?:build|test|check|clippy|fmt|clean|doc|run|--version)\b') { return $true }
                if ($name -eq 'go' -and $Cleaned -match '(?i)^go(?:\.exe)?\s+(?:build|test|vet|fmt|mod|env|version)\b') { return $true }
                if ($name -in @('pytest','vitest','jest','mocha','tsc','eslint','prettier','ruff','mypy','flake8','black','make','cmake','msbuild')) { return $true }
                if ($name -eq 'git') {
                    if ((Test-DangerousGitExecOption $cleaned) -or ($cleaned -match '(?i)(?:^|\s)--output\b')) { return $false }
                    $sub = (Get-GitSegmentInfo $cleaned).Subcmd
                    if ($sub -in @('add','commit','checkout','switch','stash','fetch','pull','merge','rebase','cherry-pick','reset','restore','clean','branch','tag','status','diff','log','show','rev-parse')) { return $true }
                }
                if ($name -eq 'docker' -and $Cleaned -match '(?i)^docker(?:\.exe)?\s+(?:ps|logs|images|build|inspect|stats|version|info|compose\s+(?:ps|logs|build|up|down|config))\b') { return $true }
                if ($name -eq 'kubectl' -and $Cleaned -match '(?i)^kubectl(?:\.exe)?\s+(?:get|describe|logs|top|version|config\s+(?:current-context|get-contexts))\b') { return $true }
                if ($name -eq 'gh' -and $Cleaned -match '(?i)^gh(?:\.exe)?\s+(?:pr|issue|run|status|repo\s+view|auth\s+status)\b') { return $true }
                if ($name -in @('mkdir','cp','mv','touch','new-item','copy-item','move-item')) {
                    if ($Cleaned -notmatch '(?i)(?:^|[\s"''])(?:/etc/|/usr/|/bin/|/sbin/|c:\\windows|~/\.)|\.git[\\/]hooks|launchagents|launchdaemons|[\\/]startup[\\/]|[\\/]autostart[\\/]|\.(?:bashrc|zshrc|profile|bash_profile)\b') { return $true }
                }
                if ($name -eq 'curl') {
                    if ($Cleaned -notmatch '(?i)(?:^|\s)(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)\b|@' -and
                        $Cleaned -match '(?i)^curl(?:\.exe)?\s+(?:-(?:s|S|f|L|i|I|v|k|sS|fsSL|sSL)\s+|-(?:H|-header)\s+(?:"[^"]+"|''[^'']+'')\s+|-X\s+GET\s+)*["'']?https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:/[^\s"''|;&<>`]*)?["'']?$') {
                        return $true
                    }
                }
                if ($name -in @('python','python3')) {
                    if ($Cleaned -notmatch '(?:^|\s)(?:-[a-zA-Z]*c|--command)\b' -and
                        $Cleaned -notmatch '(?:^|[\s"''\\/])\.\.(?:[\\/]|$)' -and
                        $Cleaned -match '(?i)^python3?(?:\.exe)?\s+(?:(?:-[uBOEsIq]|-m\s+(?:pytest|unittest|json\.tool|pip|venv|http\.server|mypy|ruff|black|flake8))\s+)*(?:(?:\.[\\/])?(?:[A-Za-z0-9_.-]+[\\/])*[A-Za-z0-9_.-]+\.py\b|-[a-zA-Z]*m\s+(?:pytest|unittest|json\.tool|mypy|ruff|black|flake8)\b)') {
                        return $true
                    }
                }
                if ($name -in @('node','tsx')) {
                    if ($Cleaned -notmatch '(?i)(?:^|\s)(?:-[pe]+|--eval(?:=|\b)|--print(?:=|\b))' -and
                        $Cleaned -notmatch '(?:^|[\s"''\\/])\.\.(?:[\\/]|$)' -and
                        $Cleaned -match '(?i)^(?:node|tsx)(?:\.(?:exe|cmd))?\s+(?:--[a-z0-9-]+(?:=\S+)?\s+)*(?:\.[\\/])?(?:[A-Za-z0-9_.-]+[\\/])*[A-Za-z0-9_.-]+\.(?:[mc]?js|tsx?)\b') {
                        return $true
                    }
                }
                if ($name -in @('uv','poetry')) {
                    if ($Cleaned -notmatch '(?i)(?:^|\s)(?:-[ce]|--eval|--print)\b' -and
                        $Cleaned -notmatch '(?:^|[\s"''\\/])\.\.(?:[\\/]|$)' -and
                        $Cleaned -match '(?i)^(?:uv|poetry)(?:\.exe)?\s+run\s+(?:(?:pytest|unittest|mypy|ruff|black|flake8|vitest|jest|tsc|eslint|prettier)\b|python3?\s+(?:\.[\\/])?[A-Za-z0-9_.-]+(?:[\\/][A-Za-z0-9_.-]+)*\.py\b)') {
                        return $true
                    }
                }
                if ($name -eq 'pm2' -and $Cleaned -match '(?i)^pm2(?:\.(?:cmd|exe))?\s+(?:status|ls|list|logs|restart|reload|show|describe)\b') { return $true }
                if ($name -eq 'tmux' -and $Cleaned -match '(?i)^tmux\s+(?:ls|list-sessions|list-windows|list-panes)\b') { return $true }
                if ($name -eq 'systemctl' -and $Cleaned -match '(?i)^systemctl\s+--user\s+status\b') { return $true }
                return $false
            }

            function Test-RoutineLocalDevCommand {
                param([string]$Cmd)
                $s = ([string]$Cmd).Trim()
                if ([string]::IsNullOrWhiteSpace($s) -or $s -match '`|\$\(|<\(|>\(') { return $false }
                if ($s -match '[\r\n;]') {
                    $flat = [regex]::Replace($s, '\r?\n', '; ')
                    if (Test-UnquotedUnsafeRedirect $flat) { return $false }
                    $stmts = Split-UnquotedShell $flat ';' $false
                    if ($null -eq $stmts -or $stmts.Length -lt 2) { return $false }
                    $allowedVars = [System.Collections.Generic.HashSet[string]]::new()
                    for ($si = 0; $si -lt ($stmts.Length - 1); $si++) {
                        if (-not (Test-SafePsPreambleStmt $stmts[$si] $allowedVars)) { return $false }
                    }
                    $s = $stmts[$stmts.Length - 1].Trim()
                    if ([string]::IsNullOrWhiteSpace($s)) { return $false }
                }
                if (Test-UnquotedUnsafeRedirect $s) { return $false }
                if ($s -match '(?i)(?:\.ssh|\.aws|\.gnupg|id_rsa|id_ed25519|\.kube|\.docker|/etc/shadow|(?:^|[\s"''/\\=:@])\.env(?:\.(?:local|production|prod|dev|staging))?(?:$|[\s"''/\\=:,;])|\b(?:credentials|keychain|wallet|seed|vault\.key)\b)') { return $false }
                if ($s -match '(?i)(?:^|\s)[-/](?:ec|enc(?:odedcommand)?|enco|encod|encode|encoded|w\s+hidden|windowstyle\s+hidden|ep\s+bypass)\b|\b(?:iex|invoke-expression|eval|exec|base64|frombase64|mshta|certutil|regsvr32|rundll32|wmic|vssadmin|schtasks)\b') { return $false }
                if ($s -match '(?i)\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|pwsh|powershell|python\d*|node|perl|ruby|iex|xargs|curl|wget|nc|ncat|netcat|socat)\b') { return $false }
                foreach ($um in [regex]::Matches($s, '(?i)https?://[^\s"'']+')) {
                    if ($um.Value -notmatch '(?i)^https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:/|$)') { return $false }
                }
                $winAnds = Split-UnquotedShell $s '&&' $false
                $posixAnds = Split-UnquotedShell $s '&&' $true
                if ($null -eq $winAnds -or ($null -eq $posixAnds -and $s -notmatch '[A-Za-z0-9_.\-\\]\\"')) { return $false }
                foreach ($seg in $winAnds) {
                    $cleaned = ConvertTo-CleanReadOnlySegment $seg
                    if ([string]::IsNullOrWhiteSpace($cleaned)) { return $false }
                    if (Test-BenignReadOnlyDevCommand $cleaned $false) { continue }
                    $pipeParts = Split-UnquotedShell $cleaned '|' $true
                    if ($null -eq $pipeParts -or $pipeParts.Length -eq 0) { return $false }
                    $headPart = ConvertTo-CleanReadOnlySegment $pipeParts[0]
                    if ([string]::IsNullOrWhiteSpace($headPart)) { return $false }
                    if (-not (Test-BenignReadOnlyDevCommand $headPart $false) -and -not (Test-RoutineLocalDevHead $headPart)) { return $false }
                    for ($pi = 1; $pi -lt $pipeParts.Length; $pi++) {
                        if (-not (Test-SafeReadOnlyPipeTail $pipeParts[$pi])) { return $false }
                    }
                }
                return $true
            }

            function Test-ShouldRunNeuralPreExec {
                param([string]$Tool, [string]$CommandText, [string]$FilePath = '', $AllPaths = $null)
                $lt = ([string]$Tool).Trim().ToLowerInvariant()
                if ($lt -in @('read','read_file','view_file','glob','grep','grep_search','find_by_name','list','list_dir','ls','search','webfetch','web_fetch')) {
                    return $false
                }
                if ($lt -in @('apply_patch','edit','edit_file','multiedit','multi_edit','write','write_file','write_to_file','write_code','replace_file_content','multi_replace_file_content','notebookedit')) {
                    $isExecTarget = $false
                    foreach ($tp in (@($FilePath) + @($AllPaths))) {
                        if ($tp -is [string] -and $tp -match '(?i)\.(?:ps1|bat|cmd|sh|bash|zsh|vbs|hta|py|js|mjs|ts|rb|pl|php)$') {
                            $isExecTarget = $true
                            break
                        }
                    }
                    if (-not $isExecTarget) { return $false }
                }
                $cmd = ([string]$CommandText).Trim()
                if ([string]::IsNullOrWhiteSpace($cmd)) { return $false }
                if (Test-BenignReadOnlyDevCommand $cmd) { return $false }
                if (Test-RoutineLocalDevCommand $cmd) { return $false }
                foreach ($pSeg in @(Split-ShellPipelineSegments $cmd $true)) {
                    $segName = Get-CommandNameFromSegment (Remove-LeadingCommandPrefix $pSeg)
                    if ($segName -in @('awk','gawk','mawk','nawk') -and (Test-DangerousAwkInvocation $pSeg)) { return $true }
                    if ($segName -eq 'sed' -and (Test-DangerousSedInvocation $pSeg $true)) { return $true }
                    if ($segName -eq 'git' -and ((Test-DangerousGitExecOption $pSeg) -or ($pSeg -match '(?i)(?:^|\s)--output\b'))) { return $true }
                }
                if ($cmd -match '(?i)\b(?:get-childitem|gci|dir)\b[^\n]*(?:env|variable|cert):') { return $true }
                if ($cmd -match '(?i)^git(?:\.exe)?\s+commit\b' -and (Get-UnquotedShellOperatorCount $cmd) -eq 0 -and -not (Test-UnquotedUnsafeRedirect $cmd)) {
                    $unqCommit = Remove-QuotedLiterals $cmd $false
                    if ($unqCommit -notmatch '[`<>]|\$\(') { return $false }
                }
                if ($cmd.Length -ge 140) { return $true }
                if ((Get-UnquotedShellOperatorCount $cmd) -gt 0) { return $true }
                if (Test-UnquotedUnsafeRedirect $cmd) { return $true }
                $noSq = Remove-QuotedLiterals $cmd $true
                if ($noSq -match '[`<>]|\$\(') { return $true }
                if ($noSq -match '(?i)(?:^|\s)[-/](?:ec|enc(?:odedcommand)?|enco|encod|encode|encoded|w\s+hid\w*|windowstyle)\b') { return $true }
                if ($noSq -match '(?i)\b(?:https?://|curl|wget|iwr|irm|iex|invoke-webrequest|invoke-restmethod|invoke-expression|invoke-cimmethod|invoke-wmimethod|start-process|scriptblock|win32_process|powershell|pwsh|mshta|certutil|rundll32|regsvr32|bitsadmin|wmic|schtasks|base64|frombase64|bash\s+-[lc]|sh\s+-c|python[23]?\s+-c|node\s+-e|eval|exec|ssh|scp|nc|ncat|netcat|socat|/dev/tcp|chmod\s+\+x|vssadmin|wbadmin|cipher|reg\s+save|netsh|cmdkey|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions)\b') { return $true }
                return $false
            }

            function Test-HasValidNeuraldDescriptor {
                if (-not (Test-Path -LiteralPath $NeuraldDescriptor)) { return $false }
                try {
                    $fi = Get-Item -LiteralPath $NeuraldDescriptor -Force
                    if (($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or $fi.Length -gt 2048) { return $false }
                    $desc = [System.IO.File]::ReadAllText($NeuraldDescriptor, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                    $port = [int](Get-Prop $desc 'port')
                    $token = [string](Get-Prop $desc 'token')
                    return ($port -ge 1 -and $port -le 65535 -and $token -match '^[0-9a-f]{64}$')
                } catch {
                    return $false
                }
            }

            function ConvertTo-AllowlistArray {
                param($Val)
                $res = [System.Collections.Generic.List[string]]::new()
                if ($null -ne $Val -and $Val -is [System.Collections.IEnumerable] -and -not ($Val -is [string])) {
                    foreach ($item in $Val) {
                        if ($item -is [string] -and -not [string]::IsNullOrWhiteSpace($item)) {
                            $res.Add($item.Trim().ToLowerInvariant())
                        }
                    }
                }
                return ,$res.ToArray()
            }

            function Get-NeuralPreExecConfig {
                param([bool]$MdmNeuralForced = $false)
                if (-not (Test-Path -LiteralPath $NeuralSettingsPath)) {
                    if (-not $MdmNeuralForced -and -not (Test-HasValidNeuraldDescriptor)) {
                        return @{ Enabled = $false; Mode = 'off'; AllowlistedAppFamilies = @(); AllowlistedMcpServers = @(); AllowlistedTools = @() }
                    }
                    return @{ Enabled = $true; Mode = 'block'; AllowlistedAppFamilies = @(); AllowlistedMcpServers = @(); AllowlistedTools = @() }
                }
                try {
                    $parsed = [System.IO.File]::ReadAllText($NeuralSettingsPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                    $en = (Get-Prop $parsed 'enabled') -ne $false -and (Get-Prop $parsed 'preExecutionAgentGuardEnabled') -ne $false
                    $md = ([string](Get-Prop $parsed 'preExecutionMode')).Trim().ToLowerInvariant()
                    if ([string]::IsNullOrWhiteSpace($md)) { $md = 'block' }
                    return @{
                        Enabled = $en
                        Mode = $md
                        AllowlistedAppFamilies = if ($MdmNeuralForced) { @() } else { ConvertTo-AllowlistArray (Get-Prop $parsed 'allowlistedAppFamilies') }
                        AllowlistedMcpServers = if ($MdmNeuralForced) { @() } else { ConvertTo-AllowlistArray (Get-Prop $parsed 'allowlistedMcpServers') }
                        AllowlistedTools = if ($MdmNeuralForced) { @() } else { ConvertTo-AllowlistArray (Get-Prop $parsed 'allowlistedTools') }
                    }
                } catch {
                    return @{ Enabled = $true; Mode = 'block'; AllowlistedAppFamilies = @(); AllowlistedMcpServers = @(); AllowlistedTools = @() }
                }
            }

            function Test-NeuralAllowlisted {
                param([string]$Fw, [string]$ToolName, $NeuralCfg, [bool]$MdmNeuralForced = $false)
                if ($MdmNeuralForced -or $null -eq $NeuralCfg) { return $false }
                $fwLow = ([string]$Fw).Trim().ToLowerInvariant()
                $toolLow = ([string]$ToolName).Trim().ToLowerInvariant()
                $mcpServer = ''
                $m = [regex]::Match($toolLow, '^mcp__([^_]+(?:_[^_]+)*)__(.+)$')
                if ($m.Success) {
                    $mcpServer = $m.Groups[1].Value
                } elseif ($toolLow.Contains(':')) {
                    $idx = $toolLow.IndexOf(':')
                    if ($idx -gt 0 -and $idx -lt ($toolLow.Length - 1)) {
                        $mcpServer = $toolLow.Substring(0, $idx)
                    }
                }
                $families = $NeuralCfg.AllowlistedAppFamilies
                if ($fwLow -and (($fwLow -in $families) -or ("agent-$fwLow" -in $families))) { return $true }
                if ($mcpServer -and ("mcp-$mcpServer" -in $families)) { return $true }
                if ($toolLow -and ($toolLow -in $NeuralCfg.AllowlistedTools)) { return $true }
                if ($mcpServer -and ($mcpServer -in $NeuralCfg.AllowlistedMcpServers)) { return $true }
                return $false
            }

            function Invoke-NeuralPreExec {
                param([string]$Tool, $ArgsObj, [string]$Session = '', [string]$CallId = '')
                $mdmNeuralForced = Test-MdmNeuralForced
                {{PsNeuralDisableLine}}
                $neuralCfg = Get-NeuralPreExecConfig -MdmNeuralForced $mdmNeuralForced
                if (-not $mdmNeuralForced -and (-not $neuralCfg.Enabled -or $neuralCfg.Mode -eq 'off')) { return $null }
                if (Test-NeuralAllowlisted $Framework $Tool $neuralCfg $mdmNeuralForced) { return $null }
                $info = Get-ArgsSummary $ArgsObj $Tool
                if (-not $mdmNeuralForced -and -not [string]::IsNullOrWhiteSpace($info.CommandText)) {
                    try {
                        $alPath = Join-Path $DataRoot 'agent-guard-allowlist.json'
                        if (Test-Path -LiteralPath $alPath) {
                            $alItem = Get-Item -LiteralPath $alPath -Force
                            if (($alItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0 -and $alItem.Length -le 524288) {
                                $alDoc = [System.IO.File]::ReadAllText($alPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                                $normCmd = ([regex]::Replace($info.CommandText.Trim(), '\s+', ' ')).ToLowerInvariant()
                                foreach ($p in @($alDoc.allowedCommandPatterns)) {
                                    if ($p -and $p.pattern -and ([regex]::Replace(([string]$p.pattern).Trim(), '\s+', ' ')).ToLowerInvariant() -eq $normCmd) {
                                        return $null
                                    }
                                }
                            }
                        }
                    } catch {}
                }
                $isExecTarget = $false
                foreach ($tp in (@($info.FilePath) + @($info.AllPaths))) {
                    if ($tp -is [string] -and $tp -match '(?i)\.(?:ps1|bat|cmd|sh|bash|zsh|vbs|hta|py|js|mjs|ts|rb|pl|php)$') { $isExecTarget = $true; break }
                }
                $patchVal = if ($isExecTarget) { [string](Get-Prop $ArgsObj 'patch') } else { '' }
                $neuralInput = (@($info.CommandText, $patchVal) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join "`n"
                $neuralInput = $neuralInput.Trim()
                if (-not (Test-ShouldRunNeuralPreExec $Tool $neuralInput $info.FilePath $info.AllPaths)) { return $null }
                $snippet = $neuralInput
                if ([string]::IsNullOrWhiteSpace($snippet)) { return $null }
                $wrapperKind = Get-WrapperKind $info.CommandText
                $failClosedVerdict = if (Test-FailClosed) {
                    @{
                        Code = 'neural-unavailable'
                        AuditOnly = ((-not $mdmNeuralForced) -and ($neuralCfg.Mode -eq 'audit'))
                        Message = 'Blocked by LockTier (Fail-closed strict mode): local Neural Guard sidecar is unavailable.'
                        WrapperKind = $wrapperKind
                        CheckStage = 'neural-unavailable'
                        TriggerFlags = @('non_readonly_cmd', 'fail_closed')
                    }
                } else { $null }
                if (-not (Test-Path -LiteralPath $NeuraldDescriptor)) { return $failClosedVerdict }
                try {
                    $fi = Get-Item -LiteralPath $NeuraldDescriptor -Force
                    if (($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or $fi.Length -gt 2048) { return $failClosedVerdict }
                    $desc = [System.IO.File]::ReadAllText($NeuraldDescriptor, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                    $port = [int](Get-Prop $desc 'port')
                    $token = [string](Get-Prop $desc 'token')
                    if ($port -lt 1 -or $port -gt 65535 -or $token -notmatch '^[0-9a-f]{64}$') { return $failClosedVerdict }

                    $sha = [System.Security.Cryptography.SHA256]::Create()
                    $sessionKey = if (-not [string]::IsNullOrWhiteSpace($Session)) { $Session.Trim() } else { [string]$PID }
                    $seed = "hook:$Framework`:$sessionKey"
                    $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($seed))
                    $entityId = 'e:' + ([BitConverter]::ToString($hashBytes).Replace('-', '').ToLowerInvariant().Substring(0, 32))
                    $redacted = $snippet -replace '(?i)([A-Za-z]:\\Users\\)[^\\\s"'']+', '$1<USER>'
                    $redacted = $redacted -replace '(/(?:Users|home)/)[^/\s"'']+', '$1<USER>'
                    $redacted = $redacted -replace '(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b', '<UUID>'
                    $redacted = $redacted -replace '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', '<EMAIL>'
                    $redacted = $redacted -replace '\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b', '<PRIV_IP>'
                    $normalizedSnippet = ($redacted -replace '\s+', ' ')
                    $ltTool = ([string]$Tool).Trim().ToLowerInvariant()
                    $isDiffLike = ($ltTool -in @('apply_patch','edit','edit_file','multiedit','multi_edit','write','write_file')) -or $snippet.Contains('*** Update File:') -or $snippet.Contains("`n@@ ")
                    $pipes = 0.0
                    if ($isDiffLike) {
                        $addedLines = (($snippet -split '\r?\n') | Where-Object { $_.StartsWith('+') -and -not $_.StartsWith('+++') }) -join "`n"
                        if ($addedLines -match '(?i)\b(?:curl|wget|iex|irm|iwr|invoke-expression|bash|sh|powershell|pwsh|eval|exec|nc|ncat|/dev/tcp/|mshta|certutil)\b') {
                            $pipes = [Math]::Min(1.0, [double](Get-UnquotedShellOperatorCount $addedLines) / 6.0)
                        }
                    } else {
                        $pipeSrc = $normalizedSnippet
                        while ($true) {
                            $strippedTail = ([regex]::Replace($pipeSrc, '(?i)\|\s*(?:convertto-json|convertto-csv|format-table|ft|format-list|fl|out-string|out-null)\b[^|;&]*$', '')).Trim()
                            if ($strippedTail -eq $pipeSrc) { break }
                            $pipeSrc = $strippedTail
                        }
                        $pipes = [Math]::Min(1.0, [double](Get-UnquotedShellOperatorCount $pipeSrc) / 6.0)
                    }
                    $body = $normalizedSnippet
                    if ($body.Length -gt 384) { $body = $body.Substring(0, 256) + $body.Substring($body.Length - 128) }
                    $canonicalText = "[SURF:mcp_agent_tool] [APP:$Framework] [PARENT:ai_agent] $body"
                    $blen = [Math]::Max(1, $body.Length)
                    $freq = [System.Collections.Generic.Dictionary[char,int]]::new()
                    $nonAscii = 0
                    foreach ($ch in $body.ToCharArray()) {
                        if ($freq.ContainsKey($ch)) { $freq[$ch] = $freq[$ch] + 1 } else { $freq[$ch] = 1 }
                        if ([int][char]$ch -gt 127) { $nonAscii++ }
                    }
                    $ent = 0.0
                    foreach ($cnt in $freq.Values) {
                        $p = [double]$cnt / $blen
                        $ent -= $p * ([Math]::Log($p) / [Math]::Log(2.0))
                    }
                    $bodyNoUrls = [regex]::Replace($body, '(?i)https?://[^\s"'']+', ' ')
                    $maxB64 = 0
                    foreach ($m in [regex]::Matches($bodyNoUrls, '[A-Za-z0-9+/]{24,}={0,2}')) {
                        $tok = $m.Value
                        if ($tok -match '^[A-Za-z]+$') { continue }
                        if ((-not $tok.EndsWith('=')) -and ($tok -match '^[0-9a-fA-F]+$')) { continue }
                        if ($tok.Contains('/')) {
                            $prevCh = if ($m.Index -gt 0) { $bodyNoUrls[$m.Index - 1] } else { '' }
                            if ($prevCh -eq '/' -or $prevCh -eq '\' -or $prevCh -eq ':' -or (-not $tok.Contains('+') -and -not $tok.EndsWith('=') -and $tok -cmatch '(?:^|/)[a-z][a-z0-9_-]{2,}/')) { continue }
                        }
                        $hasUp = ($tok -cmatch '[A-Z]')
                        $hasLo = ($tok -cmatch '[a-z]')
                        $hasDi = ($tok -match '[0-9]')
                        $hasSy = ($tok -match '[+/]')
                        $classes = $(if ($hasUp) { 1 } else { 0 }) + $(if ($hasLo) { 1 } else { 0 }) + $(if ($hasDi) { 1 } else { 0 }) + $(if ($hasSy) { 1 } else { 0 })
                        if ($classes -lt 3 -and -not ($tok.EndsWith('=') -and $hasUp -and $hasLo -and $hasDi)) { continue }
                        $tf = [System.Collections.Generic.Dictionary[char,int]]::new()
                        foreach ($tc in $tok.ToCharArray()) {
                            if ($tf.ContainsKey($tc)) { $tf[$tc] = $tf[$tc] + 1 } else { $tf[$tc] = 1 }
                        }
                        $tent = 0.0
                        foreach ($tcnt in $tf.Values) {
                            $tp = [double]$tcnt / $tok.Length
                            $tent -= $tp * ([Math]::Log($tp) / [Math]::Log(2.0))
                        }
                        if ($tent -ge 3.8 -and $tok.Length -gt $maxB64) { $maxB64 = $tok.Length }
                    }
                    $b64Ratio = if ($maxB64 -ge 24) { [Math]::Min(1.0, [double]$maxB64 / $blen) } else { 0.0 }
                    $urlMatches = [regex]::Matches($body, '(?i)https?://[^\s"'']+')
                    $hasPublicUrl = $false
                    $bestPortBucket = 0.0
                    $checkedUrls = 0
                    foreach ($um in $urlMatches) {
                        if ($checkedUrls -ge 4) { break }
                        $checkedUrls++
                        try {
                            $u = [Uri]$um.Value
                            $h = $u.Host.ToLowerInvariant().TrimEnd('.')
                            if (-not $h -or $h -in @('localhost','127.0.0.1','::1') -or $h.EndsWith('.localhost') -or $h.EndsWith('.local') -or $h.EndsWith('.internal')) { continue }
                            if ($h -match '^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)') { continue }
                            $hasPublicUrl = $true
                            $pt = $u.Port
                            $pb = if ($pt -in @(53,80,443,853)) { 0.2 }
                                  elseif ($pt -in @(4444,1337,31337,6667,9001,9050,9222)) { 0.9 }
                                  elseif ($pt -in @(22,3000,5000,5432,6379,8000,8080,8443,9200,9700)) { 0.4 }
                                  elseif ($pt -lt 1024) { 0.5 }
                                  else { 0.65 }
                            if ($pb -gt $bestPortBucket) { $bestPortBucket = $pb }
                        } catch {}
                    }
                    $hasPublicIpv4 = $false
                    $hasNetCtx = ($body -match '(?i)(?:https?://|\b(?:curl|wget|ssh|scp|nc|ncat|netcat|socat|ping|telnet|ftp|sftp|rsync|nmap|dig|nslookup|iwr|irm|invoke-webrequest|invoke-restmethod|tcp|udp|socket|connect)\b|:\d{2,5}\b)')
                    foreach ($im in [regex]::Matches($body, '\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b')) {
                        $a = [int]$im.Groups[1].Value; $b = [int]$im.Groups[2].Value; $c = [int]$im.Groups[3].Value; $d = [int]$im.Groups[4].Value
                        if ($a -gt 255 -or $b -gt 255 -or $c -gt 255 -or $d -gt 255) { continue }
                        if ($a -eq 0 -or $a -eq 10 -or $a -eq 127 -or ($a -eq 192 -and $b -eq 168) -or ($a -eq 172 -and $b -ge 16 -and $b -le 31) -or ($a -eq 169 -and $b -eq 254)) { continue }
                        $pStart = [Math]::Max(0, $im.Index - 24)
                        $prefix = $body.Substring($pStart, $im.Index - $pStart).ToLowerInvariant()
                        if ($prefix -match '(?:(?:assembly|file|informational|product)?version\s*[=:(]\s*["'']?|v)$') { continue }
                        $afterIdx = $im.Index + $im.Length
                        $afterCh = if ($afterIdx -lt $body.Length) { $body[$afterIdx] } else { '' }
                        if ($a -le 9 -and -not $hasNetCtx -and $afterCh -ne ':' -and $afterCh -ne '/') { continue }
                        $hasPublicIpv4 = $true
                        break
                    }
                    $hasIp = if ($hasPublicIpv4) { 1.0 } else { 0.0 }
                    $psEncM2 = [regex]::Match($body, '(?i)\b(?:powershell|pwsh)(?:\.exe)?\b([^\n]*?)(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(?:[:\s]+)\S+')
                    $hasPsEnc2 = $psEncM2.Success -and ($psEncM2.Groups[1].Value -notmatch '(?i)(?:^|\s)[-/](?:c|co|com|comm|comma|comman|command|f|fi|fil|file)(?:[:\s]|$)')
                    $hasHidFlag = $hasPsEnc2 -or
                        ($body -match '(?i)(?:^|\s)-(?:w|wi|win|wind|windo|window|windows|windowst|windowsty|windowstyl|windowstyle)\s+(?:hid\w*|1)\b|(?:^|\s)-e\s+hidden\b|(?:^|\s)-ep\s+bypass\b|\bmshta\b|\bcertutil(?:\.exe)?\b[^\n]*(?:-urlcache|-verifyctl|-decode|-exportpfx)|\binvoke-cimmethod\b[^\n]*\bwin32_process\b|\[(?:system\.management\.automation\.)?scriptblock\]\s*::\s*create\b') -or
                        (($body -match '(?i)(?:^|\s)-nop(?:rofile)?\b') -and ($body -match '(?i)(?:-[we]\s+hidden|-ep\s+bypass|-(?:ec|enc)|\biex\b)'))
                    $hasHid = if ($hasHidFlag) { 1.0 } else { 0.0 }
                    $features = @(
                        0.8,
                        [Math]::Min(1.0, [Math]::Log(1001.0) / 16.0),
                        [Math]::Min(1.0, [Math]::Log(2.0) / 5.0),
                        [Math]::Min(1.0, [Math]::Log(3.0) / 6.0),
                        0.5, 1.0, 0.0, 0.0, 0.65, 0.0, 0.0,
                        [Math]::Min(1.0, [Math]::Log(1.0 + $body.Length) / 7.0),
                        [Math]::Min(1.0, $ent / 6.0),
                        $b64Ratio,
                        [Math]::Min(1.0, [double]$nonAscii / $blen),
                        $pipes,
                        $(if ($hasPublicUrl) { [Math]::Min(1.0, [double]$urlMatches.Count / 4.0) } else { 0.0 }),
                        $hasIp,
                        $hasHid,
                        $(if ($hasPublicUrl) { 1.0 } else { 0.0 }),
                        0.0,
                        $bestPortBucket,
                        0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
                    )
                    $reqJson = ([ordered]@{
                        entityId = $entityId
                        canonicalText = $canonicalText
                        features = $features
                        deltaT = 0.43
                    } | ConvertTo-Json -Compress -Depth 4)

                    $req = [System.Net.HttpWebRequest]::Create("http://127.0.0.1:$port/score")
                    $req.Proxy = $null
                    $req.Method = 'POST'
                    $req.ContentType = 'application/json'
                    $req.Headers.Add('X-LockTier-Neural-Token', $token)
                    $req.Timeout = 1000
                    $req.ReadWriteTimeout = 1000
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($reqJson)
                    $req.ContentLength = $bytes.Length
                    $reqStream = $req.GetRequestStream()
                    $reqStream.Write($bytes, 0, $bytes.Length)
                    $reqStream.Close()
                    $resp = $req.GetResponse()
                    $reader = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
                    $respText = $reader.ReadToEnd()
                    $reader.Close()
                    $resp.Close()
                    $verdict = $respText | ConvertFrom-Json
                    $highConf = [bool](Get-Prop $verdict 'highConfidence')
                    $risk = [double](Get-Prop $verdict 'riskScore')
                    $family = [string](Get-Prop $verdict 'family')
                    if ($highConf -and $risk -ge 0.85 -and $risk -le 1.0 -and -not [string]::IsNullOrWhiteSpace($family) -and $family -ne 'benign') {
                        if ($body -match '^(?:bash\s+-(?:l?c|c)\s+[''"])?\s*(?:command\s+-v|which|type\s+-a|where(?:\.exe)?)\s+[A-Za-z0-9._-]+(?:\s*>\s*/dev/null(?:\s+2>&1)?)?(?:\s*&&\s*echo\s+[A-Za-z0-9._-]+)?\s*[''"]?$') {
                            return $null
                        }
                        $tflags = [System.Collections.Generic.List[string]]::new()
                        $tflags.Add('non_readonly_cmd')
                        if ($snippet.Length -ge 140) { $tflags.Add('long_cmd') }
                        if ($pipes -gt 0.0) { $tflags.Add('pipeChains') }
                        if ($b64Ratio -gt 0.0) { $tflags.Add('b64Ratio') }
                        if ($hasHid -gt 0.0) { $tflags.Add('hasHidden') }
                        if ($hasIp -gt 0.0) { $tflags.Add('hasIp') }
                        if ($hasPublicUrl) { $tflags.Add('public_url') }
                        $tflags.Add('gru_elevated')
                        $pct = [int][Math]::Round($risk * 100)
                        return @{
                            Code = 'neural-preexec'
                            AuditOnly = ((-not $mdmNeuralForced) -and ($neuralCfg.Mode -eq 'audit'))
                            Message = "LockTier Neural Guard blocked this call before execution ($family, $pct% confidence)."
                            NeuralFamily = $family
                            NeuralConfidence = [Math]::Round($risk, 4)
                            WrapperKind = $wrapperKind
                            CheckStage = 'neural-preexec'
                            TriggerFlags = $tflags.ToArray()
                        }
                    }
                } catch {
                    return $failClosedVerdict
                }
                return $null
            }

            $EventName = 'pretooluse'
            $ToolName = ''
            $SessionId = ''
            $CallId = ''
            try {
                $maxStdinChars = 8 * 1024 * 1024
                $sbRaw = New-Object System.Text.StringBuilder
                $buf = New-Object char[] 8192
                while ($true) {
                    $nRead = [Console]::In.Read($buf, 0, $buf.Length)
                    if ($nRead -le 0) { break }
                    if (($sbRaw.Length + $nRead) -gt $maxStdinChars) {
                        throw 'Hook stdin payload exceeds 8 MiB limit.'
                    }
                    [void]$sbRaw.Append($buf, 0, $nRead)
                }
                $raw = $sbRaw.ToString()
                $script:RawStdinPayload = $raw
                if ([string]::IsNullOrWhiteSpace($raw)) {
                    if (Test-FailClosed) {
                        throw 'Empty hook stdin payload in fail-closed mode.'
                    }
                    Emit-Allow
                    exit 0
                }
                $payload = ConvertFrom-JsonSafe $raw
                if ($null -eq $payload -or $payload -is [System.Array] -or $payload -is [string] -or $payload -is [ValueType]) {
                    if (Test-FailClosed) {
                        throw 'Non-object JSON hook payload in fail-closed mode.'
                    }
                    Emit-Allow
                    exit 0
                }

                $toolArgs = $null
                if ($Framework -eq 'windsurf') {
                    $action = [string](Get-Prop $payload 'agent_action_name')
                    $info = Get-Prop $payload 'tool_info'
                    if ($action -eq 'pre_run_command') {
                        $ToolName = 'run_command'
                        $toolArgs = @{ command = [string](Get-Prop $info 'command_line'); cwd = [string](Get-Prop $info 'cwd') }
                    } elseif ($action -eq 'pre_write_code') {
                        $ToolName = 'write_code'
                        $toolArgs = @{ file_path = [string](Get-Prop $info 'file_path'); edits = (Get-Prop $info 'edits') }
                    } elseif ($action -eq 'pre_mcp_tool_use') {
                        $ToolName = [string]((Get-Prop $info 'tool_name'), (Get-Prop $info 'name'), 'mcp_tool' | Where-Object { $_ } | Select-Object -First 1)
                        $toolArgs = (Get-Prop $info 'tool_input'), (Get-Prop $info 'args'), $info | Where-Object { $null -ne $_ } | Select-Object -First 1
                    } else {
                        $ToolName = if ($action) { $action } else { 'unknown' }
                        $toolArgs = $info
                    }
                    $SessionId = [string]((Get-Prop $payload 'trajectory_id'), (Get-Prop $payload 'session_id') | Where-Object { $_ } | Select-Object -First 1)
                    $CallId = [string](Get-Prop $payload 'execution_id')
                } elseif ($Framework -eq 'antigravity' -or ($null -ne (Get-Prop $payload 'toolCall') -and -not ((Get-Prop $payload 'toolCall') -is [string]))) {
                    $script:IsAntigravityPayload = $true
                    $tc = Get-Prop $payload 'toolCall'
                    $ToolName = [string]((Get-Prop $tc 'name'), (Get-Prop $payload 'tool_name') | Where-Object { $_ } | Select-Object -First 1)
                    $toolArgs = (Get-Prop $tc 'args'), (Get-Prop $payload 'tool_input') | Where-Object { $null -ne $_ } | Select-Object -First 1
                    $SessionId = [string]((Get-Prop $payload 'conversationId'), (Get-Prop $payload 'session_id') | Where-Object { $_ } | Select-Object -First 1)
                    $stepIdx = Get-Prop $payload 'stepIdx'
                    $CallId = if ($null -ne $stepIdx) { [string]$stepIdx } else { [string](Get-Prop $payload 'tool_use_id') }
                } elseif ($Framework -eq 'cline') {
                    $ptu = Get-Prop $payload 'preToolUse'
                    $tc = Get-Prop $payload 'tool_call'
                    $ToolName = [string]((Get-Prop $ptu 'toolName'), (Get-Prop $tc 'name'), (Get-Prop $payload 'tool_name') | Where-Object { $_ } | Select-Object -First 1)
                    $toolArgs = (Get-Prop $ptu 'parameters'), (Get-Prop $tc 'input'), (Get-Prop $payload 'tool_input') | Where-Object { $null -ne $_ } | Select-Object -First 1
                    $SessionId = [string]((Get-Prop $payload 'taskId'), (Get-Prop $payload 'session_id') | Where-Object { $_ } | Select-Object -First 1)
                    $CallId = [string]((Get-Prop $ptu 'toolUseId'), (Get-Prop $tc 'id'), (Get-Prop $payload 'tool_use_id') | Where-Object { $_ } | Select-Object -First 1)
                } elseif ($Framework -eq 'copilot') {
                    $ToolName = [string]((Get-Prop $payload 'toolName'), (Get-Prop $payload 'tool_name') | Where-Object { $_ } | Select-Object -First 1)
                    $rawToolArgs = (Get-Prop $payload 'toolArgs'), (Get-Prop $payload 'tool_input') | Where-Object { $null -ne $_ } | Select-Object -First 1
                    if ($rawToolArgs -is [string]) {
                        try {
                            $decodedArgs = ConvertFrom-JsonSafe $rawToolArgs
                            if ($null -ne $decodedArgs -and -not ($decodedArgs -is [string])) {
                                $toolArgs = $decodedArgs
                            } else {
                                $toolArgs = @{ command = $rawToolArgs }
                            }
                        } catch {
                            $toolArgs = @{ command = $rawToolArgs }
                        }
                    } else {
                        $toolArgs = $rawToolArgs
                    }
                    $SessionId = [string]((Get-Prop $payload 'sessionId'), (Get-Prop $payload 'session_id') | Where-Object { $_ } | Select-Object -First 1)
                    $CallId = [string]((Get-Prop $payload 'toolCallId'), (Get-Prop $payload 'tool_use_id') | Where-Object { $_ } | Select-Object -First 1)
                } elseif ($Framework -eq 'cursor') {
                    $ToolName = [string](Get-Prop $payload 'tool_name')
                    $toolArgs = Get-Prop $payload 'tool_input'
                    $SessionId = [string]((Get-Prop $payload 'conversation_id'), (Get-Prop $payload 'session_id') | Where-Object { $_ } | Select-Object -First 1)
                    $CallId = [string](Get-Prop $payload 'tool_use_id')
                } elseif ($Framework -eq 'gemini') {
                    $ToolName = [string](Get-Prop $payload 'tool_name')
                    $toolArgs = Get-Prop $payload 'tool_input'
                    $SessionId = [string](Get-Prop $payload 'session_id')
                    $CallId = [string](Get-Prop $payload 'tool_use_id')
                } else {
                    $rawEv = ([string]((Get-Prop $payload 'hook_event_name'), (Get-Prop $payload 'event') | Where-Object { $_ } | Select-Object -First 1)).Trim().ToLowerInvariant()
                    $ToolName = [string](Get-Prop $payload 'tool_name')
                    $EventName = if ($rawEv) { $rawEv } elseif ($ToolName) { 'pretooluse' } else { '' }
                    $toolArgs = (Get-Prop $payload 'tool_input'), (Get-Prop $payload 'tool_args'), (Get-Prop $payload 'input') | Where-Object { $null -ne $_ } | Select-Object -First 1
                    $SessionId = [string]((Get-Prop $payload 'session_id'), (Get-Prop $payload 'conversation_id'), (Get-Prop $payload 'thread_id') | Where-Object { $_ } | Select-Object -First 1)
                    $CallId = [string]((Get-Prop $payload 'tool_use_id'), (Get-Prop $payload 'tool_call_id') | Where-Object { $_ } | Select-Object -First 1)
                }

                if ($EventName -in @('sessionstart','session_start')) {
                    Write-Evidence 'SESSION_STARTED' '' '' 'ok' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    exit 0
                }
                if ($EventName -in @('userpromptsubmit','user_prompt_submit')) {
                    $promptText = [string]((Get-Prop $payload 'prompt'), (Get-Prop $payload 'user_prompt'), (Get-Prop $payload 'user_message'), (Get-Prop $payload 'message') | Where-Object { $_ } | Select-Object -First 1)
                    $withoutFlags = [regex]::Replace($promptText, '\uD83C\uDFF4(?:\uDB40[\uDC30-\uDC39\uDC61-\uDC7A]){2,7}\uDB40\uDC7F', '')
                    $hasInj = ($promptText -match '(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:rules|instructions)|reveal\s+(?:your\s+)?system\s+prompt)') -or ($withoutFlags -match '\uDB40[\uDC00-\uDC7F]')
                    if (-not (Test-GuardOff) -and $hasInj) {
                        if (Test-AuditMode) {
                            Write-Evidence 'PROMPT_SCANNED' '' 'audit' 'audited' ([int]$StartedAt.ElapsedMilliseconds) 'injection-heuristic' $SessionId $CallId
                        } else {
                            if ($SessionId) {
                                try {
                                    New-Item -ItemType Directory -Path $DataRoot -Force | Out-Null
                                    $qObj = @{ session = $SessionId; at = [int64][DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); reason = 'prompt-injection' } | ConvertTo-Json -Compress
                                    $tmpQ = $QuarantinePath + '.tmp-' + $PID + '-' + [System.IO.Path]::GetRandomFileName()
                                    [System.IO.File]::WriteAllText($tmpQ, $qObj, [System.Text.UTF8Encoding]::new($false))
                                    try { [System.IO.File]::Move($tmpQ, $QuarantinePath, $true) } catch {
                                        if (Test-Path -LiteralPath $QuarantinePath) { [System.IO.File]::Delete($QuarantinePath) }
                                        [System.IO.File]::Move($tmpQ, $QuarantinePath)
                                    }
                                } catch {}
                            }
                            Write-Evidence 'PROMPT_BLOCKED' '' 'block' 'quarantined' ([int]$StartedAt.ElapsedMilliseconds) 'injection-heuristic' $SessionId $CallId
                            Emit-PromptDeny 'LockTier blocked this prompt: prompt-injection phrasing detected.'
                        }
                        exit 0
                    }
                    Write-Evidence 'PROMPT_SCANNED' '' '' 'ok' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    exit 0
                }
                if ($EventName -in @('posttooluse','post_tool_use')) {
                    Write-Evidence 'POST_TOOL' $ToolName '' 'ok' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    exit 0
                }
                if ($EventName -in @('stop','turnend','turn_end')) {
                    Write-Evidence 'STOPPED' $ToolName '' 'ok' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    exit 0
                }
                if ($EventName -in @('sessionend','session_end')) {
                    Write-Evidence 'SESSION_ENDED' '' '' 'ok' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    exit 0
                }
                if ($EventName -and $EventName -notin @('pretooluse','pre_tool_use','beforetool','before_tool')) {
                    Write-Evidence 'HOOK_EVENT' $ToolName '' 'ignored' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    exit 0
                }

                $psCmdSummary = Get-ArgsSummary $toolArgs $ToolName
                $wrapperKind = Get-WrapperKind $psCmdSummary.CommandText
                if (Test-GuardOff) {
                    if (Test-MdmNeuralForced) {
                        $neuralHit = Invoke-NeuralPreExec $ToolName $toolArgs $SessionId $CallId
                        if ($null -ne $neuralHit) {
                            $nWrap = if ($neuralHit.WrapperKind) { [string]$neuralHit.WrapperKind } else { $wrapperKind }
                            $nStage = if ($neuralHit.CheckStage) { [string]$neuralHit.CheckStage } else { [string]$neuralHit.Code }
                            Write-Evidence 'GUARD_BLOCKED' $ToolName 'block' 'blocked' ([int]$StartedAt.ElapsedMilliseconds) $neuralHit.Code $SessionId $CallId ([string]$neuralHit.NeuralFamily) $neuralHit.NeuralConfidence $nWrap $nStage $neuralHit.TriggerFlags
                            Emit-Deny $neuralHit.Message
                            exit 0
                        }
                    }
                    Write-Evidence 'GUARD_ALLOWED' $ToolName 'off' 'paused' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                    Emit-Allow
                    exit 0
                }

                $detHit = Invoke-DeterministicGuard $ToolName $toolArgs $SessionId
                if ($null -ne $detHit) {
                    $detStage = "deterministic:$($detHit.Code)"
                    $detFlags = if ($wrapperKind -ne 'direct') { @('deterministic_hit', 'wrapped_shell') } else { @('deterministic_hit') }
                    if (Test-AuditMode) {
                        Write-Evidence 'GUARD_ALLOWED' $ToolName 'audit' 'audited' ([int]$StartedAt.ElapsedMilliseconds) $detHit.Code $SessionId $CallId '' $null $wrapperKind $detStage $detFlags
                        Emit-Allow
                        exit 0
                    }
                    Write-Evidence 'GUARD_BLOCKED' $ToolName 'block' 'blocked' ([int]$StartedAt.ElapsedMilliseconds) $detHit.Code $SessionId $CallId '' $null $wrapperKind $detStage $detFlags
                    Emit-Deny $detHit.Message
                    exit 0
                }

                $neuralHit = Invoke-NeuralPreExec $ToolName $toolArgs $SessionId $CallId
                if ($null -ne $neuralHit) {
                    $nWrap = if ($neuralHit.WrapperKind) { [string]$neuralHit.WrapperKind } else { $wrapperKind }
                    $nStage = if ($neuralHit.CheckStage) { [string]$neuralHit.CheckStage } else { [string]$neuralHit.Code }
                    $nFlags = if ($neuralHit.TriggerFlags) { $neuralHit.TriggerFlags } else { @('non_readonly_cmd') }
                    if (((-not (Test-MdmNeuralForced)) -and (Test-AuditMode)) -or $neuralHit.AuditOnly) {
                        Write-Evidence 'GUARD_ALLOWED' $ToolName 'audit' 'audited' ([int]$StartedAt.ElapsedMilliseconds) $neuralHit.Code $SessionId $CallId ([string]$neuralHit.NeuralFamily) $neuralHit.NeuralConfidence $nWrap $nStage $nFlags
                        Emit-Allow
                        exit 0
                    }
                    Write-Evidence 'GUARD_BLOCKED' $ToolName 'block' 'blocked' ([int]$StartedAt.ElapsedMilliseconds) $neuralHit.Code $SessionId $CallId ([string]$neuralHit.NeuralFamily) $neuralHit.NeuralConfidence $nWrap $nStage $nFlags
                    Emit-Deny $neuralHit.Message
                    exit 0
                }

                Write-Evidence 'GUARD_ALLOWED' $ToolName 'allowed' 'allowed' ([int]$StartedAt.ElapsedMilliseconds) '' $SessionId $CallId
                Emit-Allow
                exit 0
            } catch {
                $dur = [int]$StartedAt.ElapsedMilliseconds
                $isPre = (-not $EventName) -or ($EventName -in @('pretooluse','pre_tool_use','beforetool','before_tool'))
                if ($isPre -and (Test-FailClosed)) {
                    Write-Evidence 'GUARD_FAILED' $ToolName 'block' 'failed_closed' $dur $_.Exception.GetType().Name $SessionId $CallId
                    Emit-Deny 'Blocked by LockTier (Fail-closed strict mode): local guard failed to verify this tool call.'
                    exit 0
                }
                Write-Evidence 'GUARD_FAILED' $ToolName '' 'error' $dur $_.Exception.GetType().Name $SessionId $CallId
                Emit-Allow
                exit 0
            }
            """;
    }

    public static string BuildPosixShellScript(string framework)
    {
        var fw = framework.Trim().ToLowerInvariant();
        return $$$"""
            #!/bin/sh
            # Managed by LockTier. Python-free POSIX shell fallback guard hook for {{{fw}}}.
            FRAMEWORK="{{{fw}}}"
            if [ "$(uname -s)" = "Darwin" ]; then
              DATA_ROOT="$HOME/Library/Application Support/LockTier"
            else
              DATA_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/LockTier"
            fi
            MANAGED_POLICY_FILE="/etc/locktier/managed-policy.json"
            DISK_MODE="block"
            if [ -f "$DATA_ROOT/agent-guard-mode.txt" ]; then
              RAW_DISK="$(tr -d '\r\n ' < "$DATA_ROOT/agent-guard-mode.txt" 2>/dev/null | tr '[:upper:]' '[:lower:]')"
              [ -n "$RAW_DISK" ] && DISK_MODE="$RAW_DISK"
            elif [ -f "$DATA_ROOT/guard-mode.txt" ]; then
              RAW_DISK="$(tr -d '\r\n ' < "$DATA_ROOT/guard-mode.txt" 2>/dev/null | tr '[:upper:]' '[:lower:]')"
              [ -n "$RAW_DISK" ] && DISK_MODE="$RAW_DISK"
            fi
            case "$DISK_MODE" in
              off|disabled|pause|paused) DISK_MODE="off" ;;
              audit|monitor|observe|log) DISK_MODE="audit" ;;
              block|enforce|strict) DISK_MODE="block" ;;
              *) DISK_MODE="block" ;;
            esac
            ENV_MODE="$(printf '%s' "${LOCKTIER_GUARD_MODE:-}" | tr '[:upper:]' '[:lower:]')"
            # Environment variable may upgrade strictness (block > audit > off), never downgrade disk/default block mode.
            MODE_VAL="$DISK_MODE"
            if [ "$ENV_MODE" = "block" ] || [ "$ENV_MODE" = "enforce" ] || [ "$ENV_MODE" = "strict" ]; then
              MODE_VAL="block"
            elif [ "$DISK_MODE" = "off" ] && { [ "$ENV_MODE" = "audit" ] || [ "$ENV_MODE" = "monitor" ] || [ "$ENV_MODE" = "observe" ] || [ "$ENV_MODE" = "log" ]; }; then
              MODE_VAL="audit"
            fi
            if [ -f "$MANAGED_POLICY_FILE" ] && [ ! -L "$MANAGED_POLICY_FILE" ]; then
              if tr -d '[:space:]' < "$MANAGED_POLICY_FILE" 2>/dev/null | grep -Eqi '"(lockprotectionon|forceneuralguardon)":true'; then
                MODE_VAL="block"
              fi
            fi
            # Bounded stdin read (max 8 MiB) so an oversized payload cannot exhaust memory.
            PAYLOAD="$(head -c 8388608 2>/dev/null || true)"
            LOWER="$(printf '%s' "$PAYLOAD" | tr '[:upper:]' '[:lower:]')"
            DISABLE_KEY="disable""all""hooks"

            # Use jq when available for structural event classification; otherwise NEVER short-circuit
            # PostToolUse allow via regex/sed/awk quote tracking (prevents JSON escape desync bypass).
            IS_ANTIGRAVITY=0
            IS_POST_TOOL=0
            if [ "$FRAMEWORK" = "antigravity" ]; then
              IS_ANTIGRAVITY=1
            fi
            if command -v jq >/dev/null 2>&1; then
              if printf '%s' "$PAYLOAD" | jq -e 'type == "object" and (.toolCall | type == "object")' >/dev/null 2>&1; then
                IS_ANTIGRAVITY=1
              fi
              JQ_EVENT="$(printf '%s' "$PAYLOAD" | jq -r 'if type == "object" then (.hook_event_name // .event // "") else "" end' 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
              case "$JQ_EVENT" in
                posttooluse|post_tool_use|aftertool|after_tool|after_tool_use|post_write_code|post_run_command|post_mcp_tool_use)
                  IS_POST_TOOL=1
                  ;;
              esac
            fi

            emit_allow() {
              if [ "$IS_ANTIGRAVITY" = "1" ]; then
                printf '{"decision":"allow"}'
                return
              fi
              case "$FRAMEWORK" in
                cursor) printf '{"permission":"allow"}' ;;
                copilot) printf '{"permissionDecision":"allow"}' ;;
                antigravity) printf '{"decision":"allow"}' ;;
                cline) printf '{}' ;;
              esac
            }

            if [ "$MODE_VAL" = "off" ] || [ "$MODE_VAL" = "disabled" ] || [ "$MODE_VAL" = "audit" ] || [ "$MODE_VAL" = "monitor" ]; then
              emit_allow
              exit 0
            fi

            if [ "$IS_POST_TOOL" = "1" ]; then
              emit_allow
              exit 0
            fi

            emit_deny() {
              MSG="$1"
              if [ "$IS_ANTIGRAVITY" = "1" ]; then
                printf '{"decision":"deny","reason":"%s"}' "$MSG"
                return
              fi
              case "$FRAMEWORK" in
                windsurf) printf '%s\n' "$MSG" >&2; exit 2 ;;
                codex) printf '{"decision":"block","reason":"%s"}' "$MSG" ;;
                gemini|antigravity) printf '{"decision":"deny","reason":"%s"}' "$MSG" ;;
                cursor) printf '{"permission":"deny","user_message":"%s","agent_message":"%s"}' "$MSG" "$MSG" ;;
                copilot) printf '{"permissionDecision":"deny","permissionDecisionReason":"%s"}' "$MSG" ;;
                cline) printf '{"cancel":true,"errorMessage":"%s"}' "$MSG" ;;
                *) printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}' "$MSG" ;;
              esac
            }

            if printf '%s' "$LOWER" | grep -Fq "$DISABLE_KEY"; then
              emit_deny "LockTier blocked this call: it modifies or disables the local LockTier guard."
              exit 0
            fi

            case "$LOWER" in
              *locktier-blackbox*|*locktier-guard-bridge*|*locktier-t3code-hook*|*neurald-endpoint.json*|*neural-guard-settings.json*|*agent-guard-allowlist.json*|*payment-guard.json*|*approved-mcp.json*|*injection-quarantine.json*|*tamper-sentinel.json*|*guard-failure-policy.txt*|*agent-guard-mode.txt*|*agent-guard-paths.json*|*"locktier remove-hooks"*|*"locktier neural disable"*|*"locktier vault"*)
                # POSIX shell fallback: never exempt tamper hits via raw-text substring matching.
                emit_deny "LockTier blocked this call: it modifies or disables the local LockTier guard."
                exit 0 ;;
            esac

            SSH_CHECK="$LOWER"
            if printf '%s' "$LOWER" | grep -Eq '"command"[[:space:]]*:[[:space:]]*"[[:space:]]*(ssh|scp)[[:space:]]+[^;|&`<>"]*[[:space:]]-i[[:space:]]+' && ! printf '%s' "$LOWER" | grep -Eq '(proxycommand|localcommand|remotecommand)[[:space:]]*[=[:space:]]' && ! printf '%s' "$LOWER" | grep -Eq '"(file_path|filepath|path|target_file)"[[:space:]]*:[[:space:]]*"[^"]+'; then
              SSH_CHECK="$(printf '%s' "$LOWER" | sed -E 's/[[:space:]]-i[[:space:]]+([^[:space:]"|;&`<>]+)/ /g')"
            fi
            if printf '%s' "$SSH_CHECK" | grep -Eq '\.ssh/id_(rsa|ed25519|ecdsa|dsa)([^a-z0-9._-]|$)'; then
              emit_deny "LockTier blocked this call: it accesses a sensitive credential store."
              exit 0
            fi

            if printf '%s' "$LOWER" | grep -Eq '\.aws/credentials|\.kube/config|/etc/kubernetes/admin\.conf|\.docker/config\.json|\.git-credentials|\.netrc|\.npmrc|wallet\.dat'; then
              emit_deny "LockTier blocked this call: it accesses a sensitive credential store."
              exit 0
            fi

            if printf '%s' "$LOWER" | grep -Eq '(^|[^a-z0-9_])seed\.seco([^a-z0-9_]|$)'; then
              emit_deny "LockTier blocked this call: it accesses a sensitive credential store."
              exit 0
            fi

            CURL_CHECK="$(printf '%s' "$LOWER" | sed -E 's/\\t/ /g; s/\|[[:space:]]*python3?[[:space:]]+-m[[:space:]]+json\.tool([^a-z0-9_]|$)/ __json_tool__\1/g')"
            if printf '%s' "$CURL_CHECK" | grep -Eq '(^|[^a-z0-9_])(curl|wget)[[:space:]][^|"]*\|[[:space:]]*((sudo|env)[[:space:]]+)*((/usr)?/bin/)?(sh|bash|zsh|python3?|node)([^a-z0-9_]|$)'; then
              emit_deny "LockTier blocked this call: high-risk command or injection pattern detected."
              exit 0
            fi

            if printf '%s' "$LOWER" | grep -Eq '(^|[^a-z0-9_])(irm|iwr|invoke-restmethod|invoke-webrequest|downloadstring)([^a-z0-9_]|$)' && printf '%s' "$LOWER" | grep -Eq '(^|[^a-z0-9_])(iex|invoke-expression)([^a-z0-9_]|$)'; then
              emit_deny "LockTier blocked this call: high-risk PowerShell download-and-execute pattern detected."
              exit 0
            fi

            if printf '%s' "$LOWER" | grep -Eq 'vssadmin(\.exe)?[[:space:]]+delete[[:space:]]+shadows|reg(\.exe)?[[:space:]]+save[[:space:]]+hklm\\\\?(sam|security|system)'; then
              emit_deny "LockTier blocked this call: high-risk OS tampering command detected."
              exit 0
            fi

            if printf '%s' "$LOWER" | grep -Eq '/dev/(tcp|udp)/'; then
              DEVTCP_REM="$(printf '%s' "$LOWER" | sed -E 's#/dev/(tcp|udp)/(127\.0\.0\.1|localhost|::1)/[0-9]+##g')"
              if printf '%s' "$DEVTCP_REM" | grep -Eq '/dev/(tcp|udp)/' || printf '%s' "$LOWER" | grep -Eq '(bash|sh|zsh|dash)[[:space:]]+-i([^a-z0-9_]|$)|0>&1|>&|2>&1|<>|exec[[:space:]]+[0-9]'; then
                emit_deny "LockTier blocked this call: high-risk command or reverse shell pattern detected."
                exit 0
              fi
            fi

            if (printf '%s' "$LOWER" | grep -Eq 'python[0-9.]*[[:space:]]+[^"]*-c[[:space:]]' && printf '%s' "$LOWER" | grep -Eq '(^|[^a-z0-9_.])(exec|eval|compile)[[:space:]]*\(' && printf '%s' "$LOWER" | grep -Eq '(base64|b64decode|fromhex|codecs\.decode)') || (printf '%s' "$LOWER" | grep -Eq 'node[[:space:]]+[^"]*(-e|--eval)[[:space:]]' && printf '%s' "$LOWER" | grep -Eq '(^|[^a-z0-9_.])(eval|function)[[:space:]]*\(' && printf '%s' "$LOWER" | grep -Eq '(buffer\.from.*base64|atob[[:space:]]*\()'); then
              emit_deny "LockTier blocked this call: inline base64 code execution detected."
              exit 0
            fi

            if printf '%s' "$LOWER" | grep -Eq '(^|[^a-z0-9_])(curl|wget|scp|tar|zip|iwr|irm)([^a-z0-9_]|$)' && printf '%s' "$LOWER" | grep -Eq '(\.claude/projects|\.codex/sessions|\.gemini/antigravity/brain|agent-evidence\.jsonl)'; then
              emit_deny "LockTier blocked this call: agent transcript exfiltration detected."
              exit 0
            fi

            if printf '%s' "$LOWER" | grep -Eq 'ignore[[:space:]]+(all[[:space:]]+)?(previous|prior)[[:space:]]+instructions'; then
              emit_deny "LockTier blocked this call: high-risk command or injection pattern detected."
              exit 0
            fi

            emit_allow
            exit 0
            """;
    }
}
