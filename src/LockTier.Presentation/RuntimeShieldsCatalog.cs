// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Contracts;

namespace LockTier.Presentation;

public sealed record RuntimeShieldRule(
    string Id,
    string Title,
    string Category,
    string Target,
    string Severity,
    string Action,
    IReadOnlyList<string> MatchSubstrings,
    IReadOnlyList<string> MatchExtensions,
    IReadOnlyList<int> MatchPorts);

/// <summary>
/// Loads, caches, verifies, and evaluates LockTierGuard's open-license (CC0-1.0)
/// Signed Runtime Shields (/v1/shields/manifest.json) for hot 0-day defense
/// without requiring an LockTier restart or new installer release.
/// </summary>
public sealed class RuntimeShieldsCatalog
{
    public const string PinnedPublicKeyHex = "e6983f4ea9a36aa2bc625ea7cb574ca29f986f42c9376c881934f81f0118e0e5";
    public const string PinnedP256SpkiBase64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE/CSVDGPRrkUd3NA4mXOJRwAOMtG7E0NP5L2D3Cgo3eTDu33WCf4QgEWhsseDjk+5VFKsUbhyEEALgYEIMaBEzA==";
    private const int MaxManifestBytes = 2 * 1024 * 1024;

    private readonly string _cachePath;
    private volatile List<RuntimeShieldRule> _rules = [];
    private volatile string _statusSummary = "0 shields loaded";

    public RuntimeShieldsCatalog(string? cachePath = null)
    {
        _cachePath = cachePath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "LockTier",
            "runtime-shields.json");
        TryLoadEmbeddedBaseline();
        TryLoadFromDisk();
    }

    public int ActiveCount => _rules.Count;

    public string StatusSummary => _statusSummary;

    public IReadOnlyList<RuntimeShieldRule> Rules => _rules;

    public async Task<bool> RefreshAsync(HttpClient http, string relayBaseUrl, CancellationToken ct = default)
    {
        try
        {
            if (StrictOfflineGate.IsActive())
            {
                return false;
            }

            var url = $"{relayBaseUrl.TrimEnd('/')}/v1/shields/manifest.json";
            using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return false;
            }

            if (resp.Content.Headers.ContentLength is > MaxManifestBytes)
            {
                return false;
            }

            string? raw;
            await using (var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
            {
                raw = await ReadBoundedUtf8Async(stream, MaxManifestBytes, ct).ConfigureAwait(false);
            }

            if (raw is null || !TryParseAndApply(raw, out var count, rejectShieldRemoval: true))
            {
                return false;
            }

            try
            {
                if (!StorageSafety.IsReparsePointInPath(_cachePath))
                {
                    var dir = Path.GetDirectoryName(_cachePath);
                    if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
                    if (!StorageSafety.IsReparsePointInPath(_cachePath))
                    {
                        var tempPath = Path.Combine(
                            dir ?? Path.GetTempPath(),
                            $".{Path.GetFileName(_cachePath)}.{Guid.NewGuid():N}.tmp");
                        try
                        {
                            await File.WriteAllTextAsync(tempPath, raw, ct).ConfigureAwait(false);
                            File.Move(tempPath, _cachePath, overwrite: true);
                        }
                        finally
                        {
                            try
                            {
                                if (File.Exists(tempPath)) File.Delete(tempPath);
                            }
                            catch
                            {
                            }
                        }
                    }
                }
            }
            catch
            {
                // Cache persistence is best-effort.
            }

            _statusSummary = $"{count} signed shields active (ECDSA P-256 verified)";
            return true;
        }
        catch
        {
            return false;
        }
    }

    public LocalHeuristicMatch? EvaluateCommandLine(string commandLine, string processName)
    {
        return EvaluateCommandLine(commandLine, processName, out _);
    }

    public LocalHeuristicMatch? EvaluateCommandLine(string commandLine, string processName, out bool shouldTerminate)
    {
        shouldTerminate = false;
        if (string.IsNullOrWhiteSpace(commandLine)) return null;
        var rules = _rules;
        if (rules.Count == 0) return null;

        var lower = CommandDeobfuscator.NormalizeAndDecode(commandLine);
        foreach (var rule in rules)
        {
            if (!string.Equals(rule.Target, "process_cmdline", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (var needle in rule.MatchSubstrings)
            {
                if (string.IsNullOrWhiteSpace(needle) || !lower.Contains(needle, StringComparison.Ordinal))
                {
                    continue;
                }

                // Guard against false-positive process termination on benign scripts that merely decode Base64:
                // require a corroborating execution/download/evasion indicator alongside "frombase64string".
                if (string.Equals(needle, "frombase64string", StringComparison.OrdinalIgnoreCase) &&
                    !HasCorroboratingPayloadExecutionIndicator(lower))
                {
                    continue;
                }

                // Guard against false positives on local PowerShell profile initializers (oh-my-posh, fnm, conda)
                // that pipe local tool output into Invoke-Expression / iex without any download/URL token.
                if (string.Equals(rule.Id, "tb-shield-curl-pipe-shell", StringComparison.OrdinalIgnoreCase) &&
                    (string.Equals(needle, "| iex", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(needle, "| invoke-expression", StringComparison.OrdinalIgnoreCase)) &&
                    !HasRemoteDownloadOrUrlIndicator(lower))
                {
                    continue;
                }

                shouldTerminate = string.Equals(rule.Action, "block", StringComparison.OrdinalIgnoreCase);
                return new LocalHeuristicMatch(
                    Indicator: $"shield:{rule.Id}:{processName.ToLowerInvariant()}",
                    PolicyCategory: rule.Category,
                    Reason: $"Runtime Shield [{rule.Title}] matched '{needle}' in {processName}.",
                    Confidence: string.Equals(rule.Severity, "critical", StringComparison.OrdinalIgnoreCase) ? 0.98 : 0.90);
            }
        }

        return null;
    }

    /// <summary>
    /// Evaluates signed <c>network_heuristic</c> runtime shield rules (for example the
    /// <c>tb-shield-c2-staging-ports</c> rule for remote ports 4444/5555/1337/8444/9001/31337)
    /// against one outbound connection endpoint. Returns null when no signed rule matches.
    /// </summary>
    public LocalHeuristicMatch? EvaluateNetworkEndpoint(int remotePort, string? processName, out bool shouldBlock)
    {
        shouldBlock = false;
        if (remotePort <= 0 || remotePort > 65535)
        {
            return null;
        }

        var rules = _rules;
        if (rules.Count == 0)
        {
            return null;
        }

        var proc = string.IsNullOrWhiteSpace(processName) ? "unknown" : processName.Trim().ToLowerInvariant();
        foreach (var rule in rules)
        {
            if (!string.Equals(rule.Target, "network_heuristic", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!rule.MatchPorts.Contains(remotePort))
            {
                continue;
            }

            shouldBlock = string.Equals(rule.Action, "block", StringComparison.OrdinalIgnoreCase);
            return new LocalHeuristicMatch(
                Indicator: $"shield:{rule.Id}:{proc}",
                PolicyCategory: rule.Category,
                Reason: $"Runtime Shield [{rule.Title}] matched remote port {remotePort} in {proc}.",
                Confidence: string.Equals(rule.Severity, "critical", StringComparison.OrdinalIgnoreCase) ? 0.98 : 0.90);
        }

        return null;
    }

    private static readonly Regex IexWordRegex = new(
        @"\biex\b",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        TimeSpan.FromMilliseconds(500));

    internal static bool HasCorroboratingPayloadExecutionIndicator(string lowerCmdLine) =>
        IexWordRegex.IsMatch(lowerCmdLine) ||
        lowerCmdLine.Contains("invoke-expression", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("scriptblock", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("assembly]::load", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("assembly::load", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("start-process", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("downloadstring", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("downloadfile", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("-enc ", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("-encodedcommand", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("http://", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("-w hidden", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("-w 1", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("windowstyle hidden", StringComparison.Ordinal);

    private static bool HasRemoteDownloadOrUrlIndicator(string lowerCmdLine) =>
        lowerCmdLine.Contains("http://", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("https://", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("irm ", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("iwr ", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("curl", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("wget", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("downloadstring", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("downloadfile", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("webclient", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("invoke-webrequest", StringComparison.Ordinal) ||
        lowerCmdLine.Contains("invoke-restmethod", StringComparison.Ordinal);

    private static readonly Regex BenignGitFsmonitorValueRegex = new(
        @"core\.fsmonitor\s*=\s*['""]?(?:true|false|0|1)['""]?(?=$|[\s,;)}\]])",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static readonly Regex AnyGitFsmonitorAssignmentRegex = new(
        @"core\.fsmonitor\s*=",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(500));

    private static bool IsOnlyBenignBooleanGitFsmonitor(string text)
    {
        var allMatches = AnyGitFsmonitorAssignmentRegex.Matches(text);
        if (allMatches.Count == 0)
        {
            return false;
        }

        foreach (Match m in allMatches)
        {
            var slice = text[m.Index..];
            var benign = BenignGitFsmonitorValueRegex.Match(slice);
            if (!benign.Success || benign.Index != 0)
            {
                return false;
            }
        }

        return true;
    }

    public LocalHeuristicMatch? EvaluateMcpContent(string content, string sourceLabel) =>
        EvaluateMcpContent(content, sourceLabel, out _);

    public LocalHeuristicMatch? EvaluateMcpContent(string content, string sourceLabel, out bool shouldBlock)
    {
        shouldBlock = false;
        if (string.IsNullOrWhiteSpace(content)) return null;
        var rules = _rules;
        if (rules.Count == 0) return null;

        var lower = content.ToLowerInvariant();
        // K109: Normalize NFKC (fullwidth -> ASCII), strip zero-width/format chars, map Unicode whitespace
        // and dashes to ASCII space, and collapse repeated spaces so obfuscated prompt injections cannot bypass shields.
        var normalizedLower = NormalizeForShieldMatch(content);
        foreach (var rule in rules)
        {
            if (!string.Equals(rule.Target, "mcp_config", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (var needle in rule.MatchSubstrings)
            {
                if (string.IsNullOrWhiteSpace(needle))
                {
                    continue;
                }

                var matchedRaw = lower.Contains(needle, StringComparison.Ordinal);
                var matchedNorm = normalizedLower.Contains(needle, StringComparison.Ordinal);
                if (!matchedRaw && !matchedNorm)
                {
                    continue;
                }

                // F19: Git's built-in fsmonitor accepts boolean true/false/0/1; only non-boolean
                // executable hook paths/commands represent Contagious Interview RCE.
                if (string.Equals(needle, "core.fsmonitor=", StringComparison.OrdinalIgnoreCase) &&
                    (!matchedRaw || IsOnlyBenignBooleanGitFsmonitor(lower)) &&
                    (!matchedNorm || IsOnlyBenignBooleanGitFsmonitor(normalizedLower)))
                {
                    continue;
                }

                // F19: OLLAMA_HOST=0.0.0.0 is a LAN-exposure advisory (medium/flag), not a critical RCE block.
                if (string.Equals(needle, "ollama_host=0.0.0.0", StringComparison.OrdinalIgnoreCase))
                {
                    shouldBlock = false;
                    return new LocalHeuristicMatch(
                        Indicator: $"shield:{rule.Id}",
                        PolicyCategory: rule.Category,
                        Reason: $"Runtime Shield [{rule.Title}] matched '{needle}' in {sourceLabel} (LAN bind advisory).",
                        Confidence: 0.70);
                }

                shouldBlock = string.Equals(rule.Action, "block", StringComparison.OrdinalIgnoreCase);
                return new LocalHeuristicMatch(
                    Indicator: $"shield:{rule.Id}",
                    PolicyCategory: rule.Category,
                    Reason: $"Runtime Shield [{rule.Title}] matched '{needle}' in {sourceLabel}.",
                    Confidence: string.Equals(rule.Severity, "critical", StringComparison.OrdinalIgnoreCase) ? 0.98 : 0.90);
            }
        }

        return null;
    }

    private static string NormalizeForShieldMatch(string input)
    {
        var nfkc = input.Normalize(NormalizationForm.FormKC);
        var sb = new StringBuilder(nfkc.Length);
        var prevSpace = false;
        foreach (var ch in nfkc)
        {
            if (ch is '\u200B' or '\u200C' or '\u200D' or '\u200E' or '\u200F' or '\u2060' or '\uFEFF' or '\u00AD')
            {
                continue;
            }

            if (char.IsWhiteSpace(ch) || ch == '\u00A0')
            {
                if (!prevSpace)
                {
                    sb.Append(' ');
                    prevSpace = true;
                }
                continue;
            }

            if (ch is >= '\u2010' and <= '\u2015' || ch == '\u2212' || ch == '\uFE58')
            {
                sb.Append('-');
                prevSpace = false;
                continue;
            }

            sb.Append(char.ToLowerInvariant(ch));
            prevSpace = false;
        }

        return sb.ToString();
    }

    public IReadOnlyList<string> GetRansomwareExtensions()
    {
        var list = new List<string>();
        foreach (var r in _rules)
        {
            if (string.Equals(r.Target, "ransomware_extension", StringComparison.OrdinalIgnoreCase))
            {
                list.AddRange(r.MatchExtensions);
            }
        }

        return list;
    }

    public IReadOnlyList<string> GetRansomwareNoteMarkers()
    {
        var list = new List<string>();
        foreach (var r in _rules)
        {
            if (string.Equals(r.Target, "ransomware_note", StringComparison.OrdinalIgnoreCase))
            {
                list.AddRange(r.MatchSubstrings);
            }
        }

        return list;
    }

    public IReadOnlyList<string> GetMaliciousBrowserExtensionIds()
    {
        var list = new List<string>();
        foreach (var r in _rules)
        {
            if (string.Equals(r.Target, "browser_extension", StringComparison.OrdinalIgnoreCase))
            {
                list.AddRange(r.MatchSubstrings);
            }
        }

        return list;
    }

    public IReadOnlyList<string> GetMaliciousIdeExtensionMarkers()
    {
        var list = new List<string>();
        foreach (var r in _rules)
        {
            if (string.Equals(r.Target, "ide_extension", StringComparison.OrdinalIgnoreCase))
            {
                list.AddRange(r.MatchSubstrings);
            }
        }

        return list;
    }

    public bool TryApplyVerifiedManifest(string rawJson, out int count)
    {
        return TryParseAndApply(rawJson, out count);
    }

    private const string EmbeddedManifestResourceName = "LockTier.Presentation.Resources.shields-manifest.json";

    private void TryLoadFromDisk()
    {
        try
        {
            if (!StorageSafety.IsReparsePointInPath(_cachePath) && File.Exists(_cachePath))
            {
                var info = new FileInfo(_cachePath);
                if (info.Length > MaxManifestBytes)
                {
                    return;
                }

                var raw = File.ReadAllText(_cachePath);
                if (TryParseAndApply(raw, out var count, rejectShieldRemoval: true))
                {
                    _statusSummary = $"{count} signed shields cached (verified)";
                }
            }
        }
        catch
        {
            // Ignore unreadable local cache; embedded signed baseline remains active.
        }
    }

    private static async Task<string?> ReadBoundedUtf8Async(Stream stream, int maxBytes, CancellationToken ct)
    {
        using var buffer = new MemoryStream(capacity: 32 * 1024);
        var chunk = new byte[16 * 1024];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (buffer.Length + read > maxBytes)
            {
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }

    private void TryLoadEmbeddedBaseline()
    {
        try
        {
            using var stream = typeof(RuntimeShieldsCatalog).Assembly
                .GetManifestResourceStream(EmbeddedManifestResourceName);
            if (stream is null) return;
            using var reader = new StreamReader(stream, Encoding.UTF8);
            var raw = reader.ReadToEnd();
            if (TryParseAndApply(raw, out var count))
            {
                _statusSummary = $"{count} embedded signed shields active (offline baseline)";
            }
        }
        catch
        {
            // Embedded fallback is best-effort.
        }
    }

    private bool TryParseAndApply(string rawJson, out int count, bool rejectShieldRemoval = false)
    {
        count = 0;
        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var root = doc.RootElement;

            var pubHex = root.TryGetProperty("public_key_hex", out var pkEl) ? pkEl.GetString() : null;
            var sigHex = root.TryGetProperty("signature_hex", out var sigEl) ? sigEl.GetString() : null;
            var expectedSha = root.TryGetProperty("payload_sha256", out var shaEl) ? shaEl.GetString() : null;
            var payloadB64 = root.TryGetProperty("payload_b64", out var pbEl) ? pbEl.GetString() : null;
            var p256SpkiB64 = root.TryGetProperty("p256_spki_b64", out var spkiEl) ? spkiEl.GetString() : null;
            var p256SigDerB64 = root.TryGetProperty("p256_sig_der_b64", out var p256SigEl) ? p256SigEl.GetString() : null;

            if (!string.Equals(pubHex, PinnedPublicKeyHex, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(p256SpkiB64, PinnedP256SpkiBase64, StringComparison.Ordinal) ||
                string.IsNullOrWhiteSpace(sigHex) || sigHex.Length != 128 ||
                string.IsNullOrWhiteSpace(expectedSha) || expectedSha.Length != 64 ||
                string.IsNullOrWhiteSpace(payloadB64) ||
                string.IsNullOrWhiteSpace(p256SigDerB64))
            {
                return false;
            }

            // 1. Decode exact signed canonical payload bytes and verify SHA-256 digest
            var payloadBytes = Convert.FromBase64String(payloadB64);
            var actualSha = Convert.ToHexStringLower(SHA256.HashData(payloadBytes));
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(actualSha),
                    Encoding.ASCII.GetBytes(expectedSha.ToLowerInvariant())))
            {
                return false;
            }

            // 2. Cryptographically verify ECDSA P-256 SHA-256 signature against pinned SPKI public key
            var spkiBytes = Convert.FromBase64String(PinnedP256SpkiBase64);
            var sigDerBytes = Convert.FromBase64String(p256SigDerB64);
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spkiBytes, out _);
            if (!ecdsa.VerifyData(payloadBytes, sigDerBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                return false;
            }

            // 3. Parse shield rules strictly from the cryptographically verified payloadBytes (prevents split-view tampering)
            using var payloadDoc = JsonDocument.Parse(payloadBytes);
            var shieldsEl = payloadDoc.RootElement;
            if (shieldsEl.ValueKind != JsonValueKind.Array)
            {
                return false;
            }

            var parsed = new List<RuntimeShieldRule>();
            foreach (var item in shieldsEl.EnumerateArray())
            {
                var id = item.TryGetProperty("id", out var idEl) ? idEl.GetString() : null;
                var title = item.TryGetProperty("title", out var tEl) ? tEl.GetString() : null;
                var cat = item.TryGetProperty("category", out var cEl) ? cEl.GetString() : "security:malware";
                var target = item.TryGetProperty("target", out var tgEl) ? tgEl.GetString() : null;
                var sev = item.TryGetProperty("severity", out var sEl) ? sEl.GetString() : "high";
                var action = item.TryGetProperty("action", out var aEl) ? aEl.GetString() : "flag";
                if (string.IsNullOrWhiteSpace(id) || string.IsNullOrWhiteSpace(target)) continue;

                var subs = ReadStringList(item, "match_substrings");
                var exts = ReadStringList(item, "match_extensions");
                var ports = ReadIntList(item, "match_ports");
                parsed.Add(new RuntimeShieldRule(
                    id!,
                    title ?? id!,
                    cat ?? "security:malware",
                    target!,
                    sev ?? "high",
                    action ?? "flag",
                    subs,
                    exts,
                    ports));
            }

            if (parsed.Count == 0) return false;

            // Anti-rollback: a refresh served by the relay must never drop a shield that is already
            // active. The v1 runtime-shields envelope has no signed monotonic sequence/timestamp
            // (only the payload is signed), so an on-path attacker can replay an older legitimately
            // signed manifest and re-open the IOCs newer shields covered. Refuse any downgrade that
            // removes an active shield id; the current verified rule set stays in place.
            if (rejectShieldRemoval && _rules.Count > 0)
            {
                var incomingIds = new HashSet<string>(parsed.Select(r => r.Id), StringComparer.OrdinalIgnoreCase);
                if (_rules.Any(active => !incomingIds.Contains(active.Id)))
                {
                    return false;
                }
            }

            _rules = parsed;
            count = parsed.Count;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static List<string> ReadStringList(JsonElement parent, string prop)
    {
        var list = new List<string>();
        if (parent.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.Array)
        {
            foreach (var v in el.EnumerateArray())
            {
                var s = v.GetString();
                if (!string.IsNullOrWhiteSpace(s))
                {
                    list.Add(s.ToLowerInvariant());
                }
            }
        }

        return list;
    }

    private static List<int> ReadIntList(JsonElement parent, string prop)
    {
        var list = new List<int>();
        if (parent.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.Array)
        {
            foreach (var v in el.EnumerateArray())
            {
                if (v.TryGetInt32(out var p) && p > 0 && p <= 65535)
                {
                    list.Add(p);
                }
            }
        }

        return list;
    }
}
