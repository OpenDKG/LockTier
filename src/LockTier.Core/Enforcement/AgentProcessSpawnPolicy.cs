// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Core.Enforcement;

/// <summary>What to do with a process-creation event seen for an agent session.</summary>
public enum ProcessSpawnVerdict
{
    Allow,
    Record,
    Block,
}

/// <summary>A verdict plus the human-readable reason recorded with it.</summary>
public sealed record ProcessSpawnDecision(ProcessSpawnVerdict Verdict, string Reason);

/// <summary>One process-creation observation (fed later from ETW/WMI by the service).</summary>
public sealed record ProcessSpawnEvent(
    int ProcessId,
    int ParentProcessId,
    string ImagePath,
    string ParentImagePath,
    DateTimeOffset At)
{
    /// <summary>Optional OS start time of the child process (prevents PID recycling lineage poisoning).</summary>
    public DateTimeOffset? ProcessStartTimeUtc { get; init; }

    /// <summary>Optional OS start time of the parent process (prevents PID recycling lineage poisoning).</summary>
    public DateTimeOffset? ParentStartTimeUtc { get; init; }
}

/// <summary>
/// F-19 part B: decides what an agent child process means before the service records or stops it.
/// The policy is pure and testable; the ETW/WMI subscription and the optional termination live in
/// the service layer. A download/staging executable spawned by an agent is blocked; anything else
/// an agent spawns is recorded; unrelated children are ignored.
/// </summary>
public static class AgentProcessSpawnPolicy
{
    private static readonly string[] AgentNames =
    [
        "opencode", "openchamber", "claude", "codex", "cursor", "windsurf",
        "gemini", "cline", "copilot", "deepseek", "zcode",
    ];

    /// <summary>
    /// Executable names that collide with common non-AI tools (e.g. React Native's Hermes JS
    /// engine) and are only treated as agents when launched from an AI-agent directory context.
    /// </summary>
    private static readonly (string Name, string[] RequiredPathHints, string[] ExcludedPathHints)[] ContextGatedAgentNames =
    [
        (
            "hermes",
            ["hermes", "hermes-agent", ".hermes", "nous", "nousresearch", "agent-blackbox"],
            ["node_modules", "react-native", "hermesc", "hermes-engine", "pods", "gradle"]
        ),
    ];

    private static readonly string[] StagingRoots =
    [
        "\\downloads\\",
        "/downloads/",
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "\\users\\public\\",
        "c:\\temp\\",
        "/tmp/",
        "/var/tmp/",
        "/private/tmp/",
        "/dev/shm/",
    ];

    private static readonly string[] RiskyBinaries =
    [
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
        "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe",
        "python.exe", "node.exe", "reg.exe", "sc.exe", "schtasks.exe", "wmic.exe",
    ];

    private static readonly string[] ExecutableExtensions =
    [
        ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi", ".com", ".pif",
        ".hta", ".vbe", ".jse", ".wsf", ".wsh", ".lnk", ".jar", ".py", ".sh",
    ];

    /// <summary>
    /// Dedicated web/CMS/application server processes that must not spawn interactive shells,
    /// recon tools, or staging executables (ARTEX / Agentic Offensive Framework webshell defense).
    /// Includes IIS Express; generic node/dotnet/python dev runtimes remain excluded
    /// to prevent dev-workflow FPs (npm, Cursor, Claude Code, Vite legitimately spawn shells).
    /// </summary>
    private static readonly string[] WebServerParents =
    [
        "w3wp.exe", "w3wp",
        "nginx.exe", "nginx",
        "httpd.exe", "httpd",
        "apache2", "apache2.exe",
        "caddy.exe", "caddy", "iisexpress.exe", "iisexpress",
        "php-fpm", "php-cgi.exe", "php-cgi",
        "tomcat.exe", "tomcat", "tomcat9.exe", "tomcat10.exe",
        "uvicorn", "gunicorn",
    ];

    private static readonly string[] WebServerParentPrefixes =
    [
        "php-fpm",
        "tomcat",
        "uvicorn",
        "gunicorn",
    ];

    private static readonly string[] WebServerShellOrReconChildren =
    [
        "cmd.exe", "cmd",
        "powershell.exe", "powershell", "pwsh.exe", "pwsh",
        "sh", "bash", "zsh", "dash", "ash",
        "rundll32.exe", "rundll32", "svchost.exe", "svchost",
        "whoami.exe", "whoami",
        "net.exe", "net1.exe", "nltest.exe", "systeminfo.exe", "ipconfig.exe",
        "curl.exe", "curl", "wget.exe", "wget",
        "certutil.exe", "bitsadmin.exe", "mshta.exe", "wscript.exe", "cscript.exe",
        "nc", "ncat", "socat",
    ];

    /// <summary>
    /// R37: Extensionless interpreter / LOLBin child names (and versioned spellings such as
    /// python3.11, php8.2, ruby3.2) that Unix webshells use as indirect brokers. Non-Node
    /// webserver parents block Windows executable extensions, so these names must be matched
    /// explicitly or nginx/php-fpm/apache2/caddy can spawn them with an Allow verdict.
    /// </summary>
    private static readonly string[] WebServerShellOrReconChildPrefixes =
    [
        "python", "perl", "ruby", "node", "nodejs", "php", "lua", "awk", "gawk", "mawk",
        "busybox", "expect", "base64", "openssl",
    ];

    /// <summary>
    /// Evaluates one spawn. <paramref name="allowlist"/> holds exact image paths the operator has
    /// approved; those always pass.
    /// </summary>
    public static ProcessSpawnDecision Evaluate(
        ProcessSpawnEvent spawn,
        IReadOnlyCollection<string>? allowlist = null,
        bool parentInAgentLineage = false)
    {
        ArgumentNullException.ThrowIfNull(spawn);

        var image = Normalize(spawn.ImagePath);
        if (image.Length == 0)
        {
            return new ProcessSpawnDecision(ProcessSpawnVerdict.Allow, "no image path");
        }

        if (allowlist is not null)
        {
            foreach (var allowed in allowlist)
            {
                if (string.Equals(Normalize(allowed), image, StringComparison.OrdinalIgnoreCase))
                {
                    return new ProcessSpawnDecision(ProcessSpawnVerdict.Allow, "allowlisted image");
                }
            }
        }

        var parent = Normalize(spawn.ParentImagePath);
        var directAgentParent = parent.Length > 0 && IsAgent(parent);
        var fromAgent = directAgentParent || parentInAgentLineage;
        var staging = IsStaging(image);
        var executable = HasExecutableExtension(image) || (staging && IsUnixRooted(image));
        var name = FileName(image);

        if (parent.Length > 0 &&
            IsWebServerParent(parent) &&
            !(!staging && IsLegitimateWebServerChild(FileName(parent), name)) &&
            (IsWebServerShellOrReconChild(name) ||
             (executable && (staging || !IsNodeRuntimeParent(parent)))))
        {
            return new ProcessSpawnDecision(
                ProcessSpawnVerdict.Block,
                "ARTEX/AOF webshell guard: web server spawned a shell, recon, staging, broker, or arbitrary executable");
        }

        if (fromAgent && staging && executable && !IsLegitimateBuildOrTempToolChild(parent, image))
        {
            return new ProcessSpawnDecision(
                ProcessSpawnVerdict.Block,
                "agent spawned an executable from a download or staging folder");
        }

        if (fromAgent)
        {
            return new ProcessSpawnDecision(
                ProcessSpawnVerdict.Record,
                "agent process spawned a child process");
        }

        if (staging && executable)
        {
            return new ProcessSpawnDecision(
                ProcessSpawnVerdict.Record,
                "executable started from a download or staging folder");
        }

        if (Array.Exists(RiskyBinaries, binary => string.Equals(binary, name, StringComparison.OrdinalIgnoreCase)))
        {
            return new ProcessSpawnDecision(
                ProcessSpawnVerdict.Record,
                "risky binary started outside an agent session");
        }

        return new ProcessSpawnDecision(ProcessSpawnVerdict.Allow, "not agent-related");
    }

    /// <summary>
    /// True when <paramref name="path"/> names an AI coding agent executable (used by the
    /// process-spawn monitor to remember agent descendants across multi-hop chains).
    /// </summary>
    public static bool IsAgentImage(string? path)
    {
        var normalized = Normalize(path);
        return normalized.Length > 0 && IsAgent(normalized);
    }

    private static bool IsAgent(string parent)
    {
        var name = FileName(parent);
        if (name.Length == 0)
        {
            return false;
        }

        var stem = StripExecutableExtension(name);
        foreach (var agent in AgentNames)
        {
            if (MatchesAgentStem(stem, agent))
            {
                return true;
            }
        }

        foreach (var (agent, requiredHints, excludedHints) in ContextGatedAgentNames)
        {
            if (MatchesAgentStem(stem, agent) && HasAgentContextHint(parent, requiredHints, excludedHints))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesAgentStem(string stem, string agent) =>
        stem.Equals(agent, StringComparison.OrdinalIgnoreCase) ||
        stem.StartsWith(agent + "-", StringComparison.OrdinalIgnoreCase) ||
        stem.StartsWith(agent + "_", StringComparison.OrdinalIgnoreCase) ||
        stem.StartsWith(agent + ".", StringComparison.OrdinalIgnoreCase);

    private static bool HasAgentContextHint(string path, string[] requiredHints, string[] excludedHints)
    {
        var lastSep = path.LastIndexOfAny(['\\', '/']);
        if (lastSep <= 0)
        {
            return false;
        }

        var segments = path[..lastSep].Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var segment in segments)
        {
            foreach (var excluded in excludedHints)
            {
                if (string.Equals(segment, excluded, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }
        }

        foreach (var segment in segments)
        {
            foreach (var hint in requiredHints)
            {
                if (string.Equals(segment, hint, StringComparison.OrdinalIgnoreCase) ||
                    (hint.Length >= 6 && segment.Contains(hint, StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static string StripExecutableExtension(string fileName)
    {
        foreach (var ext in ExecutableExtensions)
        {
            if (fileName.EndsWith(ext, StringComparison.OrdinalIgnoreCase) && fileName.Length > ext.Length)
            {
                return fileName[..^ext.Length];
            }
        }

        return fileName;
    }

    private static bool IsLegitimateWebServerChild(string parentName, string childName)
    {
        if (parentName.Equals("iisexpress.exe", StringComparison.OrdinalIgnoreCase) ||
            parentName.Equals("iisexpress", StringComparison.OrdinalIgnoreCase) ||
            parentName.Equals("w3wp.exe", StringComparison.OrdinalIgnoreCase) ||
            parentName.Equals("w3wp", StringComparison.OrdinalIgnoreCase))
        {
            return childName.Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("dotnet", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("csc.exe", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("csc", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("vbcscompiler.exe", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("vbcscompiler", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("vbc.exe", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("vbc", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("aspnet_compiler.exe", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("aspnet_compiler", StringComparison.OrdinalIgnoreCase);
        }

        if (parentName.Equals("nginx.exe", StringComparison.OrdinalIgnoreCase) ||
            parentName.Equals("nginx", StringComparison.OrdinalIgnoreCase))
        {
            return childName.Equals("nginx.exe", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("nginx", StringComparison.OrdinalIgnoreCase) ||
                   childName.StartsWith("php-fpm", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("php-cgi", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("php-cgi.exe", StringComparison.OrdinalIgnoreCase);
        }

        if (parentName.Equals("apache2", StringComparison.OrdinalIgnoreCase) ||
            parentName.Equals("apache2.exe", StringComparison.OrdinalIgnoreCase) ||
            parentName.Equals("httpd", StringComparison.OrdinalIgnoreCase) ||
            parentName.Equals("httpd.exe", StringComparison.OrdinalIgnoreCase))
        {
            return childName.Equals("apache2", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("apache2.exe", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("httpd", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("httpd.exe", StringComparison.OrdinalIgnoreCase) ||
                   childName.StartsWith("php-fpm", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("php-cgi", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("php-cgi.exe", StringComparison.OrdinalIgnoreCase);
        }

        if (parentName.Equals("caddy.exe", StringComparison.OrdinalIgnoreCase) ||
            parentName.Equals("caddy", StringComparison.OrdinalIgnoreCase))
        {
            return childName.Equals("caddy.exe", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("caddy", StringComparison.OrdinalIgnoreCase);
        }

        if (MatchesVersionedPrefix(parentName, "tomcat"))
        {
            return childName.Equals("java", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("java.exe", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("javaw", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("javaw.exe", StringComparison.OrdinalIgnoreCase);
        }

        if (MatchesVersionedPrefix(parentName, "php-fpm"))
        {
            return childName.StartsWith("php-fpm", StringComparison.OrdinalIgnoreCase);
        }

        if (MatchesVersionedPrefix(parentName, "uvicorn") ||
            MatchesVersionedPrefix(parentName, "gunicorn"))
        {
            return childName.Equals("python", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("python.exe", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("python3", StringComparison.OrdinalIgnoreCase) ||
                   childName.Equals("python3.exe", StringComparison.OrdinalIgnoreCase) ||
                   childName.StartsWith("python3.", StringComparison.OrdinalIgnoreCase) ||
                   MatchesVersionedPrefix(childName, "uvicorn") ||
                   MatchesVersionedPrefix(childName, "gunicorn");
        }

        return false;
    }

    private static readonly string[] TempOnlyBuildRoots =
    [
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "c:\\temp\\",
        "/tmp/",
        "/var/tmp/",
        "/private/tmp/",
    ];

    private static readonly string[] NeverAllowedBuildRoots =
    [
        "\\downloads\\",
        "/downloads/",
        "\\users\\public\\",
        "/dev/shm/",
    ];

    private static bool IsLegitimateBuildOrTempToolChild(string parent, string image)
    {
        if (string.IsNullOrEmpty(image))
        {
            return false;
        }

        // Never exempt Downloads, Public, or /dev/shm even if a build-like folder name is forged inside them.
        if (Array.Exists(NeverAllowedBuildRoots, blocked => image.Contains(blocked, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        // Strictly require an OS temp directory root.
        if (!Array.Exists(TempOnlyBuildRoots, tempRoot => image.Contains(tempRoot, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        var parentName = parent.Length > 0 ? FileName(parent) : string.Empty;
        var childName = FileName(image);

        // 1. Go compiler temp build artifacts (`go-build*`)
        if ((parentName.Equals("go", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("go.exe", StringComparison.OrdinalIgnoreCase)) &&
            (image.Contains("\\go-build", StringComparison.OrdinalIgnoreCase) ||
             image.Contains("/go-build", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        // 2. Python pip / uv isolated build environments (`pip-build-env-*`, `uv-*`)
        if ((parentName.Equals("pip", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("pip3", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("pip.exe", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("python", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("python3", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("python.exe", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("uv", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("uv.exe", StringComparison.OrdinalIgnoreCase)) &&
            (image.Contains("\\pip-build-env-", StringComparison.OrdinalIgnoreCase) ||
             image.Contains("/pip-build-env-", StringComparison.OrdinalIgnoreCase) ||
             image.Contains("\\uv-", StringComparison.OrdinalIgnoreCase) ||
             image.Contains("/uv-", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        // 3. .NET / MSBuild temp exec wrappers (`tmp*.exec.cmd`) and single-file extraction cache (`.net/*`)
        if ((parentName.Equals("dotnet", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("msbuild", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("msbuild.exe", StringComparison.OrdinalIgnoreCase)) &&
            ((childName.StartsWith("tmp", StringComparison.OrdinalIgnoreCase) &&
              childName.EndsWith(".exec.cmd", StringComparison.OrdinalIgnoreCase)) ||
             image.Contains("\\.net\\", StringComparison.OrdinalIgnoreCase) ||
             image.Contains("/.net/", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        // 4. CMake / Autoconf / Cargo temp compiler probes & build scripts (`CMakeTmp`, `conftest`, `cargo-*`)
        if ((parentName.Equals("cmake", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("cmake.exe", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("cargo", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("cargo.exe", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("rustc", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("rustc.exe", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("sh", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("bash", StringComparison.OrdinalIgnoreCase) ||
             parentName.Equals("make", StringComparison.OrdinalIgnoreCase)) &&
            (image.Contains("\\cmaketmp\\", StringComparison.OrdinalIgnoreCase) ||
             image.Contains("/cmaketmp/", StringComparison.OrdinalIgnoreCase) ||
             image.Contains("\\conftest", StringComparison.OrdinalIgnoreCase) ||
             image.Contains("/conftest", StringComparison.OrdinalIgnoreCase) ||
             image.Contains("\\cargo-", StringComparison.OrdinalIgnoreCase) ||
             image.Contains("/cargo-", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    private static bool IsUnixRooted(string image) =>
        image.Length > 0 && image[0] == '/';

    private static bool IsStaging(string image) =>
        Array.Exists(StagingRoots, root => image.Contains(root, StringComparison.OrdinalIgnoreCase));

    private static bool HasExecutableExtension(string image) =>
        Array.Exists(ExecutableExtensions, extension => image.EndsWith(extension, StringComparison.OrdinalIgnoreCase));

    private static bool IsWebServerParent(string parent)
    {
        var parentName = FileName(parent);
        return Array.Exists(WebServerParents, server => string.Equals(server, parentName, StringComparison.OrdinalIgnoreCase)) ||
               Array.Exists(WebServerParentPrefixes, prefix => MatchesVersionedPrefix(parentName, prefix));
    }

    private static bool MatchesVersionedPrefix(string name, string prefix)
    {
        if (!name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (name.Length == prefix.Length)
        {
            return true;
        }

        var next = name[prefix.Length];
        return char.IsAsciiDigit(next) || next is '.' or '-' or '_';
    }

    private static bool IsWebServerShellOrReconChild(string childName) =>
        Array.Exists(WebServerShellOrReconChildren, child => string.Equals(child, childName, StringComparison.OrdinalIgnoreCase)) ||
        Array.Exists(WebServerShellOrReconChildPrefixes, prefix => childName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));

    private static bool IsNodeRuntimeParent(string parent)
    {
        var parentName = FileName(parent);
        return string.Equals(parentName, "node.exe", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(parentName, "node", StringComparison.OrdinalIgnoreCase);
    }

    private static string FileName(string path)
    {
        var index = path.LastIndexOfAny(['\\', '/']);
        return index < 0 ? path : path[(index + 1)..];
    }

    private static string Normalize(string? path)
    {
        var raw = (path ?? string.Empty).Trim().Trim('"', '\'');
        if (raw.Length == 0)
        {
            return string.Empty;
        }

        var isUnixRooted = raw.StartsWith('/') && !raw.StartsWith("//", StringComparison.Ordinal);
        string resolved;
        if (isUnixRooted)
        {
            resolved = (!OperatingSystem.IsWindows() ? TryResolveRealPath(raw) : null) ?? raw;
            var unixParts = resolved.Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries);
            var unixStack = new List<string>(unixParts.Length);
            foreach (var part in unixParts)
            {
                if (part == ".")
                {
                    continue;
                }

                if (part == "..")
                {
                    if (unixStack.Count > 0)
                    {
                        unixStack.RemoveAt(unixStack.Count - 1);
                    }

                    continue;
                }

                unixStack.Add(part);
            }

            return "/" + string.Join('/', unixStack);
        }

        raw = StripExtendedPrefix(raw.Replace('/', '\\'));
        var isWindowsRooted = raw.StartsWith(@"\\", StringComparison.Ordinal) ||
                              (raw.Length >= 2 && char.IsAsciiLetter(raw[0]) && raw[1] == ':');
        resolved = (OperatingSystem.IsWindows() || !isWindowsRooted ? TryResolveRealPath(raw) : null) ?? raw;
        resolved = StripExtendedPrefix(resolved.Replace('/', '\\'));

        var isUnc = resolved.StartsWith(@"\\", StringComparison.Ordinal);
        var body = isUnc ? resolved[2..] : resolved;
        var driveEnd = !isUnc && body.Length >= 2 && char.IsAsciiLetter(body[0]) && body[1] == ':' ? 1 : 0;
        var parts = body.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var stack = new List<string>(parts.Length);
        for (var index = 0; index < parts.Length; index++)
        {
            var part = parts[index];
            if (part == ".")
            {
                continue;
            }

            if (part == "..")
            {
                if (stack.Count > driveEnd)
                {
                    stack.RemoveAt(stack.Count - 1);
                }

                continue;
            }

            if (!(driveEnd == 1 && index == 0))
            {
                // Win32 strips trailing dots/spaces per component, and NTFS streams ("::$DATA",
                // ":stream") alias the same file; both must not hide a staging path or extension.
                part = part.TrimEnd('.', ' ');
                var colon = part.IndexOf(':', StringComparison.Ordinal);
                if (colon >= 0)
                {
                    part = part[..colon];
                }
            }

            if (part.Length > 0)
            {
                stack.Add(part);
            }
        }

        var joined = string.Join('\\', stack);
        return isUnc ? @"\\" + joined : joined;
    }

    private static string StripExtendedPrefix(string value)
    {
        if (value.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + value[8..];
        }

        if (value.StartsWith(@"\\?\", StringComparison.Ordinal) || value.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return value[4..];
        }

        return value;
    }

    private static string? TryResolveRealPath(string raw)
    {
        try
        {
            var full = Path.GetFullPath(raw);
            var resolvedAncestors = ResolveAncestorLinks(full);

            if (File.Exists(full))
            {
                var file = new FileInfo(raw);
                var target = file.ResolveLinkTarget(returnFinalTarget: true);
                return target?.FullName ?? resolvedAncestors;
            }

            if (Directory.Exists(full))
            {
                var directory = new DirectoryInfo(raw);
                var target = directory.ResolveLinkTarget(returnFinalTarget: true);
                return target?.FullName ?? resolvedAncestors;
            }

            var parent = Path.GetDirectoryName(full);
            var name = Path.GetFileName(full);
            if (!string.IsNullOrEmpty(parent) && !string.IsNullOrEmpty(name) && Directory.Exists(parent))
            {
                return resolvedAncestors;
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
        }

        return null;
    }

    /// <summary>
    /// Resolves junction/symlink reparse points on every directory component of an absolute path,
    /// not only when the leaf file is missing or itself a symlink.
    /// </summary>
    private static string ResolveAncestorLinks(string fullPath)
    {
        var root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root))
        {
            return fullPath;
        }

        var relative = fullPath[root.Length..];
        var parts = relative.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        var current = root;
        for (var index = 0; index < parts.Length; index++)
        {
            var next = Path.Combine(current, parts[index]);
            if (Directory.Exists(next))
            {
                var info = new DirectoryInfo(next);
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    var target = info.ResolveLinkTarget(returnFinalTarget: true);
                    if (target is not null)
                    {
                        current = target.FullName;
                        continue;
                    }
                }
            }

            current = next;
        }

        return current;
    }
}
