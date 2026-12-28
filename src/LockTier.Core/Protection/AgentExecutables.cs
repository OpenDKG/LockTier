// SPDX-License-Identifier: GPL-3.0-or-later
namespace LockTier.Core.Protection;

/// <summary>
/// Executables that host local coding agents. The list is intentionally narrow: it decides which
/// pending connections are surfaced first and which paths the agent lockdown can cover.
/// </summary>
public static class AgentExecutables
{
    private static readonly string[] Names =
    [
        "opencode",
        "opencode-cli",
        "openchamber",
        "codex",
        "claude",
        "cursor",
        "copilot",
        "gemini",
        "aider",
        "cline",
        "windsurf",
        "zcode",
        "deepseek",
        "qwen",
        "antigravity",
        "t3code",
        "t3-code",
    ];

    /// <summary>
    /// Executable names that collide with common non-AI CLI tools (e.g. pressly/goose DB
    /// migrations, Debian dsh, React Native hermes JS engine, generic continue scripts).
    /// Only treated as coding agents when located under an AI-agent directory context.
    /// </summary>
    private static readonly (string Name, string[] RequiredPathHints)[] ContextRequiredNames =
    [
        ("goose", ["block", ".goose", "goose-cli", "goose-agent", "goose-desktop", "agent-blackbox"]),
        ("dsh", ["deepseek", ".deepseek", "dsh-agent", "deepseek-cli", "agent-blackbox"]),
        ("hermes", ["hermes-agent", ".hermes", "nous", "nousresearch", "agent-blackbox"]),
        ("continue", [".continue", "continuedev", "continue-dev", "continue.dev", "agent-blackbox"]),
    ];

    private static readonly string[] PathHintSegments =
    [
        "opencode-cli",
        "openchamber",
        ".codex",
        ".claude",
        "agent-blackbox",
    ];

    public static bool IsAgentPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        // Native separators only (upstream behaviour): off Windows a backslash is part of a file
        // name, so a Windows-style path is not an agent executable on Linux/macOS.
        var name = System.IO.Path.GetFileNameWithoutExtension(path);
        if (name.Length > 0)
        {
            if (Names.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                return true;
            }

            foreach (var (ambiguousName, requiredHints) in ContextRequiredNames)
            {
                if (string.Equals(name, ambiguousName, StringComparison.OrdinalIgnoreCase))
                {
                    return HasAgentPathContext(path, requiredHints);
                }
            }
        }

        return HasPathHintSegment(path);
    }

    private static bool HasPathHintSegment(string path)
    {
        var separators = OperatingSystem.IsWindows() ? new[] { '\\', '/' } : new[] { '/' };
        var lastSep = path.LastIndexOfAny(separators);
        if (lastSep <= 0)
        {
            return false;
        }

        var segments = path[..lastSep].Split(separators, StringSplitOptions.RemoveEmptyEntries);
        foreach (var segment in segments)
        {
            if (PathHintSegments.Contains(segment, StringComparer.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasAgentPathContext(string path, string[] requiredHints)
    {
        var separators = OperatingSystem.IsWindows() ? new[] { '\\', '/' } : new[] { '/' };
        var lastSep = path.LastIndexOfAny(separators);
        if (lastSep <= 0)
        {
            return false;
        }

        var directory = path[..lastSep];
        var segments = directory.Split(separators, StringSplitOptions.RemoveEmptyEntries);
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
}
