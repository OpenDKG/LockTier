// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace LockTier.Presentation.Sandbox;

/// <summary>
/// macOS OS-native sandbox backend using <c>/usr/bin/sandbox-exec</c> with dynamically generated
/// <c>0600</c> SBPL profiles enforcing <c>(deny default)</c>, strict workspace-only writes,
/// credential-store denies, and zero-egress or loopback-gateway-pinned network rules.
/// </summary>
public sealed class MacSeatbeltSandboxBackend
{
    private const string DefaultSandboxExecPath = "/usr/bin/sandbox-exec";

    /// <summary>
    /// Validates and escapes a string literal for inclusion inside an SBPL double-quoted string.
    /// Rejects NULs, quotes, backslashes, newlines, parentheses, semicolons, and control characters
    /// to guarantee zero SBPL profile injection.
    /// </summary>
    public static string EscapeSbplString(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            throw new ArgumentException("SBPL string literal cannot be null or empty.", nameof(value));
        }

        foreach (var ch in value)
        {
            if (ch == '\0' ||
                ch == '"' ||
                ch == '\\' ||
                ch == '\r' ||
                ch == '\n' ||
                ch == '(' ||
                ch == ')' ||
                ch == ';' ||
                char.IsControl(ch))
            {
                throw new ArgumentException(
                    $"Disallowed character (U+{(int)ch:X4}) in SBPL profile string.",
                    nameof(value));
            }
        }

        return value;
    }

    /// <summary>
    /// Generates a strict macOS Seatbelt (SBPL) profile enforcing <c>(deny default)</c>,
    /// read-only OS runtime access, read/write access limited to <paramref name="policy"/>
    /// workspace and <paramref name="tempDirectory"/>, explicit denies on sensitive credential
    /// stores, and network isolation (<c>--net none</c> or localhost gateway port pin).
    /// </summary>
    public static string BuildSeatbeltProfile(
        SandboxPolicy policy,
        string homeDirectory,
        string tempDirectory)
    {
        ArgumentNullException.ThrowIfNull(policy);

        var safeWorkspace = EscapeSbplString(policy.WorkspaceDirectory.TrimEnd('/'));
        var safeHome = EscapeSbplString(homeDirectory.TrimEnd('/'));
        var safeTemp = EscapeSbplString(tempDirectory.TrimEnd('/'));
        var canonicalWorkspace = CanonicalizeMacOsSystemPrefix(safeWorkspace);
        var canonicalTemp = CanonicalizeMacOsSystemPrefix(safeTemp);

        var sb = new StringBuilder(2048);
        sb.AppendLine("(version 1)");
        sb.AppendLine("(deny default)");
        sb.AppendLine();
        sb.AppendLine(";; Process lifecycle & basic POSIX/Mach runtime");
        sb.AppendLine("(allow process-exec)");
        sb.AppendLine("(allow process-fork)");
        sb.AppendLine("(allow process-info* (target self))");
        sb.AppendLine("(allow signal (target self))");
        sb.AppendLine("(allow sysctl-read)");
        sb.AppendLine("(allow mach-lookup)");
        sb.AppendLine("(allow ipc-posix-shm-read-data)");
        sb.AppendLine("(allow file-read-metadata)");
        sb.AppendLine("(allow file-ioctl (literal \"/dev/tty\") (literal \"/dev/dtracehelper\"))");
        sb.AppendLine();
        sb.AppendLine(";; Read-only OS libraries, dyld, executables, and TLS trust stores");
        sb.AppendLine("(allow file-read*");
        sb.AppendLine("    (subpath \"/System\")");
        sb.AppendLine("    (subpath \"/usr/lib\")");
        sb.AppendLine("    (subpath \"/usr/bin\")");
        sb.AppendLine("    (subpath \"/usr/share\")");
        sb.AppendLine("    (subpath \"/usr/local\")");
        sb.AppendLine("    (subpath \"/opt/homebrew\")");
        sb.AppendLine("    (subpath \"/bin\")");
        sb.AppendLine("    (subpath \"/sbin\")");
        sb.AppendLine("    (subpath \"/Library/Frameworks\")");
        sb.AppendLine("    (subpath \"/private/var/db/dyld\")");
        sb.AppendLine("    (subpath \"/private/var/db/timezone\")");
        sb.AppendLine("    (subpath \"/private/etc/ssl\")");
        sb.AppendLine("    (literal \"/dev/null\")");
        sb.AppendLine("    (literal \"/dev/urandom\")");
        sb.AppendLine("    (literal \"/dev/random\")");
        sb.AppendLine("    (literal \"/dev/zero\")");
        sb.AppendLine("    (literal \"/dev/tty\")");
        sb.AppendLine("    (literal \"/dev/autofs_nowait\")");
        sb.AppendLine("    (literal \"/dev/dtracehelper\"))");
        sb.AppendLine("(allow file-map-executable");
        sb.AppendLine("    (subpath \"/System\")");
        sb.AppendLine("    (subpath \"/usr/lib\")");
        sb.AppendLine("    (subpath \"/usr/bin\")");
        sb.AppendLine("    (subpath \"/usr/local\")");
        sb.AppendLine("    (subpath \"/opt/homebrew\")");
        sb.AppendLine("    (subpath \"/bin\")");
        sb.AppendLine("    (subpath \"/sbin\")");
        sb.AppendLine("    (subpath \"/Library/Frameworks\")");
        sb.AppendLine("    (subpath \"/private/var/db/dyld\"))");
        sb.AppendLine("(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\"))");
        sb.AppendLine();
        sb.AppendLine(";; Read/write restricted strictly to workspace and dedicated temp directory");
        sb.AppendLine("(allow file-read*");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeWorkspace}\")");
        if (!string.Equals(canonicalWorkspace, safeWorkspace, StringComparison.Ordinal))
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{canonicalWorkspace}\")");
        }

        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeTemp}\")");
        if (!string.Equals(canonicalTemp, safeTemp, StringComparison.Ordinal))
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{canonicalTemp}\")");
        }

        sb.AppendLine(")");
        sb.AppendLine("(allow file-write*");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeWorkspace}\")");
        if (!string.Equals(canonicalWorkspace, safeWorkspace, StringComparison.Ordinal))
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{canonicalWorkspace}\")");
        }

        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeTemp}\")");
        if (!string.Equals(canonicalTemp, safeTemp, StringComparison.Ordinal))
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{canonicalTemp}\")");
        }

        sb.AppendLine(")");
        sb.AppendLine();
        sb.AppendLine(";; Explicit deny on sensitive credential stores, keychains, and browser profiles");
        sb.AppendLine("(deny file-read*");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/.ssh\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/.aws\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/.gnupg\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/.kube\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/Library/Keychains\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/Library/Application Support/Google/Chrome\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/Library/Application Support/Microsoft Edge\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/Library/Application Support/BraveSoftware\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/Library/Application Support/Firefox\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/Library/Safari\"))");
        sb.AppendLine("(deny file-write*");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/.ssh\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/.aws\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/.gnupg\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/.kube\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/Library/Keychains\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/Library/Application Support/Google/Chrome\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/Library/Application Support/Microsoft Edge\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/Library/Application Support/BraveSoftware\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/Library/Application Support/Firefox\")");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/Library/Safari\"))");
        sb.AppendLine();
        sb.AppendLine(";; Network isolation");
        sb.AppendLine("(deny network*)");

        if (policy.NetworkMode == SandboxNetworkMode.Gateway)
        {
            if (policy.GatewayUri is null || policy.GatewayUri.Port is < 1 or > 65535)
            {
                throw new ArgumentException("A valid loopback GatewayUri is required when NetworkMode is Gateway.", nameof(policy));
            }

            sb.AppendLine(CultureInfo.InvariantCulture, $"(allow network-outbound (remote ip \"localhost:{policy.GatewayUri.Port}\"))");
        }

        return sb.ToString();
    }

    private static string CanonicalizeMacOsSystemPrefix(string path)
    {
        if (path.StartsWith("/var/", StringComparison.Ordinal))
        {
            return "/private" + path;
        }

        if (path.StartsWith("/tmp/", StringComparison.Ordinal))
        {
            return "/private" + path;
        }

        return path;
    }

    /// <summary>Probes macOS Seatbelt (<c>/usr/bin/sandbox-exec</c>) availability.</summary>
    public SandboxCapabilityReport ProbeCapabilities(string? sandboxExecPathOverride = null)
    {
        var path = sandboxExecPathOverride ?? DefaultSandboxExecPath;
        var available = OperatingSystem.IsMacOS() && File.Exists(path);

        if (!available)
        {
            return new SandboxCapabilityReport(
                Platform: "macos",
                SandboxAvailable: false,
                PrimaryPrimitive: "none",
                IsolationTier: "Unavailable",
                SupportsNetworkNone: false,
                SupportsNetworkGateway: false,
                Details: [$"macOS Seatbelt binary '{path}' is not available on this host."],
                Remediation: "Ensure /usr/bin/sandbox-exec is present on macOS.");
        }

        return new SandboxCapabilityReport(
            Platform: "macos",
            SandboxAvailable: true,
            PrimaryPrimitive: "sandbox-exec",
            IsolationTier: "MacOsSeatbelt",
            SupportsNetworkNone: true,
            SupportsNetworkGateway: true,
            Details:
            [
                $"Seatbelt executable: {path}",
                "Policy: (deny default), workspace + dedicated temp RW, credential stores denied",
                "Network: (deny network*) or localhost:<port> gateway pin",
            ],
            Remediation: null);
    }

    /// <summary>Executes <paramref name="policy"/> under macOS <c>sandbox-exec</c>, failing closed if unavailable.</summary>
    public async Task<SandboxExecutionResult> ExecuteAsync(
        SandboxPolicy policy,
        IDictionary<string, string> sanitizedEnv,
        string? sandboxExecPathOverride = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(sanitizedEnv);

        var sw = Stopwatch.StartNew();
        var netLabel = policy.NetworkMode == SandboxNetworkMode.Gateway ? "gateway" : "none";
        var sandboxExecPath = sandboxExecPathOverride ?? DefaultSandboxExecPath;

        if (!OperatingSystem.IsMacOS() || !File.Exists(sandboxExecPath))
        {
            return new SandboxExecutionResult(
                ExitCode: SandboxPolicyValidator.FailClosedExitCode,
                Sandboxed: false,
                FailedClosed: true,
                TimedOut: false,
                Platform: "macos",
                IsolationTier: "Unavailable",
                WorkspaceDirectory: policy.WorkspaceDirectory,
                NetworkMode: netLabel,
                ErrorMessage: $"Refusing to execute unsandboxed: '{sandboxExecPath}' is unavailable on this host.",
                Remediation: "Run on macOS with /usr/bin/sandbox-exec available.",
                ChildProcessId: null,
                DurationMs: sw.ElapsedMilliseconds);
        }

        var tempDir = Path.Combine(Path.GetTempPath(), $"locktier-sb-{Guid.NewGuid():N}");
        var profilePath = Path.Combine(tempDir, "profile.sb");

        try
        {
            Directory.CreateDirectory(tempDir);
            File.SetUnixFileMode(tempDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            var homeDir = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var profileContent = BuildSeatbeltProfile(policy, homeDir, tempDir);

            await File.WriteAllTextAsync(profilePath, profileContent, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), ct)
                .ConfigureAwait(false);
            File.SetUnixFileMode(profilePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);

            sanitizedEnv["TMPDIR"] = tempDir;

            var psi = new ProcessStartInfo
            {
                FileName = sandboxExecPath,
                UseShellExecute = false,
                WorkingDirectory = policy.WorkspaceDirectory,
            };

            psi.ArgumentList.Add("-f");
            psi.ArgumentList.Add(profilePath);
            psi.ArgumentList.Add("--");
            psi.ArgumentList.Add(policy.Command);
            foreach (var arg in policy.Arguments)
            {
                psi.ArgumentList.Add(arg);
            }

            psi.Environment.Clear();
            foreach (var kvp in sanitizedEnv)
            {
                psi.Environment[kvp.Key] = kvp.Value;
            }

            using var process = Process.Start(psi);
            if (process is null)
            {
                return new SandboxExecutionResult(
                    ExitCode: SandboxPolicyValidator.FailClosedExitCode,
                    Sandboxed: false,
                    FailedClosed: true,
                    TimedOut: false,
                    Platform: "macos",
                    IsolationTier: "Unavailable",
                    WorkspaceDirectory: policy.WorkspaceDirectory,
                    NetworkMode: netLabel,
                    ErrorMessage: "Failed to start /usr/bin/sandbox-exec process.",
                    Remediation: "Verify macOS Seatbelt availability and permissions.",
                    ChildProcessId: null,
                    DurationMs: sw.ElapsedMilliseconds);
            }

            var pid = process.Id;
            var timedOut = false;

            using var linkedCts = policy.Timeout.HasValue && policy.Timeout.Value > TimeSpan.Zero
                ? CancellationTokenSource.CreateLinkedTokenSource(ct)
                : null;
            if (linkedCts is not null && policy.Timeout.HasValue)
            {
                linkedCts.CancelAfter(policy.Timeout.Value);
            }

            try
            {
                await process.WaitForExitAsync(linkedCts?.Token ?? ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                timedOut = true;
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch
                {
                }
            }

            var exitCode = timedOut ? SandboxPolicyValidator.TimeoutExitCode : process.ExitCode;
            return new SandboxExecutionResult(
                ExitCode: exitCode,
                Sandboxed: true,
                FailedClosed: false,
                TimedOut: timedOut,
                Platform: "macos",
                IsolationTier: "MacOsSeatbelt",
                WorkspaceDirectory: policy.WorkspaceDirectory,
                NetworkMode: netLabel,
                ErrorMessage: timedOut ? $"Sandboxed command exceeded timeout of {policy.Timeout?.TotalSeconds:0}s." : null,
                Remediation: null,
                ChildProcessId: pid,
                DurationMs: sw.ElapsedMilliseconds);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new SandboxExecutionResult(
                ExitCode: SandboxPolicyValidator.FailClosedExitCode,
                Sandboxed: false,
                FailedClosed: true,
                TimedOut: false,
                Platform: "macos",
                IsolationTier: "Unavailable",
                WorkspaceDirectory: policy.WorkspaceDirectory,
                NetworkMode: netLabel,
                ErrorMessage: $"macOS Seatbelt execution failed: {ex.Message}",
                Remediation: "Check workspace path characters and Seatbelt permissions.",
                ChildProcessId: null,
                DurationMs: sw.ElapsedMilliseconds);
        }
        finally
        {
            try
            {
                if (File.Exists(profilePath))
                {
                    File.Delete(profilePath);
                }
            }
            catch
            {
            }

            try
            {
                if (Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, recursive: true);
                }
            }
            catch
            {
            }
        }
    }
}
