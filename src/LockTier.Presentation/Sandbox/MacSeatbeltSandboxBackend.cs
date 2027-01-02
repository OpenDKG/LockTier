// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace LockTier.Presentation.Sandbox;

/// <summary>
/// macOS OS-native sandbox backend using <c>/usr/bin/sandbox-exec</c> with dynamically generated
/// <c>0600</c> SBPL profiles enforcing <c>(deny default)</c>, minimal Mach/IPC allowlists,
/// read-only OS runtime allowlist (including Sonoma/Sequoia cryptexes), strict workspace-only
/// writes, credential-store denies (including <c>/System/Volumes/Data</c>), and zero-egress or
/// loopback-gateway TCP network rules.
/// </summary>
public sealed class MacSeatbeltSandboxBackend
{
    private const string DefaultSandboxExecPath = "/usr/bin/sandbox-exec";

    private static readonly string[] AllowedMachServices =
    [
        "com.apple.system.logger",
        "com.apple.system.opendirectoryd.libinfo",
        "com.apple.bsd.dirhelper",
        "com.apple.system.notification_center",
    ];

    private static readonly string[] ReadOnlyOsRuntimeSubpaths =
    [
        "/System/Library",
        "/System/Cryptexes",
        "/System/Volumes/Preboot/Cryptexes",
        "/private/preboot",
        "/usr",
        "/bin",
        "/sbin",
        "/Library/Frameworks",
        "/Library/Apple",
        "/Library/Preferences/Logging",
        "/opt/homebrew",
        "/private/var/db",
        "/private/var/db/dyld",
        "/private/var/db/timezone",
        "/private/etc",
        "/private/etc/ssl",
    ];

    private static readonly string[] ExecutableOsRuntimeSubpaths =
    [
        "/System/Library",
        "/System/Cryptexes",
        "/System/Volumes/Preboot/Cryptexes",
        "/private/preboot",
        "/usr",
        "/bin",
        "/sbin",
        "/Library/Frameworks",
        "/Library/Apple",
        "/opt/homebrew",
        "/private/var/db/dyld",
    ];

    private static readonly string[] ReadOnlyOsRuntimeLiterals =
    [
        "/",
        "/private/etc/localtime",
        "/dev/null",
        "/dev/urandom",
        "/dev/random",
        "/dev/zero",
        "/dev/tty",
        "/dev/autofs_nowait",
        "/dev/dtracehelper",
    ];

    private static readonly string[] SensitiveHomeRelativeSubpaths =
    [
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        "Library/Keychains",
        "Library/Application Support/Google/Chrome",
        "Library/Application Support/Microsoft Edge",
        "Library/Application Support/BraveSoftware",
        "Library/Application Support/Firefox",
        "Library/Safari",
    ];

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
    /// minimal explicit Mach/IPC allowlists, explicit read-only OS runtime allowlist (including
    /// Sonoma/Sequoia cryptexes), read/write access limited to <paramref name="policy"/>
    /// workspace and <paramref name="tempDirectory"/>, explicit denies on <c>$HOME</c>,
    /// <c>/System/Volumes/Data/$HOME</c>, and sensitive credential stores, and network isolation
    /// (<c>--net none</c> or localhost TCP gateway port pin).
    /// </summary>
    public static string BuildSeatbeltProfile(
        SandboxPolicy policy,
        string homeDirectory,
        string tempDirectory)
    {
        ArgumentNullException.ThrowIfNull(policy);

        var safeWorkspace = EscapeSbplString(policy.WorkspaceDirectory.TrimEnd('/'));
        var canonicalWorkspace = EscapeSbplString(CanonicalizeMacOsPath(policy.WorkspaceDirectory).TrimEnd('/'));
        var safeHome = EscapeSbplString(CanonicalizeMacOsPath(homeDirectory).TrimEnd('/'));
        var dataVolumeHome = safeHome.StartsWith("/System/Volumes/Data/", StringComparison.Ordinal)
            ? safeHome
            : EscapeSbplString("/System/Volumes/Data" + safeHome);
        var safeTemp = EscapeSbplString(tempDirectory.TrimEnd('/'));
        var canonicalTemp = EscapeSbplString(CanonicalizeMacOsPath(tempDirectory).TrimEnd('/'));

        var sb = new StringBuilder(4096);
        sb.AppendLine("(version 1)");
        sb.AppendLine("(deny default)");
        sb.AppendLine();
        sb.AppendLine(";; Process lifecycle & minimal POSIX/Mach runtime");
        sb.AppendLine("(allow process-exec)");
        sb.AppendLine("(allow process-fork)");
        sb.AppendLine("(allow process-info* (target self))");
        sb.AppendLine("(allow signal (target self))");
        sb.AppendLine("(allow sysctl-read)");
        sb.AppendLine("(allow mach-lookup");
        foreach (var svc in AllowedMachServices)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"    (global-name \"{svc}\")");
        }

        sb.AppendLine(")");
        sb.AppendLine("(allow ipc-posix-shm-read-data (ipc-posix-name \"apple.shm.notification_center\"))");
        sb.AppendLine(";; Scoped metadata/existence checks (OS runtime only — workspace/temp granted below after $HOME denies)");
        sb.AppendLine("(allow file-read-metadata file-test-existence");
        foreach (var path in ReadOnlyOsRuntimeSubpaths)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{path}\")");
        }

        foreach (var lit in ReadOnlyOsRuntimeLiterals)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"    (literal \"{lit}\")");
        }

        sb.AppendLine("    (literal \"/\") (literal \"/System\") (literal \"/System/Volumes\") (literal \"/System/Volumes/Data\") (literal \"/Users\") (literal \"/private\") (literal \"/tmp\") (literal \"/var\")");
        sb.AppendLine(")");
        sb.AppendLine("(allow file-ioctl (literal \"/dev/tty\") (literal \"/dev/dtracehelper\"))");
        sb.AppendLine();
        sb.AppendLine(";; Executable mapping scoped strictly to read-only OS runtime paths");
        sb.AppendLine("(allow file-map-executable");
        foreach (var path in ExecutableOsRuntimeSubpaths)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{path}\")");
        }

        sb.AppendLine(")");
        sb.AppendLine();
        sb.AppendLine(";; Default-deny reads with explicit read-only OS runtime allowlist (including cryptexes)");
        sb.AppendLine("(allow file-read*");
        foreach (var path in ReadOnlyOsRuntimeSubpaths)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{path}\")");
        }

        foreach (var lit in ReadOnlyOsRuntimeLiterals)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"    (literal \"{lit}\")");
        }

        sb.AppendLine(")");
        sb.AppendLine("(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\") (literal \"/dev/zero\"))");
        sb.AppendLine();
        sb.AppendLine(";; Defense-in-depth deny on /System/Volumes/Data before granting workspace/temp");
        sb.AppendLine("(deny file-read* (subpath \"/System/Volumes/Data\"))");
        sb.AppendLine("(deny file-map-executable (subpath \"/System/Volumes/Data\"))");
        sb.AppendLine();
        sb.AppendLine(";; Explicitly deny $HOME and /System/Volumes/Data$HOME before granting workspace/temp");
        sb.AppendLine("(deny file-read*");
        sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}\")");
        if (!string.Equals(dataVolumeHome, safeHome, StringComparison.Ordinal))
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{dataVolumeHome}\")");
        }

        sb.AppendLine(")");
        sb.AppendLine();
        sb.AppendLine(";; Read/write and metadata restricted strictly to workspace and dedicated temp directory");
        sb.AppendLine("(allow file-read* file-read-metadata file-test-existence");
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
        sb.AppendLine(";; Explicit defense-in-depth deny on sensitive credential stores, keychains, and browser profiles");
        AppendCredentialDenies(sb, "file-read*", safeHome, dataVolumeHome);
        AppendCredentialDenies(sb, "file-read-metadata", safeHome, dataVolumeHome);
        AppendCredentialDenies(sb, "file-test-existence", safeHome, dataVolumeHome);
        AppendCredentialDenies(sb, "file-write*", safeHome, dataVolumeHome);
        sb.AppendLine();
        sb.AppendLine(";; Network isolation");
        sb.AppendLine("(deny network*)");

        if (policy.NetworkMode == SandboxNetworkMode.Gateway)
        {
            if (policy.GatewayUri is null || policy.GatewayUri.Port is < 1 or > 65535)
            {
                throw new ArgumentException("A valid loopback GatewayUri is required when NetworkMode is Gateway.", nameof(policy));
            }

            var host = policy.GatewayUri.Host;
            var loopbackEndpoint = string.Equals(host, "::1", StringComparison.Ordinal) ||
                                   string.Equals(host, "[::1]", StringComparison.Ordinal)
                ? $"[::1]:{policy.GatewayUri.Port}"
                : $"127.0.0.1:{policy.GatewayUri.Port}";
            sb.AppendLine(CultureInfo.InvariantCulture, $"(allow network-outbound (remote tcp \"{loopbackEndpoint}\"))");
        }

        return sb.ToString();
    }

    private static void AppendCredentialDenies(
        StringBuilder sb,
        string operation,
        string safeHome,
        string dataVolumeHome)
    {
        sb.AppendLine(CultureInfo.InvariantCulture, $"(deny {operation}");
        foreach (var rel in SensitiveHomeRelativeSubpaths)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{safeHome}/{rel}\")");
            if (!string.Equals(dataVolumeHome, safeHome, StringComparison.Ordinal))
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"    (subpath \"{dataVolumeHome}/{rel}\")");
            }
        }

        sb.AppendLine(")");
    }

    internal static string CanonicalizeMacOsPath(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return path;
        }

        if (OperatingSystem.IsMacOS())
        {
            var resolved = TryRealPathMacOs(path);
            if (!string.IsNullOrEmpty(resolved))
            {
                return resolved;
            }
        }

        return CanonicalizeMacOsSystemPrefix(path);
    }

    private static string? TryRealPathMacOs(string path)
    {
        var ptr = IntPtr.Zero;
        try
        {
            var utf8Path = Encoding.UTF8.GetBytes(path + '\0');
            ptr = NativeRealPath(utf8Path, IntPtr.Zero);
            return ptr == IntPtr.Zero ? null : Marshal.PtrToStringUTF8(ptr);
        }
        catch
        {
            return null;
        }
        finally
        {
            if (ptr != IntPtr.Zero)
            {
                NativeFree(ptr);
            }
        }
    }

    [DllImport("libSystem.dylib", EntryPoint = "realpath", ExactSpelling = true)]
    private static extern IntPtr NativeRealPath(
        byte[] path,
        IntPtr resolvedPath);

    [DllImport("libSystem.dylib", EntryPoint = "free", ExactSpelling = true)]
    private static extern void NativeFree(IntPtr ptr);

    private static string CanonicalizeMacOsSystemPrefix(string path)
    {
        if (path.StartsWith("/var/", StringComparison.Ordinal) ||
            path.StartsWith("/tmp/", StringComparison.Ordinal) ||
            path.StartsWith("/etc/", StringComparison.Ordinal))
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

    internal static (string ProfileDir, string TempDir) AllocateIsolatedDirectories(string? baseTempPath = null)
    {
        var root = (string.IsNullOrWhiteSpace(baseTempPath) ? Path.GetTempPath() : baseTempPath).TrimEnd('/', '\\');
        var profileDir = $"{root}/locktier-sb-prof-{Guid.NewGuid():N}";
        var tempDir = $"{root}/locktier-sb-tmp-{Guid.NewGuid():N}";
        return (profileDir, tempDir);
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

        var (profileDir, tempDir) = AllocateIsolatedDirectories();
        var profilePath = Path.Combine(profileDir, "profile.sb");

        try
        {
            const UnixFileMode dirMode0700 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            Directory.CreateDirectory(profileDir, dirMode0700);
            Directory.CreateDirectory(tempDir, dirMode0700);

            var homeDir = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var profileContent = BuildSeatbeltProfile(policy, homeDir, tempDir);

            var streamOptions = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
            };
            await using (var fs = new FileStream(profilePath, streamOptions))
            await using (var writer = new StreamWriter(fs, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)))
            {
                await writer.WriteAsync(profileContent.AsMemory(), ct).ConfigureAwait(false);
            }

            sanitizedEnv["TMPDIR"] = tempDir;

            var psi = new ProcessStartInfo
            {
                FileName = sandboxExecPath,
                UseShellExecute = false,
                WorkingDirectory = policy.WorkspaceDirectory,
                RedirectStandardOutput = policy.CaptureOutput,
                RedirectStandardError = policy.CaptureOutput,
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

            Task<string>? stdoutTask = policy.CaptureOutput
                ? SandboxPolicyValidator.ReadBoundedStreamAsync(process.StandardOutput, ct: CancellationToken.None)
                : null;
            Task<string>? stderrTask = policy.CaptureOutput
                ? SandboxPolicyValidator.ReadBoundedStreamAsync(process.StandardError, ct: CancellationToken.None)
                : null;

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
            catch (OperationCanceledException)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch
                {
                }

                try
                {
                    using var drainCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    await process.WaitForExitAsync(drainCts.Token).ConfigureAwait(false);
                }
                catch
                {
                }

                if (ct.IsCancellationRequested)
                {
                    throw;
                }

                timedOut = true;
            }

            string? capturedStdout = null;
            string? capturedStderr = null;
            if (stdoutTask is not null && stderrTask is not null)
            {
                try
                {
                    capturedStdout = await stdoutTask.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                }

                try
                {
                    capturedStderr = await stderrTask.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None).ConfigureAwait(false);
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
                DurationMs: sw.ElapsedMilliseconds,
                StandardOutput: capturedStdout,
                StandardError: capturedStderr);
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
                if (Directory.Exists(profileDir))
                {
                    Directory.Delete(profileDir, recursive: true);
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
