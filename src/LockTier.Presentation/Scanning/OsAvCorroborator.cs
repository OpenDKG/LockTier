// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Text.RegularExpressions;
using LockTier.Contracts;
using LockTier.Core.RuntimeGuards;

namespace LockTier.Presentation.Scanning;

/// <summary>
/// Read-only native OS antivirus corroborator:
/// - Windows: Microsoft Defender <c>MpCmdRun.exe -Scan -ScanType 3 -DisableRemediation -File &lt;path&gt;</c>
/// - Linux / macOS: optional local <c>clamscan --no-summary &lt;path&gt;</c>
/// Uses direct ProcessStartInfo.ArgumentList (never shell execution) and validates paths against symlinks/traversal.
/// </summary>
public sealed class OsAvCorroborator
{
    public delegate Task<(int ExitCode, string StdOut, string StdErr)> ProcessRunner(
        string executablePath,
        IReadOnlyList<string> arguments,
        CancellationToken ct);

    private static readonly Regex DefenderThreatRx = new(
        @"Threat\s*:\s*(?<name>[^\r\n]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private static readonly Regex ClamThreatRx = new(
        @":\s*(?<name>[^\r\n]+?)\s+FOUND\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    private readonly ProcessRunner _runner;
    private readonly Func<string?> _defenderPathResolver;
    private readonly Func<string?> _clamPathResolver;

    public OsAvCorroborator(
        ProcessRunner? runner = null,
        Func<string?>? defenderPathResolver = null,
        Func<string?>? clamPathResolver = null)
    {
        _runner = runner ?? RunProcessDirectAsync;
        _defenderPathResolver = defenderPathResolver ?? ResolveWindowsDefenderPath;
        _clamPathResolver = clamPathResolver ?? ResolveClamScanPath;
    }

    public async Task<OsAvResult> ScanFileAsync(string filePath, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) ||
            RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(filePath) ||
            !Path.IsPathFullyQualified(filePath))
        {
            return new OsAvResult(false, false, "OS AV", null, "Skipped (invalid or inaccessible local file path).");
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(filePath);
        }
        catch (Exception)
        {
            return new OsAvResult(false, false, "OS AV", null, "Skipped (invalid or inaccessible local file path).");
        }

        if (RuntimeGuardFileSafety.IsDisallowedUncOrDevicePath(fullPath) ||
            !Path.IsPathFullyQualified(fullPath) ||
            PathSafety.IsReparsePointInPath(fullPath) ||
            !File.Exists(fullPath))
        {
            return new OsAvResult(false, false, "OS AV", null, "Skipped (invalid or inaccessible local file path).");
        }

        if (OperatingSystem.IsWindows())
        {
            var mpCmdRun = _defenderPathResolver();
            if (string.IsNullOrWhiteSpace(mpCmdRun))
            {
                return new OsAvResult(false, false, "Windows Defender", null, "Windows Defender CLI (MpCmdRun.exe) not available.");
            }

            try
            {
                var (exitCode, stdout, _) = await _runner(
                    mpCmdRun,
                    ["-Scan", "-ScanType", "3", "-DisableRemediation", "-File", fullPath],
                    ct).ConfigureAwait(false);

                if (exitCode == 2)
                {
                    var match = DefenderThreatRx.Match(stdout ?? string.Empty);
                    if (match.Success)
                    {
                        var threat = match.Groups["name"].Value.Trim();
                        if (!string.IsNullOrWhiteSpace(threat))
                        {
                            return new OsAvResult(true, true, "Windows Defender", threat, $"Windows Defender detected: {threat}");
                        }
                    }

                    // MpCmdRun.exe also exits with code 2 when Defender is in passive/disabled mode,
                    // blocked by another AV, or encounters an inconclusive scan error without naming
                    // any threat. Never synthesize a Malicious verdict without an explicit threat name.
                    return new OsAvResult(
                        false,
                        false,
                        "Windows Defender",
                        null,
                        "Windows Defender returned exit code 2 without reporting a threat name (passive mode or inconclusive scan).");
                }

                if (exitCode == 0)
                {
                    return new OsAvResult(true, false, "Windows Defender", null, "Windows Defender found no threats.");
                }

                return new OsAvResult(false, false, "Windows Defender", null, $"Windows Defender scan inconclusive (exit code {exitCode}).");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                return new OsAvResult(false, false, "Windows Defender", null, $"Windows Defender scan unavailable ({ex.Message}).");
            }
        }

        var clamScan = _clamPathResolver();
        if (string.IsNullOrWhiteSpace(clamScan))
        {
            return new OsAvResult(false, false, "ClamAV", null, "Optional local clamscan not installed.");
        }

        try
        {
            var (exitCode, stdout, _) = await _runner(
                clamScan,
                ["--no-summary", fullPath],
                ct).ConfigureAwait(false);

            if (exitCode == 1)
            {
                var match = ClamThreatRx.Match(stdout ?? string.Empty);
                var threat = match.Success ? match.Groups["name"].Value.Trim() : "ClamAV signature match";
                return new OsAvResult(true, true, "ClamAV", threat, $"ClamAV detected: {threat}");
            }

            if (exitCode == 0)
            {
                return new OsAvResult(true, false, "ClamAV", null, "ClamAV found no threats.");
            }

            return new OsAvResult(false, false, "ClamAV", null, $"ClamAV scan failed or inconclusive (exit code {exitCode}).");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new OsAvResult(false, false, "ClamAV", null, $"ClamAV scan unavailable ({ex.Message}).");
        }
    }

    private static string? ResolveWindowsDefenderPath()
    {
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            var primary = Path.Combine(programFiles, "Windows Defender", "MpCmdRun.exe");
            if (File.Exists(primary) && !PathSafety.IsReparsePointInPath(primary))
            {
                return primary;
            }
        }

        return null;
    }

    private static string? ResolveClamScanPath()
    {
        foreach (var candidate in new[] { "/usr/bin/clamscan", "/usr/local/bin/clamscan", "/opt/homebrew/bin/clamscan" })
        {
            if (File.Exists(candidate) && !PathSafety.IsReparsePointInPath(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunProcessDirectAsync(
        string executablePath,
        IReadOnlyList<string> arguments,
        CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(15));

        var psi = new ProcessStartInfo
        {
            FileName = executablePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in arguments)
        {
            psi.ArgumentList.Add(arg);
        }

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start OS AV scanner process.");
        try
        {
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
            var stderrTask = proc.StandardError.ReadToEndAsync(cts.Token);
            await proc.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            return (proc.ExitCode, await stdoutTask.ConfigureAwait(false), await stderrTask.ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
            }

            throw;
        }
    }
}
