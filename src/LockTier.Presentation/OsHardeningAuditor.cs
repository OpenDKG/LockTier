// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace LockTier.Presentation;

/// <summary>Tri-state registry read: known DWORD, key/value missing, or unreadable/denied.</summary>
internal readonly record struct WindowsRegistryRead(bool Succeeded, int? Value);

public sealed record HardeningCheckItem(
    string Id,
    string Title,
    string Status,
    string Detail,
    string Remediation,
    bool CanAutoRemediate = false,
    string? RollbackCommand = null,
    bool RequiresRestart = false,
    string PlainExplanation = "");

public sealed record HardeningPostureSummary(
    int ScorePercent,
    int PassedCount,
    int WarningCount,
    int TotalCount,
    IReadOnlyList<HardeningCheckItem> Checks);

public sealed record HardeningRemediationResult(
    string CheckId,
    bool Applied,
    string Message,
    string? RollbackCommand = null,
    string? ManualSettingsUri = null);

/// <summary>
/// Layer 12: Cross-platform (Windows, Linux, macOS, CLI) OS security posture auditor
/// and opt-in safe 1-click hardening engine with explicit rollback commands.
/// Read-only by default; mutates settings ONLY when ApplySafeRemediation is explicitly invoked.
/// </summary>
public static class OsHardeningAuditor
{
    internal static readonly Regex SshdPermitRootLoginYesRegex = new(
        @"^\s*PermitRootLogin(?:\s+|\s*=\s*)yes\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromMilliseconds(200));

    internal static bool IsNonScorableStatus(string? status) =>
        string.Equals(status, "SKIPPED", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(status, "UNKNOWN", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(status, "INFO", StringComparison.OrdinalIgnoreCase);

    internal static HardeningPostureSummary ComputeScore(IReadOnlyList<HardeningCheckItem> checks)
    {
        var passed = checks.Count(c => string.Equals(c.Status, "PASS", StringComparison.OrdinalIgnoreCase));
        var warnings = checks.Count(c => string.Equals(c.Status, "WARN", StringComparison.OrdinalIgnoreCase));
        var scorableTotal = checks.Count(c => !IsNonScorableStatus(c.Status));
        var total = checks.Count;
        var score = scorableTotal > 0 ? (int)Math.Round(100.0 * passed / scorableTotal) : 100;
        return new HardeningPostureSummary(score, passed, warnings, total, checks);
    }

    public static HardeningPostureSummary RunAuditWithScore() => ComputeScore(RunAudit());

    /// <summary>
    /// Applies a single safe, reversible OS hardening remediation for <paramref name="checkId"/>
    /// and returns an explicit rollback command. Never touches fragile kernel/boot settings.
    /// </summary>
    public static HardeningRemediationResult ApplySafeRemediation(string checkId)
    {
        if (string.IsNullOrWhiteSpace(checkId))
        {
            return new HardeningRemediationResult(string.Empty, false, "Check ID cannot be empty.");
        }

        var id = checkId.Trim().ToLowerInvariant();
        if (OperatingSystem.IsWindows())
        {
            var powershellPath = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            var regPath = Path.Combine(Environment.SystemDirectory, "reg.exe");
            return id switch
            {
                "win.defender.cfa" => ApplyWindowsControlledFolderAccess(powershellPath, enable: true),
                "win.lsa.ppl" => RunRemediationCommand(
                    id,
                    regPath,
                    @"add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f",
                    "Enabled LSA Protection (RunAsPPL). Restart Windows for this change to take full effect.",
                    @"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f"),
                "win.smb1" => RunRemediationCommand(
                    id,
                    powershellPath,
                    "-NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\"",
                    "Disabled legacy SMBv1 server protocol.",
                    "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force\""),
                "win.hta.mshta" => RunRemediationCommand(
                    id,
                    regPath,
                    @"add HKCU\Software\Classes\.hta /ve /t REG_SZ /d txtfile /f",
                    "Hardened per-user .hta file association to open safely as plain text instead of mshta.exe.",
                    @"reg delete HKCU\Software\Classes\.hta /f"),
                _ => new HardeningRemediationResult(id, false, $"Check '{id}' requires manual remediation (not auto-applied for safety)."),
            };
        }

        if (OperatingSystem.IsLinux())
        {
            return id switch
            {
                "linux.firewall" => RunRemediationCommand(
                    id,
                    ResolveExistingTool("/usr/sbin/ufw", "/usr/bin/ufw", "/sbin/ufw", "/bin/ufw"),
                    "--force enable",
                    "Enabled Linux UFW host firewall.",
                    "sudo ufw disable"),
                "locktier.daemon" => RunRemediationCommand(
                    id,
                    ResolveExistingTool("/usr/bin/systemctl", "/bin/systemctl"),
                    "enable --now locktierd",
                    "Enabled and started locktierd systemd service.",
                    "sudo systemctl disable --now locktierd"),
                _ => new HardeningRemediationResult(id, false, $"Check '{id}' requires manual remediation (not auto-applied for safety)."),
            };
        }

        if (OperatingSystem.IsMacOS())
        {
            return id switch
            {
                "macos.firewall" => RunRemediationCommand(
                    id,
                    "/usr/libexec/ApplicationFirewall/socketfilterfw",
                    "--setglobalstate on",
                    "Enabled macOS Application Firewall.",
                    "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off"),
                "macos.gatekeeper" => RunRemediationCommand(
                    id,
                    ResolveExistingTool("/usr/sbin/spctl", "/sbin/spctl"),
                    "--master-enable",
                    "Enabled macOS Gatekeeper assessments.",
                    "sudo spctl --master-disable"),
                _ => new HardeningRemediationResult(id, false, $"Check '{id}' requires manual remediation (not auto-applied for safety)."),
            };
        }

        return new HardeningRemediationResult(id, false, "Safe auto-remediation is not supported on this OS.");
    }

    /// <summary>
    /// Reverts a previously applied OS hardening change for <paramref name="checkId"/>.
    /// </summary>
    public static HardeningRemediationResult RollbackSafeRemediation(string checkId)
    {
        if (string.IsNullOrWhiteSpace(checkId))
        {
            return new HardeningRemediationResult(string.Empty, false, "Check ID cannot be empty.");
        }

        var id = checkId.Trim().ToLowerInvariant();
        if (OperatingSystem.IsWindows())
        {
            var powershellPath = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            var regPath = Path.Combine(Environment.SystemDirectory, "reg.exe");
            return id switch
            {
                "win.defender.cfa" => ApplyWindowsControlledFolderAccess(powershellPath, enable: false),
                "win.lsa.ppl" => RunRemediationCommand(
                    id,
                    regPath,
                    @"add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f",
                    "Reverted LSA Protection (RunAsPPL = 0). Restart Windows to apply.",
                    null),
                "win.smb1" => RunRemediationCommand(
                    id,
                    powershellPath,
                    "-NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force\"",
                    "Re-enabled legacy SMBv1 server protocol.",
                    null),
                "win.hta.mshta" => RunRemediationCommand(
                    id,
                    regPath,
                    @"delete HKCU\Software\Classes\.hta /f",
                    "Restored default Windows .hta file association.",
                    null),
                _ => new HardeningRemediationResult(id, false, $"Rollback is not available for '{id}'."),
            };
        }

        return new HardeningRemediationResult(id, false, "Interactive rollback is currently supported on Windows.");
    }

    private static bool IsWindowsAdministrator()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static string ResolveExistingTool(params string[] absoluteCandidates)
    {
        foreach (var candidate in absoluteCandidates)
        {
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return absoluteCandidates[0];
    }

    private static HardeningRemediationResult RunRemediationCommand(
        string checkId,
        string fileName,
        string arguments,
        string successMessage,
        string? rollbackCommand)
    {
        try
        {
            if (OperatingSystem.IsWindows() && !IsWindowsAdministrator())
            {
                return RunElevatedWindowsRemediation(checkId, fileName, arguments, successMessage, rollbackCommand);
            }

            using var proc = new Process();
            proc.StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            if (!proc.Start())
            {
                return new HardeningRemediationResult(checkId, false, $"Failed to start {fileName}.", rollbackCommand);
            }

            using var remCts = new CancellationTokenSource(10_000);
            var stdoutTask = ReadBoundedOutputAsync(proc.StandardOutput, 256 * 1024, remCts.Token);
            var stderrTask = ReadBoundedOutputAsync(proc.StandardError, 256 * 1024, remCts.Token);
            if (!proc.WaitForExit(10_000))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                }

                try
                {
                    Task.WaitAll([stdoutTask, stderrTask], 1500);
                }
                catch (AggregateException)
                {
                }

                return new HardeningRemediationResult(
                    checkId,
                    false,
                    $"{fileName} did not finish within 10 seconds and was terminated.",
                    rollbackCommand);
            }

            // Parameterless WaitForExit after timed WaitForExit ensures redirected stdout/stderr
            // pipes finish draining on Windows even under heavy thread-pool contention.
            proc.WaitForExit();
            try
            {
                Task.WaitAll([stdoutTask, stderrTask], 5000);
            }
            catch (AggregateException)
            {
            }

            var stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : string.Empty;
            if (proc.ExitCode == 0)
            {
                return new HardeningRemediationResult(checkId, true, successMessage, rollbackCommand);
            }

            var detail = string.IsNullOrWhiteSpace(stderr)
                ? $"Command exited with code {proc.ExitCode} (administrator/sudo privileges may be required)."
                : stderr.Trim();
            return new HardeningRemediationResult(checkId, false, detail, rollbackCommand);
        }
        catch (Exception ex)
        {
            return new HardeningRemediationResult(checkId, false, ex.Message, rollbackCommand);
        }
    }

    [SupportedOSPlatform("windows")]
    private static HardeningRemediationResult RunElevatedWindowsRemediation(
        string checkId,
        string fileName,
        string arguments,
        string successMessage,
        string? rollbackCommand)
    {
        try
        {
            using var proc = new Process();
            proc.StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden,
            };
            if (!proc.Start())
            {
                return new HardeningRemediationResult(checkId, false, $"Failed to start elevated {Path.GetFileName(fileName)}.", rollbackCommand);
            }

            if (!proc.WaitForExit(30_000))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch
                {
                }

                return new HardeningRemediationResult(
                    checkId,
                    false,
                    "Elevated remediation timed out after 30 seconds.",
                    rollbackCommand);
            }

            return proc.ExitCode == 0
                ? new HardeningRemediationResult(checkId, true, successMessage, rollbackCommand)
                : new HardeningRemediationResult(
                    checkId,
                    false,
                    $"Elevated command exited with code {proc.ExitCode}.",
                    rollbackCommand);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return new HardeningRemediationResult(
                checkId,
                false,
                "Administrator confirmation (UAC) was canceled — no system setting was changed.",
                rollbackCommand);
        }
        catch (Exception ex)
        {
            return new HardeningRemediationResult(checkId, false, ex.Message, rollbackCommand);
        }
    }
    private static readonly (int Port, string Label)[] HighRiskAiDebugPorts =
    [
        (11434, "Ollama"),
        (8787, "LockTier Gateway"),
        (9222, "Chrome CDP"),
        (9229, "Node.js Inspector"),
    ];

    internal static bool IsLoopbackListenAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return IPAddress.IsLoopback(address);
    }

    internal static bool IsTailscaleCgnatAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            return b[0] == 100 && b[1] is >= 64 and <= 127;
        }

        return false;
    }

    internal static IReadOnlySet<int> GetAllowedExposedPortsFromEnv() =>
        ParseAllowedExposedPorts(Environment.GetEnvironmentVariable("LOCKTIER_ALLOWED_EXPOSED_PORTS"));

    internal static IReadOnlySet<int> ParseAllowedExposedPorts(string? raw)
    {
        var ports = new HashSet<int>();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return ports;
        }

        foreach (var token in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (int.TryParse(token, out var port) && port is >= 1 and <= 65535)
            {
                ports.Add(port);
            }
        }

        return ports;
    }

    /// <summary>
    /// Cross-platform check (<c>ai.exposed.ports</c>) for high-risk AI / browser CDP / debug
    /// listeners bound to non-loopback interfaces (<c>0.0.0.0</c>, <c>::</c>, or explicit LAN/WAN IPs).
    /// Excludes loopback listeners, macOS AirPlay (<c>:5000</c>), and general dev ports (<c>3000/5173/8080/8888</c>).
    /// Optional <paramref name="allowedPorts"/> (or <c>LOCKTIER_ALLOWED_EXPOSED_PORTS</c> env var)
    /// lets homelab LAN deployments allowlist specific ports.
    /// </summary>
    public static HardeningCheckItem BuildExposedAiPortsCheck(
        IReadOnlyList<IPEndPoint> listeners,
        IReadOnlySet<int>? allowedPorts = null,
        Func<int, string?>? processNameForPort = null)
    {
        ArgumentNullException.ThrowIfNull(listeners);

        var effectiveAllowed = allowedPorts ?? GetAllowedExposedPortsFromEnv();
        var exposed = new List<string>();
        var seenPorts = new HashSet<int>();
        foreach (var ep in listeners)
        {
            if (ep is null)
            {
                continue;
            }

            if (IsLoopbackListenAddress(ep.Address) || IsTailscaleCgnatAddress(ep.Address))
            {
                continue;
            }

            if (effectiveAllowed.Contains(ep.Port))
            {
                continue;
            }

            var matched = false;
            foreach (var (port, label) in HighRiskAiDebugPorts)
            {
                if (ep.Port == port && seenPorts.Add(port))
                {
                    exposed.Add($"{port} ({label}) on {ep.Address}");
                    matched = true;
                }
            }

            if (!matched && ep.Port == 4000)
            {
                var procName = processNameForPort?.Invoke(4000);
                if (!string.IsNullOrWhiteSpace(procName) &&
                    procName.Contains("litellm", StringComparison.OrdinalIgnoreCase) &&
                    seenPorts.Add(4000))
                {
                    exposed.Add($"4000 (LiteLLM) on {ep.Address}");
                }
            }
        }

        if (exposed.Count == 0)
        {
            return new HardeningCheckItem(
                "ai.exposed.ports",
                "Exposed AI / Dev Debug Ports (0.0.0.0)",
                "PASS",
                "No high-risk AI or debug ports (11434, 8787, 9222, 9229, or LiteLLM on 4000) are exposed on non-loopback interfaces.",
                "None required.",
                PlainExplanation: "Ensures local AI runtimes (Ollama, LiteLLM, LockTier Gateway) and debug ports (Chrome CDP, Node inspector) are not reachable from your LAN.");
        }

        return new HardeningCheckItem(
            "ai.exposed.ports",
            "Exposed AI / Dev Debug Ports (0.0.0.0)",
            "WARN",
            $"Exposed non-loopback/wildcard listener(s) detected: {string.Join(", ", exposed)}.",
            "Bind to 127.0.0.1 instead of 0.0.0.0 or a LAN IP (e.g. OLLAMA_HOST=127.0.0.1:11434, --remote-debugging-address=127.0.0.1), or allowlist via LOCKTIER_ALLOWED_EXPOSED_PORTS.",
            PlainExplanation: "Local AI servers and Chrome CDP bound to 0.0.0.0/:: or LAN IPs allow any device on the network to hijack sessions or invoke models without authentication.");
    }

    private static HardeningCheckItem RunExposedAiPortsCheck()
    {
        try
        {
            var listeners = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
            return BuildExposedAiPortsCheck(listeners);
        }
        catch
        {
            return new HardeningCheckItem(
                "ai.exposed.ports",
                "Exposed AI / Dev Debug Ports (0.0.0.0)",
                "SKIPPED",
                "Could not enumerate active local TCP listeners on this host.",
                "Verify AI/debug services (9222, 11434, 4000, 9229) are bound strictly to 127.0.0.1.");
        }
    }

    public static IReadOnlyList<HardeningCheckItem> RunAudit()
    {
        List<HardeningCheckItem> items;
        if (OperatingSystem.IsWindows())
        {
            items = RunWindowsAudit();
        }
        else if (OperatingSystem.IsMacOS())
        {
            items = RunMacOsAudit();
        }
        else if (OperatingSystem.IsLinux())
        {
            items = RunLinuxAudit();
        }
        else
        {
            return
            [
                new HardeningCheckItem(
                    "os.platform",
                    "Operating System Posture",
                    "INFO",
                    "Unsupported platform for OS hardening audit.",
                    "Run on Windows, Linux, or macOS."),
            ];
        }

        items.Add(RunExposedAiPortsCheck());
        return items;
    }

    [SupportedOSPlatform("windows")]
    private static HardeningRemediationResult ApplyWindowsControlledFolderAccess(string powershellPath, bool enable)
    {
        const string checkId = "win.defender.cfa";
        const string ransomwareUri = "windowsdefender://ransomwareprotection";
        var targetState = enable ? "Enabled" : "Disabled";
        var expectedCode = enable ? 1 : 0;
        var rollback = enable
            ? "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Disabled\""
            : null;
        var successMsg = enable
            ? "Enabled Windows Defender Controlled Folder Access."
            : "Reverted Windows Defender Controlled Folder Access to Disabled.";

        var script =
            $"$ErrorActionPreference='Stop'; Set-MpPreference -EnableControlledFolderAccess {targetState}; " +
            $"$v=(Get-MpPreference).EnableControlledFolderAccess; if ($v -ne {expectedCode}) {{ exit 5 }}";

        var result = RunRemediationCommand(
            checkId,
            powershellPath,
            $"-NoProfile -NonInteractive -Command \"{script}\"",
            successMsg,
            rollback);

        if (result.Applied)
        {
            var verified = ReadWindowsCfaEffectiveValue(ReadWindowsDword, ReadWindowsCfaViaPowerShell);
            if (verified.Succeeded && verified.Value == expectedCode)
            {
                return result;
            }

            if (!verified.Succeeded || verified.Value != expectedCode)
            {
                var action = enable ? "enable" : "disable";
                return new HardeningRemediationResult(
                    checkId,
                    false,
                    $"Windows Defender Tamper Protection (or a third-party antivirus / IT policy) prevented automatic changes. " +
                    $"Opening Windows Security -> Ransomware protection so you can {action} Controlled Folder Access directly, then click 'Re-Scan OS Posture'.",
                    rollback,
                    ManualSettingsUri: ransomwareUri);
            }
        }

        // Preserve UAC cancellation message verbatim without launching Windows Security.
        if (result.Message.Contains("UAC", StringComparison.OrdinalIgnoreCase) ||
            result.Message.Contains("canceled", StringComparison.OrdinalIgnoreCase))
        {
            return result;
        }

        var manualVerb = enable ? "toggle Controlled Folder Access On" : "toggle Controlled Folder Access Off";
        return new HardeningRemediationResult(
            checkId,
            false,
            $"Windows Defender Tamper Protection (or a third-party antivirus / IT policy) blocked the PowerShell change. " +
            $"Opening Windows Security -> Ransomware protection so you can {manualVerb} directly, then click 'Re-Scan OS Posture'.",
            rollback,
            ManualSettingsUri: ransomwareUri);
    }

    [SupportedOSPlatform("windows")]
    private static List<HardeningCheckItem> RunWindowsAudit() =>
        BuildWindowsChecks(
            ReadWindowsDword,
            () => IsPrivacyShieldConfigured(Environment.GetEnvironmentVariable("LOCKTIER_DATA_DIR")),
            ReadWindowsCfaViaPowerShell,
            DetectActiveThirdPartyAntivirus);

    internal static List<HardeningCheckItem> BuildWindowsChecks(
        Func<string, string, WindowsRegistryRead> readDword,
        Func<bool> privacyShieldActive) =>
        BuildWindowsChecks(readDword, privacyShieldActive, readCfaFallback: null, detectThirdPartyAv: null);

    internal static List<HardeningCheckItem> BuildWindowsChecks(
        Func<string, string, WindowsRegistryRead> readDword,
        Func<bool> privacyShieldActive,
        Func<int?>? readCfaFallback) =>
        BuildWindowsChecks(readDword, privacyShieldActive, readCfaFallback, detectThirdPartyAv: null);

    internal static WindowsRegistryRead ReadWindowsCfaEffectiveValue(
        Func<string, string, WindowsRegistryRead> readDword,
        Func<int?>? readCfaFallback)
    {
        var policyCfa = readDword(
            @"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
            "EnableControlledFolderAccess");
        if (policyCfa.Succeeded && policyCfa.Value is not null)
        {
            return policyCfa;
        }

        var localCfa = readDword(
            @"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
            "EnableControlledFolderAccess");
        if (localCfa.Succeeded && localCfa.Value is not null)
        {
            return localCfa;
        }

        var fallback = readCfaFallback?.Invoke();
        if (fallback is not null)
        {
            return new WindowsRegistryRead(true, fallback.Value);
        }

        return localCfa;
    }

    [SupportedOSPlatform("windows")]
    private static int? ReadWindowsCfaViaPowerShell()
    {
        var powershellPath = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        var output = TryRunOutput(
            powershellPath,
            "-NoProfile -NonInteractive -Command \"(Get-MpPreference).EnableControlledFolderAccess\"",
            TimeSpan.FromSeconds(8));
        if (string.IsNullOrWhiteSpace(output))
        {
            return null;
        }

        var token = output.Trim().Split(['\r', '\n', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        return int.TryParse(token, out var value) ? value : null;
    }

    [SupportedOSPlatform("windows")]
    private static string? DetectActiveThirdPartyAntivirus()
    {
        var powershellPath = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        const string cmd =
            "-NoProfile -NonInteractive -Command \"" +
            "try { Get-CimInstance -Namespace root\\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | " +
            "Where-Object { $_.displayName -and $_.displayName -notmatch 'Windows Defender|Microsoft Defender' -and (($_.productState -band 0x1000) -ne 0) } | " +
            "Select-Object -ExpandProperty displayName -First 1 } catch {}\"";
        var output = TryRunOutput(powershellPath, cmd, TimeSpan.FromSeconds(5));
        if (string.IsNullOrWhiteSpace(output))
        {
            return null;
        }

        var firstLine = output
            .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.Trim())
            .FirstOrDefault(line => line.Length > 0);
        return string.IsNullOrWhiteSpace(firstLine) ? null : firstLine;
    }

    internal static List<HardeningCheckItem> BuildWindowsChecks(
        Func<string, string, WindowsRegistryRead> readDword,
        Func<bool> privacyShieldActive,
        Func<int?>? readCfaFallback,
        Func<string?>? detectThirdPartyAv)
    {
        var items = new List<HardeningCheckItem>();
        var thirdPartyAvChecked = false;
        string? cachedThirdPartyAv = null;
        string? GetThirdPartyAv()
        {
            if (!thirdPartyAvChecked)
            {
                thirdPartyAvChecked = true;
                cachedThirdPartyAv = detectThirdPartyAv?.Invoke();
            }

            return cachedThirdPartyAv;
        }

        // 1. Windows Defender Real-Time Protection (or active 3rd-party AV/EDR via SecurityCenter2)
        var rtp = readDword(@"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring");
        if (!rtp.Succeeded || rtp.Value == 1)
        {
            var thirdPartyAv = GetThirdPartyAv();
            if (!string.IsNullOrWhiteSpace(thirdPartyAv))
            {
                items.Add(new HardeningCheckItem(
                    "win.defender.rtp",
                    "Windows Defender Real-Time Protection",
                    "PASS",
                    $"Third-party antivirus/EDR is active ({thirdPartyAv.Trim()}).",
                    "Keep your antivirus/EDR real-time protection active alongside LockTier.",
                    PlainExplanation: "Scans files and processes for malware alongside LockTier's network and AI-agent shields."));
            }
            else if (!rtp.Succeeded)
            {
                items.Add(new HardeningCheckItem(
                    "win.defender.rtp",
                    "Windows Defender Real-Time Protection",
                    "WARN",
                    "Could not verify Windows Defender Real-Time Protection (registry key missing or unreadable; a third-party AV or hardened baseline may be in use).",
                    "Open Windows Security -> Virus & threat protection and confirm real-time protection is on.",
                    PlainExplanation: "Scans files and processes for malware alongside LockTier's network and AI-agent shields."));
            }
            else
            {
                items.Add(new HardeningCheckItem(
                    "win.defender.rtp",
                    "Windows Defender Real-Time Protection",
                    "WARN",
                    "Real-Time Protection appears disabled.",
                    "Open Windows Security -> Virus & threat protection -> Manage settings -> turn on Real-time protection.",
                    PlainExplanation: "Scans files and processes for malware alongside LockTier's network and AI-agent shields."));
            }
        }
        else
        {
            items.Add(new HardeningCheckItem(
                "win.defender.rtp",
                "Windows Defender Real-Time Protection",
                "PASS",
                "Real-Time Protection is active.",
                "Keep Defender Real-Time Protection active alongside LockTier.",
                PlainExplanation: "Scans files and processes for malware alongside LockTier's network and AI-agent shields."));
        }

        // 2. Controlled Folder Access (Ransomware Protection)
        var cfa = ReadWindowsCfaEffectiveValue(readDword, readCfaFallback);
        if (cfa.Succeeded && cfa.Value == 1)
        {
            items.Add(new HardeningCheckItem(
                "win.defender.cfa",
                "Controlled Folder Access (Anti-Ransomware)",
                "PASS",
                "Windows Defender Controlled Folder Access is enabled.",
                "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Enabled\"",
                CanAutoRemediate: true,
                RollbackCommand: "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Disabled\"",
                PlainExplanation: "Blocks untrusted apps and ransomware from modifying or encrypting files in Documents and Desktop."));
        }
        else if (!string.IsNullOrWhiteSpace(GetThirdPartyAv()))
        {
            items.Add(new HardeningCheckItem(
                "win.defender.cfa",
                "Controlled Folder Access (Anti-Ransomware)",
                "PASS",
                $"Third-party antivirus/EDR is active ({GetThirdPartyAv()!.Trim()}); Windows Defender Controlled Folder Access is managed by it.",
                "Manage ransomware folder protection in your active antivirus/EDR console.",
                CanAutoRemediate: false,
                PlainExplanation: "Blocks untrusted apps and ransomware from modifying or encrypting files in Documents and Desktop."));
        }
        else
        {
            items.Add(new HardeningCheckItem(
                "win.defender.cfa",
                "Controlled Folder Access (Anti-Ransomware)",
                "WARN",
                cfa.Succeeded && cfa.Value == 2
                    ? "Controlled Folder Access is in Audit mode (logging only, not blocking)."
                    : cfa.Succeeded
                        ? "Controlled Folder Access is off."
                        : "Could not verify Controlled Folder Access (registry key missing or unreadable).",
                "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Enabled\"",
                CanAutoRemediate: true,
                RollbackCommand: "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Disabled\"",
                PlainExplanation: "Blocks untrusted apps and ransomware from modifying or encrypting files in Documents and Desktop."));
        }

        // 3. LSA Protection (RunAsPPL / RunAsPPLBoot)
        var ppl = readDword(@"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL");
        var pplBoot = readDword(@"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPLBoot");
        var pplEnabled = (ppl.Succeeded && ppl.Value is 1 or 2) ||
                         (pplBoot.Succeeded && pplBoot.Value is 1 or 2);
        items.Add(pplEnabled
            ? new HardeningCheckItem(
                "win.lsa.ppl",
                "LSA Credential Protection (RunAsPPL)",
                "PASS",
                "Local Security Authority runs in protected mode.",
                @"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f",
                CanAutoRemediate: true,
                RollbackCommand: @"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f",
                RequiresRestart: true,
                PlainExplanation: "Prevents infostealers and malware from reading Windows passwords out of memory. Takes effect after a PC restart.")
            : new HardeningCheckItem(
                "win.lsa.ppl",
                "LSA Credential Protection (RunAsPPL)",
                "WARN",
                ppl.Succeeded || pplBoot.Succeeded
                    ? "LSA Protection is off."
                    : "Could not verify LSA Protection (registry key missing or unreadable).",
                @"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f",
                CanAutoRemediate: true,
                RollbackCommand: @"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f",
                RequiresRestart: true,
                PlainExplanation: "Prevents infostealers and malware from reading Windows passwords out of memory. Takes effect after a PC restart."));

        // 4. SMBv1 Server disabled
        var smb1 = readDword(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1");
        items.Add(!smb1.Succeeded
            ? new HardeningCheckItem(
                "win.smb1",
                "Legacy SMBv1 Network Protocol",
                "WARN",
                "Could not verify Legacy SMBv1 protocol state (registry key missing or unreadable).",
                "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\"",
                CanAutoRemediate: true,
                RollbackCommand: "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force\"",
                PlainExplanation: "Disables an obsolete Windows file-sharing protocol commonly exploited by network worms and ransomware.")
            : smb1.Value == 1
                ? new HardeningCheckItem(
                    "win.smb1",
                    "Legacy SMBv1 Network Protocol",
                    "WARN",
                    "Outdated SMBv1 protocol is enabled.",
                    "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\"",
                    CanAutoRemediate: true,
                    RollbackCommand: "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force\"",
                    PlainExplanation: "Disables an obsolete Windows file-sharing protocol commonly exploited by network worms and ransomware.")
                : new HardeningCheckItem(
                    "win.smb1",
                    "Legacy SMBv1 Network Protocol",
                    "PASS",
                    "Legacy SMBv1 protocol is disabled.",
                    "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\"",
                    CanAutoRemediate: true,
                    RollbackCommand: "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force\"",
                    PlainExplanation: "Disables an obsolete Windows file-sharing protocol commonly exploited by network worms and ransomware."));

        // 4b. HTML Application (.hta / mshta.exe) FileFix hardening (reversible per-user association)
        var htaHardened = IsWindowsHtaAssociationHardened();
        items.Add(new HardeningCheckItem(
            "win.hta.mshta",
            "HTML Application (.hta / mshta.exe) Association",
            htaHardened ? "PASS" : "WARN",
            htaHardened
                ? "Per-user .hta files are safely associated with plain text (txtfile) instead of mshta.exe."
                : ".hta files are still associated with mshta.exe (common FileFix/ClickFix execution vector).",
            @"reg add HKCU\Software\Classes\.hta /ve /t REG_SZ /d txtfile /f",
            CanAutoRemediate: true,
            RollbackCommand: @"reg delete HKCU\Software\Classes\.hta /f",
            PlainExplanation: "Prevents double-clicked or File Explorer-launched .hta files from executing scripts via mshta.exe; reversible in 1 click."));

        // 4c. Passive audit of File Explorer TypedPaths for ClickFix / FileFix command history
        var suspiciousTypedPaths = AuditWindowsExplorerTypedPaths();
        items.Add(new HardeningCheckItem(
            "win.explorer.typedpaths",
            "File Explorer Address Bar (TypedPaths) Audit",
            suspiciousTypedPaths.Count == 0 ? "PASS" : "WARN",
            suspiciousTypedPaths.Count == 0
                ? "No suspicious shell, mshta, finger, or remote-script commands found in Explorer TypedPaths."
                : $"Found {suspiciousTypedPaths.Count} suspicious command entry(ies) in Explorer TypedPaths history (passive audit).",
            "Review HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths and clear unexpected command entries.",
            CanAutoRemediate: false,
            PlainExplanation: "Passively checks Windows File Explorer address-bar history for FileFix/ClickFix command lures."));

        // 5. Privacy Shield / LockTier Local DNS (must be a valid, enabled settings file at the
        // data directory actually used by the service/CLI, not merely any stale file existing).
        var privacyConfigured = privacyShieldActive();
        items.Add(privacyConfigured
            ? new HardeningCheckItem(
                "locktier.dns",
                "LockTier Privacy Shield DNS",
                "PASS",
                "Local Privacy Shield DNS configuration is active.",
                "Manage in the Privacy Shield tab.",
                PlainExplanation: "Encrypts DNS queries via DoH and blocks ad, tracker, and phishing domains locally before connections open.")
            : new HardeningCheckItem(
                "locktier.dns",
                "LockTier Privacy Shield DNS",
                "WARN",
                "Privacy Shield DNS configuration is missing, disabled, or unreadable.",
                "Open the Privacy Shield tab in LockTier and switch it On.",
                PlainExplanation: "Encrypts DNS queries via DoH and blocks ad, tracker, and phishing domains locally before connections open."));

        return items;
    }

    internal static bool IsPrivacyShieldConfigured(string? dataDirOverride)
    {
        var candidates = new List<string>(2);
        if (!string.IsNullOrWhiteSpace(dataDirOverride))
        {
            candidates.Add(Path.Combine(dataDirOverride.Trim(), "privacy-shield.json"));
        }
        else
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                candidates.Add(Path.Combine(localAppData, "LockTier", "privacy-shield.json"));
            }

            if (OperatingSystem.IsWindows())
            {
                var commonData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (!string.IsNullOrWhiteSpace(commonData))
                {
                    candidates.Add(Path.Combine(commonData, "LockTier", "privacy-shield.json"));
                }
            }
        }

        foreach (var candidate in candidates)
        {
            if (IsPrivacyShieldEnabledFile(candidate))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsPrivacyShieldEnabledFile(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return false;
            }

            var info = new FileInfo(path);
            if (info.Length is <= 0 or > 256 * 1024)
            {
                return false;
            }

            using var doc = JsonDocument.Parse(
                File.ReadAllText(path),
                new JsonDocumentOptions { MaxDepth = 16 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            foreach (var property in doc.RootElement.EnumerateObject())
            {
                if (string.Equals(property.Name, "enabled", StringComparison.OrdinalIgnoreCase) &&
                    property.Value.ValueKind == JsonValueKind.True)
                {
                    return true;
                }
            }

            return false;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static WindowsRegistryRead ReadWindowsDword(string subKeyPath, string valueName)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKeyPath, writable: false);
            if (key is null)
            {
                return new WindowsRegistryRead(false, null);
            }

            return key.GetValue(valueName) is int value
                ? new WindowsRegistryRead(true, value)
                : new WindowsRegistryRead(true, null);
        }
        catch (Exception exception) when (exception is
                     SecurityException or UnauthorizedAccessException or IOException)
        {
            return new WindowsRegistryRead(false, null);
        }
    }

    private static bool IsPermissionDeniedOutput(string? output) =>
        !string.IsNullOrWhiteSpace(output) &&
        (output.Contains("need to be root", StringComparison.OrdinalIgnoreCase) ||
         output.Contains("must be root", StringComparison.OrdinalIgnoreCase) ||
         output.Contains("operation not permitted", StringComparison.OrdinalIgnoreCase) ||
         output.Contains("permission denied", StringComparison.OrdinalIgnoreCase));

    private static List<HardeningCheckItem> RunLinuxAudit()
    {
        var ufw = TryRunOutput(ResolveExistingTool("/usr/sbin/ufw", "/usr/bin/ufw", "/sbin/ufw", "/bin/ufw"), "status");
        var nft = string.IsNullOrWhiteSpace(ufw) || IsPermissionDeniedOutput(ufw)
            ? TryRunOutput(ResolveExistingTool("/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft", "/bin/nft"), "list ruleset")
            : null;

        var rootLoginAllowed = false;
        var sshdUnreadable = false;
        var sshdFiles = new List<string>();
        if (File.Exists("/etc/ssh/sshd_config"))
        {
            sshdFiles.Add("/etc/ssh/sshd_config");
        }

        try
        {
            if (Directory.Exists("/etc/ssh/sshd_config.d"))
            {
                sshdFiles.AddRange(Directory.EnumerateFiles("/etc/ssh/sshd_config.d", "*.conf"));
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            sshdUnreadable = true;
        }

        foreach (var sshdFile in sshdFiles)
        {
            try
            {
                foreach (var rawLine in File.ReadLines(sshdFile))
                {
                    var trimmed = rawLine.TrimStart();
                    if (trimmed.Length == 0 || trimmed[0] == '#')
                    {
                        continue;
                    }

                    if (SshdPermitRootLoginYesRegex.IsMatch(trimmed))
                    {
                        rootLoginAllowed = true;
                        break;
                    }
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                sshdUnreadable = true;
            }

            if (rootLoginAllowed)
            {
                break;
            }
        }

        var systemctl = ResolveExistingTool("/usr/bin/systemctl", "/bin/systemctl");
        var firewalldStatus = TryRunOutput(systemctl, "is-active firewalld");
        var nftablesServiceStatus = TryRunOutput(systemctl, "is-active nftables");

        var sshdBinaryPresent = File.Exists("/usr/sbin/sshd") || File.Exists("/sbin/sshd") || File.Exists("/usr/bin/sshd");
        bool? sshdActive;
        if (!sshdBinaryPresent)
        {
            sshdActive = false;
        }
        else
        {
            var sshdSvc = TryRunOutput(systemctl, "is-active sshd")?.Trim();
            var sshSvc = TryRunOutput(systemctl, "is-active ssh")?.Trim();
            if (string.Equals(sshdSvc, "active", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(sshSvc, "active", StringComparison.OrdinalIgnoreCase))
            {
                sshdActive = true;
            }
            else if (!string.IsNullOrWhiteSpace(sshdSvc) || !string.IsNullOrWhiteSpace(sshSvc))
            {
                sshdActive = false;
            }
            else
            {
                sshdActive = null;
            }
        }

        var daemonOutput = TryRunOutput(systemctl, "is-active locktierd");
        return BuildLinuxChecks(
            ufw,
            nft,
            rootLoginAllowed,
            sshdUnreadable,
            daemonOutput,
            isRoot: Environment.IsPrivilegedProcess,
            firewalldStatusOutput: firewalldStatus,
            nftablesServiceStatusOutput: nftablesServiceStatus,
            sshdActive: sshdActive);
    }

    internal static List<HardeningCheckItem> BuildLinuxChecks(
        string? ufwOutput,
        string? nftOutput,
        bool rootLoginAllowed,
        bool sshdUnreadable,
        string? daemonStatusOutput,
        bool isRoot,
        string? firewalldStatusOutput = null,
        string? nftablesServiceStatusOutput = null,
        bool? sshdActive = null)
    {
        var items = new List<HardeningCheckItem>();

        var firewalldActive = string.Equals(firewalldStatusOutput?.Trim(), "active", StringComparison.OrdinalIgnoreCase);
        var nftablesServiceActive = string.Equals(nftablesServiceStatusOutput?.Trim(), "active", StringComparison.OrdinalIgnoreCase);
        var fwActive = (!string.IsNullOrWhiteSpace(ufwOutput) && ufwOutput.Contains("Status: active", StringComparison.OrdinalIgnoreCase)) ||
                       (!string.IsNullOrWhiteSpace(nftOutput) && nftOutput.Contains("chain ", StringComparison.OrdinalIgnoreCase)) ||
                       firewalldActive ||
                       nftablesServiceActive;
        var fwConfirmedInactive = !fwActive &&
                                  !string.IsNullOrWhiteSpace(ufwOutput) &&
                                  ufwOutput.Contains("Status: inactive", StringComparison.OrdinalIgnoreCase);
        var fwRequiresRoot = !isRoot &&
                             !fwActive &&
                             !fwConfirmedInactive &&
                             (IsPermissionDeniedOutput(ufwOutput) ||
                              IsPermissionDeniedOutput(nftOutput) ||
                              (string.IsNullOrWhiteSpace(ufwOutput) && string.IsNullOrWhiteSpace(nftOutput)));

        if (fwActive)
        {
            items.Add(new HardeningCheckItem("linux.firewall", "Host Firewall (ufw / firewalld / nftables)", "PASS", "Active host firewall rules detected.", "None required."));
        }
        else if (fwRequiresRoot)
        {
            items.Add(new HardeningCheckItem(
                "linux.firewall",
                "Host Firewall (ufw / firewalld / nftables)",
                "SKIPPED",
                "Skipped (requires root): unable to read ufw/nftables rules as a non-root user.",
                "Re-run with `sudo locktier harden` or verify with `sudo ufw status` / `sudo nft list ruleset`."));
        }
        else
        {
            items.Add(new HardeningCheckItem(
                "linux.firewall",
                "Host Firewall (ufw / firewalld / nftables)",
                "WARN",
                fwConfirmedInactive
                    ? "UFW host firewall is inactive."
                    : "No active ufw, firewalld, or nftables rules detected.",
                "Enable with `sudo ufw enable` or verify with `sudo systemctl status firewalld nftables`."));
        }

        if (sshdActive == false)
        {
            items.Add(new HardeningCheckItem("linux.sshd.root", "SSH Root Login", "PASS", "SSH daemon (sshd) is not installed or active.", "None required."));
        }
        else
        {
            items.Add(rootLoginAllowed
                ? new HardeningCheckItem("linux.sshd.root", "SSH Root Login", "WARN", "PermitRootLogin yes found in SSH daemon configuration.", "Set `PermitRootLogin no` and restart sshd.")
                : sshdUnreadable
                    ? new HardeningCheckItem(
                        "linux.sshd.root",
                        "SSH Root Login",
                        isRoot ? "WARN" : "SKIPPED",
                        isRoot
                            ? "Could not read /etc/ssh/sshd_config or sshd_config.d."
                            : "Skipped (requires root): could not read /etc/ssh/sshd_config or sshd_config.d as a non-root user.",
                        "Verify `PermitRootLogin no` with `sudo sshd -T | grep permitrootlogin`.")
                    : new HardeningCheckItem("linux.sshd.root", "SSH Root Login", "PASS", "SSH root login is not explicitly enabled.", "None required."));
        }

        var daemonActive = string.Equals(daemonStatusOutput?.Trim(), "active", StringComparison.OrdinalIgnoreCase);
        items.Add(daemonActive
            ? new HardeningCheckItem("locktier.daemon", "LockTier Systemd Daemon (locktierd)", "PASS", "locktierd service is active.", "None required.")
            : new HardeningCheckItem("locktier.daemon", "LockTier Systemd Daemon (locktierd)", "WARN", "locktierd is not active.", "Start with `sudo systemctl enable --now locktierd`."));

        return items;
    }

    private static List<HardeningCheckItem> RunMacOsAudit()
    {
        var items = new List<HardeningCheckItem>();

        var alfw = TryRunOutput("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate");
        var fwOn = !string.IsNullOrWhiteSpace(alfw) && alfw.Contains("enabled", StringComparison.OrdinalIgnoreCase);
        items.Add(fwOn
            ? new HardeningCheckItem("macos.firewall", "macOS Application Firewall", "PASS", "Application Firewall is enabled.", "None required.")
            : new HardeningCheckItem("macos.firewall", "macOS Application Firewall", "WARN", "macOS Application Firewall appears off.", "Enable in System Settings -> Network -> Firewall."));

        var spctl = TryRunOutput(ResolveExistingTool("/usr/sbin/spctl", "/sbin/spctl"), "--status");
        var gkOn = !string.IsNullOrWhiteSpace(spctl) && spctl.Contains("assessments enabled", StringComparison.OrdinalIgnoreCase);
        items.Add(gkOn
            ? new HardeningCheckItem("macos.gatekeeper", "Gatekeeper", "PASS", "Gatekeeper assessments are enabled.", "None required.")
            : new HardeningCheckItem("macos.gatekeeper", "Gatekeeper", "WARN", "Gatekeeper assessments are disabled.", "Re-enable with `sudo spctl --master-enable`."));

        var sip = TryRunOutput(ResolveExistingTool("/usr/bin/csrutil", "/usr/sbin/csrutil"), "status");
        var sipOn = !string.IsNullOrWhiteSpace(sip) && sip.Contains("enabled", StringComparison.OrdinalIgnoreCase);
        items.Add(sipOn
            ? new HardeningCheckItem("macos.sip", "System Integrity Protection (SIP)", "PASS", "SIP is enabled.", "None required.")
            : new HardeningCheckItem("macos.sip", "System Integrity Protection (SIP)", "WARN", "SIP does not appear enabled.", "Re-enable SIP from macOS Recovery (`csrutil enable`)."));

        var fv = TryRunOutput(ResolveExistingTool("/usr/bin/fdesetup", "/usr/sbin/fdesetup"), "status");
        var fvOn = !string.IsNullOrWhiteSpace(fv) && fv.Contains("FileVault is On", StringComparison.OrdinalIgnoreCase);
        items.Add(fvOn
            ? new HardeningCheckItem("macos.filevault", "FileVault Disk Encryption", "PASS", "FileVault is On.", "None required.")
            : new HardeningCheckItem("macos.filevault", "FileVault Disk Encryption", "WARN", "FileVault is Off.", "Enable FileVault in System Settings -> Privacy & Security."));

        return items;
    }

    private static string? TryRunOutput(string fileName, string arguments) =>
        TryRunOutput(fileName, arguments, TimeSpan.FromSeconds(2));

    internal static string? TryRunOutput(string fileName, string arguments, TimeSpan timeout)
    {
        try
        {
            using var proc = new Process();
            proc.StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            if (!proc.Start())
            {
                return null;
            }

            // Read asynchronously with bounded cap so a child that floods or never closes stdout/stderr
            // cannot exhaust memory or block the audit beyond the bounded waiter.
            var waitMs = (int)Math.Clamp(timeout.TotalMilliseconds, 100, 60_000);
            using var auditCts = new CancellationTokenSource(waitMs);
            var stdoutTask = ReadBoundedOutputAsync(proc.StandardOutput, 256 * 1024, auditCts.Token);
            var stderrTask = ReadBoundedOutputAsync(proc.StandardError, 256 * 1024, auditCts.Token);
            if (!proc.WaitForExit(waitMs))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                }

                try
                {
                    Task.WaitAll([stdoutTask, stderrTask], 500);
                }
                catch (AggregateException)
                {
                }

                return null;
            }

            // Parameterless WaitForExit after timed WaitForExit ensures redirected stdout/stderr
            // pipes finish draining on Windows even under heavy thread-pool contention.
            proc.WaitForExit();
            try
            {
                Task.WaitAll([stdoutTask, stderrTask], 5000);
            }
            catch (AggregateException)
            {
            }

            var stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : string.Empty;
            var stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : string.Empty;
            return string.IsNullOrWhiteSpace(stdout) ? stderr : stdout;
        }
        catch
        {
            return null;
        }
    }

    internal static bool IsSuspiciousTypedPathEntry(string? entry)
    {
        if (string.IsNullOrWhiteSpace(entry))
        {
            return false;
        }

        var trimmed = entry.Trim();
        if (trimmed.Contains("mshta", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains(".hta", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("powershell", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("pwsh", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("cmd /c", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("finger ", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("curl ", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("http://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Contains("https://", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static bool IsWindowsHtaAssociationHardened()
    {
        if (!OperatingSystem.IsWindows())
        {
            return true;
        }

        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Classes\.hta");
            var val = key?.GetValue(null) as string;
            return string.Equals(val?.Trim(), "txtfile", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static List<string> AuditWindowsExplorerTypedPaths()
    {
        var suspicious = new List<string>();
        if (!OperatingSystem.IsWindows())
        {
            return suspicious;
        }

        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths");
            if (key is null)
            {
                return suspicious;
            }

            foreach (var name in key.GetValueNames())
            {
                if (key.GetValue(name) is string val && IsSuspiciousTypedPathEntry(val))
                {
                    suspicious.Add(name);
                }
            }
        }
        catch
        {
        }

        return suspicious;
    }

    private static async Task<string> ReadBoundedOutputAsync(StreamReader reader, int maxChars, CancellationToken ct)
    {
        var sb = new System.Text.StringBuilder();
        var buffer = new char[4096];
        try
        {
            int read;
            while ((read = await reader.ReadAsync(buffer.AsMemory(), ct).ConfigureAwait(false)) > 0)
            {
                var remaining = maxChars - sb.Length;
                if (remaining > 0)
                {
                    sb.Append(buffer, 0, Math.Min(read, remaining));
                }
            }
        }
        catch (OperationCanceledException)
        {
        }

        return sb.ToString();
    }
}
