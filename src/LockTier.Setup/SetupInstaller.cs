// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Enforcement;
using LockTier.Core;
using LockTier.Presentation;

namespace LockTier.Setup;

internal sealed record ExistingInstallationInfo(
    bool Exists,
    string? Version,
    string? DesktopPath,
    string? ServicePath);

internal sealed record SetupInstallResult(
    bool Success,
    string Message,
    IReadOnlyList<string> Log,
    string? Warning = null,
    bool CoreInstalled = false,
    bool PartialSuccess = false);

internal static class SetupInstaller
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetLongPathNameW(
        string lpszShortPath,
        [Out] char[] lpszLongPath,
        uint cchBuffer);

    /// <summary>
    /// Validates an install directory before the installer writes, copies, executes, registers or
    /// removes anything. User-chosen paths and headless <c>--install-dir</c> values share this gate:
    /// it rejects UNC/device/extended paths, NTFS alternate data streams, Windows-normalized alias
    /// segments (trailing dot/space), reserved device names, drive roots and the Windows system tree.
    /// </summary>
    internal static string? ValidateInstallDirSafety(string? chosenPath)
    {
        if (string.IsNullOrWhiteSpace(chosenPath))
        {
            return "Install folder cannot be empty.";
        }

        string full;
        try
        {
            full = Path.GetFullPath(chosenPath.Trim().Trim('"'));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or IOException or UnauthorizedAccessException)
        {
            return $"Invalid install folder path: {ex.Message}";
        }

        if (full.StartsWith(@"\\", StringComparison.Ordinal) ||
            full.StartsWith("//", StringComparison.Ordinal) ||
            full.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            return "Network / UNC, device, and extended-length paths are not supported for local LockTier installation. Choose a local drive.";
        }

        var root = Path.GetPathRoot(full) ?? string.Empty;
        var relative = full[root.Length..];
        foreach (var segment in relative.Split(
                     [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
                     StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment.Contains(':'))
            {
                return "NTFS alternate data streams and drive syntax are not allowed in install folder names.";
            }

            if (segment.EndsWith('.') || segment.EndsWith(' '))
            {
                return "Install folder names cannot end with a dot or a space because Windows silently redirects them.";
            }

            if (IsReservedDeviceName(segment))
            {
                return $"The reserved Windows device name '{segment}' cannot be used in an install folder path.";
            }
        }

        var trimmed = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var rootTrimmed = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.Equals(trimmed, rootTrimmed, StringComparison.OrdinalIgnoreCase))
        {
            return "Installing directly into a drive root is not supported. Choose a dedicated folder such as %LocalAppData%\\Programs.";
        }

        if (IsUnderWindowsDirectory(full))
        {
            return "Windows system folders (including C:\\Windows and System32) cannot be used as the LockTier install folder.";
        }

        return null;
    }

    private static bool IsReservedDeviceName(string segment)
    {
        var stem = segment.Split('.')[0];
        if (stem.Equals("CON", StringComparison.OrdinalIgnoreCase) ||
            stem.Equals("PRN", StringComparison.OrdinalIgnoreCase) ||
            stem.Equals("AUX", StringComparison.OrdinalIgnoreCase) ||
            stem.Equals("NUL", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return stem.Length == 4 &&
               (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase) ||
                stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)) &&
               stem[3] is >= '1' and <= '9';
    }

    private static bool IsUnderWindowsDirectory(string fullPath)
    {
        var candidate = CanonicalizeExistingPrefix(fullPath);
        foreach (var protectedRoot in new[]
                 {
                     Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                     Environment.GetFolderPath(Environment.SpecialFolder.System),
                 })
        {
            if (string.IsNullOrWhiteSpace(protectedRoot))
            {
                continue;
            }

            var canonicalRoot = CanonicalizeExistingPrefix(protectedRoot);
            var rootPrefix = canonicalRoot.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (string.Equals(candidate.TrimEnd(Path.DirectorySeparatorChar), canonicalRoot.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase) ||
                candidate.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string CanonicalizeExistingPrefix(string fullPath)
    {
        var current = fullPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.IsNullOrEmpty(current))
        {
            return fullPath;
        }

        var tail = new Stack<string>();
        while (!string.IsNullOrEmpty(current))
        {
            if (Directory.Exists(current) || File.Exists(current))
            {
                var resolved = current;
                if (OperatingSystem.IsWindows())
                {
                    var buffer = new char[1024];
                    var length = GetLongPathNameW(current, buffer, (uint)buffer.Length);
                    if (length > buffer.Length)
                    {
                        buffer = new char[length + 1];
                        length = GetLongPathNameW(current, buffer, (uint)buffer.Length);
                    }

                    if (length > 0)
                    {
                        resolved = new string(buffer, 0, (int)length);
                    }
                }

                foreach (var part in tail)
                {
                    resolved = Path.Combine(resolved, part);
                }

                return Path.GetFullPath(resolved);
            }

            var name = Path.GetFileName(current);
            if (string.IsNullOrEmpty(name))
            {
                break;
            }

            tail.Push(name);
            var parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            current = parent;
        }

        return fullPath;
    }

    internal static string? NormalizeChosenInstallDir(string? chosenPath, out string? error)
    {
        error = ValidateInstallDirSafety(chosenPath);
        if (error is not null)
        {
            return null;
        }

        var full = Path.GetFullPath(chosenPath!.Trim().Trim('"'));

        if (StorageSafety.IsReparsePointInPath(full))
        {
            error = "Selected folder contains a symbolic link or junction. Choose a normal local directory.";
            return null;
        }

        var trimmed = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var leafName = Path.GetFileName(trimmed);

        // If the user selects a parent apps directory (e.g. C:\Program Files or D:\Apps) that is
        // NOT already named "LockTier" and doesn't already hold a LockTier install, automatically scope
        // into a dedicated "LockTier" subfolder so Clean Binary Update never touches unrelated files.
        var existingHere = DetectExistingInstallation(full);
        if (!existingHere.Exists && !string.Equals(leafName, "LockTier", StringComparison.OrdinalIgnoreCase))
        {
            full = Path.Combine(full, "LockTier");
        }

        return full;
    }

    public static ExistingInstallationInfo DetectExistingInstallation(string installDir)
    {
        if (string.IsNullOrWhiteSpace(installDir))
        {
            return new ExistingInstallationInfo(false, null, null, null);
        }

        var desktop = Path.Combine(installDir, "LockTier.Desktop.exe");
        var service = Path.Combine(installDir, "LockTier.Service.exe");
        var exists = File.Exists(desktop) || File.Exists(service);
        string? version = null;

        var manifestPath = Path.Combine(installDir, "install.json");
        if (File.Exists(manifestPath))
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(manifestPath));
                if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                    doc.RootElement.TryGetProperty("version", out var v) &&
                    v.ValueKind == JsonValueKind.String)
                {
                    version = v.GetString();
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
            {
            }
        }

        if (string.IsNullOrWhiteSpace(version) && File.Exists(desktop))
        {
            version = FileVersionInfo.GetVersionInfo(desktop).ProductVersion;
        }

        return new ExistingInstallationInfo(
            exists,
            string.IsNullOrWhiteSpace(version) ? null : version,
            File.Exists(desktop) ? desktop : null,
            File.Exists(service) ? service : null);
    }
    private const string PayloadPrefix = "LockTier.Setup.Payload.";

    private static readonly JsonSerializerOptions ManifestJsonOptions = new()
    {
        WriteIndented = true,
    };

    private static readonly HttpClient ProbeClient = new()
    {
        Timeout = TimeSpan.FromSeconds(3),
    };

    public static async Task<SetupInstallResult> InstallAsync(
        SetupOptions options,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var log = new List<string>();
        // Every step is timestamped so the UI and the log show how long a slow phase has been
        // running; a complete install can legitimately take 10-20 minutes.
        var clock = System.Diagnostics.Stopwatch.StartNew();
        void Report(string message)
        {
            var line = string.Create(CultureInfo.InvariantCulture, $"[{clock.Elapsed:mm\\:ss}] {message}");
            log.Add(line);
            progress?.Report(line);
        }

        try
        {
            var installDirError = ValidateInstallDirSafety(options.InstallDir);
            if (installDirError is not null)
            {
                return new SetupInstallResult(false, installDirError, log);
            }

            if (!StopRunningDesktopProcesses(Report, options.InstallDir))
            {
                return new SetupInstallResult(false, "LockTier is running and could not be closed automatically.", log);
            }

            var tempDir = CreateSecureTempDirectory();

            try
            {
                var payload = await ExtractPayloadAsync(tempDir, Report, cancellationToken).ConfigureAwait(false);
                if (!payload.HasDesktop || !payload.HasService)
                {
                    return new SetupInstallResult(false,
                        "The setup payload is incomplete. Use the official LockTier release.", log);
                }

                // H26: Verify extracted payload integrity against an embedded payload-sha256.json manifest
                // when bundled, and verify PE header validity so bit-flipped/corrupted binaries are never installed.
                if (!VerifyExtractedPayloadIntegrity(tempDir, payload, Report, out var expectedHashes, out var integrityError))
                {
                    return new SetupInstallResult(false, integrityError, log);
                }

                if (StorageSafety.IsReparsePointInPath(options.InstallDir))
                {
                    return new SetupInstallResult(
                        false,
                        "Install location contains a junction or symbolic link. Choose a normal directory.",
                        log);
                }

                Directory.CreateDirectory(options.InstallDir);
                var existing = DetectExistingInstallation(options.InstallDir);
                var payloadVersion = NormalizeVersionString(FileVersionInfo.GetVersionInfo(payload.DesktopPath!).ProductVersion);
                var programFilesLockTier = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                    "LockTier");
                var serviceExeInstalled = Path.Combine(programFilesLockTier, "Service", "LockTier.Service.exe");
                var sharedServiceExeInstalled = Path.Combine(programFilesLockTier, "LockTier.Service.exe");
                var installedServiceVersion = MaxVersion(
                    File.Exists(serviceExeInstalled)
                        ? NormalizeVersionString(FileVersionInfo.GetVersionInfo(serviceExeInstalled).ProductVersion)
                        : null,
                    File.Exists(sharedServiceExeInstalled)
                        ? NormalizeVersionString(FileVersionInfo.GetVersionInfo(sharedServiceExeInstalled).ProductVersion)
                        : null);
                var highestInstalled = MaxVersion(NormalizeVersionString(existing.Version), installedServiceVersion);

                if (highestInstalled is not null && payloadVersion is not null)
                {
                    var cmp = CompareVersions(payloadVersion, highestInstalled);
                    if (cmp < 0 && !options.AllowDowngrade)
                    {
                        return new SetupInstallResult(
                            false,
                            $"Cannot downgrade installed LockTier v{highestInstalled} to older v{payloadVersion}. " +
                            "Uninstall the newer version first or pass --allow-downgrade.",
                            log);
                    }
                }

                if (existing.Exists)
                {
                    Report($"Existing LockTier installation detected at {options.InstallDir}" +
                           $"{(highestInstalled is null ? "" : $" (v{highestInstalled})")}; updating in place.");
                }

                StopInstallDirServiceProcesses(options.InstallDir, Report);
                StopInstallDirSidecarProcesses(options.InstallDir, Report);
                CleanupDisplacedOldBinaries(options.InstallDir);
                Report($"Installing to {options.InstallDir}");

                var installedRelativeFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var desktopTarget = Path.Combine(options.InstallDir, "LockTier.Desktop.exe");
                var serviceTarget = Path.Combine(options.InstallDir, "LockTier.Service.exe");

                // Keep locktier.exe (and its managed/runtimeconfig files) retained in Slim installs
                // matching v1.4.1 so Apps & Features uninstall can always run `locktier.exe remove-hooks`.
                var devToolOnlyFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "LockTier.McpGuard.exe",
                    "LockTier.McpGuard.dll",
                    "LockTier.McpGuard.deps.json",
                    "LockTier.McpGuard.runtimeconfig.json",
                    "membridged.exe",
                    "membridge-mcp.exe",
                };

                var tempRoot = Path.GetFullPath(tempDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
                foreach (var extractedFile in Directory.EnumerateFiles(tempDir, "*", SearchOption.AllDirectories))
                {
                    var relativePath = Path.GetRelativePath(tempDir, extractedFile);
                    var normalizedForward = relativePath.Replace('\\', '/');
                    if (normalizedForward.StartsWith("licenses/", StringComparison.OrdinalIgnoreCase) ||
                        string.Equals(normalizedForward, "payload-sha256.json", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (!options.EffectiveIncludeDeveloperTools &&
                        devToolOnlyFiles.Contains(normalizedForward))
                    {
                        continue;
                    }

                    var targetPath = Path.Combine(options.InstallDir, relativePath);
                    var targetDir = Path.GetDirectoryName(targetPath);
                    if (!string.IsNullOrWhiteSpace(targetDir))
                    {
                        if (StorageSafety.IsReparsePointInPath(targetDir))
                        {
                            throw new IOException("Refusing to create a payload directory through a junction or symbolic link: " + targetDir);
                        }

                        Directory.CreateDirectory(targetDir);
                    }

                    string? expectedSha256 = null;
                    if (expectedHashes is not null && expectedHashes.Count > 0)
                    {
                        if (!expectedHashes.TryGetValue(normalizedForward, out expectedSha256))
                        {
                            throw new IOException($"Refusing to install unverified payload file '{normalizedForward}' missing from embedded manifest.");
                        }
                    }

                    CopyFileVerified(extractedFile, targetPath, overwrite: true, expectedSha256: expectedSha256);
                    installedRelativeFiles.Add(relativePath);
                }

                // Write the verified embedded payload-sha256.json manifest alongside the install so
                // ServiceInstaller can verify every shared runtime DLL when staging a per-user install
                // into %ProgramFiles%\LockTier\Service\.
                string? installedPayloadManifestPath = null;
                string? installedPayloadManifestSha256 = null;
                using (var embeddedManifest = Assembly.GetExecutingAssembly()
                    .GetManifestResourceStream(PayloadPrefix + "payload-sha256.json"))
                {
                    if (embeddedManifest is not null)
                    {
                        using var ms = new MemoryStream();
                        await embeddedManifest.CopyToAsync(ms, cancellationToken).ConfigureAwait(false);
                        var manifestBytes = ms.ToArray();
                        installedPayloadManifestSha256 = Convert.ToHexString(SHA256.HashData(manifestBytes)).ToLowerInvariant();
                        installedPayloadManifestPath = Path.Combine(options.InstallDir, "payload-sha256.json");
                        if (StorageSafety.IsReparsePointInPath(installedPayloadManifestPath))
                        {
                            throw new IOException("Refusing to write payload-sha256.json through a junction or symbolic link: " + installedPayloadManifestPath);
                        }

                        var tmpManifestPath = installedPayloadManifestPath + ".tmp-" + Guid.NewGuid().ToString("N");
                        try
                        {
                            await using (var manifestOut = new FileStream(tmpManifestPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                            {
                                await manifestOut.WriteAsync(manifestBytes, cancellationToken).ConfigureAwait(false);
                                await manifestOut.FlushAsync(cancellationToken).ConfigureAwait(false);
                            }

                            if (StorageSafety.IsReparsePointInPath(installedPayloadManifestPath))
                            {
                                throw new IOException("Refusing to write payload-sha256.json through a junction or symbolic link: " + installedPayloadManifestPath);
                            }

                            MoveFileWithRetry(tmpManifestPath, installedPayloadManifestPath);
                        }
                        finally
                        {
                            if (File.Exists(tmpManifestPath))
                            {
                                try { File.Delete(tmpManifestPath); } catch { }
                            }
                        }

                        installedRelativeFiles.Add("payload-sha256.json");
                    }
                }

                // Clean binary refresh: remove obsolete binaries/DLLs left behind by older LockTier versions
                // inside InstallDir without ever touching user data/history folders (%LocalAppData%/LockTier).
                var removedStale = CleanStaleInstallDirBinaries(options.InstallDir, installedRelativeFiles, Report);
                if (removedStale > 0)
                {
                    Report($"Clean update: removed {removedStale} obsolete binary file(s) from {options.InstallDir} (user history and settings preserved).");
                }

                var licenses = BundledLegalFiles.Install(tempDir, options.InstallDir);
                Report(licenses > 0
                    ? $"Installed {licenses} license and notice files."
                    : "This setup build carries no license files.");

                var version = FileVersionInfo.GetVersionInfo(desktopTarget).ProductVersion ?? "0.0.0";
                var expectedServiceSha256 = HashFile(payload.ServicePath!);
                var installedServiceSha256 = HashFile(serviceTarget);
                if (!string.Equals(expectedServiceSha256, installedServiceSha256, StringComparison.OrdinalIgnoreCase))
                {
                    return new SetupInstallResult(
                        false,
                        "LockTier.Service.exe changed while copying to the install directory. Installation aborted.",
                        log);
                }

                var canonicalProfile = options.EffectiveMode switch
                {
                    SetupInstallMode.Complete => InstallProfileStore.FullProfile,
                    SetupInstallMode.Light => InstallProfileStore.PartialProfile,
                    SetupInstallMode.Slim => InstallProfileStore.SlimProfile,
                    SetupInstallMode.Enterprise => InstallProfileStore.EnterpriseProfile,
                    SetupInstallMode.AiOnly => InstallProfileStore.AiOnlyProfile,
                    _ => InstallProfileStore.CustomProfile,
                };
                var manifest = new
                {
                    product = "LockTier",
                    version,
                    profile = canonicalProfile,
                    sha256 = HashFile(desktopTarget),
                    serviceSha256 = installedServiceSha256,
                    managedFiles = installedRelativeFiles.OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToArray(),
                    installedUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                    source = "LockTier.Setup",
                };
                var manifestPath = Path.Combine(options.InstallDir, "install.json");
                if (StorageSafety.IsReparsePointInPath(manifestPath))
                {
                    throw new IOException("Refusing to write install.json through a junction or symbolic link: " + manifestPath);
                }

                await File.WriteAllTextAsync(
                    manifestPath,
                    JsonSerializer.Serialize(manifest, ManifestJsonOptions),
                    cancellationToken).ConfigureAwait(false);
                Report($"Installed LockTier {version}");
                CleanupLegacyInstall();
                Report("Removed legacy executable and shortcut names.");

                var mode = options.EffectiveMode;
                var modeLabel = mode switch
                {
                    SetupInstallMode.Complete => "Full protection",
                    SetupInstallMode.Light => "Partial protection",
                    SetupInstallMode.Slim => "Slim personal essentials",
                    SetupInstallMode.Enterprise => "Enterprise managed suite",
                    SetupInstallMode.AiOnly => "AI Guard Only",
                    _ => "Custom setup",
                };

                var selectedComponents = new List<string>();
                if (options.EffectiveFirewallShield) selectedComponents.Add("Firewall Shield");
                if (options.EffectivePrivacyShield) selectedComponents.Add("Privacy Shield DNS/DoH");
                if (options.EffectiveDeviceShield) selectedComponents.Add("Device Shield (ClickFix/Clipper)");
                if (options.EffectiveNeuralGuard) selectedComponents.Add("LockTier Neural AI");
                if (options.EffectiveAutostartAndFeed) selectedComponents.Add("Autostart & Threat Feed");
                if (options.EffectiveInstallBlackbox) selectedComponents.Add("Blackbox");
                if (options.EffectiveInstallDkg) selectedComponents.Add("DKG node");
                if (options.EffectiveInstallAgentHooks) selectedComponents.Add("Agent hooks (11 harnesses)");

                Report($"{modeLabel} selected: {(selectedComponents.Count > 0 ? string.Join(", ", selectedComponents) : "desktop application only")}.");

                var blackboxInstalled = false;
                var dkgInstalled = false;
                var blackboxExit = false;
                var dkgStepSucceeded = false;
                var serviceRegisteredEarly = false;
                string? upgradeWarning = null;
                var partialIssues = new List<string>();

                if (options.RequiresWindowsService)
                {
                    StopLegacyAxiomServiceIfPresent(Report);
                    serviceRegisteredEarly = SetupDefaults.EnsureServiceRegistered(
                        options.InstallDir,
                        Report,
                        modeLabel,
                        options.EffectiveFirewallShield,
                        options.EffectivePrivacyShield,
                        expectedServiceSha256,
                        installedPayloadManifestPath,
                        installedPayloadManifestSha256);
                }

                if (options.EffectiveInstallBlackbox || options.EffectiveInstallDkg)
                {
                    Report("AI agent module setup may take 10-20 minutes: prerequisites, the verified " +
                           "Blackbox runtime and/or local DKG node run in sequence.");
                    var setupProtection = new UserStateProtection();
                    var setupSnapshot = await Task.Run(
                        () => setupProtection.Capture(includeDirectories: false),
                        cancellationToken).ConfigureAwait(false);
                    var moduleInstaller = new OptionalModuleInstaller();

                    // The vendor installer owns the Blackbox tree. Back up the findings, history and
                    // identity first so an update can never silently drop them.
                    var upgradeBackup = UpgradeDataGuard.Capture();
                    if (upgradeBackup is not null)
                    {
                        Report($"Protected data backup: {upgradeBackup.Entries.Count} file(s), " +
                               $"{upgradeBackup.TotalBytes / 1_048_576.0:F1} MB at {upgradeBackup.Directory}.");
                    }

                    var prereqs = LockTier.Contracts.Modules.ModulePrerequisites.Probe();
                    var includeVcRedist = !OptionalModuleInstaller.HasVcRuntime();
                    if (!prereqs.IsSatisfied || includeVcRedist)
                    {
                        Report($"Checking module prerequisites (missing: {(prereqs.IsSatisfied ? "VC++ x64 redistributable" : prereqs.MissingSummary)}; VC++ x64={(includeVcRedist ? "missing" : "ready")})...");
                        var prereqReady = await Task.Run(
                            () => moduleInstaller.InstallPrerequisitesAndWait(prereqs, includeVcRedist, Report),
                            cancellationToken).ConfigureAwait(false);
                        Report(prereqReady
                            ? "Module prerequisites are ready."
                            : $"Module prerequisite installation incomplete: {moduleInstaller.LastError ?? "see log above"}");
                        Environment.SetEnvironmentVariable("PATH", OptionalModuleInstaller.BuildEffectivePath());
                    }

                    Report("Auditing official installer scope: LockTier modules, Hermes plugin config/mode and scheduled task only.");

                    if (options.EffectiveInstallBlackbox)
                    {
                        var blackboxPrereqs = LockTier.Contracts.Modules.ModulePrerequisites.Probe();
                        if (!blackboxPrereqs.IsSatisfied)
                        {
                            var pythonNote = blackboxPrereqs.RejectedPythonVersions.Count == 0
                                ? string.Empty
                                : $" Found incompatible Python: {string.Join(", ", blackboxPrereqs.RejectedPythonVersions)}.";
                            Report(
                                $"Blackbox was not installed: the vendor installer requires " +
                                $"{blackboxPrereqs.MissingSummary}.{pythonNote} " +
                                "LockTier core is installed. Install the missing tools (Python 3.11-3.13, preferably 3.12), " +
                                "then click Repair on the Blackbox card.");
                            blackboxExit = false;
                        }
                        else
                        {
                            Report("Configuring the official Blackbox runtime silently in the background...");
                            blackboxExit = await Task.Run(
                                () => moduleInstaller.InstallBlackboxAndWait(Report),
                                cancellationToken).ConfigureAwait(false);
                            Report($"Blackbox installer exit code: {(blackboxExit ? "0" : "non-zero")}.");
                            if (blackboxExit && !LocalModuleRuntime.IsPortListening(LocalModuleRuntime.BlackboxPort))
                            {
                                Report("Starting the installed Blackbox dashboard...");
                                moduleInstaller.StartBlackboxDashboard();
                            }
                        }
                    }
                    else
                    {
                        Report("Blackbox runtime: skipped (not included in selected installation profile).");
                    }

                    if (upgradeBackup is not null)
                    {
                        var dataCheck = UpgradeDataGuard.VerifyAndRestore(upgradeBackup.Directory);
                        var intact = upgradeBackup.Entries.Count - dataCheck.Restored.Count - dataCheck.Shrunk.Count;
                        Report($"Upgrade data check: {intact} intact, {dataCheck.Restored.Count} restored, " +
                               $"{dataCheck.Shrunk.Count} smaller than the backup, {dataCheck.Failed.Count} failed.");
                        if (!dataCheck.Ok)
                        {
                            upgradeWarning =
                                $"{dataCheck.Failed.Count} protected file(s) could not be restored. " +
                                $"The pre-upgrade copy is kept at {upgradeBackup.Directory}.";
                        }
                    }

                    var storageReport = await Task.Run(
                        () => ModuleStorageMaintenance.RunOnce(),
                        cancellationToken).ConfigureAwait(false);
                    if (storageReport.DkgConfigsUpdated > 0 ||
                        storageReport.TrimmedLogs > 0 ||
                        storageReport.RemovedFiles > 0)
                    {
                        Report($"Storage hygiene: updated {storageReport.DkgConfigsUpdated} DKG WAL policy config(s), " +
                               $"trimmed {storageReport.TrimmedLogs} log(s), removed {storageReport.RemovedFiles} rotated log(s) " +
                               $"({storageReport.ReclaimedBytes / 1_048_576.0:F1} MB reclaimed).");
                    }

                    var blackboxProvidesDkg = false;
                    if (options.EffectiveInstallDkg)
                    {
                        blackboxProvidesDkg = options.EffectiveInstallBlackbox &&
                                              blackboxExit &&
                                              await TryWaitForBlackboxDkgAsync(cancellationToken).ConfigureAwait(false);
                        if (blackboxProvidesDkg)
                        {
                            Report("Blackbox reports its own DKG node reachable; skipping LockTier's standalone DKG " +
                                   "to avoid a second unused node on this machine.");
                            dkgInstalled = true;
                            dkgStepSucceeded = true;
                        }
                        else
                        {
                            // If the Hermes config already names a DKG home, start that node instead of
                            // initializing a second home the guard would never read (#307). Starting is
                            // only enough when the home is initialized and the CLI is the pinned release;
                            // otherwise the pinned installer upgrades and initializes the same home.
                            // #69: a running `dkg` process is not proof that this home is usable. Only
                            // skip the pinned installer when the home actually has a config.json, the
                            // installed CLI is the pinned release and the node really starts; otherwise
                            // InstallDkgAndWait() upgrades (10.1.0 -> 10.1.2) and initializes the same
                            // home instead of pretending a stale or uninitialized node is healthy.
                            var dkgInitialized = moduleInstaller.IsDkgInitialized();
                            var pinnedDkgInstalled = moduleInstaller.IsPinnedDkgVersionInstalled();
                            var startedNamedDkg = dkgInitialized &&
                                                  pinnedDkgInstalled &&
                                                  moduleInstaller.StartDkg();
                            if (startedNamedDkg)
                            {
                                Report("Started the DKG node the Hermes config names; no second home was created.");
                                dkgStepSucceeded = true;
                            }
                            else
                            {
                                var reportedInstallReason = false;
                                if (!pinnedDkgInstalled)
                                {
                                    Report("Upgrading the installed DKG CLI to the pinned " +
                                           DkgRelease.PinnedVersion + " before starting the node.");
                                    reportedInstallReason = true;
                                }

                                if (!dkgInitialized)
                                {
                                    Report("The DKG home has no config.json; running the pinned installer to initialize it.");
                                    reportedInstallReason = true;
                                }

                                if (!reportedInstallReason)
                                {
                                    Report("The DKG node named by the Hermes config did not start; running the pinned installer to repair it.");
                                }

                                Report("Configuring the official DKG node silently in the background...");
                                dkgStepSucceeded = await Task.Run(
                                    () => moduleInstaller.InstallDkgAndWait(Report),
                                    cancellationToken).ConfigureAwait(false);
                                Report($"DKG installer exit code: {(dkgStepSucceeded ? "0" : "non-zero")}.");
                            }
                        }
                    }
                    else
                    {
                        Report("Local DKG node: skipped (not included in selected installation profile).");
                    }

                    var hermesLocal = Path.Combine(
                        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                        "hermes");
                    var expectedInstallerPaths = new[]
                    {
                        Path.Combine(hermesLocal, "config.yaml"),
                        Path.Combine(hermesLocal, "plugins"),
                        Path.Combine(hermesLocal, "blackbox"),
                        Path.Combine(hermesLocal, "bin"),
                        Path.Combine(hermesLocal, "installs"),
                        Path.Combine(hermesLocal, "cache"),
                        Path.Combine(hermesLocal, "logs"),
                        Path.Combine(hermesLocal, "backups"),
                        Path.Combine(hermesLocal, "audio_cache"),
                        Path.Combine(hermesLocal, "image_cache"),
                        Path.Combine(
                            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                            ".hermes",
                            "config.yaml"),
                    };
                    var setupChanges = await Task.Run(
                        () => setupProtection.Verify(setupSnapshot, expectedInstallerPaths),
                        cancellationToken).ConfigureAwait(false);
                    if (setupChanges.Count > 0)
                    {
                        var restoreFailures = await Task.Run(
                            () => setupProtection.Restore(setupSnapshot, setupChanges),
                            cancellationToken).ConfigureAwait(false);
                        Report($"Protected user-state check: {setupChanges.Count} out-of-scope MCP/model/favorite/session/Antigravity/Gemini change(s) detected; " +
                               $"{restoreFailures.Count} restore failure(s).");
                        if (restoreFailures.Count > 0)
                        {
                            Report("WARNING: some protected user-state files could not be restored while the " +
                                   "desktop and DKG were running; the installation continues. Review the listed " +
                                   "MCP/model/favorite/session files after the upgrade.");
                        }
                    }
                    else
                    {
                        Report("Protected user-state check: MCP servers, models, favorites, sessions and Antigravity/Gemini history were unchanged.");
                    }

                    if (options.EffectiveInstallBlackbox)
                    {
                        blackboxInstalled = await WaitForEndpointAsync(
                            "http://127.0.0.1:9700/api/graph-status", cancellationToken).ConfigureAwait(false);
                        Report($"Blackbox endpoint: {(blackboxInstalled ? "connected" : "not verified")}.");
                        if (!blackboxExit || !blackboxInstalled)
                        {
                            partialIssues.Add(
                                "Blackbox runtime did not install cleanly or could not be reached; Blackbox-dependent agent protection remains unavailable until repaired.");
                        }
                    }

                    if (options.EffectiveInstallDkg)
                    {
                        // #307: the node, the guard and the CLI must agree on one DKG home. Probe the
                        // resolved home's own port and token and prove the identity endpoint accepts it.
                        var dkgHome = DkgHomeResolver.ResolveEffective(
                            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                            ReadConfigOrNull,
                            Directory.Exists);
                        var dkgIdentity = await WaitForDkgIdentityAsync(dkgHome, Report, cancellationToken)
                            .ConfigureAwait(false);
                        dkgInstalled = dkgIdentity.Verified;

                        Report($"DKG endpoint: {(dkgInstalled ? (blackboxProvidesDkg ? "provided by Blackbox" : "connected") : "not verified")}.");
                        Report(dkgIdentity.Summary + ".");
                        if (!dkgIdentity.Verified)
                        {
                            Report("WARNING: findings cannot be written to the local graph until the DKG " +
                                   "identity check passes; check that hermes config.yaml, the guard and the " +
                                   "node use this home.");
                        }

                        if (!dkgStepSucceeded || !dkgInstalled)
                        {
                            partialIssues.Add(
                                "DKG node could not be initialized or verified (install Node.js LTS / npm if missing, then click Repair).");
                        }
                    }
                }
                else
                {
                    Report($"{modeLabel}: heavy external Blackbox/Node.js DKG installers skipped (using lightweight native stack).");
                }

                var mcpGuardBinary = LiteModuleRuntime.FindMcpGuardExecutable(options.InstallDir);
                if (!string.IsNullOrWhiteSpace(mcpGuardBinary))
                {
                    LiteModuleRuntime.EnsureLocalGuardModeInitialized();
                    Report($"Native Agent Guard & LockTier MCP Guard ready: {mcpGuardBinary}");
                }
                else if (options.EffectiveInstallAgentHooks || LiteModuleRuntime.IsNativeAgentGuardAvailable(options.InstallDir))
                {
                    LiteModuleRuntime.EnsureLocalGuardModeInitialized();
                    Report("Native Agent Guard (Layer 13 Neural Pre-Execution) & lightweight Blackbox/DKG thin-relays ready (zero heavy local servers required).");
                }

                if (LiteModuleRuntime.IsStrictOfflineActive())
                {
                    Report("Strict Offline Mode is active: DKG Edge Lite (membridged) was not started.");
                }
                else if (Environment.IsPrivilegedProcess)
                {
                    Report("DKG Edge Lite (membridged): skipped auto-start from elevated Setup; LockTier Desktop will start it under the user session.");
                }
                else if (LiteModuleRuntime.TryEnsureMembridgedStarted(options.InstallDir))
                {
                    Report($"DKG Edge Lite (membridged) started on loopback port {LiteModuleRuntime.DefaultMembridgePort}.");
                }

                var anyAgentHookInstalled = false;
                if (options.EffectiveInstallAgentHooks)
                {
                    Report("Installing AI coding agent hooks...");
                    var enforcementPolicy = EnforcementPolicyProvisioner.EnsureDefault();
                    Report(enforcementPolicy is null
                        ? "OS enforcement policy: an existing policy was kept (the service provisions one when absent)."
                        : "OS enforcement policy: default written so the service can enforce protected credential stores.");
                    var protection = new UserStateProtection();
                    var protectedBefore = await Task.Run(
                        () => protection.Capture(includeDirectories: false),
                        cancellationToken).ConfigureAwait(false);
                    var openCodeProtection = new OpenCodeProtection();
                    var codexProtection = new CodexProtection();
                    var claudeProtection = new ClaudeProtection();
                    var antigravityProtection = new AntigravityProtection();
                    var cursorProtection = new CursorProtection();
                    var copilotProtection = new CopilotProtection();
                    var geminiProtection = new GeminiProtection();
                    var windsurfProtection = new WindsurfProtection();
                    var clineProtection = new ClineProtection();
                    var zCodeProtection = new ZCodeProtection();
                    var deepSeekProtection = new DeepSeekProtection();
                    var t3CodeProtection = new T3CodeProtection();
                    var openCode = openCodeProtection.EnsureInstalled();
                    var codex = codexProtection.EnsureInstalled();
                    var claude = claudeProtection.EnsureInstalled();
                    var antigravity = antigravityProtection.EnsureInstalled();
                    var cursor = cursorProtection.EnsureInstalled();
                    var copilot = copilotProtection.EnsureInstalled();
                    var gemini = geminiProtection.EnsureInstalled();
                    var windsurf = windsurfProtection.EnsureInstalled();
                    var cline = clineProtection.EnsureInstalled();
                    var zCode = zCodeProtection.EnsureInstalled();
                    var deepSeek = deepSeekProtection.EnsureInstalled();
                    var t3Code = t3CodeProtection.EnsureInstalled();
                    anyAgentHookInstalled = openCode || codex || claude || antigravity || cursor || copilot || gemini || windsurf || cline || zCode || deepSeek || t3Code;
                    var unexpectedChanges = await Task.Run(
                        () => protection.Verify(
                            protectedBefore,
                            openCodeProtection.AllAllowedHookPaths
                                .Concat(codexProtection.AllAllowedHookPaths)
                                .Concat(claudeProtection.AllAllowedHookPaths)
                                .Concat(antigravityProtection.AllAllowedHookPaths)
                                .Concat(cursorProtection.AllAllowedHookPaths)
                                .Concat(copilotProtection.AllAllowedHookPaths)
                                .Concat(geminiProtection.AllAllowedHookPaths)
                                .Concat(windsurfProtection.AllAllowedHookPaths)
                                .Concat(clineProtection.AllAllowedHookPaths)
                                .Concat(zCodeProtection.AllAllowedHookPaths)
                                .Concat(deepSeekProtection.AllAllowedHookPaths)
                                .Concat(t3CodeProtection.AllAllowedHookPaths)
                                .ToArray()),
                        cancellationToken).ConfigureAwait(false);
                    if (unexpectedChanges.Count > 0)
                    {
                        var restoreFailures = await Task.Run(
                            () => protection.Restore(protectedBefore, unexpectedChanges),
                            cancellationToken).ConfigureAwait(false);
                        Report($"Agent hooks: protected user-state check failed ({unexpectedChanges.Count} change(s)); " +
                               $"{restoreFailures.Count} restore failure(s). MCP/model/favorite/session/Antigravity files must be reviewed.");
                        if (restoreFailures.Count > 0)
                        {
                            Report("WARNING: some agent-hook protected files could not be restored; the " +
                                   "installation continues. Review the MCP/model/favorite/session files.");
                        }
                    }
                    else
                    {
                        Report("Agent hooks: MCP server definitions, selected models, favorites, sessions and Antigravity history were not changed.");
                    }

                    Report($"Agent hooks: OpenCode/OpenChamber {(openCode ? "installed" : "skipped")}, " +
                           $"Codex {(codex ? "installed" : "skipped")}, Claude Code {(claude ? "installed" : "skipped")}, " +
                           $"Antigravity {(antigravity ? "installed" : "skipped")}, " +
                           $"Cursor {(cursor ? "installed" : "skipped")}, " +
                           $"GitHub Copilot CLI {(copilot ? "installed" : "skipped")}, Gemini CLI {(gemini ? "installed" : "skipped")}, " +
                           $"Windsurf Cascade {(windsurf ? "installed" : "skipped")}, Cline {(cline ? "installed" : "skipped")}, " +
                           $"ZCode {(zCode ? "installed" : "skipped")}, DeepSeek Harness {(deepSeek ? "installed" : "skipped")}, " +
                           $"T3 Code {(t3Code ? "installed" : "skipped")}.");
                }
                else
                {
                    if (existing.Exists && options.EffectiveMode == SetupInstallMode.Slim)
                    {
                        RemoveAgentHooks(Report);
                    }

                    Report($"{modeLabel}: AI coding agent hooks were skipped.");
                }

                if (options.HasEnterpriseProvisioning)
                {
                    var entError = ProvisionEnterpriseArtifacts(options, Report);
                    if (!string.IsNullOrWhiteSpace(entError))
                    {
                        partialIssues.Add("Enterprise provisioning: " + entError);
                    }
                }

                var defaults = await SetupDefaults
                    .ApplyOptionsAsync(
                        options,
                        Report,
                        cancellationToken,
                        serviceRegisteredEarly,
                        blackboxInstalled,
                        dkgInstalled,
                        anyAgentHookInstalled,
                        expectedServiceSha256,
                        serviceRegistrationAttempted: options.RequiresWindowsService,
                        payloadManifestPath: installedPayloadManifestPath,
                        payloadManifestSha256: installedPayloadManifestSha256)
                    .ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(defaults.Warning))
                {
                    partialIssues.Add(defaults.Warning);
                }

                if (!string.IsNullOrWhiteSpace(upgradeWarning))
                {
                    partialIssues.Add(upgradeWarning);
                }

                string? warning = partialIssues.Count > 0
                    ? string.Join("\n\n", partialIssues.Distinct(StringComparer.Ordinal))
                    : null;

                if (!OnboardingStore.IsCompleted)
                {
                    OnboardingStore.Save(new OnboardingSettings(
                        Completed: true,
                        Skipped: true,
                        Dkg: dkgInstalled,
                        Blackbox: blackboxInstalled));
                    Report("First-run configuration completed; optional modules remain available on Security.");
                }

                if (options.CreateShortcut)
                {
                    if (CreateStartMenuShortcut(desktopTarget, options.InstallDir))
                    {
                        Report("Created Start Menu shortcut");
                    }
                    else
                    {
                        Report("Could not create the Start Menu shortcut; the application is still installed.");
                    }
                }

                var partialSuccess = partialIssues.Count > 0;
                SaveLastSetupWarning(warning);
                RegisterUninstallEntry(options.InstallDir, version, options.RemoveData, Report);
                if (options.StartAfterInstall)
                {
                    try
                    {
                        using var started = Process.Start(new ProcessStartInfo(desktopTarget)
                        {
                            UseShellExecute = true,
                            WorkingDirectory = options.InstallDir,
                        });
                        Report("Started LockTier");
                    }
                    catch (Exception exception) when (exception is
                                 System.ComponentModel.Win32Exception or InvalidOperationException)
                    {
                        Report("LockTier was installed, but could not start automatically: " + exception.Message);
                    }
                }

                var resultMessage = partialSuccess
                    ? "LockTier core application and local service were installed, with optional-module warnings (partial success). Use Open LockTier, Repair after installing prerequisites, or Uninstall."
                    : "LockTier was installed successfully.";

                return new SetupInstallResult(
                    Success: true,
                    Message: resultMessage,
                    Log: log,
                    Warning: warning,
                    CoreInstalled: true,
                    PartialSuccess: partialSuccess);
            }
            finally
            {
                try
                {
                    Directory.Delete(tempDir, recursive: true);
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
        catch (OperationCanceledException)
        {
            return new SetupInstallResult(false, "Installation was cancelled.", log);
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException or
                     InvalidDataException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return new SetupInstallResult(false, "Installation failed: " + exception.Message, log);
        }
    }

    private static bool StopRunningDesktopProcesses(Action<string> report, string? installDir = null) =>
        SetupProcessCloser.CloseDesktopProcesses(report, installDir: installDir);

    private static void StopInstallDirSidecarProcesses(string installDir, Action<string> report)
    {
        var prefix = Path.GetFullPath(installDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        foreach (var proc in Process.GetProcessesByName("locktier-neurald"))
        {
            try
            {
                string? exe = null;
                try { exe = proc.MainModule?.FileName; } catch { }
                if (string.IsNullOrWhiteSpace(exe) ||
                    !Path.GetFullPath(exe).StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                proc.Kill(entireProcessTree: false);
                proc.WaitForExit(2000);
                report("Stopped LockTier Neural sidecar before updating binaries.");
            }
            catch
            {
            }
            finally
            {
                proc.Dispose();
            }
        }
    }

    /// <summary>
    /// Removes obsolete binary/DLL files inside <paramref name="installDir"/> left behind by older
    /// LockTier releases while strictly preserving all user history, rules, quarantine, and settings
    /// (which live under %LocalAppData%\LockTier and %ProgramData%\LockTier).
    /// </summary>
    internal static int CleanStaleInstallDirBinaries(
        string installDir,
        IReadOnlySet<string> currentManagedFiles,
        Action<string> report)
    {
        if (string.IsNullOrWhiteSpace(installDir) || !Directory.Exists(installDir) || StorageSafety.IsReparsePointInPath(installDir))
        {
            return 0;
        }

        var selfPath = string.IsNullOrWhiteSpace(Environment.ProcessPath)
            ? string.Empty
            : Path.GetFullPath(Environment.ProcessPath);

        var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Scope cleanup strictly to previously tracked managedFiles in install.json that are no longer
        // in the new payload so unrelated binaries in a shared install directory are never deleted.
        var manifestPath = Path.Combine(installDir, "install.json");
        if (File.Exists(manifestPath))
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(manifestPath));
                if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                    doc.RootElement.TryGetProperty("managedFiles", out var arr) &&
                    arr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var el in arr.EnumerateArray())
                    {
                        if (el.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(el.GetString()))
                        {
                            candidates.Add(el.GetString()!.Replace('/', Path.DirectorySeparatorChar));
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
            }
        }

        var fullInstallRoot = Path.GetFullPath(installDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var removed = 0;
        foreach (var rel in candidates)
        {
            if (currentManagedFiles.Contains(rel) || currentManagedFiles.Contains(rel.Replace('\\', '/')))
            {
                continue;
            }

            try
            {
                var full = Path.GetFullPath(Path.Combine(installDir, rel));
                if (!full.StartsWith(fullInstallRoot, StringComparison.OrdinalIgnoreCase) ||
                    !File.Exists(full) ||
                    StorageSafety.IsReparsePointInPath(full) ||
                    string.Equals(full, selfPath, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                DeleteFileWithRetry(full);
                removed++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                report($"Skipped locked obsolete file '{rel}': {ex.Message}");
            }
        }

        return removed;
    }

    /// <summary>
    /// Offline ECDSA P-256 license verification and Enterprise managed-policy provisioning shared by
    /// both the GUI Enterprise setup tab and headless --silent MDM deployments.
    /// </summary>
    internal static string? ProvisionEnterpriseArtifacts(
        SetupOptions options,
        Action<string> report,
        string? programDataRootOverride = null,
        string? localAppDataRootOverride = null)
    {
        try
        {
            var programDataBase = string.IsNullOrWhiteSpace(programDataRootOverride)
                ? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
                : programDataRootOverride;
            var localAppDataBase = string.IsNullOrWhiteSpace(localAppDataRootOverride)
                ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
                : localAppDataRootOverride;

            var programDataDir = Path.Combine(programDataBase, "LockTier");
            var localDataDir = Path.Combine(localAppDataBase, "LockTier");

            string? rawKey = null;
            if (!string.IsNullOrWhiteSpace(options.InlineLicenseKey))
            {
                rawKey = options.InlineLicenseKey.Trim();
            }
            else if (!string.IsNullOrWhiteSpace(options.LicenseFilePath))
            {
                rawKey = File.ReadAllText(options.LicenseFilePath, Encoding.UTF8).Trim();
            }

            string? verifiedTier = null;
            if (!string.IsNullOrWhiteSpace(rawKey))
            {
                var verified = LockTierLicenseVerifier.Verify(rawKey);
                if (!verified.IsValid)
                {
                    return $"Enterprise license failed offline ECDSA P-256 verification: {verified.StatusMessage}";
                }

                verifiedTier = verified.Tier;
                var isEnterpriseTier = string.Equals(verified.Tier, "Enterprise", StringComparison.OrdinalIgnoreCase);

                if (isEnterpriseTier && TryWriteAtomicText(programDataDir, "license.key", rawKey + Environment.NewLine, out var machinePath))
                {
                    report($"Enterprise license verified offline ({verified.Organization} · {verified.Tier} · {verified.Seats} seat(s)) and installed to {machinePath}.");
                }
                else if (TryWriteAtomicText(localDataDir, "license.key", rawKey + Environment.NewLine, out var userPath))
                {
                    report($"{verified.Tier} license verified offline ({verified.Organization} · {verified.Seats} seat(s)) and installed to per-user store {userPath}.");
                }
                else if (!isEnterpriseTier && TryWriteAtomicText(programDataDir, "license.key", rawKey + Environment.NewLine, out var fallbackMachinePath))
                {
                    report($"{verified.Tier} license verified offline ({verified.Organization} · {verified.Seats} seat(s)) and installed to {fallbackMachinePath}.");
                }
                else
                {
                    return "Could not write license.key to %LocalAppData%\\LockTier or %ProgramData%\\LockTier.";
                }
            }

            string? policyJson = null;
            var strictOfflineInPolicy = options.ForceStrictOfflinePreset;
            var isNonEnterprisePersonalLicense = !string.IsNullOrWhiteSpace(verifiedTier) &&
                                                 !string.Equals(verifiedTier, "Enterprise", StringComparison.OrdinalIgnoreCase);
            if (!string.IsNullOrWhiteSpace(options.PolicyFilePath))
            {
                var rawPolicy = File.ReadAllText(options.PolicyFilePath, Encoding.UTF8);
                using var parsedDoc = JsonDocument.Parse(rawPolicy);
                if (parsedDoc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return "Enterprise policy file must be a JSON object.";
                }

                strictOfflineInPolicy = parsedDoc.RootElement.TryGetProperty("forceStrictOffline", out var soEl) &&
                                        soEl.ValueKind == JsonValueKind.True;
                policyJson = rawPolicy;
            }
            else if (options.ApplyEnterpriseHardenedPreset && !isNonEnterprisePersonalLicense)
            {
                policyJson = JsonSerializer.Serialize(new
                {
                    lockProtectionOn = true,
                    lockPrivacyShieldOn = true,
                    forceNeuralGuardOn = true,
                    forceStrictOffline = options.ForceStrictOfflinePreset,
                    enforceCircuitBreaker = true,
                    circuitBreakerMaxDenials = 5,
                    forceOutboundPiiDlp = true,
                    forceInboundPiiDlp = true,
                    requireGatewayAuth = true,
                }, ManifestJsonOptions);
            }

            if (!string.IsNullOrWhiteSpace(policyJson))
            {
                if (TryWriteAtomicText(programDataDir, "managed-policy.json", policyJson, out var policyDest))
                {
                    report($"Enterprise managed policy deployed to {policyDest} (Strict Offline={(strictOfflineInPolicy ? "ON" : "OFF")}).");
                }
                else
                {
                    return "Administrator privileges are required to write managed-policy.json to %ProgramData%\\LockTier (re-run Setup elevated or deploy via GPO/Intune).";
                }
            }

            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or ArgumentException)
        {
            return ex.Message;
        }
    }

    private static bool TryWriteAtomicText(string directory, string fileName, string content, out string destinationPath)
    {
        destinationPath = Path.Combine(directory, fileName);
        try
        {
            if (StorageSafety.IsReparsePointInPath(directory) || StorageSafety.IsReparsePointInPath(destinationPath))
            {
                return false;
            }

            Directory.CreateDirectory(directory);
            if (StorageSafety.IsReparsePointInPath(directory) || StorageSafety.IsReparsePointInPath(destinationPath))
            {
                return false;
            }

            var tmp = destinationPath + ".tmp-" + Guid.NewGuid().ToString("N");
            try
            {
                File.WriteAllText(tmp, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                File.Move(tmp, destinationPath, overwrite: true);
                return true;
            }
            finally
            {
                try
                {
                    if (File.Exists(tmp))
                    {
                        File.Delete(tmp);
                    }
                }
                catch
                {
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static async Task<SetupInstallResult> UninstallAsync(
        SetupOptions options,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var log = new List<string>();
        var clock = Stopwatch.StartNew();
        void Report(string message)
        {
            var line = string.Create(CultureInfo.InvariantCulture, $"[{clock.Elapsed:mm\\:ss}] {message}");
            log.Add(line);
            progress?.Report(line);
        }

        try
        {
            var installDirError = ValidateInstallDirSafety(options.InstallDir);
            if (installDirError is not null)
            {
                return new SetupInstallResult(false, installDirError, log);
            }

            if (!StopRunningDesktopProcesses(Report, options.InstallDir))
            {
                return new SetupInstallResult(false, "LockTier is running and could not be closed automatically.", log);
            }

            if (StorageSafety.IsReparsePointInPath(options.InstallDir))
            {
                return new SetupInstallResult(
                    false,
                    "Install location contains a junction or symbolic link. Refusing to uninstall from an unsafe path.",
                    log);
            }

            Report($"Uninstalling LockTier from {options.InstallDir}...");
            StopInstallDirServiceProcesses(options.InstallDir, Report);

            var issues = new List<string>();
            var serviceExe = Path.Combine(options.InstallDir, "LockTier.Service.exe");
            var protectedServiceExe = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "LockTier",
                "Service",
                "LockTier.Service.exe");
            var legacyProtectedServiceExe = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "LockTier",
                "LockTier.Service.exe");
            var uninstallHelper = File.Exists(protectedServiceExe) && !StorageSafety.IsReparsePointInPath(protectedServiceExe)
                ? protectedServiceExe
                : File.Exists(legacyProtectedServiceExe) && !StorageSafety.IsReparsePointInPath(legacyProtectedServiceExe)
                    ? legacyProtectedServiceExe
                    : File.Exists(serviceExe) &&
                      !StorageSafety.IsReparsePointInPath(serviceExe) &&
                      ProtectionServiceInstall.IsProtectedProgramFilesLockTierPath(serviceExe)
                        ? serviceExe
                        : null;

            var programFilesRoot = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "LockTier");
            var isUninstallingProgramFiles = string.Equals(
                Path.GetFullPath(options.InstallDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                Path.GetFullPath(programFilesRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar),
                StringComparison.OrdinalIgnoreCase);
            var activeProgramFilesDesktop = !isUninstallingProgramFiles &&
                File.Exists(Path.Combine(programFilesRoot, "LockTier.Desktop.exe"));

            var serviceRegistered = await IsWindowsServiceRegisteredAsync(cancellationToken).ConfigureAwait(false);
            if (uninstallHelper is not null && !activeProgramFilesDesktop)
            {
                Report("Removing LockTier Windows service, LockTier:: firewall rules, and restoring DNS (elevation prompt)...");
                var helperArgs = options.RemoveData
                    ? "--uninstall-service --remove-data"
                    : "--uninstall-service";
                try
                {
                    using var proc = Process.Start(new ProcessStartInfo
                    {
                        FileName = uninstallHelper,
                        Arguments = helperArgs,
                        UseShellExecute = true,
                        Verb = "runas",
                        CreateNoWindow = true,
                        WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden,
                    });
                    if (proc is not null)
                    {
                        await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
                        Report(proc.ExitCode == 0
                            ? "LockTier Windows service and LockTier:: firewall rules removed."
                            : $"LockTier service uninstaller exited with code {proc.ExitCode}.");
                        if (proc.ExitCode != 0)
                        {
                            issues.Add($"Elevated service/firewall cleanup exited with code {proc.ExitCode}.");
                        }
                    }
                    else
                    {
                        issues.Add("Elevated service/firewall cleanup did not start.");
                    }

                    // K4: Remove the machine-wide protected service binary if still present after service deletion
                    // (e.g. when uninstall is run from a different Administrator profile than the original installer).
                    foreach (var leftover in new[] { protectedServiceExe, legacyProtectedServiceExe })
                    {
                        try
                        {
                            if (File.Exists(leftover))
                            {
                                if (StorageSafety.IsReparsePointInPath(leftover))
                                {
                                    Report($"Refused to remove '{leftover}' because a reparse point was detected in its path.");
                                }
                                else
                                {
                                    File.Delete(leftover);
                                    Report($"Removed protected service binary '{leftover}'.");
                                }
                            }
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            Report($"Could not remove '{leftover}': {ex.Message}");
                        }
                    }
                }
                catch (System.ComponentModel.Win32Exception exception) when (exception.NativeErrorCode == 1223)
                {
                    issues.Add("Administrator approval was cancelled; the Windows service or LockTier:: firewall rules may still exist.");
                    Report(issues[^1]);
                }
                catch (Exception exception) when (exception is System.ComponentModel.Win32Exception or InvalidOperationException)
                {
                    issues.Add($"Could not run elevated service/firewall cleanup: {exception.Message}");
                    Report(issues[^1]);
                }
            }
            else if (serviceRegistered)
            {
                issues.Add("LockTier Windows service is still registered because the service helper binary was not found.");
                Report(issues[^1]);
            }

            try
            {
                RemoveAgentHooks(Report);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                issues.Add("Could not remove some LockTier agent hooks: " + exception.Message);
                Report(issues[^1]);
            }

            try
            {
                var moduleUninstaller = new OptionalModuleUninstaller();
                if (moduleUninstaller.HasBlackboxFiles || moduleUninstaller.IsBlackboxRuntimeInstalled)
                {
                    Report("Removing LockTier-installed Blackbox & Hermes runtime modules...");
                    if (moduleUninstaller.UninstallBlackboxAndWait())
                    {
                        Report("Removed LockTier-installed Blackbox & Hermes runtime.");
                    }
                    else
                    {
                        var detail = string.IsNullOrWhiteSpace(moduleUninstaller.LastError)
                            ? "cleanup script did not finish cleanly"
                            : moduleUninstaller.LastError;
                        issues.Add("Could not fully remove LockTier Blackbox/Hermes runtime: " + detail);
                        Report(issues[^1]);
                    }
                }

                if (moduleUninstaller.HasDkgFiles || moduleUninstaller.IsDkgRuntimeInstalled)
                {
                    Report("Removing LockTier-installed local DKG node module...");
                    if (moduleUninstaller.UninstallDkgAndWait())
                    {
                        Report("Removed LockTier-installed local DKG node.");
                    }
                    else
                    {
                        var detail = string.IsNullOrWhiteSpace(moduleUninstaller.LastError)
                            ? "cleanup script did not finish cleanly"
                            : moduleUninstaller.LastError;
                        issues.Add("Could not fully remove LockTier local DKG node: " + detail);
                        Report(issues[^1]);
                    }
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                issues.Add("Could not remove installed optional modules: " + exception.Message);
                Report(issues[^1]);
            }

            try
            {
                using var run = Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Run",
                    writable: true);
                run?.DeleteValue("LockTier", throwOnMissingValue: false);
                Report("Removed LockTier startup registry entry.");
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                issues.Add("Could not remove startup registry entry: " + exception.Message);
                Report(issues[^1]);
            }

            UnregisterUninstallEntry(Report);

            try
            {
                var shortcut = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                    "Microsoft",
                    "Windows",
                    "Start Menu",
                    "Programs",
                    "LockTier.lnk");
                if (File.Exists(shortcut))
                {
                    File.Delete(shortcut);
                    Report("Removed Start Menu shortcut.");
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                issues.Add("Could not remove Start Menu shortcut: " + exception.Message);
                Report(issues[^1]);
            }

            if (Directory.Exists(options.InstallDir))
            {
                StopInstallDirServiceProcesses(options.InstallDir, Report);
                StopInstallDirSidecarProcesses(options.InstallDir, Report);
                var filesToRemove = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "LockTier.Desktop.exe",
                    "LockTier.Service.exe",
                    "locktier-neurald.exe",
                    "locktier.exe",
                    "onnxruntime.dll",
                    "vcruntime140.dll",
                    "vcruntime140_1.dll",
                    "msvcp140.dll",
                    "msvcp140_1.dll",
                    "LockTier.McpGuard.exe",
                    "membridged.exe",
                    "membridge-mcp.exe",
                    @"community\feed.json",
                    "payload-sha256.json",
                    "install.json",
                    "uninstall-locktier.ps1",
                    "LockTier-Setup.exe",
                };

                var manifestPath = Path.Combine(options.InstallDir, "install.json");
                if (File.Exists(manifestPath) && !StorageSafety.IsReparsePointInPath(manifestPath))
                {
                    try
                    {
                        using var doc = JsonDocument.Parse(File.ReadAllText(manifestPath));
                        if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                            doc.RootElement.TryGetProperty("managedFiles", out var arr) &&
                            arr.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var el in arr.EnumerateArray())
                            {
                                if (el.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(el.GetString()))
                                {
                                    filesToRemove.Add(el.GetString()!.Replace('/', Path.DirectorySeparatorChar));
                                }
                            }
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
                    {
                    }
                }

                var fullInstallRoot = Path.GetFullPath(options.InstallDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
                var selfPath = string.IsNullOrWhiteSpace(Environment.ProcessPath)
                    ? string.Empty
                    : Path.GetFullPath(Environment.ProcessPath);
                foreach (var relPath in filesToRemove)
                {
                    var path = Path.GetFullPath(Path.Combine(options.InstallDir, relPath));
                    if (!path.StartsWith(fullInstallRoot, StringComparison.OrdinalIgnoreCase) ||
                        !File.Exists(path) ||
                        StorageSafety.IsReparsePointInPath(path))
                    {
                        continue;
                    }

                    if (string.Equals(path, selfPath, StringComparison.OrdinalIgnoreCase))
                    {
                        // Running directly from the installed copy; cannot delete self synchronously.
                        continue;
                    }

                    try
                    {
                        DeleteFileWithRetry(path);
                        Report($"Removed {relPath}.");
                    }
                    catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                    {
                        issues.Add($"Could not remove {relPath}: {exception.Message}");
                    }
                }

                try
                {
                    BundledLegalFiles.Remove(options.InstallDir);
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                    issues.Add("Could not remove the license files: " + exception.Message);
                    Report(issues[^1]);
                }

                var communityDir = Path.Combine(options.InstallDir, "community");
                if (Directory.Exists(communityDir) &&
                    !StorageSafety.IsReparsePointInPath(communityDir) &&
                    !Directory.EnumerateFileSystemEntries(communityDir).Any())
                {
                    Directory.Delete(communityDir);
                    Report("Removed empty community feed folder.");
                }

                if (!Directory.EnumerateFileSystemEntries(options.InstallDir).Any())
                {
                    Directory.Delete(options.InstallDir);
                    Report("Removed empty install directory.");
                }
            }

            var userLockTierDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier");
            if (options.RemoveData)
            {
                try
                {
                    if (Directory.Exists(userLockTierDir) && !StorageSafety.IsReparsePointInPath(userLockTierDir))
                    {
                        Directory.Delete(userLockTierDir, recursive: true);
                        Report("Removed per-user LockTier settings and history folder.");
                    }
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                    issues.Add("Could not remove per-user LockTier data: " + exception.Message);
                    Report(issues[^1]);
                }
            }
            else
            {
                if (!StorageSafety.IsReparsePointInPath(userLockTierDir))
                {
                    foreach (var marker in new[] { SetupDefaults.ProfileFileName, "startup.json" })
                    {
                        var path = Path.Combine(userLockTierDir, marker);
                        if (File.Exists(path) && !StorageSafety.IsReparsePointInPath(path))
                        {
                            File.Delete(path);
                        }
                    }
                }

                Report("Kept user configuration and history data (re-run uninstall with --remove-data to purge).");
            }

            var warning = issues.Count > 0 ? string.Join(" ", issues) : null;
            var partialSuccess = warning is not null;
            Report(partialSuccess
                ? "LockTier uninstall finished with warnings."
                : "LockTier uninstall finished.");
            return new SetupInstallResult(
                Success: !partialSuccess,
                Message: partialSuccess
                    ? "LockTier uninstall completed with warnings — review the log (firewall rules or service cleanup may need attention)."
                    : "LockTier was uninstalled cleanly.",
                Log: log,
                Warning: warning,
                CoreInstalled: false,
                PartialSuccess: partialSuccess);
        }
        catch (OperationCanceledException)
        {
            return new SetupInstallResult(false, "Uninstall was cancelled.", log);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return new SetupInstallResult(false, "Uninstall failed: " + exception.Message, log);
        }
    }

    internal const string WindowsServiceQueryArguments = "query LockTier";

    private static async Task<bool> IsWindowsServiceRegisteredAsync(CancellationToken cancellationToken)
    {
        try
        {
            var scPath = Path.Combine(Environment.SystemDirectory, "sc.exe");
            using var proc = Process.Start(new ProcessStartInfo(scPath, WindowsServiceQueryArguments)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            if (proc is null)
            {
                return false;
            }

            await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            return proc.ExitCode == 0;
        }
        catch (Exception exception) when (exception is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return false;
        }
    }

    private static async Task<PayloadPaths> ExtractPayloadAsync(
        string tempDir,
        Action<string> report,
        CancellationToken cancellationToken)
    {
        await TryExtractPayloadArchiveAsync(tempDir, cancellationToken).ConfigureAwait(false);

        var desktop = ExistingOrNull(Path.Combine(tempDir, "LockTier.Desktop.exe"))
            ?? await ExtractResourceAsync(
                PayloadPrefix + "LockTier.Desktop.exe",
                Path.Combine(tempDir, "LockTier.Desktop.exe"),
                cancellationToken).ConfigureAwait(false);
        var service = ExistingOrNull(Path.Combine(tempDir, "LockTier.Service.exe"))
            ?? await ExtractResourceAsync(
                PayloadPrefix + "LockTier.Service.exe",
                Path.Combine(tempDir, "LockTier.Service.exe"),
                cancellationToken).ConfigureAwait(false);
        var community = ExistingOrNull(Path.Combine(tempDir, "community", "feed.json"))
            ?? await ExtractResourceAsync(
                PayloadPrefix + "community.feed.json",
                Path.Combine(tempDir, "community", "feed.json"),
                cancellationToken).ConfigureAwait(false);

        if (desktop is null || service is null)
        {
            report("Embedded setup payload is missing or incomplete. Re-download the official LockTier-Setup.exe.");
        }

        return new PayloadPaths(desktop, service, community);
    }

    private static bool VerifyExtractedPayloadIntegrity(
        string tempDir,
        PayloadPaths payload,
        Action<string> report,
        out Dictionary<string, string>? expectedHashes,
        out string error)
    {
        using var manifest = Assembly.GetExecutingAssembly()
            .GetManifestResourceStream(PayloadPrefix + "payload-sha256.json");
        using var zipProbe = Assembly.GetExecutingAssembly()
            .GetManifestResourceStream(PayloadPrefix + "zip");
        return VerifyExtractedPayloadIntegrityCore(
            tempDir,
            payload.DesktopPath,
            payload.ServicePath,
            manifest,
            hasEmbeddedArchive: zipProbe is not null,
            report,
            out expectedHashes,
            out error);
    }

    internal static bool VerifyExtractedPayloadIntegrityCore(
        string tempDir,
        string? desktopPath,
        string? servicePath,
        Stream? manifestStream,
        bool hasEmbeddedArchive,
        Action<string> report,
        out string error) =>
        VerifyExtractedPayloadIntegrityCore(
            tempDir,
            desktopPath,
            servicePath,
            manifestStream,
            hasEmbeddedArchive,
            report,
            out _,
            out error);

    private static bool VerifyExtractedPayloadIntegrityCore(
        string tempDir,
        string? desktopPath,
        string? servicePath,
        Stream? manifestStream,
        bool hasEmbeddedArchive,
        Action<string> report,
        out Dictionary<string, string>? normalizedExpectedHashes,
        out string error)
    {
        normalizedExpectedHashes = null;
        error = string.Empty;
        try
        {
            if (!Directory.Exists(tempDir))
            {
                error = "Setup payload integrity check failed: extraction directory is missing.";
                report(error);
                return false;
            }

            if (StorageSafety.IsReparsePointInPath(tempDir))
            {
                error = "Setup payload integrity check failed: extraction directory contains a reparse point.";
                report(error);
                return false;
            }

            // 1. Integrity manifest MUST come from the setup executable's embedded resource.
            // A payload-sha256.json inside the writable extraction directory is attacker-controlled
            // and must never be trusted (fail closed on its presence).
            var manifestPath = Path.Combine(tempDir, "payload-sha256.json");
            if (File.Exists(manifestPath))
            {
                error = "Setup payload integrity check failed: unexpected payload-sha256.json in extraction directory.";
                report(error);
                return false;
            }

            Dictionary<string, string>? expectedHashes = null;
            if (manifestStream is not null)
            {
                expectedHashes = JsonSerializer.Deserialize<Dictionary<string, string>>(manifestStream);
            }

            if (hasEmbeddedArchive && (expectedHashes is null || expectedHashes.Count == 0))
            {
                error = "Setup payload integrity check failed: embedded payload-sha256.json manifest is missing. Re-download the official LockTier-Setup.exe.";
                report(error);
                return false;
            }

            var root = Path.GetFullPath(tempDir)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var rootPrefix = root + Path.DirectorySeparatorChar;
            var pathComparison = OperatingSystem.IsWindows()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;

            if (expectedHashes is not null && expectedHashes.Count > 0)
            {
                var normalized = new Dictionary<string, string>(
                    OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
                foreach (var (rawName, rawHash) in expectedHashes)
                {
                    var fileName = (rawName ?? string.Empty).Replace('\\', '/').TrimStart('/');
                    var expectedHex = (rawHash ?? string.Empty).Trim();
                    if (fileName.Length == 0 ||
                        fileName.Contains("..", StringComparison.Ordinal) ||
                        expectedHex.Length != 64 ||
                        !expectedHex.All(Uri.IsHexDigit) ||
                        !normalized.TryAdd(fileName, expectedHex))
                    {
                        error = $"Setup payload integrity check failed: malformed manifest entry '{rawName}'.";
                        report(error);
                        return false;
                    }
                }

                foreach (var (fileName, expectedHex) in normalized)
                {
                    var targetPath = Path.GetFullPath(Path.Combine(root, fileName));
                    if (!targetPath.StartsWith(rootPrefix, pathComparison))
                    {
                        error = $"Setup payload integrity check failed: manifest path escapes extraction directory '{fileName}'.";
                        report(error);
                        return false;
                    }

                    if (StorageSafety.IsReparsePointInPath(targetPath))
                    {
                        error = $"Setup payload integrity check failed: extracted file '{fileName}' traverses a reparse point.";
                        report(error);
                        return false;
                    }

                    if (!File.Exists(targetPath))
                    {
                        error = $"Setup payload integrity check failed: missing expected file '{fileName}'.";
                        report(error);
                        return false;
                    }

                    byte[] actualHash;
                    using (var fs = new FileStream(targetPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                    {
                        actualHash = SHA256.HashData(fs);
                    }

                    var expectedHash = Convert.FromHexString(expectedHex);
                    if (actualHash.Length != expectedHash.Length ||
                        !CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
                    {
                        error = $"Setup payload integrity check failed: SHA-256 mismatch for '{fileName}'. Re-download the official LockTier-Setup.exe.";
                        report(error);
                        return false;
                    }
                }

                foreach (var extracted in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
                {
                    var relative = Path.GetRelativePath(root, extracted).Replace('\\', '/');
                    if (!normalized.ContainsKey(relative))
                    {
                        error = $"Setup payload integrity check failed: unexpected file '{relative}' in extraction directory.";
                        report(error);
                        return false;
                    }
                }

                normalizedExpectedHashes = normalized;
                report($"Verified embedded SHA-256 integrity manifest ({normalized.Count} file(s)).");
            }

            // 2. Verify extracted core Windows executables carry valid MZ/PE headers.
            foreach (var exePath in new[] { desktopPath, servicePath })
            {
                if (string.IsNullOrWhiteSpace(exePath) || !HasValidPeHeader(exePath))
                {
                    error = $"Setup payload integrity check failed: '{Path.GetFileName(exePath)}' is corrupted or not a valid Windows executable.";
                    report(error);
                    return false;
                }
            }

            return true;
        }
        catch (Exception ex) when (ex is
                     IOException or UnauthorizedAccessException or JsonException or FormatException or
                     ArgumentException or NotSupportedException)
        {
            error = $"Setup payload integrity check failed: {ex.Message}";
            report(error);
            return false;
        }
    }

    private static bool HasValidPeHeader(string path)
    {
        if (!File.Exists(path))
        {
            return false;
        }

        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (fs.Length < 0x100)
        {
            return false;
        }

        Span<byte> dos = stackalloc byte[64];
        if (fs.Read(dos) < 64 || dos[0] != (byte)'M' || dos[1] != (byte)'Z')
        {
            return false;
        }

        var peOffset = BitConverter.ToInt32(dos.Slice(60, 4));
        if (peOffset < 64 || peOffset + 4 > fs.Length)
        {
            return false;
        }

        fs.Seek(peOffset, SeekOrigin.Begin);
        Span<byte> peSig = stackalloc byte[4];
        return fs.Read(peSig) == 4 &&
               peSig[0] == (byte)'P' &&
               peSig[1] == (byte)'E' &&
               peSig[2] == 0 &&
               peSig[3] == 0;
    }

    private static async Task TryExtractPayloadArchiveAsync(string tempDir, CancellationToken cancellationToken)
    {
        await using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(PayloadPrefix + "zip");
        if (stream is null)
        {
            return;
        }

        var root = Path.GetFullPath(tempDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
        foreach (var entry in archive.Entries)
        {
            if (string.IsNullOrEmpty(entry.Name))
            {
                continue;
            }

            var destination = Path.GetFullPath(Path.Combine(tempDir, entry.FullName));
            if (!destination.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"Archive entry escapes temp directory: {entry.FullName}");
            }

            if (StorageSafety.IsReparsePointInPath(destination))
            {
                throw new IOException($"Refusing to extract payload entry through a reparse point: {entry.FullName}");
            }

            var parentDir = Path.GetDirectoryName(destination)!;
            Directory.CreateDirectory(parentDir);
            if (StorageSafety.IsReparsePointInPath(parentDir))
            {
                throw new IOException($"Refusing to extract payload entry into a reparse point directory: {entry.FullName}");
            }

            await using var entryStream = entry.Open();
            await using var file = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            await entryStream.CopyToAsync(file, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task<string?> ExtractResourceAsync(
        string resourceName,
        string destination,
        CancellationToken cancellationToken)
    {
        await using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(resourceName);
        if (stream is null)
        {
            return null;
        }

        if (StorageSafety.IsReparsePointInPath(destination))
        {
            throw new IOException($"Refusing to extract embedded resource through a reparse point: {destination}");
        }

        var parentDir = Path.GetDirectoryName(destination)!;
        Directory.CreateDirectory(parentDir);
        if (StorageSafety.IsReparsePointInPath(parentDir))
        {
            throw new IOException($"Refusing to extract embedded resource into a reparse point directory: {destination}");
        }

        await using var file = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        await stream.CopyToAsync(file, cancellationToken).ConfigureAwait(false);
        return destination;
    }

    private static string? ExistingOrNull(string path) => File.Exists(path) ? path : null;

    /// <summary>
    /// P0-1: Elevated single-file helper invoked via <c>LockTier-Setup.exe --stage-and-install-service</c>.
    /// Extracts the service runtime directly from the embedded payload ZIP into hardened
    /// <c>%ProgramFiles%\LockTier\Service\</c>, verifies every staged file against the embedded
    /// <c>payload-sha256.json</c> manifest, and executes
    /// <c>%ProgramFiles%\LockTier\Service\LockTier.Service.exe --install-service</c>.
    /// </summary>
    internal static async Task<int> StageAndInstallServiceAsync(string[] args, CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
        {
            return 5;
        }

        using (var identity = WindowsIdentity.GetCurrent())
        {
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                Console.Error.WriteLine("LockTier service staging requires administrator rights.");
                return 5;
            }
        }

        string? allowedSid = null;
        string? clientDir = null;
        var enableShield = false;
        var enablePrivacy = false;

        for (var i = 1; i < args.Length; i++)
        {
            if (string.Equals(args[i], "--allowed-sid", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                allowedSid = args[++i];
            }
            else if (string.Equals(args[i], "--client-dir", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                clientDir = args[++i];
            }
            else if (string.Equals(args[i], "--enable-shield", StringComparison.OrdinalIgnoreCase))
            {
                enableShield = true;
            }
            else if (string.Equals(args[i], "--enable-privacy", StringComparison.OrdinalIgnoreCase))
            {
                enablePrivacy = true;
            }
        }

        var programFilesLockTier = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "LockTier");
        var serviceDir = Path.Combine(programFilesLockTier, "Service");
        if (StorageSafety.IsReparsePointInPath(programFilesLockTier) ||
            StorageSafety.IsReparsePointInPath(serviceDir))
        {
            Console.Error.WriteLine("Refusing to stage service runtime through a junction or symbolic link.");
            return 7;
        }

        try
        {
            // Stop any running LockTier Windows service cleanly via SCM before overwriting files.
            StopWindowsServiceViaScm(_ => { });

            HardenProgramFilesDirectory(programFilesLockTier);
            HardenProgramFilesDirectory(serviceDir);

            Dictionary<string, string> manifest;
            await using (var manifestStream = Assembly.GetExecutingAssembly()
                .GetManifestResourceStream(PayloadPrefix + "payload-sha256.json"))
            {
                if (manifestStream is null)
                {
                    Console.Error.WriteLine("Embedded payload-sha256.json manifest is missing.");
                    return 7;
                }

                var raw = await JsonSerializer.DeserializeAsync<Dictionary<string, string>>(manifestStream, cancellationToken: cancellationToken).ConfigureAwait(false);
                if (raw is null || raw.Count == 0)
                {
                    Console.Error.WriteLine("Embedded payload-sha256.json manifest is empty or malformed.");
                    return 7;
                }

                manifest = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var (rawKey, rawVal) in raw)
                {
                    var rel = (rawKey ?? string.Empty).Replace('\\', '/').TrimStart('/');
                    var hex = (rawVal ?? string.Empty).Trim();
                    if (rel.Length == 0 ||
                        rel.Contains("..", StringComparison.Ordinal) ||
                        hex.Length != 64 ||
                        !hex.All(Uri.IsHexDigit) ||
                        !manifest.TryAdd(rel, hex))
                    {
                        Console.Error.WriteLine($"Malformed embedded payload-sha256.json entry: '{rawKey}'.");
                        return 7;
                    }
                }
            }

            await using var zipStream = Assembly.GetExecutingAssembly()
                .GetManifestResourceStream(PayloadPrefix + "zip");
            if (zipStream is null)
            {
                Console.Error.WriteLine("Embedded setup-payload.zip archive is missing.");
                return 7;
            }

            var serviceRootPrefix = Path.GetFullPath(serviceDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var stagedRelativeFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            using (var archive = new ZipArchive(zipStream, ZipArchiveMode.Read))
            {
                foreach (var entry in archive.Entries)
                {
                    if (string.IsNullOrEmpty(entry.Name))
                    {
                        continue;
                    }

                    var relForward = entry.FullName.Replace('\\', '/').TrimStart('/');
                    if (!ShouldStageForWindowsService(relForward))
                    {
                        continue;
                    }

                    if (!manifest.TryGetValue(relForward, out var expectedHex))
                    {
                        Console.Error.WriteLine($"Service payload entry '{relForward}' is missing from embedded payload-sha256.json.");
                        return 7;
                    }

                    var relNative = relForward.Replace('/', Path.DirectorySeparatorChar);
                    var dstFile = Path.GetFullPath(Path.Combine(serviceDir, relNative));
                    if (!dstFile.StartsWith(serviceRootPrefix, StringComparison.OrdinalIgnoreCase) ||
                        StorageSafety.IsReparsePointInPath(dstFile))
                    {
                        Console.Error.WriteLine($"Unsafe staging target path: '{relForward}'.");
                        return 7;
                    }

                    var parentDir = Path.GetDirectoryName(dstFile)!;
                    if (!Directory.Exists(parentDir))
                    {
                        Directory.CreateDirectory(parentDir);
                        HardenProgramFilesDirectory(parentDir);
                    }

                    var tmpFile = dstFile + ".tmp-" + Guid.NewGuid().ToString("N");
                    try
                    {
                        await using (var entryStream = entry.Open())
                        await using (var outStream = File.Create(tmpFile))
                        {
                            await entryStream.CopyToAsync(outStream, cancellationToken).ConfigureAwait(false);
                        }

                        byte[] actualHash;
                        await using (var verifyStream = new FileStream(tmpFile, FileMode.Open, FileAccess.Read, FileShare.Read))
                        {
                            actualHash = await SHA256.HashDataAsync(verifyStream, cancellationToken).ConfigureAwait(false);
                        }

                        var expectedBytes = Convert.FromHexString(expectedHex);
                        if (actualHash.Length != expectedBytes.Length ||
                            !CryptographicOperations.FixedTimeEquals(actualHash, expectedBytes))
                        {
                            Console.Error.WriteLine($"Staged service file '{relForward}' failed SHA-256 verification.");
                            return 7;
                        }

                        MoveFileWithRetry(tmpFile, dstFile);
                    }
                    finally
                    {
                        if (File.Exists(tmpFile))
                        {
                            try { File.Delete(tmpFile); } catch { }
                        }
                    }

                    stagedRelativeFiles.Add(relNative);
                }
            }

            var serviceExe = Path.Combine(serviceDir, "LockTier.Service.exe");
            if (!stagedRelativeFiles.Contains("LockTier.Service.exe") || !File.Exists(serviceExe))
            {
                Console.Error.WriteLine("LockTier.Service.exe was not staged into Program Files.");
                return 7;
            }

            foreach (var existingFile in Directory.EnumerateFiles(serviceDir, "*", SearchOption.AllDirectories))
            {
                var rel = Path.GetRelativePath(serviceDir, existingFile);
                if (!stagedRelativeFiles.Contains(rel) && !StorageSafety.IsReparsePointInPath(existingFile))
                {
                    try { File.Delete(existingFile); } catch { }
                }
            }

            var installArgs = ProtectionServiceInstall.WindowsInstallArguments(allowedSid);
            if (enableShield)
            {
                installArgs += " --enable-shield";
            }

            if (enablePrivacy)
            {
                installArgs += " --enable-privacy";
            }

            if (!string.IsNullOrWhiteSpace(clientDir) &&
                Directory.Exists(clientDir) &&
                !StorageSafety.IsReparsePointInPath(clientDir))
            {
                installArgs += $" --client-dir \"{clientDir.TrimEnd('\\')}\"";
            }

            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = serviceExe,
                Arguments = installArgs,
                WorkingDirectory = serviceDir,
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            if (proc is null)
            {
                Console.Error.WriteLine("Could not start staged LockTier.Service.exe.");
                return 7;
            }

            if (!proc.WaitForExit(180_000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                Console.Error.WriteLine("Staged LockTier.Service.exe --install-service timed out.");
                return 1460;
            }

            return proc.ExitCode;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException or FormatException)
        {
            Console.Error.WriteLine($"Service staging failed: {ex.Message}");
            return 7;
        }
    }

    private static bool ShouldStageForWindowsService(string relativeForwardPath)
    {
        if (relativeForwardPath.StartsWith("licenses/", StringComparison.OrdinalIgnoreCase) ||
            relativeForwardPath.StartsWith("community/", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var fileName = Path.GetFileName(relativeForwardPath);
        if (string.Equals(fileName, "LockTier.Service.exe", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(fileName, "LockTier.Service.dll", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(fileName, "LockTier.Service.deps.json", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(fileName, "LockTier.Service.runtimeconfig.json", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            fileName.EndsWith(".deps.json", StringComparison.OrdinalIgnoreCase) ||
            fileName.EndsWith(".runtimeconfig.json", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (fileName.StartsWith("Avalonia", StringComparison.OrdinalIgnoreCase) ||
            fileName.StartsWith("SkiaSharp", StringComparison.OrdinalIgnoreCase) ||
            fileName.StartsWith("HarfBuzzSharp", StringComparison.OrdinalIgnoreCase) ||
            fileName.StartsWith("LockTier.Desktop", StringComparison.OrdinalIgnoreCase) ||
            fileName.StartsWith("LockTier.UI", StringComparison.OrdinalIgnoreCase) ||
            fileName.StartsWith("LockTier.Cli", StringComparison.OrdinalIgnoreCase) ||
            fileName.StartsWith("LockTier.McpGuard", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(fileName, "av_libglesv2.dll", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(fileName, "libSkiaSharp.dll", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(fileName, "libHarfBuzzSharp.dll", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(fileName, "onnxruntime.dll", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(fileName, "locktier.dll", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return fileName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase);
    }

    private static void HardenProgramFilesDirectory(string path)
    {
        if (StorageSafety.IsReparsePointInPath(path))
        {
            throw new IOException($"Refusing to harden reparse point directory '{path}'.");
        }

        var info = new DirectoryInfo(path);
        if (!info.Exists)
        {
            info.Create();
        }

        var security = new DirectorySecurity();
        security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        info.SetAccessControl(security);
    }

    private static string CreateSecureTempDirectory()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "locktier-setup-" + Guid.NewGuid().ToString("N"));
        var info = Directory.CreateDirectory(tempDir);
        if (StorageSafety.IsReparsePointInPath(tempDir))
        {
            throw new IOException($"Refusing to use reparse point temp extraction directory '{tempDir}'.");
        }

        if (OperatingSystem.IsWindows())
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
                systemSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                adminsSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            using var identity = WindowsIdentity.GetCurrent();
            var currentUserSid = identity.User;
            if (currentUserSid is not null && currentUserSid != systemSid && currentUserSid != adminsSid)
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    currentUserSid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            info.SetAccessControl(security);
        }

        return tempDir;
    }

    private static void CleanupDisplacedOldBinaries(string installDir)
    {
        try
        {
            if (!Directory.Exists(installDir) || StorageSafety.IsReparsePointInPath(installDir))
            {
                return;
            }

            foreach (var oldFile in Directory.EnumerateFiles(installDir, "*.old-*", SearchOption.TopDirectoryOnly))
            {
                if (!StorageSafety.IsReparsePointInPath(oldFile))
                {
                    try { File.Delete(oldFile); } catch { }
                }
            }
        }
        catch
        {
        }
    }

    private static void MoveFileWithRetry(string source, string destination, bool overwrite = true)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                File.Move(source, destination, overwrite);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // On Windows, replacing a running/mapped EXE or DLL (e.g. an elevated membridged.exe
                // or a service binary still unloading) throws UnauthorizedAccessException or IOException.
                // Renaming the in-use destination out of the way succeeds on NTFS when the caller owns
                // the install directory, allowing the new verified binary to move into place cleanly.
                if (overwrite && OperatingSystem.IsWindows() && File.Exists(destination) && attempt == 2)
                {
                    var displacedPath = destination + ".old-" + Guid.NewGuid().ToString("N")[..8];
                    if (!StorageSafety.IsReparsePointInPath(destination) &&
                        !StorageSafety.IsReparsePointInPath(displacedPath))
                    {
                        var displaced = false;
                        try
                        {
                            File.Move(destination, displacedPath, overwrite: false);
                            displaced = true;
                            File.Move(source, destination, overwrite: false);
                            try { File.Delete(displacedPath); } catch { }
                            return;
                        }
                        catch (Exception)
                        {
                            // Roll back displacedPath so the installation is never left missing destination.
                            if (displaced && !File.Exists(destination) && File.Exists(displacedPath))
                            {
                                try { File.Move(displacedPath, destination, overwrite: false); } catch { }
                            }
                        }
                    }
                }

                if (attempt >= 12)
                {
                    if (ex is UnauthorizedAccessException)
                    {
                        throw new UnauthorizedAccessException(
                            $"Access denied while replacing '{Path.GetFileName(destination)}'. " +
                            "A LockTier component may still be running with elevated privileges — " +
                            "right-click LockTier-Setup.exe and select 'Run as administrator' to update.",
                            ex);
                    }

                    throw;
                }

                Thread.Sleep(500);
            }
        }
    }

    private static void StopWindowsServiceViaScm(Action<string> report)
    {
        var scPath = Path.Combine(Environment.SystemDirectory, "sc.exe");
        try
        {
            using (var query = Process.Start(new ProcessStartInfo(scPath, "query LockTier")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            }))
            {
                if (query is null)
                {
                    return;
                }

                var output = query.StandardOutput.ReadToEnd();
                if (!query.WaitForExit(5000) || query.ExitCode != 0)
                {
                    return;
                }

                if (output.Contains("STOPPED", StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }

            // Clear failure recovery actions first so SCM does not immediately restart LockTier
            // while files in %ProgramFiles%\LockTier\ are being replaced.
            using (var clearRecovery = Process.Start(new ProcessStartInfo(scPath, "failure LockTier reset= 0 actions= \"\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            }))
            {
                clearRecovery?.WaitForExit(5000);
            }

            using (var stop = Process.Start(new ProcessStartInfo(scPath, "stop LockTier")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            }))
            {
                stop?.WaitForExit(10000);
            }

            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(45);
            while (DateTime.UtcNow < deadline)
            {
                using var poll = Process.Start(new ProcessStartInfo(scPath, "query LockTier")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                });
                if (poll is null)
                {
                    break;
                }

                var pollOut = poll.StandardOutput.ReadToEnd();
                poll.WaitForExit(5000);
                if (poll.ExitCode == 1060 || pollOut.Contains("STOPPED", StringComparison.OrdinalIgnoreCase))
                {
                    report("Stopped LockTier Windows service cleanly via SCM before updating binaries.");
                    return;
                }

                Thread.Sleep(500);
            }
        }
        catch (Exception exception) when (exception is
                     System.ComponentModel.Win32Exception or InvalidOperationException or
                     IOException or UnauthorizedAccessException)
        {
        }
    }

    /// <summary>
    /// A registered Windows service runs from Program Files and is replaced by the elevated service
    /// installer later, so it must not block a Setup upgrade. For Admin %ProgramFiles%\LockTier\
    /// in-place upgrades, cleanly stop the service via SCM (clearing recovery actions first and
    /// waiting for Stopped) instead of TerminateProcess.
    /// </summary>
    private static void StopInstallDirServiceProcesses(string installDir, Action<string> report)
    {
        var isProgramFilesInstall = ProtectionServiceInstall.IsProtectedProgramFilesLockTierPath(
            Path.Combine(installDir, "LockTier.Service.exe"));
        if (isProgramFilesInstall)
        {
            StopWindowsServiceViaScm(report);
        }

        var root = Path.GetFullPath(installDir).TrimEnd(Path.DirectorySeparatorChar) +
                   Path.DirectorySeparatorChar;
        foreach (var name in new[] { "LockTier.Service", "Ironshroud.Service", "Axiom.Service", "Netpetra.Service", "membridged", "membridge-mcp", "LockTier.McpGuard" })
        {
            foreach (var process in Process.GetProcessesByName(name))
            {
                try
                {
                    if (isProgramFilesInstall &&
                        string.Equals(name, "LockTier.Service", StringComparison.OrdinalIgnoreCase) &&
                        process.SessionId == 0)
                    {
                        // Never TerminateProcess on a session-0 Windows service; SCM stop above handles it.
                        continue;
                    }

                    var path = process.MainModule?.FileName;
                    if (path is null ||
                        !Path.GetFullPath(path).StartsWith(root, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    SetupProcessCloser.TerminateProcess(process);
                    report($"Stopped {name} from the install directory before copying.");
                }
                catch (Exception exception) when (exception is
                             System.ComponentModel.Win32Exception or InvalidOperationException or
                             NotSupportedException or IOException or UnauthorizedAccessException)
                {
                    // The copy below reports a locked file; never kill an unreadable process.
                }
                finally
                {
                    process.Dispose();
                }
            }
        }
    }

    internal static bool IsLockTierLegacyServiceBinaryPath(string scQcOutput)
    {
        if (string.IsNullOrWhiteSpace(scQcOutput))
        {
            return false;
        }

        foreach (var rawLine in scQcOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (!line.StartsWith("BINARY_PATH_NAME", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var colon = line.IndexOf(':');
            if (colon < 0 || colon + 1 >= line.Length)
            {
                continue;
            }

            var value = line[(colon + 1)..].Trim();
            string exeToken;
            if (value.StartsWith('"'))
            {
                var endQuote = value.IndexOf('"', 1);
                exeToken = endQuote > 1 ? value[1..endQuote] : value.Trim('"');
            }
            else
            {
                var firstSpace = value.IndexOf(' ');
                exeToken = firstSpace > 0 ? value[..firstSpace] : value;
            }

            var fileName = Path.GetFileName(exeToken.Trim());
            return string.Equals(fileName, "Axiom.Service.exe", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(fileName, "Ironshroud.Service.exe", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(fileName, "LockTier.Service.exe", StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    private static void StopLegacyAxiomServiceIfPresent(Action<string> report)
    {
        var scPath = Path.Combine(Environment.SystemDirectory, "sc.exe");
        foreach (var legacyService in new[] { "Axiom", "Ironshroud" })
        {
            try
            {
                using var qc = Process.Start(new ProcessStartInfo(scPath, $"qc {legacyService}")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                });
                if (qc is null)
                {
                    continue;
                }

                var qcOutTask = qc.StandardOutput.ReadToEndAsync();
                var qcErrTask = qc.StandardError.ReadToEndAsync();
                if (!qc.WaitForExit(4000))
                {
                    try { qc.Kill(entireProcessTree: true); } catch { }
                    continue;
                }

                _ = qcErrTask.Wait(250);
                var qcOutput = qcOutTask.Wait(250) ? qcOutTask.Result : string.Empty;
                if (qc.ExitCode != 0 || !IsLockTierLegacyServiceBinaryPath(qcOutput))
                {
                    continue;
                }

                report($"Legacy {legacyService} Windows service detected — stopping and disabling before registering LockTier.");
                using var stop = Process.Start(new ProcessStartInfo(scPath, $"stop {legacyService}")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                });
                stop?.WaitForExit(5000);

                using var disable = Process.Start(new ProcessStartInfo(scPath, $"config {legacyService} start= disabled")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                });
                disable?.WaitForExit(4000);
            }
            catch (Exception exception) when (exception is
                         System.ComponentModel.Win32Exception or InvalidOperationException or
                         IOException or UnauthorizedAccessException)
            {
                // Best-effort legacy service cleanup; never block LockTier installation.
            }
        }
    }

    private static void CopyFile(string source, string destination, bool overwrite) =>
        CopyFileVerified(source, destination, overwrite, expectedSha256: null);

    private static void CopyFileVerified(string source, string destination, bool overwrite, string? expectedSha256)
    {
        if (StorageSafety.IsReparsePointInPath(source))
        {
            throw new IOException("Refusing to read a payload file through a junction or symbolic link: " + source);
        }

        if (StorageSafety.IsReparsePointInPath(destination))
        {
            throw new IOException("Refusing to write a payload file through a junction or symbolic link: " + destination);
        }

        var parentDir = Path.GetDirectoryName(destination);
        if (!string.IsNullOrWhiteSpace(parentDir) && StorageSafety.IsReparsePointInPath(parentDir))
        {
            throw new IOException("Refusing to write a payload file into a junction or symbolic link directory: " + parentDir);
        }

        var tmpDestination = destination + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            byte[] actualHash;
            using (var sourceStream = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var destStream = new FileStream(tmpDestination, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                var buffer = new byte[81920];
                int bytesRead;
                while ((bytesRead = sourceStream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    hasher.AppendData(buffer, 0, bytesRead);
                    destStream.Write(buffer, 0, bytesRead);
                }

                destStream.Flush();
                actualHash = hasher.GetHashAndReset();
            }

            if (!string.IsNullOrWhiteSpace(expectedSha256))
            {
                var expectedBytes = Convert.FromHexString(expectedSha256);
                if (actualHash.Length != expectedBytes.Length ||
                    !CryptographicOperations.FixedTimeEquals(actualHash, expectedBytes))
                {
                    throw new IOException(
                        $"Setup payload integrity check failed while copying '{Path.GetFileName(destination)}': SHA-256 mismatch.");
                }
            }

            if (StorageSafety.IsReparsePointInPath(destination))
            {
                throw new IOException("Refusing to write a payload file through a junction or symbolic link: " + destination);
            }

            // The service may still be releasing its image after a stop request; retry briefly instead
            // of failing the whole upgrade on a sharing violation.
            MoveFileWithRetry(tmpDestination, destination, overwrite);
        }
        finally
        {
            if (File.Exists(tmpDestination))
            {
                try { File.Delete(tmpDestination); } catch { }
            }
        }
    }

    internal static void DeleteFileWithRetry(string path)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                File.Delete(path);
                return;
            }
            catch (IOException) when (attempt < 10)
            {
                Thread.Sleep(1000);
            }
        }
    }

    private static string HashFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private static async Task<bool> WaitForEndpointAsync(string url, CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < 30; attempt++)
        {
            try
            {
                using var response = await ProbeClient.GetAsync(url, cancellationToken).ConfigureAwait(false);
                if (response.IsSuccessStatusCode)
                {
                    return true;
                }
            }
            catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
            {
            }

            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
        }

        return false;
    }

    /// <summary>
    /// Waits for the resolved DKG home to prove its own token. A 401 does not heal while the node
    /// runs, so it is reported immediately instead of retrying for the full window.
    /// </summary>
    private static async Task<DkgIdentity> WaitForDkgIdentityAsync(
        string home,
        Action<string>? report,
        CancellationToken cancellationToken)
    {
        DkgIdentity? last = null;
        // The node's first start initialises its store before the identity endpoint answers; the lab
        // took well over 30 s, so give it up to 90 s and say what is happening instead of failing
        // with "could not be initialized" while the node is still coming up (issue #381).
        const int attempts = 90;
        for (var attempt = 0; attempt < attempts; attempt++)
        {
            last = await DkgIdentityProbe.CheckAsync(home, cancellationToken: cancellationToken)
                .ConfigureAwait(false);
            if (last.Verified || last.StatusCode is 401)
            {
                return last;
            }

            if (report is not null && attempt is 29 or 59)
            {
                report($"DKG identity not verified after {attempt + 1}s; the node may still be starting " +
                       $"({last.Summary}).");
            }

            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
        }

        return last!;
    }

    private static string? ReadConfigOrNull(string path)
    {
        try
        {
            return File.Exists(path) ? File.ReadAllText(path) : null;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// True when Blackbox reports that its own DKG node is reachable and gives its loopback URL.
    /// In that case the complete installation skips LockTier's standalone node.
    /// </summary>
    private static async Task<bool> TryWaitForBlackboxDkgAsync(CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < 30; attempt++)
        {
            try
            {
                using var response = await ProbeClient
                    .GetAsync("http://127.0.0.1:9700/api/graph-status", cancellationToken)
                    .ConfigureAwait(false);
                if (response.IsSuccessStatusCode)
                {
                    var body = await response.Content
                        .ReadAsStringAsync(cancellationToken)
                        .ConfigureAwait(false);
                    using var document = JsonDocument.Parse(body);
                    var root = document.RootElement;
                    if (root.ValueKind == JsonValueKind.Object &&
                        root.TryGetProperty("node_reachable", out var reachable) &&
                        reachable.ValueKind == JsonValueKind.True &&
                        root.TryGetProperty("dkg_url", out var dkgUrl) &&
                        dkgUrl.ValueKind == JsonValueKind.String &&
                        !string.IsNullOrWhiteSpace(dkgUrl.GetString()))
                    {
                        return true;
                    }
                }
            }
            catch (Exception exception) when (exception is HttpRequestException or JsonException)
            {
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
            }

            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
        }

        return false;
    }

    private static void CleanupLegacyInstall()
    {
        try
        {
            var localPrograms = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Programs");
            foreach (var legacyName in new[] { "Netpetra", "Axiom", "Ironshroud", "IronShroud" })
            {
                var legacyDir = Path.Combine(localPrograms, legacyName);
                if (Directory.Exists(legacyDir) && !StorageSafety.IsReparsePointInPath(legacyDir))
                {
                    foreach (var file in new[]
                             {
                                 "Netpetra.Desktop.exe", "Netpetra.Service.exe", "Netpetra-Setup.exe",
                                 "Axiom.Desktop.exe", "Axiom.Service.exe", "Axiom-Setup.exe",
                                 "Ironshroud.Desktop.exe", "Ironshroud.Service.exe", "Ironshroud-Setup.exe",
                                 "IronShroud.Desktop.exe", "IronShroud.Service.exe", "IronShroud-Setup.exe",
                                 "install.json", "LockTier.Desktop.exe", "LockTier.Service.exe",
                             })
                    {
                        var path = Path.Combine(legacyDir, file);
                        if (File.Exists(path) && !StorageSafety.IsReparsePointInPath(path))
                        {
                            File.Delete(path);
                        }
                    }

                    var community = Path.Combine(legacyDir, "community");
                    if (Directory.Exists(community) && !StorageSafety.IsReparsePointInPath(community))
                    {
                        var entries = Directory.EnumerateFileSystemEntries(community).ToArray();
                        if (entries.Length == 0 ||
                            (entries.Length == 1 && string.Equals(Path.GetFileName(entries[0]), "feed.json", StringComparison.OrdinalIgnoreCase)))
                        {
                            Directory.Delete(community, recursive: true);
                        }
                    }

                    if (!Directory.EnumerateFileSystemEntries(legacyDir).Any())
                    {
                        Directory.Delete(legacyDir);
                    }
                }
            }

            var shortcuts = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "Microsoft",
                "Windows",
                "Start Menu",
                "Programs");
            foreach (var shortcutName in new[] { "Netpetra.lnk", "Axiom.lnk", "Ironshroud.lnk", "IronShroud.lnk" })
            {
                var legacyShortcut = Path.Combine(shortcuts, shortcutName);
                if (File.Exists(legacyShortcut))
                {
                    File.Delete(legacyShortcut);
                }
            }

            using var run = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                writable: true);
            foreach (var runValue in new[] { "Netpetra", "Axiom", "Ironshroud", "IronShroud" })
            {
                run?.DeleteValue(runValue, throwOnMissingValue: false);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
        }
    }

    private static bool CreateStartMenuShortcut(string target, string workingDirectory)
    {
        object? shell = null;
        object? shortcut = null;
        try
        {
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is null)
            {
                return false;
            }

            shell = Activator.CreateInstance(shellType);
            if (shell is null)
            {
                return false;
            }

            var shortcutPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "Microsoft",
                "Windows",
                "Start Menu",
                "Programs",
                "LockTier.lnk");
            Directory.CreateDirectory(Path.GetDirectoryName(shortcutPath)!);

            shortcut = shellType.InvokeMember(
                "CreateShortcut",
                BindingFlags.InvokeMethod,
                binder: null,
                shell,
                [shortcutPath],
                CultureInfo.InvariantCulture);

            if (shortcut is null)
            {
                return false;
            }

            var shortcutType = shortcut.GetType();
            shortcutType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut, [target],
                CultureInfo.InvariantCulture);
            shortcutType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, shortcut, [workingDirectory],
                CultureInfo.InvariantCulture);
            shortcutType.InvokeMember("Description", BindingFlags.SetProperty, null, shortcut,
                ["LockTier - Free Open-Source Network & AI Agent Security"], CultureInfo.InvariantCulture);
            shortcutType.InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null,
                CultureInfo.InvariantCulture);
            return true;
        }
        catch (Exception exception) when (exception is COMException or TargetInvocationException or IOException)
        {
            return false;
        }
        finally
        {
            if (shortcut is not null && Marshal.IsComObject(shortcut))
            {
                Marshal.FinalReleaseComObject(shortcut);
            }

            if (shell is not null && Marshal.IsComObject(shell))
            {
                Marshal.FinalReleaseComObject(shell);
            }
        }
    }

    private static void SaveLastSetupWarning(string? warning)
    {
        try
        {
            var logDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "logs");
            var path = Path.Combine(logDir, "setup-last-warning.txt");
            if (StorageSafety.IsReparsePointInPath(logDir) || StorageSafety.IsReparsePointInPath(path))
            {
                return;
            }

            if (string.IsNullOrWhiteSpace(warning))
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }

                return;
            }

            Directory.CreateDirectory(logDir);
            File.WriteAllText(path, warning);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private sealed record PayloadPaths(string? DesktopPath, string? ServicePath, string? CommunityPath)
    {
        public bool HasDesktop => DesktopPath is not null;

        public bool HasService => ServicePath is not null;
    }

    private const string UninstallRegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\LockTier";

    internal static string? NormalizeVersionString(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var trimmed = raw.Trim();
        var plus = trimmed.IndexOf('+');
        if (plus > 0)
        {
            trimmed = trimmed[..plus];
        }

        var dash = trimmed.IndexOf('-');
        if (dash > 0)
        {
            trimmed = trimmed[..dash];
        }

        return Version.TryParse(trimmed, out var parsed) ? parsed.ToString() : null;
    }

    internal static int CompareVersions(string left, string right)
    {
        if (!Version.TryParse(NormalizeVersionString(left), out var lv) ||
            !Version.TryParse(NormalizeVersionString(right), out var rv))
        {
            return string.Compare(left, right, StringComparison.OrdinalIgnoreCase);
        }

        var l = new Version(Math.Max(0, lv.Major), Math.Max(0, lv.Minor), Math.Max(0, lv.Build), Math.Max(0, lv.Revision));
        var r = new Version(Math.Max(0, rv.Major), Math.Max(0, rv.Minor), Math.Max(0, rv.Build), Math.Max(0, rv.Revision));
        return l.CompareTo(r);
    }

    private static string? MaxVersion(string? left, string? right)
    {
        if (left is null) return right;
        if (right is null) return left;
        return CompareVersions(left, right) >= 0 ? left : right;
    }

    private static void RegisterUninstallEntry(
        string installDir,
        string version,
        bool _,
        Action<string> report)
    {
        try
        {
            // Remove any legacy 100 MB copy of LockTier-Setup.exe left in the install folder by older
            // releases; use a lightweight uninstall script instead of duplicating the full installer payload.
            var legacySetupCopy = Path.Combine(installDir, "LockTier-Setup.exe");
            var currentExe = Environment.ProcessPath;
            if (File.Exists(legacySetupCopy) &&
                (string.IsNullOrWhiteSpace(currentExe) ||
                 !string.Equals(Path.GetFullPath(currentExe), Path.GetFullPath(legacySetupCopy), StringComparison.OrdinalIgnoreCase)))
            {
                try
                {
                    File.Delete(legacySetupCopy);
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                }
            }

            var uninstallDir = Path.EndsInDirectorySeparator(installDir) && installDir.Length > 3
                ? Path.TrimEndingDirectorySeparator(installDir)
                : installDir;
            var uninstallScript = Path.Combine(uninstallDir, "uninstall-locktier.ps1");
            WriteUninstallScript(uninstallScript, uninstallDir);

            using var key = Registry.CurrentUser.CreateSubKey(UninstallRegistryKey, writable: true);
            if (key is null)
            {
                return;
            }

            var estimatedSizeKb = ComputeInstalledSizeKb(uninstallDir);
            var uninstallCmd = $"powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{uninstallScript}\"";
            key.SetValue("DisplayName", "LockTier", RegistryValueKind.String);
            key.SetValue("DisplayVersion", NormalizeVersionString(version) ?? version, RegistryValueKind.String);
            key.SetValue("Publisher", "LockTier (OpenDKG)", RegistryValueKind.String);
            key.SetValue("InstallLocation", uninstallDir, RegistryValueKind.String);
            key.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd", CultureInfo.InvariantCulture), RegistryValueKind.String);
            key.SetValue("DisplayIcon", Path.Combine(uninstallDir, "LockTier.Desktop.exe"), RegistryValueKind.String);
            key.SetValue("URLInfoAbout", "https://opendkg.org/locktier/", RegistryValueKind.String);
            key.SetValue("UninstallString", uninstallCmd, RegistryValueKind.String);
            key.SetValue("QuietUninstallString", uninstallCmd + " -Silent", RegistryValueKind.String);
            if (estimatedSizeKb > 0)
            {
                key.SetValue("EstimatedSize", estimatedSizeKb, RegistryValueKind.DWord);
            }

            key.SetValue("NoModify", 1, RegistryValueKind.DWord);
            key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            report($"Registered LockTier in Windows Apps & Features ({estimatedSizeKb / 1024.0:F1} MB).");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            report("Could not register Windows Apps & Features entry: " + exception.Message);
        }
    }

    private static int ComputeInstalledSizeKb(string installDir)
    {
        try
        {
            long totalBytes = 0;
            if (Directory.Exists(installDir))
            {
                foreach (var file in Directory.EnumerateFiles(installDir, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        totalBytes += new FileInfo(file).Length;
                    }
                    catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                    {
                    }
                }
            }

            var kb = (totalBytes + 1023L) / 1024L;
            return (int)Math.Clamp(kb, 0L, int.MaxValue);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return 0;
        }
    }

    private static string EscapePowerShellSingleQuoted(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(value.Length + 8);
        foreach (var ch in value)
        {
            if (ch is '\'' or '\u2018' or '\u2019' or '\u201A' or '\u201B')
            {
                sb.Append(ch);
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    internal static void WriteUninstallScript(string scriptPath, string installDir)
    {
        if (StorageSafety.IsReparsePointInPath(scriptPath))
        {
            throw new IOException("Refusing to write the uninstall script through a junction or symbolic link.");
        }

        var escapedDir = EscapePowerShellSingleQuoted(installDir);
        var script = $$"""
            param([switch]$Silent)
            $ErrorActionPreference = 'SilentlyContinue'
            $installDir = '{{escapedDir}}'
            $installPrefix = [IO.Path]::GetFullPath($installDir).TrimEnd('\', '/') + '\'
            Get-Process -Name 'LockTier.Desktop','locktier-neurald','LockTier.McpGuard','membridged','membridge-mcp' |
                Where-Object { $_.Path -and [IO.Path]::GetFullPath($_.Path).StartsWith($installPrefix, [StringComparison]::OrdinalIgnoreCase) } |
                Stop-Process -Force
            Start-Sleep -Milliseconds 400
            $pfLockTierDir = Join-Path $env:ProgramFiles 'LockTier'
            $isUninstallingPf = [string]::Equals([IO.Path]::GetFullPath($installDir).TrimEnd('\','/'), [IO.Path]::GetFullPath($pfLockTierDir).TrimEnd('\','/'), [StringComparison]::OrdinalIgnoreCase)
            $hasActivePfInstall = (-not $isUninstallingPf) -and (Test-Path -LiteralPath (Join-Path $pfLockTierDir 'LockTier.Desktop.exe') -PathType Leaf)
            $svc = Get-Service -Name 'LockTier'
            $programFilesSvcExe = Join-Path $env:ProgramFiles 'LockTier\Service\LockTier.Service.exe'
            $programFilesSharedSvcExe = Join-Path $env:ProgramFiles 'LockTier\LockTier.Service.exe'
            $svcExe = if (Test-Path -LiteralPath $programFilesSvcExe -PathType Leaf) { $programFilesSvcExe } elseif (Test-Path -LiteralPath $programFilesSharedSvcExe -PathType Leaf) { $programFilesSharedSvcExe } else { $null }
            if ($svc -and (-not $hasActivePfInstall)) {
                if ($svcExe -and (Test-Path -LiteralPath $svcExe -PathType Leaf)) {
                    $hasReparse = $false
                    $probePath = $svcExe
                    while (-not [string]::IsNullOrWhiteSpace($probePath) -and (Test-Path -LiteralPath $probePath)) {
                        $probeItem = Get-Item -LiteralPath $probePath -Force
                        if ($probeItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                            $hasReparse = $true
                            break
                        }
                        $parentPath = Split-Path -Path $probePath -Parent
                        if ([string]::IsNullOrWhiteSpace($parentPath) -or $parentPath -eq $probePath) { break }
                        $probePath = $parentPath
                    }
                    if ($hasReparse) {
                        Write-Error "Refusing to elevate LockTier.Service.exe through a junction or symbolic link. Aborting uninstall."
                        exit 1
                    }
                    try {
                        $proc = Start-Process -FilePath $svcExe -ArgumentList '--uninstall-service' -Verb RunAs -Wait -PassThru -WindowStyle Hidden
                        if ($proc -and $proc.ExitCode -ne 0) {
                            Write-Error "LockTier service uninstall exited with code $($proc.ExitCode). Aborting removal so the service is not orphaned."
                            exit 1
                        }
                    } catch {
                        Write-Error "Administrator approval was declined or service removal failed. Aborting uninstall so LockTier Service and firewall rules are not orphaned."
                        exit 1
                    }
                } else {
                    Write-Error "LockTier Windows service is still registered but LockTier.Service.exe was not found in Program Files. Re-run LockTier-Setup.exe --uninstall as Administrator."
                    exit 1
                }
                Start-Sleep -Milliseconds 500
                if (Get-Service -Name 'LockTier') {
                    Write-Error "LockTier Windows service is still registered. Aborting uninstall."
                    exit 1
                }
            }
            $cliExe = Join-Path $installDir 'locktier.exe'
            if (Test-Path -LiteralPath $cliExe) {
                & $cliExe remove-hooks | Out-Null
            }
            $shortcutPath = Join-Path ([Environment]::GetFolderPath('Programs')) 'LockTier.lnk'
            if (Test-Path -LiteralPath $shortcutPath) {
                $shortcutItem = Get-Item -LiteralPath $shortcutPath -Force
                if (-not ($shortcutItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    Remove-Item -LiteralPath $shortcutPath -Force
                }
            }
            Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'LockTier'
            $userDataDir = Join-Path $env:LOCALAPPDATA 'LockTier'
            if ((Test-Path -LiteralPath $userDataDir) -and -not ((Get-Item -LiteralPath $userDataDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                foreach ($marker in @('install-profile.json', 'startup.json')) {
                    $markerPath = Join-Path $userDataDir $marker
                    if ((Test-Path -LiteralPath $markerPath) -and -not ((Get-Item -LiteralPath $markerPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                        Remove-Item -LiteralPath $markerPath -Force
                    }
                }
            }
            $fileCleanupOk = $true
            $pfRoots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\', '/') + '\' }
            $needsElevationForFiles = $false
            foreach ($pfRoot in $pfRoots) {
                if ($installPrefix.StartsWith($pfRoot, [StringComparison]::OrdinalIgnoreCase)) { $needsElevationForFiles = $true; break }
            }
            $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            if ((Test-Path -LiteralPath $installDir) -and -not ((Get-Item -LiteralPath $installDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                $safeSingleQuotedDir = $installDir -replace "['$([char]0x2018)$([char]0x2019)$([char]0x201A)$([char]0x201B)]", '$&$&'
                if ($needsElevationForFiles -and -not $isAdmin) {
                    $adminCleanupScript = '$ErrorActionPreference = ''SilentlyContinue''; $installDir = ''' + $safeSingleQuotedDir + '''; ' +
                        '$installPrefix = [IO.Path]::GetFullPath($installDir).TrimEnd(''\'', ''/'') + ''\''; ' +
                        'function Test-SafePath([string]$p) { $cur = $p; while ($cur -and $cur.Length -ge $installDir.Length) { if ((Test-Path -LiteralPath $cur) -and ((Get-Item -LiteralPath $cur -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }; $parent = Split-Path -Parent $cur; if (-not $parent -or $parent -eq $cur) { break }; $cur = $parent }; return $true }; ' +
                        '$managed = New-Object ''System.Collections.Generic.HashSet[string]'' ([StringComparer]::OrdinalIgnoreCase); ' +
                        '$manifestPath = Join-Path $installDir ''install.json''; ' +
                        'if ((Test-Path -LiteralPath $manifestPath) -and (Test-SafePath $manifestPath)) { try { $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json; if ($manifest -and $manifest.managedFiles) { foreach ($f in @($manifest.managedFiles)) { if ($f -is [string] -and -not [string]::IsNullOrWhiteSpace($f) -and -not [IO.Path]::IsPathRooted($f) -and $f -notmatch ''(^|[\\/])\.\.([\\/]|$)'') { [void]$managed.Add($f.Replace(''/'', ''\'')) } } } } catch {} }; ' +
                        'foreach ($known in @(''LockTier.Desktop.exe'',''LockTier.Service.exe'',''locktier-neurald.exe'',''locktier.exe'',''LockTier.McpGuard.exe'',''membridged.exe'',''membridge-mcp.exe'',''e_sqlite3.dll'',''onnxruntime.dll'',''vcruntime140.dll'',''vcruntime140_1.dll'',''msvcp140.dll'',''msvcp140_1.dll'',''community\feed.json'',''licenses\LICENSE'',''licenses\LICENSE-COMMERCIAL.md'',''licenses\NOTICE'',''licenses\AUTHORS.md'',''licenses\SECURITY.md'',''licenses\THIRD_PARTY_NOTICES.md'',''licenses\dotnet\DOTNET-LIBRARY-LICENSE.txt'',''licenses\dotnet\LICENSE.TXT'',''licenses\dotnet\THIRD-PARTY-NOTICES.TXT'',''payload-sha256.json'',''install.json'',''uninstall-locktier.ps1'')) { [void]$managed.Add($known) }; ' +
                        'foreach ($pat in @(''*.old-*'',''LockTier.*.dll'',''Avalonia.*.dll'',''*.deps.json'',''*.runtimeconfig.json'')) { Get-ChildItem -LiteralPath $installDir -Filter $pat -File -ErrorAction SilentlyContinue | ForEach-Object { [void]$managed.Add($_.Name) } }; ' +
                        '$failed = 0; foreach ($rel in $managed) { try { $target = [IO.Path]::GetFullPath((Join-Path $installDir $rel)); if ($target.StartsWith($installPrefix, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $target -PathType Leaf) -and (Test-SafePath $target)) { Remove-Item -LiteralPath $target -Force -ErrorAction Stop } } catch { $failed++ } }; ' +
                        'Get-ChildItem -LiteralPath $installDir -Directory -Recurse -Force -ErrorAction SilentlyContinue | Sort-Object { $_.FullName.Length } -Descending | ForEach-Object { if (-not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and (@(Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue).Count -eq 0)) { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue } }; ' +
                        'if ((Test-Path -LiteralPath $installDir -PathType Container) -and -not ((Get-Item -LiteralPath $installDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -and (@(Get-ChildItem -LiteralPath $installDir -Force -ErrorAction SilentlyContinue).Count -eq 0)) { Remove-Item -LiteralPath $installDir -Force -ErrorAction SilentlyContinue }; ' +
                        'if ($failed -gt 0) { exit 1 }; exit 0'
                    $encodedAdminCleanup = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($adminCleanupScript))
                    try {
                        $cleanupProc = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encodedAdminCleanup)
                        if (-not $cleanupProc -or $cleanupProc.ExitCode -ne 0) {
                            $fileCleanupOk = $false
                        }
                    } catch {
                        $fileCleanupOk = $false
                    }
                } else {
                    function Test-SafeManagedPath([string]$p) {
                        $cur = $p
                        while ($cur -and $cur.Length -ge $installDir.Length) {
                            if ((Test-Path -LiteralPath $cur) -and ((Get-Item -LiteralPath $cur -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
                            $parent = Split-Path -Parent $cur
                            if (-not $parent -or $parent -eq $cur) { break }
                            $cur = $parent
                        }
                        return $true
                    }
                    $managed = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                    $manifestPath = Join-Path $installDir 'install.json'
                    if ((Test-Path -LiteralPath $manifestPath) -and (Test-SafeManagedPath $manifestPath)) {
                        try {
                            $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
                            if ($manifest -and $manifest.managedFiles) {
                                foreach ($f in @($manifest.managedFiles)) {
                                    if ($f -is [string] -and -not [string]::IsNullOrWhiteSpace($f) -and -not [IO.Path]::IsPathRooted($f) -and $f -notmatch '(^|[\\/])\.\.([\\/]|$)') { [void]$managed.Add($f.Replace('/', '\')) }
                                }
                            }
                        } catch {}
                    }
                    foreach ($known in @('LockTier.Desktop.exe','LockTier.Service.exe','locktier-neurald.exe','locktier.exe','LockTier.McpGuard.exe','membridged.exe','membridge-mcp.exe','e_sqlite3.dll','onnxruntime.dll','vcruntime140.dll','vcruntime140_1.dll','msvcp140.dll','msvcp140_1.dll','community\feed.json','licenses\LICENSE','licenses\LICENSE-COMMERCIAL.md','licenses\NOTICE','licenses\AUTHORS.md','licenses\SECURITY.md','licenses\THIRD_PARTY_NOTICES.md','licenses\dotnet\DOTNET-LIBRARY-LICENSE.txt','licenses\dotnet\LICENSE.TXT','licenses\dotnet\THIRD-PARTY-NOTICES.TXT','payload-sha256.json','install.json')) {
                        [void]$managed.Add($known)
                    }
                    foreach ($pat in @('*.old-*','LockTier.*.dll','Avalonia.*.dll','*.deps.json','*.runtimeconfig.json')) {
                        Get-ChildItem -LiteralPath $installDir -Filter $pat -File -ErrorAction SilentlyContinue | ForEach-Object { [void]$managed.Add($_.Name) }
                    }
                    foreach ($rel in $managed) {
                        try {
                            $target = [IO.Path]::GetFullPath((Join-Path $installDir $rel))
                            if ($target.StartsWith($installPrefix, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $target -PathType Leaf) -and (Test-SafeManagedPath $target)) {
                                Remove-Item -LiteralPath $target -Force -ErrorAction Stop
                            }
                        } catch { $fileCleanupOk = $false }
                    }
                    Get-ChildItem -LiteralPath $installDir -Directory -Recurse -Force -ErrorAction SilentlyContinue |
                        Sort-Object { $_.FullName.Length } -Descending |
                        ForEach-Object {
                            if (-not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and (@(Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue).Count -eq 0)) {
                                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
                            }
                        }
                    if ($fileCleanupOk) {
                        $cleanupScript = 'Start-Sleep -Seconds 2; $p = ''' + $safeSingleQuotedDir + '''; $s = Join-Path $p ''uninstall-locktier.ps1''; if ((Test-Path -LiteralPath $s -PathType Leaf) -and -not ((Get-Item -LiteralPath $s -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { Remove-Item -LiteralPath $s -Force -ErrorAction SilentlyContinue }; if ((Test-Path -LiteralPath $p -PathType Container) -and -not ((Get-Item -LiteralPath $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -and (@(Get-ChildItem -LiteralPath $p -Force).Count -eq 0)) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }'
                        $encodedCleanup = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cleanupScript))
                        Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') -WindowStyle Hidden -ArgumentList @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encodedCleanup)
                    }
                }
            }
            if (-not $fileCleanupOk) {
                Write-Error "Could not remove installed files from $installDir. Keeping Apps & Features entry so you can retry uninstall."
                exit 1
            }
            Remove-Item -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\LockTier' -Recurse -Force
            """;
        File.WriteAllText(scriptPath, script, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    private static void UnregisterUninstallEntry(Action<string> report)
    {
        try
        {
            Registry.CurrentUser.DeleteSubKeyTree(UninstallRegistryKey, throwOnMissingSubKey: false);
            report("Removed Windows Apps & Features entry.");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            report("Could not remove Windows Apps & Features entry: " + exception.Message);
        }
    }

    private static void RemoveAgentHooks(Action<string> report)
    {
        new CodexProtection().Remove();
        new ClaudeProtection().Remove();
        new AntigravityProtection().Remove();
        new CursorProtection().Remove();
        new CopilotProtection().Remove();
        new GeminiProtection().Remove();
        new WindsurfProtection().Remove();
        new ClineProtection().Remove();
        new ZCodeProtection().Remove();
        new DeepSeekProtection().Remove();
        new T3CodeProtection().Remove();
        _ = new OpenCodeProtection().Remove();
        report("Removed LockTier-managed AI agent guard hooks (existing user hooks preserved).");
    }
}
