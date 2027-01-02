// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using LockTier.Contracts;
using LockTier.Contracts.NetworkRecovery;
using LockTier.Core.Firewall;
using LockTier.Core.Protection;
using LockTier.Persistence;
using LockTier.Service;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

// Explicit administrator recovery when the service or desktop cannot run. Dry run unless --apply.
if (args.Length > 0 &&
    string.Equals(args[0], "--recover-network", StringComparison.OrdinalIgnoreCase))
{
    return NetworkRecoveryCommand.Run(args);
}

// Elevated helper mode: register or remove the service (Windows service / macOS launchd daemon),
// then exit. This runs once, from an elevation prompt started by the desktop app, and is the only
// path that needs administrator rights.
if (ServicePlatform.TryRunCommand(args, out var exitCode))
{
    return exitCode;
}

// The service owns machine-wide state. Harden it (Windows: ProgramData ACL and the protected
// service image; macOS: 0700/0600 modes of the machine data root) before anything reads settings
// or migrates data.
ServicePlatform.HardenMachineState();

LockTier.Persistence.LegacyDataMigration.Migrate();

ServiceInfo.MarkStarted();

var builder = Host.CreateApplicationBuilder(args);

ServicePlatform.ConfigureServices(builder);

builder.Services.AddSingleton<ConnectionSnapshotCache>();
builder.Services.AddSingleton(_ => new LockTier.Service.Hosting.Ipc.ClientActivity());
builder.Services.AddSingleton(_ => new HistoryStore(DatabasePaths.ResolveForCurrentProcess()));
builder.Services.AddSingleton(provider => new NetworkRecoveryController(
    provider.GetRequiredService<INetworkRecoveryDnsAdapter>(),
    provider.GetRequiredService<IOwnedRuleRecoveryAdapter>(),
    () => ProtectionWriteConsent.IsServiceHost,
    () => provider.GetRequiredService<ProtectionSettingsStore>().Load().Enabled,
    ServicePlatform.RecoverySnapshotPath,
    provider.GetRequiredService<HistoryStore>(),
    provider.GetRequiredService<ILogger<NetworkRecoveryController>>(),
    isLoopbackResolverExpected: () => provider.GetRequiredService<PrivacyShieldController>().IsEnabled));
builder.Services.AddSingleton<FirewallRuleCoordinator>();
builder.Services.AddSingleton(new ProtectionSettingsStore());
builder.Services.AddSingleton<ProtectionController>();
ServicePlatform.ConfigureAgentEnforcement(builder);
// Register NetworkRecoveryWorker before ProtectionWorker and PrivacyShieldWorker so fresh
// installs capture the pre-LockTier DNS baseline before PrivacyShieldWorker redirects DNS
// to 127.0.0.1 (normal boots hit the <1ms Valid snapshot fast-path).
builder.Services.AddHostedService<NetworkRecoveryWorker>();
builder.Services.AddHostedService<ProtectionWorker>();
builder.Services.AddSingleton<PrivacyShieldSettingsStore>();
builder.Services.AddSingleton<McpPinStore>();
builder.Services.AddSingleton<RuntimeGuardsController>();
builder.Services.AddHostedService<RuntimeGuardsWorker>();
builder.Services.AddHostedService<HumanTamperLockMirrorWorker>();
builder.Services.AddSingleton<LockTierGuardRelayClient>();
builder.Services.AddSingleton<LockTierGuardPushClient>();
builder.Services.AddSingleton<ThreatShareController>();
builder.Services.AddSingleton(provider => new PrivacyShieldController(
    provider.GetRequiredService<PrivacyShieldSettingsStore>(),
    firewallCoordinator: provider.GetRequiredService<FirewallRuleCoordinator>()));
builder.Services.AddHostedService<PrivacyShieldWorker>();
builder.Services.AddHostedService<ThreatShareWorker>();

builder.Services.AddSingleton<MonitoringWorker>();
builder.Services.AddHostedService(provider => provider.GetRequiredService<MonitoringWorker>());

builder.Services.AddSingleton<HistoryWriter>();
builder.Services.AddHostedService(provider => provider.GetRequiredService<HistoryWriter>());

builder.Services.AddHostedService<ThroughputRecorderWorker>();

builder.Services.AddSingleton<PipeServerWorker>();
builder.Services.AddHostedService(provider => provider.GetRequiredService<PipeServerWorker>());

// Establish the persisted consent before the first request can read the capabilities.
// Under an enforced MDM deploymentProfile=ai-only policy, never enable OS Firewall write consent
// even if a pre-existing protection.json has enabled=true.
var initialManagedPolicy = LockTier.Core.EnterpriseManagedPolicy.Load(
    LockTier.Core.LockTierLicenseVerifier.LoadFromMachineOrEnvironment());
var initialProtectionSettings = new ProtectionSettingsStore().Load();
var allowInitialProtection = initialProtectionSettings.Enabled &&
    !(initialManagedPolicy.IsEnforced && initialManagedPolicy.IsAiOnlyDeployment);
ProtectionWriteConsent.Set(allowInitialProtection);

// Ensure the background SYSTEM/root service honors both machine-wide service-offline-mode.json
// and the interactive desktop owner's Strict Offline Mode toggle (locktierguard-mode.json).
long cachedStrictOfflineTicks = 0;
int cachedStrictOfflineState = -1; // -1 = uninitialized, 0 = false, 1 = true
StrictOfflineGate.RegisterServiceOfflineCheck(() =>
{
    var nowTicks = Environment.TickCount64;
    var cachedState = Volatile.Read(ref cachedStrictOfflineState);
    if (cachedState >= 0 && unchecked(nowTicks - Volatile.Read(ref cachedStrictOfflineTicks)) < 3000)
    {
        return cachedState == 1;
    }

    static bool EvaluateStrictOffline()
    {
    static bool TryReadFlag(string path) => ServiceOfflineModeReader.TryReadFlag(path);

    var machineOfflinePath = Path.Combine(
        LockTierPaths.MachineDataDirectory,
        "service-offline-mode.json");
#if WINDOWS
    if (TryReadFlag(machineOfflinePath))
    {
        return true;
    }

    try
    {
        var store = new ProtectionSettingsStore();
        if (!store.TryLoad(out var loadedSettings, maxAttempts: 4, retryDelayMs: 35))
        {
            // Fail-closed if an existing protection.json cannot be read so Strict Offline is never bypassed.
            if (File.Exists(store.FilePath))
            {
                return true;
            }
        }

        var sid = loadedSettings.AllowedSid;
        if (!string.IsNullOrWhiteSpace(sid))
        {
            using var profileKey = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}", writable: false);
            var profileDir = profileKey?.GetValue("ProfileImagePath") as string;
            if (!string.IsNullOrWhiteSpace(profileDir) && Directory.Exists(profileDir))
            {
                var userModePath = Path.Combine(profileDir, "AppData", "Local", "LockTier", "locktierguard-mode.json");
                if (TryReadFlag(userModePath))
                {
                    return true;
                }
            }
        }
    }
    catch
    {
    }
#else
    var statFlavor = OperatingSystem.IsMacOS()
        ? LockTier.Infrastructure.Unix.Interop.StatFlavor.Bsd
        : LockTier.Infrastructure.Unix.Interop.StatFlavor.Gnu;
    if (File.Exists(machineOfflinePath) && !MachineStateSecurity.IsReparsePointInPath(machineOfflinePath))
    {
        var machineStat = LockTier.Infrastructure.Unix.Interop.UnixFileStat.Stat(
            LockTier.Infrastructure.Unix.Interop.ProcessRunner.Instance,
            machineOfflinePath,
            statFlavor);
        if (machineStat is { IsRootOwned: true, IsGroupOrWorldWritable: false } &&
            TryReadFlag(machineOfflinePath))
        {
            return true;
        }
    }

    try
    {
        var store = new ProtectionSettingsStore();
        if (!store.TryLoad(out var loadedSettings, maxAttempts: 4, retryDelayMs: 35))
        {
            if (File.Exists(store.FilePath))
            {
                return true;
            }
        }

        var allowedUid = loadedSettings.AllowedUid;
        if (allowedUid is { } ownerUid && ownerUid > 0)
        {
            string? homeDir = null;
            if (File.Exists("/etc/passwd") && !MachineStateSecurity.IsReparsePointInPath("/etc/passwd"))
            {
                var uidText = ownerUid.ToString(System.Globalization.CultureInfo.InvariantCulture);
                foreach (var line in File.ReadLines("/etc/passwd"))
                {
                    if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#'))
                    {
                        continue;
                    }

                    var parts = line.Split(':');
                    if (parts.Length >= 6 &&
                        string.Equals(parts[2], uidText, StringComparison.Ordinal) &&
                        !string.IsNullOrWhiteSpace(parts[5]) &&
                        Directory.Exists(parts[5]))
                    {
                        homeDir = parts[5];
                        break;
                    }
                }
            }

            if (homeDir is null && OperatingSystem.IsMacOS() && Directory.Exists("/Users"))
            {
                foreach (var dir in Directory.EnumerateDirectories("/Users"))
                {
                    if (MachineStateSecurity.IsReparsePointInPath(dir))
                    {
                        continue;
                    }

                    var dirStat = LockTier.Infrastructure.Unix.Interop.UnixFileStat.Stat(
                        LockTier.Infrastructure.Unix.Interop.ProcessRunner.Instance,
                        dir,
                        LockTier.Infrastructure.Unix.Interop.StatFlavor.Bsd);
                    if (dirStat is not null && dirStat.Uid == ownerUid)
                    {
                        homeDir = dir;
                        break;
                    }
                }
            }

            if (!string.IsNullOrWhiteSpace(homeDir) && !MachineStateSecurity.IsReparsePointInPath(homeDir))
            {
                var userModePath = OperatingSystem.IsMacOS()
                    ? Path.Combine(homeDir, "Library", "Application Support", "LockTier", "locktierguard-mode.json")
                    : Path.Combine(homeDir, ".local", "share", "LockTier", "locktierguard-mode.json");
                if (File.Exists(userModePath) && !MachineStateSecurity.IsReparsePointInPath(userModePath))
                {
                    var userStat = LockTier.Infrastructure.Unix.Interop.UnixFileStat.Stat(
                        LockTier.Infrastructure.Unix.Interop.ProcessRunner.Instance,
                        userModePath,
                        statFlavor);
                    if (userStat is not null &&
                        (userStat.Uid == ownerUid || userStat.IsRootOwned) &&
                        !userStat.IsGroupOrWorldWritable &&
                        TryReadFlag(userModePath))
                    {
                        return true;
                    }
                }
            }
        }
    }
    catch
    {
    }
#endif

    return false;
    }

    var active = EvaluateStrictOffline();
    Volatile.Write(ref cachedStrictOfflineTicks, Environment.TickCount64);
    Volatile.Write(ref cachedStrictOfflineState, active ? 1 : 0);
    return active;
});

var host = builder.Build();
try
{
    await host.Services.GetRequiredService<HistoryStore>().InitializeAsync();
}
#pragma warning disable CA1031 // Eager initialization failure must not abort service startup; HistoryWriter/workers retry.
catch (Exception exception)
#pragma warning restore CA1031
{
    if (host.Services.GetService<ILoggerFactory>()?.CreateLogger("LockTier.Service") is { } startupLogger)
    {
        ProgramLog.EagerHistoryInitFailed(startupLogger, exception);
    }
}

ServicePlatform.ScheduleDeepMachineStateAudit();
await host.RunAsync();
return 0;

internal static class ServiceOfflineModeReader
{
    internal static bool TryReadFlag(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path) || MachineStateSecurity.IsReparsePointInPath(path))
        {
            return false;
        }

        try
        {
            var info = new FileInfo(path);
            if (info.Length <= 0 || info.Length > 8192)
            {
                // Fail closed when an existing offline-mode file is 0-byte/truncated or oversized,
                // matching StrictOfflineGate.cs and LockTierGuardModeStore.cs.
                return true;
            }

            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var doc = JsonDocument.Parse(stream);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                // Fail closed when an existing offline-mode file contains a non-object JSON value (null, [], 123, etc.).
                return true;
            }

            return doc.RootElement.TryGetProperty("offlineMode", out var prop) &&
                   prop.ValueKind == JsonValueKind.True;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // Fail closed if an existing offline-mode file is unreadable/corrupted.
            return true;
        }
    }
}

internal static class ProgramLog
{
    public static readonly Action<ILogger, Exception?> EagerHistoryInitFailed = LoggerMessage.Define(
        LogLevel.Warning,
        new EventId(1, "EagerHistoryInitFailed"),
        "Eager history database initialization failed; workers will retry.");
}
