// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Core.Protection;
using LockTier.Core.Firewall;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LockTier.Service;

/// <summary>
/// Keeps runtime consent in sync with the persisted shield state and re-applies the agent lockdown
/// when a new agent executable starts. It never turns protection on by itself.
/// </summary>
public sealed partial class ProtectionWorker(
    ProtectionSettingsStore store,
    ProtectionController controller,
    ILogger<ProtectionWorker> logger,
    Func<LockTier.Core.EnterpriseManagedPolicy>? loadManagedPolicy = null) : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    private readonly Func<LockTier.Core.EnterpriseManagedPolicy> _loadManagedPolicy = loadManagedPolicy ??
        (() => LockTier.Core.EnterpriseManagedPolicy.Load(
            LockTier.Core.LockTierLicenseVerifier.LoadFromMachineOrEnvironment()));

    [LoggerMessage(EventId = 4201, Level = LogLevel.Information, Message = "LockTier Shield consent granted: {Enabled}")]
    private static partial void LogConsent(ILogger logger, bool enabled);

    [LoggerMessage(EventId = 4202, Level = LogLevel.Information, Message = "LockTier Shield agent lockdown active: {Enabled}")]
    private static partial void LogLockdown(ILogger logger, bool enabled);

    [LoggerMessage(EventId = 4203, Level = LogLevel.Warning, Message = "LockTier Shield reconciliation failed")]
    private static partial void LogReconcileFailure(ILogger logger, Exception exception);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var lastEnabled = false;
        var lastLockdown = false;

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var settings = store.Load();
                var managedPolicy = _loadManagedPolicy();
                var aiOnlyBlocked = managedPolicy.IsEnforced && managedPolicy.IsAiOnlyDeployment;
                var effectiveEnabled = settings.Enabled && !aiOnlyBlocked;
                var effectiveLockdown = effectiveEnabled && settings.AgentLockdown;

                if (effectiveEnabled != lastEnabled)
                {
                    ProtectionWriteConsent.Set(effectiveEnabled);
                    lastEnabled = effectiveEnabled;
                    LogConsent(logger, effectiveEnabled);
                }

                if (effectiveEnabled)
                {
                    await controller
                        .ReconcileDecisionsAsync("LockTier Shield", stoppingToken)
                        .ConfigureAwait(false);
                }

                if (effectiveLockdown)
                {
                    await controller
                        .ReconcileAgentLockdownAsync("LockTier Shield", stoppingToken)
                        .ConfigureAwait(false);
                }

                if (effectiveLockdown != lastLockdown)
                {
                    lastLockdown = effectiveLockdown;
                    LogLockdown(logger, effectiveLockdown);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
#pragma warning disable CA1031 // The background loop must survive a single failed pass.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                LogReconcileFailure(logger, exception);
            }

            await Task.Delay(Interval, stoppingToken).ConfigureAwait(false);
        }
    }
}
