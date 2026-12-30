// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Service.Hosting.Dns;
using Microsoft.Extensions.Hosting;

namespace LockTier.Service;

/// <summary>Starts the opt-in resolver with the service and stops it on shutdown.</summary>
public sealed class PrivacyShieldWorker(
    PrivacyShieldController controller,
    IPrivacyDnsPlatform dnsPlatform) : BackgroundService
{
    private Task? _autoUpdaterTask;

    private Task? _port853RetryTask;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!controller.IsEnabled)
        {
            // A previous disable may have left an adapter pointed at 127.0.0.1. Restore DNS before
            // doing anything else so starting the service fixes a broken network instead of hiding it.
            dnsPlatform.RestoreIfNeeded();
        }

        await controller.StartAsync(stoppingToken).ConfigureAwait(false);

        // If initial WFP port-853 sync failed (e.g. BFE still warming up at cold boot), retry with
        // bounded backoff without stalling service startup or pipe responsiveness.
        if (controller.NeedsEncryptedDnsBypassRetry)
        {
            _port853RetryTask = RetryEncryptedDnsBypassSyncAsync(stoppingToken);
        }

        // Catch up any newly added or stale blocklist sources right after startup, then check hourly
        // against each source's 24h (or configured) age without blocking pipe responsiveness.
        _autoUpdaterTask = RunAutoSourceUpdaterAsync(stoppingToken);

        try
        {
            await Task.Delay(TimeSpan.FromSeconds(3), stoppingToken).ConfigureAwait(false);
            if (controller.IsEnabled && !controller.IsResolverRunning)
            {
                await controller.StartAsync(stoppingToken).ConfigureAwait(false);
            }

            if (controller.ShouldAutoPointAdapterDns)
            {
                controller.EnsureConfiguredAdapterDns();
            }

            using var adapterTimer = new PeriodicTimer(TimeSpan.FromSeconds(30));
            while (await adapterTimer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                if (controller.IsEnabled && !controller.IsResolverRunning)
                {
                    await controller.StartAsync(stoppingToken).ConfigureAwait(false);
                }

                if (controller.ShouldAutoPointAdapterDns)
                {
                    controller.EnsureConfiguredAdapterDns();
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    private async Task RetryEncryptedDnsBypassSyncAsync(CancellationToken stoppingToken)
    {
        int[] backoffMs = [1000, 2000, 4000, 8000];
        foreach (var delayMs in backoffMs)
        {
            try
            {
                await Task.Delay(delayMs, stoppingToken).ConfigureAwait(false);
                if (!controller.NeedsEncryptedDnsBypassRetry || !controller.IsResolverRunning)
                {
                    return;
                }

                if (await controller.SyncEncryptedDnsBypassRulesAsync(stoppingToken).ConfigureAwait(false))
                {
                    return;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                // Keep retrying until the bounded backoff schedule is exhausted.
            }
        }
    }

    private async Task RunAutoSourceUpdaterAsync(CancellationToken stoppingToken)
    {
        try
        {
            await controller
                .WaitForSourceSyncOrDelayAsync(TimeSpan.FromSeconds(10), stoppingToken)
                .ConfigureAwait(false);
            await TryUpdateMissingOrStaleSourcesAsync(stoppingToken).ConfigureAwait(false);

            while (!stoppingToken.IsCancellationRequested)
            {
                await controller
                    .WaitForSourceSyncOrDelayAsync(TimeSpan.FromHours(1), stoppingToken)
                    .ConfigureAwait(false);
                await TryUpdateMissingOrStaleSourcesAsync(stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    private async Task TryUpdateMissingOrStaleSourcesAsync(CancellationToken stoppingToken)
    {
        if (!controller.ShouldAutoUpdateSources())
        {
            return;
        }

        try
        {
            await controller.UpdateSourcesAsync(stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            // Keep running on cached rules; the controller status retains the per-source error.
        }
    }

    /// <summary>
    /// Stopping the service kills the resolver. Restore any adapter (macOS: network service) that
    /// still points at it so the machine regains DNS without the user having to run an elevated command.
    /// </summary>
    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken).ConfigureAwait(false);

        if (_port853RetryTask is { } port853RetryTask)
        {
            try
            {
                await port853RetryTask.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception)
            {
            }
        }

        if (_autoUpdaterTask is { } autoUpdaterTask)
        {
            try
            {
                await autoUpdaterTask.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception)
            {
            }
        }

        await controller.StopAsync(cancellationToken).ConfigureAwait(false);
        controller.FlushBlockedHistory();
        dnsPlatform.RestoreIfNeeded();
    }
}
