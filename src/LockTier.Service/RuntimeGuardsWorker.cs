// SPDX-License-Identifier: GPL-3.0-or-later
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LockTier.Service;

/// <summary>
/// 24/7 background worker that starts the service-hosted Layers 5–8 runtime guards, feeds
/// updated <see cref="ConnectionSnapshotCache"/> snapshots into <see cref="RuntimeGuardsController"/>
/// every 3 seconds, runs <c>PersistenceAndHostsGuard</c> on startup and every 60 seconds, and
/// disposes watchers cleanly on service shutdown.
/// </summary>
public sealed partial class RuntimeGuardsWorker(
    RuntimeGuardsController controller,
    ConnectionSnapshotCache cache,
    ILogger<RuntimeGuardsWorker> logger) : BackgroundService
{
    [LoggerMessage(EventId = 6201, Level = LogLevel.Warning, Message = "Initial runtime guards persistence check failed.")]
    private static partial void LogInitialPersistenceFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 6202, Level = LogLevel.Warning, Message = "Runtime guards snapshot inspection failed.")]
    private static partial void LogSnapshotInspectionFailed(ILogger logger, Exception exception);

    [LoggerMessage(EventId = 6203, Level = LogLevel.Warning, Message = "Periodic runtime guards persistence check failed.")]
    private static partial void LogPeriodicPersistenceFailed(ILogger logger, Exception exception);
    private static readonly TimeSpan SnapshotPollInterval = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan PersistenceCheckInterval = TimeSpan.FromSeconds(60);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            controller.StartWatchers();

            try
            {
                await Task.Run(() => controller.RunPersistenceCheck(), stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception ex)
            {
                LogInitialPersistenceFailed(logger, ex);
            }

            var lastRevision = -1L;
            var lastPersistenceUtc = DateTimeOffset.UtcNow;

            using var timer = new PeriodicTimer(SnapshotPollInterval);
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                var currentRevision = cache.Revision;
                if (currentRevision != lastRevision && cache.Latest is { } snapshot)
                {
                    lastRevision = currentRevision;
                    try
                    {
                        controller.InspectSnapshot(snapshot);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        LogSnapshotInspectionFailed(logger, ex);
                    }
                }

                var now = DateTimeOffset.UtcNow;
                if (now - lastPersistenceUtc >= PersistenceCheckInterval)
                {
                    lastPersistenceUtc = now;
                    try
                    {
                        await Task.Run(() => controller.RunPersistenceCheck(), stoppingToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch (Exception ex)
                    {
                        LogPeriodicPersistenceFailed(logger, ex);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            controller.Dispose();
        }
    }
}
