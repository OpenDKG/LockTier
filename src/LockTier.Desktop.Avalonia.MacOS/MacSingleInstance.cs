// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts;
using LockTier.UI.Avalonia;

namespace LockTier.Desktop.Avalonia.MacOS;

/// <summary>
/// Per-user single instance for the macOS host. The first process holds an exclusive lock on
/// <c>desktop.lock</c> (flock, released by the kernel when the process dies, so a crash never
/// leaves a stale lock) and listens on the Unix socket <c>desktop.sock</c> in the user data
/// directory. A second launch fails to take the lock, connects to the socket, sends <c>show</c>
/// and exits; the first instance then brings its window forward.
/// </summary>
internal sealed class MacSingleInstance : IDisposable
{
    public const string ShowCommand = UnixSingleInstance.ShowCommand;
    public static readonly TimeSpan SignalRetryDelay = UnixSingleInstance.SignalRetryDelay;

    private readonly UnixSingleInstance _inner;

    public MacSingleInstance(string? directory = null)
    {
        _inner = new UnixSingleInstance(
            directory ?? LockTierPaths.UserDataDirectory,
            "desktop.lock",
            "desktop.sock",
            static message => StartupLog.Write("single-instance", message));
    }

    public string SocketPath => _inner.SocketPath;

    public bool TryAcquire() => _inner.TryAcquire();

    public void Listen(Action onShow) => _inner.Listen(onShow);

    public Task<bool> SignalExistingAsync(TimeSpan retryDelay, CancellationToken cancellationToken = default) =>
        _inner.SignalExistingAsync(retryDelay, cancellationToken);

    public bool SignalExisting() => _inner.SignalExisting();

    public void Dispose() => _inner.Dispose();
}
