// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net.Sockets;
using System.Runtime.Versioning;
using LockTier.Infrastructure.Unix.Interop;
using LockTier.Service.Hosting.Ipc;

namespace LockTier.Infrastructure.Unix.Ipc;

/// <summary>
/// The daemon IPC endpoint: a Unix domain socket (default <c>/var/run/locktier/locktier.sock</c>, mode
/// 0666 in a 0755 root directory). It speaks exactly the Windows pipe protocol (newline-delimited
/// JSON envelopes), so .NET <c>NamedPipeClientStream</c> clients connect to the absolute path
/// unchanged. Every accepted peer is identified by uid (getpeereid) before a byte is read and the
/// resulting <see cref="PeerDecision"/> is enforced per command by the dispatcher: the socket mode
/// admits connections, it never grants data (see <see cref="PeerAuthorization"/>). Review #20: besides
/// the global slot limit, every non-root uid may hold at most <see cref="MaxConnectionsPerUid"/>
/// concurrent connections, so one user idling on sockets cannot lock the others (or the desktop
/// app of the installing user) out; root is uncapped.
/// </summary>
[UnsupportedOSPlatform("windows")]
public sealed class UnixSocketIpcTransport : IIpcTransport
{
    public const int MaxConcurrentClients = 16;

    public const int MaxConnectionsPerUid = 4;

    // Separate per-UID quotas for verified (CanWrite) vs unverified clients so unverified same-UID
    // processes cannot exhaust the UID cap and DoS LockTier Desktop/CLI.
    private readonly Dictionary<(uint Uid, bool Verified), int> _perUid = [];

    private readonly UnixServicePaths _paths;

    private readonly Func<uint?, PeerDecision> _authorize;

    private readonly Func<Socket, uint?> _readPeerUid;

    /// <summary>No install record: only root reads private data or writes; kept for tests and tools.</summary>
    public UnixSocketIpcTransport(UnixServicePaths paths)
        : this(paths, uid => PeerAuthorization.Decide(uid))
    {
    }

    /// <summary>
    /// Production policy: the owner uid and admin-group switch are re-read from
    /// <paramref name="settings"/> for every connection so an install or a settings change
    /// applies without a daemon restart.
    /// </summary>
    public UnixSocketIpcTransport(UnixServicePaths paths, LockTier.Core.Protection.ProtectionSettingsStore settings)
        : this(paths, uid => PeerAuthorization.Decide(
            uid,
            PeerPolicy.FromSettings(settings.Load(), UnixAccountRange.Current),
            UnixAccountRange.Current))
    {
        ArgumentNullException.ThrowIfNull(settings);
    }

    public UnixSocketIpcTransport(UnixServicePaths paths, Func<uint?, PeerDecision> authorize)
        : this(paths, authorize, null)
    {
    }

    /// <param name="readPeerUid">
    /// Peer-credential source; <c>null</c> reads <c>SO_PEERCRED</c>/<c>getpeereid</c>. Tests pass a
    /// fixed uid to exercise a non-root policy while the suite itself runs as root.
    /// </param>
    public UnixSocketIpcTransport(
        UnixServicePaths paths,
        Func<uint?, PeerDecision> authorize,
        Func<Socket, uint?>? readPeerUid)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _authorize = authorize ?? throw new ArgumentNullException(nameof(authorize));
        _readPeerUid = readPeerUid ??
            (socket => UnixPeerCredentials.TryGetPeerUid(socket, out var uid) ? uid : null);
    }

    public string Endpoint => _paths.IpcSocketPath;

    /// <summary>
    /// Pure cap decision: root (uid 0) is unlimited; an unknown uid (no peer credentials) and
    /// every other uid get <see cref="MaxConnectionsPerUid"/>.
    /// </summary>
    public static bool IsWithinUidCap(uint? uid, int activeForUid) =>
        uid == 0 || activeForUid < MaxConnectionsPerUid;

    // The startup log must describe the range of the running OS (Linux: uid >= 1000, SO_PEERCRED).
    public string Prepare() => UnixAccountRange.Current.Describe();

    public async Task RunAsync(IpcRequestDispatcher dispatcher, Action<string> log, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(dispatcher);
        ArgumentNullException.ThrowIfNull(log);

        using var slots = new SemaphoreSlim(MaxConcurrentClients, MaxConcurrentClients);
        var consecutiveSocketErrors = 0;

        while (!cancellationToken.IsCancellationRequested)
        {
            Socket listener;
            try
            {
                listener = UnixSocketListener.Create(Endpoint, UnixSocketListener.PublicSocketMode);
            }
            catch (Exception exception) when (exception is
                         SocketException or IOException or UnauthorizedAccessException)
            {
                consecutiveSocketErrors++;
                var createBackoffMs = Math.Min(10_000, 1_000 * (1 << Math.Min(consecutiveSocketErrors - 1, 4)));
                log($"IPC socket {Endpoint} could not start: {exception.Message}");
                await Task.Delay(createBackoffMs, cancellationToken).ConfigureAwait(false);
                continue;
            }

            log($"IPC socket listening on {Endpoint}");
            var acceptFailed = false;

            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    var client = await listener.AcceptAsync(cancellationToken).ConfigureAwait(false);
                    consecutiveSocketErrors = 0;
                    if (!slots.Wait(0, CancellationToken.None))
                    {
                        client.Dispose();
                        continue;
                    }

                    _ = ServeAsync(client, dispatcher, log, slots, cancellationToken);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (SocketException exception)
            {
                acceptFailed = true;
                consecutiveSocketErrors++;
                log($"IPC socket accept failed: {exception.Message}");
            }
            finally
            {
                listener.Dispose();
                UnixSocketListener.TryDelete(Endpoint);
            }

            if (acceptFailed && !cancellationToken.IsCancellationRequested)
            {
                // Bounded exponential backoff prevents 100% CPU spin loops if accept() repeatedly errors.
                var acceptBackoffMs = Math.Min(5_000, 200 * (1 << Math.Min(consecutiveSocketErrors - 1, 5)));
                await Task.Delay(acceptBackoffMs, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    internal bool TryCountConnection(uint? uid, bool isVerified = true)
    {
        // Peers without credentials share one bucket (uint.MaxValue) so they cannot bypass the cap.
        var key = (uid ?? uint.MaxValue, isVerified);
        lock (_perUid)
        {
            var active = _perUid.GetValueOrDefault(key);
            if (!IsWithinUidCap(uid, active))
            {
                return false;
            }

            _perUid[key] = active + 1;
            return true;
        }
    }

    internal void ReleaseConnection(uint? uid, bool isVerified = true)
    {
        var key = (uid ?? uint.MaxValue, isVerified);
        lock (_perUid)
        {
            if (_perUid.TryGetValue(key, out var active))
            {
                if (active <= 1)
                {
                    _perUid.Remove(key);
                }
                else
                {
                    _perUid[key] = active - 1;
                }
            }
        }
    }

    private async Task ServeAsync(
        Socket client,
        IpcRequestDispatcher dispatcher,
        Action<string> log,
        SemaphoreSlim slots,
        CancellationToken cancellationToken)
    {
        uint? uid = null;
        var isVerified = false;
        var counted = false;
        try
        {
            uid = _readPeerUid(client);
            var decision = _authorize(uid);
            string? pinnedManifestPath = null;
            int pinnedPeerPid = 0;
            string? pinnedPeerExePath = null;
            if (decision.Allowed && (decision.CanWrite || decision.CanReadPrivate) && uid is not null && uid != PeerAuthorization.RootUid)
            {
                var manifestPath = Path.Combine(_paths.MachineDataDirectory, "trusted-clients.json");
                string? peerExePath = null;
                if (UnixPeerCredentials.TryGetPeerProcessId(client, out var peerPid))
                {
                    pinnedPeerPid = peerPid;
                    _ = UnixPeerCredentials.TryGetProcessExecutablePath(peerPid, out peerExePath);
                    pinnedPeerExePath = peerExePath;
                }

                decision = PeerAuthorization.ApplyPinnedClientHashPolicy(decision, uid, peerExePath, manifestPath);
                if (decision.CanWrite || decision.CanReadPrivate)
                {
                    pinnedManifestPath = manifestPath;
                }
            }

            if (!decision.Allowed)
            {
                log($"Rejected IPC client {decision.Actor}: {decision.Reason}");
                client.Dispose();
                return;
            }

            isVerified = decision.CanWrite;
            if (!TryCountConnection(uid, isVerified))
            {
                log($"Rejected IPC client {decision.Actor}: more than {MaxConnectionsPerUid} concurrent connections");
                client.Dispose();
                return;
            }

            counted = true;

            var networkStream = new NetworkStream(client, ownsSocket: true);
            Stream effectiveStream = pinnedManifestPath is not null && pinnedPeerPid > 0 && !string.IsNullOrWhiteSpace(pinnedPeerExePath)
                ? new PeerIdentityGuardStream(networkStream, client, pinnedPeerPid, pinnedPeerExePath, pinnedManifestPath)
                : networkStream;
            await using (effectiveStream.ConfigureAwait(false))
            {
                if (!decision.CanReadPrivate)
                {
                    log($"IPC client {decision.Actor} connected with public health access only ({decision.Reason}).");
                }

                await dispatcher.HandleConnectionAsync(effectiveStream, decision.ToCaller(), cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception exception) when (exception is
                     IOException or SocketException or ObjectDisposedException or OperationCanceledException)
        {
            // Client went away or the daemon is stopping.
        }
        finally
        {
            client.Dispose();
            if (counted)
            {
                ReleaseConnection(uid, isVerified);
            }

            try
            {
                slots.Release();
            }
            catch (ObjectDisposedException)
            {
                // The accept loop already ended.
            }
        }
    }

    /// <summary>
    /// Re-verifies the connected peer's PID and pinned executable identity on every IPC read to
    /// defend against <c>connect()</c> + pre-buffer + <c>execve()</c> TOCTOU attacks where an
    /// untrusted process queues a privileged command and then execs or exits.
    /// </summary>
    private sealed class PeerIdentityGuardStream(
        NetworkStream inner,
        Socket socket,
        int expectedPid,
        string expectedExePath,
        string manifestPath) : Stream
    {
        private void VerifyPeerIdentity()
        {
            if (!UnixPeerCredentials.TryGetPeerProcessId(socket, out var currentPid) ||
                currentPid != expectedPid ||
                !UnixPeerCredentials.TryGetProcessExecutablePath(currentPid, out var currentExePath) ||
                !string.Equals(currentExePath, expectedExePath, StringComparison.Ordinal) ||
                !PeerAuthorization.VerifyPinnedClientHash(currentExePath, manifestPath))
            {
                throw new IOException("IPC peer executable identity changed or could not be re-verified.");
            }
        }

        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count)
        {
            VerifyPeerIdentity();
            var read = inner.Read(buffer, offset, count);
            if (read > 0)
            {
                VerifyPeerIdentity();
            }

            return read;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            VerifyPeerIdentity();
            var read = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read > 0)
            {
                VerifyPeerIdentity();
            }

            return read;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.WriteAsync(buffer, cancellationToken);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            inner.WriteAsync(buffer, offset, count, cancellationToken);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }

        public override async ValueTask DisposeAsync()
        {
            await inner.DisposeAsync().ConfigureAwait(false);
            await base.DisposeAsync().ConfigureAwait(false);
        }
    }
}
