// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Monitoring;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class AppTrafficAccumulatorTests
{
    [Fact]
    public void First_observation_establishes_baseline_cursor_with_zero_delta_and_no_spike()
    {
        var clock = new ManualTimeProvider();
        var accumulator = new AppTrafficAccumulator(clock);
        var now = DateTimeOffset.UnixEpoch;

        // Already-established socket with 5 GB prior traffic should not cause a startup spike.
        var first = accumulator.Apply(
            Snapshot(Connection(@"C:\Apps\browser.exe", 42, 1_000_000_000, 5_000_000_000)),
            now);

        Assert.Empty(first.AppTraffic);

        clock.Advance(TimeSpan.FromSeconds(2));
        var second = accumulator.Apply(
            Snapshot(Connection(@"C:\Apps\browser.exe", 42, 1_000_000_400, 5_000_000_500)),
            now.AddSeconds(2));

        var app = Assert.Single(second.AppTraffic);
        Assert.Equal(@"C:\Apps\browser.exe", app.Key);
        Assert.Equal(400, app.BytesSent);
        Assert.Equal(500, app.BytesReceived);
        Assert.Equal(200, app.SentBytesPerSecond, 3);
        Assert.Equal(250, app.ReceivedBytesPerSecond, 3);
    }

    [Fact]
    public void Later_polls_add_only_the_delta()
    {
        var clock = new ManualTimeProvider();
        var accumulator = new AppTrafficAccumulator(clock);
        var now = DateTimeOffset.UnixEpoch;

        accumulator.Apply(Snapshot(Connection(@"C:\Apps\browser.exe", 42, 1_000, 2_000)), now);
        clock.Advance(TimeSpan.FromSeconds(1));
        var snapshot = accumulator.Apply(
            Snapshot(Connection(@"C:\Apps\browser.exe", 42, 1_400, 2_500)),
            now.AddSeconds(1));

        var app = Assert.Single(snapshot.AppTraffic);
        Assert.Equal(400, app.BytesSent);
        Assert.Equal(500, app.BytesReceived);
    }

    [Fact]
    public void Two_sockets_of_the_same_app_are_summed()
    {
        var clock = new ManualTimeProvider();
        var accumulator = new AppTrafficAccumulator(clock);
        var now = DateTimeOffset.UnixEpoch;

        accumulator.Apply(
            Snapshot(
                Connection(@"C:\Apps\browser.exe", 42, 100, 200, "127.0.0.1:5000", "1.1.1.1:443"),
                Connection(@"C:\Apps\browser.exe", 43, 300, 400, "127.0.0.1:5001", "1.1.1.1:443")),
            now);

        clock.Advance(TimeSpan.FromSeconds(1));
        var snapshot = accumulator.Apply(
            Snapshot(
                Connection(@"C:\Apps\browser.exe", 42, 200, 400, "127.0.0.1:5000", "1.1.1.1:443"),
                Connection(@"C:\Apps\browser.exe", 43, 600, 800, "127.0.0.1:5001", "1.1.1.1:443")),
            now.AddSeconds(1));

        var app = Assert.Single(snapshot.AppTraffic);
        Assert.Equal(400, app.BytesSent);
        Assert.Equal(600, app.BytesReceived);
    }

    [Fact]
    public void Totals_survive_when_the_connection_closes()
    {
        var clock = new ManualTimeProvider();
        var accumulator = new AppTrafficAccumulator(clock);
        var now = DateTimeOffset.UnixEpoch;

        accumulator.Apply(Snapshot(Connection(@"C:\Apps\browser.exe", 42, 1_000, 2_000)), now);
        clock.Advance(TimeSpan.FromSeconds(1));
        accumulator.Apply(Snapshot(Connection(@"C:\Apps\browser.exe", 42, 1_500, 2_600)), now.AddSeconds(1));

        clock.Advance(TimeSpan.FromSeconds(1));
        var closed = accumulator.Apply(Snapshot(), now.AddSeconds(2));

        clock.Advance(TimeSpan.FromSeconds(1));
        accumulator.Apply(Snapshot(Connection(@"C:\Apps\browser.exe", 42, 50, 60)), now.AddSeconds(3));

        clock.Advance(TimeSpan.FromSeconds(1));
        var reopened = accumulator.Apply(
            Snapshot(Connection(@"C:\Apps\browser.exe", 42, 150, 260)),
            now.AddSeconds(4));

        Assert.Equal(500, Assert.Single(closed.AppTraffic).BytesSent);
        var app = Assert.Single(reopened.AppTraffic);
        Assert.Equal(650, app.BytesSent);
        Assert.Equal(860, app.BytesReceived);
    }

    [Fact]
    public void A_lower_counter_is_treated_as_a_new_connection()
    {
        var clock = new ManualTimeProvider();
        var accumulator = new AppTrafficAccumulator(clock);
        var now = DateTimeOffset.UnixEpoch;

        accumulator.Apply(Snapshot(Connection(@"C:\Apps\browser.exe", 42, 500, 500)), now);
        clock.Advance(TimeSpan.FromSeconds(1));
        var snapshot = accumulator.Apply(
            Snapshot(Connection(@"C:\Apps\browser.exe", 42, 40, 60)),
            now.AddSeconds(1));

        var app = Assert.Single(snapshot.AppTraffic);
        Assert.Equal(40, app.BytesSent);
        Assert.Equal(60, app.BytesReceived);
    }

    [Fact]
    public void Rows_without_measured_bytes_are_ignored()
    {
        var accumulator = new AppTrafficAccumulator();
        var snapshot = accumulator.Apply(
            Snapshot(Connection(@"C:\Apps\udp.exe", 42, null, null)),
            DateTimeOffset.UnixEpoch);

        Assert.Empty(snapshot.AppTraffic);
    }

    [Fact]
    public void Rates_use_monotonic_elapsed_time_and_ignore_wall_clock_jumps()
    {
        var clock = new ManualTimeProvider();
        var accumulator = new AppTrafficAccumulator(clock);
        var now = DateTimeOffset.UnixEpoch;

        accumulator.Apply(Snapshot(Connection(@"C:\Apps\browser.exe", 42, 1_000, 2_000)), now);

        // Even if wall-clock 'now' jumps backward by 10 minutes (NTP adjustment),
        // monotonic elapsed time is 2 seconds.
        clock.Advance(TimeSpan.FromSeconds(2));
        var snapshot = accumulator.Apply(
            Snapshot(Connection(@"C:\Apps\browser.exe", 42, 3_000, 6_000)),
            now.AddMinutes(-10));

        var app = Assert.Single(snapshot.AppTraffic);
        Assert.Equal(1_000, app.SentBytesPerSecond, 3);
        Assert.Equal(2_000, app.ReceivedBytesPerSecond, 3);

        clock.Advance(TimeSpan.FromSeconds(1));
        var idle = accumulator.Apply(
            Snapshot(Connection(@"C:\Apps\browser.exe", 42, 3_000, 6_000)),
            now.AddMinutes(-9));

        Assert.Equal(0, Assert.Single(idle.AppTraffic).SentBytesPerSecond, 3);
        Assert.Equal(0, Assert.Single(idle.AppTraffic).ReceivedBytesPerSecond, 3);
    }

    private sealed class ManualTimeProvider : TimeProvider
    {
        private long _ticks = TimeSpan.TicksPerSecond * 1000;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => _ticks;

        public void Advance(TimeSpan delta) => _ticks += delta.Ticks;
    }

    private static ConnectionSnapshot Snapshot(params LiveConnection[] connections) => new()
    {
        CapturedUtc = DateTimeOffset.UnixEpoch,
        Connections = connections,
        ProcessCount = connections.Select(connection => connection.ProcessId).Distinct().Count(),
        SourceName = "test",
    };

    private static LiveConnection Connection(
        string path,
        int processId,
        long? sent,
        long? received,
        string local = "127.0.0.1:50000",
        string remote = "1.1.1.1:443") => new()
    {
        AppDisplayName = System.IO.Path.GetFileName(path),
        AppPath = path,
        ProcessId = processId,
        Protocol = TransportProtocol.Tcp,
        LocalEndpoint = local,
        RemoteEndpoint = remote,
        State = "Established",
        Direction = ConnectionDirection.Outbound,
        InterfaceName = string.Empty,
        FirstObservedUtc = DateTimeOffset.UnixEpoch,
        ObservedBytesSent = sent,
        ObservedBytesReceived = received,
    };
}
