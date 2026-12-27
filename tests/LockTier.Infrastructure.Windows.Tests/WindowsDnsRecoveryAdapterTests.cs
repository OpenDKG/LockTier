// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Sockets;
using LockTier.Contracts.NetworkRecovery;
using LockTier.Infrastructure.Windows.Network;
using Xunit;

namespace LockTier.Infrastructure.Windows.Tests;

/// <summary>
/// Read-only checks against the live adapter list. Nothing here applies DNS or changes a network
/// setting; they guard the capture shape that the service persists.
/// </summary>
public sealed class WindowsDnsRecoveryAdapterTests
{
    [Fact]
    public void Capture_returns_only_valid_per_family_states()
    {
        var adapter = new WindowsDnsRecoveryAdapter();

        var states = adapter.CaptureDns();

        Assert.All(states, state =>
        {
            Assert.NotEqual(Guid.Empty, state.AdapterId);
            Assert.False(string.IsNullOrWhiteSpace(state.InterfaceAlias));
            Assert.True(Enum.IsDefined(state.Ipv4Mode));
            Assert.True(Enum.IsDefined(state.Ipv6Mode));

            AssertAutomaticOrStatic(state.Ipv4Mode, state.Ipv4Servers, AddressFamily.InterNetwork);
            AssertAutomaticOrStatic(state.Ipv6Mode, state.Ipv6Servers, AddressFamily.InterNetworkV6);
        });
    }

    [Fact]
    public void Capture_and_loopback_probe_do_not_change_the_network()
    {
        var adapter = new WindowsDnsRecoveryAdapter();

        var before = adapter.CaptureDns();
        _ = adapter.AnyAdapterUsesLoopbackDns();
        var after = adapter.CaptureDns();

        Assert.NotNull(before);
        Assert.NotNull(after);
        Assert.Equal(before.Count, after.Count);

        var afterById = after.ToDictionary(state => state.AdapterId);
        foreach (var expected in before)
        {
            Assert.True(afterById.TryGetValue(expected.AdapterId, out var actual));
            Assert.Equal(expected.InterfaceAlias, actual!.InterfaceAlias);
            Assert.Equal(expected.Ipv4Mode, actual.Ipv4Mode);
            Assert.Equal(expected.Ipv4Servers, actual.Ipv4Servers);
            Assert.Equal(expected.Ipv6Mode, actual.Ipv6Mode);
            Assert.Equal(expected.Ipv6Servers, actual.Ipv6Servers);
        }
    }

    private static void AssertAutomaticOrStatic(
        NetworkDnsMode mode,
        IReadOnlyList<string> servers,
        AddressFamily family)
    {
        if (mode == NetworkDnsMode.Automatic)
        {
            Assert.Empty(servers);
            return;
        }

        Assert.NotEmpty(servers);
        Assert.All(servers, server =>
        {
            Assert.True(IPAddress.TryParse(server, out var address));
            Assert.Equal(family, address!.AddressFamily);
        });
    }
}
