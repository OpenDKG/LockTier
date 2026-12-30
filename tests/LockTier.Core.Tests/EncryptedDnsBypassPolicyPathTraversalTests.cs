// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Core.Protection;
using Xunit;

namespace LockTier.Core.Tests;

public sealed class EncryptedDnsBypassPolicyPathTraversalTests
{
    [Theory]
    [InlineData(@"C:\Program Files\WireGuard\..\Temp\wireguard.exe")]
    [InlineData(@"C:\Program Files\WireGuard/../Temp/wireguard.exe")]
    [InlineData(@"C:\Program Files\WireGuard/..\Temp\wireguard.exe")]
    [InlineData(@"C:\Program Files\WireGuard\../Temp\wireguard.exe")]
    [InlineData(@"/usr/bin/..\tmp/wireguard")]
    [InlineData(@"/usr/bin\../tmp/wireguard")]
    [InlineData(@"C:\Program Files\WireGuard/..")]
    [InlineData(@"C:\Program Files\WireGuard\..")]
    [InlineData(@"..\wireguard.exe")]
    [InlineData(@"../wireguard.exe")]
    [InlineData("..")]
    public void HasPathTraversal_RejectsMixedForwardAndBackSlashes(string path)
    {
        Assert.True(EncryptedDnsBypassPolicy.HasPathTraversal(path));
        Assert.False(EncryptedDnsBypassPolicy.IsExemptProcess("wireguard.exe", path));
    }

    [Theory]
    [InlineData(@"C:\Program Files\WireGuard\wireguard.exe")]
    [InlineData("/usr/bin/wireguard")]
    [InlineData("/usr/sbin/mDNSResponder")]
    public void HasPathTraversal_AllowsCanonicalNonTraversalPaths(string path)
    {
        Assert.False(EncryptedDnsBypassPolicy.HasPathTraversal(path));
        Assert.True(EncryptedDnsBypassPolicy.IsExemptProcess(Path.GetFileName(path), path));
    }
}
