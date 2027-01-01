// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts;
using LockTier.Presentation.Scanning;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class OsAvCorroboratorTests
{
    [Fact]
    public async Task ScanFileAsync_DefenderExitCode2WithoutThreatName_IsInconclusiveNotMalicious()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var tempFile = Path.Combine(Path.GetTempPath(), $"locktier-osav-{Guid.NewGuid():N}.bin");
        await File.WriteAllBytesAsync(tempFile, [0x4D, 0x5A, 0x90, 0x00]);
        try
        {
            var corroborator = new OsAvCorroborator(
                runner: (_, _, _) => Task.FromResult((2, "Scan starting...\nCmdTool: Failed with hr = 0x80508023.", string.Empty)),
                defenderPathResolver: () => @"C:\Program Files\Windows Defender\MpCmdRun.exe");

            var result = await corroborator.ScanFileAsync(tempFile);

            Assert.False(result.Available);
            Assert.False(result.Malicious);
            Assert.Null(result.ThreatName);
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [Fact]
    public async Task ScanFileAsync_DefenderExitCode2WithExplicitThreatName_IsMalicious()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var tempFile = Path.Combine(Path.GetTempPath(), $"locktier-osav-{Guid.NewGuid():N}.bin");
        await File.WriteAllBytesAsync(tempFile, [0x4D, 0x5A, 0x90, 0x00]);
        try
        {
            var corroborator = new OsAvCorroborator(
                runner: (_, _, _) => Task.FromResult((2, "Threat  : Trojan:Win32/TestSample!ml\n", string.Empty)),
                defenderPathResolver: () => @"C:\Program Files\Windows Defender\MpCmdRun.exe");

            var result = await corroborator.ScanFileAsync(tempFile);

            Assert.True(result.Available);
            Assert.True(result.Malicious);
            Assert.Equal("Trojan:Win32/TestSample!ml", result.ThreatName);
        }
        finally
        {
            File.Delete(tempFile);
        }
    }
}
