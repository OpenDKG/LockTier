// SPDX-License-Identifier: GPL-3.0-or-later
using Xunit;

namespace LockTier.Infrastructure.Linux.Tests;

/// <summary>
/// Guards the nfpm contents mapping that the .deb and .rpm must agree on. nfpm symlink entries
/// use installed filesystem paths for both <c>src</c> (the link target) and <c>dst</c> (the link),
/// unlike regular file/tree entries whose <c>src</c> is on the build host. Staging the launcher
/// target would ship a link into the build directory, so this pins the exact mapping.
/// </summary>
public sealed class PackagingManifestTests
{
    [Fact]
    public void Rpm_launcher_symlink_targets_the_installed_payload_not_the_staging_tree()
    {
        var lines = File.ReadAllLines(ManifestPath());
        var entry = FindContentsEntry(lines, "dst: /usr/bin/locktier-firewall");

        Assert.Contains(entry, line => Normalize(line) == "src: /usr/lib/locktier-firewall/LockTier");
        Assert.Contains(entry, line => Normalize(line) == "type: symlink");
        Assert.DoesNotContain(entry, line => line.Contains("@STAGE@", StringComparison.Ordinal));
    }

    [Fact]
    public void Rpm_payload_tree_is_staged_from_the_build_host()
    {
        var lines = File.ReadAllLines(ManifestPath());
        var entry = FindContentsEntry(lines, "dst: /usr/lib/locktier-firewall");

        Assert.Contains(entry, line => Normalize(line) == "src: \"@STAGE@/usr/lib/locktier-firewall\"");
        Assert.Contains(entry, line => Normalize(line) == "type: tree");
    }

    [Fact]
    public void Upgrade_scripts_safely_remove_legacy_locktierd_directory_without_following_symlinks()
    {
        var repoRoot = RepoRoot();
        var preinst = File.ReadAllText(Path.Combine(repoRoot, "packaging", "linux", "debian", "preinst"));
        var pretrans = File.ReadAllText(Path.Combine(repoRoot, "packaging", "linux", "rpm", "pretrans"));
        var nfpm = File.ReadAllText(Path.Combine(repoRoot, "packaging", "linux", "nfpm.yaml.in"));
        var lintian = File.ReadAllText(Path.Combine(repoRoot, "packaging", "linux", "debian", "lintian-overrides"));
        var packageSh = File.ReadAllText(Path.Combine(repoRoot, "scripts", "linux", "package.sh"));
        var smokeSh = File.ReadAllText(Path.Combine(repoRoot, "scripts", "linux", "smoke-install.sh"));

        Assert.Contains("/usr/lib/locktier-firewall/locktierd", preinst, StringComparison.Ordinal);
        Assert.Contains("[ -d \"$LEGACY_DAEMON_DIR\" ] && [ ! -L \"$LEGACY_DAEMON_DIR\" ]", preinst, StringComparison.Ordinal);
        Assert.Contains("rm -rf -- \"$LEGACY_DAEMON_DIR\"", preinst, StringComparison.Ordinal);

        Assert.Contains("/usr/lib/locktier-firewall/locktierd", pretrans, StringComparison.Ordinal);
        Assert.Contains("[ -d \"$LEGACY_DAEMON_DIR\" ] && [ ! -L \"$LEGACY_DAEMON_DIR\" ]", pretrans, StringComparison.Ordinal);
        Assert.Contains("rm -rf -- \"$LEGACY_DAEMON_DIR\"", pretrans, StringComparison.Ordinal);

        Assert.Contains("pretrans: \"@PKG@/rpm/pretrans\"", nfpm, StringComparison.Ordinal);
        Assert.DoesNotContain("*locktierd/libSystem.IO.Compression.Native.so*", lintian, StringComparison.Ordinal);
        Assert.Contains("for script in preinst postinst prerm postrm;", packageSh, StringComparison.Ordinal);
        Assert.Contains("LockTier.deps.json", packageSh, StringComparison.Ordinal);
        Assert.DoesNotContain("sort -V | tail -n 1", packageSh, StringComparison.Ordinal);
        Assert.Contains("reported one or more FAIL checks", smokeSh, StringComparison.Ordinal);
    }

    private static string Normalize(string line) => line.Trim().TrimStart('-').Trim();

    private static List<string> FindContentsEntry(string[] lines, string dstLine)
    {
        var index = Array.FindIndex(lines, line => line.Trim() == dstLine);
        Assert.True(index > 0, $"no contents entry with '{dstLine}'");

        var start = index;
        while (start > 0 && !lines[start].TrimStart().StartsWith("- src:", StringComparison.Ordinal))
        {
            start--;
        }

        Assert.StartsWith("- src:", lines[start].TrimStart(), StringComparison.Ordinal);
        return lines[start..Math.Min(index + 2, lines.Length - 1)].ToList();
    }

    private static string ManifestPath() => Path.Combine(RepoRoot(), "packaging", "linux", "nfpm.yaml.in");

    private static string RepoRoot()
    {
        var directoryInfo = new DirectoryInfo(AppContext.BaseDirectory);
        while (directoryInfo is not null && !File.Exists(Path.Combine(directoryInfo.FullName, "LockTier.sln")))
        {
            directoryInfo = directoryInfo.Parent;
        }

        Assert.NotNull(directoryInfo);
        return directoryInfo!.FullName;
    }
}
